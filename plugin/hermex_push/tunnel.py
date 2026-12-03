from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import fcntl
import hashlib
import http.client
import json
import logging
import os
import re
import secrets
import socket
import socketserver
import sys
import threading
import urllib.parse
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from websockets.asyncio.client import connect

from .keys import key_dir, load_or_create_host_identity
from .pairing import RelayNotConfigured, pairing_body


class NoRedirectConnect(connect):
    def process_redirect(self, exc):
        return exc

MAX_FRAME = 1024 * 1024
CHUNK = 32768
MAX_REQUEST_BODY = 25 * 1024 * 1024
MAX_STREAMS = 64
_log = logging.getLogger("hermex_push.tunnel")


def valid_target(target: str) -> bool:
    try:
        path = urllib.parse.unquote(target.split("?", 1)[0], errors="strict")
        return (target.startswith("/") and not any(c in target + path for c in ("\\", "\r", "\n"))
                and "//" not in path and not any(c in path.split("/")[1] for c in ("@", ":"))
                and ".." not in path.split("/"))
    except (ValueError, IndexError):
        return False


def upstream_address(value: str) -> tuple[str, int]:
    parts = urllib.parse.urlsplit(value)
    if (parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "::1") or parts.port is None
            or parts.username or parts.password or parts.path or parts.query or parts.fragment
            or value != f"http://{'[::1]' if parts.hostname == '::1' else '127.0.0.1'}:{parts.port}"):
        raise ValueError("Tunnel upstream must be http://127.0.0.1:port or http://[::1]:port")
    return parts.hostname, parts.port


def filtered_headers(headers: list, public_host: str) -> list[tuple[str, str]]:
    connection = set()
    for name, value in headers:
        if name.lower() == "connection":
            connection.update(h.strip().lower() for h in value.split(","))
    result = []
    for name, value in headers:
        lower = name.lower()
        if (lower in connection or lower in {"host", "connection", "upgrade", "forwarded", "x-real-ip", "x-relay-device",
                                           "content-length", "transfer-encoding", "keep-alive", "te", "trailer", "accept-encoding"}
                or lower.startswith(("x-forwarded-", "proxy-", "sec-websocket-"))):
            continue
        if any(c in name + value for c in "\r\n"):
            raise ValueError("Invalid header")
        result.append((name, value))
    result.append(("Host", public_host))
    result.append(("Accept-Encoding", "identity"))
    return result


@dataclass(frozen=True)
class Settings:
    upstream: str
    public_url: str
    listener: str

    @property
    def address(self):
        return upstream_address(self.upstream)


def load_settings(host_id: str) -> Settings | None:
    from hermes_cli.config import load_config

    config = load_config()
    tunnel = config.get("pocket_relay_tunnel") or {}
    if tunnel.get("enabled") is not True:
        return None
    listener = tunnel.get("listener", "dashboard")
    if listener not in ("dashboard", "webapp"):
        raise ValueError("Tunnel listener must be dashboard or webapp")
    section = config.get(listener) or {}
    port = section.get("port", 9119 if listener == "dashboard" else 9120)
    server = sys.modules.get("hermes_cli.web_server")
    if listener == "dashboard" and server is not None and getattr(server.app.state, "listener_public_url", None) is None:
        port = getattr(server.app.state, "bound_port", port)
    public_url = section.get("public_url", "")
    if public_url != f"https://{host_id}.pocketrelay.dev":
        raise ValueError(f"{listener}.public_url must equal the tunnel's public URL")
    upstream = tunnel.get("upstream", f"http://127.0.0.1:{port}")
    upstream_address(upstream)
    return Settings(upstream, public_url, listener)


def gate_is_closed(settings: Settings) -> bool:
    connection = http.client.HTTPConnection(*settings.address, timeout=10)
    try:
        connection.request("GET", "/api/sessions?limit=1", headers={"Host": urllib.parse.urlsplit(settings.public_url).netloc})
        response = connection.getresponse()
        if response.status not in (401, 403):
            return False
        connection.close()
        connection.request("GET", "/", headers={"Host": urllib.parse.urlsplit(settings.public_url).netloc})
        response = connection.getresponse()
        if 300 <= response.status < 400:
            return True
        body = response.read(MAX_FRAME)
        if len(body) < MAX_FRAME and response.length not in (None, 0):
            return False
        return b"__HERMES_SESSION_TOKEN__" not in body
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()


class Tunnel:
    def __init__(self, identity):
        self.identity = identity
        self.loop = None
        self.socket = None
        self.thread = None
        self.stopped = threading.Event()
        self.streams = {}
        self.controls = {}
        self.counter = 0
        self.owner_lock = None
        self.control_server = None

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.thread = threading.Thread(target=self.run, name="pocket-relay-tunnel", daemon=True)
        self.thread.start()

    def close(self):
        self.stopped.set()
        if self.loop and self.socket:
            asyncio.run_coroutine_threadsafe(self.socket.close(), self.loop)
        if self.thread:
            self.thread.join(timeout=12)
        if self.control_server:
            self.control_server.shutdown()
            self.control_server.server_close()
            self.control_server = None
        if self.owner_lock:
            self.owner_lock.close()
            self.owner_lock = None

    def run(self):
        asyncio.run(self.reconnect())

    async def send(self, frame):
        message = json.dumps(frame, separators=(",", ":"))
        if len(message.encode()) > MAX_FRAME:
            raise ValueError("Frame too large")
        await self.socket.send(message)

    async def send_data(self, stream, frame):
        if stream["ack"] is not None:
            raise ValueError("Missing acknowledgement")
        stream["ack"] = asyncio.get_running_loop().create_future()
        await self.send(frame)
        await asyncio.wait_for(stream["ack"], timeout=60)
        stream["ack"] = None

    async def control(self, kind, **values):
        if self.socket is None:
            raise RuntimeError("Tunnel is offline; check public_url and the listener's authentication gate")
        self.counter += 1
        identifier = f"control-{self.counter}"
        future = asyncio.get_running_loop().create_future()
        self.controls[identifier] = future
        try:
            await self.send({"type": kind, "id": identifier, **values})
            return await asyncio.wait_for(future, timeout=10)
        finally:
            self.controls.pop(identifier, None)

    def command(self, kind, **values):
        if self.loop is None or self.socket is None:
            raise RuntimeError("Tunnel is offline")
        future = asyncio.run_coroutine_threadsafe(self.control(kind, **values), self.loop)
        try:
            return future.result(timeout=12)
        except concurrent.futures.TimeoutError:
            future.cancel()
            raise RuntimeError("Tunnel control timed out") from None

    def pair(self):
        code = secrets.token_hex(16)
        self.command("pair_register", code_hash=hashlib.sha256(code.encode()).hexdigest(), host_name=socket.gethostname()[:128])
        return {"url": f"https://pocketrelay.dev/pair#{self.identity.host_id}.{code}", "code": code, "expires_in": 600}

    async def monitor_gate(self, settings):
        while True:
            await asyncio.sleep(300)
            current = await asyncio.to_thread(load_settings, self.identity.host_id)
            if current != settings or not await asyncio.to_thread(gate_is_closed, settings):
                await self.socket.close(code=1008, reason="authentication_gate_required")
                return

    async def reconnect(self):
        self.loop = asyncio.get_running_loop()
        self.loop.set_default_executor(concurrent.futures.ThreadPoolExecutor(
            max_workers=2 * MAX_STREAMS + 4, thread_name_prefix="pocket-relay-http"))
        delay = 1
        while not self.stopped.is_set():
            monitor = None
            try:
                settings = await asyncio.to_thread(load_settings, self.identity.host_id)
                if settings is None:
                    return
                if not await asyncio.to_thread(gate_is_closed, settings):
                    raise ValueError("Authentication gate is not closed")
                url = f"wss://relay.pocketrelay.dev/hosts/{self.identity.host_id}/connect"
                async with NoRedirectConnect(url, max_size=MAX_FRAME, max_queue=4, write_limit=65536, proxy=None) as relay:
                    challenge = json.loads(await asyncio.wait_for(relay.recv(), timeout=30))
                    if challenge.get("type") != "challenge" or not re.fullmatch(r"[a-f0-9]{64}", challenge.get("nonce", "")):
                        raise ValueError("Invalid challenge")
                    key = Ed25519PrivateKey.from_private_bytes(self.identity.private_key)
                    payload = ("pocketrelay-host-v1" + self.identity.host_id).encode() + bytes.fromhex(challenge["nonce"])
                    await relay.send(json.dumps({"type": "authenticate", "public_key": key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(), "signature": key.sign(payload).hex()}))
                    if json.loads(await asyncio.wait_for(relay.recv(), timeout=30)).get("type") != "ready":
                        raise ValueError("Authentication failed")
                    self.socket = relay
                    delay = 1
                    monitor = asyncio.create_task(self.monitor_gate(settings))
                    async for raw in relay:
                        if not isinstance(raw, str):
                            raise ValueError("Invalid frame")
                        await self.frame(json.loads(raw), settings)
            except Exception as exc:
                _log.warning("Pocket Relay tunnel disconnected (%s)", type(exc).__name__)
            finally:
                self.socket = None
                if monitor:
                    monitor.cancel()
                    await asyncio.gather(monitor, return_exceptions=True)
                tasks = [s["task"] for s in self.streams.values()]
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                self.streams.clear()
                for future in self.controls.values():
                    if not future.done():
                        future.set_exception(RuntimeError("Tunnel disconnected"))
            await asyncio.to_thread(self.stopped.wait, delay)
            delay = min(delay * 2, 60)

    async def frame(self, frame, settings):
        if not isinstance(frame, dict) or not isinstance(frame.get("id"), str):
            raise ValueError("Invalid frame")
        kind, identifier = frame.get("type"), frame.get("id")
        if kind == "control_result":
            future = self.controls.get(identifier)
            if future is None or future.done():
                return
            future.set_result(frame)
            return
        if kind in ("request", "ws_request"):
            if not isinstance(identifier, str) or identifier in self.streams or len(self.streams) >= MAX_STREAMS:
                raise ValueError("Invalid stream")
            stream = {"queue": asyncio.Queue(maxsize=2), "ack": None, "ended": False, "kind": kind}
            self.streams[identifier] = stream
            stream["task"] = asyncio.create_task(self.proxy(identifier, frame, settings, stream))
            return
        stream = self.streams.get(identifier)
        if stream is None:
            if kind in ("ack", "request_chunk", "request_end", "ws_message", "cancel", "ws_close"):
                return
            raise ValueError("Unknown stream")
        if kind == "ack":
            if stream["ack"] is None:
                return
            if stream["ack"].done():
                raise ValueError("Unexpected acknowledgement")
            stream["ack"].set_result(None)
        elif kind in ("cancel", "ws_close"):
            stream["task"].cancel()
        elif kind in ("request_chunk", "request_end", "ws_message"):
            if stream["ended"] or (stream["kind"] == "request") != (kind != "ws_message"):
                raise ValueError("After end or invalid frame")
            if kind == "request_end":
                stream["ended"] = True
            stream["queue"].put_nowait(frame)
        else:
            raise ValueError("Invalid frame")

    async def deny(self, identifier, status, body=None):
        stream = self.streams[identifier]
        headers = [] if body is None else [("Content-Type", "application/json"), ("Cache-Control", "no-store")]
        await self.send({"type": "response", "id": identifier, "status": status, "headers": headers})
        if stream["kind"] == "ws_request":
            return
        while not stream.get("request_drained"):
            frame = await stream["queue"].get()
            if frame["type"] == "request_end":
                stream["request_drained"] = True
                break
            await self.send({"type": "ack", "id": identifier})
        if body is not None:
            await self.send_data(stream, {"type": "response_chunk", "id": identifier,
                                          "data": base64.b64encode(json.dumps(body).encode()).decode()})
        await self.send({"type": "response_end", "id": identifier})

    async def proxy(self, identifier, frame, settings, stream):
        try:
            target = frame["target"]
            if not valid_target(target):
                await self.deny(identifier, 400)
                return
            path = urllib.parse.unquote(target.split("?", 1)[0]).lower().rstrip("/")
            if "%" in path:
                await self.deny(identifier, 400)
                return
            if path.endswith("/api/plugins/hermex-push/pairing"):
                await self.deny(identifier, 403)
                return
            if path == "/_pocketrelay/push-pairing":
                await self.push_pairing(identifier, frame, settings)
                return
            if frame["type"] == "ws_request":
                await self.proxy_ws(identifier, frame, settings, stream)
            else:
                await self.proxy_http(identifier, frame, settings, stream)
        except asyncio.CancelledError:
            raise
        except Exception:
            if self.socket:
                await self.send({"type": "stream_error", "id": identifier})
        finally:
            self.streams.pop(identifier, None)

    async def push_pairing(self, identifier, frame, settings):
        if frame["type"] == "ws_request":
            await self.deny(identifier, 400)
            return
        if frame["method"] != "GET":
            await self.deny(identifier, 405)
            return
        cookie = next((value for name, value in frame["headers"] if name.lower() == "cookie"), None)
        if not cookie:
            await self.deny(identifier, 401)
            return

        def auth_status():
            connection = http.client.HTTPConnection(*settings.address, timeout=5)
            try:
                connection.putrequest("GET", "/api/auth/status", skip_host=True, skip_accept_encoding=True)
                connection.putheader("Host", urllib.parse.urlsplit(settings.public_url).netloc)
                connection.putheader("Cookie", cookie)
                connection.endheaders()
                response = connection.getresponse()
                if response.status != 200:
                    return 502
                data = response.read(MAX_FRAME)
                if len(data) == MAX_FRAME:
                    return 502
                status = json.loads(data)
                if not isinstance(status, dict):
                    return 502
                if status.get("auth_enabled") is not True:
                    return 403
                return 200 if status.get("logged_in") is True else 401
            except (OSError, http.client.HTTPException, ValueError):
                return 502
            finally:
                connection.close()

        status = await asyncio.to_thread(auth_status)
        if status != 200:
            await self.deny(identifier, status)
            return
        try:
            body = await asyncio.to_thread(pairing_body)
        except RelayNotConfigured:
            await self.deny(identifier, 409)
            return
        await self.deny(identifier, 200, body)

    async def proxy_http(self, identifier, frame, settings, stream):
        headers = filtered_headers(frame["headers"], urllib.parse.urlsplit(settings.public_url).netloc)
        body = bytearray()
        while True:
            chunk = await stream["queue"].get()
            if chunk["type"] == "request_end":
                stream["request_drained"] = True
                break
            data = base64.b64decode(chunk["data"], validate=True)
            if len(data) > CHUNK:
                raise ValueError("Chunk too large")
            await self.send({"type": "ack", "id": identifier})
            if len(body) + len(data) > MAX_REQUEST_BODY:
                await self.deny(identifier, 413)
                return
            body.extend(data)
        headers.append(("Content-Length", str(len(body))))
        connection = http.client.HTTPConnection(*settings.address, timeout=60)

        def begin():
            connection.putrequest(frame["method"], frame["target"], skip_host=True, skip_accept_encoding=True)
            for name, value in headers:
                connection.putheader(name, value)
            connection.endheaders()
            connection.send(body)
            return connection.sock

        transport = None
        try:
            transport = await asyncio.to_thread(begin)
            response = await asyncio.to_thread(connection.getresponse)
            response_headers = response.getheaders()
            await self.send({"type": "response", "id": identifier, "status": response.status, "headers": response_headers})
            while True:
                data = await asyncio.to_thread(response.read1, CHUNK)
                if not data:
                    break
                await self.send_data(stream, {"type": "response_chunk", "id": identifier, "data": base64.b64encode(data).decode()})
            await self.send({"type": "response_end", "id": identifier})
        finally:
            if transport:
                try:
                    transport.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            connection.close()

    async def proxy_ws(self, identifier, frame, settings, stream):
        public_host = urllib.parse.urlsplit(settings.public_url).netloc
        headers = filtered_headers(frame["headers"], public_host)
        offered = next((v for k, v in frame["headers"] if k.lower() == "sec-websocket-protocol"), "")
        protocols = [p.strip() for p in offered.split(",") if p.strip()]
        origin = next((v for k, v in headers if k.lower() == "origin"), None)
        headers = [(k, v) for k, v in headers if k.lower() not in ("origin", "host")]
        uri = "ws://" + public_host + frame["target"]
        async with NoRedirectConnect(uri, host=settings.address[0], port=settings.address[1], additional_headers=headers,
                           origin=origin, subprotocols=protocols or None, proxy=None,
                           max_size=MAX_FRAME // 2, max_queue=2, write_limit=65536) as upstream:
            await self.send({"type": "ws_open", "id": identifier, "protocol": upstream.subprotocol or ""})

            async def upload():
                while True:
                    message = await stream["queue"].get()
                    value = base64.b64decode(message["data"], validate=True) if message["binary"] else message["data"]
                    await upstream.send(value)
                    await self.send({"type": "ack", "id": identifier})

            task = asyncio.create_task(upload())
            try:
                async for message in upstream:
                    await self.send_data(stream, {"type": "ws_message", "id": identifier, "binary": isinstance(message, bytes),
                                                  "data": base64.b64encode(message).decode() if isinstance(message, bytes) else message})
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            await self.send({"type": "ws_close", "id": identifier})


class RemoteTunnel:
    def __init__(self, path):
        self.path = str(path)

    def request(self, action, **values):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(12)
                connection.connect(self.path)
                connection.sendall(json.dumps({"action": action, **values}).encode() + b"\n")
                with connection.makefile("rb") as reader:
                    response = json.loads(reader.readline(MAX_FRAME))
            if "error" in response:
                raise RuntimeError(response["error"])
            return response["value"]
        except (OSError, ValueError):
            raise RuntimeError("Tunnel control unavailable") from None

    def pair(self):
        return self.request("pair")

    def command(self, kind, **values):
        return self.request(kind, **values)

    def close(self):
        pass


def control_server(tunnel, path):
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(12)
            try:
                frame = json.loads(self.rfile.readline(2048))
                action = frame.get("action")
                if action == "pair":
                    value = tunnel.pair()
                elif action == "devices_list":
                    value = tunnel.command(action)
                elif action == "device_revoke" and re.fullmatch(r"[a-f0-9]{64}", frame.get("keyHash", "")):
                    value = tunnel.command(action, keyHash=frame["keyHash"])
                else:
                    raise RuntimeError("Invalid tunnel control")
                response = {"value": value}
            except Exception:
                response = {"error": "Tunnel is offline or control failed"}
            try:
                self.wfile.write(json.dumps(response).encode() + b"\n")
            except OSError:
                pass

    path.unlink(missing_ok=True)
    server = socketserver.ThreadingUnixStreamServer(str(path), Handler)
    server.daemon_threads = True
    os.chmod(path, 0o600)
    thread = threading.Thread(target=server.serve_forever, name="pocket-relay-control", daemon=True)
    thread.start()
    return server


_instance = None
_instance_lock = threading.Lock()


def start_tunnel():
    global _instance
    with _instance_lock:
        if _instance is not None:
            return _instance
        try:
            from hermes_cli.config import load_config
            if (load_config().get("pocket_relay_tunnel") or {}).get("enabled") is not True:
                return None
        except ImportError:
            return None
        identity = load_or_create_host_identity()
        directory = key_dir()
        owner_lock = open(directory / ".tunnel.lock", "a")
        try:
            fcntl.flock(owner_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            owner_lock.close()
            return RemoteTunnel(directory / "tunnel.sock")
        tunnel = Tunnel(identity)
        try:
            tunnel.owner_lock = owner_lock
            tunnel.control_server = control_server(tunnel, directory / "tunnel.sock")
            tunnel.start()
        except BaseException:
            tunnel.close()
            raise
        _instance = tunnel
        return tunnel


def dashboard_tunnel():
    tunnel = start_tunnel()
    if tunnel is None:
        raise RuntimeError("Enable pocket_relay_tunnel and configure the listener's public_url first")
    return tunnel
