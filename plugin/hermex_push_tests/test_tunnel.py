import asyncio
import base64
import contextlib
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from hermex_push.keys import load_or_create_host_identity
from hermex_push.tunnel import Settings, Tunnel, gate_is_closed, load_settings, upstream_address, valid_target


@contextlib.contextmanager
def upstream(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def mock_handler(seen, status=200, body=b"{}"):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            seen.append((self.path, dict(self.headers), list(self.headers.items())))
            if self.headers.get("Transfer-Encoding") == "chunked":
                while True:
                    size = int(self.rfile.readline().strip(), 16)
                    self.rfile.read(size + 2)
                    if not size:
                        break
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return Handler


class RelaySocket:
    def __init__(self, tunnel):
        self.frames = []
        self.tunnel = tunnel

    async def send(self, raw):
        frame = json.loads(raw)
        self.frames.append(frame)
        if frame["type"] in ("response_chunk", "ws_message"):
            self.tunnel.streams[frame["id"]]["ack"].set_result(None)


async def proxy(tunnel, settings, target, headers=None):
    stream = {"queue": asyncio.Queue(maxsize=2), "ack": None, "ended": True, "kind": "request"}
    stream["queue"].put_nowait({"type": "request_end"})
    tunnel.streams["test"] = stream
    await tunnel.proxy("test", {"type": "request", "target": target, "method": "GET", "headers": headers or []}, settings, stream)
    return tunnel.socket.frames


def test_late_frames_leave_other_streams_connected(monkeypatch):
    async def run():
        tunnel = Tunnel(SimpleNamespace())
        relay = tunnel.socket = RelaySocket(tunnel)

        async def wait_for_cancel(identifier, frame, settings, stream):
            try:
                await asyncio.Event().wait()
            finally:
                tunnel.streams.pop(identifier, None)

        monkeypatch.setattr(tunnel, "proxy", wait_for_cancel)
        for identifier in ("finished", "live"):
            await tunnel.frame({"type": "ws_request", "id": identifier}, None)
        await asyncio.sleep(0)
        finished = tunnel.streams["finished"]["task"]
        await tunnel.frame({"type": "ws_close", "id": "finished"}, None)
        await asyncio.gather(finished, return_exceptions=True)
        live = tunnel.streams["live"]
        live["ack"] = asyncio.get_running_loop().create_future()
        control = asyncio.get_running_loop().create_future()
        control.cancel()
        tunnel.controls["timed-out"] = control
        for kind in ("ack", "request_chunk", "request_end", "ws_message", "cancel", "ws_close"):
            await tunnel.frame({"type": kind, "id": "finished"}, None)
        for identifier in ("unknown", "timed-out"):
            await tunnel.frame({"type": "control_result", "id": identifier}, None)
        assert tunnel.socket is relay
        assert list(tunnel.streams) == ["live"]
        assert not live["task"].done() and not live["ack"].done()
        assert live["queue"].empty()
        await tunnel.frame({"type": "ack", "id": "live"}, None)
        assert live["ack"].done()
        live["ack"] = None
        await tunnel.frame({"type": "ack", "id": "live"}, None)
        await tunnel.frame({"type": "ws_message", "id": "live", "data": "still live", "binary": False}, None)
        assert (await live["queue"].get())["data"] == "still live"
        live["task"].cancel()
        await asyncio.gather(live["task"], return_exceptions=True)

    asyncio.run(run())


@pytest.mark.parametrize("frame", [None, [], {}, {"type": "ack"}, {"type": "ack", "id": []},
                                  {"type": "control_result", "id": 1}, {"type": "unknown", "id": "finished"},
                                  {"type": "unknown", "id": "live"}])
def test_invalid_frames_are_fatal(frame):
    async def run():
        tunnel = Tunnel(SimpleNamespace())
        tunnel.streams["live"] = {"kind": "request", "ended": False}
        with pytest.raises(ValueError):
            await tunnel.frame(frame, None)

    asyncio.run(run())


@pytest.mark.parametrize("kind,stream_kind,ended", [("request_chunk", "request", True),
                                                  ("ws_message", "request", False),
                                                  ("request_chunk", "ws_request", False),
                                                  ("request_end", "ws_request", False),
                                                  ("request", "request", False),
                                                  ("ws_request", "ws_request", False)])
def test_live_stream_protocol_violations_are_fatal(kind, stream_kind, ended):
    async def run():
        tunnel = Tunnel(SimpleNamespace())
        tunnel.streams["live"] = {"kind": stream_kind, "ended": ended}
        with pytest.raises(ValueError):
            await tunnel.frame({"type": kind, "id": "live"}, None)

    asyncio.run(run())


def test_4_targets_and_upstreams_cannot_escape_loopback(hermes_home):
    identity = load_or_create_host_identity()
    assert load_or_create_host_identity() == identity
    for name in ("host_id", "host_private_key"):
        assert ((hermes_home / "plugin-data/hermex-push" / name).stat().st_mode & 0o777) == 0o600
    for value in ("http://localhost:80", "http://evil:80", "http://127.0.0.2:80", "https://127.0.0.1:80", "http://127.0.0.1", "http://127.0.0.1:80/", "http://user@127.0.0.1:80", "http://127.0.0.1:80?x"):
        with pytest.raises(ValueError):
            upstream_address(value)
    assert upstream_address("http://[::1]:9119") == ("::1", 9119)
    seen = []
    with upstream(mock_handler(seen)) as server:
        settings = Settings(f"http://127.0.0.1:{server.server_port}", "https://host-alpha.pocketrelay.dev", "dashboard")
        for target in ("//evil", "https://evil/", "/..%2f..", "/\\evil", "/@evil", "/:11434", "/%2fevil", "/api\r\nx"):
            tunnel = Tunnel(identity)
            tunnel.socket = RelaySocket(tunnel)
            frames = asyncio.run(proxy(tunnel, settings, target))
            assert frames[0]["status"] == 400
            assert not valid_target(target)
        assert seen == []
        tunnel = Tunnel(identity)
        tunnel.socket = RelaySocket(tunnel)
        frames = asyncio.run(proxy(tunnel, settings, "/api/sessions", [["X-Repeat", "first"], ["X-Repeat", "second"], ["Host", "evil"], ["Connection", "X-Drop"], ["X-Drop", "private"], ["X-Forwarded-For", "evil"], ["X-Relay-Device", "secret"]]))
        assert frames[0]["status"] == 200
        assert len(seen) == 1
        assert seen[0][1]["Host"] == "host-alpha.pocketrelay.dev"
        assert [value for name, value in seen[0][2] if name.lower() == "x-repeat"] == ["first", "second"]
        assert all(name.lower() not in {"x-drop", "x-relay-device", "x-forwarded-for"} for name in seen[0][1])


def test_8_pairing_variants_never_connect_to_upstream():
    seen = []
    connections = []

    class Handler(mock_handler(seen)):
        def setup(self):
            connections.append(self.client_address)
            super().setup()

    with upstream(Handler) as server:
        settings = Settings(f"http://127.0.0.1:{server.server_port}", "https://host-alpha.pocketrelay.dev", "dashboard")
        for target in (
            "/api/plugins/hermex-push/pairing",
            "/api/plugins/hermex-push/pairing/",
            "/api/plugins/hermex-push/pairing?x=1",
            "/API/Plugins/Hermex-Push/Pairing",
            "/api/plugins/hermex-push/%70airing",
            "/api/plugins/hermex-push/pairing%2f",
            "/prefix/api/plugins/hermex-push/pairing",
        ):
            tunnel = Tunnel(SimpleNamespace())
            tunnel.socket = RelaySocket(tunnel)
            frames = asyncio.run(proxy(tunnel, settings, target))
            assert frames == [{"type": "response", "id": "test", "status": 403, "headers": []}, {"type": "response_end", "id": "test"}]
        for target in ("/api/plugins/hermex-push/%2570airing", "/api/%25/other"):
            tunnel = Tunnel(SimpleNamespace())
            tunnel.socket = RelaySocket(tunnel)
            assert asyncio.run(proxy(tunnel, settings, target))[0]["status"] == 400
        assert seen == []
        assert connections == []


@pytest.mark.parametrize("case,expected", [
    ("logged-in", 200), ("normalized", 200), ("no-cookie", 401),
    ("logged-out", 401), ("auth-disabled", 403), ("upstream-500", 502),
    ("non-json", 502), ("unreachable", 502), ("redirect", 502),
    ("non-object", 502), ("truthy-login", 401), ("truthy-auth", 403),
    ("post", 405), ("websocket", 400), ("relay-unset", 409), ("relay-invalid", 409),
])
def test_push_pairing_checks_webui_auth_and_never_forwards(case, expected, hermes_home, monkeypatch):
    from dashboard.plugin_api import get_pairing
    from hermex_push import pairing

    seen = []
    status = 500 if case == "upstream-500" else 302 if case == "redirect" else 200
    auth = {"auth_enabled": True, "logged_in": True}
    if case == "logged-out":
        auth["logged_in"] = False
    if case == "auth-disabled":
        auth["auth_enabled"] = False
    if case == "truthy-login":
        auth["logged_in"] = 1
    if case == "truthy-auth":
        auth["auth_enabled"] = 1
    body = b"invalid" if case == "non-json" else b"[]" if case == "non-object" else json.dumps(auth).encode()
    if case == "relay-unset":
        monkeypatch.setattr(pairing, "relay_url_from_env", lambda: "")
    elif case == "relay-invalid":
        monkeypatch.setenv("HERMEX_PUSH_RELAY_URL", "http://evil.example")

    async def run(settings):
        tunnel = Tunnel(SimpleNamespace())
        tunnel.socket = RelaySocket(tunnel)
        kind = "ws_request" if case == "websocket" else "request"
        stream = {"queue": asyncio.Queue(maxsize=2), "ack": None, "ended": True, "kind": kind}
        if kind == "request":
            stream["queue"].put_nowait({"type": "request_chunk", "data": base64.b64encode(b"ignored").decode()})
            stream["queue"].put_nowait({"type": "request_end"})
        tunnel.streams["test"] = stream
        headers = [["Authorization", "must-not-forward"], ["Host", "evil"], ["X-Other", "private"]]
        if case != "no-cookie":
            headers.append(["cOoKiE", "session=valid"])
        target = "/_POCKETRELAY/%70ush-pairing/?x=1" if case == "normalized" else "/_pocketrelay/push-pairing"
        await asyncio.wait_for(tunnel.proxy("test", {
            "type": kind, "target": target, "method": "POST" if case == "post" else "GET", "headers": headers,
        }, settings, stream), timeout=3)
        frames = tunnel.socket.frames
        response = next(frame for frame in frames if frame["type"] == "response")
        assert response["status"] == expected
        assert tunnel.streams == {}
        if kind == "request":
            assert stream["request_drained"] and stream["queue"].empty()
            assert frames[-1]["type"] == "response_end"
            assert len([frame for frame in frames if frame["type"] == "ack"]) == 1
        if expected == 200:
            assert dict(response["headers"]) == {"Content-Type": "application/json", "Cache-Control": "no-store"}
            result = b"".join(base64.b64decode(frame["data"]) for frame in frames if frame["type"] == "response_chunk")
            assert json.loads(result) == json.loads(get_pairing().body)
        else:
            assert not any(frame["type"] == "response_chunk" for frame in frames)
            assert not (hermes_home / "plugin-data").exists()

    with upstream(mock_handler(seen, status=status, body=body)) as server:
        settings = Settings(f"http://127.0.0.1:{server.server_port}", "https://host-alpha.pocketrelay.dev", "webapp")
        if case == "unreachable":
            with socket.socket() as closed:
                closed.bind(("127.0.0.1", 0))
                port = closed.getsockname()[1]
            settings = Settings(f"http://127.0.0.1:{port}", settings.public_url, settings.listener)
        asyncio.run(run(settings))
    assert len(seen) == (0 if case in {"no-cookie", "post", "websocket", "unreachable"} else 1)
    for path, headers, _ in seen:
        assert path == "/api/auth/status"
        assert headers == {"Host": "host-alpha.pocketrelay.dev", "Cookie": "session=valid"}


@pytest.mark.parametrize("oversized", [False, True], ids=["content-length", "over-limit"])
def test_post_body_forwarding(monkeypatch, oversized):
    monkeypatch.setattr("hermex_push.tunnel.MAX_REQUEST_BODY", 6, raising=False)
    chunks = [b"a\x00b", b"\xffcd"] + ([b"e", b"rest"] if oversized else [])
    seen = []
    requests = []
    connections = []
    ended = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            connections.append(self.client_address)
            super().setup()

        def parse_request(self):
            requests.append(self.raw_requestline)
            return super().parse_request()

        def do_POST(self):
            seen.append((self.rfile.read(int(self.headers.get("Content-Length", "0"))), self.headers))
            ended.wait(timeout=5)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    async def run(settings):
        tunnel = Tunnel(SimpleNamespace())
        acks = asyncio.Queue()

        class Relay(RelaySocket):
            async def send(self, raw):
                await super().send(raw)
                if json.loads(raw)["type"] == "ack":
                    acks.put_nowait(None)

        tunnel.socket = Relay(tunnel)
        await tunnel.frame({"type": "request", "id": "test", "method": "POST",
                            "target": "/api/auth/login", "headers": [["Content-Length", "999"],
                                                                     ["Transfer-Encoding", "chunked"]]}, settings)
        stream = tunnel.streams["test"]
        connected_before_end = False
        try:
            for chunk in chunks:
                await tunnel.frame({"type": "request_chunk", "id": "test",
                                    "data": base64.b64encode(chunk).decode()}, settings)
                await asyncio.wait_for(acks.get(), timeout=3)
                connected_before_end |= bool(connections)
            await tunnel.frame({"type": "request_end", "id": "test"}, settings)
            ended.set()
            await asyncio.wait_for(stream["task"], timeout=3)
        finally:
            ended.set()
            stream["task"].cancel()
            await asyncio.gather(stream["task"], return_exceptions=True)
        return tunnel.socket.frames, stream, connected_before_end

    with upstream(Handler) as server:
        settings = Settings(f"http://127.0.0.1:{server.server_port}", "https://host-alpha.pocketrelay.dev", "dashboard")
        frames, stream, connected_before_end = asyncio.run(run(settings))
    if oversized:
        assert connections == []
        assert [frame for frame in frames if frame["type"] != "ack"] == [
            {"type": "response", "id": "test", "status": 413, "headers": []},
            {"type": "response_end", "id": "test"},
        ]
    else:
        assert len(seen) == 1
        assert seen[0][0] == b"".join(chunks)
        assert seen[0][1]["Content-Length"] == "6"
        assert seen[0][1]["Transfer-Encoding"] is None
        assert requests == [b"POST /api/auth/login HTTP/1.1\r\n"]
        assert next(frame for frame in frames if frame["type"] == "response")["status"] == 200
        assert frames[-1]["type"] == "response_end"
    assert not connected_before_end
    assert stream["request_drained"]


@pytest.mark.parametrize("content_type", ["application/octet-stream", "text/event-stream"])
def test_normal_response_streams_before_upstream_eof_without_body_limit(content_type):
    async def run():
        release = asyncio.Event()
        finished = asyncio.Event()
        frames = asyncio.Queue()
        first = b"data: install_key\n\n"
        remainder = b"preview_key" + b"x" * (1024 * 1024)

        async def respond(reader, writer):
            try:
                request = await reader.readuntil(b"\r\n\r\n")
                assert b"Content-Length: 0\r\n" in request
                assert b"Transfer-Encoding:" not in request
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: " + content_type.encode()
                             + b"\r\nTransfer-Encoding: chunked\r\nX-Example: install_key\r\n\r\n")
                writer.write(f"{len(first):x}\r\n".encode() + first + b"\r\n")
                await writer.drain()
                await release.wait()
                writer.write(f"{len(remainder):x}\r\n".encode() + remainder + b"\r\n0\r\n\r\n")
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()
                finished.set()

        tunnel = Tunnel(SimpleNamespace())

        class Relay(RelaySocket):
            async def send(self, raw):
                await super().send(raw)
                await frames.put(json.loads(raw))

        tunnel.socket = Relay(tunnel)
        async with await asyncio.start_server(respond, "127.0.0.1", 0) as server:
            settings = Settings(f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}",
                                "https://host-alpha.pocketrelay.dev", "dashboard")
            task = asyncio.create_task(proxy(tunnel, settings, "/other"))
            try:
                response = await asyncio.wait_for(frames.get(), timeout=3)
                assert response["type"] == "response" and response["status"] == 200
                chunk = await asyncio.wait_for(frames.get(), timeout=3)
                assert chunk["type"] == "response_chunk"
                assert base64.b64decode(chunk["data"]) == first
                assert not finished.is_set() and not task.done()
            finally:
                release.set()
                await asyncio.wait_for(task, timeout=5)
                await asyncio.wait_for(finished.wait(), timeout=3)
            body = b"".join(base64.b64decode(frame["data"]) for frame in tunnel.socket.frames
                            if frame["type"] == "response_chunk")
            assert body == first + remainder
            assert tunnel.socket.frames[-1]["type"] == "response_end"

    asyncio.run(run())


def test_9_gate_live_effect_blocks_ungated_listener_and_rechecks(monkeypatch):
    import sys
    import types
    from hermex_push import tunnel as module

    host_id = "host-alpha"
    public_url = f"https://{host_id}.pocketrelay.dev"
    for status in (200, 302, 401, 403, 500):
        seen = []
        with upstream(mock_handler(seen, status=status)) as server:
            settings = Settings(f"http://127.0.0.1:{server.server_port}", public_url, "dashboard")
            assert gate_is_closed(settings) is (status in (401, 403))
            assert seen[0][0] == "/api/sessions?limit=1"
            assert seen[0][1]["Host"] == f"{host_id}.pocketrelay.dev"
            assert not any(k.lower() in {"authorization", "cookie"} for k in seen[0][1])
    for root_status, body, extra_length, expected in (
        (302, b"__HERMES_SESSION_TOKEN__", 0, True),
        (500, b"__HERMES_SESSION_TOKEN__", 0, False),
        (404, b"missing", 0, True),
        (200, b"partial", 100, False),
    ):
        seen = []

        class RootHandler(mock_handler(seen)):
            def do_GET(self):
                seen.append(self.path)
                if self.path.startswith("/api/"):
                    self.send_response(401)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(root_status)
                self.send_header("Content-Length", str(len(body) + extra_length))
                self.send_header("Connection", "close")
                if root_status == 302:
                    self.send_header("Location", "http://127.0.0.1:1/never-follow")
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

        with upstream(RootHandler) as server:
            settings = Settings(f"http://127.0.0.1:{server.server_port}", public_url, "dashboard")
            assert gate_is_closed(settings) is expected
            assert seen == ["/api/sessions?limit=1", "/"]

    with monkeypatch.context() as patch:
        class ReadTimeout:
            status = 200

            def read(self, limit):
                assert limit == 1024 * 1024
                raise TimeoutError

        class Connection:
            def __init__(self, *args, **kwargs):
                self.responses = iter([SimpleNamespace(status=401), ReadTimeout()])

            def request(self, *args, **kwargs):
                pass

            def getresponse(self):
                return next(self.responses)

            def close(self):
                pass

        patch.setattr(module.http.client, "HTTPConnection", Connection)
        assert not gate_is_closed(Settings("http://127.0.0.1:9119", public_url, "dashboard"))

    config = {"pocket_relay_tunnel": {"enabled": True, "upstream": "http://127.0.0.1:9119"}, "dashboard": {"public_url": public_url}}
    hermes = types.ModuleType("hermes_cli")
    config_module = types.ModuleType("hermes_cli.config")
    config_module.load_config = lambda: config
    monkeypatch.setitem(sys.modules, "hermes_cli", hermes)
    monkeypatch.setitem(sys.modules, "hermes_cli.config", config_module)
    assert load_settings(host_id).public_url == public_url
    config["dashboard"]["public_url"] = "https://other.pocketrelay.dev"
    with pytest.raises(ValueError):
        load_settings(host_id)
    config["dashboard"]["public_url"] = public_url
    config["pocket_relay_tunnel"]["enabled"] = False
    assert load_settings(host_id) is None

    async def startup(settings, injects_token):
        tunnel = Tunnel(SimpleNamespace(host_id=host_id, private_key=bytes(range(32))))
        attempts = []
        authenticated = []
        monkeypatch.setattr(module, "load_settings", lambda _: settings)

        class Relay:
            def __init__(self):
                self.replies = iter([{"type": "challenge", "nonce": "ab" * 32}, {"type": "ready"}])

            async def recv(self):
                return json.dumps(next(self.replies))

            async def send(self, raw):
                assert json.loads(raw)["type"] == "authenticate"

            def __aiter__(self):
                authenticated.append(tunnel.socket is self)
                return self

            async def __anext__(self):
                tunnel.stopped.set()
                raise StopAsyncIteration

        class Connect:
            def __init__(self, *args, **kwargs):
                attempts.append(args)

            async def __aenter__(self):
                return Relay()

            async def __aexit__(self, *args):
                pass

        if injects_token:
            probe = module.gate_is_closed

            def failed_probe(value):
                closed = probe(value)
                tunnel.stopped.set()
                return closed

            with monkeypatch.context() as patch:
                patch.setattr(module, "gate_is_closed", failed_probe)
                patch.setattr(module, "NoRedirectConnect", Connect)
                await tunnel.reconnect()
            assert attempts == [] and authenticated == []
        else:
            monkeypatch.setattr(module, "NoRedirectConnect", Connect)
            await tunnel.reconnect()
            assert len(attempts) == 1 and authenticated == [True]

    async def periodic_check(settings, injects_token):
        tunnel = Tunnel(SimpleNamespace(host_id=host_id))
        closed = []

        async def close(**kwargs):
            closed.append(kwargs)

        async def sleep(seconds):
            assert seconds == 300

        tunnel.socket = SimpleNamespace(close=close)
        monkeypatch.setattr(module, "load_settings", lambda _: settings)
        with monkeypatch.context() as patch:
            patch.setattr(module.asyncio, "sleep", sleep)
            if injects_token:
                await tunnel.monitor_gate(settings)
                assert closed == [{"code": 1008, "reason": "authentication_gate_required"}]
            else:
                probe = module.gate_is_closed

                def successful_probe(value):
                    assert probe(value)
                    raise asyncio.CancelledError

                patch.setattr(module, "gate_is_closed", successful_probe)
                with pytest.raises(asyncio.CancelledError):
                    await tunnel.monitor_gate(settings)
                assert closed == []

    for listener in ("dashboard", "webapp"):
        for injects_token in (True, False):
            seen = []

            class Handler(mock_handler(seen)):
                def do_GET(self):
                    seen.append((self.path, dict(self.headers)))
                    body = b'<script>window.__HERMES_SESSION_TOKEN__="private"</script>' if injects_token else b"<html>Sign in</html>"
                    self.send_response(401 if self.path.startswith("/api/") else 200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            with upstream(Handler) as server:
                settings = Settings(f"http://127.0.0.1:{server.server_port}", public_url, listener)
                assert gate_is_closed(settings) is not injects_token
                asyncio.run(startup(settings, injects_token))
                asyncio.run(periodic_check(settings, injects_token))
                assert {entry[0] for entry in seen} == {"/api/sessions?limit=1", "/"}
                for entry in seen:
                    assert entry[1]["Host"] == f"{host_id}.pocketrelay.dev"
                    assert not any(name.lower() in {"authorization", "cookie"} for name in entry[1])
