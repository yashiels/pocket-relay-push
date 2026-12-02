import { DurableObject } from 'cloudflare:workers';
import { sha256 } from './contract';

export interface TunnelEnv { HOSTS: DurableObjectNamespace<HostTunnel> }
export const validHost = (host: string) => /^[a-z0-9][a-z0-9-]{2,62}$/.test(host) && !['relay', 'www', 'api', 'push', 'dashboard'].includes(host);
const noStore = { 'cache-control': 'no-store' };
const result = (status: number, word: string) => Response.json({ result: word }, { status, headers: noStore });
const MAX_FRAME = 1024 * 1024;
const MAX_BUFFER = 4 * MAX_FRAME;
const encoder = new TextEncoder();
const hex = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const unhex = (value: string) => {
  if (!/^(?:[a-f0-9]{2})+$/.test(value)) throw new Error('invalid_hex');
  return Uint8Array.from(value.match(/../g)!, b => parseInt(b, 16));
};
const encode = (bytes: Uint8Array) => {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 32768) binary += String.fromCharCode(...bytes.subarray(offset, offset + 32768));
  return btoa(binary);
};
const decode = (value: unknown) => {
  if (typeof value !== 'string') throw new Error('invalid_data');
  return Uint8Array.from(atob(value), c => c.charCodeAt(0));
};
const forwarding = (name: string) => /^(x-forwarded-.*|forwarded|x-real-ip)$/i.test(name);
const hop = (name: string) => /^(connection|upgrade|keep-alive|transfer-encoding|te|trailer|proxy-.*)$/i.test(name);
export function safeTarget(target: string): boolean {
  try {
    const path = decodeURIComponent(target.split('?')[0]!);
    return target.startsWith('/') && !/[\r\n\\]/.test(target) && !/[\r\n\\]/.test(path) && !path.includes('//') && !/[@:]/.test(path.split('/')[1] || '') && !path.split('/').includes('..');
  } catch { return false; }
}

export async function tunnelRoute(request: Request, env: TunnelEnv): Promise<Response | undefined> {
  const url = new URL(request.url);
  if (url.hostname === 'pocketrelay.dev' && url.pathname === '/.well-known/apple-app-site-association') {
    return Response.json({ applinks: { apps: [], details: [{ appID: '3ZD88GJ8SJ.com.yashiel.pocketrelay', paths: ['/pair*'] }] } }, { headers: noStore });
  }
  const connect = /^\/hosts\/([^/]+)\/connect$/.exec(url.pathname);
  if (url.hostname === 'relay.pocketrelay.dev' && connect) {
    if (url.protocol !== 'https:' || !validHost(connect[1]!)) return result(400, 'invalid_host');
    return env.HOSTS.get(env.HOSTS.idFromName(connect[1]!)).fetch(request);
  }
  if (!url.hostname.endsWith('.pocketrelay.dev')) return;
  if (url.hostname === 'relay.pocketrelay.dev') return;
  const host = url.hostname.slice(0, -'.pocketrelay.dev'.length);
  if (url.protocol !== 'https:' || !validHost(host) || !safeTarget(url.pathname + url.search)) return result(400, 'invalid_request');
  return env.HOSTS.get(env.HOSTS.idFromName(host)).fetch(request);
}

type Device = { keyHash: string; label: string; created_at: number; last_seen: number };
type Frame = Record<string, unknown> & { type: string; id?: string };
type Stream = {
  key: string; url: string; kind: 'http' | 'ws'; phase: 'opening' | 'open';
  resolve: (response: Response) => void; controller?: ReadableStreamDefaultController<Uint8Array>;
  socket?: WebSocket; reader?: ReadableStreamDefaultReader<Uint8Array>;
  pending?: { bytes: number; resolve: () => void }; queued: number;
  wsTail?: Promise<void>; requestEnded: boolean; responseEnded: boolean; timer: ReturnType<typeof setTimeout>;
};

export class HostTunnel extends DurableObject<TunnelEnv> {
  private host?: WebSocket;
  private streams = new Map<string, Stream>();
  private buffered = 0;
  private serial: Promise<unknown> = Promise.resolve();
  private candidates = new Set<WebSocket>();

  private send(socket: WebSocket, frame: Frame) {
    const data = JSON.stringify(frame);
    if (encoder.encode(data).length > MAX_FRAME) throw new Error('frame_too_large');
    socket.send(data);
  }

  private finish(id: string, reason = 'stream_closed') {
    const stream = this.streams.get(id);
    if (!stream) return;
    this.streams.delete(id);
    clearTimeout(stream.timer);
    this.buffered -= stream.queued + (stream.pending?.bytes || 0);
    stream.pending?.resolve();
    void stream.reader?.cancel().catch(() => {});
    stream.resolve(result(502, reason));
    try { if (!stream.responseEnded) stream.controller?.error(new Error(reason)); } catch {}
    try { stream.socket?.close(1000, reason); } catch {}
  }

  private disconnect(socket: WebSocket) {
    if (socket !== this.host) return;
    this.host = undefined;
    for (const id of this.streams.keys()) this.finish(id, 'host_offline');
  }

  private fail(socket: WebSocket) {
    try { socket.close(1008, 'invalid_protocol'); } catch {}
    this.disconnect(socket);
  }

  private connectHost(hostId: string): Response {
    if (this.candidates.size >= 4) return result(429, 'too_many_connections');
    const pair = new WebSocketPair();
    const socket = pair[1];
    socket.accept();
    this.candidates.add(socket);
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    let used = false;
    let authenticated = false;
    const expires = Date.now() + 30_000;
    const timer = setTimeout(() => { if (!authenticated) this.fail(socket); this.candidates.delete(socket); }, 30_000);
    this.send(socket, { type: 'challenge', nonce: hex(nonce) });
    socket.addEventListener('message', event => {
      this.serial = this.serial.then(async () => {
        try {
          if (typeof event.data !== 'string' || encoder.encode(event.data).length > MAX_FRAME) throw new Error('invalid_frame');
          const frame = JSON.parse(event.data) as Frame;
          if (!authenticated) {
            if (used || Date.now() >= expires || frame.type !== 'authenticate' || typeof frame.public_key !== 'string' || typeof frame.signature !== 'string') throw new Error('invalid_auth');
            used = true;
            const keyBytes = unhex(frame.public_key);
            if (keyBytes.length !== 32) throw new Error('invalid_key');
            const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'Ed25519' }, false, ['verify']);
            const prefix = encoder.encode('pocketrelay-host-v1' + hostId);
            const payload = new Uint8Array(prefix.length + nonce.length);
            payload.set(prefix); payload.set(nonce, prefix.length);
            if (!await crypto.subtle.verify('Ed25519', key, unhex(frame.signature), payload)) throw new Error('invalid_signature');
            const publicKey = frame.public_key;
            await this.ctx.storage.transaction(async storage => {
              const bound = await storage.get<string>('public_key');
              if (bound && bound !== publicKey) throw new Error('wrong_key');
              if (!bound) await storage.put('public_key', publicKey);
            });
            const old = this.host;
            if (old) { this.disconnect(old); old.close(1000, 'replaced'); }
            this.host = socket;
            authenticated = true;
            clearTimeout(timer);
            this.candidates.delete(socket);
            this.send(socket, { type: 'ready' });
          } else {
            if (socket !== this.host) throw new Error('stale_host');
            await this.hostFrame(frame);
          }
        } catch { this.fail(socket); this.candidates.delete(socket); clearTimeout(timer); }
      });
    });
    const closed = () => { clearTimeout(timer); this.candidates.delete(socket); this.disconnect(socket); };
    socket.addEventListener('close', closed);
    socket.addEventListener('error', closed);
    return new Response(null, { status: 101, webSocket: pair[0], headers: noStore });
  }

  private async hostFrame(frame: Frame) {
    if (frame.type === 'pair_register') {
      if (typeof frame.code_hash !== 'string' || !/^[a-f0-9]{64}$/.test(frame.code_hash) || typeof frame.host_name !== 'string' || frame.host_name.length > 128) throw new Error('invalid_pair');
      await this.ctx.storage.put('pair', { hash: frame.code_hash, expires: Date.now() + 600_000, host_name: frame.host_name });
      this.send(this.host!, { type: 'control_result', id: frame.id, ok: true });
      return;
    }
    if (frame.type === 'devices_list') {
      const devices = [...(await this.ctx.storage.list<Device>({ prefix: 'device:' })).values()].filter(d => d.last_seen > Date.now() - 90 * 86400_000);
      this.send(this.host!, { type: 'control_result', id: frame.id, devices });
      return;
    }
    if (frame.type === 'device_revoke') {
      if (typeof frame.keyHash !== 'string' || !/^[a-f0-9]{64}$/.test(frame.keyHash)) throw new Error('invalid_key');
      await this.ctx.storage.delete('device:' + frame.keyHash);
      for (const [id, stream] of this.streams) if (stream.key === frame.keyHash) {
        this.send(this.host!, { type: 'cancel', id }); this.finish(id, 'device_revoked');
      }
      this.send(this.host!, { type: 'control_result', id: frame.id, ok: true });
      return;
    }
    const id = frame.id;
    if (typeof id !== 'string') throw new Error('invalid_id');
    const stream = this.streams.get(id);
    if (!stream) {
      if (['response', 'response_chunk', 'response_end', 'ws_open', 'ws_message', 'ws_close', 'stream_error', 'ack'].includes(frame.type)) return;
      throw new Error('unknown_stream');
    }
    if (frame.type === 'ack') {
      if (!stream.pending) throw new Error('unexpected_ack');
      this.buffered -= stream.pending.bytes;
      const pending = stream.pending; stream.pending = undefined; pending.resolve();
    } else if (frame.type === 'response' && stream.phase === 'opening') {
      if (!Number.isInteger(frame.status) || Number(frame.status) < 200 || Number(frame.status) > 599 || !Array.isArray(frame.headers)) throw new Error('invalid_response');
      const headers = new Headers();
      for (const [name, value] of frame.headers as [string, string][]) {
        if (hop(name) || name.toLowerCase() === 'content-length') continue;
        headers.append(name, name.toLowerCase() === 'set-cookie' ? value.replace(/;\s*domain\s*=[^;]*/gi, '') : value);
      }
      headers.set('cache-control', 'no-store');
      if (Number(frame.status) >= 300 && Number(frame.status) < 400 && headers.has('location')) {
        let sameOrigin = false;
        try {
          const requestURL = new URL(stream.url);
          sameOrigin = new URL(headers.get('location')!, requestURL).origin === requestURL.origin;
        } catch {}
        if (!sameOrigin) {
          this.send(this.host!, { type: 'cancel', id });
          this.finish(id, 'cross_origin_redirect');
          return;
        }
      }
      if (stream.kind === 'ws') {
        stream.resolve(new Response(null, { status: Number(frame.status), headers }));
        this.finish(id);
        return;
      }
      stream.phase = 'open';
      const body = new ReadableStream<Uint8Array>({
        start: controller => { stream.controller = controller; },
        pull: () => {
          if (stream.queued && this.host) {
            this.buffered -= stream.queued; stream.queued = 0;
            this.send(this.host, { type: 'ack', id });
          }
        },
        cancel: () => { if (this.host) this.send(this.host, { type: 'cancel', id }); this.finish(id); },
      }, { highWaterMark: 0 });
      const bodyless = [204, 205, 304].includes(Number(frame.status));
      stream.resolve(new Response(bodyless ? null : body, { status: Number(frame.status), headers }));
    } else if (frame.type === 'response_chunk' && stream.kind === 'http' && stream.phase === 'open' && !stream.responseEnded) {
      if (stream.queued) throw new Error('missing_ack');
      const data = decode(frame.data);
      this.buffered += data.length;
      if (this.buffered > MAX_BUFFER) throw new Error('buffer_limit');
      stream.queued = data.length;
      stream.controller!.enqueue(data);
      if ((stream.controller!.desiredSize ?? -1) >= 0) {
        this.buffered -= stream.queued; stream.queued = 0;
        this.send(this.host!, { type: 'ack', id });
      }
    } else if (frame.type === 'response_end' && stream.kind === 'http' && stream.phase === 'open' && !stream.responseEnded && !stream.queued) {
      stream.responseEnded = true;
      stream.controller!.close();
      stream.controller = undefined;
      if (stream.requestEnded) this.finish(id);
    } else if (frame.type === 'ws_open' && stream.kind === 'ws' && stream.phase === 'opening') {
      const pair = new WebSocketPair();
      stream.socket = pair[1]; stream.socket.binaryType = 'arraybuffer'; stream.socket.accept(); stream.phase = 'open';
      const headers = new Headers(noStore);
      if (typeof frame.protocol === 'string' && frame.protocol) headers.set('sec-websocket-protocol', frame.protocol);
      const stopDeviceStream = () => {
        if (this.host && this.streams.has(id)) this.send(this.host, { type: 'cancel', id });
        this.finish(id, 'buffer_limit');
      };
      stream.socket.addEventListener('message', event => {
        if (!this.streams.has(id)) return;
        try {
          const size = typeof event.data === 'string' ? encoder.encode(event.data).length : (event.data as ArrayBuffer).byteLength;
          if (size > MAX_FRAME) { stopDeviceStream(); return; }
          const binary = typeof event.data !== 'string';
          const data = binary ? encode(new Uint8Array(event.data as ArrayBuffer)) : event.data as string;
          const bytes = encoder.encode(data).length;
          if (encoder.encode(JSON.stringify({ type: 'ws_message', id, binary, data })).length > MAX_FRAME || this.buffered + bytes > MAX_BUFFER) { stopDeviceStream(); return; }
          stream.queued += bytes; this.buffered += bytes;
          stream.wsTail = (stream.wsTail || Promise.resolve()).then(async () => {
            if (!this.streams.has(id)) return;
            stream.queued -= bytes; this.buffered -= bytes;
            await this.sendData(id, { type: 'ws_message', id, binary, data });
          }).catch(stopDeviceStream);
        } catch { stopDeviceStream(); }
      });
      stream.socket.addEventListener('close', () => { if (!this.streams.has(id)) return; this.send(this.host!, { type: 'ws_close', id }); this.finish(id); });
      stream.socket.addEventListener('error', () => { if (this.host) this.send(this.host, { type: 'cancel', id }); this.finish(id); });
      stream.resolve(new Response(null, { status: 101, webSocket: pair[0], headers }));
    } else if (frame.type === 'ws_message' && stream.kind === 'ws' && stream.phase === 'open') {
      if (typeof frame.data !== 'string' || typeof frame.binary !== 'boolean') throw new Error('invalid_message');
      stream.socket!.send(frame.binary ? decode(frame.data) : frame.data);
      this.send(this.host!, { type: 'ack', id });
    } else if (frame.type === 'ws_close' && stream.kind === 'ws' || frame.type === 'stream_error') {
      this.finish(id);
    } else throw new Error('invalid_transition');
  }

  private sendData(id: string, frame: Frame): Promise<void> {
    const stream = this.streams.get(id);
    if (!stream || !this.host || stream.pending) throw new Error('closed_stream');
    const bytes = encoder.encode(JSON.stringify(frame)).length;
    if (this.buffered + bytes > MAX_BUFFER) throw new Error('buffer_limit');
    this.buffered += bytes;
    return new Promise(resolve => { stream.pending = { bytes, resolve }; this.send(this.host!, frame); });
  }

  private async pair(request: Request): Promise<Response> {
    if (request.method !== 'POST') return result(405, 'method_not_allowed');
    if (!this.host) return result(502, 'host_offline');
    const bytes = await this.readPairBody(request);
    if (!bytes) return result(400, 'invalid_request');
    const { code, label } = bytes;
    const hash = await sha256(code);
    const device_key = hex(crypto.getRandomValues(new Uint8Array(32)));
    const keyHash = await sha256(device_key);
    return this.ctx.storage.transaction(async storage => {
      const pair = await storage.get<{ hash: string; expires: number; host_name: string }>('pair');
      if (!pair || pair.expires <= Date.now() || pair.hash !== hash) return result(401, 'invalid_code');
      await storage.delete('pair');
      const now = Date.now();
      await storage.put('device:' + keyHash, { keyHash, label, created_at: now, last_seen: now });
      return Response.json({ device_key, host_name: pair.host_name }, { headers: noStore });
    });
  }

  private async readPairBody(request: Request): Promise<{ code: string; label: string } | undefined> {
    const reader = request.body?.getReader();
    if (!reader) return;
    let text = '';
    try {
      const decoder = new TextDecoder();
      while (true) {
        const chunk = await reader.read();
        if (chunk.done) break;
        text += decoder.decode(chunk.value, { stream: true });
        if (text.length > 2048) { await reader.cancel(); return; }
      }
      const body = JSON.parse(text);
      if (typeof body.code === 'string' && /^[a-f0-9]{32}$/.test(body.code) && typeof body.label === 'string' && body.label.length > 0 && body.label.length <= 128) return body;
    } catch { return; }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const connect = /^\/hosts\/([^/]+)\/connect$/.exec(url.pathname);
    if (url.hostname === 'relay.pocketrelay.dev' && connect) {
      if (request.method !== 'GET' || request.headers.get('upgrade')?.toLowerCase() !== 'websocket') return result(426, 'websocket_required');
      return this.connectHost(connect[1]!);
    }
    if (url.pathname === '/_relay/pair') return this.pair(request);
    if (url.pathname.startsWith('/_relay/')) return result(404, 'not_found');
    const key = request.headers.get('x-relay-device');
    const keyHash = await sha256(key || '');
    const accepted = await this.ctx.storage.transaction(async storage => {
      const lock = await storage.get<{ failures: number; until: number }>('lock') || { failures: 0, until: 0 };
      if (lock.until > Date.now()) return false;
      if (lock.until) { lock.failures = 0; lock.until = 0; }
      const device = key ? await storage.get<Device>('device:' + keyHash) : undefined;
      if (!device || device.last_seen <= Date.now() - 90 * 86400_000) {
        if (device) await storage.delete('device:' + keyHash);
        lock.failures++;
        if (lock.failures >= 20) lock.until = Date.now() + 60_000;
        await storage.put('lock', lock);
        return false;
      }
      device.last_seen = Date.now();
      await storage.put('device:' + keyHash, device);
      return true;
    });
    if (!accepted) return result(401, 'unauthorized');
    if (!this.host) return result(502, 'host_offline');
    if (this.streams.size >= 64) return result(503, 'stream_limit');
    const id = crypto.randomUUID();
    const websocket = request.headers.get('upgrade')?.toLowerCase() === 'websocket';
    const connectionHeaders = (request.headers.get('connection') || '').split(',').map(h => h.trim().toLowerCase());
    const headers = [...request.headers].filter(([name]) => !hop(name) && !connectionHeaders.includes(name.toLowerCase()) && !forwarding(name) && !['host', 'x-relay-device', 'content-length'].includes(name.toLowerCase()));
    const response = new Promise<Response>(resolve => {
      const timer = setTimeout(() => { if (this.host) this.send(this.host, { type: 'cancel', id }); this.finish(id, 'stream_timeout'); }, 3600_000);
      this.streams.set(id, { key: keyHash, url: request.url, kind: websocket ? 'ws' : 'http', phase: 'opening', resolve, queued: 0, requestEnded: websocket, responseEnded: false, timer });
    });
    this.send(this.host, { type: websocket ? 'ws_request' : 'request', id, method: request.method, target: url.pathname + url.search, headers });
    const cancel = () => { if (this.host && this.streams.has(id)) this.send(this.host, { type: 'cancel', id }); this.finish(id); };
    request.signal.addEventListener('abort', cancel, { once: true });
    if (!websocket) {
      const pump = async () => {
        try {
          const stream = this.streams.get(id)!;
          stream.reader = request.body?.getReader();
          if (stream.reader) while (true) {
            const chunk = await stream.reader.read();
            if (chunk.done) break;
            for (let offset = 0; offset < chunk.value.length; offset += 32768) await this.sendData(id, { type: 'request_chunk', id, data: encode(chunk.value.subarray(offset, offset + 32768)) });
          }
          if (!this.streams.has(id)) return;
          this.send(this.host!, { type: 'request_end', id }); stream.requestEnded = true;
          if (stream.responseEnded) this.finish(id);
        } catch { cancel(); }
      };
      this.ctx.waitUntil(pump());
    }
    return response;
  }
}
