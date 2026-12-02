import { env, exports } from 'cloudflare:workers';
import { reset, runInDurableObject, evictDurableObject } from 'cloudflare:test';
import { afterEach, expect, it, vi } from 'vitest';
import { sha256 } from '../src/contract';
import type { TunnelEnv } from '../src/tunnel';

declare global { namespace Cloudflare { interface Env extends TunnelEnv {} } }
const sockets: WebSocket[] = [];
const hex = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const keypair = () => crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']) as Promise<CryptoKeyPair>;
type Frame = Record<string, any>;
function inbox(socket: WebSocket) {
  const queued: Frame[] = [];
  const waiting: ((frame: Frame) => void)[] = [];
  socket.addEventListener('message', event => {
    const frame = JSON.parse(event.data as string);
    const resolve = waiting.shift();
    if (resolve) resolve(frame); else queued.push(frame);
  });
  return () => queued.length ? Promise.resolve(queued.shift()!) : new Promise<Frame>(resolve => waiting.push(resolve));
}
const send = (socket: WebSocket, frame: Frame) => socket.send(JSON.stringify(frame));
const deviceRequest = (host: string, key?: string, path = '/api/sessions', init: RequestInit = {}) => exports.default.fetch(new Request(`https://${host}.pocketrelay.dev${path}`, { ...init, headers: { ...(key ? { 'x-relay-device': key } : {}), ...init.headers } }));
async function candidate(host = 'host-alpha') {
  const response = await exports.default.fetch(new Request(`https://relay.pocketrelay.dev/hosts/${host}/connect`, { headers: { upgrade: 'websocket' } }));
  expect(response.status).toBe(101);
  const socket = response.webSocket!;
  const next = inbox(socket);
  socket.accept(); sockets.push(socket);
  const challenge = await next();
  return { socket, next, challenge };
}
async function signature(host: string, keys: CryptoKeyPair, nonce: string) {
  const prefix = new TextEncoder().encode('pocketrelay-host-v1' + host);
  const data = new Uint8Array(prefix.length + 32);
  data.set(prefix); data.set(Uint8Array.from(nonce.match(/../g)!, b => parseInt(b, 16)), prefix.length);
  return { type: 'authenticate', public_key: hex(new Uint8Array(await crypto.subtle.exportKey('raw', keys.publicKey) as ArrayBuffer)), signature: hex(new Uint8Array(await crypto.subtle.sign('Ed25519', keys.privateKey, data))) };
}
async function host(hostId = 'host-alpha', keys?: CryptoKeyPair) {
  keys ||= await keypair();
  const connection = await candidate(hostId);
  const auth = await signature(hostId, keys, connection.challenge.nonce);
  send(connection.socket, auth);
  expect((await connection.next()).type).toBe('ready');
  return { ...connection, keys, auth, hostId };
}
async function paired(connection: Awaited<ReturnType<typeof host>>, code = 'ab'.repeat(16)) {
  send(connection.socket, { type: 'pair_register', id: 'pair-control', code_hash: await sha256(code), host_name: 'Test Hermes' });
  expect((await connection.next()).ok).toBe(true);
  const response = await deviceRequest(connection.hostId, undefined, '/_relay/pair', { method: 'POST', body: JSON.stringify({ code, label: 'Phone' }) });
  expect(response.status).toBe(200);
  return (await response.json() as { device_key: string }).device_key;
}
const closed = (socket: WebSocket) => new Promise<number>(resolve => socket.addEventListener('close', event => { try { socket.close(); } catch {} resolve(event.code); }, { once: true }));
const stub = (hostId = 'host-alpha') => env.HOSTS.get(env.HOSTS.idFromName(hostId));
async function barrier(hostId = 'host-alpha') { await runInDurableObject(stub(hostId), async () => {}); }
afterEach(async () => { for (const socket of sockets.splice(0)) { try { socket.close(); } catch {} } vi.restoreAllMocks(); await reset(); });

it('1: isolates host device keys, validates hostname and forwarding, and enforces lockout and idle expiry', async () => {
  const a = await host(); const b = await host('host-beta');
  const keyA = await paired(a); const keyB = await paired(b);
  const received: unknown[] = [];
  b.socket.addEventListener('message', event => received.push(event.data));
  expect((await deviceRequest('host-alpha', keyB)).status).toBe(401);
  expect(received).toEqual([]);
  const forwardedHeaders = { 'x-forwarded-for': '192.0.2.1', 'x-forwarded-proto': 'https', 'x-forwarded-host': 'evil', forwarded: 'host=evil', 'x-real-ip': '192.0.2.1' };
  const forwardedRequest = deviceRequest('host-alpha', keyA, '/api', { headers: forwardedHeaders });
  const forwarded = await a.next();
  expect(forwarded.type).toBe('request');
  expect(forwarded.headers.some(([name]: [string, string]) => name in forwardedHeaders)).toBe(false);
  expect((await a.next()).type).toBe('request_end');
  send(a.socket, { type: 'response', id: forwarded.id, status: 204, headers: [] });
  send(a.socket, { type: 'response_end', id: forwarded.id });
  expect((await forwardedRequest).status).toBe(204);
  for (const label of ['www', 'api', 'push', 'dashboard', 'nested.host']) expect((await deviceRequest(label, keyA)).status).toBe(400);
  expect((await deviceRequest('host-alpha', keyA, '//evil')).status).toBe(400);
  for (let i = 1; i < 20; i++) expect((await deviceRequest('host-alpha', 'wrong')).status).toBe(401);
  expect((await deviceRequest('host-alpha', keyA)).status).toBe(401);
  await runInDurableObject(stub(), async (_instance, state) => { await state.storage.put('lock', { failures: 0, until: 0 }); const name = 'device:' + await sha256(keyA); const record = await state.storage.get<any>(name); await state.storage.put(name, { ...record, last_seen: Date.now() - 91 * 86400_000 }); });
  expect((await deviceRequest('host-alpha', keyA)).status).toBe(401);
  const aasa = await exports.default.fetch(new Request('https://pocketrelay.dev/.well-known/apple-app-site-association'));
  expect(await aasa.json()).toMatchObject({ applinks: { details: [{ appID: '3ZD88GJ8SJ.com.yashiel.pocketrelay', paths: ['/pair*'] }] } });
});

it('2: binds the public key, rejects wrong keys and replay without displacement, and reconnects after eviction', async () => {
  const real = await host(); const device = await paired(real);
  const wrong = await candidate(); const wrongClosed = closed(wrong.socket);
  send(wrong.socket, await signature(real.hostId, await keypair(), wrong.challenge.nonce));
  expect(await wrongClosed).toBe(1008);
  const replay = await candidate(); const replayClosed = closed(replay.socket);
  send(replay.socket, real.auth);
  expect(await replayClosed).toBe(1008);
  const pending = deviceRequest(real.hostId, device);
  const request = await real.next(); expect(request.type).toBe('request');
  expect(request.headers.flat().join(',')).not.toContain(device);
  expect((await real.next()).type).toBe('request_end');
  send(real.socket, { type: 'response', id: request.id, status: 204, headers: [] });
  send(real.socket, { type: 'response_end', id: request.id });
  expect((await pending).status).toBe(204);
  const privateHex = hex(new Uint8Array(await crypto.subtle.exportKey('pkcs8', real.keys.privateKey) as ArrayBuffer));
  expect(JSON.stringify(real.auth)).not.toContain(privateHex);
  real.socket.close(); await barrier();
  await evictDurableObject(stub());
  const fresh = await host(real.hostId, real.keys);
  expect(fresh.challenge.nonce).not.toBe(real.challenge.nonce);
  const expired = await candidate(); const expiredClosed = closed(expired.socket);
  vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 31_000);
  send(expired.socket, await signature(real.hostId, real.keys, expired.challenge.nonce));
  expect(await expiredClosed).toBe(1008);
});

it('3: consumes a code atomically, binds it to its host, and expires it at ten minutes', async () => {
  const a = await host(); await host('host-beta');
  const code = 'cd'.repeat(16);
  send(a.socket, { type: 'pair_register', id: 'one', code_hash: await sha256(code), host_name: 'Test Hermes' });
  await a.next();
  const redeem = (name = a.hostId) => deviceRequest(name, undefined, '/_relay/pair', { method: 'POST', body: JSON.stringify({ code, label: 'Phone' }) });
  expect((await redeem('host-beta')).status).toBe(401);
  const responses = await Promise.all([redeem(), redeem()]);
  expect(responses.map(r => r.status).sort()).toEqual([200, 401]);
  send(a.socket, { type: 'pair_register', id: 'two', code_hash: await sha256(code), host_name: 'Test Hermes' }); await a.next();
  vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 601_000);
  expect((await redeem()).status).toBe(401);
});

it.each(['foreign', 'duplicate', 'oversize', 'after-end'])('5: closes the host socket on %s stream frames', async kind => {
  const a = await host(); const key = await paired(a);
  const responsePromise = deviceRequest(a.hostId, key);
  const readResult = responsePromise.then(async response => {
    if (response.status !== 200) return 'not_started';
    try { await response.text(); return 'complete'; } catch { return 'truncated'; }
  });
  const request = await a.next(); await a.next();
  const disconnected = closed(a.socket);
  if (kind === 'after-end') await runInDurableObject(stub(), async instance => {
    (instance as any).streams.get(request.id).requestEnded = false;
  });
  if (kind === 'foreign') send(a.socket, { type: 'unknown', id: 'another-stream' });
  else if (kind === 'oversize') a.socket.send(' '.repeat(1024 * 1024 + 1));
  else {
    send(a.socket, { type: 'response', id: request.id, status: 200, headers: [] });
    if (kind === 'duplicate') send(a.socket, { type: 'response', id: request.id, status: 200, headers: [] });
    else { send(a.socket, { type: 'response_end', id: request.id }); send(a.socket, { type: 'response_chunk', id: request.id, data: btoa('leak') }); }
  }
  expect(await disconnected).toBe(1008);
  const response = await responsePromise;
  if (kind === 'duplicate') expect(await readResult).toBe('truncated');
  else await readResult;
  if (response.status !== 200) expect(response.status).toBe(502);
});

it('ignores late data for finished streams while another stream completes', async () => {
  const a = await host(); const key = await paired(a);
  const finished = deviceRequest(a.hostId, key);
  const first = await a.next(); await a.next();
  send(a.socket, { type: 'response', id: first.id, status: 204, headers: [] });
  send(a.socket, { type: 'response_end', id: first.id });
  expect((await finished).status).toBe(204);
  const pending = deviceRequest(a.hostId, key);
  const live = await a.next(); await a.next();
  for (const type of ['response_chunk', 'ack', 'ws_message', 'stream_error', 'response_end', 'ws_close']) {
    send(a.socket, { type, id: first.id, data: btoa('late'), binary: false });
  }
  send(a.socket, { type: 'response', id: live.id, status: 204, headers: [] });
  send(a.socket, { type: 'response_end', id: live.id });
  expect((await pending).status).toBe(204);
  send(a.socket, { type: 'devices_list', id: 'still_connected' });
  expect(await a.next()).toMatchObject({ type: 'control_result', id: 'still_connected' });
  expect(a.socket.readyState).toBe(WebSocket.OPEN);
  const later = deviceRequest(a.hostId, key);
  const laterRequest = await a.next(); await a.next();
  send(a.socket, { type: 'response', id: laterRequest.id, status: 204, headers: [] });
  send(a.socket, { type: 'response_end', id: laterRequest.id });
  expect((await later).status).toBe(204);
  const disconnected = closed(a.socket);
  send(a.socket, { type: 'unknown', id: first.id });
  expect(await disconnected).toBe(1008);
});

it('6: revoking a device closes its SSE stream and denies the next request', async () => {
  const a = await host(); const key = await paired(a);
  const pending = deviceRequest(a.hostId, key);
  const request = await a.next(); await a.next();
  send(a.socket, { type: 'response', id: request.id, status: 200, headers: [['content-type', 'text/event-stream']] });
  const reader = (await pending).body!.getReader();
  const reading = reader.read().then(() => 'unexpected_completion', () => 'closed');
  send(a.socket, { type: 'device_revoke', id: 'revoke', keyHash: await sha256(key) });
  expect((await a.next()).type).toBe('cancel'); expect((await a.next()).ok).toBe(true);
  expect(await reading).toBe('closed');
  expect((await deviceRequest(a.hostId, key)).status).toBe(401);
});

it('7: removes Domain from every Set-Cookie and forces no-store', async () => {
  const a = await host(); const key = await paired(a);
  const pending = deviceRequest(a.hostId, key);
  const request = await a.next(); await a.next();
  send(a.socket, { type: 'response', id: request.id, status: 200, headers: [['Set-Cookie', 'session=a; Domain=pocketrelay.dev; HttpOnly'], ['Set-Cookie', 'other=b; DOMAIN=.pocketrelay.dev; Secure'], ['cache-control', 'public']] });
  send(a.socket, { type: 'response_end', id: request.id });
  const response = await pending;
  expect(response.headers.getSetCookie()).toEqual(['session=a; HttpOnly', 'other=b; Secure']);
  expect(response.headers.get('cache-control')).toBe('no-store');
  expect(await response.text()).toBe('');
});

it.each([
  ['https://evil.example/x', 502],
  ['//evil.example/x', 502],
  ['https://other.pocketrelay.dev/x', 502],
  ['https://[', 502],
  ['/login', 302],
  ['https://host-alpha.pocketrelay.dev/login', 302],
])('checks the origin of redirect Location %s', async (location, status) => {
  const a = await host(); const key = await paired(a);
  const pending = deviceRequest(a.hostId, key, '/api/events?stream=1', { redirect: 'manual' });
  const request = await a.next(); await a.next();
  send(a.socket, { type: 'response', id: request.id, status: 302, headers: [['location', location]] });
  const response = await pending;
  expect(response.status).toBe(status);
  expect(response.headers.get('cache-control')).toBe('no-store');
  if (status === 502) {
    expect(await response.json()).toEqual({ result: 'cross_origin_redirect' });
    expect(response.headers.has('location')).toBe(false);
    expect(await a.next()).toMatchObject({ type: 'cancel', id: request.id });
  } else {
    expect(response.headers.get('location')).toBe(location);
    send(a.socket, { type: 'response_end', id: request.id });
    expect(await response.text()).toBe('');
  }
  send(a.socket, { type: 'devices_list', id: 'redirect_checked' });
  expect(await a.next()).toMatchObject({ type: 'control_result', id: 'redirect_checked' });
});

it('streams SSE chunks incrementally before response end through the relay', async () => {
  const a = await host(); const key = await paired(a);
  const pending = deviceRequest(a.hostId, key);
  const request = await a.next(); await a.next();
  send(a.socket, { type: 'response', id: request.id, status: 200, headers: [['content-type', 'text/event-stream']] });
  const reader = (await pending).body!.getReader();
  const first = reader.read();
  send(a.socket, { type: 'response_chunk', id: request.id, data: btoa('data: first\n\n') });
  expect(new TextDecoder().decode((await first).value)).toBe('data: first\n\n');
  expect((await a.next()).type).toBe('ack');
  const second = reader.read();
  send(a.socket, { type: 'response_chunk', id: request.id, data: btoa('data: second\n\n') });
  expect(new TextDecoder().decode((await second).value)).toBe('data: second\n\n');
  expect((await a.next()).type).toBe('ack');
  send(a.socket, { type: 'response_end', id: request.id });
  expect((await reader.read()).done).toBe(true);
});

it('bridges bidirectional WebSocket text and binary messages through a mock host', async () => {
  const a = await host(); const key = await paired(a);
  const pending = deviceRequest(a.hostId, key, '/api/ws', { headers: { upgrade: 'websocket' } });
  const request = await a.next(); expect(request.type).toBe('ws_request');
  send(a.socket, { type: 'ws_open', id: request.id });
  const socket = (await pending).webSocket!;
  const messages: unknown[] = [];
  const textMessage = new Promise<void>(resolve => socket.addEventListener('message', event => { messages.push(event.data); resolve(); }, { once: true }));
  socket.binaryType = 'arraybuffer'; socket.accept(); sockets.push(socket);
  socket.send('to Hermes');
  const forwarded = await a.next(); expect(forwarded).toMatchObject({ type: 'ws_message', id: request.id, data: 'to Hermes', binary: false });
  send(a.socket, { type: 'ack', id: request.id });
  send(a.socket, { type: 'ws_message', id: request.id, data: 'from Hermes', binary: false });
  await textMessage; expect(messages).toEqual(['from Hermes']);
  expect((await a.next()).type).toBe('ack');
  const binaryMessage = new Promise<ArrayBuffer>(resolve => socket.addEventListener('message', event => resolve(event.data as ArrayBuffer), { once: true }));
  send(a.socket, { type: 'ws_message', id: request.id, data: btoa('binary'), binary: true });
  expect(new TextDecoder().decode(await binaryMessage)).toBe('binary');
  expect((await a.next()).type).toBe('ack');
  socket.close();
  expect((await a.next()).type).toBe('ws_close');
});


it('round-trips 200 KB binary device messages and isolates oversize messages from the live host', async () => {
  const a = await host(); const key = await paired(a);
  const pending = deviceRequest(a.hostId, key, '/api/ws', { headers: { upgrade: 'websocket' } });
  const request = await a.next();
  send(a.socket, { type: 'ws_open', id: request.id });
  const socket = (await pending).webSocket!;
  socket.binaryType = 'arraybuffer'; socket.accept(); sockets.push(socket);
  const payload = Uint8Array.from({ length: 200 * 1024 }, (_, index) => index % 256);
  const incoming = new Promise<ArrayBuffer>(resolve => socket.addEventListener('message', event => resolve(event.data as ArrayBuffer), { once: true }));
  socket.send(payload);
  const forwarded = await a.next();
  expect(forwarded.type).toBe('ws_message');
  expect(forwarded.binary).toBe(true);
  expect(Uint8Array.from(atob(forwarded.data), value => value.charCodeAt(0))).toEqual(payload);
  send(a.socket, { type: 'ack', id: request.id });
  send(a.socket, forwarded);
  expect(new Uint8Array(await incoming)).toEqual(payload);
  expect((await a.next()).type).toBe('ack');
  const deviceClosed = closed(socket);
  socket.send(new Uint8Array(1024 * 1024 + 1));
  expect((await a.next()).type).toBe('cancel');
  await deviceClosed;
  send(a.socket, { type: 'devices_list', id: 'still_connected' });
  expect(await a.next()).toMatchObject({ type: 'control_result', id: 'still_connected' });
});
