/**
 * relay-client — device-side relay transport client (self-hosted-relay-v1 signed v0.3).
 * Supports both native framed TCP/TLS (`mns-relay`) and HTTP(S) REST `/mailbox/`
 * (`deploy/cf-worker/worker.js` Cloudflare Workers Free relay).
 * One request per connection (the protocol is stateless; mailboxes are the state).
 */
import net from 'node:net';
import tls from 'node:tls';
import fs from 'node:fs';

export interface RelayEndpoint {
  /** HTTP(S) base URL for Cloudflare Workers / HTTP mailbox relay (e.g. https://mnesic-relay.example.workers.dev) */
  url?: string;
  host?: string;
  port?: number;
  /** TLS hygiene: ca cert path for pinning the operator's cert, or tls_insecure for dev probes */
  tls_ca?: string;
  tls_insecure?: boolean;
  /** Force TLS even on loopback hosts */
  tls?: boolean;
  /** Explicit opt-in for plaintext TCP/HTTP to non-loopback hosts */
  allow_insecure_plaintext?: boolean;
}

function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '127.0.0.1' || h === '::1';
}

function resolveHttpBase(ep: RelayEndpoint): string | null {
  if (!ep.url) return null;
  let u: URL;
  try {
    u = new URL(ep.url);
  } catch {
    throw new Error(`invalid relay URL '${ep.url}'`);
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    throw new Error(`relay URL must use https:// or http:// (got ${u.protocol})`);
  }
  if (u.protocol === 'http:' && !isLoopbackHost(u.hostname) && !ep.allow_insecure_plaintext) {
    throw new Error('plaintext http:// relay URL to a non-loopback host requires allow_insecure_plaintext: true');
  }
  return u.toString().replace(/\/+$/, '');
}

function encodeMailboxPath(filename: string): string {
  return filename.split('/').map((seg) => encodeURIComponent(seg)).join('/');
}

function connect(ep: RelayEndpoint): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    if (!ep.host || typeof ep.port !== 'number') {
      reject(new Error('relay TCP endpoint requires host and port'));
      return;
    }
    const host = ep.host;
    const port = ep.port;
    let caBuf: Buffer | undefined;
    if (ep.tls_ca) {
      try {
        caBuf = fs.readFileSync(ep.tls_ca);
      } catch (err) {
        reject(err);
        return;
      }
    }
    let settled = false;
    let sock: net.Socket;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { sock?.destroy(); } catch { /* already closed */ }
      reject(new Error('relay connect timeout'));
    }, 5000);
    timer.unref();
    const onConnect = (): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(sock);
    };
    const usePlaintext =
      ep.allow_insecure_plaintext === true ||
      (isLoopbackHost(host) && !ep.tls_ca && !ep.tls_insecure && ep.tls !== true);
    if (!usePlaintext) {
      sock = tls.connect({
        host,
        port,
        servername: net.isIP(host.replace(/^\[|\]$/g, '')) ? undefined : host,
        ca: caBuf ? [caBuf] : undefined,
        rejectUnauthorized: !ep.tls_insecure,
      }, onConnect) as unknown as net.Socket;
    } else {
      sock = net.createConnection({ host, port }, onConnect);
    }
    sock.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
  });
}

const MAX_RESPONSE_HEADER = 1024 * 1024;
const MAX_RESPONSE_PAYLOAD = 64 * 1024 * 1024;

/** one framed round-trip: send header+optional payload, read response header+optional payload */
async function rpc(
  ep: RelayEndpoint,
  header: Record<string, unknown>,
  payload?: Buffer,
): Promise<{ header: Record<string, unknown>; payload: Buffer }> {
  const sock = await connect(ep);
  return new Promise((resolve, reject) => {
    let settled = false;
    const h = Buffer.from(JSON.stringify(header), 'utf8');
    const len = Buffer.alloc(4);
    len.writeUInt32LE(h.length, 0);
    sock.write(Buffer.concat([len, h, payload ?? Buffer.alloc(0)]));

    let headerLen: number | null = null;
    const headerChunks: Buffer[] = [];
    let headerBuffered = 0;
    let parsedHeader: Record<string, unknown> | null = null;
    let expectedSize = 0;
    const payloadChunks: Buffer[] = [];
    let payloadBuffered = 0;

    const done = (err: Error | null, out?: { header: Record<string, unknown>; payload: Buffer }): void => {
      if (settled) return;
      settled = true;
      sock.destroy();
      if (err) reject(err); else if (out) resolve(out);
    };
    sock.on('data', (rawChunk) => {
      if (settled) return;
      const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
      if (parsedHeader === null) {
        headerChunks.push(chunk);
        headerBuffered += chunk.length;
        if (headerLen === null) {
          if (headerBuffered < 4) return;
          const prefix = headerChunks[0].length >= 4
            ? headerChunks[0]
            : Buffer.concat(headerChunks, headerBuffered);
          headerLen = prefix.readUInt32LE(0);
          if (headerLen > MAX_RESPONSE_HEADER) {
            return done(new Error('relay response header exceeds cap'));
          }
        }
        if (headerBuffered > 4 + headerLen + MAX_RESPONSE_PAYLOAD) {
          return done(new Error('relay response exceeds cap'));
        }
        if (headerBuffered < 4 + headerLen) return;
        const combined = Buffer.concat(headerChunks, headerBuffered);
        headerChunks.length = 0;
        let parsed: unknown;
        try {
          parsed = JSON.parse(combined.subarray(4, 4 + headerLen).toString('utf8'));
        } catch {
          return done(new Error('malformed relay response'));
        }
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return done(new Error('malformed relay response'));
        }
        const rh = parsed as Record<string, unknown>;
        const size = rh.ok && rh.size !== undefined ? rh.size : 0;
        if (typeof size !== 'number' || !Number.isInteger(size) || size < 0 || size > MAX_RESPONSE_PAYLOAD) {
          return done(new Error('invalid relay response payload size'));
        }
        parsedHeader = rh;
        expectedSize = size;
        const rest = combined.subarray(4 + headerLen);
        if (rest.length > 0 && expectedSize > 0) {
          const take = rest.length > expectedSize ? rest.subarray(0, expectedSize) : rest;
          payloadChunks.push(take);
          payloadBuffered += take.length;
        }
      } else if (expectedSize > 0) {
        const remaining = expectedSize - payloadBuffered;
        if (remaining > 0) {
          const take = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
          payloadChunks.push(take);
          payloadBuffered += take.length;
        }
      }
      if (parsedHeader !== null && payloadBuffered >= expectedSize) {
        const outPayload = expectedSize === 0
          ? Buffer.alloc(0)
          : (payloadChunks.length === 1 && payloadChunks[0].length === expectedSize
              ? Buffer.from(payloadChunks[0])
              : Buffer.concat(payloadChunks, expectedSize));
        done(null, { header: parsedHeader, payload: outPayload });
      }
    });
    sock.on('close', () => done(new Error('relay socket closed before response')));
    sock.on('error', () => done(new Error('relay socket error')));
    sock.on('timeout', () => done(new Error('relay response timeout')));
    sock.setTimeout(15_000);
  });
}

async function httpFetch(url: string, init: RequestInit): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);
  timer.unref();
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

export async function relayPut(ep: RelayEndpoint, token: string, asDevice: string, targetDevice: string, filename: string, payload: Buffer, channel: 'ack' | 'data' = 'data'): Promise<{ ok: boolean; quota_full?: boolean; error?: string }> {
  const base = resolveHttpBase(ep);
  if (base) {
    const res = await httpFetch(`${base}/mailbox/${encodeURIComponent(targetDevice)}/${encodeMailboxPath(filename)}`, {
      method: 'PUT',
      headers: {
        authorization: `Bearer ${token}`,
        'x-mns-channel': channel,
        'content-type': 'application/octet-stream',
      },
      body: new Uint8Array(payload),
    });
    let body: Record<string, unknown> = {};
    try { body = (await res.json()) as Record<string, unknown>; } catch { /* non-json body */ }
    if (res.status === 507 || body.quota_full === true) {
      return { ok: false, quota_full: true, error: typeof body.error === 'string' ? body.error : 'quota_full' };
    }
    return {
      ok: res.ok && body.ok !== false,
      quota_full: false,
      error: typeof body.error === 'string' ? body.error : (res.ok ? undefined : `HTTP ${res.status}`),
    };
  }
  // channel is EXPLICIT protocol state (xiaoc kill(2) fix) — never path-sniffed:
  // ctl/ack artifacts ride inside wire-batch frames, invisible in filenames
  const r = await rpc(ep, { op: 'put', token, as_device: asDevice, target_device: targetDevice, filename, size: payload.length, channel }, payload);
  return { ok: r.header.ok === true, quota_full: r.header.quota_full === true, error: typeof r.header.error === 'string' ? r.header.error : undefined };
}

export async function relayList(ep: RelayEndpoint, token: string, device: string): Promise<Array<{ filename: string; size: number; at: string }>> {
  const base = resolveHttpBase(ep);
  if (base) {
    const res = await httpFetch(`${base}/mailbox/${encodeURIComponent(device)}`, {
      method: 'GET',
      headers: { authorization: `Bearer ${token}` },
    });
    if (!res.ok) throw new Error(`relay list refused: HTTP ${res.status}`);
    const body = (await res.json()) as { files?: Array<{ filename: string; size: number; at: string }> };
    return Array.isArray(body.files) ? body.files : [];
  }
  const r = await rpc(ep, { op: 'list', token, device });
  if (!r.header.ok) throw new Error(`relay list refused: ${String(r.header.error ?? '?')}`);
  return (r.header.files as Array<{ filename: string; size: number; at: string }>) ?? [];
}

export async function relayGet(ep: RelayEndpoint, token: string, device: string, filename: string): Promise<Buffer | null> {
  const base = resolveHttpBase(ep);
  if (base) {
    const res = await httpFetch(`${base}/mailbox/${encodeURIComponent(device)}/${encodeMailboxPath(filename)}`, {
      method: 'GET',
      headers: { authorization: `Bearer ${token}` },
    });
    if (res.status === 404 || !res.ok) return null;
    const ab = await res.arrayBuffer();
    if (ab.byteLength > MAX_RESPONSE_PAYLOAD) throw new Error('relay response exceeds cap');
    return Buffer.from(ab);
  }
  const r = await rpc(ep, { op: 'get', token, device, filename });
  if (!r.header.ok) return null;
  return r.payload;
}

export async function relayAck(ep: RelayEndpoint, token: string, device: string, filename: string): Promise<void> {
  const base = resolveHttpBase(ep);
  if (base) {
    await httpFetch(`${base}/mailbox/${encodeURIComponent(device)}/${encodeMailboxPath(filename)}`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${token}` },
    });
    return;
  }
  await rpc(ep, { op: 'ack', token, device, filename });
}
