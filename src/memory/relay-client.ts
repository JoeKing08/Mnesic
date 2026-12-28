/**
 * relay-client — device-side relay transport client (self-hosted-relay-v1 signed v0.3).
 * One request per connection (the protocol is stateless; mailboxes are the state).
 */
import net from 'node:net';
import tls from 'node:tls';
import fs from 'node:fs';

export interface RelayEndpoint {
  host: string;
  port: number;
  /** TLS hygiene: ca cert path for pinning the operator's cert, or 'insecure' for dev probes */
  tls_ca?: string;
  tls_insecure?: boolean;
}

function connect(ep: RelayEndpoint): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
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
    if (ep.tls_insecure || ep.tls_ca) {
      sock = tls.connect({
        host: ep.host, port: ep.port,
        ca: caBuf ? [caBuf] : undefined,
        rejectUnauthorized: !ep.tls_insecure,
      }, onConnect) as unknown as net.Socket;
    } else {
      sock = net.createConnection({ host: ep.host, port: ep.port }, onConnect);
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

export async function relayPut(ep: RelayEndpoint, token: string, asDevice: string, targetDevice: string, filename: string, payload: Buffer, channel: 'ack' | 'data' = 'data'): Promise<{ ok: boolean; quota_full?: boolean; error?: string }> {
  // channel is EXPLICIT protocol state (xiaoc kill(2) fix) — never path-sniffed:
  // ctl/ack artifacts ride inside wire-batch frames, invisible in filenames
  const r = await rpc(ep, { op: 'put', token, as_device: asDevice, target_device: targetDevice, filename, size: payload.length, channel }, payload);
  return { ok: r.header.ok === true, quota_full: r.header.quota_full === true, error: typeof r.header.error === 'string' ? r.header.error : undefined };
}

export async function relayList(ep: RelayEndpoint, token: string, device: string): Promise<Array<{ filename: string; size: number; at: string }>> {
  const r = await rpc(ep, { op: 'list', token, device });
  if (!r.header.ok) throw new Error(`relay list refused: ${String(r.header.error ?? '?')}`);
  return (r.header.files as Array<{ filename: string; size: number; at: string }>) ?? [];
}

export async function relayGet(ep: RelayEndpoint, token: string, device: string, filename: string): Promise<Buffer | null> {
  const r = await rpc(ep, { op: 'get', token, device, filename });
  if (!r.header.ok) return null;
  return r.payload;
}

export async function relayAck(ep: RelayEndpoint, token: string, device: string, filename: string): Promise<void> {
  await rpc(ep, { op: 'ack', token, device, filename });
}
