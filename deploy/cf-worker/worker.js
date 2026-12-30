/**
 * Mnesic Reverse MCP Tunnel + Blind Encrypted Mailbox for Cloudflare Workers Free.
 *
 * Wire-compatible with `src/memory/relay-tunnel.ts` (`RelayTunnelClient`):
 * - Uses SQLite-backed Durable Objects + WebSocket Hibernation API (available on
 *   Cloudflare Workers Free without R2 or a credit card; idle WebSockets incur 0 GB-s).
 * - Relay remains a zero-decryption dumb pipe: it holds no cluster encryption keys and
 *   cannot forge owner/device memory signatures.
 */

import { DurableObject } from 'cloudflare:workers';

const MCP_HTTP_BODY_CAP = 4 * 1024 * 1024; // 4 MiB
const MAX_WS_FRAME_BYTES = MCP_HTTP_BODY_CAP + 65536;
const DEFAULT_MAX_INFLIGHT = 8;
const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
const UNAUTH_TIMEOUT_MS = 10_000;
const MAX_UNAUTH_SOCKETS = 32;
const MAILBOX_QUOTA_BYTES = 64 * 1024 * 1024;
const MAILBOX_MAX_OBJECT_BYTES = 4 * 1024 * 1024; // Stay safely under SQLite DO 8 MiB BLOB limit & 128 MiB Worker RAM
const MAILBOX_ACK_CAP_BYTES = 1 * 1024 * 1024;
const MAILBOX_TTL_MS = 7 * 24 * 3600 * 1000;

const SAFE_RESPONSE_HEADERS = new Set([
  'content-type',
  'mcp-session-id',
  'cache-control',
  'retry-after',
  'www-authenticate',
]);

function parseJsonMap(raw) {
  const out = Object.create(null);
  if (!raw || typeof raw !== 'string') return out;
  try {
    const obj = JSON.parse(raw);
    if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
      for (const [k, v] of Object.entries(obj)) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
        if (typeof v === 'string') out[k] = v;
      }
    }
  } catch {
    // malformed config JSON fails closed to empty map
  }
  return out;
}

function positiveIntOr(raw, fallback, min, max) {
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < min || n > max) return fallback;
  return n;
}

async function readBodyBounded(request, maxBytes) {
  const clHeader = request.headers.get('content-length');
  if (clHeader !== null) {
    const cl = Number(clHeader);
    if (Number.isFinite(cl) && cl > maxBytes) {
      return { ok: false, tooLarge: true };
    }
  }
  if (!request.body) {
    return { ok: true, bytes: new Uint8Array(0) };
  }
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, tooLarge: true };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return { ok: true, bytes: merged };
}

function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length === 0) return false;
  const enc = new TextEncoder();
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  if (ba.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ba.length; i += 1) {
    diff |= ba[i] ^ bb[i];
  }
  return diff === 0;
}

function randomHex(bytes) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

async function verifyEd25519Challenge(pubSpkiB64, sigB64, deviceId, connEpoch, nonce) {
  try {
    const key = await crypto.subtle.importKey(
      'spki',
      base64ToBytes(pubSpkiB64),
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
    const payload = new TextEncoder().encode(`mns-tunnel-auth:${deviceId}:${connEpoch}:${nonce}`);
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, base64ToBytes(sigB64), payload);
  } catch {
    return false;
  }
}

function sanitizeResponseHeaders(raw) {
  const out = {};
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    for (const [k, v] of Object.entries(raw)) {
      const lower = k.toLowerCase();
      if (!SAFE_RESPONSE_HEADERS.has(lower)) continue;
      const cleanVal = String(v).replace(/[\r\n\u0000-\u001f\u007f]+/g, ' ').trim();
      if (cleanVal.length > 0 && cleanVal.length <= 1024) {
        out[lower] = cleanVal;
      }
    }
  }
  if (!out['content-type']) out['content-type'] = 'application/json';
  return out;
}

function jsonResponse(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json', ...extraHeaders },
  });
}

function safeMailboxFilename(name) {
  if (typeof name !== 'string' || name.length === 0 || name.length > 512) return false;
  if (/[\u0000-\u001f\u007f]/.test(name)) return false;
  if (name.includes('..') || name.startsWith('/') || name.endsWith('/') || name.includes('//')) return false;
  if (/^[a-zA-Z]:/.test(name) || name.includes('\\')) return false;
  return true;
}

export class MnesicRelayHub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.inflight = new Map();
    if (typeof WebSocketRequestResponsePair === 'function' && typeof this.ctx.setWebSocketAutoResponse === 'function') {
      this.ctx.setWebSocketAutoResponse(
        new WebSocketRequestResponsePair('{"type":"tunnel:ping"}', '{"type":"tunnel:pong"}'),
      );
    }
    this.ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS mailbox (
          device TEXT NOT NULL,
          filename TEXT NOT NULL,
          channel TEXT NOT NULL,
          size INTEGER NOT NULL,
          created_at INTEGER NOT NULL,
          payload BLOB NOT NULL,
          PRIMARY KEY (device, filename)
        )
      `);
    });
  }

  getConfig() {
    return {
      devices: parseJsonMap(this.env.MNS_DEVICES_JSON),
      tunnelRoutes: parseJsonMap(this.env.MNS_TUNNEL_ROUTES_JSON),
      devicePubkeys: parseJsonMap(this.env.MNS_DEVICE_PUBKEYS_JSON),
      maxInflight: positiveIntOr(this.env.MNS_MAX_INFLIGHT, DEFAULT_MAX_INFLIGHT, 1, 128),
      requestTimeoutMs: positiveIntOr(this.env.MNS_REQUEST_TIMEOUT_MS, DEFAULT_REQUEST_TIMEOUT_MS, 1000, 120_000),
    };
  }

  findActiveSocket(deviceId) {
    let best = null;
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment();
      if (!att || att.deviceId !== deviceId || att.state === 'UNAUTH' || att.state === 'CLOSED') {
        continue;
      }
      if (!best || att.connEpoch > best.att.connEpoch) {
        best = { ws, att };
      }
    }
    return best;
  }

  failInflightForDevice(deviceId, status, errorCode) {
    for (const [reqId, pending] of this.inflight) {
      if (pending.deviceId !== deviceId) continue;
      clearTimeout(pending.timer);
      this.inflight.delete(reqId);
      pending.resolve(jsonResponse({ error: errorCode }, status));
    }
  }

  async alarm() {
    const cutoff = Date.now() - MAILBOX_TTL_MS;
    this.ctx.storage.sql.exec('DELETE FROM mailbox WHERE created_at < ?', cutoff);
    const rem = this.ctx.storage.sql.exec('SELECT COUNT(*) AS cnt FROM mailbox').one();
    if (Number(rem.cnt) > 0) {
      await this.ctx.storage.setAlarm(Date.now() + 3600_000);
    }
  }

  async fetch(request) {
    const url = new URL(request.url);
    const cfg = this.getConfig();

    if (request.method === 'GET' && url.pathname === '/healthz') {
      return jsonResponse({ ok: true, service: 'mns-relay-cf-worker' });
    }

    // 1. Outbound node WebSocket tunnel handshake (/tunnel/connect)
    if (url.pathname === '/tunnel/connect') {
      if (request.method !== 'GET') {
        return jsonResponse({ error: 'method_not_allowed' }, 405);
      }
      if ((request.headers.get('upgrade') || '').toLowerCase() !== 'websocket') {
        return jsonResponse({ error: 'websocket_required' }, 426);
      }
      const now = Date.now();
      let liveUnauth = 0;
      for (const existingWs of this.ctx.getWebSockets()) {
        const existingAtt = existingWs.deserializeAttachment();
        if (existingAtt && existingAtt.state === 'UNAUTH') {
          if (typeof existingAtt.createdAt === 'number' && now - existingAtt.createdAt > UNAUTH_TIMEOUT_MS) {
            existingWs.serializeAttachment({ ...existingAtt, state: 'CLOSED' });
            try { existingWs.close(4001, 'auth_timeout'); } catch { /* ignore */ }
          } else {
            liveUnauth += 1;
          }
        }
      }
      if (liveUnauth >= MAX_UNAUTH_SOCKETS) {
        return jsonResponse({ error: 'too_many_unauthenticated_connections' }, 429, { 'retry-after': '5' });
      }
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      const nonce = randomHex(32);
      this.ctx.acceptWebSocket(server);
      server.serializeAttachment({ nonce, deviceId: null, connEpoch: 0, state: 'UNAUTH', createdAt: now });
      server.send(JSON.stringify({ type: 'tunnel:challenge', nonce }));
      return new Response(null, { status: 101, webSocket: client });
    }

    // 2. External AI host Reverse MCP endpoint (/mcp/<route_id>[/<label>/<cap_token>])
    const mcpMatch = url.pathname.match(/^\/mcp\/([A-Za-z0-9_-]{16,})(\/[a-z0-9][a-z0-9-]*\/[A-Za-z0-9_-]{20,})?$/);
    if (request.method === 'POST' && mcpMatch) {
      const routeId = mcpMatch[1];
      const capSuffix = mcpMatch[2] || '';
      let targetDevice = null;
      for (const [configuredRoute, devId] of Object.entries(cfg.tunnelRoutes)) {
        if (constantTimeEqual(configuredRoute, routeId)) {
          targetDevice = devId;
          break;
        }
      }
      if (!targetDevice) return jsonResponse({ error: 'not-found' }, 404);

      const active = this.findActiveSocket(targetDevice);
      if (!active) return jsonResponse({ error: 'node_offline' }, 503);
      if (active.att.state !== 'READY') {
        return jsonResponse({ error: 'node_syncing' }, 503, { 'retry-after': '2' });
      }
      let inflightCount = 0;
      for (const p of this.inflight.values()) {
        if (p.deviceId === targetDevice) inflightCount += 1;
      }
      if (inflightCount >= cfg.maxInflight) {
        return jsonResponse({ error: 'node_busy' }, 503, { 'retry-after': '1' });
      }

      const readRes = await readBodyBounded(request, MCP_HTTP_BODY_CAP);
      if (!readRes.ok) {
        return jsonResponse({ error: 'payload_too_large' }, 413);
      }
      const bodyText = new TextDecoder().decode(readRes.bytes);
      const requestId = `req_${randomHex(12)}`;

      return await new Promise((resolve) => {
        const timer = setTimeout(() => {
          this.inflight.delete(requestId);
          resolve(jsonResponse({ error: 'node_timeout' }, 504));
        }, cfg.requestTimeoutMs);
        this.inflight.set(requestId, { deviceId: targetDevice, timer, resolve });
        try {
          const auth = request.headers.get('authorization');
          const sessionId = request.headers.get('mcp-session-id');
          active.ws.send(JSON.stringify({
            type: 'mcp:request',
            request_id: requestId,
            method: 'POST',
            url: capSuffix ? `/mcp${capSuffix}` : '/mcp',
            ...(auth ? { authorization: auth } : {}),
            ...(sessionId ? { mcp_session_id: sessionId } : {}),
            body: bodyText,
          }));
        } catch {
          clearTimeout(timer);
          this.inflight.delete(requestId);
          resolve(jsonResponse({ error: 'tunnel_send_failed' }, 502));
        }
      });
    }

    // 3. Blind encrypted mailbox endpoints (/mailbox/<device>[/<filename>])
    if (url.pathname.startsWith('/mailbox/')) {
      return await this.handleMailbox(request, url, cfg);
    }

    return jsonResponse({ error: 'not-found' }, 404);
  }

  async handleMailbox(request, url, cfg) {
    const authHeader = request.headers.get('authorization') || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    let asDevice = null;
    for (const [dev, tok] of Object.entries(cfg.devices)) {
      if (constantTimeEqual(tok, token)) {
        asDevice = dev;
        break;
      }
    }
    if (!asDevice) return jsonResponse({ error: 'unauthorized' }, 401);

    const rest = url.pathname.slice('/mailbox/'.length);
    const slash = rest.indexOf('/');
    let targetDevice;
    let filename;
    try {
      targetDevice = decodeURIComponent(slash === -1 ? rest : rest.slice(0, slash));
      filename = slash === -1 ? '' : decodeURIComponent(rest.slice(slash + 1));
    } catch {
      return jsonResponse({ error: 'invalid_path' }, 400);
    }

    if (!targetDevice || !Object.hasOwn(cfg.devices, targetDevice)) {
      return jsonResponse({ error: 'unknown_device' }, 404);
    }

    const cutoff = Date.now() - MAILBOX_TTL_MS;

    if (request.method === 'GET' && !filename) {
      if (asDevice !== targetDevice) return jsonResponse({ error: 'forbidden' }, 403);
      const rows = this.ctx.storage.sql
        .exec(
          'SELECT filename, size, created_at FROM mailbox WHERE device = ? AND created_at >= ? ORDER BY created_at ASC',
          targetDevice,
          cutoff,
        )
        .toArray();
      return jsonResponse({
        ok: true,
        files: rows.map((r) => ({ filename: r.filename, size: r.size, at: r.created_at })),
      });
    }

    if (!safeMailboxFilename(filename)) {
      return jsonResponse({ error: 'invalid_filename' }, 400);
    }

    if (request.method === 'PUT') {
      if (!filename.startsWith(`${asDevice}/`) || filename.length <= asDevice.length + 1) {
        return jsonResponse({ error: 'sender_prefix_mismatch' }, 403);
      }
      const channel = request.headers.get('x-mns-channel') === 'ack' ? 'ack' : 'data';
      const cap = channel === 'ack' ? MAILBOX_ACK_CAP_BYTES : MAILBOX_QUOTA_BYTES;
      const maxObjectBytes = Math.min(cap, MAILBOX_MAX_OBJECT_BYTES);
      const readRes = await readBodyBounded(request, maxObjectBytes);
      if (!readRes.ok) {
        return jsonResponse({ error: 'payload_too_large', max_bytes: maxObjectBytes }, 413);
      }
      const payload = readRes.bytes;
      const usedRow = this.ctx.storage.sql
        .exec(
          'SELECT COALESCE(SUM(size), 0) AS total FROM mailbox WHERE device = ? AND channel = ? AND filename != ? AND created_at >= ?',
          targetDevice,
          channel,
          filename,
          cutoff,
        )
        .one();
      if (Number(usedRow.total) + payload.byteLength > cap) {
        return jsonResponse({ error: 'quota_exceeded' }, 507);
      }
      this.ctx.storage.sql.exec(
        'INSERT OR REPLACE INTO mailbox (device, filename, channel, size, created_at, payload) VALUES (?, ?, ?, ?, ?, ?)',
        targetDevice,
        filename,
        channel,
        payload.byteLength,
        Date.now(),
        payload,
      );
      if ((await this.ctx.storage.getAlarm()) === null) {
        await this.ctx.storage.setAlarm(Date.now() + 3600_000);
      }
      return jsonResponse({ ok: true, size: payload.byteLength }, 201);
    }

    if (request.method === 'GET') {
      if (asDevice !== targetDevice) return jsonResponse({ error: 'forbidden' }, 403);
      const rows = this.ctx.storage.sql
        .exec(
          'SELECT payload FROM mailbox WHERE device = ? AND filename = ? AND created_at >= ?',
          targetDevice,
          filename,
          cutoff,
        )
        .toArray();
      if (rows.length === 0) return jsonResponse({ error: 'not-found' }, 404);
      return new Response(rows[0].payload, {
        status: 200,
        headers: { 'content-type': 'application/octet-stream' },
      });
    }

    if (request.method === 'DELETE') {
      if (asDevice !== targetDevice) return jsonResponse({ error: 'forbidden' }, 403);
      this.ctx.storage.sql.exec('DELETE FROM mailbox WHERE device = ? AND filename = ?', targetDevice, filename);
      return jsonResponse({ ok: true });
    }

    return jsonResponse({ error: 'method_not_allowed' }, 405);
  }

  async webSocketMessage(ws, raw) {
    const rawBytes = typeof raw === 'string'
      ? new TextEncoder().encode(raw).byteLength
      : (raw && typeof raw.byteLength === 'number' ? raw.byteLength : 0);
    if (rawBytes > MAX_WS_FRAME_BYTES) {
      ws.close(1009, 'message_too_large');
      return;
    }
    let msg;
    try {
      msg = JSON.parse(typeof raw === 'string' ? raw : new TextDecoder().decode(raw));
    } catch {
      ws.close(1003, 'invalid_json');
      return;
    }
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
      ws.close(1003, 'invalid_json');
      return;
    }

    const att = ws.deserializeAttachment() || { nonce: '', deviceId: null, connEpoch: 0, state: 'UNAUTH' };
    if (att.state === 'CLOSED') {
      return;
    }
    const cfg = this.getConfig();

    if (att.state === 'UNAUTH') {
      if (typeof att.createdAt === 'number' && Date.now() - att.createdAt > UNAUTH_TIMEOUT_MS) {
        ws.serializeAttachment({ ...att, state: 'CLOSED' });
        ws.close(4001, 'auth_timeout');
        return;
      }
      if (msg.type !== 'tunnel:auth') {
        ws.close(4002, 'auth_required');
        return;
      }
      const deviceId = typeof msg.device_id === 'string' ? msg.device_id : '';
      const token = typeof msg.token === 'string' ? msg.token : '';
      const connEpoch = typeof msg.conn_epoch === 'number' && Number.isSafeInteger(msg.conn_epoch) && msg.conn_epoch >= 1
        ? msg.conn_epoch
        : 0;
      const expectedToken = Object.hasOwn(cfg.devices, deviceId) ? cfg.devices[deviceId] : '';
      if (!deviceId || !constantTimeEqual(expectedToken, token) || connEpoch < 1) {
        ws.send(JSON.stringify({ type: 'tunnel:error', error: 'unauthorized' }));
        ws.close(4003, 'unauthorized');
        return;
      }

      const pubSpkiB64 = Object.hasOwn(cfg.devicePubkeys, deviceId) ? cfg.devicePubkeys[deviceId] : '';
      if (pubSpkiB64) {
        const sigB64 = typeof msg.signature_b64 === 'string' ? msg.signature_b64 : '';
        if (!sigB64) {
          ws.send(JSON.stringify({ type: 'tunnel:error', error: 'signature_required' }));
          ws.close(4003, 'signature_required');
          return;
        }
        const ok = await verifyEd25519Challenge(pubSpkiB64, sigB64, deviceId, connEpoch, att.nonce);
        if (!ok) {
          ws.send(JSON.stringify({ type: 'tunnel:error', error: 'invalid_signature' }));
          ws.close(4003, 'invalid_signature');
          return;
        }
      }

      // Re-check attachment after async Ed25519 verify in case this socket was closed meanwhile.
      const latestAtt = ws.deserializeAttachment();
      if (!latestAtt || latestAtt.state !== 'UNAUTH') {
        return;
      }

      // Atomic conn_epoch takeover across network switches (4G/Wi-Fi).
      const prior = this.findActiveSocket(deviceId);
      if (prior && prior.ws !== ws) {
        if (connEpoch <= prior.att.connEpoch) {
          ws.send(JSON.stringify({ type: 'tunnel:error', error: 'epoch_stale', current_epoch: prior.att.connEpoch }));
          ws.close(4009, 'epoch_stale');
          return;
        }
        prior.ws.serializeAttachment({ ...prior.att, state: 'CLOSED' });
        this.failInflightForDevice(deviceId, 503, 'node_reconnecting');
        prior.ws.close(4000, 'takeover');
      }

      ws.serializeAttachment({ nonce: att.nonce, deviceId, connEpoch, state: 'SYNCING' });
      ws.send(JSON.stringify({ type: 'tunnel:authenticated', device_id: deviceId, conn_epoch: connEpoch, state: 'SYNCING' }));
      return;
    }

    // Ignore frames from a socket that has already been superseded by a higher connEpoch.
    const current = this.findActiveSocket(att.deviceId);
    if (!current || current.ws !== ws) {
      return;
    }

    if (msg.type === 'tunnel:ping') {
      ws.send('{"type":"tunnel:pong"}');
      return;
    }

    if (msg.type === 'tunnel:ping') {
      ws.send('{"type":"tunnel:pong"}');
      return;
    }

    if (msg.type === 'tunnel:ready') {
      ws.serializeAttachment({ ...att, state: 'READY' });
      ws.send(JSON.stringify({ type: 'tunnel:state', state: 'READY' }));
      return;
    }

    if (msg.type === 'mcp:response') {
      const reqId = typeof msg.request_id === 'string' ? msg.request_id : '';
      const pending = this.inflight.get(reqId);
      if (!pending || pending.deviceId !== att.deviceId) return;
      clearTimeout(pending.timer);
      this.inflight.delete(reqId);
      const status = typeof msg.status === 'number' && Number.isInteger(msg.status) && msg.status >= 200 && msg.status <= 599
        ? msg.status
        : 502;
      const headers = sanitizeResponseHeaders(msg.headers);
      const isNullBodyStatus = status === 204 || status === 205 || status === 304;
      const body = isNullBodyStatus ? null : (typeof msg.body === 'string' ? msg.body : '');
      pending.resolve(new Response(body, { status, headers }));
    }
  }

  webSocketClose(ws) {
    const att = ws.deserializeAttachment();
    if (!att || att.state === 'CLOSED') {
      return;
    }
    ws.serializeAttachment({ ...att, state: 'CLOSED' });
    if (att.deviceId) {
      const active = this.findActiveSocket(att.deviceId);
      if (!active) {
        this.failInflightForDevice(att.deviceId, 503, 'node_offline');
      }
    }
  }

  webSocketError(ws) {
    this.webSocketClose(ws);
  }
}

export default {
  async fetch(request, env) {
    const id = env.RELAY_HUB.idFromName('default');
    return env.RELAY_HUB.get(id).fetch(request);
  },
};
