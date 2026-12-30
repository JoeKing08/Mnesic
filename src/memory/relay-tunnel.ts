/**
 * mns-relay Reverse MCP Tunnel Server & Client
 * (docs/specs/relay-reverse-mcp-and-mobile-node.md).
 *
 * Zero runtime npm dependencies: implements minimal RFC 6455 WebSocket server
 * and client framing over Node's built-in http/https modules so it runs on
 * both Node 18 (`nodejs-mobile`) and Node 22+. Preserves the relay's
 * zero-decryption dumb-pipe role and invokes `createMcpHttpDispatcher`
 * in-process on the node side.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import type net from 'node:net';
import { MCP_HTTP_BODY_CAP, type McpHttpDispatcher } from './mcp-http.js';

const WS_MAGIC = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

export interface TunnelServerConfig {
  readonly port: number;
  readonly host?: string;
  readonly tls_key?: string;
  readonly tls_cert?: string;
  readonly allow_insecure_plaintext?: boolean;
  /** device_id -> relay token */
  readonly devices: Readonly<Record<string, string>>;
  /** Optional Ed25519 SPKI base64 public keys per device_id for challenge-response auth */
  readonly device_pubkeys?: Readonly<Record<string, string>>;
  /** High-entropy 128-bit+ tunnel_route_id -> device_id */
  readonly tunnel_routes: Readonly<Record<string, string>>;
  readonly max_inflight?: number;
  readonly request_timeout_ms?: number;
  readonly max_frame_bytes?: number;
  readonly ip_rate_limit_per_min?: number;
  readonly heartbeat_interval_ms?: number;
  readonly heartbeat_timeout_ms?: number;
}

// ---------------------------------------------------------------------------
// Minimal RFC 6455 WebSocket server-side framing (zero dependencies)
// ---------------------------------------------------------------------------

function encodeWsFrame(opcode: number, payload: Buffer): Buffer {
  const len = payload.length;
  let header: Buffer;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

class WsServerSocket {
  private buf = Buffer.alloc(0);
  private fragChunks: Buffer[] = [];
  private fragBytes = 0;
  private inFragment = false;
  private closed = false;
  private readonly maxFrameBytes: number;
  private onMessageCb: ((text: string) => void) | null = null;
  private onPongCb: (() => void) | null = null;
  private onCloseCb: (() => void) | null = null;

  constructor(private readonly socket: net.Socket, maxFrameBytes: number) {
    this.maxFrameBytes = maxFrameBytes;
    socket.on('data', (chunk) => this.onData(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
    socket.on('close', () => this.handleClose());
    socket.on('error', () => this.handleClose());
  }

  onMessage(cb: (text: string) => void): void { this.onMessageCb = cb; }
  onPong(cb: () => void): void { this.onPongCb = cb; }
  onClose(cb: () => void): void { this.onCloseCb = cb; }

  sendJson(obj: Record<string, unknown>): boolean {
    if (this.closed || this.socket.destroyed) return false;
    const payload = Buffer.from(JSON.stringify(obj), 'utf8');
    if (payload.length > this.maxFrameBytes) return false;
    try {
      this.socket.write(encodeWsFrame(0x1, payload));
      return true;
    } catch {
      this.close();
      return false;
    }
  }

  ping(): void {
    if (this.closed || this.socket.destroyed) return;
    try {
      this.socket.write(encodeWsFrame(0x9, Buffer.alloc(0)));
    } catch {
      this.close();
    }
  }

  close(code = 1000): void {
    if (this.closed) return;
    this.closed = true;
    this.buf = Buffer.alloc(0);
    this.fragChunks = [];
    this.fragBytes = 0;
    this.inFragment = false;
    try {
      const p = Buffer.alloc(2);
      p.writeUInt16BE(code, 0);
      this.socket.end(encodeWsFrame(0x8, p));
    } catch {
      try { this.socket.destroy(); } catch { /* already closed */ }
    }
    this.onCloseCb?.();
  }

  private handleClose(): void {
    if (this.closed) return;
    this.closed = true;
    this.buf = Buffer.alloc(0);
    this.fragChunks = [];
    this.fragBytes = 0;
    this.inFragment = false;
    this.onCloseCb?.();
  }

  private onData(chunk: Buffer): void {
    if (this.closed) return;
    // Allow coalesced multi-frame TCP bursts (up to 8x maxFrameBytes) while enforcing
    // strict per-frame maxFrameBytes inside the parser loop and on any trailing partial frame.
    const burstCap = Math.max(this.maxFrameBytes * 8, 32 * 1024 * 1024);
    if (this.buf.length + chunk.length > burstCap) {
      this.close(1009);
      return;
    }
    this.buf = Buffer.concat([this.buf, chunk]);
    while (this.buf.length >= 2) {
      const b0 = this.buf[0]!;
      const b1 = this.buf[1]!;
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      // RFC 6455 §5.1: all client-to-server frames MUST be masked.
      if (!masked) {
        this.close(1002);
        return;
      }
      let payloadLen = b1 & 0x7f;
      let offset = 2;
      if (payloadLen === 126) {
        if (this.buf.length < 4) return;
        payloadLen = this.buf.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (this.buf.length < 10) return;
        const big = this.buf.readBigUInt64BE(2);
        if (big > BigInt(this.maxFrameBytes)) {
          this.close(1009);
          return;
        }
        payloadLen = Number(big);
        offset = 10;
      }
      if (payloadLen > this.maxFrameBytes) {
        this.close(1009);
        return;
      }
      const maskLen = 4;
      if (this.buf.length < offset + maskLen + payloadLen) return;
      const maskKey = this.buf.subarray(offset, offset + 4);
      offset += maskLen;
      const payload = Buffer.from(this.buf.subarray(offset, offset + payloadLen));
      this.buf = this.buf.subarray(offset + payloadLen);

      for (let i = 0; i < payload.length; i++) {
        payload[i] = payload[i]! ^ maskKey[i & 3]!;
      }

      if (opcode === 0x8) {
        this.close(1000);
        return;
      }
      if (opcode === 0x9) {
        // Respond to client ping with pong.
        try { this.socket.write(encodeWsFrame(0xA, payload)); } catch { this.close(); }
        continue;
      }
      if (opcode === 0xA) {
        this.onPongCb?.();
        continue;
      }
      if (opcode === 0x1) {
        if (this.inFragment) {
          this.close(1002);
          return;
        }
        if (fin) {
          this.onMessageCb?.(payload.toString('utf8'));
        } else {
          this.inFragment = true;
          this.fragChunks = [payload];
          this.fragBytes = payload.length;
        }
      } else if (opcode === 0x0) {
        if (!this.inFragment) {
          this.close(1002);
          return;
        }
        this.fragBytes += payload.length;
        if (this.fragBytes > this.maxFrameBytes) {
          this.close(1009);
          return;
        }
        this.fragChunks.push(payload);
        if (fin) {
          const full = Buffer.concat(this.fragChunks);
          this.fragChunks = [];
          this.fragBytes = 0;
          this.inFragment = false;
          this.onMessageCb?.(full.toString('utf8'));
        }
      }
    }
  }
}

export function tunnelChallengePayload(deviceId: string, connEpoch: number, nonce: string): Buffer {
  return Buffer.from(`mns-tunnel-auth:${deviceId}:${connEpoch}:${nonce}`, 'utf8');
}

function timingSafeEqualStr(a: string, b: string): boolean {
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ba.length > 0 && ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

interface PendingTunnelRequest {
  readonly timer: NodeJS.Timeout;
  resolve(res: { status: number; headers: Record<string, string>; body: string }): void;
}

interface ActiveNodeConn {
  readonly deviceId: string;
  readonly connEpoch: number;
  readonly ws: WsServerSocket;
  state: 'SYNCING' | 'READY';
  lastPongAt: number;
  readonly inflight: Map<string, PendingTunnelRequest>;
}

export interface TunnelServerHandle {
  readonly server: http.Server | https.Server;
  close(): Promise<void>;
  getNodeState(deviceId: string): 'OFFLINE' | 'SYNCING' | 'READY';
}

export function startRelayTunnelServer(
  config: TunnelServerConfig,
  opts: { log?: (msg: string) => void } = {},
): TunnelServerHandle {
  const log = opts.log ?? ((m: string) => console.error(m));
  const maxInflight = config.max_inflight ?? 8;
  const requestTimeoutMs = config.request_timeout_ms ?? 30_000;
  const maxFrameBytes = config.max_frame_bytes ?? (MCP_HTTP_BODY_CAP + 65536);
  const ipRateLimitPerMin = config.ip_rate_limit_per_min ?? 120;
  const heartbeatIntervalMs = config.heartbeat_interval_ms ?? 20_000;
  const heartbeatTimeoutMs = config.heartbeat_timeout_ms ?? 45_000;

  const activeNodes = new Map<string, ActiveNodeConn>();
  const openWsSockets = new Set<WsServerSocket>();
  const ipBuckets = new Map<string, { count: number; resetAt: number }>();

  const checkIpRateLimit = (ip: string): boolean => {
    const now = Date.now();
    const cur = ipBuckets.get(ip);
    if (!cur || now >= cur.resetAt) {
      ipBuckets.set(ip, { count: 1, resetAt: now + 60_000 });
      if (ipBuckets.size > 4096) {
        for (const [k, v] of ipBuckets) if (now >= v.resetAt) ipBuckets.delete(k);
      }
      return true;
    }
    if (cur.count >= ipRateLimitPerMin) return false;
    cur.count += 1;
    return true;
  };

  const failAllInflight = (conn: ActiveNodeConn, status: number, errorCode: string): void => {
    for (const [reqId, pending] of conn.inflight) {
      clearTimeout(pending.timer);
      pending.resolve({
        status,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ error: errorCode }),
      });
      conn.inflight.delete(reqId);
    }
  };

  // Heartbeat loop: 20s ping, 45s dead-peer eviction.
  const hbTimer = setInterval(() => {
    const now = Date.now();
    for (const [devId, conn] of activeNodes) {
      if (now - conn.lastPongAt > heartbeatTimeoutMs) {
        log(`mns-relay tunnel: heartbeat timeout for ${devId} (epoch ${conn.connEpoch}) — evicting`);
        activeNodes.delete(devId);
        failAllInflight(conn, 503, 'node_offline');
        conn.ws.close(1001);
        continue;
      }
      conn.ws.ping();
    }
  }, heartbeatIntervalMs);
  hbTimer.unref();

  const onHttpRequest = (req: http.IncomingMessage, res: http.ServerResponse): void => {
    (async () => {
      const ip = String(req.socket.remoteAddress ?? 'unknown');
      if (!checkIpRateLimit(ip)) {
        res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '60' });
        res.end(JSON.stringify({ error: 'rate_limited' }));
        return;
      }
      const rawUrl = req.url ?? '/';
      // Match /mcp/<tunnel_route_id> or /mcp/<tunnel_route_id>/<label>/<cap_token>
      const m = rawUrl.match(/^\/mcp\/([A-Za-z0-9_-]{16,})(\/[a-z0-9][a-z0-9-]*\/[A-Za-z0-9_-]{20,})?$/);
      if (req.method !== 'POST' || !m) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'not-found' }));
        return;
      }
      const routeId = m[1]!;
      const capSuffix = m[2] ?? '';
      // Constant-time lookup across configured routes to avoid leaking valid route prefixes.
      let targetDevice: string | null = null;
      for (const [configuredRoute, devId] of Object.entries(config.tunnel_routes)) {
        if (timingSafeEqualStr(configuredRoute, routeId)) {
          targetDevice = devId;
          break;
        }
      }
      if (!targetDevice) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'not-found' }));
        return;
      }

      const conn = activeNodes.get(targetDevice);
      if (!conn) {
        // Never expose last_seen_at to unauthenticated callers.
        res.writeHead(503, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'node_offline' }));
        return;
      }
      if (conn.state !== 'READY') {
        res.writeHead(503, { 'content-type': 'application/json', 'retry-after': '2' });
        res.end(JSON.stringify({ error: 'node_syncing' }));
        return;
      }
      if (conn.inflight.size >= maxInflight) {
        res.writeHead(503, { 'content-type': 'application/json', 'retry-after': '1' });
        res.end(JSON.stringify({ error: 'node_busy' }));
        return;
      }

      // Read HTTP body up to MCP_HTTP_BODY_CAP.
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      for await (const c of req) {
        const buf = Buffer.isBuffer(c) ? c : Buffer.from(c);
        totalBytes += buf.length;
        if (totalBytes > MCP_HTTP_BODY_CAP) {
          res.writeHead(413, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'payload_too_large' }));
          return;
        }
        chunks.push(buf);
      }
      const bodyText = Buffer.concat(chunks).toString('utf8');
      const requestId = `req_${crypto.randomBytes(12).toString('hex')}`;

      const result = await new Promise<{ status: number; headers: Record<string, string>; body: string }>((resolve) => {
        const timer = setTimeout(() => {
          conn.inflight.delete(requestId);
          resolve({
            status: 504,
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ error: 'node_timeout' }),
          });
        }, requestTimeoutMs);
        timer.unref();
        conn.inflight.set(requestId, { timer, resolve });
        const sent = conn.ws.sendJson({
          type: 'mcp:request',
          request_id: requestId,
          method: 'POST',
          url: capSuffix ? `/mcp${capSuffix}` : '/mcp',
          ...(typeof req.headers.authorization === 'string' ? { authorization: req.headers.authorization } : {}),
          ...(typeof req.headers['mcp-session-id'] === 'string' ? { mcp_session_id: req.headers['mcp-session-id'] } : {}),
          body: bodyText,
        });
        if (!sent) {
          clearTimeout(timer);
          conn.inflight.delete(requestId);
          resolve({
            status: 502,
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ error: 'tunnel_send_failed' }),
          });
        }
      });

      if (!res.headersSent && !res.writableEnded) {
        res.writeHead(result.status, result.headers);
        res.end(result.body);
      }
    })().catch((err) => {
      if (!res.headersSent && !res.writableEnded) {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: String(err instanceof Error ? err.message : err).slice(0, 200) }));
      }
    });
  };

  let server: http.Server | https.Server;
  if (config.tls_key && config.tls_cert) {
    server = https.createServer(
      { key: fs.readFileSync(config.tls_key), cert: fs.readFileSync(config.tls_cert) },
      onHttpRequest,
    );
  } else {
    if (!config.allow_insecure_plaintext) {
      throw new Error('mns-relay tunnel: tls_key + tls_cert required (or set allow_insecure_plaintext: true for local/dev probes)');
    }
    server = http.createServer(onHttpRequest);
  }

  const SAFE_RESPONSE_HEADERS = new Set([
    'content-type',
    'mcp-session-id',
    'cache-control',
    'retry-after',
    'www-authenticate',
  ]);
  const sanitizeResponseHeaders = (raw: unknown): Record<string, string> => {
    const out: Record<string, string> = {};
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
        const lower = k.toLowerCase();
        if (!SAFE_RESPONSE_HEADERS.has(lower)) continue;
        const cleanVal = String(v).replace(/[\r\n\u0000-\u001f\u007f]+/g, ' ').trim();
        if (cleanVal.length > 0 && cleanVal.length <= 1024) {
          out[lower] = cleanVal;
        }
      }
    }
    if (!out['content-type']) {
      out['content-type'] = 'application/json';
    }
    return out;
  };

  server.on('upgrade', (req, socket, head) => {
    const netSock = socket as net.Socket;
    const ip = String(netSock.remoteAddress ?? 'unknown');
    if (!checkIpRateLimit(ip)) {
      netSock.end('HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\n\r\n');
      return;
    }
    if (req.url !== '/tunnel/connect') {
      netSock.end('HTTP/1.1 404 Not Found\r\n\r\n');
      return;
    }
    const wsKey = req.headers['sec-websocket-key'];
    if (typeof wsKey !== 'string' || !wsKey || String(req.headers.upgrade ?? '').toLowerCase() !== 'websocket') {
      netSock.end('HTTP/1.1 400 Bad Request\r\n\r\n');
      return;
    }
    const accept = crypto.createHash('sha1').update(wsKey + WS_MAGIC).digest('base64');
    netSock.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );

    const ws = new WsServerSocket(netSock, maxFrameBytes);
    openWsSockets.add(ws);
    const challengeNonce = crypto.randomBytes(32).toString('hex');
    let boundConn: ActiveNodeConn | null = null;

    const authTimeout = setTimeout(() => {
      if (!boundConn) ws.close(4001);
    }, 10_000);
    authTimeout.unref();

    ws.onPong(() => {
      if (boundConn) boundConn.lastPongAt = Date.now();
    });

    ws.onClose(() => {
      clearTimeout(authTimeout);
      openWsSockets.delete(ws);
      if (boundConn && activeNodes.get(boundConn.deviceId) === boundConn) {
        activeNodes.delete(boundConn.deviceId);
        failAllInflight(boundConn, 503, 'node_offline');
      }
    });

    ws.onMessage((raw) => {
      let msg: Record<string, unknown>;
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          ws.close(1003);
          return;
        }
        msg = parsed as Record<string, unknown>;
      } catch {
        ws.close(1003);
        return;
      }

      if (!boundConn) {
        if (msg.type !== 'tunnel:auth') {
          ws.close(4002);
          return;
        }
        const deviceId = typeof msg.device_id === 'string' ? msg.device_id : '';
        const token = typeof msg.token === 'string' ? msg.token : '';
        const connEpoch = typeof msg.conn_epoch === 'number' && Number.isSafeInteger(msg.conn_epoch) && msg.conn_epoch >= 1
          ? msg.conn_epoch
          : 0;
        const expectedToken = Object.hasOwn(config.devices, deviceId) ? config.devices[deviceId] : undefined;
        if (!deviceId || typeof expectedToken !== 'string' || !timingSafeEqualStr(expectedToken, token) || connEpoch < 1) {
          ws.sendJson({ type: 'tunnel:error', error: 'unauthorized' });
          ws.close(4003);
          return;
        }
        // Optional Ed25519 challenge-response signature check when device_pubkeys is configured.
        const pubSpkiB64 = config.device_pubkeys && Object.hasOwn(config.device_pubkeys, deviceId)
          ? config.device_pubkeys[deviceId]
          : undefined;
        if (pubSpkiB64) {
          const sigB64 = typeof msg.signature_b64 === 'string' ? msg.signature_b64 : '';
          if (!sigB64) {
            ws.sendJson({ type: 'tunnel:error', error: 'signature_required' });
            ws.close(4003);
            return;
          }
          try {
            const pubKey = crypto.createPublicKey({
              key: Buffer.from(pubSpkiB64, 'base64'),
              format: 'der',
              type: 'spki',
            });
            const ok = crypto.verify(
              null,
              tunnelChallengePayload(deviceId, connEpoch, challengeNonce),
              pubKey,
              Buffer.from(sigB64, 'base64'),
            );
            if (!ok) {
              ws.sendJson({ type: 'tunnel:error', error: 'invalid_signature' });
              ws.close(4003);
              return;
            }
          } catch {
            ws.sendJson({ type: 'tunnel:error', error: 'invalid_signature' });
            ws.close(4003);
            return;
          }
        }

        // Atomic conn_epoch takeover on network switch (4G/Wi-Fi).
        const prior = activeNodes.get(deviceId);
        if (prior) {
          if (connEpoch <= prior.connEpoch) {
            ws.sendJson({ type: 'tunnel:error', error: 'epoch_stale', current_epoch: prior.connEpoch });
            ws.close(4009);
            return;
          }
          activeNodes.delete(deviceId);
          failAllInflight(prior, 503, 'node_reconnecting');
          prior.ws.close(4000);
          log(`mns-relay tunnel: ${deviceId} atomic takeover epoch ${prior.connEpoch} -> ${connEpoch}`);
        }

        clearTimeout(authTimeout);
        boundConn = {
          deviceId,
          connEpoch,
          ws,
          state: 'SYNCING',
          lastPongAt: Date.now(),
          inflight: new Map(),
        };
        activeNodes.set(deviceId, boundConn);
        ws.sendJson({ type: 'tunnel:authenticated', device_id: deviceId, conn_epoch: connEpoch, state: 'SYNCING' });
        return;
      }

      if (msg.type === 'tunnel:ping') {
        boundConn.lastPongAt = Date.now();
        ws.sendJson({ type: 'tunnel:pong' });
        return;
      }

      if (msg.type === 'tunnel:ready') {
        boundConn.state = 'READY';
        boundConn.lastPongAt = Date.now();
        ws.sendJson({ type: 'tunnel:state', state: 'READY' });
        return;
      }

      if (msg.type === 'mcp:response') {
        const reqId = typeof msg.request_id === 'string' ? msg.request_id : '';
        const pending = boundConn.inflight.get(reqId);
        if (!pending) return;
        clearTimeout(pending.timer);
        boundConn.inflight.delete(reqId);
        const status = typeof msg.status === 'number' && Number.isInteger(msg.status) && msg.status >= 200 && msg.status <= 599
          ? msg.status
          : 502;
        const headers = sanitizeResponseHeaders(msg.headers);
        const body = typeof msg.body === 'string' ? msg.body : '';
        pending.resolve({ status, headers, body });
      }
    });

    if (head && head.length > 0) {
      netSock.unshift(head);
    }
    ws.sendJson({ type: 'tunnel:challenge', nonce: challengeNonce });
  });

  server.listen(config.port, config.host ?? '0.0.0.0', () => {
    log(`mns-relay tunnel: listening on ${config.tls_key ? 'https' : 'http'}://${config.host ?? '0.0.0.0'}:${config.port} (${Object.keys(config.tunnel_routes).length} route(s))`);
  });

  return {
    server,
    getNodeState(deviceId: string): 'OFFLINE' | 'SYNCING' | 'READY' {
      const c = activeNodes.get(deviceId);
      return c ? c.state : 'OFFLINE';
    },
    async close(): Promise<void> {
      clearInterval(hbTimer);
      for (const [, conn] of activeNodes) {
        failAllInflight(conn, 503, 'node_offline');
        conn.ws.close(1001);
      }
      activeNodes.clear();
      for (const s of openWsSockets) {
        s.close(1001);
      }
      openWsSockets.clear();
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      });
    },
  };
}

// ---------------------------------------------------------------------------
// Outbound Reverse MCP Tunnel Client (in-process dispatchRpc, zero local port)
// ---------------------------------------------------------------------------

export interface RelayTunnelClientOptions {
  /** ws:// or wss:// URL ending in /tunnel/connect */
  readonly relayTunnelUrl: string;
  readonly deviceId: string;
  readonly relayToken: string;
  /** Optional Ed25519 PKCS8 base64 private key for challenge signing */
  readonly privateKeyPkcs8B64?: string;
  readonly dispatcher: McpHttpDispatcher;
  readonly initialEpoch?: number;
  /** Called while in SYNCING state (e.g., pull/activate mailbox deltas) before sending tunnel:ready */
  readonly onSyncBeforeReady?: () => Promise<void>;
  /** Called if an active READY tunnel closes unexpectedly (not via local close()). */
  readonly onDisconnect?: () => void;
  /** Optional client-side keepalive ping interval in ms (for hibernated Cloudflare Workers DO). */
  readonly keepaliveIntervalMs?: number;
  readonly log?: (msg: string) => void;
}

function encodeMaskedWsFrame(opcode: number, payload: Buffer): Buffer {
  const len = payload.length;
  const mask = crypto.randomBytes(4);
  let header: Buffer;
  if (len < 126) {
    header = Buffer.alloc(6);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 0x80 | len;
    mask.copy(header, 2);
  } else if (len < 65536) {
    header = Buffer.alloc(8);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
    mask.copy(header, 4);
  } else {
    header = Buffer.alloc(14);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
    mask.copy(header, 10);
  }
  const maskedPayload = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i += 1) {
    maskedPayload[i] = payload[i]! ^ mask[i & 3]!;
  }
  return Buffer.concat([header, maskedPayload]);
}

/**
 * Minimal zero-dependency RFC 6455 WebSocket client over `node:http` / `node:https`.
 * Compatible with Node 18 (`nodejs-mobile`) and Node 22+ without relying on global `WebSocket`.
 */
class ZeroDepWsClient {
  private socket: net.Socket | null = null;
  private buf = Buffer.alloc(0);
  private fragChunks: Buffer[] | null = null;
  private fragBytes = 0;
  private closed = false;
  public isOpen = false;
  private onMessageCb: ((text: string) => void) | null = null;
  private onCloseCb: (() => void) | null = null;
  private onErrorCb: ((err: Error) => void) | null = null;

  constructor(private readonly url: string, private readonly maxFrameBytes = MCP_HTTP_BODY_CAP + 65536) {}

  onMessage(cb: (text: string) => void): void { this.onMessageCb = cb; }
  onClose(cb: () => void): void { this.onCloseCb = cb; }
  onError(cb: (err: Error) => void): void { this.onErrorCb = cb; }

  connect(): void {
    const parsed = new URL(this.url);
    const isSecure = parsed.protocol === 'wss:' || parsed.protocol === 'https:';
    const wsKey = crypto.randomBytes(16).toString('base64');
    const expectedAccept = crypto.createHash('sha1').update(wsKey + WS_MAGIC).digest('base64');
    const transport = isSecure ? https : http;
    const rawHost = parsed.hostname.replace(/^\[|\]$/g, '');
    const req = transport.request({
      hostname: rawHost,
      port: parsed.port ? Number(parsed.port) : (isSecure ? 443 : 80),
      path: `${parsed.pathname}${parsed.search}`,
      method: 'GET',
      headers: {
        Host: parsed.host,
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Version': '13',
        'Sec-WebSocket-Key': wsKey,
      },
    });

    const connectTimer = setTimeout(() => {
      try { req.destroy(); } catch { /* ignore */ }
      this.emitError(new Error('websocket handshake timeout'));
    }, 15_000);
    connectTimer.unref();
    const clearConnectTimer = (): void => { clearTimeout(connectTimer); };

    req.on('upgrade', (res, socket, head) => {
      clearConnectTimer();
      const accept = String(res.headers['sec-websocket-accept'] ?? '');
      if (accept !== expectedAccept) {
        socket.destroy();
        this.emitError(new Error('invalid Sec-WebSocket-Accept header'));
        return;
      }
      this.socket = socket;
      this.isOpen = true;
      socket.on('data', (chunk) => this.onData(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
      socket.on('close', () => this.handleClose());
      socket.on('error', (err) => this.emitError(err));
      if (head && head.length > 0) {
        this.onData(head);
      }
    });

    req.on('response', (res) => {
      clearConnectTimer();
      res.resume();
      this.emitError(new Error(`websocket upgrade rejected with HTTP ${res.statusCode ?? 0}`));
    });

    req.on('error', (err) => {
      clearConnectTimer();
      this.emitError(err);
    });
    req.end();
  }

  send(text: string): boolean {
    if (this.closed || !this.isOpen || !this.socket || this.socket.destroyed) return false;
    const payload = Buffer.from(text, 'utf8');
    if (payload.length > this.maxFrameBytes) return false;
    try {
      this.socket.write(encodeMaskedWsFrame(0x1, payload));
      return true;
    } catch {
      this.close(1011);
      return false;
    }
  }

  close(code = 1000): void {
    if (this.closed) return;
    this.closed = true;
    this.isOpen = false;
    if (this.socket && !this.socket.destroyed) {
      try {
        const p = Buffer.alloc(2);
        p.writeUInt16BE(code, 0);
        this.socket.end(encodeMaskedWsFrame(0x8, p));
      } catch {
        try { this.socket.destroy(); } catch { /* ignore */ }
      }
    }
    this.onCloseCb?.();
  }

  private emitError(err: Error): void {
    if (this.closed) return;
    this.onErrorCb?.(err);
    this.handleClose();
  }

  private handleClose(): void {
    if (this.closed) return;
    this.closed = true;
    this.isOpen = false;
    this.onCloseCb?.();
  }

  private onData(chunk: Buffer): void {
    if (this.closed) return;
    const burstCap = Math.max(this.maxFrameBytes * 8, 32 * 1024 * 1024);
    if (this.buf.length + chunk.length > burstCap) {
      this.close(1009);
      return;
    }
    this.buf = Buffer.concat([this.buf, chunk]);
    while (this.buf.length >= 2) {
      const b0 = this.buf[0]!;
      const b1 = this.buf[1]!;
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;
      if (payloadLen === 126) {
        if (this.buf.length < 4) return;
        payloadLen = this.buf.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (this.buf.length < 10) return;
        const big = this.buf.readBigUInt64BE(2);
        if (big > BigInt(this.maxFrameBytes)) {
          this.close(1009);
          return;
        }
        payloadLen = Number(big);
        offset = 10;
      }
      if (payloadLen > this.maxFrameBytes) {
        this.close(1009);
        return;
      }
      const maskBytes = masked ? 4 : 0;
      if (this.buf.length < offset + maskBytes + payloadLen) return;
      let payload = this.buf.subarray(offset + maskBytes, offset + maskBytes + payloadLen);
      if (masked) {
        const mask = this.buf.subarray(offset, offset + 4);
        const unmasked = Buffer.allocUnsafe(payloadLen);
        for (let i = 0; i < payloadLen; i += 1) {
          unmasked[i] = payload[i]! ^ mask[i & 3]!;
        }
        payload = unmasked;
      }
      this.buf = this.buf.subarray(offset + maskBytes + payloadLen);

      if (opcode === 0x8) {
        this.close(1000);
        return;
      }
      if (opcode === 0x9) {
        // Server ping -> client masked pong
        if (this.socket && !this.socket.destroyed) {
          try { this.socket.write(encodeMaskedWsFrame(0xA, payload)); } catch { /* ignore */ }
        }
        continue;
      }
      if (opcode === 0xA) {
        continue;
      }
      if (opcode === 0x1) {
        if (this.fragChunks !== null) {
          this.close(1002);
          return;
        }
        if (fin) {
          this.onMessageCb?.(payload.toString('utf8'));
        } else {
          this.fragChunks = [Buffer.from(payload)];
          this.fragBytes = payload.length;
        }
      } else if (opcode === 0x0) {
        if (this.fragChunks === null) {
          this.close(1002);
          return;
        }
        this.fragBytes += payload.length;
        if (this.fragBytes > this.maxFrameBytes) {
          this.close(1009);
          return;
        }
        this.fragChunks.push(Buffer.from(payload));
        if (fin) {
          const full = Buffer.concat(this.fragChunks);
          this.fragChunks = null;
          this.fragBytes = 0;
          this.onMessageCb?.(full.toString('utf8'));
        }
      }
    }
  }
}

export class RelayTunnelClient {
  private ws: ZeroDepWsClient | null = null;
  private keepaliveTimer: NodeJS.Timeout | null = null;
  private epoch: number;
  private state: 'OFFLINE' | 'SYNCING' | 'READY' = 'OFFLINE';
  private closed = false;

  constructor(private readonly opts: RelayTunnelClientOptions) {
    this.epoch = opts.initialEpoch ?? 1;
  }

  private clearKeepalive(): void {
    if (this.keepaliveTimer) {
      clearInterval(this.keepaliveTimer);
      this.keepaliveTimer = null;
    }
  }

  get currentState(): 'OFFLINE' | 'SYNCING' | 'READY' {
    return this.state;
  }

  get currentEpoch(): number {
    return this.epoch;
  }

  async connect(overrideEpoch?: number): Promise<void> {
    if (overrideEpoch !== undefined) {
      this.epoch = overrideEpoch;
    }
    if (this.ws) {
      const prev = this.ws;
      this.ws = null;
      try { prev.close(1000); } catch { /* ignore */ }
    }
    this.closed = false;
    return new Promise<void>((resolve, reject) => {
      const ws = new ZeroDepWsClient(this.opts.relayTunnelUrl);
      this.ws = ws;
      let settled = false;

      const fail = (err: Error): void => {
        if (!settled) {
          settled = true;
          reject(err);
        }
      };

      ws.onError((err) => {
        this.state = 'OFFLINE';
        fail(err);
      });

      ws.onClose(() => {
        const wasReady = this.state === 'READY';
        if (this.ws === ws) {
          this.clearKeepalive();
          this.ws = null;
          this.state = 'OFFLINE';
        }
        fail(new Error('tunnel websocket closed before ready'));
        if (wasReady && !this.closed) {
          this.opts.onDisconnect?.();
        }
      });

      let lastActivityAt = Date.now();
      ws.onMessage((raw) => {
        lastActivityAt = Date.now();
        let msg: Record<string, unknown>;
        try {
          const parsed = JSON.parse(raw);
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return;
          msg = parsed as Record<string, unknown>;
        } catch {
          return;
        }

        if (msg.type === 'tunnel:pong') {
          return;
        }

        if (msg.type === 'tunnel:challenge') {
          const nonce = typeof msg.nonce === 'string' ? msg.nonce : '';
          let signature_b64: string | undefined;
          if (this.opts.privateKeyPkcs8B64) {
            const priv = crypto.createPrivateKey({
              key: Buffer.from(this.opts.privateKeyPkcs8B64, 'base64'),
              format: 'der',
              type: 'pkcs8',
            });
            signature_b64 = crypto.sign(
              null,
              tunnelChallengePayload(this.opts.deviceId, this.epoch, nonce),
              priv,
            ).toString('base64');
          }
          ws.send(JSON.stringify({
            type: 'tunnel:auth',
            device_id: this.opts.deviceId,
            token: this.opts.relayToken,
            conn_epoch: this.epoch,
            ...(signature_b64 ? { signature_b64 } : {}),
          }));
          return;
        }

        if (msg.type === 'tunnel:error') {
          if (msg.error === 'epoch_stale' && typeof msg.current_epoch === 'number' && Number.isSafeInteger(msg.current_epoch)) {
            this.epoch = Math.max(this.epoch, msg.current_epoch);
          }
          fail(new Error(`tunnel auth/protocol error: ${String(msg.error ?? 'unknown')}`));
          try { ws.close(); } catch { /* ignore */ }
          return;
        }

        if (msg.type === 'tunnel:authenticated') {
          this.state = 'SYNCING';
          (async () => {
            if (this.opts.onSyncBeforeReady) {
              await this.opts.onSyncBeforeReady();
            }
            if (!this.closed && this.ws === ws && ws.isOpen) {
              ws.send(JSON.stringify({ type: 'tunnel:ready' }));
            }
          })().catch((err) => {
            fail(err instanceof Error ? err : new Error(String(err)));
            try { ws.close(); } catch { /* ignore */ }
          });
          return;
        }

        if (msg.type === 'tunnel:state' && msg.state === 'READY') {
          this.state = 'READY';
          lastActivityAt = Date.now();
          this.clearKeepalive();
          if (typeof this.opts.keepaliveIntervalMs === 'number' && this.opts.keepaliveIntervalMs > 0) {
            const pongTimeoutMs = Math.max(this.opts.keepaliveIntervalMs * 2 + 5_000, 10_000);
            this.keepaliveTimer = setInterval(() => {
              if (!this.closed && this.ws === ws && ws.isOpen) {
                if (Date.now() - lastActivityAt > pongTimeoutMs) {
                  this.opts.log?.('tunnel keepalive pong timeout — closing stale connection to trigger reconnect');
                  try { ws.close(4001); } catch { /* ignore */ }
                  return;
                }
                ws.send('{"type":"tunnel:ping"}');
              }
            }, this.opts.keepaliveIntervalMs);
            this.keepaliveTimer.unref();
          }
          if (!settled) {
            settled = true;
            resolve();
          }
          return;
        }

        if (msg.type === 'mcp:request') {
          const requestId = typeof msg.request_id === 'string' ? msg.request_id : '';
          if (!requestId) return;
          (async () => {
            const resp = await this.opts.dispatcher.dispatch({
              method: typeof msg.method === 'string' ? msg.method : 'POST',
              url: typeof msg.url === 'string' ? msg.url : '/mcp',
              authorization: typeof msg.authorization === 'string' ? msg.authorization : undefined,
              mcpSessionId: typeof msg.mcp_session_id === 'string' ? msg.mcp_session_id : undefined,
              bodyText: typeof msg.body === 'string' ? msg.body : '',
            });
            if (this.ws === ws && ws.isOpen) {
              const sent = ws.send(JSON.stringify({
                type: 'mcp:response',
                request_id: requestId,
                status: resp.status,
                headers: resp.headers,
                body: resp.body,
              }));
              if (!sent) {
                ws.send(JSON.stringify({
                  type: 'mcp:response',
                  request_id: requestId,
                  status: 502,
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify({ error: 'response_too_large' }),
                }));
              }
            }
          })().catch((err) => {
            if (this.ws === ws && ws.isOpen) {
              ws.send(JSON.stringify({
                type: 'mcp:response',
                request_id: requestId,
                status: 500,
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ error: String(err instanceof Error ? err.message : err).slice(0, 200) }),
              }));
            }
          });
        }
      });

      ws.connect();
    });
  }

  /** Mobile OS pause/background hook: flush pending stream/outbox state before yielding the socket. */
  async preSuspendFlush(flushFn?: () => Promise<void>): Promise<void> {
    if (flushFn) {
      await flushFn();
    }
    this.close();
  }

  close(): void {
    this.closed = true;
    this.state = 'OFFLINE';
    this.clearKeepalive();
    if (this.ws) {
      try { this.ws.close(1000); } catch { /* ignore */ }
      this.ws = null;
    }
  }
}
