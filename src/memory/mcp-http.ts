/**
 * mcp-http — wave-7 P-B: embedded StreamableHTTP remote MCP endpoint.
 *
 * Signed design (docs/specs/productization-wave7.md v0.2):
 *  - default bind loopback; non-loopback requires --i-know-its-plaintext (M3)
 *  - bearer token mandatory, no-token config refuses to start (optional closure
 *    is not closure); per-label tokens = audit attribution granularity (M2)
 *  - writes entering here sign with the per-label remote-mcp channel identity and
 *    derive at most remote_delegated BY MECHANISM, never higher (H1)
 *  - transport subset, stated honestly: POST + application/json responses,
 *    no SSE streaming, no session headers. Stateless JSON-RPC over HTTP.
 *  - witness three-proposition cut in remote context: who-signed = host device
 *    (cryptographically true), what-was-said = payload binding (true),
 *    who-received-it = the remote caller (UNPROVABLE — HTTP has no receipt
 *    signatures). The third is printed at startup and must never be silent.
 */
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { openMemoryContext, createMemoryMcpHandler, dispatchRpc } from './mcp-server.js';
import { loadRemoteChannel } from './delegate-init.js';

export interface HttpMcpOptions {
  home: string;
  port: number;
  host: string;
  tokenFile?: string;
  plaintextAck?: boolean;
  /** wave-7 D1 third track (Gemini external audit + 小C): loopback bind behind a
   *  reverse proxy is THE production shape for personal users — the tunnel terminates
   *  TLS and forwards the public hostname. Whitelist those hostnames explicitly;
   *  unlisted external Hosts still die. Never use this to disable the check —
   *  there is no disable, only enumeration. */
  allowedHosts?: readonly string[];
  // host-suffix admission for tunnel fronts (cloudflared quick tunnels mint random
  // per-restart hostnames discovered after server birth — exact-match cannot enumerate
  // them). SAFE by deployment shape: traffic bearing a trycloudflare/ngrok host header
  // can only arrive through YOUR OWN outbound tunnel — an attacker cannot point their
  // tunnel at your loopback — and DNS-rebinding attacks carry attacker-controlled
  // domains, never tunnel suffixes. the bearer-token capability path remains the real
  // credential; this is defense-in-depth shaping, not auth.
  allowedHostSuffixes?: readonly string[];
}

export const MCP_HTTP_BODY_CAP = 4 * 1024 * 1024;

export interface AuthenticatedMcpRequest {
  readonly method: string;
  readonly url: string;
  readonly authorization?: string;
  readonly mcpSessionId?: string;
  readonly bodyText: string;
}

export interface AuthenticatedMcpResponse {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly body: string;
}

export interface McpHttpDispatcher {
  readonly labels: readonly string[];
  dispatch(req: AuthenticatedMcpRequest): Promise<AuthenticatedMcpResponse>;
}

/**
 * Shared in-process Bearer-auth + body-cap + dispatchRpc executor.
 * Used identically by both `serveMemoryMcpHttp` and the `mns-relay` reverse
 * MCP tunnel client so per-label delegation, visibility, and egress rules
 * have a single enforcement path without loopback TCP or local port binding.
 */
const FORBIDDEN_TOKEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function sanitizeTokenMap(raw: unknown): Record<string, string> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('mns mcp: token configuration must be a JSON object mapping label -> bearer token');
  }
  const clean: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (FORBIDDEN_TOKEN_KEYS.has(k)) continue;
    if (typeof v === 'string' && v.length > 0) clean[k] = v;
  }
  return clean;
}

export function createMcpHttpDispatcher(home: string, tokens: Record<string, string>): McpHttpDispatcher {
  const cleanTokens = sanitizeTokenMap(tokens);
  const labels = Object.keys(cleanTokens);
  if (labels.length === 0) {
    throw new Error('mns mcp: token configuration is empty — no-token operation does not exist');
  }
  const ctx = openMemoryContext(home);
  const handlers = new Map<string, (name: string, args: Record<string, unknown>) => Promise<unknown>>();
  for (const label of labels) {
    const channel = loadRemoteChannel(home, label);
    handlers.set(
      label,
      createMemoryMcpHandler(ctx.bank, home, ctx.engine, ctx.scanSpaces, {
        identity: channel.identity,
        cert: channel.cert,
      }) as unknown as (name: string, args: Record<string, unknown>) => Promise<unknown>,
    );
  }

  return {
    labels,
    async dispatch(req: AuthenticatedMcpRequest): Promise<AuthenticatedMcpResponse> {
      const capMatch = typeof req.url === 'string' ? req.url.match(/^\/mcp\/([a-z0-9][a-z0-9-]*)\/([A-Za-z0-9_-]{20,})$/) : null;
      if (req.method !== 'POST' || (req.url !== '/mcp' && !capMatch)) {
        return {
          status: 404,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ error: 'not-found' }),
        };
      }
      const auth = String(req.authorization ?? '');
      const headerBearer = auth.startsWith('Bearer ') ? auth.slice(7) : '';
      if (capMatch && headerBearer && capMatch[2] !== headerBearer) {
        return {
          status: 401,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ error: 'credential-conflict — header and URL-path credentials disagree; ambiguity is never resolved by guessing' }),
        };
      }
      const bearer = headerBearer || (capMatch ? capMatch[2] : '');
      const labelScope = capMatch ? [capMatch[1]] : labels;
      const label = labelScope.find((l) => {
        const expected = Object.hasOwn(cleanTokens, l) ? cleanTokens[l] : undefined;
        if (typeof expected !== 'string') return false;
        const a = Buffer.from(expected);
        const b = Buffer.from(bearer);
        return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
      });
      if (!label) {
        return {
          status: 401,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ error: 'unauthorized' }),
        };
      }
      if (Buffer.byteLength(req.bodyText, 'utf8') > MCP_HTTP_BODY_CAP) {
        return {
          status: 413,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32000, message: `payload too large — body cap ${MCP_HTTP_BODY_CAP} bytes` } }),
        };
      }
      let rpc: unknown;
      try {
        rpc = JSON.parse(req.bodyText);
      } catch {
        return {
          status: 400,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }),
        };
      }
      if (!rpc || typeof rpc !== 'object' || Array.isArray(rpc)) {
        return {
          status: 400,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'invalid request' } }),
        };
      }
      const rpcObj = rpc as Record<string, unknown>;
      const handler = handlers.get(label)!;
      const rawTransportId = typeof req.mcpSessionId === 'string' ? req.mcpSessionId : null;
      const transportSessionId = rawTransportId && /^[\x21-\x7e]{1,128}$/.test(rawTransportId) ? rawTransportId : null;
      const isInitialize = rpcObj.method === 'initialize';
      const mintedTransportId = isInitialize ? `mns-ts-${crypto.randomBytes(16).toString('hex')}` : null;
      let out: unknown;
      try {
        out = await dispatchRpc(handler, rpcObj as never, transportSessionId ? { transportSessionId } : undefined);
      } catch (err) {
        return {
          status: 500,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: rpcObj.id ?? null,
            error: { code: -32603, message: String((err as Error)?.message ?? err).slice(0, 200) },
          }),
        };
      }
      const outHeaders: Record<string, string> = { 'content-type': 'application/json' };
      if (mintedTransportId) outHeaders['mcp-session-id'] = mintedTransportId;
      return {
        status: 200,
        headers: outHeaders,
        body: JSON.stringify(out ?? { jsonrpc: '2.0', id: rpcObj.id ?? null, result: null }),
      };
    },
  };
}

function isLoopback(host: string): boolean {
  return host === '127.0.0.1' || host === '::1' || host === 'localhost';
}

export function serveMemoryMcpHttp(opts: HttpMcpOptions): http.Server {
  if (!isLoopback(opts.host) && opts.plaintextAck !== true) {
    console.error(
      'mns mcp: refusing to start — non-loopback bind without TLS terminates bearer tokens in plaintext. ' +
        'Put a TLS reverse proxy (cloudflared/caddy/nginx) in front, or re-run with --i-know-its-plaintext to accept the exposure explicitly.',
    );
    process.exit(1);
  }

  // token resolution: --token-file JSON {label: token} (0600) or generate for 'default'
  let tokens: Record<string, string>;
  if (opts.tokenFile) {
    try {
      tokens = JSON.parse(fs.readFileSync(opts.tokenFile, 'utf8')) as Record<string, string>;
    } catch (err) {
      console.error(`mns mcp: cannot read token file ${opts.tokenFile}: ${(err as Error).message}`);
      process.exit(1);
    }
  } else {
    const generated = crypto.randomBytes(24).toString('base64url');
    tokens = { default: generated };
    console.log(`mns mcp: generated bearer token for label 'default' (shown once, restart rotates): ${generated}`);
    console.log('mns mcp: for stable per-channel tokens use --token-file <json> mapping label -> token (chmod 600).');
  }

  let dispatcher: McpHttpDispatcher;
  let cleanTokens: Record<string, string>;
  try {
    cleanTokens = sanitizeTokenMap(tokens);
    dispatcher = createMcpHttpDispatcher(opts.home, cleanTokens);
  } catch (err) {
    console.error(`mns mcp: ${(err as Error).message}`);
    process.exit(1);
  }
  const labels = [...dispatcher.labels];

  const server = http.createServer((req, res) => {
    (async () => {
      // Host validation is double-tracked by bind shape (小C round-1 H1 — discipline
      // must match its premise): loopback bind enforces loopback Hosts (DNS-rebinding
      // execution arm of constructive closure); exposed bind CANNOT pretend loopback
      // discipline exists — reverse-proxy deployments carry external hostnames by design.
      const hostHeader = String(req.headers.host ?? '').trim();
      if (isLoopback(opts.host) && !/^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i.test(hostHeader)) {
        const hostOnly = hostHeader.replace(/:\d+$/, '').toLowerCase();
        const allowed = (opts.allowedHosts ?? []).map((h) => h.trim().toLowerCase()).filter((h) => h.length > 0);
        const suffixes = (opts.allowedHostSuffixes ?? [])
          .map((h) => h.trim().toLowerCase().replace(/^\.+|\.+$/g, ''))
          .filter((h) => h.length > 0);
        const suffixOk = suffixes.some((sfx) => hostOnly === sfx || hostOnly.endsWith('.' + sfx));
        if (!allowed.includes(hostOnly) && !suffixOk) {
          res.writeHead(403, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'forbidden-host' }));
          return;
        }
      }
      if (req.headers.origin && !/^(https?:\/\/)?(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i.test(String(req.headers.origin).trim())) {
        res.writeHead(403, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'forbidden-origin' }));
        return;
      }
      // Pre-auth route + credential check before reading body bytes (slowloris defense).
      const capMatch = typeof req.url === 'string' ? req.url.match(/^\/mcp\/([a-z0-9][a-z0-9-]*)\/([A-Za-z0-9_-]{20,})$/) : null;
      if (req.method !== 'POST' || (req.url !== '/mcp' && !capMatch)) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'not-found' }));
        return;
      }
      const auth = String(req.headers.authorization ?? '');
      const headerBearer = auth.startsWith('Bearer ') ? auth.slice(7) : '';
      if (capMatch && headerBearer && capMatch[2] !== headerBearer) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'credential-conflict — header and URL-path credentials disagree; ambiguity is never resolved by guessing' }));
        return;
      }
      const bearer = headerBearer || (capMatch ? capMatch[2] : '');
      const labelScope = capMatch ? [capMatch[1]] : labels;
      const preAuthLabel = labelScope.find((l) => {
        const expected = Object.hasOwn(cleanTokens, l) ? cleanTokens[l] : undefined;
        if (typeof expected !== 'string') return false;
        const a = Buffer.from(expected);
        const b = Buffer.from(bearer);
        return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
      });
      if (!preAuthLabel) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      const BODY_CAP = MCP_HTTP_BODY_CAP;
      const BODY_READ_TIMEOUT_MS = 30_000;
      let bodyBytes = 0;
      let bodyOverflow = false;
      let overflowKind: 'cap' | 'slow' | null = null;
      const reject413 = (): void => {
        if (res.headersSent || res.writableEnded) return;
        res.writeHead(413, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32000, message: `payload too large or too slow — body cap ${BODY_CAP} bytes / read clock ${BODY_READ_TIMEOUT_MS}ms (same-domain volume insurance; legitimate MCP payloads are KB-scale)` } }), () => {
          try { req.destroy(); } catch { /* already closed */ }
        });
      };
      const readClock = setTimeout(() => { bodyOverflow = true; overflowKind = 'slow'; req.pause(); reject413(); }, BODY_READ_TIMEOUT_MS);
      readClock.unref();
      const chunks: Buffer[] = [];
      try {
        for await (const c of req) {
          if (bodyOverflow) break;
          bodyBytes += (c as Buffer).length;
          if (bodyBytes > BODY_CAP) { bodyOverflow = true; overflowKind = 'cap'; break; }
          chunks.push(c as Buffer);
        }
      } catch { if (!bodyOverflow) { bodyOverflow = true; overflowKind = 'cap'; } }
      clearTimeout(readClock);
      if (bodyOverflow) {
        if (overflowKind === 'cap') reject413();
        return;
      }
      const out = await dispatcher.dispatch({
        method: req.method ?? 'POST',
        url: req.url ?? '/mcp',
        authorization: typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined,
        mcpSessionId: typeof req.headers['mcp-session-id'] === 'string' ? req.headers['mcp-session-id'] : undefined,
        bodyText: Buffer.concat(chunks).toString('utf8'),
      });
      if (!res.headersSent && !res.writableEnded) {
        res.writeHead(out.status, out.headers);
        res.end(out.body);
      }
    })().catch((err) => {
      if (res.headersSent || res.writableEnded) return;
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: String((err as Error).message).slice(0, 200) }));
    });
  });

  server.headersTimeout = 15_000;
  server.requestTimeout = 35_000;
  server.keepAliveTimeout = 5_000;
  server.listen(opts.port, opts.host, () => {
    console.log(`mns mcp: http listening on http://${opts.host}:${opts.port}/mcp (labels: ${labels.join(', ')})`);
    if (opts.allowedHosts?.length) {
      console.log(`mns mcp: reverse-proxy host whitelist active: ${opts.allowedHosts.join(', ')}`);
    }
    console.log('mns mcp: transport subset = POST+JSON, no SSE; transport session ids issued at initialize (attribution fallback channel — never identity).');
    console.log('mns mcp: witness honesty — who-signed = host channel key (true), what-said = payload-bound (true), who-received = remote caller (UNPROVABLE).');
    console.log('mns mcp: trust ceiling — every write through this endpoint derives at most remote_delegated by mechanism.');
  });
  return server;
}
