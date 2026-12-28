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

  const labels = Object.keys(tokens);
  if (labels.length === 0) {
    console.error('mns mcp: token configuration is empty — no-token operation does not exist');
    process.exit(1);
  }

  // per-label channel identities — missing channel is a startup failure with the fix printed
  const ctx = openMemoryContext(opts.home);
  const handlers = new Map<string, (name: string, args: Record<string, unknown>) => Promise<unknown>>();
  for (const label of labels) {
    let channel;
    try {
      channel = loadRemoteChannel(opts.home, label);
    } catch (err) {
      console.error(`mns mcp: ${(err as Error).message}`);
      process.exit(1);
    }
    handlers.set(
      label,
      createMemoryMcpHandler(ctx.bank, opts.home, ctx.engine, ctx.scanSpaces, {
        identity: channel.identity,
        cert: channel.cert,
      }) as unknown as (name: string, args: Record<string, unknown>) => Promise<unknown>,
    );
  }

  const server = http.createServer((req, res) => {
    (async () => {
      // Host validation is double-tracked by bind shape (小C round-1 H1 — discipline
      // must match its premise): loopback bind enforces loopback Hosts (DNS-rebinding
      // execution arm of constructive closure); exposed bind CANNOT pretend loopback
      // discipline exists — reverse-proxy deployments carry external hostnames by design.
      const hostHeader = String(req.headers.host ?? '');
      if (isLoopback(opts.host) && !/^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/.test(hostHeader)) {
        const hostOnly = hostHeader.replace(/:\d+$/, '').toLowerCase();
        const allowed = (opts.allowedHosts ?? []).map((h) => h.toLowerCase());
        const suffixes = (opts.allowedHostSuffixes ?? []).map((h) => h.toLowerCase());
        const suffixOk = suffixes.some((sfx) => hostOnly === sfx || hostOnly.endsWith('.' + sfx));
        if (!allowed.includes(hostOnly) && !suffixOk) {
          res.writeHead(403, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'forbidden-host' }));
          return;
        }
      }
      if (req.headers.origin && !/^(https?:\/\/)?(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/.test(String(req.headers.origin))) {
        res.writeHead(403, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'forbidden-origin' }));
        return;
      }
      // capability-URL track (signed constraint — the path's secret segment MUST be
      // the high-entropy token itself, never a bare label): hosts that cannot attach
      // an authorization header (Gemini web connector class) embed the credential
      // in the URL instead: /mcp/<label>/<token>. Entropy is identical to bearer —
      // the same unguessable string, over TLS, no shorter — but paths ride more
      // logging surfaces than headers, so this track is the FALLBACK never the
      // default (B13): header-capable hosts wire the Authorization header instead.
      // A bare /mcp/<label> is an ENUMERABLE DOORPLATE, not a capability: it never
      // matches (the token regex demands length+charset entropy) and falls through
      // to 404 like everything else.
      // Implementation constraint: never write req.url to any log here — an access
      // log that records paths would leak the credential we just embedded.
      const capMatch = typeof req.url === 'string' ? req.url.match(/^\/mcp\/([a-z0-9][a-z0-9-]*)\/([A-Za-z0-9_-]{20,})$/) : null;
      if (req.method !== 'POST' || (req.url !== '/mcp' && !capMatch)) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'not-found' }));
        return;
      }
      // B13 token-out-of-path: the Authorization header is the PREFERRED credential channel —
      // URL paths leak into intermediary access logs/analytics in ways headers never do.
      // precedence rule: header present => header decides; capability-path is the fallback
      // for hosts that physically cannot attach headers (Gemini web connector class).
      // both present and DISAGREEING is an ambiguity attack surface — loud 401, never guess.
      const auth = String(req.headers.authorization ?? '');
      const headerBearer = auth.startsWith('Bearer ') ? auth.slice(7) : '';
      if (capMatch && headerBearer && capMatch[2] !== headerBearer) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'credential-conflict — header and URL-path credentials disagree; ambiguity is never resolved by guessing' }));
        return;
      }
      const bearer = headerBearer || (capMatch ? capMatch[2] : '');
      const labelScope = capMatch ? [capMatch[1]] : labels;
      const label = labelScope.find((l) => {
        const expected = tokens[l];
        if (typeof expected !== 'string') return false;
        const a = Buffer.from(expected);
        const b = Buffer.from(bearer);
        return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
      });
      if (!label) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      // xiaoc hunt-s2 round-1: body size cap — the authenticated edge client is a
      // semi-trusted principal by design, and an unbounded body is an OOM weapon
      // (1GB POST = 2GB spike: chunks array + concat copy). "跨域必死是教义，同域限量
      // 是保险" — MCP payloads are KB-scale; even verbatim memory writes never reach MB.
      // Slow-drip is the same family: a per-connection read clock kills slowloris-after-auth.
      const BODY_CAP = 4 * 1024 * 1024;
      const BODY_READ_TIMEOUT_MS = 30_000;
      let bodyBytes = 0;
      let bodyOverflow = false;
      let overflowKind: 'cap' | 'slow' | null = null;
      const reject413 = (): void => {
        if (res.headersSent || res.writableEnded) return;
        // hunt-s2 probe-caught: destroying req BEFORE responding kills the socket with it —
        // the 413 never reaches the client (ECONNRESET). Respond first, drain/destroy after
        // the response flushes. The insurance must be visible to be a deterrent.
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
        return; // slow-clock path already responded inside the timer
      }
      let rpc: unknown;
      try {
        rpc = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }));
        return;
      }
      if (!rpc || typeof rpc !== 'object' || Array.isArray(rpc)) {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'invalid request' } }));
        return;
      }
      const rpcObj = rpc as Record<string, unknown>;
      const handler = handlers.get(label)!;
      // nail-5 (钉5) transport session channel: MCP streamable-HTTP carries Mcp-Session-Id
      // as a HOST-maintained header — attribution evidence that needs zero model cooperation.
      // We mint one at initialize and pass whatever the client echoes down as a resolution
      // HINT (never identity — client-controlled, memory-layer keyed per channel label so
      // cross-channel collision is structural impossible). The memory layer prefers the
      // model's explicit session token when both exist; the transport id is the fallback
      // shape for hosts/models that drop the token. Stateless-tolerant by design: server
      // restart loses the bridge, the next turn mints fresh — fracture, the honest direction.
      const rawTransportId = typeof req.headers['mcp-session-id'] === 'string' ? String(req.headers['mcp-session-id']) : null;
      const transportSessionId = rawTransportId && /^[\x21-\x7e]{1,128}$/.test(rawTransportId) ? rawTransportId : null;
      const isInitialize = rpcObj.method === 'initialize';
      const mintedTransportId = isInitialize ? `mns-ts-${crypto.randomBytes(16).toString('hex')}` : null;
      const out = await dispatchRpc(handler, rpcObj as never, transportSessionId ? { transportSessionId } : undefined);
      const outHeaders: Record<string, string> = { 'content-type': 'application/json' };
      if (mintedTransportId) outHeaders['mcp-session-id'] = mintedTransportId;
      if (!res.headersSent && !res.writableEnded) {
        res.writeHead(200, outHeaders);
        res.end(JSON.stringify(out ?? { jsonrpc: '2.0', id: rpcObj.id ?? null, result: null }));
      }
    })().catch((err) => {
      if (res.headersSent || res.writableEnded) return;
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: String((err as Error).message).slice(0, 200) }));
    });
  });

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
