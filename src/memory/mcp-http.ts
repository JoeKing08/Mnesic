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
      // an authorization header (Gemini/GPT web connector UIs) embed the credential
      // in the URL instead: /mcp/<label>/<token>. Security is identical to bearer —
      // the same unguessable string, over TLS, no shorter. A bare /mcp/<label> is an
      // ENUMERABLE DOORPLATE, not a capability: it never matches (the token regex
      // demands length+charset entropy) and falls through to 404 like everything else.
      // Implementation constraint: never write req.url to any log here — an access
      // log that records paths would leak the credential we just embedded.
      const capMatch = typeof req.url === 'string' ? req.url.match(/^\/mcp\/([a-z0-9][a-z0-9-]*)\/([A-Za-z0-9_-]{20,})$/) : null;
      if (req.method !== 'POST' || (req.url !== '/mcp' && !capMatch)) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'not-found' }));
        return;
      }
      const auth = String(req.headers.authorization ?? '');
      const bearer = capMatch ? capMatch[2] : auth.startsWith('Bearer ') ? auth.slice(7) : '';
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
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      let rpc;
      try {
        rpc = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }));
        return;
      }
      const handler = handlers.get(label)!;
      const out = await dispatchRpc(handler, rpc);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(out ?? { jsonrpc: '2.0', id: rpc.id ?? null, result: null }));
    })().catch((err) => {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: String((err as Error).message).slice(0, 200) }));
    });
  });

  server.listen(opts.port, opts.host, () => {
    console.log(`mns mcp: http listening on http://${opts.host}:${opts.port}/mcp (labels: ${labels.join(', ')})`);
    if (opts.allowedHosts?.length) {
      console.log(`mns mcp: reverse-proxy host whitelist active: ${opts.allowedHosts.join(', ')}`);
    }
    console.log('mns mcp: transport subset = POST+JSON stateless, no SSE, no sessions.');
    console.log('mns mcp: witness honesty — who-signed = host channel key (true), what-said = payload-bound (true), who-received = remote caller (UNPROVABLE).');
    console.log('mns mcp: trust ceiling — every write through this endpoint derives at most remote_delegated by mechanism.');
  });
  return server;
}
