/**
 * memory-gui — wave-7 P-C: read-only memory bank browser.
 *
 * Signed design (productization-wave7.md v0.2, clarified at signing):
 *  - loopback-only bind, NO --host option — exposure is constructively impossible
 *  - random URL path token printed once; Host header validation; cross-origin rejected
 *  - ZERO client JS — pure server-side rendering, interaction = links + GET forms.
 *    CSP script-src 'none' matches the implementation shape exactly (hardest posture)
 *  - XSS three-piece: zero HTML-injection sinks anywhere (there is no client at all), CSP header,
 *    single-source escape function — every byte of memory content passes through esc()
 *  - read-only v1: zero write paths exist in this file
 */
import http from 'node:http';
import crypto from 'node:crypto';
import { openMemoryContext } from './mcp-server.js';
import { scanAcrossBanks } from './bank.js';

/** single-source escape — every rendered byte of memory content passes through here */
function esc(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function page(title: string, body: string): string {
  return `<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>${esc(title)}</title>
<style>
body{font-family:system-ui,sans-serif;max-width:900px;margin:2em auto;padding:0 1em;color:#222}
table{border-collapse:collapse;width:100%}
td,th{border:1px solid #ccc;padding:4px 8px;text-align:left;font-size:14px}
input[type=text]{width:70%;padding:4px}
.tier{font-size:12px;color:#555}
h1{font-size:20px}
small{color:#777}
</style></head><body>${body}</body></html>`;
}

export function serveMemoryGui(home: string, port = 8720): http.Server {
  const token = crypto.randomBytes(12).toString('base64url');
  const ctx = openMemoryContext(home);

  const server = http.createServer((req, res) => {
    (async () => {
      const hostHeader = String(req.headers.host ?? '');
      if (!/^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/.test(hostHeader)) {
        res.writeHead(403);
        res.end('forbidden');
        return;
      }
      if (req.headers.origin && !/^(https?:\/\/)?(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/.test(String(req.headers.origin))) {
        res.writeHead(403);
        res.end('forbidden');
        return;
      }
      if (req.method !== 'GET') {
        // read-only is constructive: write verbs have no route, no handler, no future
        res.writeHead(404);
        res.end('not found');
        return;
      }
      const url = new URL(req.url ?? '/', `http://127.0.0.1:${port}`);
      const segs = url.pathname.split('/');
      const reqToken = segs[1] ?? '';
      const tokA = Buffer.from(token);
      const tokB = Buffer.from(reqToken);
      if (tokA.length !== tokB.length || !crypto.timingSafeEqual(tokA, tokB)) {
        res.writeHead(404);
        res.end('not found');
        return;
      }
      const csp = "default-src 'self'; script-src 'none'; style-src 'unsafe-inline'";
      const html = (body: string) => {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': csp });
        res.end(body);
      };
      const route = url.pathname.slice(token.length + 1) || '/';
      const q = (url.searchParams.get('q') ?? '').toLowerCase();

      const entries = scanAcrossBanks(ctx.engine, ctx.scanSpaces, { view: 'projected' }).filter((e) => !e.forgotten && !e.superseded);
      const filtered = q ? entries.filter((e) => (e.content ?? '').toLowerCase().includes(q) || (e.tags ?? []).join(' ').toLowerCase().includes(q)) : entries;
      filtered.sort((a, b) => (b.importance ?? 0) - (a.importance ?? 0));

      if (route === '/' || route === '') {
        const rows = filtered.slice(0, 200).map((e) => {
          const content = (e.content ?? '').replace(/\s+/g, ' ').slice(0, 120);
          return `<tr><td>${esc(e.memory_id ?? '')}</td><td>${esc(content)}</td><td>${e.importance ?? ''}</td><td class="tier">${esc(String(e.trust_tier ?? '—'))}</td><td>${esc((e.tags ?? []).join(','))}</td></tr>`;
        }).join('');
        html(page('memory bank', `<h1>memory bank <small>${entries.length} entries — read-only</small></h1>
<form method="GET" action="/${esc(token)}/"><input type="text" name="q" value="${esc(url.searchParams.get('q') ?? '')}" placeholder="search content/tags"><button type="submit">search</button></form>
<table><tr><th>id</th><th>content</th><th>imp</th><th>tier</th><th>tags</th></tr>${rows}</table>
${filtered.length > 200 ? `<small>showing first 200 of ${filtered.length}</small>` : ''}`));
        return;
      }
      res.writeHead(404, { 'content-security-policy': csp });
      res.end('not found');
    })().catch((err) => {
      // hunt-s2 round-3: error reflection without a content-type header leaves the
      // browser free to sniff text/html — a memory-content-carrying error message
      // would render as markup. Pin text/plain: errors are data, never layout.
      res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8' });
      res.end(String((err as Error).message).slice(0, 200));
    });
  });

  server.listen(port, '127.0.0.1', () => {
    const bound = (server.address() as { port: number }).port;
    console.log(`memory-gui: http://127.0.0.1:${bound}/${token}/  (loopback-only, read-only, zero client JS)`);
  });
  return server;
}
