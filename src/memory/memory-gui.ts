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
import { decodePlaybookEnvelope, PLAYBOOK_CATEGORY } from './playbooks.js';
import { StreamStore } from './stream-store.js';
import { lookupByMemory, lookupByStream } from './provenance-index.js';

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
    const baseSecHeaders = {
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      'cache-control': 'no-store',
    };
    const sendPlain = (status: number, text: string, extra?: Record<string, string>) => {
      res.writeHead(status, {
        'content-type': 'text/plain; charset=utf-8',
        ...baseSecHeaders,
        ...extra,
      });
      res.end(text);
    };
    (async () => {
      const hostHeader = String(req.headers.host ?? '').trim();
      if (!/^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i.test(hostHeader)) {
        sendPlain(403, 'forbidden');
        return;
      }
      if (req.headers.origin && !/^(https?:\/\/)?(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i.test(String(req.headers.origin).trim())) {
        sendPlain(403, 'forbidden');
        return;
      }
      if (req.method !== 'GET') {
        // read-only is constructive: write verbs have no route, no handler, no future
        sendPlain(404, 'not found');
        return;
      }
      let url: URL;
      try {
        url = new URL(req.url ?? '/', `http://127.0.0.1:${port}`);
      } catch {
        sendPlain(400, 'bad request');
        return;
      }
      const segs = url.pathname.split('/');
      const reqToken = segs[1] ?? '';
      const tokA = Buffer.from(token);
      const tokB = Buffer.from(reqToken);
      if (tokA.length !== tokB.length || !crypto.timingSafeEqual(tokA, tokB)) {
        sendPlain(404, 'not found');
        return;
      }
      const csp = "default-src 'self'; script-src 'none'; style-src 'unsafe-inline'";
      const html = (body: string) => {
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'content-security-policy': csp,
          ...baseSecHeaders,
        });
        res.end(body);
      };
      const route = url.pathname.slice(token.length + 1) || '/';
      const q = (url.searchParams.get('q') ?? '').toLowerCase();

      const entries = scanAcrossBanks(ctx.engine, ctx.scanSpaces, { view: 'projected' }).filter((e) => !e.forgotten && !e.superseded);
      const filtered = q ? entries.filter((e) => {
        const display = e.category === PLAYBOOK_CATEGORY && e.content
          ? (() => { const d = decodePlaybookEnvelope(e.content); return `${d.slug ?? ''} ${d.when_to_use} ${d.body}`; })()
          : (e.content ?? '');
        return display.toLowerCase().includes(q) || (e.tags ?? []).join(' ').toLowerCase().includes(q);
      }) : entries;
      filtered.sort((a, b) => (b.importance ?? 0) - (a.importance ?? 0));
      let cachedStore: StreamStore | null = null;
      try {
        cachedStore = new StreamStore(home);
      } catch {
        cachedStore = null;
      }

      if (route === '/' || route === '') {
        const rows = filtered.slice(0, 200).map((e) => {
          let rawDisplay = e.content ?? '';
          if (e.category === PLAYBOOK_CATEGORY && rawDisplay) {
            const dec = decodePlaybookEnvelope(rawDisplay);
            rawDisplay = `[playbook:${dec.slug ?? e.memory_id}] ${dec.when_to_use || dec.body}`;
          }
          const content = rawDisplay.replace(/\s+/g, ' ').slice(0, 120);
          const mid = e.memory_id ?? '';
          const prov = mid ? lookupByMemory(home, ctx.scanSpaces, mid, { store: cachedStore }) : { born_from: null, updated_from: [] };
          const provLabel = prov.born_from
            ? `${prov.born_from.origin}${prov.updated_from.length > 0 ? ` (+${prov.updated_from.length})` : ''}`
            : prov.updated_from.length > 0
              ? `updated (${prov.updated_from.length})`
              : '';
          const provCell = provLabel
            ? `<a href="/${esc(token)}/provenance?memory_id=${esc(encodeURIComponent(mid))}">${esc(provLabel)}</a>`
            : '—';
          return `<tr><td>${esc(mid)}</td><td>${esc(content)}</td><td>${e.importance ?? ''}</td><td class="tier">${esc(String(e.trust_tier ?? '—'))}</td><td>${esc((e.tags ?? []).join(','))}</td><td>${provCell}</td></tr>`;
        }).join('');
        html(page('memory bank', `<h1>memory bank <small>${entries.length} entries — read-only</small></h1>
<form method="GET" action="/${esc(token)}/"><input type="text" name="q" value="${esc(url.searchParams.get('q') ?? '')}" placeholder="search content/tags"><button type="submit">search</button></form>
<table><tr><th>id</th><th>content</th><th>imp</th><th>tier</th><th>tags</th><th>provenance</th></tr>${rows}</table>
${filtered.length > 200 ? `<small>showing first 200 of ${filtered.length}</small>` : ''}`));
        return;
      }
      if (route === '/provenance') {
        const mid = (url.searchParams.get('memory_id') ?? '').trim();
        const beacon = (url.searchParams.get('beacon') ?? '').trim();
        const entryId = (url.searchParams.get('entry_id') ?? '').trim();
        // Use non-projected scan so compressed/covered originals remain 'active' rather than falsely 'forgotten'.
        const rawLive = scanAcrossBanks(ctx.engine, ctx.scanSpaces, {}).filter((e) => !e.forgotten && !e.superseded);
        const activeBySpace = new Set(rawLive.map((e) => `${e.space_id ?? 'bank'}\0${e.memory_id}`));
        const statusResolver = (space: string, id: string): 'active' | 'forgotten' =>
          activeBySpace.has(`${space}\0${id}`) ? 'active' : 'forgotten';
        if (mid) {
          const res = lookupByMemory(home, ctx.scanSpaces, mid, { store: cachedStore });
          const fmtRef = (label: string, r: { origin: string; at: string; beacon: string; space: string; source_entries: readonly { entry_id: string; status: string }[] }) => {
            const beaconLink = r.beacon
              ? `<a href="/${esc(token)}/provenance?beacon=${esc(encodeURIComponent(r.beacon))}">${esc(r.beacon)}</a>`
              : '—';
            const entriesHtml = r.source_entries
              .map((se) => `<a href="/${esc(token)}/provenance?entry_id=${esc(encodeURIComponent(se.entry_id))}">${esc(se.entry_id)}</a> (${esc(se.status)})`)
              .join(', ') || '—';
            return `<tr><td>${esc(label)}</td><td>${esc(r.origin)}</td><td>${esc(r.space)}</td><td>${beaconLink}</td><td>${entriesHtml}</td><td>${esc(r.at)}</td></tr>`;
          };
          const rows = [
            ...(res.born_from ? [fmtRef('born_from', res.born_from)] : []),
            ...res.updated_from.map((u, idx) => fmtRef(`updated_from[${idx}]`, u)),
          ].join('');
          html(page(`provenance: ${mid}`, `<h1>provenance for ${esc(mid)}</h1><p><a href="/${esc(token)}/">back to bank</a></p><table><tr><th>link</th><th>origin</th><th>space</th><th>beacon</th><th>stream entries</th><th>at</th></tr>${rows || '<tr><td colspan="6">no provenance recorded</td></tr>'}</table>`));
          return;
        }
        if (beacon || entryId) {
          const res = lookupByStream(
            home,
            ctx.scanSpaces,
            { ...(beacon ? { beacon } : {}), ...(entryId ? { entry_id: entryId } : {}) },
            { statusResolver },
          );
          const fmtArt = (kind: string, a: { memory_id: string; space: string; origin: string; at: string; status: string }) =>
            `<tr><td>${esc(kind)}</td><td><a href="/${esc(token)}/provenance?memory_id=${esc(encodeURIComponent(a.memory_id))}">${esc(a.memory_id)}</a></td><td>${esc(a.space)}</td><td>${esc(a.origin)}</td><td>${esc(a.status)}</td><td>${esc(a.at)}</td></tr>`;
          const rows = [
            ...res.born.map((b) => fmtArt('born', b)),
            ...res.updated.map((u) => fmtArt('updated', u)),
          ].join('');
          const headingTarget = beacon || entryId;
          html(page(`stream provenance: ${headingTarget}`, `<h1>derived artifacts for ${esc(headingTarget)}</h1><p><a href="/${esc(token)}/">back to bank</a></p><table><tr><th>kind</th><th>memory_id</th><th>space</th><th>origin</th><th>status</th><th>at</th></tr>${rows || '<tr><td colspan="6">no derived artifacts recorded</td></tr>'}</table>`));
          return;
        }
      }
      sendPlain(404, 'not found', { 'content-security-policy': csp });
    })().catch((err) => {
      if (res.headersSent || res.writableEnded) return;
      // hunt-s2 round-3: error reflection without a content-type header leaves the
      // browser free to sniff text/html — a memory-content-carrying error message
      // would render as markup. Pin text/plain: errors are data, never layout.
      sendPlain(500, String(err instanceof Error ? err.message : err).slice(0, 200));
    });
  });

  server.headersTimeout = 15_000;
  server.requestTimeout = 35_000;
  server.keepAliveTimeout = 5_000;

  server.listen(port, '127.0.0.1', () => {
    const bound = (server.address() as { port: number }).port;
    console.log(`memory-gui: http://127.0.0.1:${bound}/${token}/  (loopback-only, read-only, zero client JS)`);
  });
  return server;
}
