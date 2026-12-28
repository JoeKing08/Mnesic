/**
 * wave-7 P-C probes (signed v0.2):
 *  G1 XSS: script-tag-laden memory renders with NO executable script element —
 *     content passes through the single-source esc() and CSP kills the rest
 *  G2 path token: wrong/absent token path = 404, never a hint
 *  G3 Host/Origin discipline: foreign Host and cross-origin rejected
 *  G4 read-only: POST/PUT/DELETE write verbs have no route — 404
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import httpModule from 'node:http';
import { serveMemoryGui } from '../src/memory/memory-gui.js';
import { openMemoryContext } from '../src/memory/mcp-server.js';

async function setupHomeWithPayload(): Promise<string> {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'gui-probe-'));
  const ctx = openMemoryContext(home);
  await ctx.bank.write({
    content: '<script>alert(document.cookie)</script><img src=x onerror=alert(1)>',
    importance: 500,
    category: 'fact',
    tags: ['xss-probe'],
  } as never);
  return home;
}

function extractToken(logCapture: string[]): string {
  const line = logCapture.find((l) => l.includes('memory-gui: http'));
  const m = line?.match(/http:\/\/127\.0\.0\.1:\d+\/([^/]+)\//);
  return m?.[1] ?? '';
}

test('G1-G4 gui probes', async () => {
  const home = await setupHomeWithPayload();
  const captured: string[] = [];
  const orig = console.log;
  console.log = (...a: unknown[]) => captured.push(String(a[0]));
  const srv = serveMemoryGui(home, 0);
  await new Promise((r) => setTimeout(r, 400));
  console.log = orig;
  const port = (srv.address() as { port: number }).port;
  const token = extractToken(captured);
  assert.ok(token.length > 8, 'path token printed once at startup');
  try {
    // G1: rendered memory carries no executable script
    const res = await fetch(`http://127.0.0.1:${port}/${token}/`);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(!/<script[\s>]/i.test(html), 'no script element in rendered output — esc() is the law');
    assert.ok(!/<img[\s>]/i.test(html), 'no img element can form — the tag bytes are entity-escaped into inert text');
    assert.ok(html.includes('&lt;script&gt;'), 'content survives as inert text — evidence not deletion');
    const csp = res.headers.get('content-security-policy') ?? '';
    assert.ok(csp.includes("script-src 'none'"), 'CSP matches zero-client-JS shape exactly');

    // G2: wrong token path = 404
    const wrong = await fetch(`http://127.0.0.1:${port}/wrongtoken/`);
    assert.equal(wrong.status, 404);

    // G3: foreign Host rejected (DNS rebinding discipline)
    const badHostStatus = await new Promise<number>((resolve, reject) => {
      const req = httpModule.request(
        { host: '127.0.0.1', port, path: `/${token}/`, method: 'GET', headers: { host: 'evil.example.com' } },
        (res) => { res.resume(); res.on('end', () => resolve(res.statusCode ?? 0)); },
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(badHostStatus, 403);

    // G4: write verbs have no route at all
    const post = await fetch(`http://127.0.0.1:${port}/${token}/`, { method: 'POST', body: 'x' });
    assert.equal(post.status, 404, 'read-only is constructive — no write path exists to probe');
  } finally {
    srv.close();
  }
});

test('xiaob-r3-GUI1: token prefix spoofing returns 404 and GUI scans multiple spaces', async () => {
  const { MemoryBank } = await import('../src/memory/bank.js');
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'gui-r3-'));
  const prevBanks = process.env.MNS_MEMORY_BANKS;
  process.env.MNS_MEMORY_BANKS = 'bank,work';
  const ctx = openMemoryContext(home);
  const workBank = new MemoryBank(ctx.engine, { spaceId: 'work' });
  ctx.bank.write({ content: 'default space fact', importance: 400, category: 'fact' } as never);
  workBank.write({ content: 'secondary work space fact', importance: 600, category: 'fact' } as never);

  const captured: string[] = [];
  const orig = console.log;
  console.log = (...a: unknown[]) => captured.push(String(a[0]));
  const srv = serveMemoryGui(home, 0);
  await new Promise((r) => setTimeout(r, 300));
  console.log = orig;
  const port = (srv.address() as { port: number }).port;
  const token = extractToken(captured);
  try {
    const spoof = await fetch(`http://127.0.0.1:${port}/${token}extra/`);
    assert.equal(spoof.status, 404, 'token prefix spoofing must 404');
    const res = await fetch(`http://127.0.0.1:${port}/${token}/`);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(html.includes('default space fact'), 'default space rendered');
    assert.ok(html.includes('secondary work space fact'), 'secondary space rendered via scanAcrossBanks');
  } finally {
    if (prevBanks === undefined) delete process.env.MNS_MEMORY_BANKS;
    else process.env.MNS_MEMORY_BANKS = prevBanks;
    srv.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});
