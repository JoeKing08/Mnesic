/**
 * memory-gui runtime probes (hunt-s2 round-3): the XSS posture was lint-locked
 * statically but never fired at runtime — vacuum-green family. Positive control
 * first (content renders), then the escape/host/origin teeth.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { serveMemoryGui } from '../src/memory/memory-gui.js';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);

test('GUI-R1: memory content renders escaped end-to-end — positive control then XSS teeth', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-gui-'));
  try {
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
    const bank = new MemoryBank(engine);
    bank.write({ content: 'plain fact renders fine', category: 'fact', importance: 300 });
    bank.write({ content: '<script>alert(1)</script><img src=x onerror=alert(2)>', category: 'fact', importance: 300 });
    // capture the one-time console print to recover the URL token — the positive
    // control cannot fire blind, and a probe that cannot fire is vacuum-green
    const origLog = console.log;
    let printed = '';
    console.log = (msg: unknown) => { printed += String(msg); };
    const srv = serveMemoryGui(home, 0);
    await new Promise((r) => setTimeout(r, 400));
    console.log = origLog;
    const port = (srv.address() as { port: number }).port;
    const tokenMatch = printed.match(/127\.0\.0\.1:\d+\/([A-Za-z0-9_-]+)\//);
    assert.ok(tokenMatch, `token recovered from boot print (got: ${printed.slice(0, 120)})`);
    const token = tokenMatch[1];
    try {
      // positive control FIRST: legitimate content must render — the page is alive
      const page1 = await fetch(`http://127.0.0.1:${port}/${token}/`);
      assert.equal(page1.status, 200, 'token path serves');
      const body = await page1.text();
      assert.ok(body.includes('plain fact renders fine'), 'positive control: plain memory content renders');
      // XSS teeth: the payload must be escaped byte-for-byte — no live script tags
      assert.equal(body.includes('<script>alert(1)</script>'), false, 'script tag never survives escaping');
      assert.ok(body.includes('&lt;script&gt;'), 'payload present but entity-escaped');
      assert.equal(body.includes('onerror=alert'), true, 'text of payload visible as inert text');
      assert.equal(body.includes('<img src=x'), false, 'img tag never survives');
      // CSP & hardening headers present (referrer-policy prevents bearer token leak)
      assert.match(page1.headers.get('content-security-policy') ?? '', /script-src 'none'/, 'CSP zero-script posture');
      assert.equal(page1.headers.get('referrer-policy'), 'no-referrer', 'referrer-policy suppresses token leakage');
      assert.equal(page1.headers.get('x-content-type-options'), 'nosniff', 'nosniff header present');
      assert.equal(page1.headers.get('cache-control'), 'no-store', 'no-store prevents disk caching of bank content');
      assert.equal(srv.headersTimeout, 15_000, 'headersTimeout configured');
      assert.equal(srv.requestTimeout, 35_000, 'requestTimeout configured');
      // negative controls on the gates
      const noToken = await fetch(`http://127.0.0.1:${port}/`);
      assert.equal(noToken.status, 404, 'no-token path refused');
      assert.equal(noToken.headers.get('x-content-type-options'), 'nosniff', '404 carries nosniff');
      // hunt-s2 probe-harness lesson: undici fetch silently DROPS the host header
      // (forbidden-header list) — the first version of this probe was vacuum-green
      // against the host gate. Raw http.request is the honest harness.
      const rawGet = (headers: Record<string, string>): Promise<number> => new Promise((resolve, reject) => {
        const req = (require('node:http') as typeof import('node:http')).request(
          { host: '127.0.0.1', port, path: `/${token}/`, method: 'GET', headers },
          (res) => { res.resume(); res.on('end', () => resolve(res.statusCode ?? 0)); },
        );
        req.on('error', reject);
        req.end();
      });
      assert.equal(await rawGet({ host: 'evil.com' }), 403, 'foreign host header rejected even with valid token');
      assert.equal(await rawGet({ host: '127.0.0.1:' + String(port) }), 200, 'positive control: legitimate host passes the gate');
      assert.equal(await rawGet({ host: 'LOCALHOST:' + String(port), origin: 'http://LocalHost:' + String(port) }), 200, 'case-insensitive loopback host/origin accepted');
      assert.equal(await rawGet({ origin: 'https://evil.com' }), 403, 'cross-origin rejected');
      const post = await fetch(`http://127.0.0.1:${port}/${token}/`, { method: 'POST' });
      assert.equal(post.status, 404, 'write verbs constructively absent');
    } finally {
      srv.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});
