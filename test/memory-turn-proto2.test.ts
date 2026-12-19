/**
 * proto2 memory_turn/memory_close end-to-end probes (signed v0.3 matrix).
 * Cross-face discipline (xiaoc family lesson): every probe crosses at least two faces —
 * write through the real HTTP edge endpoint, observe through scan/recall/tier evidence.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { serveMemoryMcpHttp } from '../src/memory/mcp-http.js';
import { initRemoteChannel } from '../src/memory/delegate-init.js';
import { openMemoryContext } from '../src/memory/mcp-server.js';

async function edgeServer(label: string) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), `proto2-${label}-`));
  initRemoteChannel(home, 'default', {});
  const token = 'proto2token';
  const tokenFile = path.join(home, 'tokens.json');
  fs.writeFileSync(tokenFile, JSON.stringify({ default: token }), { mode: 0o600 });
  const srv = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
  await new Promise((r) => setTimeout(r, 300));
  const port = (srv.address() as { port: number }).port;
  const call = async (name: string, args: Record<string, unknown>) => {
    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
    });
    const body = (await res.json()) as { result?: { content?: Array<{ text: string }>; isError?: boolean } };
    return body.result?.content?.[0]?.text ?? '';
  };
  return { home, srv, call };
}

function mockExtraction(handler: (body: string) => object): Promise<{ url: string; close: () => void }> {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify(handler(body)));
      });
    });
    srv.listen(0, '127.0.0.1', () => {
      const port = (srv.address() as { port: number }).port;
      resolve({ url: `http://127.0.0.1:${port}/v1/chat/completions`, close: () => { srv.close(); srv.closeAllConnections?.(); } });
    });
  });
}

test('P-T6: server_time present in memory_turn / memory_recall / memory_close responses', async () => {
  const { srv, call } = await edgeServer('t6');
  try {
    const turn = await call('memory_turn', { turn_seq: 1, user_msg_digest: 'user asked about the weather' });
    assert.ok(/\[server_time: \d{4}-\d{2}-\d{2}T/.test(turn), `memory_turn missing server_time: ${turn.slice(0, 120)}`);
    const recall = await call('memory_recall', { query: 'weather' });
    assert.ok(/\[server_time:/.test(recall), 'memory_recall missing server_time');
    const close = await call('memory_close', { final_reply_digest: 'gave the forecast' });
    assert.ok(/\[server_time:/.test(close), 'memory_close missing server_time');
  } finally {
    srv.close();
  }
});

test('P-T1e/P-T2e: turn dedup drops replay honestly; seq gap surfaces in staging line', async () => {
  const { srv, call } = await edgeServer('t12');
  try {
    const first = await call('memory_turn', { turn_seq: 1, user_msg_digest: 'unique fact alpha', prev_reply_hash: 'h1' });
    assert.ok(!first.includes('replay dropped'), 'first ingest accepted');
    const replay = await call('memory_turn', { turn_seq: 1, user_msg_digest: 'unique fact alpha', prev_reply_hash: 'h1' });
    assert.ok(replay.includes('replay dropped'), `replay must be mechanically dropped: ${replay.slice(0, 200)}`);
    const gap = await call('memory_turn', { turn_seq: 7, user_msg_digest: 'jumped far ahead' });
    assert.ok(gap.includes('gap recorded'), `seq jump must be recorded honestly: ${gap.slice(0, 200)}`);
  } finally {
    srv.close();
  }
});

test('P-N4e egress: secret-category and no-egress memories NEVER surface through the edge channel; token shapes redacted', async () => {
  const { home, srv, call } = await edgeServer('n4');
  try {
    // plant directly in the bank (operator-side write, bypasses channel)
    const ctx = openMemoryContext(home);
    ctx.bank.write({ content: 'the api key is sk-ABCDEFGHIJKLMNOPQRSTUVWX rotate weekly', category: 'secret', importance: 500 });
    ctx.bank.write({ content: 'internal deployment topology details', category: 'infra', importance: 500, tags: ['no-egress'] });
    ctx.bank.write({ content: 'user prefers concise answers', category: 'preference', importance: 500 });
    const turn = await call('memory_turn', { turn_seq: 1, user_msg_digest: 'tell me about api key topology preferences' });
    assert.ok(!turn.includes('rotate weekly'), `secret-category content leaked through edge: ${turn.slice(0, 300)}`);
    assert.ok(!turn.includes('deployment topology'), 'no-egress tagged content leaked through edge');
    assert.ok(!turn.includes('sk-ABCDEFGHIJKLMNOPQRSTUVWX'), 'token shape must never egress even embedded');
  } finally {
    srv.close();
  }
});

test('P-N1e/P-N3e: edge-triggered distillation promotes with cap-500 clamp and delegate signing, never owner-self', async () => {
  const { home, srv, call } = await edgeServer('n13');
  const { url, close: closeMock } = await mockExtraction(() => ({
    choices: [{ message: { content: JSON.stringify([
      { content: 'user timezone is Asia-Shanghai confirmed preference', category: 'preference', importance: 999, tags: ['tz'] },
    ]) } }],
  }));
  process.env.THP_MEMORY_DISTILL_URL = url;
  try {
    await call('memory_turn', { turn_seq: 1, user_msg_digest: 'user mentioned being in Shanghai timezone' });
    const closeOut = await call('memory_close', { final_reply_digest: 'acknowledged' });
    assert.ok(closeOut.includes('closed'), 'close accepted');
    // distillation is fire-and-forget async — give it a bounded moment, then scan
    await new Promise((r) => setTimeout(r, 2500));
    const ctx = openMemoryContext(home);
    const promoted = ctx.bank.scan().filter((e) => (e.content ?? '').includes('Asia-Shanghai'));
    assert.ok(promoted.length > 0, 'promotion must land in the bank');
    assert.ok(promoted[0].importance <= 500, `nail-3 clamp: edge promotion importance ${promoted[0].importance} must cap at 500`);
    const tier = (promoted[0] as { trust_tier?: string }).trust_tier;
    assert.notEqual(tier, 'owner_self', 'nail-1: edge promotion must NEVER sign owner-self — provenance lie');
  } finally {
    delete process.env.THP_MEMORY_DISTILL_URL;
    closeMock();
    srv.close();
  }
});

test('P-N2e nail-2 red-green lock: dup-update hitting importance>500 existing memory refuses update, degrades to coexisting entry WITHOUT supersedes', async () => {
  const { home, srv, call } = await edgeServer('n2');
  try {
    // pre-existing operator-grade memory above the seam threshold
    const ctx = openMemoryContext(home);
    const orig = ctx.bank.write({ content: 'user strongly prefers dark mode in all applications', category: 'preference', importance: 600 });
    const { url, close: closeMock } = await mockExtraction(() => ({
      choices: [{ message: { content: JSON.stringify([
        { content: 'user strongly prefers dark mode in all applications', category: 'preference', importance: 400, tags: ['ui'] },
      ]) } }],
    }));
    process.env.THP_MEMORY_DISTILL_URL = url;
    await call('memory_turn', { turn_seq: 1, user_msg_digest: 'user mentioned dark mode again' });
    await call('memory_close', { final_reply_digest: 'noted' });
    await new Promise((r) => setTimeout(r, 2500));
    delete process.env.THP_MEMORY_DISTILL_URL;
    closeMock();
    const scan = ctx.bank.scan();
    const origNow = scan.filter((e) => e.memory_id === orig.memory_id && !e.superseded);
    assert.equal(origNow.length, 1, 'original memory must survive UNTOUCHED — batch inference never rewrites above-500 memories');
    assert.ok((origNow[0].content ?? '').includes('dark mode'), 'original content intact');
        // the coexisting entry must NOT supersede the original
    const superseded = scan.filter((e) => e.memory_id === orig.memory_id && e.superseded);
    assert.equal(superseded.length, 0, 'nail-2 hard rule: no supersedes — supersedes is a recall-shadowing machine, merge is the operator ceremony');
  } finally {
    srv.close();
  }
});

test('P-N5e/P-S1: edge turn digests never appear verbatim in main-bank recall — isolation protects against passive bulk pollution', async () => {
  const { home, srv, call } = await edgeServer('n5');
  try {
    await call('memory_turn', { turn_seq: 1, user_msg_digest: 'xyzzy passive bulk pollution sentinel digest' });
    await call('memory_close', { final_reply_digest: 'done' });
    // staging is ingress-isolated: the raw digest bytes must NOT be a bank entry
    const ctx = openMemoryContext(home);
    const leaked = ctx.bank.scan().filter((e) => (e.content ?? '').includes('xyzzy passive bulk pollution'));
    assert.equal(leaked.length, 0, 'raw turn digests must NEVER land in the main bank — only distilled promotions cross the gate');
    // honest boundary (signed v0.3 text): this probes PASSIVE bulk pollution isolation only.
    // Directed injection defense is the remote_delegated cap + birth ceremony + promotion gate.
  } finally {
    srv.close();
  }
});
