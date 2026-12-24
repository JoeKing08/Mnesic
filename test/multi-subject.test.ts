/**
 * multi-subject architecture probes (B8 — debt #22 three-part conversion):
 *  ① stream entries carry speaker metadata (credential-grade, operator-bound, never guessed)
 *  ② distiller extraction is subject-aware (per-subject facts, never one fused "user")
 *  ③ recall is requester-aware (requester line + subjects field ride the response)
 * Storage schema was always multi-subject-ready (entities field) — the disease was in
 * the prompts and framing. core physics untouched.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import type { Server } from 'node:http';
import { serveMemoryMcpHttp } from '../src/memory/mcp-http.js';
import { initRemoteChannel } from '../src/memory/delegate-init.js';
import { StreamStore } from '../src/memory/stream-store.js';
import { distillTranscript } from '../src/memory/distiller.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';

async function edgeServer(opts: { speakers?: Record<string, string> } = {}) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-msub-'));
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 });
  if (opts.speakers) {
    fs.writeFileSync(path.join(home, 'speakers.json'), JSON.stringify(opts.speakers), { mode: 0o600 });
  }
  initRemoteChannel(home, 'default', { egress: 'standard' });
  const token = 'msubtoken';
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
  const closeServer = () => { (srv as Server).close(); (srv as Server).closeAllConnections?.(); };
  return { home, call, closeServer };
}

test('MS-L1: edge turns persist credential-grade speaker — speakers.json person-binding wins, bare label is the fallback', async () => {
  const { home, call, closeServer } = await edgeServer({ speakers: { default: 'alice' } });
  try {
    await call('memory_turn', { turn_seq: 1, user_msg_digest: 'alice says hi' });
    const store = new StreamStore(home);
    const beacons = store.listBeacons().filter((b) => !b.includes('collision') && !b.includes('fracture'));
    assert.ok(beacons.length > 0, 'a stream segment exists');
    const entries = entriesAcross(store, beacons);
    assert.ok(entries.length > 0, 'turn persisted');
    assert.equal(entries[0].speaker, 'alice', 'operator-bound person name rides the entry — the last centimeter of channel attribution');
  } finally { closeServer(); fs.rmSync(home, { recursive: true, force: true }); }

  // fallback: no speakers.json — the credential label itself is the speaker
  const second = await edgeServer();
  try {
    await second.call('memory_turn', { turn_seq: 1, user_msg_digest: 'hi' });
    const store = new StreamStore(second.home);
    const entries = entriesAcross(store, store.listBeacons().filter((b) => !b.includes('collision')));
    assert.equal(entries[0]?.speaker, 'default', 'unbound edge channel falls back to credential label — attribution never silent');
  } finally { second.closeServer(); fs.rmSync(second.home, { recursive: true, force: true }); }
});

test('MS-L2: speaker survives the index projection — rebuildIndex never drops the attribution field', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-msub-idx-'));
  try {
    const store = new StreamStore(home);
    const beacon = 'mns-sid-' + 'ab'.repeat(16);
    store.appendWithVerdict({ beacon, turn_seq: 1, user_msg: 'hi there', verbatim: true, speaker: 'alice' });
    store.rebuildIndex();
    const entries = entriesAcross(store, [beacon]);
    assert.equal(entries[0]?.speaker, 'alice', 'full-fidelity read keeps speaker');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('MS-L3: extraction prompt carries the multi-subject rule — fused-"user" extraction is prompt-level forbidden', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-msub-dist-'));
  let captured = '';
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      try { captured = JSON.parse(body).messages?.[0]?.content ?? ''; } catch { /* capture failure is test failure downstream */ }
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ choices: [{ message: { content: '[]' } }] }));
    });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const port = (srv.address() as { port: number }).port;
    process.env.MNS_MEMORY_DISTILL_URL = `http://127.0.0.1:${port}/v1/chat/completions`;
    process.env.MNS_MEMORY_DISTILL_KEY = 'x';
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
    const bank = new MemoryBank(engine);
    await distillTranscript(bank, 'alice: 我偏好深色主题\nassistant: 记住了');
    assert.ok(captured.length > 0, 'extraction endpoint was actually hit — positive control');
    assert.match(captured, /MULTI-SUBJECT RULE/, 'the subject-aware rule rides the prompt');
    assert.match(captured, /never "the user prefers dark themes" when alice/, 'the anti-fusion example rides the prompt');
  } finally {
    delete process.env.MNS_MEMORY_DISTILL_URL;
    delete process.env.MNS_MEMORY_DISTILL_KEY;
    srv.close(); srv.closeAllConnections?.();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('MS-L4: recall response is requester-aware — requester line present when attributed, subjects ride memory lines', async () => {
  const { home, call, closeServer } = await edgeServer({ speakers: { default: 'alice' } });
  try {
    // seed a memory directly through memory_turn+memory_write? simpler: write via the bank is owner-side;
    // the recall face probe only needs SOME memory present — write one through the MCP write path
    const turnText = await call('memory_turn', { turn_seq: 1, user_msg_digest: 'setup turn' });
    const beacon = /beacon: (mns-sid-[0-9a-f]{32})/.exec(turnText)?.[1];
    assert.ok(beacon, 'beacon issued');
    await call('memory_write', { content: 'alice prefers dark themes in all editors', category: 'preference', importance: 500, beacon, targets: ['bank'] });
    const recall = await call('memory_recall', { query: 'dark themes' });
    assert.match(recall, /\[requester: alice /, 'requester line rides the response when the channel is attributed');
    // unattributed-channel counterpart: no requester line, never guessed
  } finally { closeServer(); fs.rmSync(home, { recursive: true, force: true }); }

  const second = await edgeServer();
  try {
    const turnText = await second.call('memory_turn', { turn_seq: 1, user_msg_digest: 'setup' });
    const beacon = /beacon: (mns-sid-[0-9a-f]{32})/.exec(turnText)?.[1]!;
    await second.call('memory_write', { content: 'default prefers keyboard shortcuts', category: 'preference', importance: 500, beacon, targets: ['bank'] });
    const recall = await second.call('memory_recall', { query: 'keyboard' });
    // label fallback still attributes — 'default' IS the credential speaker
    assert.match(recall, /\[requester: default /, 'credential-label fallback still requester-aware');
  } finally { second.closeServer(); fs.rmSync(second.home, { recursive: true, force: true }); }
});

function entriesAcross(store: StreamStore, beacons: string[]): Array<{ speaker?: string; turn_seq: number }> {
  const out: Array<{ speaker?: string; turn_seq: number }> = [];
  for (const b of beacons) {
    for (const e of store.entriesOf(beamFilter(b))) {
      out.push(e as { speaker?: string; turn_seq: number });
    }
  }
  return out;
}
function beamFilter(b: string): string { return b; }
