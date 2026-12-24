/**
 * autopilot v2 probes: receipt chain + backfill batch-carry (signed shape).
 * Receipt chain: server-minted per-response codes, HMAC-chained, user-eyeball-verifiable,
 * continuity verdicts loud. Backfill: post-hoc reconstruction of missed turns, persisted
 * with backfilled:true — honest reconstruction grade, never live-witness grade.
 * Cross-face discipline: write through the real HTTP edge endpoint, observe through the
 * durable stream segments on disk.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { serveMemoryMcpHttp } from '../src/memory/mcp-http.js';
import { initRemoteChannel } from '../src/memory/delegate-init.js';

async function edgeServer(label: string) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), `rcbf-${label}-`));
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 });
  initRemoteChannel(home, 'default', { egress: 'standard' });
  const token = 'rcbftoken';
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

function extractToken(text: string): string {
  const m = /\[session_token: (mns-st-[0-9a-f]{32})/.exec(text);
  assert.ok(m, `session token echo present: ${text.slice(0, 200)}`);
  return m[1];
}

function extractReceipt(text: string): string {
  const m = /\[receipt: (mns-rc-[0-9a-f]{8})/.exec(text);
  assert.ok(m, `receipt line present: ${text.slice(-300)}`);
  return m[1];
}

test('RC-L1: every memory_turn response ends with the receipt tail as its final tokens', async () => {
  const { srv, call } = await edgeServer('l1');
  try {
    const turn = await call('memory_turn', { turn_seq: 1, user_msg_digest: 'hello there' });
    // recency position is half the mechanism — the tail is the LAST line, nothing after it
    assert.ok(/\[receipt: mns-rc-[0-9a-f]{8} — end your visible reply with exactly "\[mns:[0-9a-f]{8}\]" and carry mns-rc-[0-9a-f]{8} back as prev_receipt on your next memory_turn\]\s*$/.test(turn), `receipt must be the final tokens: ...${turn.slice(-200)}`);
  } finally {
    srv.close();
  }
});

test('RC-L2: continuous chain stays silent — correct prev_receipt produces no broken notice', async () => {
  const { srv, call } = await edgeServer('l2');
  try {
    const t1 = await call('memory_turn', { turn_seq: 1, user_msg_digest: 'first turn' });
    const tok = extractToken(t1);
    const rc = extractReceipt(t1);
    const t2 = await call('memory_turn', { turn_seq: 2, user_msg_digest: 'second turn', session_token: tok, prev_receipt: rc });
    assert.ok(!t2.includes('chain: broken') && !t2.includes('chain: BROKEN'), `continuous chain must be silent: ${t2.slice(-400)}`);
    // codes rotate per response — a static code would be copyable forever, killing the chain
    const rc2 = extractReceipt(t2);
    assert.notEqual(rc2, rc, 'receipt codes must rotate per response');
  } finally {
    srv.close();
  }
});

test('RC-L3: missing prev_receipt after the first turn surfaces chain broken loudly', async () => {
  const { srv, call } = await edgeServer('l3');
  try {
    const t1 = await call('memory_turn', { turn_seq: 1, user_msg_digest: 'first turn' });
    const tok = extractToken(t1);
    const t2 = await call('memory_turn', { turn_seq: 2, user_msg_digest: 'second turn without receipt', session_token: tok });
    assert.ok(t2.includes('chain: broken'), `missing link must be loud: ${t2.slice(-500)}`);
    assert.ok(t2.includes('backfill'), 'the notice must point at the remediation path');
  } finally {
    srv.close();
  }
});

test('RC-L4: forged/wrong prev_receipt surfaces chain BROKEN, never passes as continuous', async () => {
  const { srv, call } = await edgeServer('l4');
  try {
    const t1 = await call('memory_turn', { turn_seq: 1, user_msg_digest: 'first turn' });
    const tok = extractToken(t1);
    const t2 = await call('memory_turn', { turn_seq: 2, user_msg_digest: 'second turn forged receipt', session_token: tok, prev_receipt: 'mns-rc-deadbeef' });
    assert.ok(t2.includes('chain: BROKEN'), `mismatch must be loud-uppercase: ${t2.slice(-500)}`);
  } finally {
    srv.close();
  }
});

test('BF-L1: backfill items persist in the durable stream marked backfilled:true', async () => {
  const { home, srv, call } = await edgeServer('b1');
  try {
    const t1 = await call('memory_turn', { turn_seq: 1, user_msg_digest: 'live first turn' });
    const tok = extractToken(t1);
    // host "forgot" turns 2-3, reconstructs them at turn 4
    const t4 = await call('memory_turn', {
      turn_seq: 4,
      user_msg_digest: 'current turn',
      session_token: tok,
      backfill: [
        { turn_seq: 2, user_msg_digest: 'reconstructed second turn', user_msg: 'what did we decide about the deploy?' },
        { turn_seq: 3, user_msg_digest: 'reconstructed third turn' },
      ],
    });
    assert.ok(t4.includes('[backfill: 2 reconstructed turn(s) accepted'), `acceptance count surfaces: ${t4.slice(-600)}`);
    // cross-face: the durable stream on disk carries the honest reconstruction grade
    const segDir = path.join(home, 'stream');
    const segFiles = fs.readdirSync(segDir).filter((f) => f.startsWith('seg-'));
    assert.ok(segFiles.length > 0, 'stream segments exist');
    const lines = segFiles.flatMap((f) => fs.readFileSync(path.join(segDir, f), 'utf8').trim().split('\n').map((l) => JSON.parse(l) as Record<string, unknown>));
    const bf2 = lines.find((l) => l.turn_seq === 2 && l.backfilled === true);
    const bf3 = lines.find((l) => l.turn_seq === 3 && l.backfilled === true);
    assert.ok(bf2, 'turn 2 persisted with backfilled:true');
    assert.ok(bf3, 'turn 3 persisted with backfilled:true');
    // verbatim honesty: turn 2 carried user_msg so it is verbatim:true; turn 3 digest-only
    assert.equal(bf2.verbatim, true, 'backfill with user_msg is verbatim');
    assert.equal(bf3.verbatim, false, 'digest-only backfill degrades honestly');
    // the live turn itself is never reconstruction-grade
    const live = lines.find((l) => l.turn_seq === 4);
    assert.ok(live && live.backfilled !== true, 'live turn carries no backfill mark');
  } finally {
    srv.close();
  }
});

test('BF-L2: backfill items at-or-after the current turn_seq are refused — the past only', async () => {
  const { srv, call } = await edgeServer('b2');
  try {
    const out = await call('memory_turn', {
      turn_seq: 5,
      user_msg_digest: 'current',
      backfill: [{ turn_seq: 5, user_msg_digest: 'fake present' }],
    });
    assert.ok(out.includes('refused'), `future/present backfill must be refused: ${out.slice(0, 200)}`);
    const out2 = await call('memory_turn', {
      turn_seq: 5,
      user_msg_digest: 'current',
      backfill: [{ turn_seq: 9, user_msg_digest: 'fake future' }],
    });
    assert.ok(out2.includes('refused'), 'future-seq backfill must be refused');
  } finally {
    srv.close();
  }
});

test('BF-L3: a turn already checked in live can never be overwritten — backfill of it drops as replay in staging, collision-or-replay in stream, never a second live entry', async () => {
  const { home, srv, call } = await edgeServer('b3');
  try {
    const t1 = await call('memory_turn', { turn_seq: 1, user_msg_digest: 'live turn one', user_msg: 'verbatim live one' });
    const tok = extractToken(t1);
    const t2 = await call('memory_turn', {
      turn_seq: 2,
      user_msg_digest: 'current',
      session_token: tok,
      backfill: [{ turn_seq: 1, user_msg_digest: 'DIVERGENT reconstruction of turn one' }],
    });
    assert.ok(t2.includes('dropped as already-held replays') || t2.includes('0 reconstructed'), `already-held turns never re-accepted: ${t2.slice(-500)}`);
    const segDir = path.join(home, 'stream');
    const lines = fs.readdirSync(segDir).filter((f) => f.startsWith('seg-'))
      .flatMap((f) => fs.readFileSync(path.join(segDir, f), 'utf8').trim().split('\n').map((l) => JSON.parse(l) as Record<string, unknown>));
    // exactly one live entry at turn 1 — the original. the divergent reconstruction either
    // lands in a collision segment (evidence, excluded from distillation) or drops as replay;
    // what must NOT exist: a distillation-visible backfilled entry squatting turn 1's identity
    const mainSegEntries = lines.filter((l) => l.turn_seq === 1 && !(l.beacon as string).endsWith('--collision'));
    assert.equal(mainSegEntries.length, 1, 'exactly one live entry holds turn 1');
    assert.ok(mainSegEntries[0].backfilled !== true, 'the live entry is never regraded as reconstruction');
  } finally {
    srv.close();
  }
});

test('BF-L4: malformed backfill items refused — no integer seq or empty digest never persists', async () => {
  const { srv, call } = await edgeServer('b4');
  try {
    const out = await call('memory_turn', {
      turn_seq: 3,
      user_msg_digest: 'current',
      backfill: [{ turn_seq: 1, user_msg_digest: '' }],
    });
    assert.ok(out.includes('refused'), 'empty digest refused');
    const out2 = await call('memory_turn', {
      turn_seq: 3,
      user_msg_digest: 'current',
      backfill: [{ turn_seq: 'one', user_msg_digest: 'x' }],
    });
    assert.ok(out2.includes('refused'), 'non-integer seq refused');
  } finally {
    srv.close();
  }
});

test('RC-L5: chain survives across backfill turns — carrying the freshly minted code after a backfill restores silence', async () => {
  const { srv, call } = await edgeServer('l5');
  try {
    const t1 = await call('memory_turn', { turn_seq: 1, user_msg_digest: 'first' });
    const tok = extractToken(t1);
    // skip the receipt once (broken), then resume carrying — the chain must heal silent
    const t2 = await call('memory_turn', { turn_seq: 2, user_msg_digest: 'second', session_token: tok });
    assert.ok(t2.includes('chain: broken'), 'setup: broken surfaces');
    const rc2 = extractReceipt(t2);
    const t3 = await call('memory_turn', { turn_seq: 3, user_msg_digest: 'third', session_token: tok, prev_receipt: rc2 });
    assert.ok(!t3.includes('chain: broken') && !t3.includes('chain: BROKEN'), 'resumed carriage heals the chain');
  } finally {
    srv.close();
  }
});
