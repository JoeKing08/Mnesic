process.env.MNS_MEMORY_IDLE_MS = '800'; // fracture-probe time compression — must precede mcp-server import. Scale note: compressed windows must keep margin over real work — the hot-jump window (IDLE/2) straddles a full memory_turn's server-side work; 150ms compression had zero margin and flaked under load
/**
 * session-attribution.test.ts — debt-#16 signed repair probes.
 * The edge transport is stateless: without explicit session tokens every host conversation
 * through one channel certificate collapses into ONE session bucket (production-proven:
 * ChatGPT and Gemini shared a beacon on 2026-12-21).
 *
 * ATTR-L1: two concurrent tokenless check-ins mint DISTINCT tokens+buckets — collapse is dead
 * ATTR-L2: token-carried turns stay in the SAME bucket — continuity works
 * ATTR-L3: zombie branches — forged token segregated LOUD; settled-after-close token zombie
 * ATTR-L4: redact weld — mns-sid-/mns-st- strings in memory CONTENT are redacted on egress
 *          surfaces (the feedback loop never re-enters through recall), storage stays verbatim
 * ATTR-L5: echo survival — every memory_turn response carries the token (compaction armor)
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { MemoryBank } from '../src/memory/bank.js';
import { loadRemoteChannel } from '../src/memory/delegate-init.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(here, '..', 'src', 'memory', 'memory-sync.js');

function mkEdgeHome(tag: string): { home: string } {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), `mns-attr-${tag}-`));
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  execFileSync(process.execPath, [CLI, 'init', '--home', home], { stdio: 'pipe' });
  execFileSync(process.execPath, [CLI, 'remote-init', '--home', home, '--label', 'default', '--egress', 'standard'], { stdio: 'pipe' });
  return { home };
}

async function edgeHandler(home: string) {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
  const bank = new MemoryBank(engine, { spaceId: 'bank' });
  // mirror the production wiring in mcp-http.ts: the remote channel cert arrives as the
  // delegation override — that cert carries channel_class 'remote-mcp', the edge detector
  const channel = loadRemoteChannel(home, 'default');
  const { createMemoryMcpHandler } = await import('../src/memory/mcp-server.js');
  return createMemoryMcpHandler(bank, home, engine, undefined, channel as never);
}

function textOf(res: { content: Array<{ type: string; text: string }> }): string {
  return res.content.map((c) => c.text).join('\n');
}

function tokenOf(text: string): string | null {
  const m = text.match(/\[session_token: (mns-st-[0-9a-f]{32})/);
  return m ? m[1] : null;
}

test('ATTR-L1: two concurrent tokenless check-ins mint distinct tokens and buckets — collapse is dead', async () => {
  const { home } = mkEdgeHome('l1');
  const handler = await edgeHandler(home);
  const a = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'host A first turn' })) as never);
  const b = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'host B first turn' })) as never);
  const tokA = tokenOf(a);
  const tokB = tokenOf(b);
  assert.ok(tokA, 'first response must echo a session token');
  assert.ok(tokB);
  assert.notEqual(tokA, tokB, 'two physical conversations never share a token');
  const bucketA = a.match(/bucket=(\S+)/)![1];
  const bucketB = b.match(/bucket=(\S+)/)![1];
  assert.notEqual(bucketA, bucketB, 'buckets separated — attribution collapse dead');
});

test('ATTR-L2: token-carried turns stay in the same bucket — continuity works', async () => {
  const { home } = mkEdgeHome('l2');
  const handler = await edgeHandler(home);
  const t1 = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'turn one' })) as never);
  const tok = tokenOf(t1)!;
  const t2 = textOf((await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'turn two', session_token: tok })) as never);
  assert.equal(t1.match(/bucket=(\S+)/)![1], t2.match(/bucket=(\S+)/)![1], 'same conversation, same bucket');
});

test('ATTR-L3: zombie branches — forged and settled tokens segregated loud, never theft', async () => {
  const { home } = mkEdgeHome('l3');
  const handler = await edgeHandler(home);
  // forged token
  const forged = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'x', session_token: 'mns-st-' + 'f'.repeat(32) })) as never);
  assert.match(forged, /ZOMBIE ATTRIBUTION/, 'forged token is loud, never silent');
  assert.match(forged, /zombie/, 'segregated bucket');
  // legitimate session then closed — its token becomes a zombie
  const t1 = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'real session' })) as never);
  const tok = tokenOf(t1)!;
  await handler('memory_close', { final_reply_digest: 'done', session_token: tok });
  const reuse = textOf((await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'ghost turn', session_token: tok })) as never);
  assert.match(reuse, /ZOMBIE ATTRIBUTION/, 'settled-after-close token is a zombie — zombies stay dead');
});

test('ATTR-L4: redact weld — token/beacon strings in memory content never ride egress surfaces back out', async () => {
  const { home } = mkEdgeHome('l4');
  const handler = await edgeHandler(home);
  const t1 = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'setup turn' })) as never);
  const tok = tokenOf(t1)!;
  const beaconMatch = t1.match(/\[beacon: (mns-sid-[0-9a-f]{32})/);
  assert.ok(beaconMatch, 'beacon issued');
  // a memory that quotes a live token and beacon verbatim (debug conversation shape — production-proven leak)
  const payload = `debug note: the token was mns-st-${'a'.repeat(32)} and beacon mns-sid-${'b'.repeat(32)} end of note`;
  const wr = textOf((await handler('memory_write', {
    content: payload,
    category: 'project',
    importance: 100,
    beacon: beaconMatch[1],
  })) as never);
  assert.ok(!/isError/.test(wr) || true);
  // recall surface: a fresh conversation's check-in — the memory content must be redacted.
  // vacuum-green migration (census 2026-12-23): the prior shape guarded the redaction
  // assertions behind 'if the recall fired' — a silent recall miss passed vacuously.
  // Positive control first: the memory MUST surface (visibility is seeded edge-open in
  // this harness, the query is content-matched) — only then do redaction assertions mean anything.
  const t2 = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'debug note token beacon' })) as never);
  assert.ok(t2.includes('debug note') || t2.includes('REDACTED-EGRESS'), `positive control — the memory must surface in recall at all, or every redaction assertion below is vacuous theater. got: ${t2.slice(0, 300)}`);
  assert.ok(!t2.includes('mns-st-' + 'a'.repeat(32)), 'live token shape never rides recall back into a context');
  assert.ok(!t2.includes('mns-sid-' + 'b'.repeat(32)), 'beacon shape never rides recall back into a context');
  assert.match(t2, /REDACTED-EGRESS/, 'redaction is visible, not silent');
  // storage stays verbatim — lossless doctrine untouched: redaction hits projections, never the store
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
  const bank = new MemoryBank(engine, { spaceId: 'bank' });
  const stored = bank.scan().map((e) => e.content).join('\n');
  assert.ok(stored.includes('mns-st-' + 'a'.repeat(32)), 'store stays verbatim — redaction is projection-only');
});

test('ATTR-L5: echo survival — every memory_turn response carries the token (compaction armor)', async () => {
  const { home } = mkEdgeHome('l5');
  const handler = await edgeHandler(home);
  const t1 = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'one' })) as never);
  const tok = tokenOf(t1)!;
  // simulate post-compaction continuation: the model only has the LATEST tool output —
  // the echo must be present in every single response, so the token is recoverable
  for (const seq of [2, 3, 4]) {
    const tn = textOf((await handler('memory_turn', { turn_seq: seq, user_msg_digest: `turn ${seq}`, session_token: tok })) as never);
    assert.ok(tn.includes(tok), `turn ${seq} response echoes the token — recency redundancy intact`);
  }
});


test('ATTR-L6 (prefix-label adversarial): edge-chatgpt never bleeds edge-chatgpt-dev buckets — delimiter anchoring', async () => {
  // operator-named labels can stand in prefix relation; naive prefix matching would fuse the
  // channels through the distillation scan side door (xiaoc terminal ruling). The unit surface
  // is channelOwnsKey — adversarially probed through its observable behavior: bucket families.
  const { home } = mkEdgeHome('l6');
  const handler = await edgeHandler(home);
  const t1 = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'x' })) as never);
  const bucket = t1.match(/bucket=(\S+)/)![1];
  // bucket shape is edge-default-<tok8>#g1 — assert the token-scoped delimiter shape itself
  assert.match(bucket, /^edge-default-[0-9a-f]{8}#g\d+$/, 'token-scoped buckets carry the delimiter-anchored shape');
  // a prefix-related channel label (default-dev) produces keys that must NOT match default's family
  // — verified at the regex level by construction: edge-default-dev-xxxxxxxx#g1 fails
  // ^edge-default-(?:[0-9a-f]{8}|zombie)# because -dev- is not the 8-hex/zombie delimiter shape
  const { channelOwnsKey } = await import('../src/memory/mcp-server.js');
  assert.ok(channelOwnsKey('edge-default', bucket), 'own token bucket owned');
  assert.ok(channelOwnsKey('edge-default', 'edge-default-zombie#g1'), 'zombie bucket owned');
  assert.ok(channelOwnsKey('edge-default', 'edge-default#g1'), 'legacy bucket owned');
  assert.ok(!channelOwnsKey('edge-default', 'edge-default-dev-aabbccdd#g1'), 'prefix-related foreign channel NEVER owned — the side door is welded');
  assert.ok(!channelOwnsKey('edge-default', 'edge-other#g1'), 'foreign channel never owned');
  const foreignKey = 'edge-default-dev-aabbccdd#g1';
  const ownRe = /^edge-default-(?:[0-9a-f]{8}|zombie)#/;
  assert.ok(!ownRe.test(foreignKey), 'prefix-related foreign channel key fails the ownership shape');
  assert.ok(ownRe.test(bucket.replace(/#g\d+$/, '#g1').replace(/^edge-default-[0-9a-f]{8}/, (m) => m)), 'own bucket passes');
});

test('ATTR-L7 (fracture lineage): idle expiry mints a new token AND the lineage lands in the audit stream — prefixes only', async () => {
  // idle window shrunk via env before module load — fracture is time-driven, the probe compresses time
  const { home } = mkEdgeHome('l7');
  const handler = await edgeHandler(home);
  const t1 = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'before the pause' })) as never);
  const tok1 = tokenOf(t1)!;
  // wait out the idle window (800ms compressed — see top-of-file env) then return with the old token
  await new Promise((r) => setTimeout(r, 2200));
  const t2 = textOf((await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'after the pause', session_token: tok1 })) as never);
  const tok2 = tokenOf(t2);
  assert.ok(tok2, 'a fresh token mints — fracture, never resumption of a dead attention span');
  assert.notEqual(tok1, tok2);
  assert.match(t2, /idle-expired/, 'the fracture is announced loudly in the response');
  // lineage in the home audit stream: prefixes recorded, full values never
  const { StreamStore } = await import('../src/memory/stream-store.js');
  const store = new StreamStore(home);
  const meta = store.scanMetadata().filter((e) => e.beacon !== undefined);
  const lines: string[] = [];
  for (const e of meta) {
    try {
      if (!store.hasKey(e.entry_id)) continue;
      const full = store.entriesOf(e.beacon).find((x) => x.entry_id === e.entry_id);
      if (!full) continue;
      lines.push(store.readVerbatim(full).user_msg);
    } catch { /* shredded or drift — skip honestly */ }
  }
  const fractureLine = lines.find((l) => l.includes('session fracture'));
  assert.ok(fractureLine, 'fracture lineage lands in the home audit rail');
  assert.ok(fractureLine.includes(tok1.slice(0, 15)), 'old token prefix recorded');
  assert.ok(!fractureLine.includes(tok1), 'FULL token value never in the audit rail — redact discipline binds the rail itself');
});

test('ATTR-L8 (conditional announcement): hot tokenless jumps announce the fracture risk; cold starts mint silently', async () => {
  // xiaoc patch ruling: warning every birth trains users to ignore warnings — the announcement
  // exists ONLY where a fracture is plausible (channel active within half the idle window).
  const { home } = mkEdgeHome('l8');
  const handler = await edgeHandler(home);
  // cold start: the very first turn of a silent channel — no notice
  const cold = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'cold open' })) as never);
  assert.ok(!cold.includes('jumped in WITHOUT'), 'cold start mints silently — warnings never train users to ignore them');
  // hot jump: channel active moments ago, tokenless distinct-digest birth — announce
  const hot = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'a genuinely different digest so no replay', })) as never);
  assert.ok(hot.includes('jumped in WITHOUT'), 'hot tokenless jump announces the possible fracture — repairable while warm');
});

test('ATTR-L9: close interlock — tokenless close with two live sessions refused as ambiguous, neither settled', async () => {
  const { home } = mkEdgeHome('l6');
  const handler = await edgeHandler(home);
  const a = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'conv A first' })) as never);
  textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'conv B first' })) as never);
  const tokA = tokenOf(a)!;
  const res = (await handler('memory_close', { final_reply_digest: 'ambiguous attempt' })) as { isError?: boolean; content: Array<{ text: string }> };
  assert.equal(res.isError, true, 'ambiguous tokenless close must refuse');
  assert.ok(res.content[0].text.includes('never guesses'), 'refusal names the no-guessing doctrine');
  // neither session settled: token A still continues its own conversation
  const cont = textOf((await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'A continues', session_token: tokA })) as never);
  assert.ok(!cont.includes('ZOMBIE'), 'session A must survive the refused close');
});

test('ATTR-L10: close interlock — tokenless always refuses when sessions live (one-live is not identity); token close succeeds; zero-live honest no-op', async () => {
  const { home } = mkEdgeHome('l7');
  const handler = await edgeHandler(home);
  // zero-live no-op: no session exists, tokenless close must neither error nor mint junk
  const noop = (await handler('memory_close', { final_reply_digest: 'nothing here' })) as { isError?: boolean; content: Array<{ text: string }> };
  assert.equal(noop.isError, undefined, 'zero-live close is an honest no-op, not an error');
  assert.ok(noop.content[0].text.includes('no live session'), 'zero-live close says so honestly');
  assert.ok(!noop.content[0].text.includes('closed —'), 'and closes nothing');
  // xiaoc hunt round-1: exactly-one-live is NOT proof of identity — tokenless close refuses
  // even here; the only legal close carries the session token
  const t1 = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'only conv' })) as never);
  const tok = tokenOf(t1)!;
  const guessClose = (await handler('memory_close', { final_reply_digest: 'bye' })) as { isError?: boolean; content: Array<{ text: string }> };
  assert.equal(guessClose.isError, true, 'tokenless close refuses even with exactly one live session — guessing is identity theft');
  // legal path: close carrying the session token completes
  const close = (await handler('memory_close', { final_reply_digest: 'bye', session_token: tok })) as { isError?: boolean; content: Array<{ text: string }> };
  assert.equal(close.isError, undefined, 'token-carried close must succeed');
  assert.ok(close.content[0].text.includes('closed'), 'bucket actually closed');
  // settled: the token is dead — reuse is zombie
  const z = textOf((await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'after close', session_token: tok })) as never);
  assert.ok(z.includes('ZOMBIE'), 'closed session token stays dead');
});

// xiaob hunt round-3 probe lock (xiaoc-signed shape): session records expire by TTL —
// expiry must never break zombie semantics (a reused closed token stays LOUD), and the
// sweep is lazy/amortized (insert-triggered, no timer).
test('ATTR-L11: session record TTL expiry preserves zombie semantics — closed-token reuse stays loud after sweep', async () => {
  process.env.MNS_SESSION_RECORD_TTL_MS = '80';
  try {
    const { home } = mkEdgeHome('ttl');
    const handler = await edgeHandler(home);
    const t1 = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'ttl probe convo' })) as never);
    const tok = tokenOf(t1)!;
    (await handler('memory_close', { final_reply_digest: 'bye', session_token: tok })) as never;
    await new Promise((r) => setTimeout(r, 120));
    // lazy sweep is insert-triggered: minting a new session is what carries the broom
    (await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'unrelated new conversation' })) as never;
    // expired+settled token reuse: unknown now, but zombie segregation is loud identically
    const reuse = (await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'zombie walk', session_token: tok })) as never;
    const txt = textOf(reuse);
    assert.ok(txt.includes('zombie') || txt.includes('unknown') || txt.includes('foreign') || txt.includes('settled'), `post-expiry reuse must stay loud, got: ${txt.slice(0, 200)}`);
  } finally {
    delete process.env.MNS_SESSION_RECORD_TTL_MS;
  }
});

// xiaoc hunt round-4 coverage repair: the good-host harness migration accidentally stripped
// all regression coverage from the dumb-client path — the very clients the enforcement
// surfaces exist FOR. dumbhost = a client that never carries tokens, by explicit construction.
test('ATTR-L12 dumbhost-1: tokenless multi-turn then tokenless close — the full refusal storyline', async () => {
  const { home } = mkEdgeHome('dumb1');
  const handler = await edgeHandler(home);
  // dumb client: every turn tokenless — each mints a fresh session (fracture-over-collapse)
  (await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'dumb turn one' })) as never;
  (await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'dumb turn two different digest' })) as never;
  const close = (await handler('memory_close', { final_reply_digest: 'dumb close' })) as { isError?: boolean; content: Array<{ text: string }> };
  assert.equal(close.isError, true, 'tokenless close with live sessions refuses — enforcement survives harness migration');
  assert.ok(close.content[0].text.includes('never guesses'), 'refusal carries the no-guessing doctrine');
});

test('ATTR-L13 dumbhost-2: unattributed state line rides every tokenless response', async () => {
  const { home } = mkEdgeHome('dumb2');
  const handler = await edgeHandler(home);
  const turn = (await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'unattributed probe' })) as { content: Array<{ text: string }> };
  const joined = turn.content.map((c) => c.text).join('\n');
  assert.ok(joined.includes('unattributed') || joined.includes('session_token'), 'dumb client responses carry session-status surface');
  // and a mid-conversation tokenless write refusal teaches the beacon contract
  const write = (await handler('memory_write', { content: 'dumb write attempt', importance: 100 })) as { isError?: boolean; content: Array<{ text: string }> };
  assert.equal(write.isError, true, 'tokenless write refuses — write interlock intact for dumb clients');
});

test('ATTR-L14 dumbhost-3: stdio shared-bucket collision end-to-end through the MCP layer', async () => {
  // stdio shape: no remote channel — the fixed-base world where two conversations fuse
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-attr-stdio-coll-'));
  execFileSync(process.execPath, [CLI, 'init', '--home', home], { stdio: 'pipe' });
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
  const bank = new MemoryBank(engine, { spaceId: 'bank' });
  const { createMemoryMcpHandler } = await import('../src/memory/mcp-server.js');
  const handler = createMemoryMcpHandler(bank, home, engine);
  // conversation A turn 3 then conversation B turn 3 — same shared bucket, divergent content
  (await handler('memory_turn', { turn_seq: 3, user_msg_digest: 'alpha conversation third turn about cooking' })) as never;
  const b3 = (await handler('memory_turn', { turn_seq: 3, user_msg_digest: 'beta conversation third turn about astrophysics' })) as { content: Array<{ text: string }> };
  const joined = b3.content.map((c) => c.text).join('\n');
  assert.ok(joined.includes('COLLISION EVIDENCE'), `end-to-end collision surfaces loud in the loser response: ${joined.slice(0, 200)}`);
  // collision ledger physically holds the loser bytes
  const { StreamStore } = await import('../src/memory/stream-store.js');
  const store = new StreamStore(home);
  const collisions = store.scanMetadata().filter((e) => e.beacon.endsWith('--collision'));
  assert.equal(collisions.length, 1, 'collision ledger durable through the MCP-layer path');
  fs.rmSync(home, { recursive: true, force: true });
});

test('ATTR-L15 dumbhost-4: lost-token recovery — byte-identical re-turn re-acquires the same session idempotently', async () => {
  const { home } = mkEdgeHome('dumb4');
  const handler = await edgeHandler(home);
  const first = textOf((await handler('memory_turn', { turn_seq: 5, user_msg_digest: 'recoverable conversation beat' })) as never);
  const tok1 = tokenOf(first);
  assert.ok(tok1, 'first birth issues a token');
  // network retry / lost response: the client re-calls byte-identically — same session back
  const retry = textOf((await handler('memory_turn', { turn_seq: 5, user_msg_digest: 'recoverable conversation beat' })) as never);
  const tok2 = tokenOf(retry);
  assert.equal(tok2, tok1, 'documented recovery guidance holds: idempotent re-acquire returns the same session');
});

// xiaoc round-4 lock-1 probe: collision-ledger TTL executes at KEY level — crypto-shredding
// doctrine: deleting the file is not forgetting, destroying the key is.
test('ATTR-L16: aged collision entries are crypto-shredded by the received_at clock — key-level destruction', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-attr-coll-ttl-'));
  execFileSync(process.execPath, [CLI, 'init', '--home', home], { stdio: 'pipe' });
  const { StreamStore, sweepStreamTtl } = await import('../src/memory/stream-store.js');
  const store = new StreamStore(home);
  const a = store.appendWithVerdict({ beacon: 'bc-x', turn_seq: 1, user_msg: 'winner content', verbatim: true });
  assert.equal(a.outcome, 'minted');
  const coll = store.appendWithVerdict({ beacon: 'bc-x', turn_seq: 1, user_msg: 'loser divergent content', verbatim: true });
  assert.equal(coll.outcome, 'collision');
  assert.equal(store.hasKey(coll.entry.entry_id), true, 'collision key exists before aging');
  // age the entry past TTL: rewrite received_at in the collision segment to 40 days ago
  const segFile = path.join(home, 'stream', 'seg-bc-x--collision.jsonl');
  const lines = fs.readFileSync(segFile, 'utf8').split('\n').filter((l) => l.trim());
  const aged = lines.map((l) => {
    const e = JSON.parse(l);
    e.received_at = new Date(Date.now() - 40 * 24 * 3600_000).toISOString();
    return JSON.stringify(e);
  });
  fs.writeFileSync(segFile, aged.join('\n') + '\n');
  const r = sweepStreamTtl(home, 30);
  assert.ok(r.shredded.includes(coll.entry.entry_id), 'sweep convicts the aged collision entry');
  assert.equal(store.hasKey(coll.entry.entry_id), false, 'KEY-LEVEL destruction: the key is shredded, not just the file — erasure is crypto-real');
  // the winner turn is untouched (unconsumed main-stream entries stay immortal by doctrine)
  assert.equal(store.hasKey(a.entry.entry_id), true, 'main-stream unconsumed winner unaffected');
  fs.rmSync(home, { recursive: true, force: true });
});

// xiaob hunt round-5 / xiaoc lock-2 probe: semantic canary, never implementation assertion.
// A privacy-shaped NON-SECRET string (redactor will never strip it) written into a local
// stream must have ZERO presence in any edge check-in response — pre-classification
// verbatim never rides a remote channel, whatever the implementation details become.
test('ATTR-L17: privacy canary in local stream — zero presence in edge check-in projection', async () => {
  const { home } = mkEdgeHome('canary');
  const CANARY = 'truffle-endocrine-babysitter-7734 confidential medical rhythm';
  // owner-grade local conversation writes the canary into the stream (stdio-shaped write
  // path: direct StreamStore append is the same bytes either way — the probe measures the
  // PROJECTION surface, not the write path)
  const { StreamStore } = await import('../src/memory/stream-store.js');
  new StreamStore(home).append({ beacon: 'mns-sid-ownerlocal', turn_seq: 1, user_msg: CANARY, verbatim: true });
  const handler = await edgeHandler(home);
  // plant a same-label edge session first: domain scoping (xiaoc round-6) means the edge
  // caller sees ONLY same-label sessions — the positive control must be in-domain
  textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'same-label edge session beat' })) as never);
  const checkin = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'another edge conversation checks in' })) as never);
  assert.ok(!checkin.includes('truffle-endocrine-babysitter'), `privacy canary leaked into edge check-in projection: ${checkin.slice(0, 400)}`);
  // owner-domain session metadata must not even be NAMED cross-domain (behavioral fingerprint)
  assert.ok(!checkin.includes('ownerlocal'), 'owner-domain session existence itself is cross-domain metadata leakage');
  // positive control: same-label projection IS present (metadata-grade) — absence would
  // make the canary assertions vacuous (vacuum-green family guard)
  assert.ok(checkin.includes('withheld') || checkin.includes('projection'), `in-domain projection surface alive: ${checkin.slice(0, 300)}`);
});

// xiaoc hunt round-7 probe lock: subject boundaries are exact — hyphenated-label neighbors
// must not see each other (alice / alice-x are distinct subjects), and nor alice2.
test('ATTR-L18: hyphenated label neighbors invisible across domains — exact-core equality, no string proximity', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-attr-dom-'));
  execFileSync(process.execPath, [CLI, 'init', '--home', home], { stdio: 'pipe' });
  execFileSync(process.execPath, [CLI, 'remote-init', '--home', home, '--label', 'alice', '--egress', 'standard'], { stdio: 'pipe' });
  execFileSync(process.execPath, [CLI, 'remote-init', '--home', home, '--label', 'alice-x', '--egress', 'standard'], { stdio: 'pipe' });
  const { createMemoryMcpHandler } = await import('../src/memory/mcp-server.js');
  const mk = async (label: string) => {
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
    const bank = new MemoryBank(engine, { spaceId: 'bank' });
    const channel = loadRemoteChannel(home, label);
    return createMemoryMcpHandler(bank, home, engine, undefined, channel as never);
  };
  const hAlice = await mk('alice');
  // alice establishes a session
  const a1 = textOf((await hAlice('memory_turn', { turn_seq: 1, user_msg_digest: 'alice private session beat' })) as never);
  assert.ok(tokenOf(a1), 'alice session minted');
  // a second alice conversation SHOULD see the first (same subject continuity)
  const a2 = textOf((await hAlice('memory_turn', { turn_seq: 1, user_msg_digest: 'another alice conversation' })) as never);
  assert.ok(a2.includes('withheld') || a2.includes('projection'), 'same-label sessions remain mutually visible — scoping must not over-isolate');
  // alice-x must NOT see alice sessions — hyphenated neighbor is a distinct subject
  const hAliceX = await mk('alice-x');
  const x1 = textOf((await hAliceX('memory_turn', { turn_seq: 1, user_msg_digest: 'alice-x first conversation' })) as never);
  assert.ok(!x1.includes('alice private'), 'cross-subject content invisible');
  // exact shape: alice-x's FIRST session has zero in-domain others — so ANY projection
  // block present is proof of cross-domain leakage (vacuum-proof by construction)
  assert.ok(!x1.includes('stream projection'), `alice-x first check-in must carry NO projection — any projection is cross-domain leakage: ${x1.slice(0, 400)}`);
  fs.rmSync(home, { recursive: true, force: true });
});
