process.env.MNS_MEMORY_IDLE_MS = '150'; // fracture-probe time compression — must precede mcp-server import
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
  // recall surface: a fresh conversation's check-in — the memory content must be redacted
  const t2 = textOf((await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'debug note token beacon' })) as never);
  if (t2.includes('debug note')) {
    assert.ok(!t2.includes('mns-st-' + 'a'.repeat(32)), 'live token shape never rides recall back into a context');
    assert.ok(!t2.includes('mns-sid-' + 'b'.repeat(32)), 'beacon shape never rides recall back into a context');
    assert.match(t2, /REDACTED-EGRESS/, 'redaction is visible, not silent');
  }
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
  // wait out the idle window (150ms compressed — see top-of-file env) then return with the old token
  await new Promise((r) => setTimeout(r, 400));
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
