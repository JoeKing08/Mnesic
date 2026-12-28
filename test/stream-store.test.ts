/**
 * stream-store red-green locks (stream-memory v0.3 S1, xiaoc slice ruling):
 *  - write → restart (fresh store instance) → verbatim recall byte-exact
 *  - key shred → ciphertext permanently undecryptable, and the failure is LOUD
 *    (typed error), never silent-empty (family disease)
 *  - cross-process truth: keys on disk are the authority — a fresh process that
 *    never saw the write must read verbatim identically (vault-memory blindness
 *    was the stall case's family shape)
 *  - verbatim:false honest degrade marker survives round-trip
 *  - per-entry consumption marking is independent: marking one entry never
 *    touches its segment siblings (per-entry waterline ruling)
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { StreamStore, StreamKeyMissingError } from '../src/memory/stream-store.js';
import { beaconForSession, beaconLookup, isLegalBeacon, settleBeacon } from '../src/memory/beacons.js';
import { appendToSegment, materializeSegmentObjects, readSegmentRange, readShardPinnedBytes, txnPinnedBytesFromObject } from '../src/profile/local-offline/segments.js';
import { assessTierDelivery, LOCAL_OFFLINE_TIER_CAPABILITIES } from '../src/profile/local-offline/tier-capability.js';
import { MEMORY_RECORD_TYPES, MEM_ENDORSE, MEM_RELOCATE_EVIDENCE, MEM_WRITE } from '../src/memory/schema.js';

function freshHome(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'stream-s1-'));
}

test('S1-L1 write then restart-recall: verbatim is byte-exact across store instances', () => {
  const home = freshHome();
  const s1 = new StreamStore(home);
  const entry = s1.append({
    beacon: 'mns-sid-testbeacon01',
    turn_seq: 1,
    user_msg: '逐字测试：钴蓝色的狐狸在月明中跳跃 🦊',
    ai_reply: '逐字回复：收到，已记录。',
    verbatim: true,
  });
  // restart: a NEW store instance over the same home — no shared memory
  const s2 = new StreamStore(home);
  const entries = s2.entriesOf('mns-sid-testbeacon01');
  assert.equal(entries.length, 1);
  const back = s2.readVerbatim(entries[0]);
  assert.equal(back.user_msg, '逐字测试：钴蓝色的狐狸在月明中跳跃 🦊');
  assert.equal(back.ai_reply, '逐字回复：收到，已记录。');
  assert.equal(entries[0].verbatim, true);
  assert.equal(entries[0].consumed_at, null);
  assert.equal(entries[0].entry_id, entry.entry_id);
});

test('S1-L2 crypto-shredding: shredded key makes ciphertext permanently undecryptable — loudly', () => {
  const home = freshHome();
  const s = new StreamStore(home);
  const entry = s.append({ beacon: 'mns-sid-shred01', turn_seq: 1, user_msg: 'ephemeral secret turn', verbatim: true });
  // control: readable before shred
  assert.equal(s.readVerbatim(entry).user_msg, 'ephemeral secret turn');
  assert.equal(s.shredKey(entry.entry_id), true);
  // after shred: typed loud error, never silent empty
  assert.throws(() => s.readVerbatim(entry), (e) => e instanceof StreamKeyMissingError);
  // ciphertext bytes still exist in the segment (immutable history) — but they are noise
  const entries = s.entriesOf('mns-sid-shred01');
  assert.equal(entries.length, 1, 'segment line survives — destruction is key-shaped, not file-shaped');
  // idempotent second shred
  assert.equal(s.shredKey(entry.entry_id), false);
});

test('S1-L3 cross-process truth: a process that never saw the write reads verbatim from disk alone', () => {
  const home = freshHome();
  const s = new StreamStore(home);
  const entry = s.append({ beacon: 'mns-sid-xproc1', turn_seq: 7, user_msg: 'cross-process sentinel xqz-4482', verbatim: true });
  // independent reader process: node -e evaluating against compiled dist
  const distStore = path.resolve('dist/src/memory/stream-store.js').replace(/\\/g, '/');
  const script = `
    import('file:///${distStore}').then(({StreamStore}) => {
      const st = new StreamStore(${JSON.stringify(home.replace(/\\/g, '/'))});
      const es = st.entriesOf('mns-sid-xproc1');
      if (es.length !== 1) { console.error('entries:' + es.length); process.exit(2); }
      const v = st.readVerbatim(es[0]);
      console.log(v.user_msg);
    }).catch(e => { console.error(String(e)); process.exit(1); });
  `;
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8' });
  assert.ok(out.includes('cross-process sentinel xqz-4482'), `fresh process must read verbatim — got: ${out.slice(0, 200)}`);
  void entry;
});

test('S1-L4 verbatim:false degrade marker survives round-trip honestly', () => {
  const home = freshHome();
  const s = new StreamStore(home);
  s.append({ beacon: 'mns-sid-degrade1', turn_seq: 1, user_msg: 'digest-only legacy content', verbatim: false });
  const entries = new StreamStore(home).entriesOf('mns-sid-degrade1');
  assert.equal(entries[0].verbatim, false, 'degraded input must carry its dishonesty boundary explicitly');
});

test('S1-L5 per-entry consumption waterline: marking one never touches siblings', () => {
  const home = freshHome();
  const s = new StreamStore(home);
  const a = s.append({ beacon: 'mns-sid-consume1', turn_seq: 1, user_msg: 'turn one', verbatim: true });
  const b = s.append({ beacon: 'mns-sid-consume1', turn_seq: 2, user_msg: 'turn two', verbatim: true });
  assert.equal(s.markConsumed(a.entry_id, a.beacon), true);
  const entries = s.entriesOf('mns-sid-consume1');
  const ea = entries.find((e) => e.entry_id === a.entry_id)!;
  const eb = entries.find((e) => e.entry_id === b.entry_id)!;
  assert.ok(ea.consumed_at !== null, 'marked entry carries consumption timestamp — its TTL clock may start');
  assert.equal(eb.consumed_at, null, 'sibling stays unconsumed — per-entry, never per-session');
  // idempotent re-mark does not rewrite the timestamp
  const firstStamp = ea.consumed_at;
  s.markConsumed(a.entry_id, a.beacon);
  const again = s.entriesOf('mns-sid-consume1').find((e) => e.entry_id === a.entry_id)!;
  assert.equal(again.consumed_at, firstStamp);
});

test('S1-L6 scan aggregation: entries across beacons enumerate without cross-contamination', () => {
  const home = freshHome();
  const s = new StreamStore(home);
  s.append({ beacon: 'mns-sid-alpha1', turn_seq: 1, user_msg: 'alpha turn', verbatim: true });
  s.append({ beacon: 'mns-sid-beta1', turn_seq: 1, user_msg: 'beta turn', verbatim: true });
  const all = s.scanAll();
  assert.equal(all.length, 2);
  const beacons = new Set(all.map((e) => e.beacon));
  assert.deepEqual([...beacons].sort(), ['mns-sid-alpha1', 'mns-sid-beta1']);
  // beacon-attributed exact slice: alpha segment contains only alpha
  const alpha = s.entriesOf('mns-sid-alpha1');
  assert.equal(alpha.length, 1);
  assert.equal(s.readVerbatim(alpha[0]).user_msg, 'alpha turn');
});

test('S1-L7 idempotency anchor: duplicate (beacon,turn_seq) returns first entry, never mints a twin', () => {
  // xiaoc binding constraint: server-minted ids make retry unsafe UNLESS (beacon,turn_seq)
  // is the mechanical dedup key. A retry after network failure must not duplicate the turn.
  const home = freshHome();
  const s = new StreamStore(home);
  const input = { beacon: 'mns-sid-idem1', turn_seq: 3, user_msg: 'retry-sensitive turn', verbatim: true };
  const first = s.append(input);
  const retry = s.append(input);
  assert.equal(retry.entry_id, first.entry_id, 'idempotent return of the original entry — no twin minted');
  assert.equal(s.entriesOf('mns-sid-idem1').length, 1, 'segment carries exactly one line');
  // divergent content at the same (beacon,turn_seq) ALSO collapses to the first —
  // the server cannot arbitrate client truth; the first write wins honestly and loudly
  // in audit (the turn_seq collision itself is the anomaly evidence).
  const divergent = s.append({ ...input, user_msg: 'tampered retry content' });
  assert.equal(divergent.entry_id, first.entry_id);
  assert.equal(s.readVerbatim(s.entriesOf('mns-sid-idem1')[0]).user_msg, 'retry-sensitive turn', 'first write wins — immutable');
  // a DIFFERENT turn_seq mints normally
  const next = s.append({ ...input, turn_seq: 4 });
  assert.notEqual(next.entry_id, first.entry_id);
  assert.equal(s.entriesOf('mns-sid-idem1').length, 2);
});

// xiaob hunt round-1 probe lock: (beacon, turn_seq) idempotency must be content-aware —
// byte-identical is a replay, divergent content is collision EVIDENCE preserved in the
// collision ledger, never silently swallowed (multi-tab shared-process session fusion).
test('collision verdict: identical retry is replay, divergent same-seq is preserved collision evidence', () => {
  const h = fs.mkdtempSync(path.join(os.tmpdir(), 'stream-coll-'));
  try {
    const store = new StreamStore(h);
    const a = store.appendWithVerdict({ beacon: 'bc-test', turn_seq: 3, user_msg: 'conversation A turn three', verbatim: true });
    assert.equal(a.outcome, 'minted');
    const replay = store.appendWithVerdict({ beacon: 'bc-test', turn_seq: 3, user_msg: 'conversation A turn three', verbatim: true });
    assert.equal(replay.outcome, 'replay', 'byte-identical retry is an honest replay');
    assert.equal(replay.entry.entry_id, a.entry.entry_id, 'replay returns the original entry');
    const coll = store.appendWithVerdict({ beacon: 'bc-test', turn_seq: 3, user_msg: 'conversation B completely different turn three', verbatim: true });
    assert.equal(coll.outcome, 'collision', 'divergent same-seq content is collision evidence, never a silent drop');
    // victim transcript uncontaminated
    const mainEntries = store.entriesOf('bc-test').filter((e) => e.turn_seq === 3);
    assert.equal(mainEntries.length, 1, 'main stream holds exactly the first conversation turn');
    // collision ledger holds the loser whole
    const collEntries = store.entriesOf('bc-test--collision');
    assert.equal(collEntries.length, 1, 'collision ledger preserves the divergent turn');
    assert.equal(collEntries[0].entry_id, coll.entry.entry_id);
    // and the loser's bytes are decryptable-readable (evidence is not a black box)
    const fresh = new StreamStore(h);
    assert.equal(fresh.entriesOf('bc-test--collision').length, 1, 'collision ledger survives store reincarnation (durable)');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('xiaoc-r3: appendWithVerdict on shredded entry must NOT resurrect a key file, and collision updates stream-index', () => {
  const h = fs.mkdtempSync(path.join(os.tmpdir(), 'stream-xiaoc-r3-'));
  try {
    const store = new StreamStore(h);
    const first = store.appendWithVerdict({ beacon: 'bc-shred', turn_seq: 1, user_msg: 'secret turn', verbatim: true });
    assert.equal(store.shredKey(first.entry.entry_id), true);
    assert.equal(store.hasKey(first.entry.entry_id), false);

    // retry on the shredded (beacon, turn_seq) must NOT recreate the shredded entry's key file
    const second = store.appendWithVerdict({ beacon: 'bc-shred', turn_seq: 1, user_msg: 'secret turn', verbatim: true });
    assert.equal(second.outcome, 'collision');
    assert.equal(store.hasKey(first.entry.entry_id), false, 'shredded entry must stay permanently shredded (no phantom key resurrection)');
    // collision append must keep stream-index fresh (scanIndex returns non-null)
    const fast = store.scanIndex();
    assert.ok(fast !== null, 'stream-index must stay fresh after collision append');
    assert.ok(fast!.some((e) => e.entry_id === second.entry.entry_id && e.beacon === 'bc-shred--collision'));
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('xiaoc-r3: markConsumedMany only updates index for newly marked entries (never resets prior consumed_at)', () => {
  const h = fs.mkdtempSync(path.join(os.tmpdir(), 'stream-xiaoc-r3-mc-'));
  try {
    const store = new StreamStore(h);
    const e1 = store.append({ beacon: 'bc-mc', turn_seq: 1, user_msg: 'turn 1', verbatim: true });
    const e2 = store.append({ beacon: 'bc-mc', turn_seq: 2, user_msg: 'turn 2', verbatim: true });
    // mark e1 consumed with an old timestamp in both segment and index
    const oldTs = '2020-01-01T00:00:00.000Z';
    const segFile = path.join(h, 'stream', 'seg-bc-mc.jsonl');
    const lines = fs.readFileSync(segFile, 'utf8').split('\n').filter(Boolean).map((l) => {
      const obj = JSON.parse(l);
      return obj.entry_id === e1.entry_id ? JSON.stringify({ ...obj, consumed_at: oldTs }) : l;
    });
    fs.writeFileSync(segFile, lines.join('\n') + '\n');
    store.rebuildIndex();

    // call markConsumedMany with both already-consumed e1 and fresh e2
    const marked = store.markConsumedMany([e1.entry_id, e2.entry_id], 'bc-mc');
    assert.equal(marked, 1, 'only e2 should be newly marked');
    const meta = store.scanIndex();
    assert.ok(meta !== null);
    const m1 = meta!.find((m) => m.entry_id === e1.entry_id);
    const m2 = meta!.find((m) => m.entry_id === e2.entry_id);
    assert.equal(m1?.consumed_at, oldTs, 'prior consumed_at of e1 must NOT be reset in stream-index');
    assert.ok(m2?.consumed_at && m2.consumed_at !== oldTs, 'e2 should receive fresh consumed_at');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('xiaob-r8: settlement-only beacon is never legal/lookupable and settleBeacon creates missing homeDir', () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'beacon-xiaob-r8-'));
  const home = path.join(base, 'nested-home');
  try {
    const fakeBeacon = 'mns-sid-' + 'a'.repeat(32);
    settleBeacon(home, fakeBeacon, 'distilled');
    assert.equal(isLegalBeacon(home, fakeBeacon), false, 'settlement-only record must never pass isLegalBeacon');
    assert.equal(beaconLookup(home, fakeBeacon), null, 'settlement-only record must never be returned by beaconLookup');
    const issued = beaconForSession(home, 'sess#1', 2);
    assert.equal(isLegalBeacon(home, issued.beacon), true);
    assert.equal(beaconLookup(home, issued.beacon)?.session_base, 'sess#1');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('xiaob-r8: segments reject unsafe paths, NaN/negative ranges, and truncated gap fillers', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'seg-xiaob-r8-'));
  try {
    const segFile = path.join(root, 'seg_dev_000001.jsonl');
    fs.writeFileSync(segFile, 'hello world\n');
    assert.throws(() => appendToSegment(segFile, -1, new Uint8Array([1])), /non-negative safe integer/);
    assert.equal(readSegmentRange(segFile, Number.NaN, 4), null);
    assert.equal(readSegmentRange(segFile, 0, Number.NaN), null);
    assert.equal(
      readShardPinnedBytes(root, { relative_path: 'C:/Windows/win.ini', sha256: '0'.repeat(64) } as never),
      null,
    );
    assert.equal(
      readShardPinnedBytes(root, { relative_path: '/etc/passwd', sha256: '0'.repeat(64) } as never),
      null,
    );
    const bytes = new Uint8Array([1, 2, 3, 4, 5, 6]);
    assert.equal(
      txnPinnedBytesFromObject(bytes, { relative_path: 's', sha256: '0'.repeat(64), byte_offset: 3, byte_length: -2, range_sha256: '0'.repeat(64) } as never),
      null,
    );
    assert.equal(
      txnPinnedBytesFromObject(bytes, { relative_path: 's', sha256: '0'.repeat(64), byte_offset: Number.NaN, byte_length: 2, range_sha256: '0'.repeat(64) } as never),
      null,
    );
    const objs: Record<string, Uint8Array> = {
      'h/seg_a_000001.jsonl.extent_gap_0_10': new Uint8Array([1, 2, 3]), // truncated: declares 10 bytes, holds 3
      'h/seg_a_000001.jsonl.extent_3': new Uint8Array([4, 5]),
    };
    materializeSegmentObjects(objs);
    assert.equal(objs['h/seg_a_000001.jsonl'], undefined, 'truncated gap filler must fail closed');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('xiaob-r8: tier-capability rejects unknown tier enums and schema rejects null hop payload, control-char entity, invalid endorsed_at', () => {
  assert.throws(
    () =>
      assessTierDelivery(
        'test:unknown',
        { attestation: 'bogus' as never, durability: 'certified_durable', conflict_evidence: 'preserve_receipt' },
        LOCAL_OFFLINE_TIER_CAPABILITIES,
      ),
    /unrecognized attestation tier/,
  );

  const defOf = (t: string) => {
    const d = MEMORY_RECORD_TYPES.find((r) => r.type === t);
    assert.ok(d);
    return d!;
  };
  const writeDef = defOf(MEM_WRITE);
  assert.throws(() =>
    writeDef.validate!({
      type: MEM_WRITE,
      memory_id: 'mem_1',
      revision: 1,
      aad_sha256: 'a'.repeat(64),
      nonce_b64: 'AAAA',
      ciphertext_b64: 'BBBB',
      encoding: 'utf8',
      importance: 500,
      category: 'fact',
      tags: [],
      entities: ['good', 'bad\nentity'],
      valid_from: null,
      valid_to: null,
    } as never),
  );

  const relocEvDef = defOf(MEM_RELOCATE_EVIDENCE);
  assert.throws(() =>
    relocEvDef.validate!({
      type: MEM_RELOCATE_EVIDENCE,
      memory_id: 'mem_1',
      source_space: 'bank',
      revisions: [{ revision: 1, original_txn_id: 't1', original_recorded_at: '2026-01-01T00:00:00Z', original_payload: {}, original_commit_proof: null }],
      hops: [{ source_space: 'bank', target_space: 'work', payload: null, txn_id: 't2', commit_proof: null }],
      canonical_version: 1,
    } as never),
  );

  const endorseDef = defOf(MEM_ENDORSE);
  assert.throws(() =>
    endorseDef.validate!({
      type: MEM_ENDORSE,
      cert_id: 'c1',
      delegate_device_id: 'd1',
      owner_device_id: 'o1',
      endorsed_at: 'not-a-date',
    } as never),
  );
});

test('xiaob-r5-audit: StreamStore tolerates truncated tail line and enforceStreamForgetEvidence skips malformed entry_id without aborting batch', async () => {
  const { mintStreamForgetEvidence, enforceStreamForgetEvidence } = await import('../src/memory/stream-forget.js');
  const { loadOrCreateDeviceIdentity } = await import('../src/profile/local-offline/crypto-keys.js');
  const h = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-r5-stream-'));
  try {
    const store = new StreamStore(h);
    const e1 = store.append({ beacon: 'b-crash', turn_seq: 1, user_msg: 'hello', verbatim: true });
    const e2 = store.append({ beacon: 'b-crash', turn_seq: 2, user_msg: 'world', verbatim: true });
    // Simulate a crash leaving a truncated JSON line at EOF of segment
    const segFile = path.join(h, 'stream', 'seg-b-crash.jsonl');
    fs.appendFileSync(segFile, '{"entry_id":"truncated_tail');

    const entries = store.entriesOf('b-crash');
    assert.equal(entries.length, 2, 'entriesOf must recover valid lines despite truncated tail');
    store.rebuildIndex();
    assert.equal(store.markConsumed(e1.entry_id, 'b-crash'), true, 'markConsumed must succeed despite truncated tail');
    assert.equal(store.markConsumedMany([e2.entry_id], 'b-crash'), 1, 'markConsumedMany must succeed despite truncated tail');

    // stream-forget: malformed entry_id in signed batch must not abort shredding valid entry_id
    const id = loadOrCreateDeviceIdentity(h);
    const art = mintStreamForgetEvidence(h, id, [
      { entry_id: '../bad-id', beacon: 'b-crash', consumed_at: new Date().toISOString() },
      { entry_id: e1.entry_id, beacon: 'b-crash', consumed_at: new Date().toISOString() },
    ]);
    assert.ok(art);
    const res = enforceStreamForgetEvidence(h, art!, (eid) => store.shredKey(eid));
    assert.equal(res.refused, false);
    assert.equal(res.enforced, 1, 'valid entry must still be shredded even when batch contains a malformed entry_id');
    assert.equal(store.hasKey(e1.entry_id), false);
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});
