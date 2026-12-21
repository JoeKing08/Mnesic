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

function freshHome(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'stream-s1-'));
}

test('S1-L1 write then restart-recall: verbatim is byte-exact across store instances', () => {
  const home = freshHome();
  const s1 = new StreamStore(home);
  const entry = s1.append({
    beacon: 'thp-sid-testbeacon01',
    turn_seq: 1,
    user_msg: '逐字测试：钴蓝色的狐狸在月明中跳跃 🦊',
    ai_reply: '逐字回复：收到，已记录。',
    verbatim: true,
  });
  // restart: a NEW store instance over the same home — no shared memory
  const s2 = new StreamStore(home);
  const entries = s2.entriesOf('thp-sid-testbeacon01');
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
  const entry = s.append({ beacon: 'thp-sid-shred01', turn_seq: 1, user_msg: 'ephemeral secret turn', verbatim: true });
  // control: readable before shred
  assert.equal(s.readVerbatim(entry).user_msg, 'ephemeral secret turn');
  assert.equal(s.shredKey(entry.entry_id), true);
  // after shred: typed loud error, never silent empty
  assert.throws(() => s.readVerbatim(entry), (e) => e instanceof StreamKeyMissingError);
  // ciphertext bytes still exist in the segment (immutable history) — but they are noise
  const entries = s.entriesOf('thp-sid-shred01');
  assert.equal(entries.length, 1, 'segment line survives — destruction is key-shaped, not file-shaped');
  // idempotent second shred
  assert.equal(s.shredKey(entry.entry_id), false);
});

test('S1-L3 cross-process truth: a process that never saw the write reads verbatim from disk alone', () => {
  const home = freshHome();
  const s = new StreamStore(home);
  const entry = s.append({ beacon: 'thp-sid-xproc1', turn_seq: 7, user_msg: 'cross-process sentinel xqz-4482', verbatim: true });
  // independent reader process: node -e evaluating against compiled dist
  const distStore = path.resolve('dist/src/memory/stream-store.js').replace(/\\/g, '/');
  const script = `
    import('file:///${distStore}').then(({StreamStore}) => {
      const st = new StreamStore(${JSON.stringify(home.replace(/\\/g, '/'))});
      const es = st.entriesOf('thp-sid-xproc1');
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
  s.append({ beacon: 'thp-sid-degrade1', turn_seq: 1, user_msg: 'digest-only legacy content', verbatim: false });
  const entries = new StreamStore(home).entriesOf('thp-sid-degrade1');
  assert.equal(entries[0].verbatim, false, 'degraded input must carry its dishonesty boundary explicitly');
});

test('S1-L5 per-entry consumption waterline: marking one never touches siblings', () => {
  const home = freshHome();
  const s = new StreamStore(home);
  const a = s.append({ beacon: 'thp-sid-consume1', turn_seq: 1, user_msg: 'turn one', verbatim: true });
  const b = s.append({ beacon: 'thp-sid-consume1', turn_seq: 2, user_msg: 'turn two', verbatim: true });
  assert.equal(s.markConsumed(a.entry_id, a.beacon), true);
  const entries = s.entriesOf('thp-sid-consume1');
  const ea = entries.find((e) => e.entry_id === a.entry_id)!;
  const eb = entries.find((e) => e.entry_id === b.entry_id)!;
  assert.ok(ea.consumed_at !== null, 'marked entry carries consumption timestamp — its TTL clock may start');
  assert.equal(eb.consumed_at, null, 'sibling stays unconsumed — per-entry, never per-session');
  // idempotent re-mark does not rewrite the timestamp
  const firstStamp = ea.consumed_at;
  s.markConsumed(a.entry_id, a.beacon);
  const again = s.entriesOf('thp-sid-consume1').find((e) => e.entry_id === a.entry_id)!;
  assert.equal(again.consumed_at, firstStamp);
});

test('S1-L6 scan aggregation: entries across beacons enumerate without cross-contamination', () => {
  const home = freshHome();
  const s = new StreamStore(home);
  s.append({ beacon: 'thp-sid-alpha1', turn_seq: 1, user_msg: 'alpha turn', verbatim: true });
  s.append({ beacon: 'thp-sid-beta1', turn_seq: 1, user_msg: 'beta turn', verbatim: true });
  const all = s.scanAll();
  assert.equal(all.length, 2);
  const beacons = new Set(all.map((e) => e.beacon));
  assert.deepEqual([...beacons].sort(), ['thp-sid-alpha1', 'thp-sid-beta1']);
  // beacon-attributed exact slice: alpha segment contains only alpha
  const alpha = s.entriesOf('thp-sid-alpha1');
  assert.equal(alpha.length, 1);
  assert.equal(s.readVerbatim(alpha[0]).user_msg, 'alpha turn');
});

test('S1-L7 idempotency anchor: duplicate (beacon,turn_seq) returns first entry, never mints a twin', () => {
  // xiaoc binding constraint: server-minted ids make retry unsafe UNLESS (beacon,turn_seq)
  // is the mechanical dedup key. A retry after network failure must not duplicate the turn.
  const home = freshHome();
  const s = new StreamStore(home);
  const input = { beacon: 'thp-sid-idem1', turn_seq: 3, user_msg: 'retry-sensitive turn', verbatim: true };
  const first = s.append(input);
  const retry = s.append(input);
  assert.equal(retry.entry_id, first.entry_id, 'idempotent return of the original entry — no twin minted');
  assert.equal(s.entriesOf('thp-sid-idem1').length, 1, 'segment carries exactly one line');
  // divergent content at the same (beacon,turn_seq) ALSO collapses to the first —
  // the server cannot arbitrate client truth; the first write wins honestly and loudly
  // in audit (the turn_seq collision itself is the anomaly evidence).
  const divergent = s.append({ ...input, user_msg: 'tampered retry content' });
  assert.equal(divergent.entry_id, first.entry_id);
  assert.equal(s.readVerbatim(s.entriesOf('thp-sid-idem1')[0]).user_msg, 'retry-sensitive turn', 'first write wins — immutable');
  // a DIFFERENT turn_seq mints normally
  const next = s.append({ ...input, turn_seq: 4 });
  assert.notEqual(next.entry_id, first.entry_id);
  assert.equal(s.entriesOf('thp-sid-idem1').length, 2);
});
