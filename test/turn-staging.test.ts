/**
 * proto2 turn-staging mechanics probes (pre-signature scaffolding — bucket mechanics
 * were not part of the adversarial bites; contract surface waits for signature).
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { TurnStaging } from '../src/memory/turn-staging.js';

test('P-T1 mechanics: duplicate turn_seq or prev_reply_hash drops without writing', () => {
  const st = new TurnStaging();
  const r1 = st.ingest('sess1', { turn_seq: 1, user_msg_digest: 'hello', prev_reply_hash: 'h1' });
  assert.equal(r1.accepted, true);
  const r2 = st.ingest('sess1', { turn_seq: 1, user_msg_digest: 'hello again', prev_reply_hash: 'h1' });
  assert.equal(r2.dedup, true, 'same seq = replay, dropped');
  const r3 = st.ingest('sess1', { turn_seq: 2, user_msg_digest: 'different', prev_reply_hash: 'h1' });
  assert.equal(r3.dedup, true, 'same prev-reply hash = replay even with new seq');
  const r4 = st.ingest('sess1', { turn_seq: 2, user_msg_digest: 'different', prev_reply_hash: 'h2' });
  assert.equal(r4.accepted, true);
  assert.equal(st.get('sess1')!.turns.length, 2, 'only two unique turns staged');
});

test('P-T2 mechanics: turn_seq jump records gap as honesty evidence, never filled', () => {
  const st = new TurnStaging();
  st.ingest('s', { turn_seq: 3, user_msg_digest: 'a' });
  const r = st.ingest('s', { turn_seq: 7, user_msg_digest: 'b' });
  assert.equal(r.gap_recorded, true);
  const b = st.get('s')!;
  assert.deepEqual(b.gaps, [{ after_seq: 3, before_seq: 7 }]);
  assert.ok(st.transcriptOf(b).includes('GAP'), 'transcript carries the gap honestly to the distiller');
});

test('P-N5 mechanics: two sessions never cross-contaminate', () => {
  const st = new TurnStaging();
  st.ingest('sessA', { turn_seq: 1, user_msg_digest: 'secret of A' });
  st.ingest('sessB', { turn_seq: 1, user_msg_digest: 'stuff of B' });
  assert.ok(!st.transcriptOf(st.get('sessB')!).includes('secret of A'), 'bucket isolation is mechanical');
  assert.ok(!st.transcriptOf(st.get('sessA')!).includes('stuff of B'));
});

test('trigger evaluation: count rhythm, idle timeout, close signal — the only three', () => {
  const st = new TurnStaging();
  const now = Date.now();
  // count rhythm
  for (let i = 1; i <= 5; i++) st.ingest('count-sess', { turn_seq: i, user_msg_digest: `m${i}` });
  let due = st.dueForDistillation(now, { turnRhythm: 5, idleMs: 600_000 });
  assert.ok(due.some((b) => b.key === 'count-sess'), 'turn-count rhythm fires');
  // idle timeout
  const st2 = new TurnStaging();
  st2.ingest('idle-sess', { turn_seq: 1, user_msg_digest: 'x' });
  const idleDue = st2.dueForDistillation(now, { turnRhythm: 50, idleMs: 600_000 });
  assert.equal(idleDue.length, 0, 'last_seen is fresh — not idle yet (bucket just created)');
  // force age: mutate last_seen backwards (test-shaped time travel)
  st2.get('idle-sess')!.last_seen = new Date(now - 700_000).toISOString();
  const idleDue2 = st2.dueForDistillation(now, { turnRhythm: 50, idleMs: 600_000 });
  assert.equal(idleDue2.length, 1, 'idle timeout fires');
  // close signal
  st2.close('idle-sess');
  const before = st2.dueForDistillation(now, { turnRhythm: 50, idleMs: 600_000 }).length;
  assert.ok(before >= 1, 'closed bucket due regardless of rhythm');
  // distilled buckets never re-fire
  st2.markDistilled('idle-sess');
  assert.equal(st2.dueForDistillation(now, { turnRhythm: 50, idleMs: 600_000 }).length, 0);
});

test('close_origin synthetic turns are auditable in the transcript (xiaoc round-1 B-ruling)', () => {
  const st = new TurnStaging();
  st.ingest('s', { turn_seq: 1, user_msg_digest: 'real turn' });
  st.ingest('s', { turn_seq: 2, user_msg_digest: '[final reply digest] wrap', close_origin: true });
  const t = st.transcriptOf(st.get('s')!);
  assert.ok(t.includes('CLOSE_ORIGIN synthetic-final'), 'synthetic close turn must be marked — gap accounting semantics otherwise dilute');
  assert.ok(!t.split('\n')[0].includes('CLOSE_ORIGIN'), 'real turns carry no such mark');
});

test('xiaob-r3-TS1: permanent_failure buckets are skipped by dueForDistillation and evicted when closed', () => {
  const st = new TurnStaging();
  st.ingest('poison', { turn_seq: 1, user_msg_digest: 'bad' });
  st.close('poison');
  const b = st.get('poison')!;
  b.permanent_failure = 'exhausted 3 attempts';
  assert.equal(st.dueForDistillation(Date.now(), { turnRhythm: 1, idleMs: 0 }).length, 0, 'permanently failed bucket never re-queues');
  assert.equal(st.evictDistilledClosed(), 1, 'closed permanent_failure bucket evicted');
  assert.equal(st.get('poison'), undefined);
});
