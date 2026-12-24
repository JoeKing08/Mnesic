import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import {
  ReplicationSender,
  ReplicationReceiver,
  scanArtifacts,
  encodeFrame,
  decodeFrames,
  type RepFrame,
} from '../src/profile/local-offline/replication.js';

function sha256Hex(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function homeOf(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mns-rep-${label}-`));
}

function writeBank(home: string, contents: string[]): void {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  for (const c of contents) {
    bank.write({ content: c, importance: 500, category: 'fact' });
  }
}

function spaceRoot(home: string): string {
  return path.join(home, 'namespaces', 'memory', 'spaces', 'bank');
}

function pipe(senderHome: string, receiverHome: string): {
  frames: RepFrame[];
  report: ReturnType<ReplicationReceiver['ingest']>;
} {
  const sender = new ReplicationSender(spaceRoot(senderHome), 'bank', 'dev_sender');
  const receiver = new ReplicationReceiver(receiverHome);
  const frames = sender.emitPending(new Map(), new Set());
  // exercise the frame codec honestly — replication never passes objects in memory
  const wire = frames.map(encodeFrame).join('');
  const decoded = decodeFrames(wire);
  assert.equal(decoded.rest, '', 'wire parses clean');
  assert.equal(decoded.frames.length, frames.length);
  const report = receiver.ingest(decoded.frames);
  return { frames, report };
}

test('end-to-end: byte-exact replication of a live memory bank with activation closure detection', () => {
  const src = homeOf('src');
  writeBank(src, ['memory alpha', 'memory beta', 'memory gamma']);
  const artifacts = scanArtifacts(spaceRoot(src));
  assert.ok(artifacts.some((a) => a.kind === 'history_shard'), 'history shard discovered');
  assert.ok(artifacts.some((a) => a.kind === 'finalization_cert'), 'finalization cert discovered');

  const dst = homeOf('dst');
  const { report } = pipe(src, dst);
  assert.ok(report.completed_artifacts.length >= 3, 'shard + certs complete');
  assert.ok(report.conflicts.length === 0);
  assert.ok(report.activation_candidates.length >= 1, 'closure complete -> activation candidate');

  // byte-exactness: every replicated inbox file matches its source byte-for-byte
  const receiver = new ReplicationReceiver(dst);
  for (const art of artifacts) {
    const srcBytes = fs.readFileSync(path.join(spaceRoot(src), ...art.artifact_path.split('/')));
    const inbox = receiver.readInbox(art.artifact_path);
    if (inbox) {
      assert.equal(sha256Hex(inbox), sha256Hex(srcBytes), `${art.artifact_path} byte-exact`);
    }
  }
});

test('incremental: second sync round carries only appended bytes (per-artifact RPO vector)', () => {
  const src = homeOf('src-inc');
  writeBank(src, ['first batch']);
  const dst = homeOf('dst-inc');
  const first = pipe(src, dst);
  assert.ok(first.report.completed_artifacts.length > 0);

  const receiver = new ReplicationReceiver(dst);
  const water = receiver.getWaterlines();
  assert.ok(water.size > 0, 'waterlines recorded');

  // append more memories — sender must emit only the delta
  const engine = new LocalOfflineEngine({ homeDir: src, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  bank.write({ content: 'second batch', importance: 500, category: 'fact' });

  const sender = new ReplicationSender(spaceRoot(src), 'bank', 'dev_sender');
  const sealed = new Set(first.report.completed_artifacts);
  const deltaFrames = sender.emitPending(water, sealed);
  const segDir = path.join(spaceRoot(src), 'history/committed/mem_main');
  const segFile = fs.readdirSync(segDir)[0]!;
  const shardRel = 'history/committed/mem_main/' + segFile;
  // per-artifact RPO honesty: the SHARD must carry only its appended delta — born-sealed
  // certs are legitimately full transmissions of brand-new artifacts, they do not count
  const shardBytes = deltaFrames
    .filter((f) => f.op === 'REP_BYTES' && f.artifact_path === shardRel)
    .reduce((n, f) => n + (f.op === 'REP_BYTES' ? f.len : 0), 0);
  const fullSize = fs.statSync(path.join(segDir, segFile)).size;
  assert.ok(shardBytes > 0, 'delta exists');
  assert.ok(shardBytes < fullSize, 'shard delta ' + shardBytes + ' < full ' + fullSize + ' — incremental replication, not full retransmission');
});

test('idempotency: re-delivered frames drop silently — no corruption, no conflict', () => {
  const src = homeOf('src-idem');
  writeBank(src, ['idempotent memory']);
  const dst = homeOf('dst-idem');
  const sender = new ReplicationSender(spaceRoot(src), 'bank', 'dev_sender');
  const frames = sender.emitPending(new Map(), new Set());
  const receiver = new ReplicationReceiver(dst);
  receiver.ingest(frames);
  // gossip duplication — same frames again, plus partial overlap
  const report2 = receiver.ingest(frames);
  assert.equal(report2.conflicts.length, 0, 're-delivery is not a conflict');
  assert.equal(receiver.isFailClosed(), false);
});

test('SEAL conflict: bytes after seal fail-closed as fork evidence', () => {
  const src = homeOf('src-seal');
  writeBank(src, ['seal target']);
  const dst = homeOf('dst-seal');
  const sender = new ReplicationSender(spaceRoot(src), 'bank', 'dev_sender');
  const frames = sender.emitPending(new Map(), new Set());
  const certAnnounce = frames.find((f) => f.op === 'REP_ANNOUNCE' && f.kind === 'finalization_cert');
  assert.ok(certAnnounce && certAnnounce.op === 'REP_ANNOUNCE');

  const receiver = new ReplicationReceiver(dst);
  receiver.ingest(frames);
  // fork evidence: bytes after the cert sealed
  // spec-exact fork shape: bytes EXCEEDING the sealed byte_len (in-range redelivery is
  // benign gossip duplication, verified end-to-end at completion)
  const forged: RepFrame = {
    op: 'REP_BYTES',
    artifact_path: certAnnounce.artifact_path,
    offset: certAnnounce.declared_len,
    len: 4,
    bytes_b64: Buffer.from('evil').toString('base64'),
  };
  const conflictReport = receiver.ingest([forged]);
  assert.ok(conflictReport.conflicts.length > 0);
  // C3-1 semantics (round-3 signed shape): fork evidence freezes the ARTIFACT, never
  // the receiver — punishment scope must match evidence scope, or one poisoned frame
  // is whole-pipe DoS. Assert both halves: receiver alive, artifact frozen inert
  assert.equal(receiver.isFailClosed(), false, 'artifact-scoped evidence must not kill the receiver');
  const after = receiver.ingest([forged]);
  assert.equal(after.accepted_artifacts.length, 0, 'frozen artifact refuses further bytes — inert for operator, never silently healed');
  // other artifacts still flow — pipe availability survived the attack frame
  const other: RepFrame[] = [
    { op: 'REP_ANNOUNCE', space_id: 'bank', device_id: 'dev_sender', artifact_path: 'history/committed/mem_main/other.jsonl', kind: 'history_shard', declared_len: 4, sent_at: new Date().toISOString(), closure_ref: null, sealed: false, seal_sha256: undefined },
    { op: 'REP_BYTES', artifact_path: 'history/committed/mem_main/other.jsonl', offset: 0, len: 4, bytes_b64: Buffer.from('good').toString('base64') },
  ];
  const otherReport = receiver.ingest(other);
  assert.ok(otherReport.accepted_artifacts.length > 0, 'unrelated artifacts unaffected — single-frame DoS amplification dead');
});

test('flood: per-device open-artifact cap bounds disk consumption', () => {
  const dst = homeOf('dst-flood');
  const receiver = new ReplicationReceiver(dst, { maxOpenArtifactsPerDevice: 3, quotaBytes: 4096 });
  const frames: RepFrame[] = [];
  for (let i = 0; i < 6; i++) {
    frames.push({
      op: 'REP_ANNOUNCE',
      space_id: 'bank',
      device_id: 'dev_attacker',
      artifact_path: `history/committed/mem_main/flood_${i}.jsonl`,
      kind: 'history_shard',
      declared_len: 2000,
      sent_at: new Date().toISOString(),
      closure_ref: null,
      sealed: false,
    });
  }
  const report = receiver.ingest(frames);
  assert.ok(report.rejected_announces.length >= 3, 'cap rejects excess open artifacts');
  assert.ok(report.accepted_artifacts.length <= 3);
});

test('untrusted source: bytes from devices outside the verifiable set never touch disk', () => {
  const dst = homeOf('dst-trust');
  const receiver = new ReplicationReceiver(dst, { trustedDevices: new Set(['dev_known']) });
  const report = receiver.ingest([
    {
      op: 'REP_ANNOUNCE',
      space_id: 'bank',
      device_id: 'dev_stranger',
      artifact_path: 'history/committed/mem_main/stranger.jsonl',
      kind: 'history_shard',
      declared_len: 100,
      sent_at: new Date().toISOString(),
      closure_ref: null,
      sealed: false,
    },
  ]);
  assert.deepEqual(report.rejected_announces, ['history/committed/mem_main/stranger.jsonl']);
  assert.equal(report.accepted_artifacts.length, 0);
});

test('crash consistency: ledger corruption means retransmission — never corruption', () => {
  const src = homeOf('src-crash');
  writeBank(src, ['crash target']);
  const dst = homeOf('dst-crash');
  const sender = new ReplicationSender(spaceRoot(src), 'bank', 'dev_sender');
  const frames = sender.emitPending(new Map(), new Set());
  const receiver1 = new ReplicationReceiver(dst);
  receiver1.ingest(frames);
  // simulated crash: ledger corrupted mid-write
  fs.appendFileSync(path.join(dst, 'rep-waterline-ledger.jsonl'), 'garbage-partial-line');
  const receiver2 = new ReplicationReceiver(dst);
  const water = receiver2.getWaterlines();
  assert.equal(water.size, 0, 'corrupted ledger treated as total loss — retransmission is the safe direction');
});

test('stall detection: incomplete closure past the window is explicit state, never silent deadlock', () => {
  const dst = homeOf('dst-stall');
  const receiver = new ReplicationReceiver(dst, { stallMs: 1000 });
  receiver.ingest([
    {
      op: 'REP_ANNOUNCE',
      space_id: 'bank',
      device_id: 'dev_sender',
      artifact_path: 'history/committed/mem_main/stalled.jsonl',
      kind: 'history_shard',
      declared_len: 5000,
      sent_at: new Date().toISOString(),
      closure_ref: null,
      sealed: false,
    },
  ], 1000);
  const later = receiver.ingest([], 1000 + 2000);
  assert.deepEqual(later.stalled, ['history/committed/mem_main/stalled.jsonl'], 'rep_stalled surfaces explicitly');
});

test('range-mismatch evidence: different bytes at a sealed in-range offset are audited report-only — never silently dropped, never corrupting', () => {
  const src = homeOf('src-range');
  writeBank(src, ['range target']);
  const dst = homeOf('dst-range');
  const sender = new ReplicationSender(spaceRoot(src), 'bank', 'dev_sender');
  const frames = sender.emitPending(new Map(), new Set());
  const certAnnounce = frames.find((f) => f.op === 'REP_ANNOUNCE' && f.kind === 'finalization_cert');
  assert.ok(certAnnounce && certAnnounce.op === 'REP_ANNOUNCE');
  const receiver = new ReplicationReceiver(dst);
  receiver.ingest(frames);

  // in-range but content-different redelivery: physically impossible in an honest world
  const forged: RepFrame = {
    op: 'REP_BYTES',
    artifact_path: certAnnounce.artifact_path,
    offset: 0,
    len: 4,
    bytes_b64: Buffer.from('evil').toString('base64'),
  };
  const r2 = receiver.ingest([forged]);
  assert.ok(r2.conflicts.some((c) => c.reason === 'range_mismatch_evidence'), 'mismatch leaves audit evidence');
  assert.equal(receiver.isFailClosed(), false, 'report-only: pipeline unaffected');
  // held bytes unchanged — the verified original still rules
  const inbox = receiver.readInbox(certAnnounce.artifact_path);
  assert.notEqual(inbox?.subarray(0, 4).toString(), 'evil');

  // benign duplication: identical in-range redelivery drops silently with zero evidence noise
  const origBytes = frames.filter((f) => f.op === 'REP_BYTES' && f.artifact_path === certAnnounce.artifact_path);
  const r3 = receiver.ingest(origBytes);
  assert.equal(r3.conflicts.length, 0, 'honest gossip duplication is silent');
});

// ─── out-of-order matrix (xiaoc line-by-line attack: the spec's first-class citizen) ──

test('out-of-order: fully shuffled frame delivery converges byte-exact', () => {
  const src = homeOf('src-ooo');
  writeBank(src, ['out of order alpha', 'out of order beta']);
  const dst = homeOf('dst-ooo');
  const sender = new ReplicationSender(spaceRoot(src), 'bank', 'dev_sender');
  const frames = sender.emitPending(new Map(), new Set());
  // deterministic shuffle — reverse order is maximally adversarial for append-oriented bugs
  const shuffled = [...frames].reverse();
  const receiver = new ReplicationReceiver(dst);
  const report = receiver.ingest(shuffled);
  assert.equal(report.conflicts.length, 0);
  assert.ok(report.completed_artifacts.length >= 2, 'completion despite reversed delivery');
  const artifacts = scanArtifacts(spaceRoot(src));
  for (const art of artifacts) {
    const inbox = receiver.readInbox(art.artifact_path);
    if (!art.born_sealed) continue; // shards never seal — covered by closure verification instead
    assert.ok(inbox, art.artifact_path + ' present in inbox');
    const srcBytes = fs.readFileSync(path.join(spaceRoot(src), ...art.artifact_path.split('/')));
    assert.equal(sha256Hex(inbox!), sha256Hex(srcBytes), art.artifact_path + ' byte-exact after shuffled delivery');
  }
});

test('seal-first ordering: REP_SEAL before any bytes does not wedge the artifact', () => {
  const src = homeOf('src-sf');
  writeBank(src, ['seal first target', 'seal first second']);
  const dst = homeOf('dst-sf');
  const sender = new ReplicationSender(spaceRoot(src), 'bank', 'dev_sender');
  const frames = sender.emitPending(new Map(), new Set());
  // reorder: all SEALs first, then everything else
  const seals = frames.filter((f) => f.op === 'REP_SEAL');
  const rest = frames.filter((f) => f.op !== 'REP_SEAL');
  const receiver = new ReplicationReceiver(dst);
  const report = receiver.ingest([...seals, ...rest]);
  assert.ok(report.completed_artifacts.length >= 2, 'seal-first never wedges completion');
});

test('eviction recovery: tombstoned waterline forces honest re-pull — flood cannot weaponize eviction', () => {
  const src = homeOf('src-ev');
  writeBank(src, ['eviction target']);
  const dst = homeOf('dst-ev');
  const receiver = new ReplicationReceiver(dst, { quotaBytes: 100 });
  const sender = new ReplicationSender(spaceRoot(src), 'bank', 'dev_sender');
  const frames = sender.emitPending(new Map(), new Set());
  const report1 = receiver.ingest(frames);
  // positive control (vacuum-green closure): the tiny quota must ACTUALLY bite — if
  // nothing was evicted, the recovery assertions below prove nothing and this test
  // is decorative. assert.ok(true) is not a control.
  assert.ok(report1.evicted.length > 0,
    `positive control: quota pressure must actually evict — got evicted=${report1.evicted.length}, otherwise this test verifies nothing`);
  // re-pull after eviction: full retransmission must be possible — simulate by re-ingesting.
  // under a persistently tiny quota completion may never land — that is the honest
  // resource-exhaustion answer, NOT a wedge: the teeth are (a) no false conflict on
  // retransmitted bytes and (b) eviction is reported rather than silent.
  const report2 = receiver.ingest(frames);
  assert.equal(report2.conflicts.filter((c) => c.reason === 'overlap_content_mismatch').length, 0, 're-pull never false-conflicts');
  assert.ok(report2.evicted.length > 0 || report2.completed_artifacts.length > 0 || report2.stalled.length > 0 || report2.accepted_artifacts.length > 0,
    're-pull outcome is always honestly surfaced — eviction, completion, stall or acceptance, never silence');
});

test('filename collision resistance: hostile paths collapsing under sanitization cannot cross-contaminate', () => {
  const dst = homeOf('dst-collide');
  const receiver = new ReplicationReceiver(dst);
  const mk = (p: string): RepFrame[] => [
    {
      op: 'REP_ANNOUNCE',
      space_id: 'bank',
      device_id: 'dev_sender',
      artifact_path: p,
      kind: 'history_shard',
      declared_len: 4,
      sent_at: new Date().toISOString(),
      closure_ref: null,
      sealed: false,
    },
    { op: 'REP_BYTES', artifact_path: p, offset: 0, len: 4, bytes_b64: Buffer.from('AAAA').toString('base64') },
  ];
  // these three paths all collapse to the same file under charset sanitization
  receiver.ingest(mk('history/a-b/x.jsonl'));
  receiver.ingest(mk('history/a:b/x.jsonl'));
  const r = receiver.ingest(mk('history/a/x.jsonl'));
  assert.equal(r.conflicts.filter((c) => c.reason === 'overlap_content_mismatch').length, 0,
    'distinct artifact paths never cross-contaminate — sha256-named staging');
});

test('decodeFrames resilience: malformed wire noise skips without killing the batch', () => {
  const good = encodeFrame({
    op: 'REP_ANNOUNCE',
    space_id: 'bank',
    device_id: 'dev_sender',
    artifact_path: 'x',
    kind: 'history_shard',
    declared_len: 1,
    sent_at: new Date().toISOString(),
    closure_ref: null,
    sealed: false,
  });
  const decoded = decodeFrames(good + '{garbage-truncated\n' + good);
  assert.equal(decoded.frames.length, 2, 'good frames survive');
  assert.equal(decoded.errors.length, 1, 'noise reported not fatal');
});

test('C4-1: reserved presence//ctl/ prefixes inside a space are refused — channel identity forgery below the signature layer', async () => {
  const { scanArtifacts } = await import('../src/profile/local-offline/replication.js');
  const src = homeOf('src-reserved');
  const root = spaceRoot(src);
  fs.mkdirSync(path.join(root, 'presence'), { recursive: true });
  fs.mkdirSync(path.join(root, 'ctl', 'ack'), { recursive: true });
  fs.writeFileSync(path.join(root, 'presence', 'forged.jsonl'), 'evil');
  fs.writeFileSync(path.join(root, 'ctl', 'ack', 'forged.json'), '{}');
  const found = scanArtifacts(root);
  assert.equal(found.filter((a) => a.artifact_path.startsWith('presence/')).length, 0, 'space-level presence/ never classified — reserved word is enforcement fact not comment wish');
  assert.equal(found.filter((a) => a.artifact_path.startsWith('ctl/')).length, 0, 'space-level ctl/ never classified');
  fs.rmSync(src, { recursive: true, force: true });
});

test('C4-2: completion hash mismatch tombstones the waterline — re-pull is the safe direction', () => {
  const dst = homeOf('dst-mismatch');
  const receiver = new ReplicationReceiver(dst);
  // correct announce+seal, corrupted bytes — digest can never match
  const frames: RepFrame[] = [
    { op: 'REP_ANNOUNCE', space_id: 'bank', device_id: 'dev_sender', artifact_path: 'history/committed/mem_main/m.jsonl', kind: 'history_shard', declared_len: 4, sent_at: new Date().toISOString(), closure_ref: null, sealed: false, seal_sha256: undefined },
    { op: 'REP_BYTES', artifact_path: 'history/committed/mem_main/m.jsonl', offset: 0, len: 4, bytes_b64: Buffer.from('dead').toString('base64') },
    { op: 'REP_SEAL', artifact_path: 'history/committed/mem_main/m.jsonl', final_sha256: 'f'.repeat(64), byte_len: 4 },
  ];
  const report = receiver.ingest(frames);
  assert.equal(report.completed_artifacts.length, 0, 'corrupt completion never migrates to inbox');
  assert.ok(report.conflicts.some((c) => /completion_hash_mismatch/.test(c.reason)), 'mismatch is conflict evidence not silence');
  const ledger = fs.readFileSync(path.join(dst, 'rep-waterline-ledger.jsonl'), 'utf8');
  assert.ok(ledger.includes('"offset":0'), 'waterline tombstoned — sender re-pulls from zero, artifact unwedged');
  fs.rmSync(dst, { recursive: true, force: true });
});
