// pipe-batch Q1/Q2 probes (design v1.0 signed): waterline receipts are evidence —
// monotone absorption, fork detection, quorum-gated deletion, perishable exemption
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { ingestAcks, loadAckLedger, quorumAcked, emitAckArtifact, drainCtlInbox, gcAckArtifacts, ReplicationSender, ReplicationReceiver } from '../src/profile/local-offline/replication.js';
import type { RepAck, RepFrame } from '../src/profile/local-offline/replication.js';

function home(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `pipeack-${label}-`));
}
function ack(receiver: string, artifact: string, offset: number): RepAck {
  return { op: 'REP_ACK', artifact_path: artifact, receiver_device_id: receiver, confirmed_offset: offset, bytes_sha256: 'x'.repeat(64), at: new Date().toISOString(), signature_b64: 'fixture-witness', instance_cert: { fixture: true } };
}

test('Q1: monotone absorption — offsets advance, duplicates absorb, regression is fork evidence never adopted', () => {
  const h = home('mono');
  try {
    ingestAcks(h, [ack('devB', 'presence/a.seg1.jsonl', 100)], { verifyWitness: () => true });
    const r2 = ingestAcks(h, [ack('devB', 'presence/a.seg1.jsonl', 150), ack('devB', 'presence/a.seg1.jsonl', 150)], { verifyWitness: () => true });
    assert.equal(r2.adopted, 1, 'duplicate absorbs idempotently');
    const r3 = ingestAcks(h, [ack('devB', 'presence/a.seg1.jsonl', 120)], { verifyWitness: () => true });
    assert.equal(r3.adopted, 0, 'regression never adopted');
    assert.equal(r3.fork_evidence.length, 1, 'regression is fork evidence');
    assert.match(r3.fork_evidence[0], /regression/);
    const { latest } = loadAckLedger(h);
    assert.equal(latest.get('devB|presence/a.seg1.jsonl'), 150, 'waterline never moved backwards');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('Q1/Q2: quorum — deletion requires EVERY registered receiver, single-ack insufficient', () => {
  const h = home('quorum');
  try {
    const art = 'presence/a.seg1.jsonl';
    ingestAcks(h, [ack('devB', art, 500)], { verifyWitness: () => true });
    assert.equal(quorumAcked(h, art, 500, ['devB', 'devC', 'devD']), false,
      'one-of-three acks never authorizes — offline replica D would find the segment dead');
    ingestAcks(h, [ack('devC', art, 500), ack('devD', art, 499)], { verifyWitness: () => true });
    assert.equal(quorumAcked(h, art, 500, ['devB', 'devC', 'devD']), false,
      'devD one byte short — quorum is exact');
    ingestAcks(h, [ack('devD', art, 500)], { verifyWitness: () => true });
    assert.equal(quorumAcked(h, art, 500, ['devB', 'devC', 'devD']), true,
      'full coverage authorizes');
    // no federation: deletion never authorized (accumulation honest, per design note)
    assert.equal(quorumAcked(h, art, 1, []), false, 'empty registry means zero authorization');
    // perishable exemption: presence-class exemption is explicit and per-kind
    assert.equal(quorumAcked(h, art, 99999, ['devB'], { perishableExempt: true }), true,
      'TTL-dead presence segments exempt — worthless to absent receivers anyway');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('Q1: ack ledger hash-chains — tamper-evident because deletion authority derives from it', () => {
  const h = home('chain');
  try {
    ingestAcks(h, [ack('devB', 'x', 10), ack('devB', 'x', 20), ack('devC', 'x', 10)], { verifyWitness: () => true });
    const raw = fs.readFileSync(path.join(h, 'rep-ack-ledger.jsonl'), 'utf8').split('\n').filter((l) => l.trim());
    assert.equal(raw.length, 3, 'every adopted ack appends');
    const entries = raw.map((l) => JSON.parse(l));
    assert.equal(entries[0].prev_hash, 'genesis');
    assert.equal(entries[1].prev_hash, entries[0].chain_hash, 'chain links');
    assert.equal(entries[2].prev_hash, entries[1].chain_hash);
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('Q1 transition discipline: unsigned acks are INERT — never ledgered, contamination impossible', () => {
  const h = home('inert');
  try {
    const unsigned: RepAck = { op: 'REP_ACK', artifact_path: 'presence/x.seg1.jsonl', receiver_device_id: 'devEvil', confirmed_offset: 99999, bytes_sha256: 'y'.repeat(64), at: new Date().toISOString() };
    const r = ingestAcks(h, [unsigned]);
    assert.equal(r.adopted, 0, 'unsigned never adopted');
    assert.equal(r.fork_evidence.length, 1);
    assert.match(r.fork_evidence[0], /unsigned ack rejected/);
    // nothing reaches the ledger — the file must not even exist
    assert.equal(fs.existsSync(path.join(h, 'rep-ack-ledger.jsonl')), false, 'poison never touches the evidence ledger');
    assert.equal(quorumAcked(h, 'presence/x.seg1.jsonl', 1, ['devEvil']), false, 'no phantom authorization');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('R1-2: physical return path — ack artifact rides the pipe back and authorizes deletion', () => {
  const aHome = home('rtA');
  const bHome = home('rtB');
  try {
    // B receives some artifact bytes — waterline advances
    const receiverB = new ReplicationReceiver(bHome, { deviceId: 'devB' });
    const frames: RepFrame[] = [
      { op: 'REP_ANNOUNCE', space_id: 's', device_id: 'devA', artifact_path: 'trust-evidence-mirror/r/x.json', kind: 'trust_evidence', declared_len: 100, sent_at: new Date().toISOString(), closure_ref: null, sealed: true, seal_sha256: undefined },
      { op: 'REP_BYTES', artifact_path: 'trust-evidence-mirror/r/x.json', offset: 0, len: 100, bytes_b64: Buffer.alloc(100, 5).toString('base64') },
    ];
    receiverB.ingest(frames);
    // B emits receipts as a pipe artifact — ctl/ack scan domain
    // unsigned acks are inert by discipline — the probe signs through the fixture
    // witness shape (cert verification layer wiring is the mechanical backlog item)
    const artPath = emitAckArtifact(bHome, receiverB, (acks) => acks.map((a) => ({ ...a, signature_b64: 'fixture-witness', instance_cert: { fixture: true } })));
    assert.ok(artPath, 'ack artifact materialized');
    // A's pipe scans B's ctl artifact (simulating transport: copy B's ctl file into A's scan)
    // — in production the pipe carries the bytes; here we close the loop by direct copy
    // through the ACTUAL pipe machinery: B sends, A receives
    const senderB = new ReplicationSender(path.join(bHome, 'namespaces', 'memory', 'spaces', 'bank'), 's', 'devB', undefined, bHome);
    const bFrames = senderB.emitPending(new Map(), new Set());
    const ctlFrames = bFrames.filter((f) => f.artifact_path.startsWith('ctl/ack/'));
    assert.ok(ctlFrames.length > 0, `ctl frames emitted — got: ${bFrames.map((f) => f.artifact_path).join('|') || 'nothing'}`);
    const receiverA = new ReplicationReceiver(aHome, { deviceId: 'devA' });
    receiverA.ingest(bFrames);
    // A drains — physical loop closed: bytes that left B as semantics arrive at A as authorization
    const drained = drainCtlInbox(aHome, { verifyWitness: () => true });
    assert.ok(drained.batches > 0, 'ctl batch drained from inbox');
    assert.ok(drained.adopted > 0, 'ack adopted into ledger');
    // deletion authorization now computable — the signed amendment is physically executable
    assert.equal(
      quorumAcked(aHome, 'trust-evidence-mirror/r/x.json', 100, ['devB']),
      true,
      'quorum computable from physically-arrived receipts —断头通路修复实证',
    );
  } finally {
    fs.rmSync(aHome, { recursive: true, force: true });
    fs.rmSync(bHome, { recursive: true, force: true });
  }
});

test('C2-2: corrupt ack ledger — zero authorization AND adoption refused both directions', () => {
  const h = home('corrupt');
  try {
    const art = 'presence/a.seg1.jsonl';
    ingestAcks(h, [ack('devB', art, 500)], { verifyWitness: () => true });
    // tamper: rewrite the confirmed_offset in place — chain must catch it
    const lp = path.join(h, 'rep-ack-ledger.jsonl');
    const lines = fs.readFileSync(lp, 'utf8').split('\n').filter((l) => l.trim());
    const e = JSON.parse(lines[0]);
    e.confirmed_offset = 9999;
    fs.writeFileSync(lp, JSON.stringify(e) + '\n');
    assert.equal(quorumAcked(h, art, 500, ['devB']), false, 'corrupt ledger = zero deletion authorization');
    const r = ingestAcks(h, [ack('devB', art, 600)], { verifyWitness: () => true });
    assert.equal(r.adopted, 0, 'corrupt ledger refuses further adoption — no silent chain extension');
    assert.ok(r.fork_evidence.some((f) => /corrupt/.test(f)));
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('R2-2: anonymous receiver emits nothing — anonymous witness is not a witness', () => {
  const h = home('anon');
  try {
    const receiver = new ReplicationReceiver(h);
    receiver.ingest([
      { op: 'REP_ANNOUNCE', space_id: 's', device_id: 'devA', artifact_path: 'trust-evidence-mirror/r/y.json', kind: 'trust_evidence', declared_len: 50, sent_at: new Date().toISOString(), closure_ref: null, sealed: true, seal_sha256: undefined },
      { op: 'REP_BYTES', artifact_path: 'trust-evidence-mirror/r/y.json', offset: 0, len: 50, bytes_b64: Buffer.alloc(50, 7).toString('base64') },
    ]);
    assert.equal(receiver.emitAcks().length, 0, 'no identity = no receipts — quorum keys never collapse onto unknown-receiver');
    const named = new ReplicationReceiver(h, { deviceId: 'devZ' });
    assert.ok(named.emitAcks().length >= 0, 'named receiver construction legal');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('C2-4: partial replication carries digest evidence — witness strongest exactly when needed', () => {
  const h = home('digest');
  try {
    const receiver = new ReplicationReceiver(h, { deviceId: 'devB' });
    receiver.ingest([
      { op: 'REP_ANNOUNCE', space_id: 's', device_id: 'devA', artifact_path: 'trust-evidence-mirror/r/z.json', kind: 'trust_evidence', declared_len: 200, sent_at: new Date().toISOString(), closure_ref: null, sealed: true, seal_sha256: undefined },
      { op: 'REP_BYTES', artifact_path: 'trust-evidence-mirror/r/z.json', offset: 0, len: 100, bytes_b64: Buffer.alloc(100, 9).toString('base64') },
    ]);
    const acks = receiver.emitAcks();
    assert.equal(acks.length, 1);
    assert.ok(acks[0].bytes_sha256.length === 64, 'in-flight artifact ack carries sha256 of held prefix — empty digest window closed');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('C5-2: absorbed ack batches are collectible — transient witness evidence dies after its semantics', () => {
  const h = home('gc');
  try {
    // seed ledger with absorbed offsets
    ingestAcks(h, [ack('devB', 'presence/a.seg1.jsonl', 500)], { verifyWitness: () => true });
    // craft a batch file whose every ack is at-or-below the ledger — fully absorbed
    fs.mkdirSync(path.join(h, 'ctl', 'ack'), { recursive: true });
    const stale = path.join(h, 'ctl', 'ack', 'ack-stale.json');
    fs.writeFileSync(stale, JSON.stringify(ack('devB', 'presence/a.seg1.jsonl', 300)) + '\n');
    const live = path.join(h, 'ctl', 'ack', 'ack-live.json');
    fs.writeFileSync(live, JSON.stringify(ack('devB', 'presence/a.seg1.jsonl', 900)) + '\n');
    const r = gcAckArtifacts(h);
    assert.deepEqual(r.collected, ['ack-stale.json'], 'absorbed batch collected');
    assert.deepEqual(r.retained, ['ack-live.json'], 'unabsorbed witness evidence retained — deletion authority is the ledger not the clock');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

// xiaoc hunt round-3 signed closure probes: compaction is a scheduled rebuild — semantics
// equivalent across the rebuild, and a crash mid-compaction is never worse than the original.
test('waterline compaction: semantics equivalent across rebuild, garbage temp file never contaminates', () => {
  const h = home('compact');
  try {
    // build a ledger with real waterline history: multiple advances per artifact
    const receiver = new ReplicationReceiver(h, { deviceId: 'devR' });
    const framesFor = (artifact: string, device: string, len: number, seal?: string) => ([
      { op: 'REP_ANNOUNCE', artifact_path: artifact, kind: 'memory', device_id: device, declared_len: len, ...(seal ? { seal_sha256: seal } : {}) } as never,
      { op: 'REP_BYTES', artifact_path: artifact, device_id: device, offset: 0, len, bytes_b64: Buffer.alloc(len, 65).toString('base64') } as never,
    ]);
    receiver.ingest(framesFor('presence/x.seg1.jsonl', 'devS', 100));
    const before = receiver.getWaterlines().get('presence/x.seg1.jsonl');
    assert.ok((before ?? 0) > 0, 'waterline advanced before compaction');
    receiver.compactLedger();
    // equivalence: reincarnated receiver reads the compacted ledger, same waterlines
    const reincarnated = new ReplicationReceiver(h, { deviceId: 'devR' });
    assert.equal(reincarnated.getWaterlines().get('presence/x.seg1.jsonl'), before, 'compaction preserves waterline semantics exactly');
    assert.equal(reincarnated.isFailClosed(), false, 'compacted ledger chain-verifies clean');
    // crash facet: a half-written/garbage temp file lying beside the ledger is inert
    fs.writeFileSync(path.join(h, 'rep-waterline-ledger.jsonl.compact-tmp'), 'HALF-WRITTEN-GARBAGE');
    const afterCrash = new ReplicationReceiver(h, { deviceId: 'devR' });
    assert.equal(afterCrash.getWaterlines().get('presence/x.seg1.jsonl'), before, 'garbage temp never contaminates the live ledger');
    assert.equal(afterCrash.isFailClosed(), false);
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('xiaob-r4: overlap_content_mismatch freezes without overwriting staging or advancing waterline, and malformed offsets do not crash', () => {
  const h = home('overlap-freeze');
  try {
    const receiver = new ReplicationReceiver(h, { deviceId: 'devR' });
    const art = 'history/committed/mem_main/seg1.jsonl';
    const goodBytes = Buffer.from('0123456789');
    const forkBytes = Buffer.from('XXXX456789ABCDEF');
    receiver.ingest([
      { op: 'REP_ANNOUNCE', space_id: 's', device_id: 'devA', artifact_path: art, kind: 'history_shard', declared_len: 16, sent_at: new Date().toISOString(), closure_ref: null, sealed: false },
      { op: 'REP_BYTES', artifact_path: art, offset: 0, len: 10, bytes_b64: goodBytes.toString('base64') },
    ]);
    assert.equal(receiver.getWaterlines().get(art), 10);

    // Send a conflicting overlapping frame that also extends past offset 10
    const rpt = receiver.ingest([
      { op: 'REP_BYTES', artifact_path: art, offset: 0, len: 16, bytes_b64: forkBytes.toString('base64') },
    ]);
    assert.ok(rpt.conflicts.some((c) => c.artifact_path === art && c.reason === 'overlap_content_mismatch'));
    assert.equal(receiver.getWaterlines().get(art), 10, 'waterline must NOT advance on conflicting fork frame');
    assert.equal(rpt.completed_artifacts.length, 0);

    // Staging file must still hold the original bytes, NOT the conflicting fork bytes
    const digest = crypto.createHash('sha256').update(art).digest('hex').slice(0, 32);
    const stagingBytes = fs.readFileSync(path.join(h, 'rep-quarantine', `${digest}.staging`));
    assert.equal(stagingBytes.toString('utf8'), '0123456789', 'conflicting fork bytes must never overwrite staging');

    // Malformed negative offset/len must be ignored cleanly without throwing RangeError
    assert.doesNotThrow(() => {
      receiver.ingest([
        { op: 'REP_BYTES', artifact_path: art, offset: -5, len: 4, bytes_b64: Buffer.from('abcd').toString('base64') },
        { op: 'REP_BYTES', artifact_path: art, offset: 0, len: -1, bytes_b64: '' },
      ]);
    });
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});
