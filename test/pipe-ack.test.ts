// pipe-batch Q1/Q2 probes (design v1.0 signed): waterline receipts are evidence —
// monotone absorption, fork detection, quorum-gated deletion, perishable exemption
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { ingestAcks, loadAckLedger, quorumAcked } from '../src/profile/local-offline/replication.js';
import type { RepAck } from '../src/profile/local-offline/replication.js';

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
