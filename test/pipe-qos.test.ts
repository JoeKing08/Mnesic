// pipe-batch Q3/Q4 acceptance probes (signed v1.0): the bandwidth dimension of sybil
// doctrine — flooding evicts only the attacker's own share, evidence starvation fails
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { ReplicationReceiver, qosBucket } from '../src/profile/local-offline/replication.js';
import type { RepFrame } from '../src/profile/local-offline/replication.js';

function home(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `pipeqos-${label}-`));
}
function announce(device: string, art: string, kind: string, len: number): RepFrame {
  return { op: 'REP_ANNOUNCE', space_id: 's', device_id: device, artifact_path: art, kind: kind as never, declared_len: len, sent_at: new Date().toISOString(), closure_ref: null, sealed: false };
}
function bytes(art: string, offset: number, payload: Buffer): RepFrame {
  return { op: 'REP_BYTES', artifact_path: art, offset, len: payload.length, bytes_b64: payload.toString('base64') };
}

test('Q4: evidence starvation attack fails — presence flood cannot touch the evidence bucket', () => {
  const h = home('flood');
  try {
    // small quota so buckets are tight: 1MB total → evidence 512KB, perishable 153KB
    const receiver = new ReplicationReceiver(h, { quotaBytes: 1024 * 1024 });
    // attacker floods presence frames (sybil heartbeat storm)
    const flood: RepFrame[] = [];
    for (let i = 0; i < 40; i++) {
      const art = `presence/evil.seg${i}.jsonl`;
      flood.push(announce('devEvil', art, 'presence_stream', 64 * 1024));
      flood.push(bytes(art, 0, Buffer.alloc(64 * 1024, 7)));
    }
    const floodReport = receiver.ingest(flood);
    // honest evidence arrives AFTER the flood — it must have guaranteed capacity
    const evFrames: RepFrame[] = [
      announce('devHonest', 'trust-evidence-mirror/revocations/r1.json', 'trust_evidence', 1024),
      bytes('trust-evidence-mirror/revocations/r1.json', 0, Buffer.alloc(1024, 1)),
    ];
    const report2 = receiver.ingest(evFrames);
    const report = { evicted: [...floodReport.evicted, ...report2.evicted] };
    // the honest evidence artifact survives: never evicted
    const evictedEvidence = report.evicted.filter((p) => p.startsWith('trust-evidence'));
    assert.equal(evictedEvidence.length, 0, `evidence bucket untouchable by perishable flood — evicted: ${evictedEvidence.join(',')}`);
    // and the flood mostly evicted ITSELF (attacker eats own share)
    const evictedPresence = report.evicted.filter((p) => p.startsWith('presence/'));
    assert.ok(evictedPresence.length > 0, 'flood pressure turns on the flooder');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('Q4: bucket-internal device fairness — a validly-signed evidence flood evicts only the attacker share', () => {
  const h = home('devfair');
  try {
    const receiver = new ReplicationReceiver(h, { quotaBytes: 1024 * 1024 });
    // attacker floods the EVIDENCE bucket itself with validly-signed garbage — the
    // hardest case: classification cannot help, only per-device fairness can
    const flood: RepFrame[] = [];
    for (let i = 0; i < 30; i++) {
      const art = `trust-evidence-mirror/spam/e${i}.json`;
      flood.push(announce('devEvil', art, 'trust_evidence', 32 * 1024));
      flood.push(bytes(art, 0, Buffer.alloc(32 * 1024, 3)));
    }
    const fr = receiver.ingest(flood);
    // honest device evidence — small but must survive
    const honest: RepFrame[] = [
      announce('devHonest', 'trust-evidence-mirror/revocations/real.json', 'trust_evidence', 2048),
      bytes('trust-evidence-mirror/revocations/real.json', 0, Buffer.alloc(2048, 9)),
    ];
    const hr = receiver.ingest(honest);
    const report = { evicted: [...fr.evicted, ...hr.evicted] };
    const honestEvicted = report.evicted.filter((p) => p.includes('real.json'));
    assert.equal(honestEvicted.length, 0, 'honest device share untouchable — attacker eats own allocation');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('Q3 unit: bucket classification is exhaustive over the kind enum', () => {
  for (const k of ['history_shard', 'journal_shard', 'txn_manifest', 'finalization_cert', 'blob', 'trust_evidence', 'presence_stream', 'sync_reconcile'] as const) {
    assert.ok(['evidence', 'record', 'perishable'].includes(qosBucket(k)), `${k} classified`);
  }
  assert.equal(qosBucket('trust_evidence'), 'evidence');
  assert.equal(qosBucket('presence_stream'), 'perishable');
});
