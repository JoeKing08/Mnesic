import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import {
  ReplicationSender,
  ReplicationReceiver,
  encodeFrame,
  decodeFrames,
  type RepFrame,
} from '../src/profile/local-offline/replication.js';
import { runActivationScan, recordGenesisCeremony, genesisAssessment } from '../src/memory/activation.js';
import { pinTrustedDeviceKey } from '../src/profile/local-offline/crypto-keys.js';
import type { LocalOfflineEngine as EngineT } from '../src/profile/local-offline/txn-engine.js';

function homeOf(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mns-act-${label}-`));
}

function writeBank(home: string, contents: string[]): InstanceType<typeof EngineT> {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  for (const c of contents) {
    bank.write({ content: c, importance: 500, category: 'fact' });
  }
  return engine;
}

function spaceRoot(home: string): string {
  return path.join(home, 'namespaces', 'memory', 'spaces', 'bank');
}

function pipe(senderHome: string, receiverHome: string): ReturnType<ReplicationReceiver['ingest']> {
  const sender = new ReplicationSender(spaceRoot(senderHome), 'bank', 'dev_sender');
  const receiver = new ReplicationReceiver(receiverHome);
  const frames = sender.emitPending(new Map(), new Set());
  const wire = frames.map(encodeFrame).join('');
  const decoded = decodeFrames(wire);
  return receiver.ingest(decoded.frames);
}

test('activation consumer: replicated bytes come alive — genesis gate, activation, idempotency', () => {
  const src = homeOf('src');
  const srcEngine = writeBank(src, ['activation alpha fact', 'activation beta fact']);
  const dst = homeOf('dst');
  const report = pipe(src, dst);
  assert.ok(report.completed_artifacts.length >= 2, 'transport delivered complete artifacts');

  // disaster-recovery trust discipline: the operator pins the source device's key —
  // import verifies commit_intent_proof signatures against trusted keys, and an
  // unpinned source earns exactly nothing (verified ranges stay empty). This pinning
  // IS part of the recovery ceremony, not an implementation detail.
  pinTrustedDeviceKey(dst, {
    device_id: srcEngine.identity.device_id,
    namespace_id: 'memory',
    space_id: 'bank',
    public_key_spki_b64: srcEngine.identity.public_key_spki_b64,
    status: 'active',
    note: 'test: disaster-recovery source pin',
  } as Parameters<typeof pinTrustedDeviceKey>[1]);

  const dstEngine = new LocalOfflineEngine({ homeDir: dst, registry: memoryRegistry() });

  // genesis gate: first activation with a non-empty inbox must NOT proceed silently —
  // "do nothing and auto-trust" is explicitly forbidden (B-5b)
  const gated = runActivationScan(dst, dstEngine);
  assert.equal(gated.genesis_pending, true, 'genesis ceremony required before first activation');
  assert.equal(gated.activated.length, 0);

  const assess = genesisAssessment(dst);
  assert.ok(assess.artifact_count >= 2, 'assessment counts artifacts for the ceremony display');
  assert.ok(assess.time_range !== null, 'semi-independent time-range reference present');

  // ceremony recorded — consent-only in test (no second copy exists here)
  recordGenesisCeremony(dst, 'consent-only');
  const scan1 = runActivationScan(dst, dstEngine);
  assert.equal(scan1.genesis_pending, false);
  assert.ok(scan1.activated.length >= 1, `activation consumed artifacts: ${JSON.stringify(scan1)}`);
  assert.equal(scan1.ledger_chain_ok, true);

  // memory content keys travel by the separate secure channel (key backup), never in
  // replication — the operator restores them as part of disaster recovery. Without keys
  // the scan honestly shows UNDECRYPTABLE SHELLS (invariant-5, campaign-2 round-3):
  // "alive but unreadable here" must never be indistinguishable from "nothing there".
  // This is NOT the forget-shred semantics — shredding is intentional audited destruction;
  // key-absence is neither destruction nor emptiness. With keys restored the memories
  // decrypt alive.
  const bank = new MemoryBank(dstEngine);
  const keyless = bank.scan({});
  assert.ok(keyless.length >= 2, 'invariant-5: undecryptable memories surface as shells, never silent');
  assert.ok(keyless.every((e) => e.undecryptable === true), 'shells annotated undecryptable');
  assert.ok(keyless.every((e) => e.content === undefined), 'shell content absent — honest unreadability');
  assert.ok(keyless.every((e) => typeof e.memory_id === 'string' && typeof e.revision === 'number'), 'shells carry ledger-visible metadata');
  fs.cpSync(path.join(src, 'memory-keys'), path.join(dst, 'memory-keys'), { recursive: true });
  const bankKeyed = new MemoryBank(new LocalOfflineEngine({ homeDir: dst, registry: memoryRegistry() }));
  const scanned = bankKeyed.scan({});
  const contents = scanned.map((e) => e.content ?? '');
  assert.ok(contents.some((c) => c.includes('activation alpha')), `alpha alive in scan, got ${JSON.stringify(contents)}`);
  assert.ok(contents.some((c) => c.includes('activation beta')), 'beta alive in scan');

  // lossless evidence: activated artifacts migrated to rep-activated, never deleted
  assert.ok(fs.existsSync(path.join(dst, 'rep-activated')), 'activation evidence dir exists');
  assert.ok(fs.readdirSync(path.join(dst, 'rep-activated')).length >= 1, 'activated evidence preserved');

  // idempotency: a second scan activates nothing new
  const scan2 = runActivationScan(dst, dstEngine);
  assert.equal(scan2.activated.length, 0, 'repeat scan is a no-op (idempotent)');
});

test('activation halts on waterline ledger chain discontinuity — wrong-chain verification is no verification', () => {
  const src = homeOf('src2');
  writeBank(src, ['chain test memory']);
  const dst = homeOf('dst2');
  pipe(src, dst);
  recordGenesisCeremony(dst, 'consent-only');

  // corrupt the ledger: append a forged entry breaking the chain
  const ledgerPath = path.join(dst, 'rep-waterline-ledger.jsonl');
  fs.appendFileSync(ledgerPath, `${JSON.stringify({
    v: 2, artifact_path: 'history/committed/evil.jsonl', offset: 1, bytes_sha256: 'x',
    prev_hash: 'forged', chain_hash: 'forged', at: new Date().toISOString(),
  })}\n`);

  const dstEngine = new LocalOfflineEngine({ homeDir: dst, registry: memoryRegistry() });
  const report = runActivationScan(dst, dstEngine);
  assert.equal(report.ledger_chain_ok, false);
  assert.equal(report.activated.length, 0, 'halted — nothing activates against a broken chain');
  assert.ok(report.notes.some((n) => n.includes('discontinuity')));
});
