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
  scanArtifacts,
  encodeFrame,
  decodeFrames,
  mirrorTrustEvidence,
} from '../src/profile/local-offline/replication.js';
import {
  issueTrustTransition,
  readTrustEvidence,
} from '../src/profile/local-offline/trust-evidence.js';
import { canonicalObjectHash } from '../src/profile/local-offline/crypto-keys.js';


function homeOf(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mns-piggy-${label}-`));
}
function spaceRoot(home: string): string {
  return path.join(home, 'namespaces', 'memory', 'spaces', 'bank');
}
function writeBank(home: string, contents: string[]): void {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  for (const c of contents) bank.write({ content: c, importance: 500, category: 'fact' });
}

test('wave-4: writeEvidence mirrors unconditionally into every space scan domain (cold spaces included)', () => {
  const home = homeOf('mirror');
  writeBank(home, ['seed']); // creates namespaces/memory/spaces/bank layout
  const engine0 = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const t = issueTrustTransition({
    homeDir: home, identity: engine0.identity, namespaceId: 'memory', spaceId: 'bank',
    subjectDeviceId: 'dev_subject', subjectPublicKeySpkiB64: 'x'.repeat(32),
    transition: 'pin', toStatus: 'active',
  });
  // authoritative copy exists
  const stored = readTrustEvidence(home);
  assert.ok(stored.length >= 2, 'genesis authorization + transition stored');
  // mirror copy exists inside the space scan domain at the same relative path
  const mirrorDir = path.join(spaceRoot(home), 'trust-evidence-mirror');
  assert.ok(fs.existsSync(mirrorDir), 'mirror dir created even though replication was never configured');
  let mirrorFiles = 0;
  const walk = (d: string) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else mirrorFiles++; } };
  walk(mirrorDir);
  assert.equal(mirrorFiles, stored.length, 'fan-out count matches authoritative evidence count');
  assert.ok(t.transition_id);
});

test('wave-4: mirror artifacts classify as trust_evidence and stream byte-exact to receiver inbox', () => {
  const src = homeOf('src');
  writeBank(src, ['alpha']);
  const engineId = new LocalOfflineEngine({ homeDir: src, registry: memoryRegistry() });
  issueTrustTransition({
    homeDir: src, identity: engineId.identity, namespaceId: 'memory', spaceId: 'bank',
    subjectDeviceId: 'dev_subj', subjectPublicKeySpkiB64: 'y'.repeat(32),
    transition: 'pin', toStatus: 'active',
  });
  const artifacts = scanArtifacts(spaceRoot(src));
  const mirrors = artifacts.filter((a) => a.kind === 'trust_evidence');
  assert.ok(mirrors.length >= 2, 'ghost channel materialized — mirror artifacts classified');
  assert.ok(mirrors.every((a) => a.born_sealed), 'mirror artifacts immutable-at-birth');

  const dst = homeOf('dst');
  const sender = new ReplicationSender(spaceRoot(src), 'bank', 'dev_sender', 64 * 1024, src);
  const receiver = new ReplicationReceiver(dst);
  const frames = sender.emitPending(new Map(), new Set());
  const wire = frames.map(encodeFrame).join('');
  const decoded = decodeFrames(wire);
  receiver.ingest(decoded.frames);
  for (const art of mirrors) {
    const srcBytes = fs.readFileSync(path.join(spaceRoot(src), ...art.artifact_path.split('/')));
    const inbox = receiver.readInbox(art.artifact_path);
    assert.ok(inbox, `mirror artifact ${art.artifact_path} arrived`);
    assert.deepEqual(inbox, srcBytes, 'byte-exact through the pipe');
  }
});

test('wave-4: mirrorTrustEvidence backfill heals pre-configuration evidence (bite-1 regression probe)', () => {
  const home = homeOf('backfill');
  writeBank(home, ['seed']);
  const engineId2 = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  issueTrustTransition({
    homeDir: home, identity: engineId2.identity, namespaceId: 'memory', spaceId: 'bank',
    subjectDeviceId: 'dev_legacy', subjectPublicKeySpkiB64: 'z'.repeat(32),
    transition: 'pin', toStatus: 'active',
  });
  // simulate pre-hook deployment: wipe the mirror, evidence exists only in the authoritative store
  fs.rmSync(path.join(spaceRoot(home), 'trust-evidence-mirror'), { recursive: true, force: true });
  const n = mirrorTrustEvidence(home, spaceRoot(home));
  assert.ok(n >= 2, 'backfill re-mirrors everything missing');
  const n2 = mirrorTrustEvidence(home, spaceRoot(home));
  assert.equal(n2, 0, 'idempotent — content-identical files are not rewritten');
});

test('wave-4 acceptance: dual-channel consistency — streaming receiver admits identical evidence store to sync-package receiver', () => {
  // channel 1 (streaming): mirror -> frames -> inbox -> activation admission replay
  const src = homeOf('dc-src');
  writeBank(src, ['alpha']);
  const engineId = new LocalOfflineEngine({ homeDir: src, registry: memoryRegistry() });
  issueTrustTransition({
    homeDir: src, identity: engineId.identity, namespaceId: 'memory', spaceId: 'bank',
    subjectDeviceId: 'dev_a', subjectPublicKeySpkiB64: 'a'.repeat(32),
    transition: 'pin', toStatus: 'active',
  });
  const streamDst = homeOf('dc-stream');
  const sender = new ReplicationSender(spaceRoot(src), 'bank', 'dev_sender', 64 * 1024, src);
  const receiver = new ReplicationReceiver(streamDst);
  const frames = sender.emitPending(new Map(), new Set());
  receiver.ingest(decodeFrames(frames.map(encodeFrame).join('')).frames);
  // gather mirror bytes from receiver inbox — the admission input
  const mirrorArts = scanArtifacts(spaceRoot(src)).filter((a) => a.kind === 'trust_evidence');
  const streamedObjects: unknown[] = [];
  for (const art of mirrorArts) {
    const bytes = receiver.readInbox(art.artifact_path);
    assert.ok(bytes);
    streamedObjects.push(JSON.parse(bytes.toString('utf8')));
  }
  // channel 2 (sync-package shape): same evidence objects as they would arrive in a package
  const pkgObjects = readTrustEvidence(src);
  // the principle-1 operational test: identical evidence inputs, byte-for-byte
  const canon = (arr: unknown[]) => arr.map((o) => canonicalObjectHash(o as never)).sort();
  assert.deepEqual(canon(streamedObjects), canon(pkgObjects),
    'principle-1: streaming channel carries exactly the evidence set the package channel carries — no filtering, no loss');
});
