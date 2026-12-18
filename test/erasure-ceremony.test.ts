import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank, erasurePetitionBinding } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { canonicalJson } from '../src/core/canonical.js';

function homeOf(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-erasure-${label}-`));
}

function setup(home: string) {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  return { engine, bank: new MemoryBank(engine) };
}

function mintProof(engine: LocalOfflineEngine, fields: {
  memory_id: string; requested_up_to_revision: number; petition_binding: string;
  content?: string; purpose?: string; age_hours?: number;
}) {
  const identity = engine.identity;
  const unsigned = {
    nonce: crypto.randomBytes(16).toString('hex'),
    content_sha256: crypto.createHash('sha256').update(fields.content ?? 'reviewed', 'utf8').digest('hex'),
    purpose: fields.purpose ?? 'erasure-confirm',
    channel: 'local_cli',
    confirmed_at: new Date(Date.now() - (fields.age_hours ?? 0) * 3600_000).toISOString(),
    signer_device_id: identity.device_id,
    public_key_spki_b64: identity.public_key_spki_b64,
    memory_id: fields.memory_id,
    requested_up_to_revision: fields.requested_up_to_revision,
    petition_binding: fields.petition_binding,
  };
  const privKey = crypto.createPrivateKey({ key: Buffer.from(identity.private_key_pkcs8_b64, 'base64'), format: 'der', type: 'pkcs8' });
  const sig = crypto.sign(null, Buffer.from(canonicalJson(unsigned), 'utf8'), privKey);
  return { ...unsigned, signature_b64: sig.toString('base64') };
}

function petitionFor(bank: MemoryBank, memoryId: string, engine: LocalOfflineEngine) {
  // delegated petition path: the local owner device itself petitions via owner write path
  // simplest honest shape: use forget WITHOUT delegation — but owner-tier forget executes
  // immediately. The pending shape requires a delegated requester. For probe simplicity,
  // drive the internal path: petition via a pending erasure record is what confirmErasure
  // consumes — construct it through a delegation-free forget on a NON-owner tier.
  // In the single-device test topology every local write derives owner_self, so instead
  // probe the gates directly against a hand-built pending queue is impossible —
  // use the delegation ceremony properly.
  throw new Error('use petitioned() helper');
}

import { initDelegate, loadDelegation } from '../src/memory/delegate-init.js';
import { pinTrustedDeviceKey } from '../src/profile/local-offline/crypto-keys.js';

function petitioned(home: string, bank: MemoryBank, engine: LocalOfflineEngine, memoryId: string) {
  const del = initDelegate(home, { days: 90 });
  const delegation = loadDelegation(home);
  assert.ok(delegation, 'delegation resident');
  pinTrustedDeviceKey(home, {
    device_id: del.delegate_device_id,
    public_key_spki_b64: (delegation!.identity as { public_key_spki_b64: string }).public_key_spki_b64,
    namespace_id: 'memory',
    status: 'active',
    key_class: 'signing',
  } as never);
  bank.forget(memoryId, 'petition for probe', { identity: delegation!.identity as never, cert: delegation!.cert as never });
  const pending = bank.pendingErasures().filter((p) => p.memory_id === memoryId);
  assert.equal(pending.length, 1, 'petition queued');
  return { pending: pending[0], delegation: delegation! };
}

test('erasure-ceremony T4: valid ceremony proof executes and binds all four dimensions', () => {
  const home = homeOf('valid');
  const { engine, bank } = setup(home);
  const w = bank.write({ content: 'sensitive fact to be destroyed', importance: 500, category: 'fact' });
  const { pending } = petitioned(home, bank, engine, w.memory_id);
  const proof = mintProof(engine, {
    memory_id: w.memory_id,
    requested_up_to_revision: pending.requested_up_to_revision,
    petition_binding: erasurePetitionBinding(w.memory_id, pending.requested_up_to_revision, pending.commit_txn_id ?? ''),
    content: 'sensitive fact to be destroyed',
  });
  const r = bank.confirmErasure(w.memory_id, undefined, proof as never);
  assert.ok(r.txn_id, 'destruction executed');
  assert.equal(bank.read(w.memory_id), null, 'memory gone');
  fs.rmSync(home, { recursive: true, force: true });
});

test('erasure-ceremony T4: cross-memory replay fails closed', () => {
  const home = homeOf('xreplay');
  const { engine, bank } = setup(home);
  const w1 = bank.write({ content: 'memory one', importance: 500, category: 'fact' });
  const w2 = bank.write({ content: 'memory two', importance: 500, category: 'fact' });
  const p1 = petitioned(home, bank, engine, w1.memory_id);
  petitioned(home, bank, engine, w2.memory_id);
  // proof minted for memory ONE, execution attempted on memory TWO
  const proof = mintProof(engine, {
    memory_id: w1.memory_id,
    requested_up_to_revision: p1.pending.requested_up_to_revision,
    petition_binding: erasurePetitionBinding(w1.memory_id, p1.pending.requested_up_to_revision, p1.pending.commit_txn_id ?? ''),
  });
  assert.throws(() => bank.confirmErasure(w2.memory_id, undefined, proof as never), /memory binding mismatch/);
  fs.rmSync(home, { recursive: true, force: true });
});

test('erasure-ceremony T4: stale proof (25h) is not consent', () => {
  const home = homeOf('stale');
  const { engine, bank } = setup(home);
  const w = bank.write({ content: 'time sensitive', importance: 500, category: 'fact' });
  const { pending } = petitioned(home, bank, engine, w.memory_id);
  const proof = mintProof(engine, {
    memory_id: w.memory_id,
    requested_up_to_revision: pending.requested_up_to_revision,
    petition_binding: erasurePetitionBinding(w.memory_id, pending.requested_up_to_revision, pending.commit_txn_id ?? ''),
    age_hours: 25,
  });
  assert.throws(() => bank.confirmErasure(w.memory_id, undefined, proof as never), /stale/);
  fs.rmSync(home, { recursive: true, force: true });
});

test('erasure-ceremony T4: cross-purpose replay fails — an attestation proof is not a destruction license', () => {
  const home = homeOf('xpurpose');
  const { engine, bank } = setup(home);
  const w = bank.write({ content: 'purpose test', importance: 500, category: 'fact' });
  const { pending } = petitioned(home, bank, engine, w.memory_id);
  const proof = mintProof(engine, {
    memory_id: w.memory_id,
    requested_up_to_revision: pending.requested_up_to_revision,
    petition_binding: erasurePetitionBinding(w.memory_id, pending.requested_up_to_revision, pending.commit_txn_id ?? ''),
    purpose: 'memory-attest',
  });
  assert.throws(() => bank.confirmErasure(w.memory_id, undefined, proof as never), /purpose mismatch/);
  fs.rmSync(home, { recursive: true, force: true });
});

test('erasure-ceremony T4: drift gate — honest growth after petition blocks execution; owner-tier growth counted', () => {
  const home = homeOf('drift');
  const { engine, bank } = setup(home);
  const w = bank.write({ content: 'drift test', importance: 500, category: 'fact' });
  const { pending } = petitioned(home, bank, engine, w.memory_id);
  // owner-tier growth after the petition — unreviewed legitimate content
  bank.update(w.memory_id, { content: 'drift test — updated after petition', importance: 500, category: 'fact' });
  const proof = mintProof(engine, {
    memory_id: w.memory_id,
    requested_up_to_revision: pending.requested_up_to_revision,
    petition_binding: erasurePetitionBinding(w.memory_id, pending.requested_up_to_revision, pending.commit_txn_id ?? ''),
  });
  assert.throws(() => bank.confirmErasure(w.memory_id, undefined, proof as never), /drift gate/);
  fs.rmSync(home, { recursive: true, force: true });
});
