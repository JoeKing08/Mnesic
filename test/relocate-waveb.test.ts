/**
 * relocate-waveb.test.ts — wave-B trust inheritance probe locks (round-1 signed triad).
 * WB-L1 tier inheritance: owner_delegated survives relocation verbatim (re-execution killed it)
 * WB-L2 byte-identity: ciphertext bytes in target are the SAME bytes as source
 * WB-L3 forgery triad: doctored evidence voids inheritance — byte mismatch / wrong tombstone target
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { MemoryBank } from '../src/memory/bank.js';
import { relocateMemory } from '../src/memory/relocate.js';
import { canonicalJson } from '../src/core/canonical.js';
import { pinTrustedDeviceKey } from '../src/profile/local-offline/crypto-keys.js';

function mkHome(tag: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mns-wb-${tag}-`));
}

function mkDelegation(home: string, engine: LocalOfflineEngine, bank: MemoryBank) {
  const delegatePair = crypto.generateKeyPairSync('ed25519');
  const delegatePub = delegatePair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const delegatePriv = delegatePair.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
  const delegateIdentity = {
    device_id: 'dev_wb_delegate',
    public_key_spki_b64: delegatePub,
    private_key_pkcs8_b64: delegatePriv,
    created_at: new Date().toISOString(),
  };
  pinTrustedDeviceKey(home, {
    device_id: delegateIdentity.device_id,
    namespace_id: 'memory',
    public_key_spki_b64: delegatePub,
    status: 'active',
  });
  const owner = engine.identity;
  const unsignedCert = {
    schema_version: 1 as const,
    cert_id: 'delg_wb1',
    delegate_device_id: delegateIdentity.device_id,
    delegate_public_key_spki_b64: delegatePub,
    owner_device_id: owner.device_id,
    owner_public_key_spki_b64: owner.public_key_spki_b64,
    scope: {
      namespaces: ['memory'],
      operation_kinds: ['mem:write', 'mem:update'],
      tier_ceiling: 'owner_delegated' as const,
    },
    issued_at: '2020-01-01T00:00:00Z',
    expires_at: null,
    revocation_check: 'trusted-keys-presence' as const,
  };
  const ownerPriv = crypto.createPrivateKey({
    key: Buffer.from(owner.private_key_pkcs8_b64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const certSig = crypto.sign(null, Buffer.from(canonicalJson(unsignedCert), 'utf8'), ownerPriv).toString('base64');
  const cert = { ...unsignedCert, signature_b64: certSig };
  bank.endorseDelegation(cert as never);
  return { identity: delegateIdentity, cert };
}

test('WB-L1 (tier inheritance): owner_delegated survives relocation — inheritance is original evidence re-verified', () => {
  const home = mkHome('l1');
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
  const bank = new MemoryBank(engine, { spaceId: 'bank' });
  const delegation = mkDelegation(home, engine, bank);

  const w = bank.write({
    content: 'remote delegate fact',
    importance: 300,
    category: 'project',
    delegation: delegation as never,
  });
  assert.equal(bank.read(w.memory_id)?.trust_tier, 'owner_delegated');

  relocateMemory(engine, w.memory_id, 'bank', 'vault', 'wave-B probe');

  const vault = new MemoryBank(engine, { spaceId: 'vault' });
  const tip = vault.read(w.memory_id);
  assert.ok(tip);
  assert.equal(tip.trust_tier, 'owner_delegated',
    'INHERITANCE: the tier must survive the move — re-execution derived owner_self (attribution lie); byte-preserving evidence re-verification yields the original tier');
});

test('WB-L2 (byte-identity): ciphertext bytes in target are the same bytes committed in source', () => {
  const home = mkHome('l2');
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
  const bank = new MemoryBank(engine, { spaceId: 'bank' });
  const w = bank.write({ content: 'byte identity probe', importance: 100, category: 'project' });
  const exportedBefore = bank.relocationExport(w.memory_id);
  assert.ok(exportedBefore);

  relocateMemory(engine, w.memory_id, 'bank', 'vault', 'byte probe');

  const vault = new MemoryBank(engine, { spaceId: 'vault' });
  const exportedAfter = vault.relocationExport(w.memory_id);
  assert.ok(exportedAfter);
  assert.equal(
    (exportedAfter.revisions[0].payload as { ciphertext_b64: string }).ciphertext_b64,
    (exportedBefore.revisions[0].payload as { ciphertext_b64: string }).ciphertext_b64,
    'same ciphertext bytes — re-encryption would have minted a fresh nonce',
  );
  assert.equal(
    canonicalJson(exportedAfter.revisions[0].payload as never),
    canonicalJson(exportedBefore.revisions[0].payload as never),
    'full payload byte-identity',
  );
});

test('WB-L3 (forgery triad): doctored evidence is void — byte mismatch and wrong-target tombstone never decide by presence', () => {
  const home2 = mkHome('l3b');
  const engine2 = new LocalOfflineEngine({ homeDir: home2, registry: memoryRegistry() } as never);
  const bank2 = new MemoryBank(engine2, { spaceId: 'bank' });
  const delegation2 = mkDelegation(home2, engine2, bank2);
  const w2 = bank2.write({
    content: 'triad probe two',
    importance: 300,
    category: 'project',
    delegation: delegation2 as never,
  });
  relocateMemory(engine2, w2.memory_id, 'bank', 'vault', 'triad probe two');
  const vault2 = new MemoryBank(engine2, { spaceId: 'vault' });
  assert.equal(vault2.read(w2.memory_id)?.trust_tier, 'owner_delegated', 'precondition: inheritance live');

  // forgery: counterfeit evidence with wrong payload bytes + wrong-target tombstone + null proofs.
  // even operator-committed (passes gate ①), the mathematics void it — presence never decides.
  vault2.relocationEvidenceCommit({
    type: 'mem:relocate-evidence',
    memory_id: w2.memory_id,
    source_space: 'bank',
    revisions: [{
      revision: 1,
      original_txn_id: 'forged-txn',
      original_recorded_at: new Date().toISOString(),
      original_payload: { type: 'mem:write', memory_id: w2.memory_id, revision: 1, ciphertext_b64: 'AAAA' },
      original_commit_proof: null,
    }],
    hops: [{
      source_space: 'bank',
      target_space: 'WRONGSPACE',
      payload: { type: 'mem:relocate', memory_id: w2.memory_id, relocated_up_to_revision: 1, target_space: 'WRONGSPACE', reason: 'x', key_shredded_in_source: true },
      txn_id: 'forged-txn',
      commit_proof: null,
    }],
    canonical_version: 1,
  } as never);
  const tier = vault2.read(w2.memory_id)?.trust_tier;
  assert.equal(tier, 'owner_delegated', 'doctored evidence is void — mathematics, not presence, decides');
});

test('WB-L4 (multi-hop accumulation): A->B->C preserves tier across two moves — the chain walks', () => {
  const home = mkHome('l4');
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
  const bank = new MemoryBank(engine, { spaceId: 'bank' });
  const delegation = mkDelegation(home, engine, bank);
  const w = bank.write({
    content: 'multi-hop fact',
    importance: 300,
    category: 'project',
    delegation: delegation as never,
  });
  relocateMemory(engine, w.memory_id, 'bank', 'vault', 'hop one');
  relocateMemory(engine, w.memory_id, 'vault', 'cold', 'hop two');

  const cold = new MemoryBank(engine, { spaceId: 'cold' });
  const tip = cold.read(w.memory_id);
  assert.ok(tip);
  assert.equal(tip.trust_tier, 'owner_delegated', 'two hops later the original evidence still vouches');
  // hop chain accumulation visible in the evidence itself
  const ev = cold.relocationEvidenceExport(w.memory_id);
  assert.ok(ev);
  assert.equal((ev as unknown as { hops: unknown[] }).hops.length, 2, 'cumulative hops, never decapitated');
  // intermediate space vacated honestly
  assert.equal(new MemoryBank(engine, { spaceId: 'vault' }).read(w.memory_id), null);
});

test('WB-L5 (misattribution): a LEGITIMATE evidence bundle for memory-X attached to memory-Y is void — copy-cost attacks get their own lock', () => {
  // 小C terminal ruling: byte-tampering needs tamper capability, misattribution needs only copy
  // capability (evidence bundles are plaintext-readable) — different attacker paths, different probes.
  const home = mkHome('l5');
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
  const bank = new MemoryBank(engine, { spaceId: 'bank' });
  const delegation = mkDelegation(home, engine, bank);
  const wx = bank.write({ content: 'fact X', importance: 300, category: 'project', delegation: delegation as never });
  const wy = bank.write({ content: 'fact Y', importance: 300, category: 'project', delegation: delegation as never });

  // relocate X honestly — producing a fully legitimate evidence bundle
  relocateMemory(engine, wx.memory_id, 'bank', 'vault', 'honest move of X');
  const vault = new MemoryBank(engine, { spaceId: 'vault' });
  const legitX = vault.relocationEvidenceExport(wx.memory_id);
  assert.ok(legitX);

  // attacker byte-copies Y into cold WITHOUT ceremony, then attaches X's legitimate bundle — zero crypto needed
  const exportedY = bank.relocationExport(wy.memory_id);
  const cold = new MemoryBank(engine, { spaceId: 'cold' });
  cold.relocationImport(wy.memory_id, exportedY!.revisions.map((r: { payload: unknown }) => r.payload) as never);
  // keys are raw byte files at rest — the attacker copies those too (copy capability, still zero crypto)
  fs.mkdirSync(path.join(home, 'memory-keys', 'cold'), { recursive: true });
  fs.copyFileSync(path.join(home, 'memory-keys', 'bank', wy.memory_id + '.key'), path.join(home, 'memory-keys', 'cold', wy.memory_id + '.key'));
  cold.relocationEvidenceCommit({ ...(legitX as object), memory_id: wy.memory_id } as never);

  // Y's derived trust must NOT inherit — the bundle vouches for X's bytes, not Y's
  const tipY = cold.read(wy.memory_id);
  assert.ok(tipY);
  assert.notEqual(tipY.trust_tier, 'owner_delegated', 'misattributed evidence vouches nothing — copy-cost attack void');
  // meanwhile X's honest evidence still works — the lock bites attackers, not operators
  assert.equal(vault.read(wx.memory_id)!.trust_tier, 'owner_delegated');
});

test('xiaob-r7-audit: relocationKeyCopyTo blocks targetSpaceId path traversal and fails closed on conflicting target key', () => {
  const home = mkHome('r7-keycopy');
  try {
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
    const bank = new MemoryBank(engine, { spaceId: 'bank' });
    const w = bank.write({ content: 'secret move', importance: 300, category: 'project' });

    // Path traversal targetSpaceId must be rejected by MemoryKeyStore safe component guard
    assert.throws(() => bank.relocationKeyCopyTo(w.memory_id, '../escaped'), /not a safe key-tree path component/);

    // Differing key already present in target space must throw conflict instead of silently overwriting
    const targetDir = path.join(home, 'memory-keys', 'vault');
    fs.mkdirSync(targetDir, { recursive: true });
    const diffKey = Buffer.alloc(32, 0xaa);
    fs.writeFileSync(path.join(targetDir, `${w.memory_id}.key`), diffKey);
    assert.throws(() => bank.relocationKeyCopyTo(w.memory_id, 'vault'), /relocation key conflict/);
    assert.ok(fs.readFileSync(path.join(targetDir, `${w.memory_id}.key`)).equals(diffKey), 'existing conflicting key preserved');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});
