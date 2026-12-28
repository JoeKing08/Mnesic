// T4 federation tier-preservation matrix (signed v0.2 + T4-2b amendment).
// Core doctrine pinned by these probes: tier is CONSTRUCTIVELY device-local —
// byte evidence travels, pin registries never do; consumers recompute, never
// inherit. T4-5 is the soul: same bytes different tier is a FEATURE not a bug.
// T4-2b red-green locks the live hole: unsigned/forged commit proofs must never
// inherit tier — three-state proof loading (absent/valid/forged) makes the
// forgery proposition inescapable at the type level
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { deriveMemoryTrustTier, loadCommitIntentProof } from '../src/memory/trust.js';
import { canonicalJson } from '../src/core/canonical.js';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

function keypair() {
  const kp = crypto.generateKeyPairSync('ed25519');
  return {
    pub: kp.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
    priv: kp.privateKey,
    privB64: kp.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
  };
}

function makeProof(signer: { deviceId: string; pub: string }, priv: crypto.KeyObject | null, txnId = 'txn_t4probe'): Record<string, unknown> {
  const unsigned = {
    proof_type: 'signed_attestation',
    mode: 'ed25519_signed',
    txn_id: txnId,
    namespace_id: 'memory',
    space_id: 'bank',
    manifest_hash: 'abc123',
    expected_parent_heads: {},
    expected_journal_head: null,
    fencing_epoch: 1,
    signer_device_id: signer.deviceId,
    public_key_spki_b64: signer.pub,
    issued_at: new Date().toISOString(),
  };
  const signature_b64 = priv
    ? crypto.sign(null, Buffer.from(canonicalJson(unsigned), 'utf8'), priv).toString('base64')
    : Buffer.from('garbage-forged-signature').toString('base64');
  return { ...unsigned, signature_b64 };
}

function baseInputs(over: Record<string, unknown>): never {
  return {
    proof: null,
    confirmationProof: undefined,
    decryptedContent: 't4 probe content',
    trustedKeys: [],
    namespaceId: 'memory',
    spaceId: 'bank',
    ownDeviceId: 'dev_self',
    operationKind: 'mem:write',
    ...over,
  } as never;
}

const TIER_RANK = (t: string) =>
  ['revoked_untrusted', 'unverified_import', 'retired_legacy', 'device_verified', 'owner_delegated', 'owner_self', 'human_authority'].indexOf(t);

// ── T4-2b RED probe first: current exploitation proof. This test documents the
// hole as court evidence — after the fix it must INVERT (red-green lock) ──
test('T4-2b red-green lock part A: derivation of forged-state input caps at unverified + ignites evidence', () => {
  // red evidence captured pre-fix: garbage-signature proof claiming the victim's own
  // device inherited owner_self (the hole was live — court exhibit in commit history).
  // post-fix: forged state can only degrade, and forgery evidence MUST surface
  const victim = keypair();
  void victim;
  const r = deriveMemoryTrustTier(baseInputs({
    proof: { kind: 'forged', reason: 'signature invalid', claimed_signer: 'dev_self' },
    trustedKeys: [{ device_id: 'dev_self', public_key_spki_b64: victim.pub, status: 'active', namespace_id: 'memory' }],
  }));
  assert.equal(r.tier, 'unverified_import', 'forged evidence caps at unverified_import — never inherited');
  assert.ok(r.forgery_evidence, 'forgery is active malice — the evidence field must ignite, never silent downgrade');
  assert.ok(r.forgery_evidence!.includes('dev_self'), 'evidence names the claimed signer');
});

test('T4-2b part B: loader verifies — garbage signature yields forged state, never a proof object', () => {
  // the type-level guarantee 小C ruled: verification happens AT LOAD, there is no
  // legal path to an unverified proof object. File-level fixture: a cert claiming
  // pinned identity with garbage signature must come back forged, not valid
  const kp = keypair();
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 't4load-'));
  try {
    const spaceRoot = path.join(home, 'spaces', 'bank');
    const certDir = path.join(spaceRoot, 'transactions', 'committed');
    fs.mkdirSync(certDir, { recursive: true });
    const forgedProof = makeProof({ deviceId: 'dev_x', pub: kp.pub }, null);
    fs.writeFileSync(path.join(certDir, 'txn_t4probe.finalized.json'), JSON.stringify({
      certificate: { commit_intent_proof: forgedProof },
    }));
    const state = loadCommitIntentProof(spaceRoot, 'txn_t4probe', {
      trustedKeys: [{ device_id: 'dev_x', public_key_spki_b64: kp.pub, status: 'active', namespace_id: 'memory', space_id: 'bank' }] as never,
      namespaceId: 'memory',
      spaceId: 'bank',
    });
    assert.equal(state.kind, 'forged', 'garbage signature = forged, not absent, not valid');
    // control: honestly signed proof of the same shape yields valid
    const honestProof = makeProof({ deviceId: 'dev_x', pub: kp.pub }, kp.priv, 'txn_honest');
    fs.writeFileSync(path.join(certDir, 'txn_honest.finalized.json'), JSON.stringify({
      certificate: { commit_intent_proof: honestProof },
    }));
    const honest = loadCommitIntentProof(spaceRoot, 'txn_honest', {
      trustedKeys: [{ device_id: 'dev_x', public_key_spki_b64: kp.pub, status: 'active', namespace_id: 'memory', space_id: 'bank' }] as never,
      namespaceId: 'memory',
      spaceId: 'bank',
    });
    assert.equal(honest.kind, 'valid', 'control — honest signature passes the same gate');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('T4-1 recomputation determinism: same byte evidence + same pins → same tier, across fresh invocations', () => {
  const kp = keypair();
  const proof = makeProof({ deviceId: 'dev_x', pub: kp.pub }, kp.priv);
  const pins = [{ device_id: 'dev_x', public_key_spki_b64: kp.pub, status: 'active', namespace_id: 'memory' }];
  const mk = () => baseInputs({ proof: { kind: 'valid', proof }, trustedKeys: pins });
  const r1 = deriveMemoryTrustTier(mk());
  const r2 = deriveMemoryTrustTier(mk());
  assert.equal(r1.tier, r2.tier, 'recomputation is a pure function of bytes×pins — cross-process invariance');
  assert.equal(r1.tier, 'device_verified', 'control: valid proof + active pin yields device_verified');
});

test('T4-2 absent proof: cap at unverified_import, never preserve write-side claims', () => {
  const r = deriveMemoryTrustTier(baseInputs({ proof: { kind: 'absent' } }));
  assert.equal(r.tier, 'unverified_import', 'absent evidence is weak evidence — downward-only in federation');
});

test('T4-5 same bytes, different tier — pin asymmetry is a FEATURE (doctrine landmark)', () => {
  // THE soul probe: this test is a monument against design drift. Anyone who
  // "unifies the tier view" in future hits this red first. tier = f(bytes, LOCAL
  // pins) — the same replicated bytes MUST yield different tiers on devices with
  // different trust decisions, because trust is a local judgment not a payload
  const kp = keypair();
  const proof = makeProof({ deviceId: 'dev_x', pub: kp.pub }, kp.priv);
  const pinned = deriveMemoryTrustTier(baseInputs({
    proof: { kind: 'valid', proof },
    trustedKeys: [{ device_id: 'dev_x', public_key_spki_b64: kp.pub, status: 'active', namespace_id: 'memory' }],
  }));
  const unpinned = deriveMemoryTrustTier(baseInputs({ proof: { kind: 'valid', proof }, trustedKeys: [] }));
  assert.equal(pinned.tier, 'device_verified', 'X pinned the signer — verified tier');
  assert.equal(unpinned.tier, 'unverified_import', 'Y did not — same bytes, lower tier, BY DESIGN');
  assert.notEqual(pinned.tier, unpinned.tier, 'tier device-locality is the feature this probe exists to protect');
});

test('T4-4 revocation-lag boundary: pre-revocation commits keep write-time tier, post-revocation drop', () => {
  const kp = keypair();
  const proof = makeProof({ deviceId: 'dev_x', pub: kp.pub }, kp.priv);
  const pins = [{
    device_id: 'dev_x', public_key_spki_b64: kp.pub, status: 'revoked', namespace_id: 'memory',
    pinned_at: '2026-01-01T00:00:00Z',
    status_history: [{ at: '2026-06-01T00:00:00Z', status: 'revoked' }],
  }];
  // committed BEFORE revocation — write-time tier survives (retroactive erasure is doctrine suicide)
  const before = deriveMemoryTrustTier(baseInputs({
    proof: { kind: 'valid', proof }, trustedKeys: pins, committedAt: '2026-05-01T00:00:00Z',
  }));
  // committed AFTER revocation — evidence of adversarial provenance, zero trust
  const after = deriveMemoryTrustTier(baseInputs({
    proof: { kind: 'valid', proof }, trustedKeys: pins, committedAt: '2026-07-01T00:00:00Z',
  }));
  assert.ok(TIER_RANK(before.tier) > TIER_RANK(after.tier),
    `revocation boundary: before=${before.tier} must outrank after=${after.tier}`);
});
test('T4-3 endorsement chain recomputation: complete three-piece evidence yields owner_delegated on the receiver', () => {
  // the evidence-completeness probe 小C scoped: a delegated write carries cert +
  // endorsement + valid proof — after replication the receiver recompute must
  // derive owner_delegated (not unverified_import). If any piece of the chain is
  // byte-incomplete the tier must drop — evidence completeness IS the transport
  const delegate = keypair();
  const owner = keypair();
  const proof = makeProof({ deviceId: 'dev_delegate', pub: delegate.pub }, delegate.priv);
  const unsignedCert = {
    schema_version: 1 as const,
    cert_id: 'delg_t4probe',
    delegate_device_id: 'dev_delegate',
    delegate_public_key_spki_b64: delegate.pub,
    owner_device_id: 'dev_owner',
    owner_public_key_spki_b64: owner.pub,
    scope: { namespaces: ['memory'], operation_kinds: ['mem:write'], tier_ceiling: 'owner_delegated' as const },
    issued_at: '2026-01-01T00:00:00Z',
    expires_at: '2027-01-01T00:00:00Z',
  };
  const certSig = crypto.sign(null, Buffer.from(canonicalJson(unsignedCert), 'utf8'), owner.priv).toString('base64');
  const cert = { ...unsignedCert, signature_b64: certSig };
  const pins = [
    { device_id: 'dev_delegate', public_key_spki_b64: delegate.pub, status: 'active', namespace_id: 'memory', pinned_at: '2025-12-01T00:00:00Z' },
    { device_id: 'dev_owner', public_key_spki_b64: owner.pub, status: 'active', namespace_id: 'memory', pinned_at: '2025-12-01T00:00:00Z' },
  ];
  const endorsement = {
    cert_id: 'delg_t4probe',
    delegate_device_id: 'dev_delegate',
    owner_device_id: 'dev_owner',
    signer_device_id: 'dev_owner',
    signer_public_key_spki_b64: owner.pub,
  };
  const committedAt = '2026-06-01T00:00:00Z';
  const complete = deriveMemoryTrustTier(baseInputs({
    proof: { kind: 'valid', proof },
    trustedKeys: pins,
    delegationCert: cert,
    endorsements: [endorsement],
    committedAt,
  }));
  assert.equal(complete.tier, 'owner_delegated', 'complete chain recomputes to owner_delegated — evidence completeness is the transport');
  // negative control: endorsement absent (byte-incomplete replication) — the tier
  // must drop, never cache the write-side claim
  const incomplete = deriveMemoryTrustTier(baseInputs({
    proof: { kind: 'valid', proof },
    trustedKeys: pins,
    delegationCert: cert,
    endorsements: [],
    committedAt,
  }));
  assert.ok(TIER_RANK(incomplete.tier) < TIER_RANK(complete.tier),
    `incomplete chain must degrade — got ${incomplete.tier}`);
});

test('xiaoc-r7-T1: multi-key device scope precedence + malformed delegation scope fail-closed', () => {
  const globalKp = keypair();
  const spaceKp = keypair();
  const proofSpace = makeProof({ deviceId: 'dev_multi', pub: spaceKp.pub }, spaceKp.priv);

  // 1) Space-scoped active key must NOT be shadowed by an earlier global key for the same device_id
  const pinsGlobalFirst = [
    { device_id: 'dev_multi', public_key_spki_b64: globalKp.pub, status: 'active' as const, namespace_id: 'memory' },
    { device_id: 'dev_multi', public_key_spki_b64: spaceKp.pub, status: 'active' as const, namespace_id: 'memory', space_id: 'bank' },
  ];
  const resSpace = deriveMemoryTrustTier(baseInputs({
    proof: { kind: 'valid', proof: proofSpace },
    trustedKeys: pinsGlobalFirst,
  }));
  assert.equal(resSpace.tier, 'device_verified', 'space-scoped active key must verify even when global key appears first');

  // 2) Space-scoped revoked key must take precedence over an earlier global active key
  const pinsSpaceRevoked = [
    { device_id: 'dev_multi', public_key_spki_b64: spaceKp.pub, status: 'active' as const, namespace_id: 'memory' },
    {
      device_id: 'dev_multi', public_key_spki_b64: spaceKp.pub, status: 'revoked' as const, namespace_id: 'memory', space_id: 'bank',
      pinned_at: '2026-01-01T00:00:00Z',
      status_history: [{ at: '2026-02-01T00:00:00Z', status: 'revoked' as const }],
    },
  ];
  const resRevoked = deriveMemoryTrustTier(baseInputs({
    proof: { kind: 'valid', proof: proofSpace },
    trustedKeys: pinsSpaceRevoked,
    committedAt: '2026-03-01T00:00:00Z',
  }));
  assert.equal(resRevoked.tier, 'revoked_untrusted', 'space-scoped revocation must override global active pin');

  // 3) Malformed delegation cert scope (non-array namespaces or unknown tier_ceiling) must degrade cleanly without throwing
  const owner = keypair();
  const badCertBase = {
    schema_version: 1 as const,
    cert_id: 'delg_bad_scope',
    delegate_device_id: 'dev_multi',
    delegate_public_key_spki_b64: spaceKp.pub,
    owner_device_id: 'dev_owner',
    owner_public_key_spki_b64: owner.pub,
    scope: { namespaces: ['memory'], operation_kinds: ['mem:write'], tier_ceiling: 'bogus_tier' as unknown as 'owner_delegated' },
    issued_at: '2026-01-01T00:00:00Z',
    expires_at: '2027-01-01T00:00:00Z',
  };
  const badSig = crypto.sign(null, Buffer.from(canonicalJson(badCertBase), 'utf8'), owner.priv).toString('base64');
  const badRes = deriveMemoryTrustTier(baseInputs({
    proof: { kind: 'valid', proof: proofSpace },
    trustedKeys: [
      ...pinsGlobalFirst,
      { device_id: 'dev_owner', public_key_spki_b64: owner.pub, status: 'active', namespace_id: 'memory', pinned_at: '2025-12-01T00:00:00Z' },
    ],
    delegationCert: { ...badCertBase, signature_b64: badSig },
    endorsements: [{
      cert_id: 'delg_bad_scope',
      delegate_device_id: 'dev_multi',
      owner_device_id: 'dev_owner',
      signer_device_id: 'dev_owner',
      signer_public_key_spki_b64: owner.pub,
    }],
    committedAt: '2026-06-01T00:00:00Z',
  }));
  assert.equal(badRes.tier, 'unverified_import', 'unknown tier_ceiling must degrade fail-closed to unverified_import');
});
