// P1 witness verification matrix (signed v0.2 six probes) — the evidence's three
// propositions (who signed / what they said / who received) all verified or the
// evidence is decoration. P1-6 is a boundary-probe: semantic landmark, not gate
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { verifyAckWitness, canonicalizeAckForSigning, signAcks, ReplicationReceiver } from '../src/profile/local-offline/replication.js';
import type { RepAck } from '../src/profile/local-offline/replication.js';
import { bootstrapInstance, signAsInstance, verifyInstanceCert } from '../src/memory/instance-cert.js';
import { loadOrCreateDeviceIdentity, signCanonicalObject } from '../src/profile/local-offline/crypto-keys.js';
import { decryptMemoryContent, MemoryContentIntegrityError } from '../src/memory/keys.js';

function home(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `wit-${label}-`));
}

function witnessFixture() {
  const h = home('fx');
  const id = loadOrCreateDeviceIdentity(h);
  const instance = bootstrapInstance(id);
  const ack: RepAck = {
    op: 'REP_ACK',
    artifact_path: 'presence/x.seg1.jsonl',
    receiver_device_id: id.device_id,
    confirmed_offset: 100,
    bytes_sha256: 'abc',
    at: new Date().toISOString(),
  };
  const signed = signAsInstance(instance.identity, canonicalizeAckForSigning(ack));
  const full: RepAck = {
    ...ack, v: 1,
    instance_cert: instance.cert,
    signer_instance_id: instance.identity.instance_id,
    signature_b64: signed.signature_b64,
  };
  return { h, id, instance, ack, full };
}

test('P1-1 legal ack accepted (control — all four conditions hold)', () => {
  const { h, id, full } = witnessFixture();
  try {
    const v = verifyAckWitness(full, { pinnedDeviceIds: new Set([id.device_id]) });
    assert.equal(v.kind, 'valid', 'legal witness must pass — control probe');
  } finally { fs.rmSync(h, { recursive: true, force: true }); }
});

test('P1-2 forged signature rejected', () => {
  const { h, id, full } = witnessFixture();
  try {
    const forged = { ...full, signature_b64: Buffer.from('forged').toString('base64') };
    const v = verifyAckWitness(forged, { pinnedDeviceIds: new Set([id.device_id]) });
    assert.equal(v.kind, 'invalid', 'forged signature must not pass');
  } finally { fs.rmSync(h, { recursive: true, force: true }); }
});

test('P1-3 tampered payload rejected', () => {
  const { h, id, full } = witnessFixture();
  try {
    const tampered = { ...full, confirmed_offset: 999999 };
    const v = verifyAckWitness(tampered, { pinnedDeviceIds: new Set([id.device_id]) });
    assert.equal(v.kind, 'invalid', 'offset inflated post-signing must not pass');
  } finally { fs.rmSync(h, { recursive: true, force: true }); }
});

test('P1-4 false witness: wrong identity rejected (小C main-bite probe)', () => {
  // X signs "Y received it" with X's own valid instance key. The identity binding
  // (cert issuer ≡ payload receiver) must kill it — without that condition a dead
  // peer's waterline inflates under a fully legal signature and deletion authority
  // fires on bytes never replicated
  const { h, id, instance, ack } = witnessFixture();
  try {
    const falseAck: RepAck = { ...ack, receiver_device_id: 'dev-victim-Y' };
    const signed = signAsInstance(instance.identity, canonicalizeAckForSigning(falseAck));
    const falseWitness: RepAck = {
      ...falseAck, v: 1,
      instance_cert: instance.cert,
      signer_instance_id: instance.identity.instance_id,
      signature_b64: signed.signature_b64,
    };
    const v = verifyAckWitness(falseWitness, { pinnedDeviceIds: new Set([id.device_id, 'dev-victim-Y']) });
    assert.equal(v.kind, 'invalid', 'legally-signed false witness must not pass');
    if (v.kind === 'invalid') {
      assert.ok(v.reason.includes('identity binding'), `rejection must be on binding grounds — got: ${v.reason}`);
    }
  } finally { fs.rmSync(h, { recursive: true, force: true }); }
});

test('P1-5 off-book receiver rejected', () => {
  const { h, full } = witnessFixture();
  try {
    const v = verifyAckWitness(full, { pinnedDeviceIds: new Set(['someone-else']) });
    assert.equal(v.kind, 'invalid', 'unregistered receiver must not enter the ledger');
  } finally { fs.rmSync(h, { recursive: true, force: true }); }
});

test('P1-6 boundary probe: dead instance old ack legally absorbed', () => {
  // boundary-probe class (小C signoff note): SEMANTIC LANDMARK not security gate.
  // Witness semantics = testimony of the time, not present survival — a daemon
  // restart kills the instance but old acks stay valid evidence. If death semantics
  // ever change this probe turns red FIRST — that is its job
  const { h, id, full } = witnessFixture();
  try {
    const v = verifyAckWitness(full, { pinnedDeviceIds: new Set([id.device_id]) });
    assert.equal(v.kind, 'valid', 'witness = testimony of the time — post-testimony death does not invalidate');
  } finally { fs.rmSync(h, { recursive: true, force: true }); }
});

test('xiaob-r4: emitAcks -> signAcks -> verifyAckWitness round-trip, scope & pinned pubkey checks', () => {
  const h = home('xiaob-r4-ack');
  const hOther = home('xiaob-r4-other');
  try {
    const id = loadOrCreateDeviceIdentity(h);
    const otherId = loadOrCreateDeviceIdentity(hOther);
    const inst = bootstrapInstance(id);

    // 1. emitAcks -> signAcks -> verifyAckWitness round-trip must succeed
    const rx = new ReplicationReceiver(h, { deviceId: id.device_id });
    rx.ingest([
      { op: 'REP_ANNOUNCE', space_id: 's', device_id: otherId.device_id, artifact_path: 'presence/p.seg1.jsonl', kind: 'presence_stream', declared_len: 12, sent_at: new Date().toISOString(), closure_ref: null, sealed: false },
      { op: 'REP_BYTES', artifact_path: 'presence/p.seg1.jsonl', offset: 0, len: 12, bytes_b64: Buffer.from('hello-world!').toString('base64') },
    ]);
    const emitted = rx.emitAcks();
    assert.equal(emitted.length, 1);
    assert.equal(emitted[0].v, 1);
    const signed = signAcks(emitted, {
      identity: inst.identity,
      cert: inst.cert,
      sign: (payload) => signAsInstance(inst.identity, payload as Record<string, unknown>).signature_b64,
    });
    const okVerdict = verifyAckWitness(signed[0], {
      pinnedDeviceIds: new Set([id.device_id]),
      pinnedDevicePublicKeys: new Map([[id.device_id, id.public_key_spki_b64]]),
    });
    assert.equal(okVerdict.kind, 'valid', 'emitAcks -> signAcks -> verifyAckWitness must pass');

    // 2. Pinned public key mismatch must reject (prevents self-signed spoofing of pinned device_id)
    const wrongKeyVerdict = verifyAckWitness(signed[0], {
      pinnedDeviceIds: new Set([id.device_id]),
      pinnedDevicePublicKeys: new Map([[id.device_id, otherId.public_key_spki_b64]]),
    });
    assert.equal(wrongKeyVerdict.kind, 'invalid');
    if (wrongKeyVerdict.kind === 'invalid') {
      assert.match(wrongKeyVerdict.reason, /public key not pinned/);
    }

    // 3. Cert without replication-witness scope must be rejected
    const { signature_b64: _sig, ...unsignedCert } = inst.cert;
    const narrowedCert = signCanonicalObject(id, {
      ...unsignedCert,
      scope: { operation_kinds: ['presence', 'claim'] },
    });
    const narrowedAck: RepAck = { ...signed[0], instance_cert: narrowedCert };
    const scopeVerdict = verifyAckWitness(narrowedAck, { pinnedDeviceIds: new Set([id.device_id]) });
    assert.equal(scopeVerdict.kind, 'invalid');
    if (scopeVerdict.kind === 'invalid') {
      assert.match(scopeVerdict.reason, /replication-witness/);
    }
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
    fs.rmSync(hOther, { recursive: true, force: true });
  }
});

test('xiaob-r4: verifyInstanceCert fails closed on unparseable timestamps / empty scope, and decryptMemoryContent validates input shape & nonce length', () => {
  const h = home('xiaob-r4-cert');
  try {
    const id = loadOrCreateDeviceIdentity(h);
    const inst = bootstrapInstance(id);
    const { signature_b64: _sig, ...base } = inst.cert;

    const badNotAfter = signCanonicalObject(id, { ...base, not_after: 'not-a-timestamp' });
    assert.equal(verifyInstanceCert(badNotAfter, inst.identity.instance_id).kind, 'invalid');

    const badIssuedAt = signCanonicalObject(id, { ...base, issued_at: 'garbage-date' });
    assert.equal(verifyInstanceCert(badIssuedAt, inst.identity.instance_id).kind, 'invalid');

    const emptyScope = signCanonicalObject(id, { ...base, scope: { operation_kinds: [] } });
    assert.equal(verifyInstanceCert(emptyScope, inst.identity.instance_id).kind, 'invalid');

    // decryptMemoryContent: malformed fields & non-12B nonce must throw MemoryContentIntegrityError
    const key = Buffer.alloc(32, 7);
    assert.throws(
      () => decryptMemoryContent(key, 'mem_bad', { nonce_b64: null as unknown as string, ciphertext_b64: 'AAAA' }, ['a']),
      MemoryContentIntegrityError,
    );
    assert.throws(
      () => decryptMemoryContent(key, 'mem_bad', { nonce_b64: Buffer.alloc(8).toString('base64'), ciphertext_b64: Buffer.alloc(32).toString('base64') }, ['a']),
      MemoryContentIntegrityError,
    );
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('xiaob-r6-audit: verifyCommitIntentProofSignature resolves rotated active key past earlier retired entry for same device_id', async () => {
  const { signCommitIntentProof, verifyCommitIntentProofSignature } = await import('../src/profile/local-offline/crypto-keys.js');
  const h1 = home('xiaob-r6-rot1');
  const h2 = home('xiaob-r6-rot2');
  try {
    const oldId = loadOrCreateDeviceIdentity(h1);
    const newId = { ...loadOrCreateDeviceIdentity(h2), device_id: oldId.device_id };
    const proof = signCommitIntentProof(newId, {
      txn_id: 'txn_rot_1',
      namespace_id: 'ns_1',
      space_id: 'bank',
      manifest_hash: 'hash_1',
      expected_parent_heads: {},
      expected_journal_head: null,
      fencing_epoch: 1,
      issued_at: new Date().toISOString(),
    });
    const trustedKeys = [
      {
        device_id: oldId.device_id,
        namespace_id: 'ns_1',
        space_id: 'bank',
        public_key_spki_b64: oldId.public_key_spki_b64,
        status: 'retired' as const,
        pinned_at: new Date().toISOString(),
        pinned_txn_ids: [],
      },
      {
        device_id: newId.device_id,
        namespace_id: 'ns_1',
        space_id: 'bank',
        public_key_spki_b64: newId.public_key_spki_b64,
        status: 'active' as const,
        pinned_at: new Date().toISOString(),
        pinned_txn_ids: [],
      },
    ];
    const res = verifyCommitIntentProofSignature(proof, trustedKeys, 'txn_rot_1', 'ns_1', 'bank');
    assert.equal(res.valid, true, `expected rotated active key to validate, got: ${res.reason}`);
    assert.equal(res.keyStatus, 'active');
  } finally {
    fs.rmSync(h1, { recursive: true, force: true });
    fs.rmSync(h2, { recursive: true, force: true });
  }
});
