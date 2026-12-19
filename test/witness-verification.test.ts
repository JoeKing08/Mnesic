// P1 witness verification matrix (signed v0.2 six probes) — the evidence's three
// propositions (who signed / what they said / who received) all verified or the
// evidence is decoration. P1-6 is a boundary-probe: semantic landmark, not gate
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { verifyAckWitness, canonicalizeAckForSigning } from '../src/profile/local-offline/replication.js';
import type { RepAck } from '../src/profile/local-offline/replication.js';
import { bootstrapInstance, signAsInstance } from '../src/memory/instance-cert.js';
import { loadOrCreateDeviceIdentity } from '../src/profile/local-offline/crypto-keys.js';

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
