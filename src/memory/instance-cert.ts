/**
 * instance cert chain middle ring (docs/specs/instance-cert-chain-s1-wave4.md v1.0 signed).
 *
 * Three-ring cert chain: operator pinning (trust root) → device key signs instance cert
 * → instance key signs presence/claim records. The middle ring exists for two reasons:
 *
 *  1. multi-instance same-device coexistence (the blackboard main-path deployment):
 *     instance==device as a constructed fact makes fencing/lease semantics meaningless
 *     when two agents share one device — each process needs its own activity identity
 *  2. device-key exposure narrowing: signing frequency drops from per-record to
 *     per-process-boot (NOT offline-ification — the signed v1.0 deployment note:
 *     device keys must stay online-reachable because every process boot needs a
 *     fresh cert signed on the spot; the honest dividend is attack-surface narrowing)
 *
 * Constructed facts, not discipline:
 *  - instance keys are MEMORY-ONLY — process death IS key death IS instance death,
 *    mathematically (MEDIUM-4 ruling: optional persistence would demolish the death
 *    semantics; "construct what can be constructed, never discipline what can be
 *    constructed" — crypto-shredding's family applied in reverse)
 *  - restart = new instance_id + new keypair — no exceptions exist to construct
 *  - instance certs are device-local evidence: they ride INSIDE the records they
 *    authorize (a few hundred bytes of self-proving context), never through any
 *    federation channel of their own (v0.1 ruling-a: federation zero new channel)
 *  - instance certs carry NO mem:* operation kinds — the signing-division matrix
 *    (HIGH-2 ruling): presence/claim leases belong to the instance chain, every
 *    memory authority operation belongs to the delegate chain, and overlap in
 *    scope IS ambiguity born at deployment (round-13 disease class in reverse)
 */
import crypto from 'node:crypto';
import { canonicalJson, canonicalSha256, newId } from '../core/canonical.js';
import { signCanonicalObject, verifyCanonicalObjectSignature, type LocalDeviceIdentity } from '../profile/local-offline/crypto-keys.js';

export interface InstanceCertificate {
  readonly schema_version: 'mnesic.instance-cert.1';
  readonly cert_id: string;
  readonly instance_id: string;
  readonly instance_public_key_spki_b64: string;
  readonly issuer_device_id: string;
  readonly issuer_public_key_spki_b64: string;
  readonly issued_at: string;
  readonly not_after?: string;
  readonly scope: {
    // HIGH-2 matrix: instance certs may authorize activity evidence ONLY.
    // mem:* kinds are structurally absent — authority operations ride the delegate chain.
    readonly operation_kinds: readonly ('presence' | 'claim' | 'replication-witness')[];
  };
  readonly signature_b64: string; // issuer device key signature over the canonical unsigned cert
}

export interface InstanceIdentity {
  readonly instance_id: string;
  readonly public_key_spki_b64: string;
  readonly private_key_pkcs8_b64: string; // memory-only by construction — never persisted
  readonly created_at: string;
}

export interface BootstrappedInstance {
  readonly identity: InstanceIdentity;
  readonly cert: InstanceCertificate;
}

/**
 * Bootstrap an instance identity for this process: fresh keypair (memory-only),
 * cert signed on the spot by the device key. Reboot means calling this again —
 * there is no load path, and that absence is the death semantics' construction.
 */
export function bootstrapInstance(deviceIdentity: LocalDeviceIdentity, opts: { ttlHours?: number; nowIso?: string } = {}): BootstrappedInstance {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const nowIso = opts.nowIso ?? new Date().toISOString();
  const identity: InstanceIdentity = {
    instance_id: newId('ins', 8),
    public_key_spki_b64: Buffer.from(publicKey.export({ type: 'spki', format: 'der' })).toString('base64'),
    private_key_pkcs8_b64: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'der' })).toString('base64'),
    created_at: nowIso,
  };
  const unsigned = {
    schema_version: 'mnesic.instance-cert.1' as const,
    cert_id: newId('icrt', 8),
    instance_id: identity.instance_id,
    instance_public_key_spki_b64: identity.public_key_spki_b64,
    issuer_device_id: deviceIdentity.device_id,
    issuer_public_key_spki_b64: deviceIdentity.public_key_spki_b64,
    issued_at: nowIso,
    ...(opts.ttlHours ? { not_after: new Date(Date.parse(nowIso) + opts.ttlHours * 3600000).toISOString() } : {}),
    scope: { operation_kinds: ['presence', 'claim', 'replication-witness'] as const },
  };
  const cert = signCanonicalObject(deviceIdentity, unsigned) as unknown as InstanceCertificate;
  return { identity, cert };
}

/** Structural validation — every field present, kinds non-empty and within the activity set. */
export function validInstanceCertShape(cert: unknown): cert is InstanceCertificate {
  const c = cert as InstanceCertificate;
  return !!c
    && c.schema_version === 'mnesic.instance-cert.1'
    && typeof c.cert_id === 'string'
    && typeof c.instance_id === 'string'
    && typeof c.instance_public_key_spki_b64 === 'string'
    && typeof c.issuer_device_id === 'string'
    && typeof c.issuer_public_key_spki_b64 === 'string'
    && typeof c.issued_at === 'string'
    && (c.not_after === undefined || typeof c.not_after === 'string')
    && typeof c.signature_b64 === 'string'
    && Array.isArray(c.scope?.operation_kinds)
    && c.scope.operation_kinds.length > 0
    && c.scope.operation_kinds.every((k) => k === 'presence' || k === 'claim' || k === 'replication-witness');
}

export type InstanceCertVerdict =
  | { kind: 'valid'; cert: InstanceCertificate }
  | { kind: 'invalid'; reason: string };

/**
 * Two-hop chain verification (S1.3): hop1 = cert signature validates against the
 * issuer device pubkey; hop2 = cert binds THIS instance_id + THIS instance pubkey
 * (a cert for one instance can never authorize another's records). Time-valid tier
 * derivation (the signed HIGH-1 third hop) lives at the consumer layer — this
 * function verifies structure and cryptography only, because tier-at-committed-time
 * is meaningless without the record's own committed timestamp as input.
 */
export function verifyInstanceCert(
  cert: unknown,
  expectedInstanceId?: string,
  expectedInstancePubB64?: string,
): InstanceCertVerdict {
  if (!validInstanceCertShape(cert)) return { kind: 'invalid', reason: 'malformed instance cert shape' };
  if (expectedInstanceId && cert.instance_id !== expectedInstanceId) {
    return { kind: 'invalid', reason: 'cert instance mismatch — a cert authorizes exactly its own instance, never another' };
  }
  if (expectedInstancePubB64 !== undefined && cert.instance_public_key_spki_b64 !== expectedInstancePubB64) {
    return { kind: 'invalid', reason: 'cert instance public key mismatch — cert does not bind this signing key' };
  }
  const issuedMs = Date.parse(cert.issued_at);
  if (Number.isNaN(issuedMs)) {
    return { kind: 'invalid', reason: 'cert issued_at unparseable' };
  }
  if (cert.not_after !== undefined) {
    const notAfterMs = Date.parse(cert.not_after);
    if (Number.isNaN(notAfterMs)) {
      return { kind: 'invalid', reason: 'cert not_after unparseable' };
    }
    if (notAfterMs <= Date.now()) {
      return { kind: 'invalid', reason: 'cert expired' };
    }
  }
  if (!verifyCanonicalObjectSignature(cert as never, cert.issuer_public_key_spki_b64)) {
    return { kind: 'invalid', reason: 'issuer signature invalid' };
  }
  return { kind: 'valid', cert };
}

/** Sign a record with the instance key — the activity chain's only legal pen. */
export function signAsInstance<T extends Record<string, unknown>>(instance: InstanceIdentity, unsigned: T): T & { signature_b64: string } {
  const privateKey = crypto.createPrivateKey({ key: Buffer.from(instance.private_key_pkcs8_b64, 'base64'), format: 'der', type: 'pkcs8' });
  const payload = canonicalJson(unsigned);
  const signature = crypto.sign(null, Buffer.from(payload), privateKey);
  return { ...unsigned, signature_b64: signature.toString('base64') };
}

/** cert content-hash — dedupe/audit identity for the cert object itself. */
export function instanceCertRef(cert: InstanceCertificate): string {
  return canonicalSha256(JSON.parse(canonicalJson(cert)));
}
