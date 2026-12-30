/**
 * stream-forget — round-4 federation closure for TTL destruction.
 *
 * xiaoc round-4 attack accepted: TTL expiry was a LOCAL CLOCK EVENT — the sweep
 * judged by wall-clock on the birth device, shredKey executed locally, and
 * NOTHING entered the replication pipe. wave-8 doctrine verbatim: 'forgetting
 * is real deletion, and deletion is a property of the EVIDENCE, not of the
 * device where forget() happened to run'. Time-triggered destruction has no
 * natural evidence shape — evidence must be MANUFACTURED. This module is the
 * factory.
 *
 * Shape (isomorphic to memory tombstones):
 *  - the sweep mints one signed artifact per destruction batch, listing every
 *    shredded entry_id+beacon with the expiry verdict
 *  - artifacts are immutable-at-birth and ride the replication pipe
 *    (stream-forget/ prefix, classified stream_forget)
 *  - receiving peers mechanically enforce: shredKey locally per entry —
 *    effective whenever the keys exist there (today they do not federate;
 *    when key distribution extends to stream keys, forgetting is ALREADY
 *    closed because this evidence machinery predates it — the design answers
 *    the federation question today, never by coincidence)
 *  - enforcement is idempotent and monotone: re-absorbing the same artifact
 *    is a no-op, shredKey of an absent key is a no-op
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createPublicKey, createPrivateKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import type { LocalDeviceIdentity } from '../profile/local-offline/crypto-keys.js';
import { loadTrustedDeviceKeys } from '../profile/local-offline/crypto-keys.js';

const FORGET_DIR = 'stream-forget';

export interface StreamForgetArtifact {
  artifact_type: 'stream_ttl_expiry_tombstone';
  batch_id: string;
  device_id: string;
  public_key_spki_b64: string;
  minted_at: string;
  entries: Array<{ entry_id: string; beacon: string; consumed_at: string }>;
  signature_b64: string;
}

function canonicalUnsigned(a: Omit<StreamForgetArtifact, 'signature_b64'>): Buffer {
  // canonical serialization: stable key order, no whitespace — the signature
  // binds exactly these bytes
  const keys = Object.keys(a).sort() as Array<keyof typeof a>;
  const ordered: Record<string, unknown> = {};
  for (const k of keys) ordered[k] = a[k];
  return Buffer.from(JSON.stringify(ordered), 'utf8');
}

/** mint the expiry tombstone for one destruction batch. Signed, immutable-at-birth. */
export function mintStreamForgetEvidence(
  homeDir: string,
  identity: LocalDeviceIdentity,
  entries: Array<{ entry_id: string; beacon: string; consumed_at: string }>,
): StreamForgetArtifact | null {
  if (entries.length === 0) return null;
  const unsigned = {
    artifact_type: 'stream_ttl_expiry_tombstone' as const,
    batch_id: `sf-${crypto.randomBytes(12).toString('hex')}`,
    device_id: identity.device_id,
    public_key_spki_b64: identity.public_key_spki_b64,
    minted_at: new Date().toISOString(),
    entries: [...entries].sort((x, y) => x.entry_id.localeCompare(y.entry_id)),
  };
  const privKey = createPrivateKey({
    key: Buffer.from(identity.private_key_pkcs8_b64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const sig = cryptoSign(null, canonicalUnsigned(unsigned), privKey);
  const artifact: StreamForgetArtifact = { ...unsigned, signature_b64: sig.toString('base64') };
  const dir = path.join(homeDir, FORGET_DIR);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const fp = path.join(dir, `${unsigned.batch_id}.json`);
  const tmp = `${fp}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(artifact, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, fp);
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* ignore cleanup failure */ }
    throw err;
  }
  return artifact;
}

/** cryptographic binding verification — integrity validation, never a trust decision. */
export function verifyStreamForgetEvidence(artifact: StreamForgetArtifact): boolean {
  try {
    if (!artifact || typeof artifact !== 'object') return false;
    if (artifact.artifact_type !== 'stream_ttl_expiry_tombstone') return false;
    if (!Array.isArray(artifact.entries)) return false;
    if (typeof artifact.signature_b64 !== 'string' || typeof artifact.public_key_spki_b64 !== 'string') return false;
    const { signature_b64, ...unsigned } = artifact;
    const pubKey = createPublicKey({
      key: Buffer.from(artifact.public_key_spki_b64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    return cryptoVerify(null, canonicalUnsigned(unsigned), pubKey, Buffer.from(signature_b64, 'base64'));
  } catch {
    return false;
  }
}

/**
 * trust gate (xiaoc round-6 — 'cryptographically valid != trust-valid', family case 3):
 * mass-destruction evidence must pass the SAME trust fold the scan path uses.
 *  - SELF evidence (minted by this device, key matches local identity): admitted —
 *    single-device homes carry no pinning registry and local TTL forgetting must not die.
 *  - FOREIGN evidence: the signer device must be out-of-band pinned AND active.
 *    retired/revoked keys refuse with a loud conflict surface — batch conviction is
 *    mass destruction, so the asymmetry argues strictness: revocation-as-incident-
 *    response must work exactly when it matters. An attacker holding compromised
 *    key material can mint cryptographically valid death sentences; the gate is
 *    what keeps those sentences unexecuted.
 */
export function streamForgetTrustDecision(homeDir: string, artifact: StreamForgetArtifact): { admitted: boolean; reason: string } {
  let localId: { device_id: string; public_key_spki_b64: string } | null = null;
  try {
    const idFile = path.join(homeDir, 'device-identity', 'device-key.json');
    if (fs.existsSync(idFile)) {
      const loaded = JSON.parse(fs.readFileSync(idFile, 'utf8')) as { device_id: string; public_key_spki_b64: string };
      localId = loaded;
    }
  } catch { /* no local identity — foreign-only home */ }
  if (localId && artifact.device_id === localId.device_id && artifact.public_key_spki_b64 === localId.public_key_spki_b64) {
    return { admitted: true, reason: 'self-minted evidence — local device identity match' };
  }
  let registry: { keys: Array<{ device_id: string; public_key_spki_b64: string; status: string }> } = { keys: [] };
  try {
    registry = loadTrustedDeviceKeys(homeDir) as never;
  } catch { /* absent registry — zero pinned devices */ }
  const deviceEntries = registry.keys.filter((k) => k.device_id === artifact.device_id);
  if (deviceEntries.length === 0) {
    return { admitted: false, reason: `signer device ${artifact.device_id} not out-of-band pinned — foreign mass-destruction evidence from unpinned devices is refused by default` };
  }
  const keyMatches = deviceEntries.filter((k) => k.public_key_spki_b64 === artifact.public_key_spki_b64);
  if (keyMatches.length === 0) {
    return { admitted: false, reason: `public key mismatch for device ${artifact.device_id} — pinned key rotation or forgery, fail-closed` };
  }
  const nonActive = keyMatches.find((k) => k.status !== 'active');
  if (nonActive) {
    return { admitted: false, reason: `TRUST CONFLICT: device ${artifact.device_id} key status ${nonActive.status} — revocation/retirement nullifies mass-destruction evidence exactly when incident response matters; artifact ${artifact.batch_id} convicting ${artifact.entries.length} entries REFUSED, operator attention required` };
  }
  return { admitted: true, reason: 'pinned active signer' };
}

/**
 * peer-side mechanical enforcement: for every entry the evidence convicts,
 * shredKey locally. Idempotent — absent keys are already-forgotten, re-absorption
 * is a no-op. Returns the count actually shredded on THIS device.
 */
export function enforceStreamForgetEvidence(
  homeDir: string,
  artifact: StreamForgetArtifact,
  shredKey: (entryId: string) => boolean,
): { enforced: number; refused: boolean } {
  if (!verifyStreamForgetEvidence(artifact)) return { enforced: 0, refused: true };
  const trust = streamForgetTrustDecision(homeDir, artifact);
  if (!trust.admitted) {
    console.error(`stream-forget trust gate REFUSAL: ${trust.reason}`);
    return { enforced: 0, refused: true };
  }
  let enforced = 0;
  for (const e of artifact.entries) {
    if (!e || typeof e !== 'object' || typeof e.entry_id !== 'string' || !/^[A-Za-z0-9_-]+$/.test(e.entry_id)) {
      console.error(`stream-forget: skipped malformed entry_id in batch ${artifact.batch_id}`);
      continue;
    }
    try {
      if (shredKey(e.entry_id)) enforced++;
    } catch (err) {
      console.error(`stream-forget: failed to shred ${e.entry_id} in batch ${artifact.batch_id}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return { enforced, refused: false };
}

/** load every forget artifact present in a home (scan face for sweeps/peers). */
export function scanStreamForgetEvidence(homeDir: string): StreamForgetArtifact[] {
  const dir = path.join(homeDir, FORGET_DIR);
  if (!fs.existsSync(dir)) return [];
  const out: StreamForgetArtifact[] = [];
  for (const f of fs.readdirSync(dir).filter((x) => x.endsWith('.json'))) {
    try {
      out.push(JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')) as StreamForgetArtifact);
    } catch { /* corrupt artifact — skipped visibly by absence, never adopted */ }
  }
  return out;
}
