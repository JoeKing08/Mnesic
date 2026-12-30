/**
 * one-time prekey machinery — B14 part-2 (e2e-encryption-v1 signed v0.6):
 * true forward secrecy for KEY MATERIAL, narrowed to exactly the surface that needs it.
 *
 * Construction (signed): the receiver pre-mints ~100 one-time x25519 prekeys; the public
 * half rides a device-identity-SIGNED bundle artifact distributed through replication
 * (same born_sealed channel as keywrap). The sender picks an unused prekey and wraps with
 * ECDH(ephemeral × prekey) instead of ECDH(ephemeral × recipient-static). The receiver
 * erases the prekey private key on use — after erasure, recorded wrap traffic is immune
 * to a future static-key compromise: forward secrecy's protection granularity is that
 * erasure precedes compromise AND follows persistence.
 *
 * THE ERASE-ORDERING INVARIANT (signed, load-bearing): decrypt → persist the entry key
 * (fsync-grade, same discipline as all landing) → ONLY THEN erase the prekey private.
 * Under this order every crash point is safe: crash before persist = prekey survives,
 * redelivery decrypts; crash after persist but before erase = redelivery absorbed by
 * dedup. Implemented as a two-phase API: loadPrekeyPrivate() / erasePrekey() — the
 * caller (bank ingestion) orders them around the key-tree persistence.
 *
 * Consumption uniqueness (signed): the receiver's consumed-ledger is the FINAL
 * arbitration — cross-sender selection collision is mathematically uneliminable (independent
 * draws from one pool), so safety never depends on sender-side care. A second wrap naming
 * an already-consumed prekey is NEVER decrypted: loud refusal + rewrap self-healing.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { canonicalJson } from '../core/canonical.js';
import { signCanonicalObject, verifyCanonicalObjectSignature, loadTrustedDeviceKeys, type LocalDeviceIdentity } from '../profile/local-offline/crypto-keys.js';
import { inboxDigestPath, ledgerArtifactPaths } from './rewrap.js';

export const PREKEY_POOL_TARGET = 100;
export const PREKEY_REPLENISH_WATERLINE = 20;

export interface PrekeyBundle {
  version: 1;
  kind: 'prekey_bundle';
  device_id: string;
  seq?: number;
  created_at: string;
  prekeys: Array<{ id: string; pub_b64: string }>;
  signer_device_id: string;
  signature_b64: string;
}

function storeDir(homeDir: string): string { return path.join(homeDir, 'prekey-store'); }
function privateDir(homeDir: string): string { return path.join(storeDir(homeDir), 'private'); }
function consumedPath(homeDir: string): string { return path.join(storeDir(homeDir), 'consumed.jsonl'); }
function usedDir(homeDir: string): string { return path.join(storeDir(homeDir), 'used-by-me'); }

function ensureDirs(homeDir: string): void {
  fs.mkdirSync(privateDir(homeDir), { recursive: true, mode: 0o700 });
  fs.mkdirSync(usedDir(homeDir), { recursive: true, mode: 0o700 });
}

function writeFileAtomic(filePath: string, data: string): void {
  const tmp = `${filePath}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  try {
    fs.writeFileSync(tmp, data, { mode: 0o600 });
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* ignore cleanup failure */ }
    throw err;
  }
}

export interface MintedPrekey { id: string; pub_b64: string }

/** mint count one-time prekeys — private halves never leave this device, never replicate */
export function mintPrekeys(homeDir: string, count: number): MintedPrekey[] {
  ensureDirs(homeDir);
  const minted: MintedPrekey[] = [];
  for (let i = 0; i < count; i++) {
    const kp = crypto.generateKeyPairSync('x25519');
    const id = crypto.randomBytes(16).toString('hex');
    const pub = (kp.publicKey.export({ format: 'der', type: 'spki' }) as Buffer).toString('base64');
    const priv = (kp.privateKey.export({ format: 'der', type: 'pkcs8' }) as Buffer).toString('base64');
    const fp = path.join(privateDir(homeDir), `${id}.json`);
    writeFileAtomic(fp, JSON.stringify({ id, priv_b64: priv, minted_at: new Date().toISOString() }));
    minted.push({ id, pub_b64: pub });
  }
  return minted;
}

/** count live (unconsumed, private-present) prekeys — the pool waterline */
export function prekeyPoolSize(homeDir: string): number {
  try {
    return fs.readdirSync(privateDir(homeDir)).filter((f) => f.endsWith('.json') && !f.endsWith('.tmp')).length;
  } catch {
    return 0;
  }
}

function isSafeDeviceId(id: string): boolean {
  return typeof id === 'string' && /^[A-Za-z0-9_-]+$/.test(id);
}

/** consumed-ledger entries — receiver-side final arbitration memory */
export function loadConsumed(homeDir: string): Array<{ prekey_id: string; wrap_memory_id: string; consumed_at: string }> {
  let raw: string;
  try {
    raw = fs.readFileSync(consumedPath(homeDir), 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw err;
  }
  const out: Array<{ prekey_id: string; wrap_memory_id: string; consumed_at: string }> = [];
  for (const line of raw.split('\n')) {
    if (!line.trim()) continue;
    try {
      const parsed = JSON.parse(line) as { prekey_id?: unknown; wrap_memory_id?: unknown; consumed_at?: unknown };
      if (typeof parsed.prekey_id === 'string' && typeof parsed.wrap_memory_id === 'string' && typeof parsed.consumed_at === 'string') {
        out.push({ prekey_id: parsed.prekey_id, wrap_memory_id: parsed.wrap_memory_id, consumed_at: parsed.consumed_at });
      }
    } catch {
      // single corrupted/truncated trailing line must NEVER wipe the rest of the consumed ledger
      console.error('prekey-store: skipped malformed line in consumed.jsonl (preserving prior arbitration records)');
    }
  }
  return out;
}

/**
 * pre-decrypt arbitration (signed): is this prekey already consumed?
 * - never consumed → null (clear to proceed)
 * - consumed by the SAME memory_id → 'duplicate' (dedup absorbs — idempotent redelivery)
 * - consumed by a DIFFERENT memory_id → 'snatched' (cross-sender collision landed here —
 *   loud alarm, never decrypt: one key one use is the entire point)
 */
export function arbitrateConsumption(homeDir: string, prekeyId: string, memoryId: string): 'duplicate' | 'snatched' | null {
  const hit = loadConsumed(homeDir).find((c) => c.prekey_id === prekeyId);
  if (!hit) return null;
  return hit.wrap_memory_id === memoryId ? 'duplicate' : 'snatched';
}

/** phase-1 of the invariant: load the prekey private (no side effects — decryption may still fail) */
export function loadPrekeyPrivate(homeDir: string, prekeyId: string): string | null {
  if (!/^[a-f0-9]+$/.test(prekeyId)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(privateDir(homeDir), `${prekeyId}.json`), 'utf8')) as { priv_b64: string };
    return raw.priv_b64;
  } catch {
    return null;
  }
}

/**
 * phase-3 of the invariant: erase the prekey private + record consumption.
 * CALLER DISCIPLINE (signed): only ever call this AFTER the unwrapped entry key is
 * persisted fsync-grade. Erasure before persistence is the crash-window total-loss shape.
 */
export function erasePrekey(homeDir: string, prekeyId: string, memoryId: string): void {
  if (!/^[a-f0-9]+$/.test(prekeyId)) return;
  const fp = path.join(privateDir(homeDir), `${prekeyId}.json`);
  try {
    const size = fs.statSync(fp).size;
    if (size > 0) fs.writeFileSync(fp, crypto.randomBytes(size));
  } catch { /* already gone or unreadable — unlink is authoritative */ }
  try { fs.unlinkSync(fp); } catch { /* already gone — idempotent under crash-replay */ }
  ensureDirs(homeDir);
  const entry = JSON.stringify({ prekey_id: prekeyId, wrap_memory_id: memoryId, consumed_at: new Date().toISOString() }) + '\n';
  fs.appendFileSync(consumedPath(homeDir), entry, { mode: 0o600 });
}

function nextBundleSeq(homeDir: string, deviceId: string): number {
  const dir = path.join(homeDir, 'keywrap');
  const prefix = `prekey-bundle.${deviceId}.seq`;
  const suffix = '.bundle.json';
  let maxSeq = 0;
  try {
    for (const f of fs.readdirSync(dir)) {
      if (!f.startsWith(prefix) || !f.endsWith(suffix)) continue;
      const n = Number.parseInt(f.slice(prefix.length, -suffix.length), 10);
      if (Number.isFinite(n) && n > maxSeq) maxSeq = n;
    }
  } catch { /* keywrap dir absent yet */ }
  return maxSeq + 1;
}

/** publish the signed bundle of all live prekey publics — rides replication as born_sealed */
export function publishBundle(
  homeDir: string,
  identity: LocalDeviceIdentity,
  options?: { versioned?: boolean },
): PrekeyBundle | null {
  const live: Array<{ id: string; pub_b64: string }> = [];
  let files: string[];
  try {
    files = fs.readdirSync(privateDir(homeDir));
  } catch {
    return null;
  }
  for (const f of files) {
    if (!f.endsWith('.json') || f.includes('.tmp')) continue;
    try {
      const raw = JSON.parse(fs.readFileSync(path.join(privateDir(homeDir), f), 'utf8')) as { id?: unknown; priv_b64?: unknown };
      if (typeof raw.id !== 'string' || typeof raw.priv_b64 !== 'string') continue;
      const pub = crypto.createPublicKey(crypto.createPrivateKey({ key: Buffer.from(raw.priv_b64, 'base64'), format: 'der', type: 'pkcs8' }));
      live.push({ id: raw.id, pub_b64: (pub.export({ format: 'der', type: 'spki' }) as Buffer).toString('base64') });
    } catch {
      console.error(`prekey-store: skipped corrupt private prekey file '${f}' during publishBundle`);
    }
  }
  if (live.length === 0) return null;
  const dir = path.join(homeDir, 'keywrap');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const seq = options?.versioned ? nextBundleSeq(homeDir, identity.device_id) : undefined;
  const unsigned = {
    version: 1 as const,
    kind: 'prekey_bundle' as const,
    device_id: identity.device_id,
    ...(seq !== undefined ? { seq } : {}),
    created_at: new Date().toISOString(),
    prekeys: live,
    signer_device_id: identity.device_id,
  };
  const signed = signCanonicalObject(identity, unsigned) as unknown as PrekeyBundle;
  const fp = seq !== undefined
    ? path.join(dir, `prekey-bundle.${identity.device_id}.seq${seq}.bundle.json`)
    : path.join(dir, `prekey-bundle.${identity.device_id}.bundle.json`);
  writeFileAtomic(fp, JSON.stringify(signed, null, 2));
  return signed;
}

/**
 * Idempotent B14 ignition: ensure the local device has a populated one-time prekey
 * pool and at least one versioned signed bundle published under keywrap/ so replication
 * distributes it on the very first cycle. Safe to call on every init/pair/after-cycle.
 */
export function ensurePrekeyPoolPublished(homeDir: string, identity: LocalDeviceIdentity): PrekeyBundle | null {
  const size = prekeyPoolSize(homeDir);
  let replenished = false;
  if (size < PREKEY_REPLENISH_WATERLINE) {
    mintPrekeys(homeDir, PREKEY_POOL_TARGET - size);
    replenished = true;
  }
  const hasVersioned = nextBundleSeq(homeDir, identity.device_id) > 1;
  if (!replenished && hasVersioned) return null;
  return publishBundle(homeDir, identity, { versioned: true });
}

function isPeerBundleName(name: string, peerDeviceId: string): boolean {
  if (name === `prekey-bundle.${peerDeviceId}.bundle.json`) return true;
  const prefix = `prekey-bundle.${peerDeviceId}.seq`;
  const suffix = '.bundle.json';
  if (!name.startsWith(prefix) || !name.endsWith(suffix)) return false;
  const seqStr = name.slice(prefix.length, -suffix.length);
  return /^\d+$/.test(seqStr);
}

/** load + verify a peer's replicated bundle — signature pinned to trusted device keys, forgery refuses */
export function loadPeerBundle(homeDir: string, peerDeviceId: string): PrekeyBundle | null {
  if (!isSafeDeviceId(peerDeviceId)) return null;
  const candidates: string[] = [];
  const localDir = path.join(homeDir, 'keywrap');
  try {
    for (const f of fs.readdirSync(localDir)) {
      if (isPeerBundleName(f, peerDeviceId)) candidates.push(path.join(localDir, f));
    }
  } catch { /* local keywrap dir may not exist */ }
  for (const ap of ledgerArtifactPaths(homeDir, 'keywrap/')) {
    const base = ap.slice('keywrap/'.length);
    if (isPeerBundleName(base, peerDeviceId)) {
      candidates.push(inboxDigestPath(homeDir, ap));
    }
  }
  if (candidates.length === 0) return null;

  const trusted = loadTrustedDeviceKeys(homeDir).keys;
  if (trusted.some((k) => k.device_id === peerDeviceId && k.status === 'revoked')) return null;
  const activeSigners = trusted.filter((k) => k.device_id === peerDeviceId && k.status === 'active');
  if (activeSigners.length === 0) return null;

  let best: PrekeyBundle | null = null;
  for (const fp of candidates) {
    let bundle: PrekeyBundle;
    try {
      bundle = JSON.parse(fs.readFileSync(fp, 'utf8')) as PrekeyBundle;
    } catch {
      continue;
    }
    if (!bundle || typeof bundle !== 'object' || bundle.kind !== 'prekey_bundle' || bundle.device_id !== peerDeviceId) continue;
    if (
      !Array.isArray(bundle.prekeys) ||
      !bundle.prekeys.every(
        (p) =>
          p &&
          typeof p === 'object' &&
          typeof p.id === 'string' &&
          /^[a-f0-9]+$/.test(p.id) &&
          typeof p.pub_b64 === 'string' &&
          p.pub_b64.length > 0,
      )
    ) {
      continue;
    }
    if (bundle.signer_device_id !== peerDeviceId) continue;
    const validSig = activeSigners.some((k) => verifyCanonicalObjectSignature(bundle, k.public_key_spki_b64));
    if (!validSig) {
      console.error(`prekey-store: REJECTED bundle for '${peerDeviceId}' — signature verification failed (forgery or tampering), loud`);
      continue;
    }
    const seq = typeof bundle.seq === 'number' && Number.isFinite(bundle.seq) ? bundle.seq : 0;
    const bestSeq = best && typeof best.seq === 'number' && Number.isFinite(best.seq) ? best.seq : -1;
    if (!best || seq > bestSeq || (seq === bestSeq && String(bundle.created_at) > String(best.created_at))) {
      best = bundle;
    }
  }
  if (!best) return null;
  markBundleSeen(homeDir, peerDeviceId); // the seen-ledger: absence-after-seen is a downgrade surface, never migration-priced
  return best;
}

/** sender-side ledger of prekeys this device has already consumed from a peer's pool */
function loadUsedByMe(homeDir: string, peerDeviceId: string): Set<string> {
  if (!isSafeDeviceId(peerDeviceId)) return new Set();
  try {
    return new Set(fs.readFileSync(path.join(usedDir(homeDir), `${peerDeviceId}.jsonl`), 'utf8').split('\n').filter(Boolean));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return new Set();
    throw err;
  }
}

export function markPrekeyUsed(homeDir: string, peerDeviceId: string, prekeyId: string): void {
  if (!isSafeDeviceId(peerDeviceId) || !/^[a-f0-9]+$/.test(prekeyId)) return;
  ensureDirs(homeDir);
  // birth-cert: replication=never-replicated (device-local sender prekey-selection cache); closure=bounded by peer prekey bundle rotation (receiver consumed-ledger arbitrates collisions); ignition=sender ECIES keywrap (markPrekeyUsed)
  fs.appendFileSync(path.join(usedDir(homeDir), `${peerDeviceId}.jsonl`), prekeyId + '\n', { mode: 0o600 });
}

/**
 * select an unused prekey from a peer's bundle. null = exhausted or no bundle — the
 * caller's signed behavior is LOUD STALL, constructively never a downgrade back to
 * static wrapping.
 *
 * xiaoc implementation-round-2 kill-1: bundle-order selection (fresh[0]) upgrades the
 * cross-sender first-pick collision from a birthday probability to CONSTRUCTED CERTAINTY —
 * every sender reads the same bundle artifact in the same order, so every first pick is
 * the same key, the snatch alarm fires in routine operation, the operator learns to
 * ignore it, and a security signal dies of noise. hash-order selection (the spec
 * convention, now actually implemented) drops first-pick collision to 1/pool: each
 * sender walks the pool in its own permutation. residual collisions remain mathematically
 * uneliminable (independent draws from one pool) — the receiver's consumption-uniqueness
 * arbitration stays the load-bearing wall; this ordering is about not noise-poisoning
 * the alarm, never about safety.
 */
export function selectPrekey(homeDir: string, peerDeviceId: string, senderDeviceId?: string): { id: string; pub_b64: string } | null {
  const bundle = loadPeerBundle(homeDir, peerDeviceId);
  if (!bundle) return null;
  const used = loadUsedByMe(homeDir, peerDeviceId);
  const fresh = bundle.prekeys.filter((p) => !used.has(p.id));
  if (fresh.length === 0) return null;
  const seed = senderDeviceId ?? 'unknown-sender';
  const ordered = [...fresh].sort((a, b) => {
    const ha = crypto.createHash('sha256').update(`${seed}|${a.id}`).digest();
    const hb = crypto.createHash('sha256').update(`${seed}|${b.id}`).digest();
    return Buffer.compare(ha, hb);
  });
  return ordered[0];
}

/**
 * seen-bundle ledger (xiaoc implementation-round-2 wound-1): once a peer's bundle has
 * verifiably loaded, that fact is remembered. absence-after-seen is a DIFFERENT animal
 * from never-seen — the former is a forward-secrecy downgrade surface (lost bundle =
 * stall or escalate loud), the latter is the honest pre-prekey migration state. the
 * ratchet doctrine applies at the bundle layer, same shape as the transport layer.
 */
function seenPath(homeDir: string): string { return path.join(storeDir(homeDir), 'bundles-seen.jsonl'); }
export function markBundleSeen(homeDir: string, peerDeviceId: string): void {
  if (!isSafeDeviceId(peerDeviceId)) return;
  if (bundleSeenBefore(homeDir, peerDeviceId)) return;
  ensureDirs(homeDir);
  fs.appendFileSync(seenPath(homeDir), JSON.stringify({ peer: peerDeviceId, at: new Date().toISOString() }) + '\n', { mode: 0o600 });
}
export function bundleSeenBefore(homeDir: string, peerDeviceId: string): boolean {
  let raw: string;
  try {
    raw = fs.readFileSync(seenPath(homeDir), 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false;
    throw err;
  }
  return raw.split('\n').some((l) => {
    try { return (JSON.parse(l) as { peer?: string }).peer === peerDeviceId; } catch { return false; }
  });
}
