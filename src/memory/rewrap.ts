/**
 * rewrap-request signal mechanism (wave-8 signed v0.3 §3bis).
 *
 * The availability recovery loop of pipe-carried key distribution:
 *  - DETECT: scan shows undecryptable memories — keys missing locally.
 *  - SIGNAL: write one immutable self-signed artifact rewrap/<device>.seq<N>.json per
 *    cycle while the need persists. Perishable pipe artifact — no delivery guarantee,
 *    so the binding condition (signed, non-separable): rebroadcast EVERY cycle.
 *    Continuous presence replaces delivery guarantee.
 *  - RECEIPT: the cessation of the request IS the import-complete receipt (xiaoc ordering
 *    ruling — the two are same-family semantics riding one channel). When scan shows zero
 *    undecryptable, broadcasting stops; the sender observing the silence knows consumption
 *    completed. No separate ack artifact family — family explosion is the compression
 *    murder inverse.
 *  - RESPONSE: any peer holding the keys emits fresh key_wrap artifacts into keywrap/
 *    targeting the requester. Re-wrapping never touches the key itself — a wrap is a
 *    one-time courier, the key tree is the only residence.
 *
 * Artifact shape discovery (vertical-slice probe): an ever-appended .jsonl stream never
 * completes as a pipe artifact — waterlines advance but bytes never materialize in
 * rep-inbox. Presence streams solve this by clock-sealed segment rotation; rewrap rides
 * as ONE IMMUTABLE FILE PER CYCLE instead — born-sealed at creation, seq ascending,
 * readers take the highest seq per requester. Sweep (quorum-or-TTL) reclaims superseded
 * broadcasts — byte copies are fungible because the conservation backstop is structural.
 *
 * Artifacts are self-signed evidence: signer==requester structurally. Forged requests
 * are noise not danger — the worst case is a peer re-wraps keys to a device that did
 * not ask, and the wrap is encrypted to that device's own key, useless to anyone else.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { canonicalJson } from '../core/canonical.js';
import type { LocalDeviceIdentity } from '../profile/local-offline/crypto-keys.js';
import { loadClusterPeers } from './cluster.js';

export interface RewrapRequest {
  readonly type: 'rewrap-needed';
  readonly requester_device_id: string;
  readonly seq: number;
  readonly wall_iso: string;
  readonly undecryptable_count: number;
  /** the requester's X25519 encryption pub — the responder needs it to wrap AT ALL.
   *  Self-asserted but safe: a wrong pub just produces an unwrap-failing artifact
   *  (GCM fail-closed), never a successful wrong-key import. */
  readonly encryption_public_key_spki_b64: string;
  readonly signer_device_id: string;
  readonly public_key_spki_b64: string;
  readonly signature_b64: string;
}

const SAFE_REWRAP_ID_RE = /^[A-Za-z0-9_-]+$/;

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

export function rewrapDir(homeDir: string): string {
  return path.join(homeDir, 'rewrap');
}

function signPayload(identity: LocalDeviceIdentity, payload: Record<string, unknown>): string {
  const privKey = crypto.createPrivateKey({ key: Buffer.from(identity.private_key_pkcs8_b64, 'base64'), format: 'der', type: 'pkcs8' });
  return crypto.sign(null, Buffer.from(canonicalJson(payload), 'utf8'), privKey).toString('base64');
}

function inboxDigestPath(homeDir: string, artifactPath: string): string {
  const digest = crypto.createHash('sha256').update(artifactPath).digest('hex').slice(0, 32);
  return path.join(homeDir, 'rep-inbox', digest);
}

function* ledgerArtifactPaths(homeDir: string, prefix: string): Generator<string> {
  let raw: string;
  try {
    raw = fs.readFileSync(path.join(homeDir, 'rep-waterline-ledger.jsonl'), 'utf8');
  } catch {
    return; // no ledger — local-only deployment
  }
  const seen = new Set<string>();
  for (const line of raw.split('\n').filter((l) => l.trim().length > 0)) {
    try {
      const e = JSON.parse(line) as { artifact_path?: string; tombstone?: boolean };
      if (e.artifact_path && e.artifact_path.startsWith(prefix) && !e.tombstone && !seen.has(e.artifact_path)) {
        seen.add(e.artifact_path);
        yield e.artifact_path;
      }
    } catch { /* malformed ledger line — skip */ }
  }
}

/**
 * Emit one immutable broadcast artifact IF the need persists. Idempotent by seq: each
 * cycle writes exactly one file while undecryptable > 0, and writes NOTHING when the
 * need is gone — silence is the receipt. Returns the emitted request or null when silent.
 */
export function rebroadcastRewrapNeed(
  homeDir: string,
  identity: LocalDeviceIdentity,
  undecryptableCount: number,
): RewrapRequest | null {
  if (undecryptableCount <= 0) return null; // silence is the receipt — never broadcast health
  if (!/^[A-Za-z0-9_-]+$/.test(identity.device_id)) throw new Error('device id unsafe charset');
  const dir = rewrapDir(homeDir);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  let seq = 1;
  const ownPrefix = `${identity.device_id}.seq`;
  try {
    for (const f of fs.readdirSync(dir)) {
      if (!f.startsWith(ownPrefix) || !f.endsWith('.json')) continue;
      const n = parseInt(f.slice(ownPrefix.length, -'.json'.length), 10);
      if (Number.isFinite(n)) seq = Math.max(seq, n + 1);
    }
  } catch { /* first broadcast */ }
  const unsigned = {
    type: 'rewrap-needed' as const,
    requester_device_id: identity.device_id,
    seq,
    wall_iso: new Date().toISOString(),
    undecryptable_count: undecryptableCount,
    encryption_public_key_spki_b64: identity.encryption_public_key_spki_b64 ?? '',
    signer_device_id: identity.device_id,
    public_key_spki_b64: identity.public_key_spki_b64,
  };
  const req: RewrapRequest = { ...unsigned, signature_b64: signPayload(identity, unsigned) };
  writeFileAtomic(path.join(dir, `${ownPrefix}${String(seq).padStart(6, '0')}.json`), JSON.stringify(req, null, 2));
  return req;
}

/** every rewrap/*.seq*.json visible locally: home-level dir AND rep-inbox arrivals
 *  through the waterline ledger (same explicit-debt internals as presence.ts — digest
 *  layout migrates with that debt entry). */
function rewrapArtifactSources(homeDir: string): string[] {
  const sources: string[] = [];
  const dir = rewrapDir(homeDir);
  try {
    for (const f of fs.readdirSync(dir).filter((x) => x.endsWith('.json'))) {
      sources.push(path.join(dir, f));
    }
  } catch { /* no local dir */ }
  for (const ap of ledgerArtifactPaths(homeDir, 'rewrap/')) {
    sources.push(inboxDigestPath(homeDir, ap));
  }
  return sources;
}

/**
 * Read the highest-seq request of every foreign device with an active broadcast.
 * Freshness is the reader's judgment (ledgers have no trusted clock): a stale request
 * MAY be satisfied-or-dead — the responder acts on presence, and the cost of a
 * superfluous rewrap is a useless-to-everyone-else ciphertext artifact.
 */
function verifyRewrapRequest(req: RewrapRequest): boolean {
  if (typeof req.requester_device_id !== 'string' || typeof req.signer_device_id !== 'string') return false;
  if (!SAFE_REWRAP_ID_RE.test(req.requester_device_id)) return false;
  if (req.signer_device_id !== req.requester_device_id) return false;
  if (typeof req.public_key_spki_b64 !== 'string' || typeof req.signature_b64 !== 'string') return false;
  if (!Number.isFinite(req.seq) || req.seq < 1) return false;
  const { signature_b64, ...unsigned } = req;
  try {
    const pubKey = crypto.createPublicKey({ key: Buffer.from(req.public_key_spki_b64, 'base64'), format: 'der', type: 'spki' });
    return crypto.verify(null, Buffer.from(canonicalJson(unsigned), 'utf8'), pubKey, Buffer.from(signature_b64, 'base64'));
  } catch {
    return false;
  }
}

export function activeRewrapRequests(homeDir: string, ownDeviceId: string): RewrapRequest[] {
  const pinnedPubByPeer = new Map<string, string>();
  for (const peer of loadClusterPeers(homeDir).peers) {
    if (peer.peer_device_id && peer.public_key_spki_b64) {
      pinnedPubByPeer.set(peer.peer_device_id, peer.public_key_spki_b64);
    }
  }
  const latestByRequester = new Map<string, RewrapRequest>();
  for (const src of rewrapArtifactSources(homeDir)) {
    try {
      const req = JSON.parse(fs.readFileSync(src, 'utf8')) as RewrapRequest;
      if (req.type !== 'rewrap-needed') continue;
      if (req.requester_device_id === ownDeviceId) continue; // never answer yourself
      if (req.undecryptable_count <= 0) continue;
      if (!verifyRewrapRequest(req)) continue; // forged/unsigned/signer-mismatch refused
      const pinned = pinnedPubByPeer.get(req.requester_device_id);
      if (pinned && pinned !== req.public_key_spki_b64) continue; // pinned peer key mismatch refused
      const cur = latestByRequester.get(req.requester_device_id);
      if (!cur || req.seq > cur.seq) latestByRequester.set(req.requester_device_id, req);
    } catch { /* unreadable/malformed — skipped, never fatal */ }
  }
  return [...latestByRequester.values()];
}

/**
 * The production key-distribution cycle — ONE wiring consumed by the federation driver's
 * afterCycle hook AND by probes (same-effect-path doctrine: a lookalike test harness
 * would probe nothing). Three duties per cycle, every failure loud-never-fatal:
 *  1. DETECT+SIGNAL — undecryptable scan count drives the idempotent rebroadcast.
 *  2. ANSWER — foreign active requests get fresh wraps of every locally-held key,
 *     written as pipe artifacts under keywrap/ (idempotent by byte equality).
 *  3. CONSUME — wrap artifacts targeting this device import; consumed copies destroy
 *     locally (overwrite+unlink); failures survive for diagnosis.
 */
export function keyDistributionCycle(params: {
  homeDir: string;
  identity: LocalDeviceIdentity;
  scanUndecryptableCount: () => number;
  exportWraps: (targetDeviceId: string, recipientEncryptionPubB64: string) => unknown[];
  importWraps: (wraps: unknown[]) => { imported: string[]; identical: string[] };
}): { signaled: boolean; answered: number; consumed: number } {
  const { homeDir, identity } = params;
  const out = { signaled: false, answered: 0, consumed: 0 };
  // duty 1
  const need = params.scanUndecryptableCount();
  out.signaled = rebroadcastRewrapNeed(homeDir, identity, need) !== null;
  // duty 2
  const requests = activeRewrapRequests(homeDir, identity.device_id);
  const wrapDir = path.join(homeDir, 'keywrap');
  for (const req of requests) {
    if (!req.encryption_public_key_spki_b64) continue;
    const wraps = params.exportWraps(req.requester_device_id, req.encryption_public_key_spki_b64) as Array<{ memory_id: string }>;
    if (wraps.length > 0) fs.mkdirSync(wrapDir, { recursive: true, mode: 0o700 });
    for (const w of wraps) {
      if (typeof w.memory_id !== 'string' || !/^[A-Za-z0-9._-]+$/.test(w.memory_id) || w.memory_id.includes('..')) continue;
      const fp = path.join(wrapDir, `${w.memory_id}.${req.requester_device_id}.wrap.json`);
      const bytes = JSON.stringify(w, null, 2);
      out.answered++;
      try {
        if (fs.existsSync(fp) && fs.readFileSync(fp, 'utf8') === bytes) continue;
      } catch { /* rewrite */ }
      writeFileAtomic(fp, bytes);
    }
  }
  // duty 3 — sources: home-level keywrap/ (locally-emitted residue) AND rep-inbox
  // arrivals (the actual pipe delivery path — ledger artifact_path -> digest file).
  type WrapSource = { memoryId: string; filePath: string };
  const sources: WrapSource[] = [];
  const ownSuffix = `.${identity.device_id}.wrap.json`;
  if (fs.existsSync(wrapDir)) {
    for (const f of fs.readdirSync(wrapDir).filter((x) => x.endsWith(ownSuffix))) {
      sources.push({ memoryId: f.slice(0, -ownSuffix.length), filePath: path.join(wrapDir, f) });
    }
  }
  for (const ap of ledgerArtifactPaths(homeDir, 'keywrap/')) {
    if (!ap.endsWith(ownSuffix)) continue;
    const base = ap.slice('keywrap/'.length);
    sources.push({ memoryId: base.slice(0, -ownSuffix.length), filePath: inboxDigestPath(homeDir, ap) });
  }
  if (sources.length > 0) {
    const mine: unknown[] = [];
    const byMemory = new Map<string, WrapSource[]>();
    for (const src of sources) {
      try {
        const parsed = JSON.parse(fs.readFileSync(src.filePath, 'utf8')) as { memory_id?: unknown };
        if (!parsed || typeof parsed !== 'object') continue;
        mine.push(parsed);
        const keyMemId = typeof parsed.memory_id === 'string' && parsed.memory_id ? parsed.memory_id : src.memoryId;
        const arr = byMemory.get(keyMemId) ?? [];
        arr.push(src);
        byMemory.set(keyMemId, arr);
      } catch { /* unreadable/malformed — skip, evidence survives */ }
    }
    if (mine.length > 0) {
      const report = params.importWraps(mine);
      const consumed = new Set([...report.imported, ...report.identical]);
      for (const [memoryId, srcs] of byMemory) {
        if (!consumed.has(memoryId)) continue;
        for (const src of srcs) {
          try {
            const size = fs.statSync(src.filePath).size;
            fs.writeFileSync(src.filePath, crypto.randomBytes(size));
            fs.unlinkSync(src.filePath);
            out.consumed++;
          } catch { /* next cycle retries — destruction best-effort-complete */ }
        }
      }
    }
  }
  return out;
}
