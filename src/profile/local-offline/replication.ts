/**
 * STATUS: WIRED (updated 2026-12-19 — the UNWIRED label was itself becoming a lie).
 * The wave-6 orchestration daemon instantiates ReplicationSender/Receiver in the
 * production loop, and the D3 closure amendment wired semantic arrival (activation
 * ignition) — the streaming path is live. Batch export/import remains the manual
 * ceremony path for operator-driven transfers. Historical note: this file carried an
 * UNWIRED test-only label from round-1 xiaoc CRITICAL-1 until the closure amendment.
 *
 * Shard streaming replication (docs/specs/shard-streaming-replication-proto3.md v3).
 *
 * A Sync/TransportPort implementation: byte-range streaming of canonical artifacts
 * (history/journal shards, txn manifests+certs, blobs). Transport creates no trust —
 * it never validates signatures and never decides admission on trust grounds. What it
 * DOES know is the artifact dependency closure: activation requires the closure pinned
 * by finalized manifests, so scheduling prioritizes manifest-referenced artifacts while
 * wild artifacts get residual quota only and are evicted first (spec §2 third solution:
 * resource problems are solved with quotas, never disguised as trust problems).
 *
 * Crash-consistency write order (spec §2): bytes land in a staging area first, fsync,
 * THEN the waterline ledger records the fsynced range. The ledger only ever records
 * fsynced bytes; on restart the ledger is authoritative and anything beyond it on disk
 * is re-pulled — no false rep_conflict from half-written bytes.
 *
 * The waterline ledger is receiver-local optimization state, NEVER trust input
 * (spec §3 threat model): its hash chain defends bit-rot/crash/implementation bugs,
 * not adversaries — an attacker who can write the ledger already owns the disk.
 * Worst case of total ledger loss is retransmission, which is the safe direction.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { verifyCanonicalObjectSignature } from './crypto-keys.js';
import { verifyInstanceCert } from '../../memory/instance-cert.js';

// ─── artifact kinds (spec §1: fixed enum, implementations must not extend silently) ──
export type ArtifactKind =
  | 'history_shard'
  | 'journal_shard'
  | 'txn_manifest'
  | 'finalization_cert'
  | 'blob'
  | 'trust_evidence'
  | 'presence_stream'
  | 'sync_reconcile'
  | 'ctl_ack'
  // wave-8 signed v0.3: key distribution enters the pipe as perishable semantics —
  // key_wrap carries encrypted-to-recipient memory keys (consumption = import then local
  // destroy); rewrap_request is the availability recovery signal (idempotent rebroadcast
  // until keys land — the cessation of the request IS the semantic receipt, same family
  // as the request itself, xiaoc ordering ruling).
  | 'key_wrap'
  | 'rewrap_request'
  | 'stream_segment'
  | 'stream_forget'
  | 'stream_provenance';

export interface RepAnnounce {
  op: 'REP_ANNOUNCE';
  space_id: string;
  device_id: string;
  artifact_path: string;
  kind: ArtifactKind;
  declared_len: number;
  /** wall-clock send time — NOT an HLC and never consumed for causal ordering (xiaoc MEDIUM-7:
   *  naming a wall clock "hlc" is a protocol promise future consumers would misread) */
  sent_at: string;
  /** scheduling hint only — never an admission verdict (spec §2 causal-inversion ruling) */
  closure_ref: string | null;
  sealed: boolean;
  seal_sha256?: string;
}

export interface RepBytes {
  op: 'REP_BYTES';
  artifact_path: string;
  offset: number;
  len: number;
  bytes_b64: string;
}

export interface RepSeal {
  op: 'REP_SEAL';
  artifact_path: string;
  final_sha256: string;
  byte_len: number;
}

/**
 * pipe-batch Q1 (signed v1.0): waterline receipt frame — the receiver's monotone
 * confirmation "I have bytes through confirmed_offset". Signed with an instance cert
 * (scope replication-witness), never the device key: acks are transient witness
 * evidence consumed at receipt time (monotone absorption), so a dead instance's
 * historical acks never need re-verification. Repudiation/fork detection is
 * fail-closed: a receiver contradicting its own confirmed offsets is evidence.
 */
export interface RepAck {
  op: 'REP_ACK';
  /** schema version — inside signature coverage (signed P1 v0.2②): a signature
   *  must cover WHICH version's semantics it signs, or cross-version replay blurs */
  v?: 1;
  artifact_path: string;
  receiver_device_id: string;
  confirmed_offset: number;
  bytes_sha256: string;
  at: string;
  /** instance-cert chain witness signature over the ack payload (S1 shape reuse) */
  instance_cert?: unknown;
  signer_instance_id?: string;
  signature_b64?: string;
}

export type RepFrame = RepAnnounce | RepBytes | RepSeal | RepAck;

export function encodeFrame(frame: RepFrame): string {
  return `${JSON.stringify(frame)}\n`;
}

export function decodeFrames(chunk: string): { frames: RepFrame[]; rest: string; errors: string[] } {
  const frames: RepFrame[] = [];
  const errors: string[] = [];
  let rest = chunk;
  for (;;) {
    const idx = rest.indexOf('\n');
    if (idx < 0) break;
    const line = rest.slice(0, idx);
    rest = rest.slice(idx + 1);
    if (line.trim().length === 0) continue;
    try {
      frames.push(JSON.parse(line) as RepFrame);
    } catch {
      // wire noise (truncation, buffer corruption) is not attack evidence — one malformed
      // frame must never kill the batch: fail-closed is for fork evidence, not for noise
      errors.push(line.slice(0, 80));
    }
  }
  return { frames, rest, errors };
}

function sha256HexBytes(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

// ─── artifact discovery ─────────────────────────────────────────────────────

export interface DiscoveredArtifact {
  artifact_path: string;
  kind: ArtifactKind;
  size: number;
  /** immutable-at-birth artifacts (certs/manifests/blobs) seal immediately */
  born_sealed: boolean;
}

export function classifyArtifact(relPath: string): { kind: ArtifactKind; born_sealed: boolean } | null {
  if (/^history\/committed\/.+\.jsonl$/.test(relPath)) return { kind: 'history_shard', born_sealed: false };
  if (/^coordination\/journal\/committed\/.+/.test(relPath)) return { kind: 'journal_shard', born_sealed: false };
  if (/^transactions\/committed\/.+\.finalized\.json$/.test(relPath)) return { kind: 'finalization_cert', born_sealed: true };
  if (/^transactions\/committed\/.+\.json$/.test(relPath) && !relPath.endsWith('.finalized.json')) {
    return { kind: 'txn_manifest', born_sealed: true };
  }
  if (/^blobs\/objects\/.+/.test(relPath)) return { kind: 'blob', born_sealed: true };
  // wave-4 piggyback: trust-evidence mirror artifacts — home-level revocation/authorization
  // evidence copied into the space scan domain so the pipe carries it with ZERO trust
  // semantics knowledge (round-19 ruling: the pipe's job is hauling, not judging which
  // evidence deserves to travel). Immutable-at-birth, content-verified downstream by
  // admitTrustEvidence — tampering fails closed into quarantine, never adoption.
  if (/^trust-evidence-mirror\/.+\.json$/.test(relPath)) return { kind: 'trust_evidence', born_sealed: true };
  // wave-5 presence replication (v1.0 signed): presence/ is a PIPE-RESERVED prefix
  // (xiaoc MEDIUM-3) — a same-named path inside a space would forge CHANNEL identity,
  // an attack surface below the signature layer. Streams living at home level classify
  // as presence_stream (append-only flow, incremental like journal); the same prefix
  // inside the space scan root is refused classification — visible rejection, never
  // silent carriage.
  if (/^presence\/.+\.jsonl$/.test(relPath)) return { kind: 'presence_stream', born_sealed: false };
  // pipe-batch R1-2 repair: waterline receipts are home-level control artifacts — small,
  // immutable at emission, one batch per file (monotone absorption downstream makes
  // duplication harmless). They ride the SAME pipe as everything else (signed design:
  // the return channel reuses the pipe, ctl/ is a reserved prefix alongside presence/).
  if (/^ctl\/ack\/.+\.json$/.test(relPath)) return { kind: 'ctl_ack', born_sealed: true };
  // wave-8: home-level key-distribution artifacts. keywrap/ holds immutable signed wrap
  // artifacts (one per memory+target — same shape as the manual sibling transport, the
  // pipe is just the carrier); rewrap/ holds immutable per-cycle request broadcasts.
  if (/^keywrap\/.+\.wrap\.json$/.test(relPath)) return { kind: 'key_wrap', born_sealed: true };
  // B14 part-2: signed one-time-prekey bundles replicate through the same born_sealed
  // channel — distribution needs no new ceremony, and forgery refusal is import-side
  // signature verification against pinned device keys (prekey-store.loadPeerBundle)
  if (/^keywrap\/prekey-bundle\..+\.bundle\.json$/.test(relPath)) return { kind: 'key_wrap', born_sealed: true };
  if (/^rewrap\/.+\.seq\d+\.json$/.test(relPath)) return { kind: 'rewrap_request', born_sealed: true };
  // round-4 federation closure: stream TTL expiry tombstones — signed, immutable-at-birth,
  // peer enforcement is mechanical shredKey. Ciphertext segments classify as append-only
  // flows (encrypted content is safe to haul — keys NEVER ride raw, see stream-forget.ts
  // header: key federation waits for wrap-machinery extension, documented debt). stream-keys/
  // and stream/stream-index.jsonl deliberately classify null: keys are plaintext-key
  // exposure on the wire (visible refusal by design, never silent carriage); the index is
  // a cost projection rebuildable from truth at any time — projections never replicate.
  if (/^stream-forge?.+/.test(relPath) && false) return null; // anchor never matches — documentation placeholder
  if (/^stream\/.+\.jsonl$/.test(relPath) && !/^stream\/stream-index\.jsonl$/.test(relPath)) return { kind: 'stream_segment', born_sealed: false };
  if (/^stream-forget\/.+\.json$/.test(relPath)) return { kind: 'stream_forget', born_sealed: true };
  // round-18 self-attack repair: the provenance ledger must replicate — attribution that
  // dies at the device boundary is the round-4 genus all over (federation face forgotten
  // in the repair). Per-space immutable snapshots under provenance-mirror/ preserve
  // S35 per-(bank,peer) closed-set routing and survive home-ledger compaction/relocate.
  if (/^provenance-mirror\/.+\.json$/.test(relPath)) return { kind: 'stream_provenance', born_sealed: true };
  if (/^stream-provenance\.jsonl$/.test(relPath)) return { kind: 'stream_provenance', born_sealed: false };
  return null;
}


/**
 * wave-4 piggyback (streaming trust-evidence design v0.1): mirror home-level trust
 * evidence into the space scan domain. The structural obstacle (round-19): replication
 * scans spaceRootDir but trust-evidence lives at home level, shared across spaces —
 * the pipe physically cannot see it. Mirroring copies each evidence object preserving
 * its relative path; content-addressed idempotency means re-mirroring the unchanged
 * store costs zero retransmission (waterlines already cover the bytes). The mirror is
 * NEVER authoritative — receivers re-verify everything through admitTrustEvidence's
 * own chain validation; a tampered mirror byte is quarantine evidence, nothing more.
 * Returns the number of evidence files mirrored (new or changed).
 */
export function mirrorTrustEvidence(homeDir: string, spaceRootDir: string): number {
  const srcRoot = path.join(homeDir, 'trust-evidence');
  if (!fs.existsSync(srcRoot)) return 0;
  let mirrored = 0;
  const walk = (dir: string): void => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, ent.name);
      if (ent.isDirectory()) { walk(p); continue; }
      if (!ent.name.endsWith('.json')) continue;
      const rel = path.relative(srcRoot, p).split(path.sep).join('/');
      const dst = path.join(spaceRootDir, 'trust-evidence-mirror', ...rel.split('/'));
      const content = fs.readFileSync(p);
      try {
        if (fs.existsSync(dst) && fs.readFileSync(dst).equals(content)) continue;
      } catch { /* unreadable dst — overwrite */ }
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.writeFileSync(dst, content);
      mirrored++;
    }
  };
  walk(srcRoot);
  return mirrored;
}

const MAX_PROVENANCE_MIRROR_READ_BYTES = 16 * 1024 * 1024;
const MAX_PROVENANCE_MIRROR_FANOUT = 64;
const MAX_PROVENANCE_MIRROR_TUPLES = 10_000;

/**
 * Mirrors opaque provenance tuples belonging strictly to `spaceId` from
 * `<homeDir>/stream-provenance.jsonl` into `<spaceRootDir>/provenance-mirror/prov-<hash>.json`.
 *
 * Content-addressed & immutable (`born_sealed: true`):
 *  - Enforces S35 per-(bank, peer) closed-set isolation (peers never receive
 *    provenance for unshared private spaces).
 *  - Survives atomic compaction and `rebindProvenanceSpace` rewrites of the home
 *    ledger without breaking byte-offset replication waterlines.
 *  - Bounds disk read size and Cartesian fan-out per record.
 */
export function mirrorSpaceProvenance(homeDir: string, spaceRootDir: string, spaceId: string): number {
  const srcPath = path.join(homeDir, 'stream-provenance.jsonl');
  const mirrorDir = path.join(spaceRootDir, 'provenance-mirror');
  if (!fs.existsSync(srcPath)) return 0;

  let raw = '';
  try {
    const st = fs.statSync(srcPath);
    if (st.size <= 0) return 0;
    if (st.size <= MAX_PROVENANCE_MIRROR_READ_BYTES) {
      raw = fs.readFileSync(srcPath, 'utf8');
    } else {
      const fd = fs.openSync(srcPath, 'r');
      try {
        const buf = Buffer.alloc(MAX_PROVENANCE_MIRROR_READ_BYTES);
        const start = st.size - MAX_PROVENANCE_MIRROR_READ_BYTES;
        const got = fs.readSync(fd, buf, 0, buf.length, start);
        const slice = buf.subarray(0, Math.max(0, got)).toString('utf8');
        const nl = slice.indexOf('\n');
        raw = nl >= 0 ? slice.slice(nl + 1) : '';
      } finally {
        fs.closeSync(fd);
      }
    }
  } catch {
    return 0;
  }

  const validOrigins = new Set(['distill', 'direct_write', 'direct_update', 'projection']);
  const seen = new Set<string>();
  const tuples: Array<{
    space: string;
    memory_id: string;
    beacon: string;
    entry_id: string;
    origin: string;
    at: string;
    kind: 'born' | 'updated';
  }> = [];

  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let obj: Record<string, unknown>;
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue;
      obj = parsed as Record<string, unknown>;
    } catch {
      continue;
    }
    const recSpace = typeof obj.space === 'string' && obj.space.trim().length > 0 ? obj.space.trim() : 'bank';
    if (recSpace !== spaceId) continue;
    const origin = typeof obj.origin === 'string' && validOrigins.has(obj.origin) ? obj.origin : 'distill';
    const at = typeof obj.at === 'string' && obj.at.length > 0 && obj.at.length <= 64 ? obj.at : new Date(0).toISOString();
    const beacon = typeof obj.beacon === 'string' && obj.beacon.length <= 128 ? obj.beacon : '';
    const rawBorn = Array.isArray(obj.born_ids) ? obj.born_ids : (Array.isArray(obj.memory_ids) ? obj.memory_ids : []);
    const rawUpdated = Array.isArray(obj.updated_ids) ? obj.updated_ids : [];
    const rawSources = Array.isArray(obj.source_entry_ids) ? obj.source_entry_ids : [];
    const bornIds = rawBorn.filter((x): x is string => typeof x === 'string' && x.length > 0 && x.length <= 128).slice(0, MAX_PROVENANCE_MIRROR_FANOUT);
    const updatedIds = rawUpdated.filter((x): x is string => typeof x === 'string' && x.length > 0 && x.length <= 128).slice(0, MAX_PROVENANCE_MIRROR_FANOUT);
    const sourceIds = rawSources.filter((x): x is string => typeof x === 'string' && x.length > 0 && x.length <= 128).slice(0, MAX_PROVENANCE_MIRROR_FANOUT);
    const entryIds = sourceIds.length > 0 ? sourceIds : [''];

    for (const mid of bornIds) {
      for (const eid of entryIds) {
        const k = `${spaceId}:born:${mid}:${beacon}:${eid}:${origin}`;
        if (seen.has(k)) continue;
        seen.add(k);
        tuples.push({ space: spaceId, memory_id: mid, beacon, entry_id: eid, origin, at, kind: 'born' });
      }
    }
    for (const mid of updatedIds) {
      for (const eid of entryIds) {
        const k = `${spaceId}:updated:${mid}:${beacon}:${eid}:${origin}`;
        if (seen.has(k)) continue;
        seen.add(k);
        tuples.push({ space: spaceId, memory_id: mid, beacon, entry_id: eid, origin, at, kind: 'updated' });
      }
    }
  }

  const boundedTuples = tuples.length > MAX_PROVENANCE_MIRROR_TUPLES
    ? tuples.slice(tuples.length - MAX_PROVENANCE_MIRROR_TUPLES)
    : tuples;

  if (boundedTuples.length === 0) {
    try {
      if (fs.existsSync(mirrorDir)) {
        for (const f of fs.readdirSync(mirrorDir)) {
          if (f.startsWith('prov-') && f.endsWith('.json')) {
            fs.rmSync(path.join(mirrorDir, f), { force: true });
          }
        }
      }
    } catch { /* best-effort mirror cleanup */ }
    return 0;
  }

  const bodyBuf = Buffer.from(
    JSON.stringify({ schema: 'mnesic.provenance-sync.1', space: spaceId, tuples: boundedTuples }),
    'utf8',
  );
  const hash24 = sha256HexBytes(bodyBuf).slice(0, 24);
  const targetName = `prov-${hash24}.json`;
  const dst = path.join(mirrorDir, targetName);
  if (fs.existsSync(dst)) return 0;

  fs.mkdirSync(mirrorDir, { recursive: true, mode: 0o700 });
  const tmp = path.join(mirrorDir, `.prov-${hash24}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`);
  try {
    fs.writeFileSync(tmp, bodyBuf, { mode: 0o600 });
    fs.renameSync(tmp, dst);
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* ignore */ }
    throw err;
  }
  try {
    for (const f of fs.readdirSync(mirrorDir)) {
      if (f !== targetName && f.startsWith('prov-') && f.endsWith('.json')) {
        fs.rmSync(path.join(mirrorDir, f), { force: true });
      }
    }
  } catch { /* best-effort old snapshot cleanup */ }
  return 1;
}

/**
 * Clock-rollback armor (xiaoc signing condition on the time-window rotation ruling):
 * sealing is a MONOTONE fact — once a window has been treated as sealed, no wall-clock
 * rollback may reopen it, because re-sealing means re-writing means waterline offsets
 * become lies. The floor is max(wall clock, highest window ever observed) persisted
 * in a tiny sidecar; memory-only state would die with the process and a post-restart
 * rollback would quietly reopen history. Worst-case cost of a far-future beat: the
 * floor ratchets forward and windows seal early — fail-safe direction (evidence
 * replicates sooner, never later).
 */
// ─── pipe-batch Q3: classified QoS buckets × device matrix ───────────────────────

/**
 * signed v1.0: transport priority mirrors evidence asymmetry — evidence > records >
 * liveness. Evidence starvation is the attacker's upgrade path from liveness flooding,
 * so the buckets are HARD-ISOLATED (no lending — lending converts a self-flood into
 * borrowed evidence capacity), and within every bucket capacity divides per-device:
 * sybil doctrine "blast radius caps at device tier" must hold in the bandwidth
 * dimension too — an attacker can only evict their own share.
 */
export type QosBucket = 'evidence' | 'record' | 'perishable';
export function qosBucket(kind: ArtifactKind): QosBucket {
  switch (kind) {
    case 'trust_evidence':
    case 'finalization_cert':
    case 'txn_manifest':
    case 'ctl_ack':
      // waterline receipts are deletion-authorization evidence — NOT perishable
      // (xiaoc round-1 hardening: if ctl bytes fell under presence-style retention,
      // the deletion mechanism would delete its own authorization — suicide loop).
      // Small, security-critical: evidence bucket.
      return 'evidence';
    case 'history_shard':
    case 'journal_shard':
    case 'blob':
    case 'sync_reconcile':
      return 'record';
    case 'presence_stream':
    case 'key_wrap':
    case 'rewrap_request':
      return 'perishable';
    case 'stream_forget':
      // destruction evidence — forgetting must replicate sooner, never later:
      // every cycle a peer holds keys the evidence convicts is a doctrine violation
      return 'evidence';
    case 'stream_segment':
      // encrypted raw material — ciphertext is safe to haul but never urgent
      return 'record';
    case 'stream_provenance':
      // attribution audit — federation-wide answerability, never urgent
      return 'record';
  }
}

/** default bucket shares of the total quota: evidence largest, perishable smallest */
export const QOS_BUCKET_SHARES: Record<QosBucket, number> = { evidence: 0.5, record: 0.35, perishable: 0.15 };

// ─── pipe-batch R1-2: ctl channel plumbing — the physical return path ─────────────

/**
 * Emit this receiver's waterline receipts as a pipe-carriable ctl artifact: one batch
 * file per emission, immutable at birth, written into the home-level ctl/ack/ scan
 * domain. The pipe then carries it like any other artifact — no new transport, no new
 * frame shape on the wire (the artifact bytes ARE the ack frames, JSON-lines).
 */
export function emitAckArtifact(homeDir: string, receiver: ReplicationReceiver, sign?: (acks: readonly RepAck[]) => readonly RepAck[]): string | null {
  let acks = receiver.emitAcks();
  if (acks.length === 0) return null;
  if (sign) acks = [...sign(acks)];
  const dir = path.join(homeDir, 'ctl', 'ack');
  fs.mkdirSync(dir, { recursive: true });
  const name = `ack-${Date.now()}-${crypto.randomBytes(4).toString('hex')}.json`;
  const lines = acks.map((a) => JSON.stringify(a)).join('\n') + '\n';
  fs.writeFileSync(path.join(dir, name), lines);
  return `ctl/ack/${name}`;
}

/**
 * Drain replicated ctl artifacts into the ack ledger: enumerate ctl/ack/* through the
 * waterline ledger (same digest-inbox layout as presence), parse the batches, feed
 * monotone absorption. Returns absorption report. Verification is INJECTED — the pipe
 * stays transport-pure (memory-layer cert logic never enters the pipe).
 */
export function drainCtlInbox(
  homeDir: string,
  opts: { verifyWitness?: (ack: RepAck) => boolean } = {},
): { adopted: number; fork_evidence: string[]; batches: number } {
  const acks: RepAck[] = [];
  let batches = 0;
  try {
    const ledgerRaw = fs.readFileSync(path.join(homeDir, 'rep-waterline-ledger.jsonl'), 'utf8');
    const ctlPaths = new Set<string>();
    for (const line of ledgerRaw.split('\n').filter((l) => l.trim().length > 0)) {
      try {
        const e = JSON.parse(line) as { artifact_path?: string; tombstone?: boolean };
        if (e.artifact_path?.startsWith('ctl/ack/') && !e.tombstone) ctlPaths.add(e.artifact_path);
      } catch { /* malformed line */ }
    }
    for (const ap of ctlPaths) {
      const digest = crypto.createHash('sha256').update(ap).digest('hex').slice(0, 32);
      try {
        const raw = fs.readFileSync(path.join(homeDir, 'rep-inbox', digest), 'utf8');
        batches++;
        for (const line of raw.split('\n').filter((l) => l.trim().length > 0)) {
          try {
            acks.push(JSON.parse(line) as RepAck);
          } catch { /* malformed ack line — skipped, not adopted */ }
        }
      } catch { /* bytes missing — waterline re-pulls */ }
    }
  } catch { /* no ledger — standalone deployment */ }
  const r = ingestAcks(homeDir, acks, opts);
  return { ...r, batches };
}

// ─── pipe-batch Q1: ack ledger (sender side) ─────────────────────────────────────

export interface AckLedgerEntry {
  v: 1;
  receiver_device_id: string;
  artifact_path: string;
  confirmed_offset: number;
  bytes_sha256: string;
  at: string;
  prev_hash: string;
  chain_hash: string;
}

/**
 * Monotone absorption of waterline receipts: confirmed offsets only advance; a
 * regression is receiver self-contradiction — recorded as fork evidence, never
 * adopted (fail-closed). The ledger is hash-chained because waterline data IS
 * evidence: deletion authorization derives from it, so a lying ledger is a
 * data-loss weapon.
 */
/**
 * pipe-batch Q1 wiring: attach an instance-cert witness signature to ack frames.
 * canonical-shape follows signAsInstance — cert travels with the frame (S1 precedent).
 */
export function signAcks<T extends { op: 'REP_ACK' }>(acks: readonly T[], instance: {
  identity: { instance_id: string };
  cert: unknown;
  sign: (payload: unknown) => string;
}): Array<T & { v: 1; instance_cert: unknown; signer_instance_id: string; signature_b64: string }> {
  return acks.map((a) => {
    const payload = canonicalizeAckForSigning(a as unknown as RepAck);
    return {
      ...a,
      v: 1 as const,
      instance_cert: instance.cert,
      signer_instance_id: instance.identity.instance_id,
      signature_b64: instance.sign(payload),
    } as T & { v: 1; instance_cert: unknown; signer_instance_id: string; signature_b64: string };
  });
}

/**
 * P1 witness verification (signed v0.2): the evidence's three propositions — WHO signed,
 * WHAT they said, WHO received — must ALL be verified; a verification covering only the
 * first two makes the evidence decorative (小C main bite: a legal signature with the
 * wrong receiver_device_id inflates a dead peer's waterline and authorizes deletion of
 * bytes never replicated). Four conditions, all-or-nothing:
 *   1. cert chain valid (device key → cert → instance key)
 *   2. payload signature valid against the cert's instance public key
 *   3. cert.issuer_device_id ≡ payload.receiver_device_id (identity binding — the
 *      missing condition that made witness fraud free)
 *   4. receiver_device_id ∈ the local pin registry (in-the-book — typos and
 *      nonexistent-device false witness cannot contaminate the quorum denominator)
 */

/** canonical signing shape — single source for signer and verifier (version-covered) */
export function canonicalizeAckForSigning(ack: RepAck): Record<string, unknown> {
  return {
    v: 1,
    op: 'REP_ACK',
    artifact_path: ack.artifact_path,
    receiver_device_id: ack.receiver_device_id,
    confirmed_offset: ack.confirmed_offset,
    bytes_sha256: ack.bytes_sha256,
    at: ack.at,
  };
}

export type AckWitnessVerdict =
  | { kind: 'valid' }
  | { kind: 'invalid'; reason: string };

export function verifyAckWitness(
  ack: RepAck,
  // reverse-audit F-1 (xiaoc catch, user-visible doctrine 'optional closure is not closure'):
  // the pin-registry check is one of the FOUR signed verification conditions — an optional
  // parameter silently skipped it for any caller who forgot. Required now; an empty set
  // means reject-everything, which is the correct fail-closed semantics.
  opts: {
    pinnedDeviceIds: ReadonlySet<string>;
    /** When provided, enforces that cert.issuer_public_key_spki_b64 matches a pinned
     *  public key for ack.receiver_device_id (prevents self-signed spoofing of a pinned id). */
    pinnedDevicePublicKeys?: ReadonlyMap<string, string | ReadonlySet<string>>;
  },
): AckWitnessVerdict {
  if (!ack.instance_cert || !ack.signature_b64 || !ack.signer_instance_id) {
    return { kind: 'invalid', reason: 'witness fields absent — anonymous witness is not a witness' };
  }
  const certVerdict = verifyInstanceCert(ack.instance_cert, ack.signer_instance_id);
  if (certVerdict.kind !== 'valid') return { kind: 'invalid', reason: `cert chain: ${certVerdict.reason}` };
  const cert = certVerdict.cert;
  if (!cert.scope.operation_kinds.includes('replication-witness')) {
    return { kind: 'invalid', reason: 'cert scope does not authorize replication-witness' };
  }
  // condition 3 — identity binding: the cert's issuer device must BE the receiver
  // the payload claims witnessed the bytes. Without this, X can legally sign 'Y
  // received it' and a dead peer's waterline inflates under a valid signature
  if (cert.issuer_device_id !== ack.receiver_device_id) {
    return { kind: 'invalid', reason: `identity binding broken: cert issuer ${cert.issuer_device_id} ≠ payload receiver ${ack.receiver_device_id} — false witness` };
  }
  // condition 4 — in the book: receiver must be a pinned device
  if (!opts.pinnedDeviceIds.has(ack.receiver_device_id)) {
    return { kind: 'invalid', reason: `receiver ${ack.receiver_device_id} not in pin registry — off-book witness` };
  }
  if (opts.pinnedDevicePublicKeys) {
    const allowed = opts.pinnedDevicePublicKeys.get(ack.receiver_device_id);
    const keyMatches = typeof allowed === 'string'
      ? allowed === cert.issuer_public_key_spki_b64
      : allowed !== undefined && allowed.has(cert.issuer_public_key_spki_b64);
    if (!keyMatches) {
      return { kind: 'invalid', reason: `issuer public key not pinned for receiver ${ack.receiver_device_id}` };
    }
  }
  // condition 2 — payload signature against the cert-bound instance key
  const payload = { ...canonicalizeAckForSigning(ack), signature_b64: ack.signature_b64 };
  if (!verifyCanonicalObjectSignature(payload, cert.instance_public_key_spki_b64)) {
    return { kind: 'invalid', reason: 'payload signature invalid against cert-bound instance key' };
  }
  return { kind: 'valid' };
}


export function ingestAcks(
  homeDir: string,
  acks: readonly RepAck[],
  opts: { verifyWitness?: (ack: RepAck) => boolean } = {},
): { adopted: number; fork_evidence: string[] } {
  const ledgerPath = path.join(homeDir, 'rep-ack-ledger.jsonl');
  const state = loadAckLedger(homeDir);
  let adopted = 0;
  const fork_evidence: string[] = [];
  if (state.corrupt) {
    // corruption fail-closed in BOTH directions: the ledger reads as zero
    // authorization (loadAckLedger) AND refuses further adoption — appending to a
    // broken chain would either fail verification forever (permanent availability
    // death) or require chain surgery. Corruption is evidence; evidence demands an
    // operator, not silent self-healing
    fork_evidence.push('ack ledger chain corrupt — all adoption refused until operator intervention');
    return { adopted: 0, fork_evidence };
  }
  for (const ack of acks) {
    // xiaoc transition discipline: an ack without a verifiable witness signature is
    // INERT — rejected outright, never even ledgered. A poisoned entry would be
    // permanent contamination (deletion authority derives from this ledger), and
    // record-now-verify-later is irreversible-by-construction. Half-mechanisms are
    // more dangerous than absent mechanisms.
    if (!ack.signature_b64 || !ack.instance_cert) {
      fork_evidence.push(`${ack.receiver_device_id}|${ack.artifact_path}: unsigned ack rejected (inert by transition discipline)`);
      continue;
    }
    if (!opts.verifyWitness || !opts.verifyWitness(ack)) {
      fork_evidence.push(`${ack.receiver_device_id}|${ack.artifact_path}: witness verification failed or unavailable — inert`);
      continue;
    }
    const key = `${ack.receiver_device_id}|${ack.artifact_path}`;
    const cur = state.latest.get(key) ?? 0;
    if (ack.confirmed_offset < cur) {
      fork_evidence.push(`${key}: offset regression ${cur} -> ${ack.confirmed_offset}`);
      continue;
    }
    if (ack.confirmed_offset === cur) continue;
    state.latest.set(key, ack.confirmed_offset);
    const entry: AckLedgerEntry = {
      v: 1,
      receiver_device_id: ack.receiver_device_id,
      artifact_path: ack.artifact_path,
      confirmed_offset: ack.confirmed_offset,
      bytes_sha256: ack.bytes_sha256,
      at: ack.at,
      prev_hash: state.tail,
      chain_hash: '',
    };
    entry.chain_hash = crypto.createHash('sha256')
      .update(`${key}:${ack.confirmed_offset}:${ack.bytes_sha256}:${entry.prev_hash}`)
      .digest('hex');
    state.tail = entry.chain_hash;
    fs.mkdirSync(path.dirname(ledgerPath), { recursive: true });
    // birth certificate — replication adoption ledger: 复制分类 replication-metadata
    // evidence, hash-chained — it IS the replication stream bookkeeping of this home.
    // 封口语义 append-only chained entries; segments seal under the time-window rotation
    // ruling (clock-rollback armor), never edited. 点火源 written per adoption event.
    // birth-cert: replication=is-the-replication-bookkeeping-of-this-home; closure=append-only-chained-time-window-rotation-never-edited; ignition=adoption-event
    fs.appendFileSync(ledgerPath, JSON.stringify(entry) + '\n');
    adopted++;
  }
  return { adopted, fork_evidence };
}

export function loadAckLedger(homeDir: string): { latest: Map<string, number>; tail: string; corrupt: boolean } {
  const latest = new Map<string, number>();
  let tail = 'genesis';
  let corrupt = false;
  let raw: string;
  try {
    raw = fs.readFileSync(path.join(homeDir, 'rep-ack-ledger.jsonl'), 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return { latest, tail, corrupt: false };
    }
    return { latest: new Map(), tail: 'genesis', corrupt: true };
  }
  let prev = 'genesis';
  for (const line of raw.split('\n').filter((l) => l.trim().length > 0)) {
    let e: AckLedgerEntry;
    try {
      e = JSON.parse(line) as AckLedgerEntry;
    } catch {
      corrupt = true;
      break;
    }
    // C2-2 chain verification (round-2 xiaoc): ack-ledger corruption is strictly
    // worse than waterline corruption — the waterline worst case is retransmission,
    // this one's worst case is forged deletion authorization = irreversible data
    // loss. A hash chain that is written but never verified is decoration, not
    // defense. Any broken link (half-written crash line, bug, or tampering) fails
    // CLOSED: the whole ledger reads as zero authorization — never delete on
    // unverifiable evidence
    const expect = crypto.createHash('sha256')
      .update(`${e.receiver_device_id}|${e.artifact_path}:${e.confirmed_offset}:${e.bytes_sha256}:${prev}`)
      .digest('hex');
    if (e.prev_hash !== prev || e.chain_hash !== expect) { corrupt = true; break; }
    latest.set(`${e.receiver_device_id}|${e.artifact_path}`, e.confirmed_offset);
    prev = e.chain_hash;
    tail = e.chain_hash;
  }
  if (corrupt) return { latest: new Map(), tail: 'genesis', corrupt: true };
  return { latest, tail, corrupt: false };
}

/**
 * Quorum test (signed v1.0 HIGH-1): deletion authorization requires EVERY registered
 * receiver acked through `len` — the obligation object is the full registered set,
 * never any single one. Presence-class perishables carry the documented exemption
 * (a TTL-dead segment is worthless to an absent receiver anyway); the exemption is
 * per-kind, never silently generalized.
 */
export function quorumAcked(
  homeDir: string,
  artifactPath: string,
  len: number,
  registeredReceivers: readonly string[],
  opts: { perishableExempt?: boolean } = {},
): boolean {
  if (opts.perishableExempt) return true;
  if (registeredReceivers.length === 0) return false; // no federation → deletion never authorized (current accumulation honestly bounded by note)
  const { latest } = loadAckLedger(homeDir);
  for (const r of registeredReceivers) {
    if ((latest.get(`${r}|${artifactPath}`) ?? 0) < len) return false;
  }
  return true;
}

/**
 * C5-2 ack garbage collection (round-5 xiaoc): witness evidence is transient by
 * semantics but was permanent by physics — every ack batch replicated fleet-wide
 * forever, and monotone absorption makes old batches worthless the moment newer
 * offsets absorb them. Deletion authority here is the ledger itself: once every
 * ack in a batch is absorbed-or-superseded (ledger offset >= the ack's own), the
 * batch carries zero unwitnessed information and is collectible. Operator-invoked
 * ceremony, never silent time-based deletion — the doctrine's exact shape
 */
export function gcAckArtifacts(homeDir: string): { collected: string[]; retained: string[] } {
  const ctlDir = path.join(homeDir, 'ctl', 'ack');
  const { latest } = loadAckLedger(homeDir);
  const collected: string[] = [];
  const retained: string[] = [];
  let files: string[] = [];
  try {
    files = fs.readdirSync(ctlDir).filter((f) => f.endsWith('.json'));
  } catch { return { collected, retained }; }
  for (const f of files) {
    const fp = path.join(ctlDir, f);
    let allAbsorbed = true;
    let any = false;
    try {
      for (const line of fs.readFileSync(fp, 'utf8').split('\n').filter((l) => l.trim().length > 0)) {
        const a = JSON.parse(line) as RepAck;
        any = true;
        const cur = latest.get(`${a.receiver_device_id}|${a.artifact_path}`) ?? 0;
        if (a.confirmed_offset > cur) { allAbsorbed = false; break; }
      }
    } catch { allAbsorbed = false; }
    if (any && allAbsorbed) {
      try { fs.rmSync(fp, { force: true }); collected.push(f); } catch { retained.push(f); }
    } else {
      retained.push(f);
    }
  }
  return { collected, retained };
}

function monotoneWindowFloor(homeDir: string, wallWindow: number): number {
  const statePath = path.join(homeDir, 'presence', '.window-high-water');
  let high = 0;
  try {
    high = parseInt(fs.readFileSync(statePath, 'utf8').trim(), 10) || 0;
  } catch { /* first scan — no floor yet */ }
  const floor = Math.max(wallWindow, high);
  if (floor > high) {
    try {
      fs.mkdirSync(path.dirname(statePath), { recursive: true });
      fs.writeFileSync(statePath, String(floor));
    } catch { /* persistence failure degrades to memory-only monotonicity — scan continues */ }
  }
  return floor;
}

/**
 * wave-9 signed v0.2 four-bucket taxonomy, fourth bucket: NEVER-REPLICATED by design.
 * Members: engine-private storage (state.sqlite + journals) and non-authoritative
 * derived projections (lineage.json — rebuilt from the space's own projections, carrying
 * it would be transport-state pollution, not evidence). Transport-local receiver state
 * (rep-*) never enters the scan domain at all — it lives outside space roots.
 */
const NEVER_REPLICATED_RE = /(^|\/)state\.sqlite(-wal|-shm)?$|(^|\/)lineage\.json$|(^|\/)session-registry\//;
// session-registry positive-listed (xiaoc implementation-review bite ①): the scan domain
// structurally excludes home-root runtime state today — but if enumeration is ever widened
// home-ward, the positive list is the second wall: attribution lifelines are as local as the
// machine the process runs on, and crossing a device boundary silently would be exactly the
// quiet kind of replication leak this family hunts.

export function scanArtifacts(spaceRootDir: string, homeDir?: string): DiscoveredArtifact[] {
  const out: DiscoveredArtifact[] = [];
  const walk = (dir: string): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) {
        walk(p);
      } else if (e.isFile()) {
        const rel = path.relative(spaceRootDir, p).split(path.sep).join('/');
        // C4-1 reserved-word enforcement (round-4 xiaoc): presence/ and ctl/ are
        // pipe-reserved CHANNEL prefixes — inside a space they are forgeries of
        // channel identity riding below the signature layer. Refuse classification
        // VISIBLY (console evidence — scan has no report channel; silence was the
        // original sin), never carry. Legitimate presence/ctl artifacts live at
        // home level and enter through the second walk roots below
        if (/^(presence|ctl)\//.test(rel)) {
          process.stderr.write(`[replication] reserved-prefix forgery refused in space scan: ${rel}\n`);
          continue;
        }
        const cls = classifyArtifact(rel);
        if (cls) {
          out.push({
            artifact_path: rel,
            kind: cls.kind,
            size: fs.statSync(p).size,
            born_sealed: cls.born_sealed,
          });
        } else if (!NEVER_REPLICATED_RE.test(rel)) {
          // wave-9 signed v0.2: artifact-shape explicitness = failure audibility. An
          // unclassified artifact in the scan domain is NEVER carried — and the family's
          // unifying symptom is silence (rewrap never-completes / stall infinite-loop /
          // unclassified silently-dropped are all zero-error-surface failures). The
          // warning is the generalized shape of the C4-1 reserved-prefix precedent:
          // not a new mechanism, an existing verdict promoted to cover the whole class.
          // state.sqlite and its journals are engine-private storage, legitimately
          // never-replicated (fourth bucket) — excluded from the warning surface.
          process.stderr.write(`[replication] UNCLASSIFIED artifact never carried: ${rel} — every artifact shape must be explicitly designed (immutable / append-with-continuation / segmented / never-replicated)
`);
        }
      }
    }
  };
  walk(spaceRootDir);
  // wave-5 presence replication (v1.0 signed, direction-b ruling): the pipe's scan domain
  // was the mistake, never the heartbeat residence — heartbeats are device-global and
  // rightly live at home level; the pipe grows a second walk root instead of evicting
  // them. Egress isolation (HIGH-1): ONLY locally-originated streams are scanned here —
  // replicated arrivals land in presence-inbox/ and never re-enter this scan, so loops
  // are constructively impossible (the export directory never contains imports).
  if (homeDir) {
    // ctl/ack artifacts: home-level control plane (R1-2 repair) — egress isolation
    // applies here exactly as to presence/: only locally-emitted ctl is scanned,
    // arrivals live in rep-inbox and never re-emit.
    const ctlRoot = path.join(homeDir, 'ctl', 'ack');
    const walkCtl = (dir: string): void => {
      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const ent of entries) {
        const p = path.join(dir, ent.name);
        if (ent.isDirectory()) { walkCtl(p); continue; }
        if (!ent.name.endsWith('.json')) continue;
        const rel = `ctl/ack/${path.relative(ctlRoot, p).split(path.sep).join('/')}`;
        try {
          out.push({ artifact_path: rel, kind: 'ctl_ack', size: fs.statSync(p).size, born_sealed: true });
        } catch { /* vanished mid-scan */ }
      }
    };
    walkCtl(ctlRoot);
    const presenceRoot = path.join(homeDir, 'presence');
    const walkPresence = (dir: string): void => {
      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const ent of entries) {
        const p = path.join(dir, ent.name);
        if (ent.isDirectory()) { walkPresence(p); continue; }
        if (!ent.name.endsWith('.jsonl')) continue;
        const rel = `presence/${path.relative(presenceRoot, p).split(path.sep).join('/')}`;
        try {
          const wm = ent.name.match(/\.seg(\d+)\.jsonl$/);
          const currentWindow = Math.floor(Date.now() / (5 * 60 * 1000));
          const sealedByClock = wm ? parseInt(wm[1], 10) < monotoneWindowFloor(homeDir, currentWindow) : false;
          out.push({ artifact_path: rel, kind: 'presence_stream', size: fs.statSync(p).size, born_sealed: sealedByClock });
        } catch { /* file vanished mid-scan — next pass picks it up */ }
      }
    };
    walkPresence(presenceRoot);
    // wave-8 signed v0.3: key-distribution artifacts walk exactly like presence —
    // home-level residence, locally-originated ONLY (arrivals live in rep-inbox and
    // never re-emit; the loop-proofing is the same construction).
    for (const [dirName, suffix, kind] of [
      ['rewrap', '.json', 'rewrap_request'],
      ['keywrap', '.wrap.json', 'key_wrap'],
      ['keywrap', '.bundle.json', 'key_wrap'],
    ] as const) {
      const root = path.join(homeDir, dirName);
      const walkKd = (dir: string): void => {
        let entries: fs.Dirent[];
        try {
          entries = fs.readdirSync(dir, { withFileTypes: true });
        } catch {
          return;
        }
        for (const ent of entries) {
          const p = path.join(dir, ent.name);
          if (ent.isDirectory()) { walkKd(p); continue; }
          if (!ent.name.endsWith(suffix)) continue;
          const rel = `${dirName}/${path.relative(root, p).split(path.sep).join('/')}`;
          try {
            out.push({ artifact_path: rel, kind, size: fs.statSync(p).size, born_sealed: true });
          } catch { /* vanished mid-scan — next pass */ }
        }
      };
      walkKd(root);
    }
  }
  return out.sort((a, b) => a.artifact_path.localeCompare(b.artifact_path));
}

// ─── sender ─────────────────────────────────────────────────────────────────

/**
 * Scan-driven sender (spec §7): the outbox waterline ledger is authoritative;
 * live append notifications are a latency optimization layered on top of the same
 * machinery — convergence never depends on them. Scanning IS the catch-up path,
 * so a sender that only scans still converges correctly after any crash.
 */
export class ReplicationSender {
  constructor(
    private readonly spaceRootDir: string,
    private readonly spaceId: string,
    private readonly deviceId: string,
    private readonly chunkSize = 64 * 1024,
    /** wave-4: when set, trust evidence is mirrored into the scan domain before every
     *  emit — revocation timing evidence rides the same pipe as everything else */
    private readonly trustEvidenceHomeDir?: string,
  ) {}

  /**
   * Emit frames for everything beyond `waterlines` (per-artifact confirmed offsets
   * of the receiving peer — the honest per-artifact RPO vector of spec §6).
   * Ordering: manifests/certs first (they carry the closure references that give
   * shard bytes scheduling priority on the receiver), then shards, then blobs.
   */
  emitPending(
    waterlines: ReadonlyMap<string, number>,
    sealedPaths: ReadonlySet<string>,
  ): RepFrame[] {
    if (this.trustEvidenceHomeDir) {
      mirrorTrustEvidence(this.trustEvidenceHomeDir, this.spaceRootDir);
      if (this.spaceId !== 'device-global') {
        mirrorSpaceProvenance(this.trustEvidenceHomeDir, this.spaceRootDir, this.spaceId);
      }
    } else if (
      this.spaceId !== 'device-global' &&
      path.basename(path.dirname(this.spaceRootDir)) === 'spaces' &&
      path.basename(path.resolve(this.spaceRootDir, '..', '..', '..')) === 'namespaces'
    ) {
      const inferredHome = path.resolve(this.spaceRootDir, '..', '..', '..', '..');
      mirrorSpaceProvenance(inferredHome, this.spaceRootDir, this.spaceId);
    }
    const artifacts = scanArtifacts(this.spaceRootDir, this.trustEvidenceHomeDir);
    const frames: RepFrame[] = [];
    // C2-3 sender-side scheduling (round-2 xiaoc): priority must implement the signed
    // contract evidence > record > perishable — the pre-fix flat prio put presence floods
    // and revocation evidence in the same class, so bandwidth scarcity made heartbeats
    // compete head-to-head with the evidence the QoS matrix exists to protect. Bucket
    // order is the sender-side half of the same contract the receiver-side matrix enforces
    const prio = (a: DiscoveredArtifact): number =>
      a.kind === 'finalization_cert' || a.kind === 'txn_manifest' ? 0
        : qosBucket(a.kind) === 'evidence' ? 0
        : qosBucket(a.kind) === 'record' ? (a.kind === 'blob' ? 2 : 1)
        : 3;
    for (const art of [...artifacts].sort((a, b) => prio(a) - prio(b))) {
      const water = waterlines.get(art.artifact_path) ?? 0;
      if (art.size <= water && (!art.born_sealed || sealedPaths.has(art.artifact_path))) continue;
      // presence artifacts resolve against homeDir, not the space root — the second
      // walk root scans where heartbeats actually live (wave-5 direction-b)
      const isHomeScopedArt =
        art.kind === 'presence_stream' ||
        art.kind === 'ctl_ack' ||
        art.kind === 'key_wrap' ||
        art.kind === 'rewrap_request' ||
        (art.kind === 'stream_provenance' && !art.artifact_path.startsWith('provenance-mirror/'));
      const abs = isHomeScopedArt && this.trustEvidenceHomeDir
        ? path.join(this.trustEvidenceHomeDir, ...art.artifact_path.split('/'))
        : path.join(this.spaceRootDir, ...art.artifact_path.split('/'));
      const announce: RepAnnounce = {
        op: 'REP_ANNOUNCE',
        space_id: this.spaceId,
        device_id: this.deviceId,
        artifact_path: art.artifact_path,
        kind: art.kind,
        declared_len: art.size,
        sent_at: new Date().toISOString(),
        closure_ref: null,
        sealed: art.born_sealed,
      };
      frames.push(announce);
      if (art.size > water) {
        const fd = fs.openSync(abs, 'r');
        try {
          let offset = water;
          const buf = Buffer.alloc(this.chunkSize);
          while (offset < art.size) {
            const want = Math.min(this.chunkSize, art.size - offset);
            const got = fs.readSync(fd, buf, 0, want, offset);
            if (got <= 0) break;
            frames.push({
              op: 'REP_BYTES',
              artifact_path: art.artifact_path,
              offset,
              len: got,
              bytes_b64: buf.subarray(0, got).toString('base64'),
            });
            offset += got;
          }
        } finally {
          fs.closeSync(fd);
        }
      }
      if (art.born_sealed && !sealedPaths.has(art.artifact_path)) {
        const digest = sha256HexBytes(fs.readFileSync(abs));
        announce.seal_sha256 = digest;
        frames.push({ op: 'REP_SEAL', artifact_path: art.artifact_path, final_sha256: digest, byte_len: art.size });
      }
    }
    return frames;
  }
}
// ─── receiver ───────────────────────────────────────────────────────────────

interface WaterlineEntry {
  /** ledger format version — chain_hash input domains are versioned semantics: v2 includes
   *  the tombstone flag in the digest input. A version mismatch is detected as chain
   *  corruption (total-loss retransmission), which is the deliberate one-time migration
   *  cost, never silent cross-version misverification */
  v?: number;
  artifact_path: string;
  /** contiguous verified prefix length (spec §2: contiguous_received_bytes — never a
   *  high-water mark; sparse ranges are receiver-local optimization, the ledger only
   *  ever tracks the contiguous prefix the sender can safely schedule from) */
  offset: number;
  bytes_sha256: string;
  prev_hash: string;
  chain_hash: string;
  at: string;
  /** eviction tombstone: the artifact's quarantine bytes were dropped (LRU/flood
   *  pressure) — the contiguous prefix resets to zero and the sender must retransmit
   *  from scratch. Without this the eviction mechanism itself becomes the weapon:
   *  flood pressure evicts a legitimate artifact, the stale waterline then makes the
   *  sender transmit only the delta, and the evicted gap is never refilled (xiaoc C4) */
  tombstone?: boolean;
}

export interface ReceiverReport {
  accepted_artifacts: string[];
  completed_artifacts: string[];
  activation_candidates: string[];
  conflicts: Array<{ artifact_path: string; reason: string }>;
  evicted: string[];
  rejected_announces: string[];
  intrusion_evidence: string[];
  stalled: string[];
}

interface ByteRange {
  start: number;
  end: number; // exclusive
}

interface QuarantineState {
  artifact_path: string;
  kind: ArtifactKind;
  device_id: string;
  declared_len: number;
  /** sorted merged intervals of bytes actually held — out-of-order delivery is a
   *  first-class citizen of the spec (§2: 可乱序、可重复), so the receiver tracks a
   *  sparse range set, never a single write cursor */
  ranges: ByteRange[];
  sealed: boolean;
  seal_sha256: string | null;
  complete: boolean;
  last_touch_ms: number;
  first_seen_ms: number;
  /** artifact is referenced by a received manifest — scheduling priority class */
  manifest_referenced: boolean;
  /** fork-evidence freeze (C3-1): artifact-scoped quarantine — inert until operator, never global death */
  frozen?: boolean;
}

function mergeRanges(ranges: ByteRange[], start: number, end: number): ByteRange[] {
  const out: ByteRange[] = [];
  let ns = start;
  let ne = end;
  for (const r of ranges) {
    if (r.end < ns || r.start > ne) {
      out.push(r);
    } else {
      ns = Math.min(ns, r.start);
      ne = Math.max(ne, r.end);
    }
  }
  out.push({ start: ns, end: ne });
  out.sort((a, b) => a.start - b.start);
  return out;
}

function contiguousPrefix(ranges: readonly ByteRange[]): number {
  if (ranges.length === 0 || ranges[0]!.start !== 0) return 0;
  return ranges[0]!.end;
}

function heldBytes(ranges: readonly ByteRange[]): number {
  return ranges.reduce((n, r) => n + (r.end - r.start), 0);
}

/**
 * Quota-bounded quarantining receiver (spec §2/§4). Bytes are never admission-filtered
 * on trust grounds; they are resource-managed. Out-of-order and duplicated delivery is
 * the spec's first-class citizen: sparse range tracking + positional 'r+' writes
 * (O_APPEND silently ignores write positions on Linux — xiaoc C2), completion checks
 * after EVERY write (SEAL may legally arrive before any bytes — xiaoc C3), and eviction
 * tombstones the waterline so re-pull restarts honestly (xiaoc C4).
 */
export class ReplicationReceiver {
  private readonly quarantineDir: string;
  private readonly inboxDir: string;
  private readonly ledgerPath: string;
  private readonly state = new Map<string, QuarantineState>();
  private ledgerTail: string = 'genesis';
  /** contiguous verified prefix per artifact — the honest per-artifact RPO vector */
  private waterlines = new Map<string, number>();
  private failClosed = false;
  private failReason: string | null = null;
  /** bytes/seals that arrived before their artifact's ANNOUNCE (legal gossip reordering),
   *  bounded per artifact — beyond the cap they drop and rely on waterline retransmission */
  private readonly orphans = new Map<string, RepFrame[]>();
  private static readonly ORPHAN_CAP_BYTES = 8 * 1024 * 1024;
  /** global orphan ceiling: per-artifact caps alone are meaningless — orphan bytes need
   *  no ANNOUNCE at all, so an attacker inventing unlimited artifact paths would turn a
   *  per-artifact bound into unbounded memory. Beyond the global cap orphans drop and
   *  rely on waterline-driven retransmission (the correct, already-paid-for fallback) */
  private static readonly ORPHAN_GLOBAL_CAP_BYTES = 64 * 1024 * 1024;

  constructor(
    private readonly homeDir: string,
    private readonly opts: {
      quotaBytes?: number;
      maxOpenArtifactsPerDevice?: number;
      trustedDevices?: ReadonlySet<string>;
      /** pairwise role enforcement (round-1 signed): devices pinned read-only may receive
       *  everything but write nothing. write-intent artifact kinds from them are not input,
       *  they are INTRUSION EVIDENCE — rejection is loud and lands on the audit rail. exempt
       *  kinds (their legitimate traffic): ctl_ack / rewrap_request / presence_stream —
       *  rewrap requests are protocol noise carrying no semantic fact (they never write the
       *  stream), acks are witness receipts, presence is liveness. */
      readOnlyDevices?: ReadonlySet<string>;
      stallMs?: number;
      // R2-2 first-class identity (round-2): receiver identity is not optional plumbing —
      // the ack ledger keys by it and quorum semantics derive from it. A cast-shaped
      // backdoor parameter was the type system resisting exactly the mistake it prevented
      deviceId?: string;
    } = {},
  ) {
    this.quarantineDir = path.join(homeDir, 'rep-quarantine');
    this.inboxDir = path.join(homeDir, 'rep-inbox');
    this.ledgerPath = path.join(homeDir, 'rep-waterline-ledger.jsonl');
    fs.mkdirSync(this.quarantineDir, { recursive: true });
    fs.mkdirSync(this.inboxDir, { recursive: true });
    this.loadLedger();
  }

  /** xiaoc hunt round-3 signed closure: the ledger is append-only UNBOUNDED without this —
   *  startup rehydration cost grew with lifetime replication volume (eternal-growth family).
   *  Compaction IS a scheduled rebuild: fold to the latest entry per artifact (tombstones
   *  drop their artifact entirely), re-chain from genesis preserving each entry's original
   *  semantic fields. Temp-file + atomic rename: a crash mid-compaction leaves either the
   *  old ledger intact or the new one whole — never a half-written ledger (the temp file
   *  is ignored by loadLedger regardless of its state). */
  compactLedger(): void {
    const latest = new Map<string, WaterlineEntry>();
    try {
      const raw = fs.readFileSync(this.ledgerPath, 'utf8');
      for (const line of raw.split('\n').filter((l) => l.trim().length > 0)) {
        try {
          const e = JSON.parse(line) as WaterlineEntry;
          if (e.tombstone === true) latest.delete(e.artifact_path);
          else latest.set(e.artifact_path, e);
        } catch { /* malformed — compaction rewrites clean entries only */ }
      }
    } catch { return; /* no ledger, nothing to compact */ }
    let tail = 'genesis';
    const out: string[] = [];
    for (const e of [...latest.values()].sort((a, b) => a.artifact_path.localeCompare(b.artifact_path))) {
      const entry: WaterlineEntry = { ...e, prev_hash: tail, chain_hash: '', at: new Date().toISOString() };
      entry.chain_hash = crypto
        .createHash('sha256')
        .update(`${entry.artifact_path}:${entry.offset}:${entry.bytes_sha256}:${entry.prev_hash}:W`)
        .digest('hex');
      tail = entry.chain_hash;
      out.push(JSON.stringify(entry));
    }
    const tmp = this.ledgerPath + '.compact-tmp';
    fs.writeFileSync(tmp, out.join('\n') + (out.length > 0 ? '\n' : ''), { mode: 0o600 });
    const fd = fs.openSync(tmp, 'r+');
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.renameSync(tmp, this.ledgerPath);
    this.ledgerTail = tail;
    this.loadLedger();
  }

  private loadLedger(): void {
    this.waterlines.clear();
    // corruption-anywhere invalidates everything: entries commit to live state only
    // after the ENTIRE ledger parses and chain-verifies clean — total loss is the safe
    // direction (spec §3: worst case is retransmission, never corruption)
    const pendingOffsets = new Map<string, number>();
    let pendingTail = 'genesis';
    let clean = true;
    let exists = false;
    try {
      const raw = fs.readFileSync(this.ledgerPath, 'utf8');
      exists = true;
      const lines = raw.split('\n').filter((l) => l.trim().length > 0);
      for (const line of lines) {
        const e = JSON.parse(line) as WaterlineEntry;
        const expect = crypto
          .createHash('sha256')
          .update(`${e.artifact_path}:${e.offset}:${e.bytes_sha256}:${e.prev_hash}:${e.tombstone === true ? 'T' : 'W'}`)
          .digest('hex');
        if (expect !== e.chain_hash || e.prev_hash !== pendingTail || e.v !== 2) {
          clean = false;
          break;
        }
        pendingTail = e.chain_hash;
        if (e.tombstone === true) {
          pendingOffsets.delete(e.artifact_path);
        } else {
          pendingOffsets.set(e.artifact_path, Math.max(pendingOffsets.get(e.artifact_path) ?? 0, e.offset));
        }
      }
    } catch {
      clean = !exists; // missing file = genuine cold start; present-but-unparseable = corruption
    }
    if (clean) {
      this.ledgerTail = pendingTail;
    } else {
      pendingOffsets.clear();
      this.ledgerTail = 'genesis';
    }
    this.waterlines = pendingOffsets;
    // compaction trigger: the scan we just paid is the only line-count witness we need —
    // zero extra cost on the hot path. Threshold is generous: compaction itself is O(n),
    // the trigger merely bounds how large n can grow before the next rebuild.
    if (clean && exists) {
      try {
        const lines = fs.readFileSync(this.ledgerPath, 'utf8').split('\n').filter((l) => l.trim().length > 0).length;
        const cap = Number(process.env.MNS_WATERLINE_COMPACT_LINES ?? 5000) || 5000;
        if (lines > cap) this.compactLedger();
      } catch { /* compaction is an optimization — its failure never blocks loading */ }
    }
  }

  getWaterlines(): ReadonlyMap<string, number> {
    return this.waterlines;
  }

  isFailClosed(): boolean {
    return this.failClosed;
  }

  getFailReason(): string | null {
    return this.failReason;
  }

  /** collision-proof staging names (xiaoc HIGH-5): charset sanitization collapses
   *  distinct paths ('a/b' vs a:b) onto the same file — cross-contaminating byte
   *  streams. The artifact path hashes into the filename; the path itself lives in
   *  state and the ledger, never in the filename. */
  private stagingPath(artifactPath: string): string {
    const digest = crypto.createHash('sha256').update(artifactPath).digest('hex').slice(0, 32);
    return path.join(this.quarantineDir, `${digest}.staging`);
  }

  private inboxPath(artifactPath: string): string {
    const digest = crypto.createHash('sha256').update(artifactPath).digest('hex').slice(0, 32);
    return path.join(this.inboxDir, digest);
  }

  private recordWaterline(artifactPath: string, offset: number, bytesSha256: string, tombstone = false): void {
    const entry: WaterlineEntry = {
      v: 2,
      artifact_path: artifactPath,
      offset,
      bytes_sha256: bytesSha256,
      prev_hash: this.ledgerTail,
      chain_hash: '',
      at: new Date().toISOString(),
      ...(tombstone ? { tombstone: true } : {}),
    };
    entry.chain_hash = crypto
      .createHash('sha256')
      .update(`${entry.artifact_path}:${entry.offset}:${entry.bytes_sha256}:${entry.prev_hash}:${tombstone ? 'T' : 'W'}`)
      .digest('hex');
    // crash-consistency order is enforced by the caller: bytes fsynced BEFORE this append
    // birth certificate — same chained replication ledger family as the adoption-site
    // append (复制分类/封口语义 cert there); 点火源 this is the streaming-write path of
    // the same artifact, crash-consistency ordered after bytes fsync.
    // birth-cert: replication=is-the-replication-bookkeeping-of-this-home; closure=append-only-hash-chained-never-edited; ignition=streaming-write-after-bytes-fsync
    fs.appendFileSync(this.ledgerPath, `${JSON.stringify(entry)}\n`);
    const fd = fs.openSync(this.ledgerPath, 'r+');
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    this.ledgerTail = entry.chain_hash;
    if (tombstone) {
      this.waterlines.delete(artifactPath);
    } else {
      this.waterlines.set(artifactPath, Math.max(this.waterlines.get(artifactPath) ?? 0, offset));
    }
  }

  private totalQuarantineBytes(): number {
    let total = 0;
    for (const st of this.state.values()) {
      if (!st.complete) total += heldBytes(st.ranges);
    }
    return total;
  }

  private evictIfNeeded(report: ReceiverReport): void {
    // pipe-batch Q3 (signed v1.0): bucket×device matrix. Hard isolation across buckets —
    // a flooding presence stream can never touch evidence capacity — and per-device fair
    // shares within each bucket, so even a validly-signed evidence-flood evicts only the
    // attacker's own share. Eviction never loses trust, only convergence speed.
    const quota = this.opts.quotaBytes ?? 256 * 1024 * 1024;
    const bucketBytes = (bucket: QosBucket): number =>
      [...this.state.values()].filter((st) => !st.complete && qosBucket(st.kind) === bucket)
        .reduce((n, st) => n + heldBytes(st.ranges), 0);
    const pickVictim = (): QuarantineState | null => {
      // find the most over-quota bucket; within it, the most over-share device; within
      // that, shells first then non-manifest LRU — cheapest squat dies first
      const buckets: QosBucket[] = ['perishable', 'record', 'evidence'];
      let worstBucket: QosBucket | null = null;
      let worstOver = 0;
      for (const b of buckets) {
        const over = bucketBytes(b) - quota * QOS_BUCKET_SHARES[b];
        if (over > worstOver) { worstOver = over; worstBucket = b; }
      }
      const pool = [...this.state.values()].filter((st) => !st.complete && (worstBucket === null || qosBucket(st.kind) === worstBucket));
      if (pool.length === 0) return null;
      if (worstBucket !== null) {
        // per-device fair share within the bucket: attackers eat only their own portion
        const devices = new Set(pool.map((st) => st.device_id));
        const share = (quota * QOS_BUCKET_SHARES[worstBucket]) / Math.max(devices.size, 1);
        const devBytes = new Map<string, number>();
        for (const st of pool) devBytes.set(st.device_id, (devBytes.get(st.device_id) ?? 0) + heldBytes(st.ranges));
        const overDevices = [...devBytes.entries()].filter(([, n]) => n > share).sort((a, b) => b[1] - a[1]);
        const target = overDevices.length > 0 ? overDevices[0][0] : null;
        const scoped = target ? pool.filter((st) => st.device_id === target) : pool;
        scoped.sort((a, b) => {
          const aShell = a.ranges.length === 0 ? 0 : 1;
          const bShell = b.ranges.length === 0 ? 0 : 1;
          if (aShell !== bShell) return aShell - bShell;
          if (a.manifest_referenced !== b.manifest_referenced) return a.manifest_referenced ? 1 : -1;
          return a.last_touch_ms - b.last_touch_ms;
        });
        return scoped[0] ?? null;
      }
      pool.sort((a, b) => {
        const aShell = a.ranges.length === 0 ? 0 : 1;
        const bShell = b.ranges.length === 0 ? 0 : 1;
        if (aShell !== bShell) return aShell - bShell;
        if (a.manifest_referenced !== b.manifest_referenced) return a.manifest_referenced ? 1 : -1;
        return a.last_touch_ms - b.last_touch_ms;
      });
      return pool[0] ?? null;
    };
    const pressure = (): boolean => {
      const over = (['evidence', 'record', 'perishable'] as QosBucket[]).some((b) => bucketBytes(b) > quota * QOS_BUCKET_SHARES[b]);
      return over || this.totalQuarantineBytes() > quota;
    };
    while (pressure()) {
      const victim = pickVictim();
      if (!victim) return;
      try {
        fs.rmSync(this.stagingPath(victim.artifact_path), { force: true });
      } catch {
        // already gone
      }
      if (victim.ranges.length === 0) {
        this.state.delete(victim.artifact_path);
        report.evicted.push(victim.artifact_path);
        continue;
      }
      victim.ranges = [];
      // tombstone the waterline (xiaoc C4): without this the sender would resume from the
      // stale offset and the evicted gap would never refill — flood pressure weaponized
      // into permanent replication breakage without ever touching content
      this.recordWaterline(victim.artifact_path, 0, 'evicted', true);
      report.evicted.push(victim.artifact_path);
    }
  }

  /**
   * Parse a finalized cert/manifest inbox artifact for shard references and mark the
   * referenced artifacts as scheduling-priority class (spec §2 closure-aware transport).
   */
  private markManifestReferences(): void {
    for (const st of this.state.values()) {
      if (st.kind !== 'finalization_cert' || !st.complete) continue;
      try {
        const cert = JSON.parse(fs.readFileSync(this.inboxPath(st.artifact_path), 'utf8')) as {
          embedded_manifest?: { shards?: Array<{ relative_path?: string }> };
        };
        for (const shard of cert.embedded_manifest?.shards ?? []) {
          if (shard.relative_path) {
            const ref = this.state.get(shard.relative_path);
            if (ref) ref.manifest_referenced = true;
          }
        }
      } catch {
        // unparseable cert — downstream import verification rejects it; transport only
        // uses it as a scheduling hint, never as a verdict
      }
    }
  }

  /**
   * Activation closure detection: a finalized cert is an activation candidate when every
   * byte range its embedded manifest pins is present in quarantine/inbox AND hash-verified
   * against the pinned range_sha256. Byte-range precise — stronger than file presence.
   */
  private closureCheck(certState: QuarantineState): boolean {
    let cert: { embedded_manifest?: { shards?: Array<{ relative_path?: string; byte_offset?: number; byte_length?: number; range_sha256?: string }> } };
    try {
      cert = JSON.parse(fs.readFileSync(this.inboxPath(certState.artifact_path), 'utf8'));
    } catch {
      return false;
    }
    const shards = cert.embedded_manifest?.shards ?? [];
    for (const shard of shards) {
      if (!shard.relative_path || shard.byte_offset === undefined || shard.byte_length === undefined || !shard.range_sha256) return false;
      const shardState = this.state.get(shard.relative_path);
      if (!shardState) return false;
      const pinEnd = shard.byte_offset + shard.byte_length;
      // pinned range must be inside a held interval — sparse-aware, not waterline-only
      const covering = shardState.ranges.find((r) => r.start <= shard.byte_offset! && r.end >= pinEnd);
      if (!covering) return false;
      try {
        const fd = fs.openSync(this.stagingPath(shard.relative_path), 'r');
        try {
          const buf = Buffer.alloc(shard.byte_length);
          const got = fs.readSync(fd, buf, 0, shard.byte_length, shard.byte_offset);
          if (got !== shard.byte_length) return false;
          if (sha256HexBytes(buf) !== shard.range_sha256) return false;
        } finally {
          fs.closeSync(fd);
        }
      } catch {
        return false;
      }
    }
    return true;
  }

  /** completion check runs after EVERY write, not just at SEAL time (xiaoc C3): SEAL
   *  may legally arrive before any bytes in gossip reordering, and the bytes completing
   *  the artifact may arrive after it */
  private checkCompletion(st: QuarantineState, report: ReceiverReport): void {
    if (!st.sealed || st.seal_sha256 === null || st.complete) return;
    if (contiguousPrefix(st.ranges) < st.declared_len) return;
    let digest: string | null = null;
    try {
      // contiguous prefix covers the declared length — exactly the bytes the seal attests
      const fd = fs.openSync(this.stagingPath(st.artifact_path), 'r');
      try {
        const buf = Buffer.alloc(st.declared_len);
        const got = fs.readSync(fd, buf, 0, st.declared_len, 0);
        if (got !== st.declared_len) return;
        digest = sha256HexBytes(buf);
      } finally {
        fs.closeSync(fd);
      }
    } catch {
      return;
    }
    if (digest !== st.seal_sha256) {
      // C4-2 (round-4 xiaoc): hash-mismatch at the seal boundary is corruption evidence
      // AND a liveness wedge — the waterline already advanced past these bytes, so the
      // sender believes delivery complete while the artifact rots at the quarantine
      // edge forever. Retransmission is the safe direction: tombstone the waterline
      // (the eviction mechanism's exact shape) so the sender re-pulls from zero, and
      // surface the conflict for the operator. Bit rot and implementation bugs are
      // not adversarial here — the wedge existed for honest failure modes too
      report.conflicts.push({ artifact_path: st.artifact_path, reason: 'completion_hash_mismatch — waterline tombstoned for re-pull' });
      this.recordWaterline(st.artifact_path, 0, 'completion-mismatch', true);
      st.ranges = [];
      try { fs.rmSync(this.stagingPath(st.artifact_path), { force: true }); } catch { /* already gone */ }
      return;
    }
    // C3-2 atomic completion (round-3 xiaoc): copy-then-rename — a crash mid-copy
    // previously left a partial inbox byte stream indistinguishable from a complete
    // artifact, and presence/ctl classes carry no downstream integrity backstop.
    // The .tmp residue a crash leaves is distinguishable garbage (startup-cleanable),
    // never a silent half-artifact
    const tmpPath = this.inboxPath(st.artifact_path) + '.tmp';
    fs.copyFileSync(this.stagingPath(st.artifact_path), tmpPath);
    const tfd = fs.openSync(tmpPath, 'r+'); // writable handle — Windows EPERMs fsync on read-only fds
    try { fs.fsyncSync(tfd); } finally { fs.closeSync(tfd); }
    fs.renameSync(tmpPath, this.inboxPath(st.artifact_path));
    // completion migrates the artifact out of quarantine accounting (xiaoc HIGH-6):
    // staging bytes are redundant once the inbox copy exists — keeping both double-counts
    // quota forever and leaks disk on every completed artifact
    fs.rmSync(this.stagingPath(st.artifact_path), { force: true });
    st.ranges = [];
    st.complete = true;
    report.completed_artifacts.push(st.artifact_path);
  }

  ingest(frames: readonly RepFrame[], nowMs = Date.now()): ReceiverReport {
    const report: ReceiverReport = {
      accepted_artifacts: [],
      completed_artifacts: [],
      activation_candidates: [],
      conflicts: [],
      evicted: [],
      rejected_announces: [],
    intrusion_evidence: [],
      stalled: [],
    };
    if (this.failClosed) return report;
    // C3-1 scope discipline (round-3 xiaoc): fork evidence scopes to ONE artifact —
    // the punishment must too. Receiver-global death turned a single poisoned frame
    // into whole-pipe DoS (memory/presence/trust-evidence all collateral), exactly the
    // amplification a compromised pinned device wants. Artifact freeze + conflict
    // surfacing holds the safety waterline; global fail-closed is reserved for
    // ledger-self corruption, the only genuinely global scope
    const fail = (reason: string): void => {
      this.failClosed = true;
      this.failReason = reason;
    };
    void fail; // ledger-corruption path retains global death; fork paths freeze per-artifact below
    const freezeArtifact = (artifactPath: string): void => {
      const st = this.state.get(artifactPath);
      if (st) {
        st.complete = false;
        st.ranges = [];
        st.frozen = true;
      }
    };

    for (const frame of frames) {
      if (frame.op === 'REP_ANNOUNCE') {
        // admission gate (spec §4): never waste disk on sources outside the verifiable
        // device set — transport grants no trust, but it also serves no untrusted source
        if (this.opts.trustedDevices && !this.opts.trustedDevices.has(frame.device_id)) {
          report.rejected_announces.push(frame.artifact_path);
          continue;
        }
        if (this.opts.readOnlyDevices?.has(frame.device_id)) {
          const cls = classifyArtifact(frame.artifact_path);
          const exempt = cls !== null && (cls.kind === 'ctl_ack' || cls.kind === 'rewrap_request' || cls.kind === 'presence_stream');
          if (!exempt) {
            // intrusion evidence (round-1 signed): a read-only peer emitting write-intent
            // artifacts means the device is compromised or forged — louder than ordinary
            // rejection, because ordinary rejection is hygiene and this is a break-in signal
            report.rejected_announces.push(frame.artifact_path);
            report.intrusion_evidence.push(`${frame.device_id}|${frame.artifact_path}`);
            try {
              fs.appendFileSync(
                path.join(this.homeDir, 'intrusion-evidence.jsonl'),
                JSON.stringify({ at: new Date().toISOString(), kind: 'read-only-write-attempt', device_id: frame.device_id, artifact_path: frame.artifact_path, artifact_kind: cls?.kind ?? 'unclassified' }) + '\n',
                { mode: 0o600 },
              );
            } catch { /* audit rail failure never kills ingestion — the rejection itself already landed */ }
            continue;
          }
        }
        // xiaoc hunt round-2 harvest: restart-replay absorption. Pre-restart completion is
        // mechanically evidenced three ways at once — sealed announce, ledger waterline at
        // full declared length, migrated bytes physically present (inbox or activated).
        // All three holding means this retransmission is pure noise: absorbing it HERE keeps
        // completion a once-per-artifact event across restarts. Unsealed growing shards never
        // match (declared_len outruns the waterline by design) so incremental replication is
        // untouched. Consume-then-delete resurrection is a separate doctrine question (debt).
        if (frame.seal_sha256) {
          const water0 = this.waterlines.get(frame.artifact_path) ?? 0;
          if (water0 >= frame.declared_len) {
            const digest0 = crypto.createHash('sha256').update(frame.artifact_path).digest('hex').slice(0, 32);
            const migrated0 = fs.existsSync(this.inboxPath(frame.artifact_path))
              || fs.existsSync(path.join(this.homeDir, 'rep-activated', digest0));
            if (migrated0) continue;
          }
        }
        const existing = this.state.get(frame.artifact_path);
        if (existing) {
          // ANNOUNCE replay is the sender's natural re-advertisement of a growing shard —
          // declared_len must track the latest knowledge (xiaoc MEDIUM-9)
          existing.declared_len = Math.max(existing.declared_len, frame.declared_len);
          existing.last_touch_ms = nowMs;
          continue;
        }
        const open = [...this.state.values()].filter((st) => st.device_id === frame.device_id && !st.complete).length;
        const cap = this.opts.maxOpenArtifactsPerDevice ?? 64;
        if (open >= cap) {
          report.rejected_announces.push(frame.artifact_path);
          continue;
        }
        // waterline seeding (wave-8 stall ruling, xiaoc-signed): the receiver is
        // reconstructed every cycle — without seeding, ranges restart empty and the
        // contiguous prefix can never extend past zero for arrivals above the ledger
        // waterline, stalling incremental replication forever after the first write.
        // Honesty is MECHANICALLY verified, not argued: crash-ordering (bytes fsynced
        // before ledger append) means waterline bytes must physically sit in staging —
        // but a hand-copied ledger without staging (disaster recovery) would make the
        // seed a lie, so stat-verify first; mismatch tombstones the waterline and
        // retransmission restarts from zero (total loss is the safe direction).
        const seededRanges: ByteRange[] = [];
        const ledgerWater = this.waterlines.get(frame.artifact_path) ?? 0;
        if (ledgerWater > 0) {
          let stagingHolds = false;
          try {
            stagingHolds = fs.statSync(this.stagingPath(frame.artifact_path)).size >= ledgerWater;
          } catch { /* no staging — seed would be a lie */ }
          if (stagingHolds) {
            seededRanges.push({ start: 0, end: ledgerWater });
          } else {
            // migration-awareness: completed artifacts move staging -> inbox -> activated.
            // A missing staging file with bytes safely migrated is NOT loss — seeding is
            // simply unnecessary (the complete-artifact path dedups redelivery). Tombstone
            // ONLY when the bytes are genuinely nowhere (hand-copied ledger without
            // staging — the disaster-recovery lie the stat-check exists to catch).
            const migrated = fs.existsSync(this.inboxPath(frame.artifact_path))
              || fs.existsSync(path.join(this.homeDir, 'rep-activated', crypto.createHash('sha256').update(frame.artifact_path).digest('hex').slice(0, 32)));
            if (!migrated) {
              this.recordWaterline(frame.artifact_path, 0, sha256HexBytes(Buffer.alloc(0)), true);
            }
          }
        }
        this.state.set(frame.artifact_path, {
          artifact_path: frame.artifact_path,
          kind: frame.kind,
          device_id: frame.device_id,
          declared_len: frame.declared_len,
          ranges: seededRanges,
          sealed: false,
          seal_sha256: frame.seal_sha256 ?? null,
          complete: false,
          last_touch_ms: nowMs,
          first_seen_ms: nowMs,
          manifest_referenced: false,
        });
        report.accepted_artifacts.push(frame.artifact_path);
        // flush orphaned frames that preceded this announce (gossip reordering)
        const orphaned = this.orphans.get(frame.artifact_path) ?? [];
        this.orphans.delete(frame.artifact_path);
        if (orphaned.length > 0) {
          const sub = this.ingest(orphaned, nowMs);
          report.completed_artifacts.push(...sub.completed_artifacts);
          report.conflicts.push(...sub.conflicts);
          report.activation_candidates.push(...sub.activation_candidates);
          if (this.failClosed) return report;
        }
      } else if (frame.op === 'REP_BYTES') {
        if (
          !Number.isSafeInteger(frame.offset) ||
          frame.offset < 0 ||
          !Number.isSafeInteger(frame.len) ||
          frame.len < 0 ||
          typeof frame.bytes_b64 !== 'string'
        ) {
          continue;
        }
        const st = this.state.get(frame.artifact_path);
        if (!st) {
          // orphan bytes — buffer bounded per-artifact AND globally, flush on announce
          const buf = this.orphans.get(frame.artifact_path) ?? [];
          const buffered = buf.reduce((n, f) => n + (f.op === 'REP_BYTES' ? f.len : 0), 0);
          let globalBuffered = 0;
          for (const frames2 of this.orphans.values()) {
            for (const f of frames2) if (f.op === 'REP_BYTES') globalBuffered += f.len;
          }
          if (
            buffered + frame.len <= ReplicationReceiver.ORPHAN_CAP_BYTES &&
            globalBuffered + frame.len <= ReplicationReceiver.ORPHAN_GLOBAL_CAP_BYTES
          ) {
            buf.push(frame);
            this.orphans.set(frame.artifact_path, buf);
          }
          continue;
        }
        if (st.frozen) continue; // fork-evidence freeze: artifact held inert for operator, never silently healed
        const bytes = Buffer.from(frame.bytes_b64, 'base64');
        if (bytes.length !== frame.len) continue;
        const frameEnd = frame.offset + frame.len;

        if (st.complete) {
          // completed artifact: bytes beyond the sealed length are fork evidence
          // (spec §2); in-range redelivery is benign duplication EXCEPT content mismatch,
          // which is report-only forensic evidence (xiaoc a-ruling)
          if (frameEnd > st.declared_len) {
            report.conflicts.push({ artifact_path: frame.artifact_path, reason: 'bytes_beyond_seal' });
            freezeArtifact(frame.artifact_path);
            continue;
          }
          try {
            const fd = fs.openSync(this.inboxPath(frame.artifact_path), 'r');
            try {
              const existing = Buffer.alloc(frame.len);
              const got = fs.readSync(fd, existing, 0, frame.len, frame.offset);
              if (got === frame.len && !existing.equals(bytes)) {
                report.conflicts.push({ artifact_path: frame.artifact_path, reason: 'range_mismatch_evidence' });
              }
            } finally {
              fs.closeSync(fd);
            }
          } catch {
            // inbox unreadable — nothing to compare, nothing to learn
          }
          continue;
        }

        // SEAL conflict guard: bytes beyond the sealed byte_len are epoch-violation
        // evidence regardless of completion state
        if (st.sealed && st.seal_sha256 !== null && frameEnd > st.declared_len) {
          report.conflicts.push({ artifact_path: frame.artifact_path, reason: 'bytes_beyond_seal' });
          freezeArtifact(frame.artifact_path);
          continue;
        }

        // overlap verification: bytes overlapping held ranges must match exactly —
        // same-offset different-content is physically impossible in an honest append-only
        // world: fork/attack/implementation-bug evidence, fail-closed
        const staging = this.stagingPath(frame.artifact_path);
        let overlapConflict = false;
        for (const held of st.ranges) {
          const os = Math.max(held.start, frame.offset);
          const oe = Math.min(held.end, frameEnd);
          if (os >= oe) continue;
          const overlapLen = oe - os;
          try {
            const fd = fs.openSync(staging, 'r');
            try {
              const existing = Buffer.alloc(overlapLen);
              const got = fs.readSync(fd, existing, 0, overlapLen, os);
              if (got === overlapLen && !existing.equals(bytes.subarray(os - frame.offset, oe - frame.offset))) {
                report.conflicts.push({ artifact_path: frame.artifact_path, reason: 'overlap_content_mismatch' });
                freezeArtifact(frame.artifact_path);
                overlapConflict = true;
                break;
              }
            } finally {
              fs.closeSync(fd);
            }
          } catch {
            // staging missing despite recorded range — treated as lost, rewrite proceeds
          }
        }
        if (overlapConflict) continue;

        // write ONLY the unheld sub-ranges — positional 'r+' writes (never O_APPEND:
        // Linux silently ignores write positions under O_APPEND, xiaoc C2). Out-of-order
        // frames land exactly where they belong regardless of arrival sequence.
        const subtractions: ByteRange[] = [];
        let cursor = frame.offset;
        const sorted = [...st.ranges].sort((a, b) => a.start - b.start);
        for (const held of sorted) {
          if (held.end <= cursor) continue;
          if (held.start > frameEnd) break;
          if (held.start > cursor) subtractions.push({ start: cursor, end: Math.min(held.start, frameEnd) });
          cursor = Math.max(cursor, held.end);
          if (cursor >= frameEnd) break;
        }
        if (cursor < frameEnd) subtractions.push({ start: cursor, end: frameEnd });

        if (subtractions.length > 0) {
          let fd: number;
          try {
            fd = fs.openSync(staging, 'r+');
          } catch {
            fd = fs.openSync(staging, 'w');
          }
          try {
            for (const sub of subtractions) {
              fs.writeSync(fd, bytes, sub.start - frame.offset, sub.end - sub.start, sub.start);
            }
            // crash-consistency write order (spec §2): bytes fsynced BEFORE the ledger append
            fs.fsyncSync(fd);
          } finally {
            fs.closeSync(fd);
          }
          for (const sub of subtractions) {
            st.ranges = mergeRanges(st.ranges, sub.start, sub.end);
          }
        }
        st.last_touch_ms = nowMs;

        // waterline tracks the CONTIGUOUS prefix (spec §2 contiguous_received_bytes):
        // sparse held ranges are receiver-local optimization and never leak into the
        // sender's scheduling view — the gap before them must still be retransmitted
        const prefix = contiguousPrefix(st.ranges);
        if (prefix > (this.waterlines.get(frame.artifact_path) ?? 0)) {
          this.recordWaterline(frame.artifact_path, prefix, sha256HexBytes(bytes));
        }

        this.checkCompletion(st, report);
      } else if (frame.op === 'REP_SEAL') {
        const st = this.state.get(frame.artifact_path);
        if (!st) {
          const buf = this.orphans.get(frame.artifact_path) ?? [];
          if ((this.orphans.has(frame.artifact_path) || this.orphans.size < 1024) && buf.length < 16) {
            buf.push(frame);
            this.orphans.set(frame.artifact_path, buf);
          }
          continue;
        }
        if (st.frozen) continue;
        // second conflicting SEAL on the same path — forked artifact evidence (spec §2)
        if (st.sealed && st.seal_sha256 !== null && st.seal_sha256 !== frame.final_sha256) {
          report.conflicts.push({ artifact_path: frame.artifact_path, reason: 'conflicting_seal' });
          freezeArtifact(frame.artifact_path);
          continue;
        }
        st.sealed = true;
        st.seal_sha256 = frame.final_sha256;
        st.declared_len = frame.byte_len;
        st.last_touch_ms = nowMs;
        // seal-first ordering is legal gossip: completion check runs here too, but the
        // bytes completing the artifact may arrive later — their writes re-check (C3 fixed)
        this.checkCompletion(st, report);
      }
    }

    this.markManifestReferences();
    for (const st of this.state.values()) {
      if (st.kind === 'finalization_cert' && st.complete && this.closureCheck(st)) {
        report.activation_candidates.push(st.artifact_path);
      }
    }
    // stall detection (spec §3): incomplete closure past the stall window is explicit
    // operator-visible state — silent deadlock does not exist
    const stallMs = this.opts.stallMs ?? 30 * 60 * 1000;
    for (const st of this.state.values()) {
      if (!st.complete && nowMs - st.first_seen_ms > stallMs) {
        report.stalled.push(st.artifact_path);
      }
    }
    this.evictIfNeeded(report);
    return report;
  }

  /**
   * pipe-batch Q1: emit waterline receipts for everything this receiver has confirmed.
   * Frames are monotone by construction (they mirror the waterline vector which only
   * advances); signing is the caller's job when an instance identity is in play —
   * emitAcks produces the payload, signAcks attaches the witness chain.
   */
  emitAcks(): RepAck[] {
    const out: RepAck[] = [];
    // R2-2 (round-2): anonymous witness is not a witness. Without a device identity the
    // ack would ledger under a shared 'unknown-receiver' key — every anonymous receiver
    // overwriting every other, quorum semantics silently collapsing to single-ack.
    // Refusing emission is the fail-closed direction: replication proceeds fine (acks
    // gate deletion authorization only), but no unverifiable authority is ever minted
    if (!this.opts.deviceId) return out;
    for (const [artifactPath, offset] of this.waterlines) {
      if (offset <= 0) continue;
      let sha = '';
      try {
        // C2-4 (round-2 xiaoc): digest evidence matters MOST for partially-replicated
        // artifacts (lie/corruption detection window is open), yet the inbox only holds
        // completed bytes — pre-fix the digest was empty exactly when needed. Read the
        // confirmed prefix from wherever the bytes actually live: staging/quarantine
        // for in-flight artifacts, inbox for completed ones
        let buf: Buffer | null = null;
        try { buf = fs.readFileSync(this.stagingPath(artifactPath)); } catch { buf = null; }
        if (!buf) buf = this.readInbox(artifactPath);
        if (buf && buf.length >= offset) sha = crypto.createHash('sha256').update(buf.subarray(0, offset)).digest('hex');
      } catch { /* bytes unreadable — offset confirmation still honest without digest */ }
      out.push({
        v: 1,
        op: 'REP_ACK',
        artifact_path: artifactPath,
        receiver_device_id: this.optsDeviceId(),
        confirmed_offset: offset,
        bytes_sha256: sha,
        at: new Date().toISOString(),
      });
    }
    return out;
  }

  private optsDeviceId(): string {
    return this.opts.deviceId ?? 'unknown-receiver';
  }

  /** read a completed artifact's bytes from the inbox (activation handoff input) */
  readInbox(artifactPath: string): Buffer | null {
    try {
      return fs.readFileSync(this.inboxPath(artifactPath));
    } catch {
      return null;
    }
  }
}
