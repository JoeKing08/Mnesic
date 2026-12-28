/**
 * activation consumer — proto3.1 wave-1 B-section (signed design
 * docs/specs/evidence-semantics-proto31.md v3.1): the replication system's acceptance
 * endpoint is not bytes-on-disk but bytes-CONSUMED. Without this layer every correctness
 * engineering of the transport produces perfect bytes that never come alive; the
 * disaster-recovery replica sits complete on the remote disk with no mechanism to
 * become a live bank.
 *
 * Layering debt (wave-4 closure, xiaoc verdict — EXPLICIT DEBT, not accepted-placement):
 * the design placed this consumer in `src/apps/mnesic/shell/` — that layer does not
 * exist yet. The first adjudication ("accepted-placement") was debt cosmetics: mixing up
 * the semantics layer being driven (memory, correctly resident) with where the DRIVER
 * belongs (apps shell). The circular-dependency argument was backwards — apps→memory is
 * the legal layering direction. The real cost of migration is an API-surface gap, priced
 * here as the internals inventory this consumer currently depends on:
 *   - importSyncPackage + entryClosure (sync-package batch semantics — the shim exists
 *     precisely because the streaming channel and batch channel never unified)
 *   - the replication waterline ledger format + inbox digest layout (readLedger,
 *     inboxDigestOf — transport-internal formats consumed directly)
 *   - MemoryBank scan/fold shapes and activation-state file conventions
 * Migration cost = promoting those internals to public API or capability surfaces.
 * Relocation triggers (debt compounds at every addition — the third trigger is the
 * compounding clause): apps layer materializes OR a second profile needs activation
 * OR any new consumer type is added to this file (forced re-estimation at that commit).
 *
 * Spike-probe findings the implementation is grounded on (wave-1 B-2 probe, dist-verified):
 * - replication artifacts are byte-identical original space files at original relative
 *   paths — pin/range evidence suffers ZERO transformation loss because no content
 *   transformation exists. The impedance mismatch is purely at the batch-manifest layer:
 *   importSyncPackage requires a top-level `sync-package.manifest.json` closure commitment
 *   that the streaming channel never produces.
 * - the shim therefore synthesizes batch metadata ONLY. The synthesized manifest is a
 *   LOCALLY-CONSTRUCTED TRANSPORT CONVENIENCE, never a remote commitment (xiaoc ruling):
 *   it carries `synthesized: true` and a `synth-` package_id prefix so no downstream
 *   consumer can mistake it for exporter-signed evidence.
 * - import semantics are txn-scoped: the cert+manifest carry the pin evidence
 *   (range_sha256) without which shard bytes are unverifiable noise. The activation
 *   unit is therefore the CLOSED TXN (cert + manifest + every distinct shard/blob file
 *   its pins reference), never a lone artifact.
 * - trust_evidence never flows through replication (classifyArtifact has no trust-evidence
 *   path pattern — ledger item for proto3.1, campaign-2 round-19 xiaoc attack). campaign-2
 *   round-19 correction of this comment's own severity misreport: the collapse is NOT a
 *   blanket unverified_import downgrade. Pinning is operator-ceremony config in both
 *   channels (sync-package does not replicate trusted-device-keys.json either); with pins
 *   in place, commit proofs (manifests — flow), endorsements (ledger-resident — flow) and
 *   the pin entry itself all derive normally. What actually breaks is the FOURTH ring:
 *   status_history transitions (revocation/retirement timing evidence) never travel this
 *   channel, so effectiveKeyStatusAt falls back to the static entry.status — the precise
 *   'honest-before-compromise / hostile-after' cut degrades into an all-or-nothing static
 *   verdict. A principle-1 violation (tier varies by transport path) with a revocation-
 *   precision shape, not a total collapse shape. Model-facing surfaces carry the
 *   streamingTrustDisclosure notice while the wave-4 evidence channel is undesigned.
 *
 * Trust semantics (B-5/B-5b): the waterline ledger is receiver-local transport state;
 * its internal chain continuity is verified, but it is explicitly NOT proof of sender
 * intent. The genesis ceremony anchors accountability and operator awareness, not
 * cryptographic truth, unless a second independent copy is compared. What this module
 * verifies: artifact byte integrity (import re-verifies every entry sha256+length),
 * ledger chain continuity, package closure. What it does NOT verify: that the sender
 * was honest, that the artifact stream is complete, that the genesis head was the
 * operator's true data — those belong to the ceremony's independent-reference tier.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { importSyncPackage, entryClosure } from '../profile/local-offline/sync-package.js';
import { canonicalJson, canonicalSha256 } from '../core/canonical.js';
import { admitTrustEvidence } from '../profile/local-offline/trust-evidence.js';
import { LocalOfflineEngine } from '../profile/local-offline/txn-engine.js';
import { memoryRegistry } from './schema.js';

export interface ActivationState {
  v: 1;
  /** digests (inbox filenames) already activated — idempotency ledger */
  activated: Record<string, { artifact_path: string; at: string; package_id: string }>;
  /** retry budgets for content-corrupt failures only — dependency-missing never consumes budget */
  corrupt_failures: Record<string, { count: number; last_error: string; permanent: boolean; first_invalid_at?: string }>;
  /** genesis ceremony record — written once by the operator ritual (mns sync activate --genesis-yes) */
  genesis_ceremony?: {
    at: string;
    ledger_head_chain_hash: string | null;
    artifact_count: number;
    time_range: { first: string; last: string } | null;
    independent_reference: 'second-copy-compared' | 'consent-only';
    note?: string;
  };
}

export interface ActivationReport {
  activated: string[];
  retried_successes: string[];
  retryable_errors: Array<{ artifact: string; error: string }>;
  permanent_failures: string[];
  genesis_pending: boolean;
  dependency_waiting: number;
  unrecognized: string[];
  transient_invalid: string[];
  ledger_chain_ok: boolean;
  synthesized_packages: string[];
  trust_evidence_admitted: string[];
  trust_evidence_quarantined: Array<{ ref: string; reason: string }>;
  notes: string[];
}

const ACTIVATION_STATE_FILE = 'rep-activation-state.json';
const CORRUPT_RETRY_BUDGET = 5;
/**
 * WAN bite-1 dichotomy: a validation failure is NOT evidence of corruption by itself —
 * cloud-folder transport delivers files non-atomically, so a half-synced artifact fails
 * every check while simply being in transit. transient-invalid and adversarial-invalid
 * are byte-indistinguishable; TIME is the only oracle. Inside the grace window failures
 * cost no budget (every scan is the retry-with-backoff event); after it the corruption
 * budget ticks and escalation is loud. Window sized for consumer cloud sync clients
 * whose chunk uploads settle in minutes, not hours.
 */
const TRANSIENT_GRACE_MS = 10 * 60 * 1000;

export function recordInvalid(
  state: ActivationState,
  digest: string,
  error: string,
): { inGrace: boolean; rec: { count: number; last_error: string; permanent: boolean; first_invalid_at?: string } } {
  const rec = state.corrupt_failures[digest] ?? { count: 0, last_error: '', permanent: false };
  const now = new Date().toISOString();
  rec.first_invalid_at ??= now;
  rec.last_error = error;
  const inGrace = Date.now() - Date.parse(rec.first_invalid_at) < TRANSIENT_GRACE_MS && !rec.permanent;
  if (!inGrace) {
    rec.count += 1;
    if (rec.count >= CORRUPT_RETRY_BUDGET) rec.permanent = true;
  }
  state.corrupt_failures[digest] = rec;
  return { inGrace, rec };
}

function inboxDigestOf(artifactPath: string): string {
  return crypto.createHash('sha256').update(artifactPath).digest('hex').slice(0, 32);
}

interface WaterlineEntry {
  v: number;
  artifact_path: string;
  offset: number;
  bytes_sha256: string;
  prev_hash: string;
  chain_hash: string;
  at: string;
  tombstone?: boolean;
}

export function loadActivationState(homeDir: string): ActivationState {
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(homeDir, ACTIVATION_STATE_FILE), 'utf8')) as ActivationState;
    if (raw && raw.v === 1) {
      raw.activated ??= {};
      raw.corrupt_failures ??= {};
      return raw;
    }
  } catch {
    // absent or corrupt state — start clean; rep-activated/ is the fallback witness
  }
  return { v: 1, activated: {}, corrupt_failures: {} };
}

function isSafeRelativeArtifactPath(rel: string): boolean {
  if (typeof rel !== 'string' || rel.length === 0 || rel.length > 512) return false;
  if (rel.startsWith('/') || rel.startsWith('\\') || /^[A-Za-z]:/.test(rel) || rel.includes('\\')) return false;
  const parts = rel.split('/');
  return parts.every((p) => p.length > 0 && p !== '.' && p !== '..');
}

export function saveActivationState(homeDir: string, state: ActivationState): void {
  const tmp = path.join(homeDir, `${ACTIVATION_STATE_FILE}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`);
  try {
    fs.writeFileSync(tmp, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
    fs.renameSync(tmp, path.join(homeDir, ACTIVATION_STATE_FILE));
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* ignore */ }
    throw err;
  }
}

/** read + chain-verify the waterline ledger. Corruption-anywhere invalidates everything —
 *  same total-loss direction as the receiver itself (worst case is retransmission). */
function readLedger(homeDir: string): { entries: WaterlineEntry[]; chainOk: boolean } {
  const ledgerPath = path.join(homeDir, 'rep-waterline-ledger.jsonl');
  let raw: string;
  try {
    raw = fs.readFileSync(ledgerPath, 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
      return { entries: [], chainOk: true };
    }
    return { entries: [], chainOk: false };
  }
  const entries: WaterlineEntry[] = [];
  let expectPrev = 'genesis';
  let chainOk = true;
  for (const line of raw.split('\n').filter((l) => l.trim().length > 0)) {
    try {
      const e = JSON.parse(line) as WaterlineEntry;
      const expectHash = crypto
        .createHash('sha256')
        .update(`${e.artifact_path}:${e.offset}:${e.bytes_sha256}:${e.prev_hash}:${e.tombstone === true ? 'T' : 'W'}`)
        .digest('hex');
      if (e.prev_hash !== expectPrev || e.chain_hash !== expectHash) {
        chainOk = false;
        break;
      }
      expectPrev = e.chain_hash;
      entries.push(e);
    } catch {
      chainOk = false;
      break;
    }
  }
  return { entries, chainOk };
}

/**
 * genesis pending assessment: what the operator ritual displays. Time range and entry
 * count are the semi-independent references a human CAN judge ("I last used this
 * Wednesday") — the digest hex is archival display only, never a judgment basis
 * (B-5b three-tier ceremony semantics: content ceremonies prove things because humans
 * read content; hash ceremonies cannot borrow that logic).
 */
export function genesisAssessment(homeDir: string): {
  artifact_count: number;
  time_range: { first: string; last: string } | null;
  ledger_head_chain_hash: string | null;
  inbox_bytes: number;
} {
  const { entries } = readLedger(homeDir);
  const inboxDir = path.join(homeDir, 'rep-inbox');
  let inboxBytes = 0;
  try {
    for (const f of fs.readdirSync(inboxDir)) {
      inboxBytes += fs.statSync(path.join(inboxDir, f)).size;
    }
  } catch {
    // no inbox yet
  }
  const live = entries.filter((e) => !e.tombstone);
  const times = live.map((e) => e.at).sort();
  return {
    artifact_count: new Set(live.map((e) => e.artifact_path)).size,
    time_range: times.length > 0 ? { first: times[0], last: times[times.length - 1] } : null,
    ledger_head_chain_hash: entries.length > 0 ? entries[entries.length - 1].chain_hash : null,
    inbox_bytes: inboxBytes,
  };
}

/** record the genesis ceremony after the operator ritual — the activation gate key */
export function recordGenesisCeremony(
  homeDir: string,
  independentReference: 'second-copy-compared' | 'consent-only',
  note?: string,
): void {
  const state = loadActivationState(homeDir);
  const assess = genesisAssessment(homeDir);
  state.genesis_ceremony = {
    at: new Date().toISOString(),
    ledger_head_chain_hash: assess.ledger_head_chain_hash,
    artifact_count: assess.artifact_count,
    time_range: assess.time_range,
    independent_reference: independentReference,
    ...(note ? { note } : {}),
  };
  saveActivationState(homeDir, state);
}

/**
 * Run one activation scan over the replication inbox. Event-driven retry semantics:
 * every scan is itself the retry event (shell startup or filesystem watch) — after each
 * success an immediate re-sweep runs because dependents may have unblocked. Corrupt-type
 * failures consume a bounded budget (5 → permanent-failure quarantine, operator-revivable
 * only); dependency-missing never consumes budget (transient by nature — the dependency
 * arrives when it arrives, and disaster-recovery inboxes are exactly where deep out-of-order
 * backlogs are normal).
 */
export function runActivationScan(
  homeDir: string,
  engine: Parameters<typeof importSyncPackage>[0],
  opts: { namespaceId?: string; spaceId?: string } = {},
): ActivationReport {
  const namespaceId = opts.namespaceId ?? 'memory';
  const spaceId = opts.spaceId ?? 'bank';
  const report: ActivationReport = {
    activated: [],
    retried_successes: [],
    retryable_errors: [],
    permanent_failures: [],
    genesis_pending: false,
    dependency_waiting: 0,
    unrecognized: [],
    transient_invalid: [],
    ledger_chain_ok: true,
    synthesized_packages: [],
    trust_evidence_admitted: [],
    trust_evidence_quarantined: [],
    notes: [],
  };
  const inboxDir = path.join(homeDir, 'rep-inbox');
  const activatedDir = path.join(homeDir, 'rep-activated');
  fs.mkdirSync(activatedDir, { recursive: true });
  const state = loadActivationState(homeDir);
  const { entries: ledger, chainOk } = readLedger(homeDir);
  report.ledger_chain_ok = chainOk;
  if (!chainOk) {
    // transport-chain discontinuity is corruption evidence: activating against a broken
    // chain would consume bytes whose provenance continuity is already falsified. Halt —
    // verifying against the wrong chain is no verification (xiaoc MEDIUM-2).
    report.notes.push('waterline ledger chain discontinuity — activation halted; corruption evidence requires operator diagnosis. RECOVERY RITUAL: the ledger is receiver-local transport optimization state, never trust input — after preserving it as forensic evidence, deleting rep-waterline-ledger.jsonl is the sanctioned reset: receivers cold-start, senders re-transmit, bytes re-verify through overlap checks, and activation re-consumes idempotently by content. Cost is retransmission traffic, never semantic loss');
    return report;
  }

  // digest → artifact_path reconstruction: inbox filenames are truncated sha256 of the
  // artifact path, so the ledger is the only witness mapping them back
  const liveArtifacts = new Map<string, WaterlineEntry>();
  for (const e of ledger) {
    if (e.tombstone) liveArtifacts.delete(e.artifact_path);
    else liveArtifacts.set(e.artifact_path, e);
  }
  // contiguous available prefix per artifact — the ledger's waterline is the transport's
  // own availability witness (spec: contiguous verified prefix, never a high-water mark)
  const waterlines = new Map<string, number>();
  for (const e of ledger) {
    if (e.tombstone) waterlines.delete(e.artifact_path);
    else waterlines.set(e.artifact_path, Math.max(waterlines.get(e.artifact_path) ?? 0, e.offset));
  }
  const quarantineDir = path.join(homeDir, 'rep-quarantine');
  const stagingPathOf = (artifactPath: string): string =>
    path.join(quarantineDir, `${inboxDigestOf(artifactPath)}.staging`);
  const byDigest = new Map<string, string>();
  for (const artifactPath of liveArtifacts.keys()) {
    byDigest.set(inboxDigestOf(artifactPath), artifactPath);
  }

  let inboxFiles: string[] = [];
  try {
    inboxFiles = fs.readdirSync(inboxDir);
  } catch {
    return report; // no inbox — nothing to do
  }
  const pending = inboxFiles.filter((digest) => !state.activated[digest]);
  if (pending.length === 0) return report;
  const pendingSet = new Set(pending);

  // genesis gate (B-5b): first-ever activation with a non-empty inbox requires the
  // operator ceremony. "Do nothing and auto-trust" is explicitly forbidden; unattended
  // setups wait — delay is the honest price, silent trust is not.
  if (!state.genesis_ceremony && Object.keys(state.activated).length === 0) {
    report.genesis_pending = true;
    report.notes.push('genesis ceremony required — run mns sync activate --genesis-yes after comparing against an independent copy (or knowingly consent-only)');
    return report;
  }

  // txn-closure-unit grouping: cert anchors the unit, manifest+referenced shards join
  interface TxnUnit {
    txnId: string;
    certDigest: string;
    members: Array<{ digest: string; artifact_path: string }>;
    complete: boolean;
    shardPins: Array<{ relative_path: string; byte_offset: number; byte_length: number; range_sha256: string }>;
  }
  const txnUnits = new Map<string, TxnUnit>();
  const claimed = new Set<string>();
  for (const digest of pending) {
    const artifactPath = byDigest.get(digest);
    if (!artifactPath) continue;
    const certMatch = /^transactions\/committed\/(.+?)\.finalized\.json$/.exec(artifactPath);
    if (!certMatch) continue;
    const txnId = certMatch[1];
    const members: Array<{ digest: string; artifact_path: string }> = [{ digest, artifact_path: artifactPath }];
    let complete = true;
    // the sibling .manifest.json is OPTIONAL: post-consolidation txns embed the manifest
    // inside the bare certificate and never write the separate file (txn-engine shape
    // change). Only require it when the artifact actually exists in the transport stream.
    const manifestPath = `transactions/committed/${txnId}.manifest.json`;
    const manifestDigest = inboxDigestOf(manifestPath);
    if (pendingSet.has(manifestDigest)) {
      members.push({ digest: manifestDigest, artifact_path: manifestPath });
    } else if (!state.activated[manifestDigest] && !fs.existsSync(path.join(activatedDir, manifestDigest)) && liveArtifacts.has(manifestPath)) {
      complete = false; // manifest exists in the stream but has not arrived — in transit
    }
    const shardPins: Array<{ relative_path: string; byte_offset: number; byte_length: number; range_sha256: string }> = [];
    const shardRefs = new Set<string>();
    try {
      const cert = JSON.parse(fs.readFileSync(path.join(inboxDir, digest), 'utf8')) as {
        embedded_manifest?: {
          shards?: Array<{ relative_path?: string; byte_offset?: number; byte_length?: number; range_sha256?: string }>;
          journal_shard?: { relative_path?: string; byte_offset?: number; byte_length?: number; range_sha256?: string };
        };
      };
      const refs = new Set<string>();
      for (const sh of cert.embedded_manifest?.shards ?? []) {
        if (typeof sh.relative_path === 'string' && typeof sh.byte_offset === 'number' && typeof sh.byte_length === 'number' && typeof sh.range_sha256 === 'string') {
          refs.add(sh.relative_path);
          shardPins.push({ relative_path: sh.relative_path, byte_offset: sh.byte_offset, byte_length: sh.byte_length, range_sha256: sh.range_sha256 });
        }
      }
      const js = cert.embedded_manifest?.journal_shard;
      if (js && typeof js.relative_path === 'string' && typeof js.byte_offset === 'number' && typeof js.byte_length === 'number' && typeof js.range_sha256 === 'string') {
        refs.add(js.relative_path);
        shardPins.push({ relative_path: js.relative_path, byte_offset: js.byte_offset, byte_length: js.byte_length, range_sha256: js.range_sha256 });
      }
      for (const ref of refs) {
        // shard bytes are NOT inbox artifacts: append-only segment files never seal, so
        // they live in quarantine staging as sparse ranges and only their pinned,
        // hash-verified ranges are consumable (born_sealed=false by design). The
        // waterline ledger's contiguous prefix per artifact is the availability witness.
        if (state.activated[inboxDigestOf(ref)]) continue;
        shardRefs.add(ref);
      }
    } catch {
      complete = false; // unparseable cert — corrupt-type surfaces on activation attempt
    }
    for (const m of members) claimed.add(m.digest);
    txnUnits.set(txnId, { txnId, certDigest: digest, members, complete, shardPins: [...shardPins] });
  }

  const synthesizeAndImport = (unit: TxnUnit): 'ok' | 'retryable' | 'corrupt' | 'dependency-wait' => {
    if (!unit.complete) return 'dependency-wait';
    type EntryKind = 'blob' | 'finalization_certificate' | 'history_shard' | 'journal_shard' | 'transaction_manifest' | 'trust_evidence';
    const entries: Array<{ path: string; kind: EntryKind; sha256: string; byte_length: number }> = [];
    for (const m of unit.members) {
      const bytes = fs.readFileSync(path.join(inboxDir, m.digest));
      entries.push({
        path: m.artifact_path,
        kind: (m.artifact_path.endsWith('.finalized.json')
          ? 'finalization_certificate'
          : m.artifact_path.startsWith('transactions/committed/')
            ? 'transaction_manifest'
            : m.artifact_path.startsWith('history/committed/')
              ? 'history_shard'
              : m.artifact_path.startsWith('coordination/journal/committed/')
                ? 'journal_shard'
                : 'blob') as EntryKind,
        sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
        byte_length: bytes.length,
      });
    }
    const manifest = {
      schema_version: 'mnesic.syncpkg.1',
      included_txn_ids: [unit.txnId],
      excluded: [],
      package_id: `synth-${unit.certDigest}`,
      namespace_id: namespaceId,
      space_id: spaceId,
      created_by_device_id: 'activation-shim-local',
      created_at: new Date().toISOString(),
      source_format_fingerprint: 'replication-stream-v1',
      artifact_entries: entries,
      trust_evidence_refs: [],
      unattested_observation_records: [],
      closure_sha256: entryClosure(entries.map((e) => ({ ...e }))),
      synthesized: true,
    };
    // materialize pinned shard ranges from quarantine staging (spike-probe corrected
    // transport reality: append-only segment files never seal, so shard bytes live as
    // sparse quarantine ranges — only pinned, hash-verified ranges are consumable).
    // The synthesized segment file carries verified bytes at exact offsets and zeros
    // elsewhere — the import layer verifies each pinned range against range_sha256 and
    // never writes unpinned bytes, so the zero filler is noise it structurally ignores.
    const shardFiles = new Map<string, Array<{ byte_offset: number; byte_length: number; range_sha256: string }>>();
    for (const pin of unit.shardPins) {
      if (!shardFiles.has(pin.relative_path)) shardFiles.set(pin.relative_path, []);
      shardFiles.get(pin.relative_path)!.push({ byte_offset: pin.byte_offset, byte_length: pin.byte_length, range_sha256: pin.range_sha256 });
    }
    const materialized: Array<{ relative_path: string; bytes: Buffer }> = [];
    let shardFailure: 'dependency-wait' | 'corrupt' | null = null;
    for (const [rel, pins] of shardFiles) {
      if (!isSafeRelativeArtifactPath(rel)) {
        for (const m of unit.members) {
          const { rec } = recordInvalid(state, m.digest, `unsafe shard relative_path '${rel}' — traversal refused loudly`);
          if (rec.permanent) report.permanent_failures.push(m.artifact_path);
        }
        shardFailure = 'corrupt';
        break;
      }
      const water = waterlines.get(rel) ?? 0;
      const staging = stagingPathOf(rel);
      let maxEnd = 0;
      for (const pin of pins) {
        if (
          !Number.isSafeInteger(pin.byte_offset) ||
          pin.byte_offset < 0 ||
          !Number.isSafeInteger(pin.byte_length) ||
          pin.byte_length < 0 ||
          !Number.isSafeInteger(pin.byte_offset + pin.byte_length)
        ) {
          for (const m of unit.members) {
            const { rec } = recordInvalid(state, m.digest, `unsafe shard pin range on '${rel}' @${pin.byte_offset}+${pin.byte_length}`);
            if (rec.permanent) report.permanent_failures.push(m.artifact_path);
          }
          shardFailure = 'corrupt';
          break;
        }
        maxEnd = Math.max(maxEnd, pin.byte_offset + pin.byte_length);
      }
      if (shardFailure) break;
      if (!fs.existsSync(staging)) { shardFailure = 'dependency-wait'; break; }
      if (water < maxEnd) { shardFailure = 'dependency-wait'; break; }
      const fd = fs.openSync(staging, 'r');
      const buf = Buffer.alloc(maxEnd);
      try {
        fs.readSync(fd, buf, 0, maxEnd, 0);
      } finally {
        fs.closeSync(fd);
      }
      for (const pin of pins) {
        const rangeBytes = buf.subarray(pin.byte_offset, pin.byte_offset + pin.byte_length);
        const hash = crypto.createHash('sha256').update(rangeBytes).digest('hex');
        if (hash !== pin.range_sha256) {
          for (const m of unit.members) {
            const { rec } = recordInvalid(state, m.digest, `pinned range hash mismatch on ${rel} @${pin.byte_offset}+${pin.byte_length}`);
            if (rec.permanent) report.permanent_failures.push(m.artifact_path);
          }
          shardFailure = 'corrupt';
          break;
        }
      }
      if (shardFailure) break;
      materialized.push({ relative_path: rel, bytes: buf });
    }
    if (shardFailure) return shardFailure;
    for (const m of unit.members) {
      if (!isSafeRelativeArtifactPath(m.artifact_path)) {
        const { rec } = recordInvalid(state, m.digest, `unsafe artifact_path '${m.artifact_path}' — traversal refused loudly`);
        if (rec.permanent) report.permanent_failures.push(m.artifact_path);
        return 'corrupt';
      }
    }
    for (const m of materialized) {
      entries.push({
        path: m.relative_path,
        kind: (m.relative_path.startsWith('coordination/journal/committed/') ? 'journal_shard' : 'history_shard') as EntryKind,
        sha256: crypto.createHash('sha256').update(m.bytes).digest('hex'),
        byte_length: m.bytes.length,
      });
    }
    const pkgDir = path.join(homeDir, 'rep-activation-staging', unit.certDigest);
    fs.rmSync(pkgDir, { recursive: true, force: true });
    try {
      for (const m of unit.members) {
        fs.mkdirSync(path.join(pkgDir, ...m.artifact_path.split('/').slice(0, -1)), { recursive: true });
        fs.copyFileSync(path.join(inboxDir, m.digest), path.join(pkgDir, ...m.artifact_path.split('/')));
      }
      for (const m of materialized) {
        fs.mkdirSync(path.join(pkgDir, ...m.relative_path.split('/').slice(0, -1)), { recursive: true });
        fs.writeFileSync(path.join(pkgDir, ...m.relative_path.split('/')), m.bytes);
      }
      const finalManifest = { ...manifest, artifact_entries: entries, closure_sha256: entryClosure(entries.map((e) => ({ ...e }))) };
      fs.writeFileSync(path.join(pkgDir, 'sync-package.manifest.json'), `${canonicalJson(finalManifest)}\n`, { mode: 0o600 });
      fs.writeFileSync(path.join(pkgDir, '.complete'), `${canonicalSha256(finalManifest)}\n`, { mode: 0o600 });
      const imp = importSyncPackage(engine, namespaceId, spaceId, pkgDir);
      if (imp.status === 'imported_verified' || imp.status === 'imported_quarantined' || imp.status === 'partial_blobs_local_only') {
        for (const m of unit.members) {
          fs.renameSync(path.join(inboxDir, m.digest), path.join(activatedDir, m.digest));
          state.activated[m.digest] = { artifact_path: m.artifact_path, at: new Date().toISOString(), package_id: manifest.package_id };
          delete state.corrupt_failures[m.digest];
        }
        report.synthesized_packages.push(manifest.package_id);
        return 'ok';
      }
      const detail = (imp.errors ?? []).join('; ');
      const isDependency = imp.status === 'package_partial' || /missing|absent|not present|closure|partial/i.test(detail);
      if (isDependency) return 'dependency-wait';
      for (const m of unit.members) {
        const { rec } = recordInvalid(state, m.digest, detail.slice(0, 300));
        if (rec.permanent) report.permanent_failures.push(m.artifact_path);
      }
      return 'corrupt';
    } catch (err) {
      for (const m of unit.members) {
        recordInvalid(state, m.digest, String(err).slice(0, 300));
      }
      return 'retryable';
    } finally {
      fs.rmSync(pkgDir, { recursive: true, force: true });
    }
  };

  let successesThisScan = 0;
  let dependencyWaiting = 0;
  for (const unit of txnUnits.values()) {
    if (unit.members.some((m) => state.corrupt_failures[m.digest]?.permanent)) {
      report.permanent_failures.push(...unit.members.map((m) => m.artifact_path));
      continue;
    }
    const outcome = synthesizeAndImport(unit);
    if (outcome === 'ok') {
      successesThisScan += 1;
      report.activated.push(...unit.members.map((m) => m.artifact_path));
    } else if (outcome === 'retryable' || outcome === 'corrupt') {
      report.retryable_errors.push({ artifact: unit.members[0].artifact_path, error: state.corrupt_failures[unit.certDigest]?.last_error ?? 'unknown' });
    } else if (outcome === 'dependency-wait') {
      dependencyWaiting += 1;
    }
  }
  // orphan pending artifacts: no closed txn claims them yet — dependency-wait by
  // construction (their cert is in transit), counted not errored
  const orphans = pending.filter((d) => !claimed.has(d) && byDigest.has(d));
  dependencyWaiting += orphans.length;
  report.dependency_waiting = dependencyWaiting;
  // strays: inbox files no live ledger entry claims — foreign matter, surfaced never dropped
  for (const digest of pending.filter((d) => !byDigest.has(d))) {
    report.unrecognized.push(digest);
  }

  // transient-invalid surface: files inside the grace window are retried silently but
  // the operator still sees their EXISTENCE — junk statistics keep misconfigured shares
  // loud without crying wolf on every half-synced chunk (WAN bite-1 alert discipline).
  for (const [digest, rec] of Object.entries(state.corrupt_failures)) {
    if (rec.permanent) continue;
    if (rec.first_invalid_at && Date.now() - Date.parse(rec.first_invalid_at) < TRANSIENT_GRACE_MS && rec.count === 0) {
      report.transient_invalid.push(digest);
    }
  }

  // event-driven retry pass (B-3): every success may have unblocked dependents
  if (successesThisScan > 0) {
    for (const unit of txnUnits.values()) {
      if (unit.members.every((m) => state.activated[m.digest])) continue;
      if (unit.members.some((m) => state.corrupt_failures[m.digest]?.permanent)) continue;
      const outcome = synthesizeAndImport(unit);
      if (outcome === 'ok') {
        report.activated.push(...unit.members.map((m) => m.artifact_path));
        report.retried_successes.push(...unit.members.map((m) => m.artifact_path));
      }
    }
  }

  // wave-4 piggyback v0.2 HIGH-2: trust-evidence admission as idempotent replay.
  // Streaming frame order is arbitrary — transition T2 arriving before predecessor T1
  // is the STEADY STATE, not an edge case. Quarantine-on-missing-predecessor is correct,
  // but sticky quarantine would resurrect the fleet-expansion wedge in every federation
  // round. So every activation pass replays admission over the full mirror set present:
  // already-admitted objects validate trivially against local evidence (admission is
  // content-idempotent), missing-predecessor objects simply fail again this pass and
  // succeed the pass after their predecessor lands. Convergence is monotone: causal
  // chains are finite, so a complete mirror set always admits fully.
  const mirrorArtifacts = [...liveArtifacts.keys()].filter((p) => p.startsWith('trust-evidence-mirror/'));
  if (mirrorArtifacts.length > 0) {
    const evidenceObjects: Array<Record<string, unknown>> = [];
    for (const artifactPath of mirrorArtifacts) {
      const digest = inboxDigestOf(artifactPath);
      const fp = path.join(inboxDir, digest);
      try {
        if (!fs.existsSync(fp)) continue;
        evidenceObjects.push(JSON.parse(fs.readFileSync(fp, 'utf8')));
      } catch (err) {
        // bite-2 isolation: one poisoned/half-written mirror file must never kill the
        // whole pass — but silent skips are the same disease in a second costume. Bad
        // bytes go to the quarantine surface like every other admission failure.
        report.trust_evidence_quarantined.push({ ref: artifactPath, reason: `mirror bytes unparseable: ${(err as Error).message}` });
      }
    }
    if (evidenceObjects.length > 0) {
      // confirmation-item ruling (xiaoc v1.0-review): pinned_txn_ids reference real
      // transaction ids — an empty availability array quarantines every pin transition
      // forever. The honest pool is the receiver's committed-txn closure, enumerated
      // exactly as the sync-package path does (same input, same waterline, principle-1).
      const txnsCommittedDir = path.join(homeDir, 'namespaces', namespaceId, 'spaces', spaceId, 'txns', 'committed');
      const availableTxnIds = fs.existsSync(txnsCommittedDir)
        ? fs.readdirSync(txnsCommittedDir).filter((f) => f.endsWith('.finalized.json')).map((f) => f.slice(0, -'.finalized.json'.length))
        : [];
      // R5-1 closure symmetry (round-5 xiaoc): the streaming path must verify pinned-txn
      // closure exactly as the sync-package path does — same admission semantics on every
      // edge of the equivalence class, or the difference IS the attack surface. Reuse the
      // caller's engine (avoiding per-scan SQLite handle leaks) when it exposes runFsck.
      const closureEngine = typeof (engine as unknown as { runFsck?: unknown }).runFsck === 'function'
        ? (engine as unknown as LocalOfflineEngine)
        : new LocalOfflineEngine({ homeDir, registry: memoryRegistry() });
      let closureVerifiedTxnIds: string[] = [];
      try {
        const fsck = closureEngine.runFsck(namespaceId, spaceId, { rebuildSqlite: false, requireTrustedSignature: false });
        closureVerifiedTxnIds = fsck.txn_reports.filter((r) => r.status === 'verified').map((r) => r.txn_id);
      } catch { /* uninitialized space — empty closure is the honest answer, never a skip */ }
      const adm = admitTrustEvidence(homeDir, namespaceId, spaceId, evidenceObjects as never, availableTxnIds, { closureVerifiedTxnIds });
      report.trust_evidence_admitted.push(...adm.accepted);
      report.trust_evidence_quarantined.push(...adm.quarantined);
    }
  }

  saveActivationState(homeDir, state);
  return report;
}

/** D3 signed v0.2 ignition factory — the memory layer's own firing closure, injected
 *  into the orchestrator loop by the federation driver. Loud by contract （小C bite
 *  ③e): genesis waiting and permanent failures MUST surface in the cycle log —
 *  silent never-activation is the hole wearing a new coat. Error direction is delay
 *  never death (signed impl duty ①). Engine must be constructed once by the caller
 *  and reused (duty ② — per-cycle reconstruction leaks SQLite handles). */
export function activationIgnition(homeDir: string, engine: Parameters<typeof runActivationScan>[1]): () => void {
  return (): void => {
    try {
      const report = runActivationScan(homeDir, engine);
      if (report.genesis_pending) {
        process.stderr.write('[activation] GENESIS PENDING — receiver waits for the operator ceremony (mns sync activate --genesis-yes); replicated bytes are NOT activated until then\n');
      }
      for (const note of report.notes) {
        process.stderr.write(`[activation] ${note}\n`);
      }
      if (report.activated.length > 0 || report.permanent_failures.length > 0) {
        process.stderr.write(`[activation] activated=${report.activated.length} retried=${report.retried_successes.length} permanent_failures=${report.permanent_failures.length}\n`);
      }
      if (report.permanent_failures.length > 0) {
        process.stderr.write('[activation] PERMANENT FAILURES present — inspect rep-quarantine before assuming replication health\n');
      }
    } catch (err) {
      process.stderr.write(`[activation] ignition error (isolated — next cycle retries): ${String((err as Error).message).slice(0, 160)}\n`);
    }
  };
}
