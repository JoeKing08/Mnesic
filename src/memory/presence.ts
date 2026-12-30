/**
 * presence/claim primitives (docs/specs/presence-claim-primitives-proto31.md v1 signed).
 *
 * Presence is NOT memory: heartbeats are intentionally perishable federated evidence
 * living in a coordination sidecar (<home>/presence/*.jsonl), never in the lossless
 * memory bank. Each instance writes only its OWN heartbeats self-signed with its own
 * device key — a signer/claimant mismatch is forgery evidence itself, never a heartbeat.
 *
 * Reader-side doctrines (ledgers have no trusted clock):
 *  - freshness is the reader's judgment from local wall-clock, evidence-shaped always
 *  - future-dating beyond skew tolerance (10min, round-12 window) downgrades the beat
 *    to clock-manipulation evidence — still evidence, never activity evidence
 *  - unknown instances (no cert chain to a pinned/registered device) quarantine:
 *    sybil streams cannot enter fencing computation
 *  - trimming to the last 100 beats + a summary line is the sidecar's legal semantics —
 *    heartbeats never promised persistence, so trimming is not destruction
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  loadTrustedDeviceKeys,
  signCanonicalObject,
  verifyCanonicalObjectSignature,
  type LocalDeviceIdentity,
} from '../profile/local-offline/crypto-keys.js';
import { MEM_PRESENCE, memoryRegistry } from './schema.js';
import { signAsInstance, verifyInstanceCert, type BootstrappedInstance } from './instance-cert.js';

/** single source of the presence rotation window (signed §3.7 M1 correction) */
export const PRESENCE_WINDOW_MS = 5 * 60 * 1000;

export interface PresenceBeat {
  readonly type: typeof MEM_PRESENCE;
  readonly instance_id: string; // beating instance id — legacy shape: == device_id (instance==device constructed fact)
  readonly beat_seq: number;
  readonly wall_iso: string;
  readonly signer_device_id: string;
  readonly public_key_spki_b64: string;
  readonly signature_b64: string;
  /** S1 middle ring: cert-carrying beats prove instance identity in-record (ruling-a:
   *  the cert rides inside the record — federation zero new channel). Absent = legacy
   *  device-direct beat where instance_id == signer_device_id. */
  readonly instance_cert?: unknown;
}

export type FreshnessVerdict =
  | { kind: 'fresh'; age_ms: number }
  | { kind: 'stale'; age_ms: number }
  | { kind: 'clock_manipulation'; future_by_ms: number }
  | { kind: 'no_evidence' };

const SKEW_TOLERANCE_MS = 10 * 60 * 1000; // round-12 window

// the type system's own validator for mem:presence — scan and any future journal writer
// share this exact validation path (principle 2: one validation path for control facts)
const presenceValidator: (payload: unknown) => void = (payload) => {
  memoryRegistry().get('control', MEM_PRESENCE, 'mem').validate?.(payload as never);
};

export function presenceDir(homeDir: string): string {
  return path.join(homeDir, 'presence');
}

function streamPath(homeDir: string, instanceId: string): string {
  if (!/^[A-Za-z0-9_-]+$/.test(instanceId)) throw new Error('instance id unsafe charset');
  return path.join(presenceDir(homeDir), `${instanceId}.jsonl`);
}

function safeInstance(instanceId: string): void {
  if (!/^[A-Za-z0-9_-]+$/.test(instanceId)) throw new Error('instance id unsafe charset');
}

/**
 * wave-5 P2/P2b: append-only TIME-WINDOW rotation replaced whole-file trim rewriting
 * (trimStream itself is dead code, deleted round-1 C-3 — it rewrote files and broke
 * waterline offsets: a rewritten file makes every byte offset a lie). Segments are
 * named by wall-clock window; sealing is a monotone clock fact; audit continuity is
 * the segment sequence itself. No file is ever rewritten.
 */
function activeSegmentPath(homeDir: string, instanceId: string, nowMs = Date.now()): string {
  safeInstance(instanceId);
  // wave-5 P2b (time-window rotation): window naming is deterministic — the pipe can
  // tell sealed-from-active by clock alone, and replication lag is bounded by the
  // window (5min << 30min TTL) instead of by beat cadence. Count-based rotation made
  // lag a function of heartbeat frequency — a slow-beating instance would replicate
  // nothing for hours and fencing would read dead-but-alive.
  const WINDOW_MS = PRESENCE_WINDOW_MS;
  // R4-1 single-clock discipline (round-4 signed shape): writer and sealer MUST read
  // the same clock, and the ratcheted one wins. Pre-fix the writer chose windows by raw
  // wall clock while the pipe sealed by the monotone high-water floor — after an NTP
  // correction the writer kept writing a window the pipe had already sealed: the armor
  // against re-sealing itself became a fork generator. Cost accounting: heartbeat
  // timing accuracy is worthless (perishables), replication consistency is everything —
  // so the writer sacrifices wall-clock correctness, never the other way round
  let w = Math.floor(nowMs / WINDOW_MS);
  try {
    const hw = parseInt(fs.readFileSync(path.join(presenceDir(homeDir), '.window-high-water'), 'utf8').trim(), 10);
    if (!Number.isNaN(hw) && hw > w) w = hw;
  } catch { /* no ratchet yet — wall clock is the only clock that exists */ }
  return path.join(presenceDir(homeDir), `${instanceId}.seg${w}.jsonl`);
}


/** Write one self-signed heartbeat. signer must BE the instance — enforced structurally. */
export function beatPresence(homeDir: string, identity: LocalDeviceIdentity, seq: number, wallIso?: string, instance?: BootstrappedInstance): PresenceBeat {
  if (instance) {
    // S1 cert-chain shape: instance key signs, cert rides inside the record.
    // instance_id is the instance own id — the device identity only appears as the
    // cert issuer, which is exactly what the middle ring means.
    const unsignedInstanceBeat = {
      type: MEM_PRESENCE,
      instance_id: instance.identity.instance_id,
      beat_seq: seq,
      wall_iso: wallIso ?? new Date().toISOString(),
      signer_device_id: instance.cert.issuer_device_id,
      public_key_spki_b64: instance.identity.public_key_spki_b64,
      instance_cert: instance.cert as unknown,
    };
    const signedInstanceBeat = signAsInstance(instance.identity, unsignedInstanceBeat) as unknown as PresenceBeat;
    fs.mkdirSync(presenceDir(homeDir), { recursive: true });
    fs.appendFileSync(activeSegmentPath(homeDir, instance.identity.instance_id), JSON.stringify(signedInstanceBeat) + '\n');
    return signedInstanceBeat;
  }

  const unsigned = {
    type: MEM_PRESENCE,
    instance_id: identity.device_id, // self-signed by construction — cannot name another
    beat_seq: seq,
    wall_iso: wallIso ?? new Date().toISOString(),
    signer_device_id: identity.device_id,
    public_key_spki_b64: identity.public_key_spki_b64,
  };
  const signed = signCanonicalObject(identity, unsigned) as unknown as PresenceBeat;
  fs.mkdirSync(presenceDir(homeDir), { recursive: true });
  fs.appendFileSync(activeSegmentPath(homeDir, identity.device_id), JSON.stringify(signed) + '\n');
  return signed;
}

export interface InstanceLiveness {
  readonly instance_id: string;
  readonly verdict: FreshnessVerdict;
  /** provenance of the evidence bytes — 'remote' when the stream is visible ONLY through
   *  replication: liveness judgments over it are as-of-my-waterline, never fact
   *  (signed v1.0 §3.5: replication lag is unfalsifiable, the annotation must say so) */
  readonly provenance?: 'local' | 'remote' | 'both';
  readonly last_beat_iso?: string;
  readonly quarantined: boolean;
  readonly quarantine_reason?: string;
}

/**
 * Read liveness evidence for every instance stream. knownInstanceIds is the sybil
 * admission surface: instances outside the set quarantine out of fencing computation.
 * nowMs is the READER's clock — freshness is the reader's judgment, never the writer's.
 */

/** minimal stable-shape serialization for beat body comparison (fork detection input —
 * key order variance in JSON lines must not manufacture phantom forks) */
function canonicalJsonOf(rec: unknown): string {
  if (rec === null || typeof rec !== 'object') return JSON.stringify(rec);
  if (Array.isArray(rec)) return `[${rec.map(canonicalJsonOf).join(',')}]`;
  const obj = rec as Record<string, unknown>;
  return `{${Object.keys(obj).sort().map((k) => `${JSON.stringify(k)}:${canonicalJsonOf(obj[k])}`).join(',')}}`;
}

function comparePresenceSegmentNames(a: string, b: string): number {
  const ma = a.match(/\.seg(\d+)\.jsonl$/);
  const mb = b.match(/\.seg(\d+)\.jsonl$/);
  if (ma && mb) return Number(ma[1]) - Number(mb[1]);
  if (ma && !mb) return 1; // legacy single-file stream precedes segmented streams
  if (!ma && mb) return -1;
  return a.localeCompare(b);
}

function isNewerBeat(candidate: PresenceBeat, current: PresenceBeat | null): boolean {
  if (!current) return true;
  if (typeof candidate.beat_seq === 'number' && typeof current.beat_seq === 'number' && candidate.beat_seq !== current.beat_seq) {
    return candidate.beat_seq > current.beat_seq;
  }
  const candMs = Date.parse(candidate.wall_iso);
  const currMs = Date.parse(current.wall_iso);
  if (!Number.isNaN(candMs) && !Number.isNaN(currMs)) return candMs >= currMs;
  return true;
}

export function scanLiveness(homeDir: string, knownInstanceIds: ReadonlySet<string>, nowMs = Date.now(), freshWindowMs = 30 * 60 * 1000): InstanceLiveness[] {
  const out: InstanceLiveness[] = [];
  const issuerOfInstance = new Map<string, string | null>();
  // Build pinned/local device public key table so self-signed certs or forged legacy
  // beats cannot impersonate a known/pinned device ID with an attacker-generated key.
  const pinnedActivePubByDevice = new Map<string, Set<string>>();
  const revokedOrRetiredDevices = new Set<string>();
  const revokedOrRetiredPubs = new Set<string>();
  try {
    const idFile = path.join(homeDir, 'device-identity', 'device-key.json');
    if (fs.existsSync(idFile)) {
      const local = JSON.parse(fs.readFileSync(idFile, 'utf8')) as { device_id?: unknown; public_key_spki_b64?: unknown };
      if (typeof local.device_id === 'string' && typeof local.public_key_spki_b64 === 'string') {
        const s = pinnedActivePubByDevice.get(local.device_id) ?? new Set<string>();
        s.add(local.public_key_spki_b64);
        pinnedActivePubByDevice.set(local.device_id, s);
      }
    }
  } catch { /* no local identity file — foreign-only or unit fixture */ }
  try {
    const reg = loadTrustedDeviceKeys(homeDir);
    for (const k of reg.keys) {
      if (k.status === 'active') {
        const s = pinnedActivePubByDevice.get(k.device_id) ?? new Set<string>();
        s.add(k.public_key_spki_b64);
        pinnedActivePubByDevice.set(k.device_id, s);
      } else {
        revokedOrRetiredDevices.add(k.device_id);
        if (k.public_key_spki_b64) revokedOrRetiredPubs.add(`${k.device_id}\0${k.public_key_spki_b64}`);
      }
    }
  } catch { /* absent or unreadable trust registry */ }
  let files: string[] = [];
  try {
    files = fs.readdirSync(presenceDir(homeDir)).filter((f) => f.endsWith('.jsonl'));
  } catch {
    // no LOCAL presence dir — not an exit: a pure receiver home has no local streams
    // but replicated arrivals still feed liveness (wave-5 federation shape)
    files = [];
  }
  // wave-5 P2/P3: streams are segments now — group by instance, read every segment in
  // order (legacy single-file streams included), PLUS replicated arrivals in
  // rep-inbox/presence/ (signed v1.0: storage separated — egress scans only home-level
  // presence/, ingress lands in rep-inbox — reading unified; the reader never
  // learns provenance — liveness is liveness).
  const grouped = new Map<string, string[]>();
  for (const f of files) {
    const segM = f.match(/^(.+)\.seg(\d+)\.jsonl$/);
    const inst = segM ? segM[1] : f.replace(/\.jsonl$/, '');
    const arr = grouped.get(inst) ?? [];
    arr.push(f);
    grouped.set(inst, arr);
  }
  // replicated arrivals: enumerate presence/* artifacts through the waterline ledger
  // — the pipe's inbox is digest-named flat files; artifact paths live in the ledger.
  // (layering: same explicit-debt internals as activation.ts — ledger format + digest
  // layout; migrates with that debt entry.)
  const inboxGrouped = new Map<string, string[]>();
  const inboxDigest = new Map<string, string>();
  try {
    const ledgerRaw = fs.readFileSync(path.join(homeDir, 'rep-waterline-ledger.jsonl'), 'utf8');
    const presencePaths = new Set<string>();
    for (const line of ledgerRaw.split('\n').filter((l) => l.trim().length > 0)) {
      try {
        const e = JSON.parse(line) as { artifact_path?: string; tombstone?: boolean };
        if (e.artifact_path && e.artifact_path.startsWith('presence/') && !e.tombstone) {
          presencePaths.add(e.artifact_path);
        }
      } catch { /* malformed ledger line — skip; chain verification is activation's job */ }
    }
    for (const ap of presencePaths) {
      const base = ap.slice('presence/'.length);
      const segM = base.match(/^(.+)\.seg(\d+)\.jsonl$/);
      const inst = segM ? segM[1] : base.replace(/\.jsonl$/, '');
      const arr = inboxGrouped.get(inst) ?? [];
      arr.push(base);
      inboxGrouped.set(inst, arr);
      const digest = crypto.createHash('sha256').update(ap).digest('hex').slice(0, 32);
      inboxDigest.set(`${inst}/${base}`, path.join(homeDir, 'rep-inbox', digest));
    }
  } catch { /* no ledger — local-only deployment */ }
  const allInstances = new Set([...grouped.keys(), ...inboxGrouped.keys()]);
  for (const instanceId of allInstances) {
    const hasLocal = (grouped.get(instanceId) ?? []).length > 0;
    const hasRemote = (inboxGrouped.get(instanceId) ?? []).length > 0;
    const provenance: 'local' | 'remote' | 'both' = hasLocal && hasRemote ? 'both' : hasRemote ? 'remote' : 'local';
    const lines: string[] = [];
    for (const f of (grouped.get(instanceId) ?? []).sort(comparePresenceSegmentNames)) {
      try {
        lines.push(...fs.readFileSync(path.join(presenceDir(homeDir), f), 'utf8').split('\n').filter((l) => l.trim().length > 0));
      } catch { /* unreadable segment — skipped, absence visible downstream */ }
    }
    for (const f of (inboxGrouped.get(instanceId) ?? []).sort(comparePresenceSegmentNames)) {
      const digestFile = inboxDigest.get(`${instanceId}/${f}`);
      if (!digestFile) continue;
      try {
        lines.push(...fs.readFileSync(digestFile, 'utf8').split('\n').filter((l) => l.trim().length > 0));
      } catch { /* inbox bytes missing — waterline re-pulls; absence stays visible */ }
    }
    let lastBeat: PresenceBeat | null = null;
    let forgerySeen = false;
    const seqBodies = new Map<number, string>();
    let seqForkSeen = false;
    for (const line of lines) {
      try {
        const rec = JSON.parse(line) as PresenceBeat & { summary?: boolean };
        if (rec.summary) continue;
        // ONE validation path (campaign-2 round-1 doctrine repair): structural validation
        // is the type system's own mem:presence registry validator — the sidecar is a pure
        // physical channel, never a second semantic channel. Evidence classification
        // (forgery vs corruption) is reader-side projection judgment, not validation.
        try {
          presenceValidator(rec);
        } catch {
          // signer/claimant mismatch and signature-shape failures both land here — the
          // type system itself refuses them as presence records; for the fencing reader
          // a refused beat bearing a claimant field is forgery evidence in the stream
          if (typeof rec.instance_id === 'string') forgerySeen = true;
          continue;
        }
        if (rec.instance_id !== instanceId) {
          forgerySeen = true;
          continue;
        }
        if (!verifyCanonicalObjectSignature(rec as never, rec.public_key_spki_b64)) {
          forgerySeen = true;
          continue;
        }
        // S1.3 two-hop chain verification for cert-carrying beats: hop1 cert signature
        // valid against issuer device pubkey, hop2 cert binds exactly this instance and
        // this key (verifyInstanceCert enforces both). A beat whose cert fails is not a
        // heartbeat — it is forgery evidence in the stream, same surface as any other
        // signature failure (MEDIUM-3 consumer closure: presence path enforced HERE).
        let authoritativeDeviceId = rec.signer_device_id;
        let presentedDevicePub = rec.public_key_spki_b64;
        if (rec.instance_cert !== undefined) {
          const certVerdict = verifyInstanceCert(rec.instance_cert, rec.instance_id, rec.public_key_spki_b64);
          if (certVerdict.kind !== 'valid') {
            forgerySeen = true;
            continue;
          }
          if (!certVerdict.cert.scope.operation_kinds.includes('presence')) {
            forgerySeen = true;
            continue;
          }
          if (certVerdict.cert.issuer_device_id !== rec.signer_device_id) {
            forgerySeen = true;
            continue;
          }
          authoritativeDeviceId = certVerdict.cert.issuer_device_id;
          presentedDevicePub = certVerdict.cert.issuer_public_key_spki_b64;
        }
        if (revokedOrRetiredPubs.has(`${authoritativeDeviceId}\0${presentedDevicePub}`)) {
          forgerySeen = true;
          continue;
        }
        const pinnedPubs = pinnedActivePubByDevice.get(authoritativeDeviceId);
        if (pinnedPubs) {
          if (!pinnedPubs.has(presentedDevicePub)) {
            forgerySeen = true;
            continue;
          }
        } else if (revokedOrRetiredDevices.has(authoritativeDeviceId)) {
          forgerySeen = true;
          continue;
        }
        // C-2 seq consumption (round-1 ruling): seq was write-only decoration — the
        // replay/fork detection layer existed in spec but was never born in code.
        // Detection shape: same-seq-different-content is fork evidence (honest writers
        // cannot produce it even under federated reordering — reordering permutes
        // delivery order, never duplicates a seq with a different body).
        const seqKey = typeof rec.beat_seq === 'number' ? rec.beat_seq : null;
        if (seqKey !== null) {
          const bodyHash = crypto.createHash('sha256').update(canonicalJsonOf(rec)).digest('hex').slice(0, 16);
          const prev = seqBodies.get(seqKey);
          if (prev !== undefined && prev !== bodyHash) seqForkSeen = true;
          seqBodies.set(seqKey, bodyHash);
        }
        if (isNewerBeat(rec, lastBeat)) {
          lastBeat = rec;
        }
      } catch {
        // malformed line is corruption evidence — skip, never crash the scan
      }
    }
    // sybil admission, dual-shape: a legacy stream is admitted by direct instance==device
    // membership; a cert-chain stream is admitted when its ISSUER DEVICE is known — the
    // cert chain is what makes the instance known (spec v1 MEDIUM-7: cert chain traceable
    // to a pinned device). The chain itself was verified per-beat above; here we only
    // need the issuer identity from any cert-carrying beat.
    let issuerDeviceId: string | null = null;
    if (lastBeat?.instance_cert && typeof lastBeat.instance_cert === 'object') {
      const c = lastBeat.instance_cert as { issuer_device_id?: unknown };
      if (typeof c.issuer_device_id === 'string') issuerDeviceId = c.issuer_device_id;
    }
    const admitted = knownInstanceIds.has(instanceId) || (issuerDeviceId !== null && knownInstanceIds.has(issuerDeviceId));
    issuerOfInstance.set(instanceId, issuerDeviceId ?? (knownInstanceIds.has(instanceId) ? instanceId : null));
    const quarantined = !admitted || forgerySeen || seqForkSeen;
    // forgery evidence outranks admission failure in the reason surface: a stream
    // bearing forged beats is active malice evidence, while unknown-instance is mere
    // absence of admission — the operator reads the more specific signal first
    const reason = forgerySeen
      || seqForkSeen
      ? seqForkSeen && !forgerySeen
        ? 'fork evidence in stream — same-seq-different-content, replay/fork attack or writer corruption'
        : 'forgery evidence in stream — signer/claimant mismatch or bad signature'
      : !admitted
        ? 'unknown instance — no cert chain to a pinned device (sybil admission)'
        : undefined;
    if (!lastBeat) {
      out.push({ instance_id: instanceId, verdict: { kind: 'no_evidence' }, quarantined, quarantine_reason: reason, provenance });
      continue;
    }
    const beatMs = Date.parse(lastBeat.wall_iso);
    const delta = nowMs - beatMs;
    let verdict: FreshnessVerdict;
    if (Number.isNaN(beatMs)) verdict = { kind: 'no_evidence' };
    else if (delta < -SKEW_TOLERANCE_MS) verdict = { kind: 'clock_manipulation', future_by_ms: -delta };
    else if (delta <= freshWindowMs) verdict = { kind: 'fresh', age_ms: Math.max(0, delta) };
    else verdict = { kind: 'stale', age_ms: delta };
    out.push({ instance_id: instanceId, verdict, last_beat_iso: lastBeat.wall_iso, quarantined, quarantine_reason: reason, provenance });
  }
  // C5-1 count-quota (round-5 xiaoc — signed v0.3 §3 enforcement finally born):
  // instance certs cost a compromised-but-pinned device NOTHING to mint, so stream
  // COUNT is a flood dimension bytes-quotas cannot see — N tiny streams cost KBs
  // yet multiply scan CPU, fencing computation and operator attention linearly.
  // Cap live streams per issuer device; overflow quarantines wholesale with the
  // evidence surfaced, deterministic by instance-id order (no input-order lottery)
  const MAX_STREAMS_PER_ISSUER = 8;
  const admitByIssuer = new Map<string, string[]>();
  for (const e of out) {
    if (e.quarantined) continue;
    const issuer = issuerOfInstance.get(e.instance_id) ?? 'unknown-issuer';
    admitByIssuer.set(issuer, [...(admitByIssuer.get(issuer) ?? []), e.instance_id]);
  }
  const overflowSet = new Set<string>();
  for (const ids of admitByIssuer.values()) {
    const sorted = [...ids].sort();
    for (const excess of sorted.slice(MAX_STREAMS_PER_ISSUER)) overflowSet.add(excess);
  }
  for (const e of out) {
    if (overflowSet.has(e.instance_id)) {
      const m = e as { quarantined: boolean; quarantine_reason?: string };
      m.quarantined = true;
      m.quarantine_reason = 'issuer instance-stream quota exceeded — count-flood evidence (cert minting is zero-cost; bytes quota cannot see this dimension)';
    }
  }
  return out;
}

/**
 * Claim fencing evidence: a claim is lease-live AND holder-presence-live. The output is
 * evidence-shaped by design — never a truth claim about the holder being alive.
 */
export function fenceAnnotation(holderInstanceId: string, liveness: readonly InstanceLiveness[]): string {
  // replication-lag honesty (signed v1.0 §3.5 — the clause that round-1 found missing):
  // a remote holder's liveness is a judgment about MY WATERLINE, not about the holder.
  // 'dead' and 'in transit' are unfalsifiable from here — the annotation must carry that
  // or fencing reads transport delay as death evidence (and discriminates against remote
  // instances structurally: local fresh, remote always suspect = liveness oligarchy).
  const lagNote = (l: InstanceLiveness | undefined): string =>
    l?.provenance === 'remote' ? ' — replication lag unfalsifiable: liveness as-of-my-waterline, not fact' : '';
  // quarantine is explicit evidence, never conflated with absence (round-6 prescription-b):
  // a sybil/forged stream and a missing stream are different facts and read differently
  const quar = liveness.find((l) => l.instance_id === holderInstanceId && l.quarantined);
  if (quar) {
    return `presence: stream QUARANTINED (${quar.quarantine_reason ?? 'admission failure'}) — holder liveness UNKNOWN`;
  }
  const found = liveness.find((l) => l.instance_id === holderInstanceId && !l.quarantined);
  if (!found) return 'presence: no data — heartbeat stream absent or unreplicated — holder liveness UNKNOWN';
  switch (found.verdict.kind) {
    case 'fresh': {
      const mins = Math.round(found.verdict.age_ms / 60000);
      return `last heartbeat ${mins} min ago${lagNote(found)}`;
    }
    case 'stale': {
      const mins = Math.round(found.verdict.age_ms / 60000);
      return `last heartbeat ${mins} min ago (stale)${lagNote(found)}`;
    }
    case 'clock_manipulation':
      return 'clock-manipulation evidence — heartbeat future-dated beyond skew tolerance';
    default:
      return 'presence: no data — heartbeat stream absent or unreplicated — holder liveness UNKNOWN';
  }
}
