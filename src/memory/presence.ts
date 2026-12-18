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
import { signCanonicalObject, verifyCanonicalObjectSignature, type LocalDeviceIdentity } from '../profile/local-offline/crypto-keys.js';
import { MEM_PRESENCE, memoryRegistry } from './schema.js';
import { signAsInstance, verifyInstanceCert, type BootstrappedInstance } from './instance-cert.js';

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
const TRIM_KEEP = 100;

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
 * wave-5 P2: append-only segment rotation replaces whole-file trim rewriting.
 * trimStream's writeFileSync breaks append-only waterline semantics (byte offsets are
 * the replication contract — a rewritten file makes every offset a lie). Rotation
 * instead: the active segment accrues up to TRIM_KEEP beats, then seals and the next
 * segment starts; sealed segments are born_sealed-shaped bytes the pipe already knows
 * how to carry. Audit continuity is the segment sequence itself.
 */
function activeSegmentPath(homeDir: string, instanceId: string, nowMs = Date.now()): string {
  safeInstance(instanceId);
  // wave-5 P2b (time-window rotation): window naming is deterministic — the pipe can
  // tell sealed-from-active by clock alone, and replication lag is bounded by the
  // window (5min << 30min TTL) instead of by beat cadence. Count-based rotation made
  // lag a function of heartbeat frequency — a slow-beating instance would replicate
  // nothing for hours and fencing would read dead-but-alive.
  const WINDOW_MS = 5 * 60 * 1000;
  const w = Math.floor(nowMs / WINDOW_MS);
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
    trimStream(homeDir, instance.identity.instance_id);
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
  trimStream(homeDir, identity.device_id);
  return signed;
}

function trimStream(homeDir: string, instanceId: string): void {
  const p = streamPath(homeDir, instanceId);
  try {
    const lines = fs.readFileSync(p, 'utf8').split('\n').filter((l) => l.trim().length > 0);
    if (lines.length <= TRIM_KEEP) return;
    const kept = lines.slice(-TRIM_KEEP);
    // summary line preserves the audit window before trimming — coordination history
    // auditable, heartbeat dust not immortal
    const first = JSON.parse(lines[0]) as PresenceBeat;
    const summary = JSON.stringify({ summary: true, instance_id: instanceId, trimmed_before: first.wall_iso, trimmed_count: lines.length - TRIM_KEEP });
    fs.writeFileSync(p, summary + '\n' + kept.join('\n') + '\n');
  } catch {
    // trim failure is cost, never correctness — next beat retries
  }
}

export interface InstanceLiveness {
  readonly instance_id: string;
  readonly verdict: FreshnessVerdict;
  readonly last_beat_iso?: string;
  readonly quarantined: boolean;
  readonly quarantine_reason?: string;
}

/**
 * Read liveness evidence for every instance stream. knownInstanceIds is the sybil
 * admission surface: instances outside the set quarantine out of fencing computation.
 * nowMs is the READER's clock — freshness is the reader's judgment, never the writer's.
 */
export function scanLiveness(homeDir: string, knownInstanceIds: ReadonlySet<string>, nowMs = Date.now(), freshWindowMs = 30 * 60 * 1000): InstanceLiveness[] {
  const out: InstanceLiveness[] = [];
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
    const lines: string[] = [];
    for (const f of (grouped.get(instanceId) ?? []).sort()) {
      try {
        lines.push(...fs.readFileSync(path.join(presenceDir(homeDir), f), 'utf8').split('\n').filter((l) => l.trim().length > 0));
      } catch { /* unreadable segment — skipped, absence visible downstream */ }
    }
    for (const f of (inboxGrouped.get(instanceId) ?? []).sort()) {
      const digestFile = inboxDigest.get(`${instanceId}/${f}`);
      if (!digestFile) continue;
      try {
        lines.push(...fs.readFileSync(digestFile, 'utf8').split('\n').filter((l) => l.trim().length > 0));
      } catch { /* inbox bytes missing — waterline re-pulls; absence stays visible */ }
    }
    let lastBeat: PresenceBeat | null = null;
    let forgerySeen = false;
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
        if (!verifyCanonicalObjectSignature(rec as never, rec.public_key_spki_b64)) {
          forgerySeen = true;
          continue;
        }
        // S1.3 two-hop chain verification for cert-carrying beats: hop1 cert signature
        // valid against issuer device pubkey, hop2 cert binds exactly this instance and
        // this key (verifyInstanceCert enforces both). A beat whose cert fails is not a
        // heartbeat — it is forgery evidence in the stream, same surface as any other
        // signature failure (MEDIUM-3 consumer closure: presence path enforced HERE).
        if (rec.instance_cert !== undefined) {
          const certVerdict = verifyInstanceCert(rec.instance_cert, rec.instance_id);
          if (certVerdict.kind !== 'valid') {
            forgerySeen = true;
            continue;
          }
        }
        lastBeat = rec;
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
    const quarantined = !admitted || forgerySeen;
    // forgery evidence outranks admission failure in the reason surface: a stream
    // bearing forged beats is active malice evidence, while unknown-instance is mere
    // absence of admission — the operator reads the more specific signal first
    const reason = forgerySeen
      ? 'forgery evidence in stream — signer/claimant mismatch or bad signature'
      : !admitted
        ? 'unknown instance — no cert chain to a pinned device (sybil admission)'
        : undefined;
    if (!lastBeat) {
      out.push({ instance_id: instanceId, verdict: { kind: 'no_evidence' }, quarantined, quarantine_reason: reason });
      continue;
    }
    const beatMs = Date.parse(lastBeat.wall_iso);
    const delta = nowMs - beatMs;
    let verdict: FreshnessVerdict;
    if (Number.isNaN(beatMs)) verdict = { kind: 'no_evidence' };
    else if (delta < -SKEW_TOLERANCE_MS) verdict = { kind: 'clock_manipulation', future_by_ms: -delta };
    else if (delta <= freshWindowMs) verdict = { kind: 'fresh', age_ms: Math.max(0, delta) };
    else verdict = { kind: 'stale', age_ms: delta };
    out.push({ instance_id: instanceId, verdict, last_beat_iso: lastBeat.wall_iso, quarantined, quarantine_reason: reason });
  }
  return out;
}

/**
 * Claim fencing evidence: a claim is lease-live AND holder-presence-live. The output is
 * evidence-shaped by design — never a truth claim about the holder being alive.
 */
export function fenceAnnotation(holderInstanceId: string, liveness: readonly InstanceLiveness[]): string {
  // quarantine is explicit evidence, never conflated with absence (round-6 prescription-b):
  // a sybil/forged stream and a missing stream are different facts and read differently
  const quar = liveness.find((l) => l.instance_id === holderInstanceId && l.quarantined);
  if (quar) {
    return `presence: stream QUARANTINED (${quar.quarantine_reason ?? 'admission failure'}) — holder liveness UNKNOWN`;
  }
  const found = liveness.find((l) => l.instance_id === holderInstanceId && !l.quarantined);
  if (!found) return 'presence: no data — heartbeat stream absent or unreplicated (federation not wired), holder liveness UNKNOWN';
  switch (found.verdict.kind) {
    case 'fresh': {
      const mins = Math.round(found.verdict.age_ms / 60000);
      return `last heartbeat ${mins} min ago`;
    }
    case 'stale': {
      const mins = Math.round(found.verdict.age_ms / 60000);
      return `last heartbeat ${mins} min ago (stale)`;
    }
    case 'clock_manipulation':
      return 'clock-manipulation evidence — heartbeat future-dated beyond skew tolerance';
    default:
      return 'presence: no data — heartbeat stream absent or unreplicated (federation not wired), holder liveness UNKNOWN';
  }
}
