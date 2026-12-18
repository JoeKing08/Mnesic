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

export interface PresenceBeat {
  readonly type: typeof MEM_PRESENCE;
  readonly instance_id: string; // device_id of the beating instance — MUST equal signer
  readonly beat_seq: number;
  readonly wall_iso: string;
  readonly signer_device_id: string;
  readonly public_key_spki_b64: string;
  readonly signature_b64: string;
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

/** Write one self-signed heartbeat. signer must BE the instance — enforced structurally. */
export function beatPresence(homeDir: string, identity: LocalDeviceIdentity, seq: number, wallIso?: string): PresenceBeat {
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
  fs.appendFileSync(streamPath(homeDir, identity.device_id), JSON.stringify(signed) + '\n');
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
    return out;
  }
  for (const f of files) {
    const instanceId = f.replace(/\.jsonl$/, '');
    const lines = fs.readFileSync(path.join(presenceDir(homeDir), f), 'utf8').split('\n').filter((l) => l.trim().length > 0);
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
        lastBeat = rec;
      } catch {
        // malformed line is corruption evidence — skip, never crash the scan
      }
    }
    const quarantined = !knownInstanceIds.has(instanceId) || forgerySeen;
    const reason = !knownInstanceIds.has(instanceId)
      ? 'unknown instance — no cert chain to a pinned device (sybil admission)'
      : forgerySeen
        ? 'forgery evidence in stream — signer/claimant mismatch or bad signature'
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
