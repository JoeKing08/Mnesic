/**
 * beacons — stream-memory v0.3.1: session beacon issuance and validation.
 *
 * Rescued lineage (user-directed salvage): the envelope-era session_beacon design
 * (mns-sid-<32hex>, 128-bit CSPRNG, never derived from content) returns as the
 * stream's session-attribution mechanism. xiaoc death/life register:
 *  DEAD: operator_verified upgrade path, model_reported/raw_text_pattern verification,
 *        AMBIGUOUS_CLONED anti-merge — the server issues and records the binding at
 *        issuance time; issuance IS verification, after-the-fact log核验 is aimless.
 *  ALIVE: 128-bit CSPRNG, permanent for the session, never content-derived.
 *
 * Security semantics (signed): a beacon is ATTRIBUTION EVIDENCE, never authentication.
 * Forgery degrades attribution quality; it never elevates trust tier — the
 * remote_delegated ceiling is untouched by any beacon shape.
 *
 * Issuance timing (signed): at check-in, never at first write — the write interlock
 * predicate is 'carries a legal beacon', and write-time issuance would self-reference
 * the interlock into a chicken-egg circle.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const LEDGER = 'stream-beacons.jsonl';

export interface BeaconRecord {
  beacon: string;
  session_base: string;
  generation: number;
  issued_at: string;
}

// xiaoc round-9 repair: beacons are born but never died — a settled session's beacon
// stayed interlock-legal forever, and late writes (host clock skew, resurrected edge
// processes with cached beacons) landed in dead generations where no distillation
// window would ever come: immortal verbatim + content never reaching the bank + zero
// error surface. Sessions have life-cycles; attribution credentials must not outlive
// what they attribute. Settlement is a ledger event (append-only stays true):
// settlement lines fold into the cache exactly like issuance lines.
export interface SettlementRecord {
  kind: 'settlement';
  beacon: string;
  settled_at: string;
  reason: 'distilled' | 'permanent_failure';
}

function ledgerPath(homeDir: string): string {
  return path.join(homeDir, LEDGER);
}

// round-2 self-attack repair: the naive shape re-read+re-parsed the WHOLE ledger
// on every interlock check — cost per write grows with library age (the eternal-
// growth family in the CPU dimension, same genus as scanAll). The ledger is
// append-only; cache with (mtimeMs, size) invalidation — one stat per access,
// full parse only when the file actually changed.
interface LedgerCache {
  mtimeMs: number;
  size: number;
  exists: boolean;
  records: BeaconRecord[];
  byBeacon: Map<string, BeaconRecord>;
  bySessionGen: Map<string, BeaconRecord>;
  settled: Map<string, SettlementRecord>;
}
const ledgerCaches = new Map<string, LedgerCache>();

function ledgerCache(homeDir: string): LedgerCache {
  const p = ledgerPath(homeDir);
  let mtimeMs = 0;
  let size = 0;
  let exists = true;
  try {
    const st = fs.statSync(p);
    mtimeMs = st.mtimeMs;
    size = st.size;
  } catch {
    exists = false;
  }
  const hit = ledgerCaches.get(homeDir);
  if (hit && hit.mtimeMs === mtimeMs && hit.size === size && hit.exists === exists) return hit;
  const cache: LedgerCache = {
    mtimeMs,
    size,
    exists,
    records: readLedgerUncached(homeDir),
    byBeacon: new Map(),
    bySessionGen: new Map(),
    settled: new Map(),
  };
  for (const r of cache.records) {
    const asSettlement = r as unknown as SettlementRecord;
    if (asSettlement.kind === 'settlement') {
      cache.settled.set(asSettlement.beacon, asSettlement);
      continue;
    }
    cache.byBeacon.set(r.beacon, r);
    cache.bySessionGen.set(`${r.session_base}\0${r.generation}`, r);
  }
  ledgerCaches.set(homeDir, cache);
  return cache;
}

function readLedgerUncached(homeDir: string): BeaconRecord[] {
  const p = ledgerPath(homeDir);
  if (!fs.existsSync(p)) return [];
  const out: BeaconRecord[] = [];
  for (const raw of fs.readFileSync(p, 'utf8').split('\n')) {
    if (!raw.trim()) continue;
    try {
      const parsed: unknown = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && typeof (parsed as { beacon?: unknown }).beacon === 'string') {
        out.push(parsed as BeaconRecord);
      }
    } catch {
      // Torn-tail or corrupt JSONL line — drop rather than wedging the beacon interlock.
    }
  }
  return out;
}

/** test-only: drop the cached ledger view (external surgery simulation) */
export function invalidateBeaconCache(homeDir: string): void {
  ledgerCaches.delete(homeDir);
}

/** mint or return the existing beacon for one session generation. Idempotent. */
export function beaconForSession(homeDir: string, sessionBase: string, generation: number): BeaconRecord {
  const existing = ledgerCache(homeDir).bySessionGen.get(`${sessionBase}\0${generation}`);
  if (existing) return existing;
  const rec: BeaconRecord = {
    beacon: `mns-sid-${crypto.randomBytes(16).toString('hex')}`,
    session_base: sessionBase,
    generation,
    issued_at: new Date().toISOString(),
  };
  fs.mkdirSync(homeDir, { recursive: true, mode: 0o700 });
  // birth certificate — beacon ledger: 复制分类: local-issuance evidence, rides the
  // sync artifact stream as trust evidence (wave-4 mirror). 封口语义: append-only, one
  // line per session-generation — volume bounded by session count not time; no rotation
  // needed at realistic scale, honest degradation at extreme scale is scan cost never
  // correctness. 点火源: written at CHECK-IN issuance only — no time-shaped lifecycle.
  // birth-cert: replication=sync-artifact-stream-as-trust-evidence; closure=append-only-bounded-by-session-count; ignition=check-in-issuance
  fs.appendFileSync(ledgerPath(homeDir), JSON.stringify(rec) + '\n', { mode: 0o600 });
  invalidateBeaconCache(homeDir);
  return rec;
}

/** validation for the write interlock: the beacon must be one this server issued. */
export function isLegalBeacon(homeDir: string, beacon: string): boolean {
  if (!/^mns-sid-[0-9a-f]{32}$/.test(beacon)) return false;
  return ledgerCache(homeDir).byBeacon.has(beacon);
}

/** lookup for projection: which session generation a beacon belongs to. */
export function beaconLookup(homeDir: string, beacon: string): BeaconRecord | null {
  return ledgerCache(homeDir).byBeacon.get(beacon) ?? null;
}

/** record terminal settlement for a beacon — after this, writes are refused. */
export function settleBeacon(homeDir: string, beacon: string, reason: SettlementRecord['reason']): void {
  const cache = ledgerCache(homeDir);
  if (cache.settled.has(beacon)) return; // idempotent — settlement is state, not event
  const rec: SettlementRecord = { kind: 'settlement', beacon, settled_at: new Date().toISOString(), reason };
  fs.mkdirSync(homeDir, { recursive: true, mode: 0o700 });
  // birth certificate — same ledger artifact as issuance (cert there); the delta:
  // 封口语义 settlement lines share the session-count bound; 点火源 written at
  // stream-close/volatile-settlement events; 复制分类 identical to issuance.
  // birth-cert: replication=sync-artifact-stream-as-trust-evidence; closure=append-only-bounded-by-session-count; ignition=stream-close-settlement
  fs.appendFileSync(ledgerPath(homeDir), JSON.stringify(rec) + '\n', { mode: 0o600 });
  invalidateBeaconCache(homeDir);
}

/** is this beacon past its session's terminal distillation state? */
export function settledBeacon(homeDir: string, beacon: string): SettlementRecord | null {
  return ledgerCache(homeDir).settled.get(beacon) ?? null;
}

/** enumeration for restart-safe continuation recovery (round-19). */
export function listBeacons(homeDir: string): BeaconRecord[] {
  return [...ledgerCache(homeDir).byBeacon.values()];
}
