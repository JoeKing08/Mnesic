/**
 * beacons — stream-memory v0.3.1: session beacon issuance and validation.
 *
 * Rescued lineage (user-directed salvage): the envelope-era session_beacon design
 * (thp-sid-<32hex>, 128-bit CSPRNG, never derived from content) returns as the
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

function ledgerPath(homeDir: string): string {
  return path.join(homeDir, LEDGER);
}

function readLedger(homeDir: string): BeaconRecord[] {
  const p = ledgerPath(homeDir);
  if (!fs.existsSync(p)) return [];
  return fs.readFileSync(p, 'utf8')
    .split('\n')
    .filter((l) => l.trim().length > 0)
    .map((l) => JSON.parse(l) as BeaconRecord);
}

/** mint or return the existing beacon for one session generation. Idempotent. */
export function beaconForSession(homeDir: string, sessionBase: string, generation: number): BeaconRecord {
  const existing = readLedger(homeDir).find((r) => r.session_base === sessionBase && r.generation === generation);
  if (existing) return existing;
  const rec: BeaconRecord = {
    beacon: `thp-sid-${crypto.randomBytes(16).toString('hex')}`,
    session_base: sessionBase,
    generation,
    issued_at: new Date().toISOString(),
  };
  fs.mkdirSync(homeDir, { recursive: true, mode: 0o700 });
  fs.appendFileSync(ledgerPath(homeDir), JSON.stringify(rec) + '\n', { mode: 0o600 });
  return rec;
}

/** validation for the write interlock: the beacon must be one this server issued. */
export function isLegalBeacon(homeDir: string, beacon: string): boolean {
  if (!/^thp-sid-[0-9a-f]{32}$/.test(beacon)) return false;
  return readLedger(homeDir).some((r) => r.beacon === beacon);
}

/** lookup for projection: which session generation a beacon belongs to. */
export function beaconLookup(homeDir: string, beacon: string): BeaconRecord | null {
  return readLedger(homeDir).find((r) => r.beacon === beacon) ?? null;
}
