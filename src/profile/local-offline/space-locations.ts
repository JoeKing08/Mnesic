/**
 * space-locations.ts — bank-sovereignty v1 §3: operator sovereignty over physical placement.
 *
 * The registry <home>/space-locations.json maps spaceId -> absolute external root path.
 * Doctrine (round-2 signed):
 *  - REGISTRY not symlink: explicit machine-readable declaration. A broken symlink is a
 *    silent empty dir that could trick the system into rebuilding an empty bank; a missing
 *    registry target is a LOUD error at open time ("bank registered at X but unreachable").
 *  - location NEVER replicates (round-2 patch ②): which volume a bank sits on is a pure
 *    local operator decision — this file is home-local and excluded from every sync surface.
 *  - external volume media semantics are the operator's own choice (patch ③): fsync/power-loss
 *    durability of the external volume is outside home discipline — honestly documented,
 *    never discouraged.
 *  - missing root = loud throw, NEVER silent recreate (spec §3 patch ①). The fatal shape is
 *    drive-unmounted-then-quiet-empty-rebuild: the data appears "gone" while actually the
 *    volume is simply absent. Root missing vs root-exists-but-empty are different worlds:
 *    the first is operator-visible failure, the second is intentional fresh placement.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export function spaceLocationsPath(homeDir: string): string {
  return path.join(homeDir, 'space-locations.json');
}

export function loadSpaceLocations(homeDir: string): Record<string, string> {
  const file = spaceLocationsPath(homeDir);
  let rawText: string;
  try {
    rawText = fs.readFileSync(file, 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
      return {};
    }
    throw err;
  }
  const parsed: unknown = JSON.parse(rawText);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`space-locations.json at ${file} is malformed (expected JSON object); refusing to silently ignore external bank roots`);
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
    if (k.startsWith('_') || k === '__proto__' || k === 'constructor' || k === 'prototype') continue; // doctrine comment / prototype guards
    if (typeof v === 'string' && path.isAbsolute(v)) out[k] = v;
  }
  return out;
}

export function saveSpaceLocations(homeDir: string, locations: Record<string, string>): void {
  fs.mkdirSync(homeDir, { recursive: true, mode: 0o700 });
  const file = spaceLocationsPath(homeDir);
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(locations)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    clean[k] = v;
  }
  const payload = {
    _comment: 'spaceId -> absolute external root. home-local operator decision — NEVER replicated, never propagated (bank-sovereignty v1 §3 round-2 patch). Missing root = loud error at open, never silent rebuild.',
    ...clean,
  };
  const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(payload, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch { /* ignore cleanup errors */ }
    throw err;
  }
}

/** resolve the physical root for a space: external registry location wins, in-home default otherwise. */
export function resolveSpaceRoot(homeDir: string, namespaceId: string, spaceId: string): string {
  const locs = loadSpaceLocations(homeDir);
  if (Object.hasOwn(locs, spaceId) && locs[spaceId]) return locs[spaceId];
  return path.join(homeDir, 'namespaces', namespaceId, 'spaces', spaceId);
}

export class SpaceLocationMissingError extends Error {
  constructor(spaceId: string, location: string) {
    super(
      `bank '${spaceId}' is registered at external location '${location}' but that root does not exist — ` +
      `the volume may be unmounted or the path stale after a move. NEVER silently rebuilt empty (bank-sovereignty §3). ` +
      `Remediation: mount the volume, or run 'mns sync rehome --space ${spaceId} --to <new absolute path>' to re-point the registry.`,
    );
    this.name = 'SpaceLocationMissingError';
  }
}

/** open-time discipline: registry-redirected roots must EXIST. Throws loud; never creates. */
export function assertExternalRootPresent(homeDir: string, spaceId: string): void {
  const locs = loadSpaceLocations(homeDir);
  const ext = Object.hasOwn(locs, spaceId) ? locs[spaceId] : undefined;
  if (ext && !fs.existsSync(ext)) throw new SpaceLocationMissingError(spaceId, ext);
}
