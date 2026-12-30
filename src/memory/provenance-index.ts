/**
 * Bidirectional Stream <-> Memory/Playbook Provenance Index
 * (docs/specs/stream-memory-provenance.md).
 *
 * Folds home-scoped `stream-provenance.jsonl` into an in-memory cache keyed by
 * file mtimeMs + size, enforces strict `visibleSpaces` isolation on every lookup,
 * and compacts the append-only ledger atomically once it exceeds the line threshold.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { StreamStore } from './stream-store.js';

export type ProvenanceOrigin = 'distill' | 'direct_write' | 'direct_update' | 'projection';

export interface ProvenanceRecord {
  readonly at: string;
  readonly origin: ProvenanceOrigin;
  readonly beacon: string;
  readonly space: string;
  readonly born_ids: readonly string[];
  readonly updated_ids: readonly string[];
  readonly source_entry_ids: readonly string[];
  readonly bucket?: string;
}

export type StreamEntryLiveStatus = 'available' | 'shredded' | 'not_local';

export interface ProvenanceSourceEntryStatus {
  readonly entry_id: string;
  readonly status: StreamEntryLiveStatus;
}

export interface ProvenanceStreamRef {
  readonly origin: ProvenanceOrigin;
  readonly at: string;
  readonly beacon: string;
  readonly space: string;
  readonly source_entries: readonly ProvenanceSourceEntryStatus[];
}

export interface ProvenanceArtifactLink {
  readonly memory_id: string;
  readonly space: string;
  readonly origin: ProvenanceOrigin;
  readonly at: string;
  readonly beacon: string;
  readonly source_entry_ids: readonly string[];
  readonly status: 'active' | 'forgotten';
}

export interface MemoryProvenanceResult {
  readonly born_from: ProvenanceStreamRef | null;
  readonly updated_from: readonly ProvenanceStreamRef[];
}

export interface StreamProvenanceResult {
  readonly born: readonly ProvenanceArtifactLink[];
  readonly updated: readonly ProvenanceArtifactLink[];
}

export interface ProvenanceSyncTuple {
  readonly space: string;
  readonly memory_id: string;
  readonly beacon: string;
  readonly entry_id: string;
  readonly origin: ProvenanceOrigin;
  readonly at: string;
  readonly kind: 'born' | 'updated';
}

export const PROVENANCE_FILENAME = 'stream-provenance.jsonl';
export const PROVENANCE_COMPACT_THRESHOLD = 2000;

const VALID_ORIGINS = new Set<ProvenanceOrigin>(['distill', 'direct_write', 'direct_update', 'projection']);

interface CachedLedger {
  readonly mtimeMs: number;
  readonly size: number;
  readonly lineCount: number;
  readonly records: readonly ProvenanceRecord[];
}

const ledgerCache = new Map<string, CachedLedger>();
const nextCompactAtLine = new Map<string, number>();

export function provenanceLedgerPath(homeDir: string): string {
  return path.join(homeDir, PROVENANCE_FILENAME);
}

function normalizeRecord(raw: unknown): ProvenanceRecord | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  const at = typeof obj.at === 'string' && obj.at.length > 0 ? obj.at : new Date(0).toISOString();
  const rawOrigin = typeof obj.origin === 'string' && VALID_ORIGINS.has(obj.origin as ProvenanceOrigin)
    ? (obj.origin as ProvenanceOrigin)
    : 'distill';
  const beacon = typeof obj.beacon === 'string' ? obj.beacon : '';
  const space = typeof obj.space === 'string' && obj.space.trim().length > 0 ? obj.space.trim() : 'bank';
  const rawBorn = Array.isArray(obj.born_ids)
    ? obj.born_ids
    : Array.isArray(obj.memory_ids)
      ? obj.memory_ids
      : [];
  const rawUpdated = Array.isArray(obj.updated_ids) ? obj.updated_ids : [];
  const rawSource = Array.isArray(obj.source_entry_ids) ? obj.source_entry_ids : [];
  const born_ids = rawBorn.filter((x): x is string => typeof x === 'string' && x.length > 0);
  const updated_ids = rawUpdated.filter((x): x is string => typeof x === 'string' && x.length > 0);
  const source_entry_ids = rawSource.filter((x): x is string => typeof x === 'string' && x.length > 0);
  if (born_ids.length === 0 && updated_ids.length === 0 && source_entry_ids.length === 0) {
    return null;
  }
  return {
    at,
    origin: rawOrigin,
    beacon,
    space,
    born_ids,
    updated_ids,
    source_entry_ids,
    ...(typeof obj.bucket === 'string' ? { bucket: obj.bucket } : {}),
  };
}

function loadLedger(homeDir: string): { records: readonly ProvenanceRecord[]; lineCount: number } {
  const filePath = provenanceLedgerPath(homeDir);
  let stat: fs.Stats;
  try {
    stat = fs.statSync(filePath);
  } catch {
    ledgerCache.delete(filePath);
    return { records: [], lineCount: 0 };
  }
  const cached = ledgerCache.get(filePath);
  if (cached && cached.mtimeMs === stat.mtimeMs && cached.size === stat.size) {
    return { records: cached.records, lineCount: cached.lineCount };
  }
  let raw: string;
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch {
    return { records: [], lineCount: 0 };
  }
  const lines = raw.split('\n');
  const records: ProvenanceRecord[] = [];
  let nonEmpty = 0;
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    nonEmpty += 1;
    // Per-line try/catch skips concurrent-append partial writes or truncated tail lines cleanly.
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const rec = normalizeRecord(parsed);
      if (rec) records.push(rec);
    } catch {
      // skip malformed/truncated line
    }
  }
  ledgerCache.set(filePath, { mtimeMs: stat.mtimeMs, size: stat.size, lineCount: nonEmpty, records });
  return { records, lineCount: nonEmpty };
}

function dedupeKey(rec: ProvenanceRecord): string {
  return JSON.stringify([
    rec.origin,
    rec.beacon,
    rec.space,
    [...rec.born_ids].sort(),
    [...rec.updated_ids].sort(),
    [...rec.source_entry_ids].sort(),
  ]);
}

export function compactProvenanceLedger(homeDir: string): { before: number; after: number } {
  const filePath = provenanceLedgerPath(homeDir);
  const { records, lineCount } = loadLedger(homeDir);
  const seen = new Set<string>();
  const compacted: ProvenanceRecord[] = [];
  for (const rec of records) {
    const k = dedupeKey(rec);
    if (seen.has(k)) continue;
    seen.add(k);
    compacted.push(rec);
  }
  const tmpPath = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  try {
    const body = compacted.map((r) => JSON.stringify(r)).join('\n') + (compacted.length > 0 ? '\n' : '');
    fs.writeFileSync(tmpPath, body, { mode: 0o600 });
    fs.renameSync(tmpPath, filePath);
    ledgerCache.delete(filePath);
  } finally {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // best-effort tempfile cleanup
    }
  }
  return { before: lineCount, after: compacted.length };
}

export function appendProvenanceRecord(
  homeDir: string,
  input: Omit<ProvenanceRecord, 'at'> & { readonly at?: string },
  options: { readonly compactThreshold?: number } = {},
): void {
  const rec: ProvenanceRecord = {
    at: input.at ?? new Date().toISOString(),
    origin: input.origin,
    beacon: input.beacon,
    space: input.space || 'bank',
    born_ids: [...new Set(input.born_ids)],
    updated_ids: [...new Set(input.updated_ids)],
    source_entry_ids: [...new Set(input.source_entry_ids)],
    ...(input.bucket ? { bucket: input.bucket } : {}),
  };
  if (rec.born_ids.length === 0 && rec.updated_ids.length === 0 && rec.source_entry_ids.length === 0) {
    return;
  }
  const filePath = provenanceLedgerPath(homeDir);
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const line = JSON.stringify(rec) + '\n';
  // birth-cert: replication=home-scoped-default-optional-opaque-id-tuples-low-qos; closure=atomic-compact-above-2000-lines; ignition=memory-write-update-playbook-distill
  fs.appendFileSync(filePath, line, { mode: 0o600 });
  ledgerCache.delete(filePath);

  const threshold = options.compactThreshold ?? PROVENANCE_COMPACT_THRESHOLD;
  if (threshold > 0) {
    const { lineCount } = loadLedger(homeDir);
    const effectiveTrigger = Math.max(threshold, nextCompactAtLine.get(filePath) ?? threshold);
    if (lineCount > effectiveTrigger) {
      try {
        const res = compactProvenanceLedger(homeDir);
        const growthMargin = Math.max(100, Math.floor(threshold / 4));
        nextCompactAtLine.set(filePath, Math.max(threshold, res.after + growthMargin));
      } catch {
        // compaction failure must never fail the caller's write path
      }
    }
  }
}

function resolveStreamEntryStatus(
  store: StreamStore | null,
  beaconEntryIds: Map<string, Set<string>>,
  beacon: string,
  entryId: string,
): StreamEntryLiveStatus {
  if (!store) return 'not_local';
  let known = beaconEntryIds.get(beacon);
  if (!known) {
    try {
      known = new Set(store.entriesOf(beacon).map((e) => e.entry_id));
    } catch {
      known = new Set();
    }
    beaconEntryIds.set(beacon, known);
  }
  if (!known.has(entryId)) return 'not_local';
  try {
    return store.hasKey(entryId) ? 'available' : 'shredded';
  } catch {
    return 'shredded';
  }
}

export function lookupByMemory(
  homeDir: string,
  visibleSpaces: readonly string[],
  memoryId: string,
  options: { readonly store?: StreamStore | null } = {},
): MemoryProvenanceResult {
  const allowed = new Set(visibleSpaces);
  if (allowed.size === 0 || !memoryId) {
    return { born_from: null, updated_from: [] };
  }
  const { records } = loadLedger(homeDir);
  let store: StreamStore | null = options.store !== undefined ? options.store : null;
  if (options.store === undefined) {
    try {
      store = new StreamStore(homeDir);
    } catch {
      store = null;
    }
  }
  const beaconCache = new Map<string, Set<string>>();

  let bornFrom: ProvenanceStreamRef | null = null;
  const updatedFrom: ProvenanceStreamRef[] = [];

  for (const rec of records) {
    if (!allowed.has(rec.space)) continue;
    const isBorn = rec.born_ids.includes(memoryId);
    const isUpdated = rec.updated_ids.includes(memoryId);
    if (!isBorn && !isUpdated) continue;

    const sourceEntries: ProvenanceSourceEntryStatus[] = rec.source_entry_ids.map((eid) => ({
      entry_id: eid,
      status: resolveStreamEntryStatus(store, beaconCache, rec.beacon, eid),
    }));
    const ref: ProvenanceStreamRef = {
      origin: rec.origin,
      at: rec.at,
      beacon: rec.beacon,
      space: rec.space,
      source_entries: sourceEntries,
    };

    if (isBorn && bornFrom === null) {
      bornFrom = ref;
    } else if (isUpdated) {
      updatedFrom.push(ref);
    } else if (isBorn && bornFrom !== null) {
      // Multi-bank mirrored birth of the same memory_id shares origin+beacon; don't
      // pollute updated_from with sibling bank copies of the original birth.
      if (ref.origin !== bornFrom.origin || ref.beacon !== bornFrom.beacon) {
        updatedFrom.push(ref);
      }
    }
  }

  return { born_from: bornFrom, updated_from: updatedFrom };
}

export function lookupByStream(
  homeDir: string,
  visibleSpaces: readonly string[],
  query: { readonly beacon?: string; readonly entry_id?: string },
  options: { readonly statusResolver?: (space: string, memoryId: string) => 'active' | 'forgotten' } = {},
): StreamProvenanceResult {
  const allowed = new Set(visibleSpaces);
  const wantBeacon = typeof query.beacon === 'string' && query.beacon.trim().length > 0 ? query.beacon.trim() : null;
  const wantEntryId = typeof query.entry_id === 'string' && query.entry_id.trim().length > 0 ? query.entry_id.trim() : null;
  if (allowed.size === 0 || (!wantBeacon && !wantEntryId)) {
    return { born: [], updated: [] };
  }

  const { records } = loadLedger(homeDir);
  const born: ProvenanceArtifactLink[] = [];
  const updated: ProvenanceArtifactLink[] = [];
  const seenBorn = new Set<string>();
  const seenUpdated = new Set<string>();

  for (const rec of records) {
    if (!allowed.has(rec.space)) continue;
    if (wantBeacon && rec.beacon !== wantBeacon) continue;
    if (wantEntryId && !rec.source_entry_ids.includes(wantEntryId)) continue;

    for (const mid of rec.born_ids) {
      const k = `${rec.space}:${mid}:${rec.beacon}:${rec.at}`;
      if (seenBorn.has(k)) continue;
      seenBorn.add(k);
      const status = options.statusResolver ? options.statusResolver(rec.space, mid) : 'active';
      born.push({
        memory_id: mid,
        space: rec.space,
        origin: rec.origin,
        at: rec.at,
        beacon: rec.beacon,
        source_entry_ids: rec.source_entry_ids,
        status,
      });
    }
    for (const mid of rec.updated_ids) {
      const k = `${rec.space}:${mid}:${rec.beacon}:${rec.at}`;
      if (seenUpdated.has(k)) continue;
      seenUpdated.add(k);
      const status = options.statusResolver ? options.statusResolver(rec.space, mid) : 'active';
      updated.push({
        memory_id: mid,
        space: rec.space,
        origin: rec.origin,
        at: rec.at,
        beacon: rec.beacon,
        source_entry_ids: rec.source_entry_ids,
        status,
      });
    }
  }

  return { born, updated };
}

/**
 * Export opaque provenance tuples for optional low-QoS cross-device sync.
 * Carries zero local filesystem paths (location-nonreplication compliant).
 */
export function exportProvenanceSyncTuples(
  homeDir: string,
  visibleSpaces: readonly string[],
): ProvenanceSyncTuple[] {
  const allowed = new Set(visibleSpaces);
  if (allowed.size === 0) return [];
  const { records } = loadLedger(homeDir);
  const seen = new Set<string>();
  const out: ProvenanceSyncTuple[] = [];

  for (const rec of records) {
    if (!allowed.has(rec.space)) continue;
    const entryIds = rec.source_entry_ids.length > 0 ? rec.source_entry_ids : [''];
    for (const mid of rec.born_ids) {
      for (const eid of entryIds) {
        const k = `${rec.space}:born:${mid}:${rec.beacon}:${eid}:${rec.origin}`;
        if (seen.has(k)) continue;
        seen.add(k);
        out.push({
          space: rec.space,
          memory_id: mid,
          beacon: rec.beacon,
          entry_id: eid,
          origin: rec.origin,
          at: rec.at,
          kind: 'born',
        });
      }
    }
    for (const mid of rec.updated_ids) {
      for (const eid of entryIds) {
        const k = `${rec.space}:updated:${mid}:${rec.beacon}:${eid}:${rec.origin}`;
        if (seen.has(k)) continue;
        seen.add(k);
        out.push({
          space: rec.space,
          memory_id: mid,
          beacon: rec.beacon,
          entry_id: eid,
          origin: rec.origin,
          at: rec.at,
          kind: 'updated',
        });
      }
    }
  }
  return out;
}

export function importProvenanceSyncTuples(
  homeDir: string,
  tuples: readonly ProvenanceSyncTuple[],
): { imported: number; skipped: number } {
  const { records } = loadLedger(homeDir);
  const existing = new Set<string>();
  for (const rec of records) {
    const eids = rec.source_entry_ids.length > 0 ? rec.source_entry_ids : [''];
    for (const mid of rec.born_ids) {
      for (const eid of eids) existing.add(`${rec.space}:born:${mid}:${rec.beacon}:${eid}:${rec.origin}`);
    }
    for (const mid of rec.updated_ids) {
      for (const eid of eids) existing.add(`${rec.space}:updated:${mid}:${rec.beacon}:${eid}:${rec.origin}`);
    }
  }
  const newLines: string[] = [];
  let imported = 0;
  let skipped = 0;
  for (const t of tuples) {
    const space = typeof t?.space === 'string' ? t.space.trim() : '';
    if (
      !t ||
      space.length === 0 ||
      space.length > 64 ||
      typeof t.memory_id !== 'string' ||
      t.memory_id.length === 0 ||
      t.memory_id.length > 128 ||
      typeof t.beacon !== 'string' ||
      t.beacon.length > 128 ||
      typeof t.entry_id !== 'string' ||
      t.entry_id.length > 128 ||
      (t.kind !== 'born' && t.kind !== 'updated') ||
      !VALID_ORIGINS.has(t.origin)
    ) {
      skipped += 1;
      continue;
    }
    const k = `${space}:${t.kind}:${t.memory_id}:${t.beacon}:${t.entry_id}:${t.origin}`;
    if (existing.has(k)) {
      skipped += 1;
      continue;
    }
    existing.add(k);
    const rec: ProvenanceRecord = {
      at: typeof t.at === 'string' && t.at.length > 0 && t.at.length <= 64 ? t.at : new Date().toISOString(),
      origin: t.origin,
      beacon: t.beacon,
      space,
      born_ids: t.kind === 'born' ? [t.memory_id] : [],
      updated_ids: t.kind === 'updated' ? [t.memory_id] : [],
      source_entry_ids: t.entry_id ? [t.entry_id] : [],
    };
    newLines.push(JSON.stringify(rec));
    imported += 1;
  }
  if (newLines.length > 0) {
    const filePath = provenanceLedgerPath(homeDir);
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    fs.appendFileSync(filePath, newLines.join('\n') + '\n', { mode: 0o600 });
    ledgerCache.delete(filePath);
    const { lineCount } = loadLedger(homeDir);
    const effectiveTrigger = Math.max(PROVENANCE_COMPACT_THRESHOLD, nextCompactAtLine.get(filePath) ?? PROVENANCE_COMPACT_THRESHOLD);
    if (lineCount > effectiveTrigger) {
      try {
        const res = compactProvenanceLedger(homeDir);
        nextCompactAtLine.set(filePath, Math.max(PROVENANCE_COMPACT_THRESHOLD, res.after + Math.floor(PROVENANCE_COMPACT_THRESHOLD / 4)));
      } catch {
        // compaction failure must never fail tuple import
      }
    }
  }
  return { imported, skipped };
}

/**
 * Rebinds provenance records for a relocated memory from `fromSpace` to `toSpace`.
 * When a batch record references multiple memories, other memories remain in `fromSpace`
 * while the relocated memory's edges move cleanly to `toSpace`.
 */
export function rebindProvenanceSpace(
  homeDir: string,
  memoryId: string,
  fromSpace: string,
  toSpace: string,
): { rebound: number } {
  if (!memoryId || !fromSpace || !toSpace || fromSpace === toSpace) return { rebound: 0 };
  const file = provenanceLedgerPath(homeDir);
  if (!fs.existsSync(file)) return { rebound: 0 };
  const { records } = loadLedger(homeDir);
  const next: ProvenanceRecord[] = [];
  let rebound = 0;

  for (const rec of records) {
    if (rec.space !== fromSpace) {
      next.push(rec);
      continue;
    }
    const hasBorn = rec.born_ids.includes(memoryId);
    const hasUpdated = rec.updated_ids.includes(memoryId);
    if (!hasBorn && !hasUpdated) {
      next.push(rec);
      continue;
    }
    rebound += 1;
    const remBorn = rec.born_ids.filter((id) => id !== memoryId);
    const remUpdated = rec.updated_ids.filter((id) => id !== memoryId);
    if (remBorn.length > 0 || remUpdated.length > 0) {
      next.push({
        ...rec,
        born_ids: remBorn,
        updated_ids: remUpdated,
      });
    }
    next.push({
      ...rec,
      space: toSpace,
      born_ids: hasBorn ? [memoryId] : [],
      updated_ids: hasUpdated ? [memoryId] : [],
    });
  }

  if (rebound === 0) return { rebound: 0 };

  const tmp = `${file}.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  try {
    fs.writeFileSync(tmp, next.map((r) => JSON.stringify(r)).join('\n') + '\n', { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* ignore */ }
    throw err;
  }
  ledgerCache.delete(file);
  nextCompactAtLine.delete(file);
  return { rebound };
}
