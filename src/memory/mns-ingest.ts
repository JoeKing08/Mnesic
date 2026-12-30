#!/usr/bin/env node
/**
 * mns-ingest — unified batch ingestion CLI (`mns ingest <source>`).
 *
 * Scans local files or directories into Canonical Event IR, runs the validation gate
 * and canary invariants, prints heterogeneous previews for operator confirmation on new
 * fingerprints, and optionally distills verified streams in ascending chronological order.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sha256Hex } from '../core/canonical.js';
import { LocalOfflineEngine } from '../profile/local-offline/txn-engine.js';
import { MemoryBank } from './bank.js';
import { loadDelegation } from './delegate-init.js';
import { memoryRegistry } from './schema.js';
import { distillEventStreams } from './distiller.js';
import { appendProvenanceRecord } from './provenance-index.js';
import { CanonicalEventStream, CommittedBeaconRecord, EVENT_IR_SCHEMA } from './event-ir.js';
import { StreamStore } from './stream-store.js';
import {
  archiveStreamsToStore,
  loadIngestBatches,
  recordIngestBatchCommit,
  undoIngestBatch,
} from './ingest-stage.js';
import {
  formatIngestionPreview,
  ingestLocalFile,
  ingestPublicUrl,
  invalidateRecipe,
  loadRecipeCache,
  saveRecipeCache,
  SqliteExtractOptions,
} from './ingest.js';

interface DistillConfig {
  url: string;
  model: string;
  key?: string;
  updated_at: string;
}

const DISTILL_CONFIG_FILE = 'distill-config.json';
const INGEST_CURSOR_FILE = 'ingest-cursor.json';

function loadDistillConfig(homeDir: string): DistillConfig | null {
  const p = path.join(homeDir, DISTILL_CONFIG_FILE);
  if (!fs.existsSync(p)) return null;
  try {
    const parsed: unknown = JSON.parse(fs.readFileSync(p, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const cfg = parsed as Record<string, unknown>;
    if (typeof cfg.url !== 'string' || typeof cfg.model !== 'string') return null;
    return {
      url: cfg.url,
      model: cfg.model,
      ...(typeof cfg.key === 'string' && cfg.key.length > 0 ? { key: cfg.key } : {}),
      updated_at: typeof cfg.updated_at === 'string' ? cfg.updated_at : '',
    };
  } catch {
    return null;
  }
}

function saveDistillConfig(homeDir: string, cfg: DistillConfig): void {
  fs.mkdirSync(homeDir, { recursive: true, mode: 0o700 });
  const p = path.join(homeDir, DISTILL_CONFIG_FILE);
  const tmp = `${p}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  // birth-cert: replication=local-volatile-config; closure=single-file-per-home; ignition=operator-distiller-config
  try {
    fs.writeFileSync(tmp, JSON.stringify(cfg, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, p);
  } finally {
    try { fs.rmSync(tmp, { force: true }); } catch { /* best-effort cleanup */ }
  }
}

function loadCursor(homeDir: string): Record<string, string> {
  const p = path.join(homeDir, INGEST_CURSOR_FILE);
  const out = Object.create(null) as Record<string, string>;
  if (!fs.existsSync(p)) return out;
  try {
    const parsed: unknown = JSON.parse(fs.readFileSync(p, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return out;
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      if (typeof v === 'string') out[k] = v;
    }
    return out;
  } catch {
    return out;
  }
}

function saveCursor(homeDir: string, cursor: Record<string, string>): void {
  fs.mkdirSync(homeDir, { recursive: true, mode: 0o700 });
  const p = path.join(homeDir, INGEST_CURSOR_FILE);
  const tmp = `${p}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  // birth-cert: replication=local-volatile-cache; closure=bounded-by-ingested-file-paths; ignition=operator-ingest-cursor
  try {
    fs.writeFileSync(tmp, JSON.stringify(cursor, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, p);
  } finally {
    try { fs.rmSync(tmp, { force: true }); } catch { /* best-effort cleanup */ }
  }
}

function applyDistillConfigToEnv(homeDir: string): boolean {
  const cfg = loadDistillConfig(homeDir);
  if (cfg) {
    if (!process.env.MNS_MEMORY_DISTILL_URL && cfg.url) process.env.MNS_MEMORY_DISTILL_URL = cfg.url;
    if (!process.env.MNS_MEMORY_DISTILL_MODEL && cfg.model) process.env.MNS_MEMORY_DISTILL_MODEL = cfg.model;
    if (!process.env.MNS_MEMORY_DISTILL_KEY && cfg.key) process.env.MNS_MEMORY_DISTILL_KEY = cfg.key;
  }
  return Boolean(process.env.MNS_MEMORY_DISTILL_URL);
}

function usage(): void {
  console.log([
    'Usage:',
    '  mns ingest <file-or-dir-or-url> [--home <dir>] [--confirm] [--archive-stream] [--distill] [--force] [--allow-single-sided] [--sql <select> --role-col <col> --text-col <col>]',
    '  mns ingest config [--home <dir>] [--url <url>] [--model <model>] [--key <key>] [--show] [--test]',
    '  mns ingest batches [--home <dir>] [--json]',
    '  mns ingest undo <batch_id> [--home <dir>]',
    '',
    '  --home <dir>          Mnesic home directory (default ~/.mns)',
    '  --confirm             Confirm new format fingerprints and persist to recipe cache',
    '  --archive-stream      Mechanically encrypt & archive cleaned turns into permanent StreamStore (zero LLM)',
    '  --distill             Run chronological offline distillation into the memory bank',
    '  --force               Re-scan files even if unchanged in the incremental cursor',
    '  --allow-single-sided  Allow single-sided partial exports without tripping canary',
    '  --sql <SELECT ...>    Custom read-only SELECT query for SQLite databases',
    '  --role-col <col>      Role column name for custom SQLite query',
    '  --text-col <col>      Text column name for custom SQLite query',
  ].join('\n'));
}

function collectFiles(target: string): string[] {
  const stat = fs.statSync(target);
  if (stat.isFile()) return [target];
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.(jsonl|ndjson|json|html|htm|txt|md|sqlite|sqlite3|db|vscdb)$/i.test(entry.name)) out.push(full);
    }
  };
  walk(target);
  return out.sort();
}

function loadCommittedBeacons(homeDir: string): Map<string, CommittedBeaconRecord> {
  const map = new Map<string, CommittedBeaconRecord>();
  try {
    const store = new StreamStore(homeDir);
    for (const entry of store.scanAll()) {
      if (!entry.beacon || entry.beacon.endsWith('--collision') || entry.beacon.startsWith('ingest-')) continue;
      const key = `${entry.beacon}#${entry.turn_seq}`;
      const prev = map.get(key);
      if (!prev || (entry.verbatim === true && entry.backfilled !== true)) {
        map.set(key, {
          beacon: entry.beacon,
          verbatim: entry.verbatim,
          ...(entry.backfilled ? { backfilled: true } : {}),
        });
      }
    }
  } catch {
    // Missing or unreadable stream store degrades safely to empty map
  }
  return map;
}

function parseFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  const next = idx !== -1 ? args[idx + 1] : undefined;
  return next !== undefined && !next.startsWith('--') ? next : undefined;
}

async function handleConfig(args: string[], homeDir: string): Promise<void> {
  const url = parseFlag(args, '--url');
  const model = parseFlag(args, '--model');
  const key = parseFlag(args, '--key');
  const doTest = args.includes('--test');
  const existing = loadDistillConfig(homeDir);

  if (url || model || key !== undefined) {
    const next: DistillConfig = {
      url: url ?? existing?.url ?? '',
      model: model ?? existing?.model ?? 'gpt-4o-mini',
      ...(key !== undefined ? (key ? { key } : {}) : (existing?.key ? { key: existing.key } : {})),
      updated_at: new Date().toISOString(),
    };
    if (!next.url) {
      console.error('mns ingest config: --url is required when saving distiller config');
      process.exit(1);
    }
    saveDistillConfig(homeDir, next);
    console.log(JSON.stringify({ ok: true, saved: true, url: next.url, model: next.model, key_present: Boolean(next.key) }));
    if (!doTest) return;
  }

  const effective = loadDistillConfig(homeDir);
  if (doTest) {
    const testUrl = effective?.url || process.env.MNS_MEMORY_DISTILL_URL || '';
    const testModel = effective?.model || process.env.MNS_MEMORY_DISTILL_MODEL || 'gpt-4o-mini';
    const testKey = effective?.key || process.env.MNS_MEMORY_DISTILL_KEY || '';
    if (!testUrl) {
      console.error(JSON.stringify({ ok: false, error: 'no distiller URL configured (use --url or MNS_MEMORY_DISTILL_URL)' }));
      process.exit(1);
    }
    const t0 = Date.now();
    try {
      const res = await fetch(testUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...(testKey ? { authorization: `Bearer ${testKey}` } : {}),
        },
        body: JSON.stringify({
          model: testModel,
          messages: [{ role: 'user', content: 'Reply with [] only.' }],
          max_tokens: 8,
          temperature: 0,
        }),
        signal: AbortSignal.timeout(15000),
      });
      const ms = Date.now() - t0;
      if (!res.ok) {
        console.error(JSON.stringify({ ok: false, status: res.status, latency_ms: ms, error: `HTTP ${res.status}` }));
        process.exit(1);
      }
      console.log(JSON.stringify({ ok: true, status: res.status, latency_ms: ms, model: testModel }));
      return;
    } catch (err) {
      console.error(JSON.stringify({ ok: false, latency_ms: Date.now() - t0, error: err instanceof Error ? err.message : String(err) }));
      process.exit(1);
    }
  }

  // --show or bare `mns ingest config`
  const curUrl = effective?.url || process.env.MNS_MEMORY_DISTILL_URL || '';
  const curModel = effective?.model || process.env.MNS_MEMORY_DISTILL_MODEL || 'gpt-4o-mini';
  const keyPresent = Boolean(effective?.key || process.env.MNS_MEMORY_DISTILL_KEY);
  console.log(JSON.stringify({ configured: Boolean(curUrl), url: curUrl, model: curModel, key_present: keyPresent }));
}

function handleBatches(args: string[], homeDir: string): void {
  const batches = loadIngestBatches(homeDir).slice().reverse();
  if (args.includes('--json')) {
    console.log(JSON.stringify(batches, null, 2));
    return;
  }
  if (batches.length === 0) {
    console.log('No ingest batches recorded.');
    return;
  }
  for (const b of batches) {
    const status = b.undone_at ? `UNDONE@${b.undone_at}` : 'ACTIVE';
    const archCount = b.archived_beacons?.length ?? 0;
    const archPart = archCount > 0 ? `, ${archCount} archived` : '';
    console.log(`${b.batch_id} | ${status} | ${b.written_ids.length} written${archPart} | ${b.created_at} | ${b.target}`);
  }
}

function handleUndo(batchId: string | undefined, homeDir: string): void {
  if (!batchId) {
    console.error('mns ingest undo: missing <batch_id>');
    process.exit(1);
  }
  const res = undoIngestBatch(homeDir, batchId);
  if (!res.ok) {
    console.error(`mns ingest undo: ${res.message}`);
    process.exit(1);
  }
  console.log(res.message);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    usage();
    process.exit(args.length === 0 ? 1 : 0);
  }
  const homeDir = parseFlag(args, '--home') ?? path.join(os.homedir(), '.mns');
  const cmd = args[0];
  if (cmd === 'config') {
    await handleConfig(args.slice(1), homeDir);
    return;
  }
  if (cmd === 'batches') {
    handleBatches(args.slice(1), homeDir);
    return;
  }
  if (cmd === 'undo') {
    handleUndo(args[1] && !args[1].startsWith('--') ? args[1] : undefined, homeDir);
    return;
  }

  const target = cmd;
  const confirm = args.includes('--confirm');
  const doArchiveStream = args.includes('--archive-stream');
  const doDistill = args.includes('--distill');
  const force = args.includes('--force');
  const allowSingleSided = args.includes('--allow-single-sided');
  const sqlQuery = parseFlag(args, '--sql');
  const roleCol = parseFlag(args, '--role-col');
  const textCol = parseFlag(args, '--text-col');
  const idCol = parseFlag(args, '--id-col');
  const tsCol = parseFlag(args, '--ts-col');
  const sqliteOpts: Omit<SqliteExtractOptions, 'sessionId' | 'source'> | undefined = sqlQuery || roleCol || textCol
    ? (() => {
      if (!sqlQuery || !roleCol || !textCol) {
        console.error('mns ingest: --sql, --role-col, and --text-col must all be provided together');
        process.exit(1);
      }
      return {
        query: sqlQuery,
        roleColumn: roleCol,
        textColumn: textCol,
        ...(idCol ? { idColumn: idCol } : {}),
        ...(tsCol ? { tsColumn: tsCol } : {}),
      };
    })()
    : undefined;

  const isUrl = /^https?:\/\//i.test(target);
  if (!isUrl && !fs.existsSync(target)) {
    console.error(`mns ingest: target not found: ${target}`);
    process.exit(1);
  }

  const cache = loadRecipeCache(homeDir);
  const cursor = loadCursor(homeDir);
  const verifiedStreams: CanonicalEventStream[] = [];
  const pendingCursorUpdates: Array<[string, string]> = [];
  let unconfirmed = 0;
  let failed = 0;
  let skippedUnchanged = 0;

  const items: Array<{ label: string; key: string; acquire: () => Promise<{ contentHash: string; res: Awaited<ReturnType<typeof ingestLocalFile>> }> }> = isUrl
    ? [{
      label: target,
      key: target,
      acquire: async () => {
        const res = await ingestPublicUrl(target, { allowSingleSided });
        const contentHash = sha256Hex(`${res.fingerprint}|${res.streams.map((s) => s.events.map((e) => e.locator.source_hash).join('|')).join('|')}`);
        return { contentHash, res };
      },
    }]
    : collectFiles(target).map((f) => {
      const absPath = path.resolve(f);
      return {
        label: f,
        key: absPath,
        acquire: async () => {
          const contentHash = crypto.createHash('sha256').update(fs.readFileSync(absPath)).digest('hex');
          const res = ingestLocalFile(absPath, { allowSingleSided, sqlite: sqliteOpts });
          return { contentHash, res };
        },
      };
    });

  for (const item of items) {
    let acquired: { contentHash: string; res: Awaited<ReturnType<typeof ingestLocalFile>> };
    if (!isUrl) {
      const preHash = crypto.createHash('sha256').update(fs.readFileSync(item.key)).digest('hex');
      if (!force && Object.hasOwn(cursor, item.key) && cursor[item.key] === preHash) {
        skippedUnchanged += 1;
        console.log(`[SKIP unchanged] ${item.label}`);
        continue;
      }
    }
    acquired = await item.acquire();
    const { contentHash, res } = acquired;
    if (isUrl && !force && Object.hasOwn(cursor, item.key) && cursor[item.key] === contentHash) {
      skippedUnchanged += 1;
      console.log(`[SKIP unchanged] ${item.label}`);
      continue;
    }

    const allPassed = res.reports.every((r) => r.passed);
    if (!allPassed) {
      failed += 1;
      invalidateRecipe(homeDir, res.fingerprint);
      console.error(`[FAIL] ${item.label}`);
      for (const r of res.reports) {
        if (!r.passed) console.error(`  reasons: ${r.reasons.join('; ')}`);
      }
      continue;
    }

    const cached = Object.hasOwn(cache, res.fingerprint) ? cache[res.fingerprint] : undefined;
    if (!cached && !confirm) {
      unconfirmed += 1;
      console.log(`[NEW FINGERPRINT ${res.fingerprint}] Operator preview required (re-run with --confirm):`);
      for (const st of res.streams) console.log(formatIngestionPreview(st));
      continue;
    }

    if (!cached && confirm) {
      const ext = path.extname(item.label).toLowerCase();
      cache[res.fingerprint] = {
        fingerprint: res.fingerprint,
        source_kind: ext.replace(/^\./, '') || (isUrl ? 'url' : 'text'),
        shape_hash: res.shape_hash ?? res.fingerprint,
        ir_schema: EVENT_IR_SCHEMA,
        recipe_kind: res.recipe_kind ?? (ext === '.jsonl' || ext === '.ndjson' ? 'jsonl' : ext === '.html' || ext === '.htm' ? 'html' : 'messages_json'),
        confirmed_at: new Date().toISOString(),
      };
      saveRecipeCache(homeDir, cache);
    }

    verifiedStreams.push(...res.streams);
    pendingCursorUpdates.push([item.key, contentHash]);
    console.log(`[OK] ${item.label} -> ${res.streams.length} stream(s), ${res.streams.reduce((n, s) => n + s.events.length, 0)} event(s)`);
  }

  if (doDistill && verifiedStreams.length > 0 && !applyDistillConfigToEnv(homeDir)) {
    console.error('mns ingest: distiller endpoint not configured. Run `mns ingest config --url <endpoint> --model <model> --key <key>` or set MNS_MEMORY_DISTILL_URL.');
    process.exit(1);
  }

  let archivedBeacons: string[] = [];
  if (doArchiveStream && verifiedStreams.length > 0) {
    const arch = archiveStreamsToStore(homeDir, verifiedStreams);
    archivedBeacons = arch.beacons;
    console.log(`[ARCHIVE] ${arch.archived_streams} stream(s), ${arch.archived_turns} turn(s) encrypted to StreamStore (${arch.skipped_replays} replay skipped)`);
    if (!doDistill) {
      if (arch.archived_turns > 0 && archivedBeacons.length > 0) {
        const archBatchId = `ing_${new Date().toISOString().replace(/[-:TZ.]/g, '').slice(0, 14)}_${crypto.randomBytes(2).toString('hex')}`;
        recordIngestBatchCommit(homeDir, {
          batch_id: archBatchId,
          target: isUrl ? target : path.resolve(target),
          source_files: pendingCursorUpdates.map(([k]) => k),
          written_ids: [],
          rejected_count: 0,
          archived_beacons: archivedBeacons,
        });
        console.log(`Archive batch recorded [${archBatchId}] (undoable via \`mns ingest undo ${archBatchId}\`).`);
      }
      for (const [absPath, fileHash] of pendingCursorUpdates) cursor[absPath] = fileHash;
      saveCursor(homeDir, cursor);
    }
  }

  if (doDistill && verifiedStreams.length > 0) {
    const batchId = `ing_${new Date().toISOString().replace(/[-:TZ.]/g, '').slice(0, 14)}_${crypto.randomBytes(2).toString('hex')}`;
    const engine = new LocalOfflineEngine({ homeDir, registry: memoryRegistry() });
    const bank = new MemoryBank(engine);
    const delegation = loadDelegation(homeDir) ?? undefined;
    const committedBeacons = loadCommittedBeacons(homeDir);
    const results = await distillEventStreams(bank, verifiedStreams, {
      originTags: [`batch:${batchId}`],
      committedBeacons,
      ...(delegation ? { delegation } : {}),
    });
    const writtenIds = results.flatMap((r) => r.result.written);
    const updatedIds = results.flatMap((r) => r.result.updated);
    const closedIds = results.flatMap((r) => r.result.closed);
    const rejected = results.reduce((n, r) => n + r.result.rejected.length, 0);
    if (writtenIds.length > 0 || updatedIds.length > 0 || closedIds.length > 0 || archivedBeacons.length > 0) {
      recordIngestBatchCommit(homeDir, {
        batch_id: batchId,
        target: isUrl ? target : path.resolve(target),
        source_files: pendingCursorUpdates.map(([k]) => k),
        written_ids: writtenIds,
        written_entries: writtenIds.map((id) => ({ bank_id: 'bank', memory_id: id })),
        updated_ids: updatedIds,
        closed_ids: closedIds,
        archived_beacons: archivedBeacons,
        rejected_count: rejected,
      });
      if (writtenIds.length > 0 || updatedIds.length > 0 || closedIds.length > 0) {
        try {
          appendProvenanceRecord(homeDir, {
            origin: 'distill',
            beacon: archivedBeacons[0] ?? batchId,
            space: 'bank',
            born_ids: writtenIds,
            updated_ids: [...updatedIds, ...closedIds],
            source_entry_ids: [],
          });
        } catch { /* best-effort provenance */ }
      }
    }
    for (const [absPath, fileHash] of pendingCursorUpdates) cursor[absPath] = fileHash;
    saveCursor(homeDir, cursor);
    console.log(`Distillation complete [${batchId}]: ${results.length} stream(s), ${writtenIds.length} written, ${rejected} rejected${skippedUnchanged ? `, ${skippedUnchanged} unchanged skipped` : ''}`);
  } else if (skippedUnchanged > 0 && verifiedStreams.length === 0 && failed === 0 && unconfirmed === 0) {
    console.log(`All ${skippedUnchanged} file(s) unchanged (use --force to re-scan).`);
  }

  if (failed > 0 || unconfirmed > 0) {
    process.exit(failed > 0 ? 1 : 2);
  }
}

main().catch((err) => {
  console.error(`mns ingest: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
