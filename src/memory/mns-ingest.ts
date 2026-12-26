#!/usr/bin/env node
/**
 * mns-ingest — unified batch ingestion CLI (`mns ingest <source>`).
 *
 * Scans local files or directories into Canonical Event IR, runs the validation gate
 * and canary invariants, prints heterogeneous previews for operator confirmation on new
 * fingerprints, and optionally distills verified streams in ascending chronological order.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../profile/local-offline/txn-engine.js';
import { MemoryBank } from './bank.js';
import { memoryRegistry } from './schema.js';
import { distillEventStreams } from './distiller.js';
import { CanonicalEventStream, EVENT_IR_SCHEMA } from './event-ir.js';
import {
  formatIngestionPreview,
  ingestLocalFile,
  invalidateRecipe,
  loadRecipeCache,
  saveRecipeCache,
} from './ingest.js';

function usage(): void {
  console.log([
    'Usage: mns ingest <file-or-dir> [--home <dir>] [--confirm] [--distill] [--allow-single-sided]',
    '',
    '  --home <dir>          Mnesic home directory (default ~/.mns-memory)',
    '  --confirm             Confirm new format fingerprints and persist to recipe cache',
    '  --distill             Run chronological offline distillation into the memory bank',
    '  --allow-single-sided  Allow single-sided partial exports without tripping canary',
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
      else if (/\.(jsonl|ndjson|json|html|htm|txt|md)$/i.test(entry.name)) out.push(full);
    }
  };
  walk(target);
  return out.sort();
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    usage();
    process.exit(args.length === 0 ? 1 : 0);
  }
  const target = args[0];
  let homeDir = path.join(os.homedir(), '.mns-memory');
  let confirm = false;
  let doDistill = false;
  let allowSingleSided = false;

  for (let i = 1; i < args.length; i += 1) {
    if (args[i] === '--home' && args[i + 1]) {
      homeDir = args[i + 1];
      i += 1;
    } else if (args[i] === '--confirm') {
      confirm = true;
    } else if (args[i] === '--distill') {
      doDistill = true;
    } else if (args[i] === '--allow-single-sided') {
      allowSingleSided = true;
    }
  }

  if (!fs.existsSync(target)) {
    console.error(`mns ingest: target not found: ${target}`);
    process.exit(1);
  }

  const files = collectFiles(target);
  const cache = loadRecipeCache(homeDir);
  const verifiedStreams: CanonicalEventStream[] = [];
  let unconfirmed = 0;
  let failed = 0;

  for (const f of files) {
    const res = ingestLocalFile(f, { allowSingleSided });
    const allPassed = res.reports.every((r) => r.passed);
    if (!allPassed) {
      failed += 1;
      invalidateRecipe(homeDir, res.fingerprint);
      console.error(`[FAIL] ${f}`);
      for (const r of res.reports) {
        if (!r.passed) console.error(`  reasons: ${r.reasons.join('; ')}`);
      }
      continue;
    }

    const cached = cache[res.fingerprint];
    if (!cached && !confirm) {
      unconfirmed += 1;
      console.log(`[NEW FINGERPRINT ${res.fingerprint}] Operator preview required (re-run with --confirm):`);
      for (const st of res.streams) console.log(formatIngestionPreview(st));
      continue;
    }

    if (!cached && confirm) {
      const ext = path.extname(f).toLowerCase();
      cache[res.fingerprint] = {
        fingerprint: res.fingerprint,
        source_kind: ext.replace(/^\./, '') || 'text',
        shape_hash: res.fingerprint,
        ir_schema: EVENT_IR_SCHEMA,
        recipe_kind: ext === '.jsonl' || ext === '.ndjson' ? 'jsonl' : ext === '.html' || ext === '.htm' ? 'html' : 'messages_json',
        confirmed_at: new Date().toISOString(),
      };
      saveRecipeCache(homeDir, cache);
    }

    verifiedStreams.push(...res.streams);
    console.log(`[OK] ${f} -> ${res.streams.length} stream(s), ${res.streams.reduce((n, s) => n + s.events.length, 0)} event(s)`);
  }

  if (doDistill && verifiedStreams.length > 0) {
    const engine = new LocalOfflineEngine({ homeDir, registry: memoryRegistry() });
    const bank = new MemoryBank(engine);
    const results = await distillEventStreams(bank, verifiedStreams);
    const written = results.reduce((n, r) => n + r.result.written.length, 0);
    const rejected = results.reduce((n, r) => n + r.result.rejected.length, 0);
    console.log(`Distillation complete: ${results.length} stream(s), ${written} written, ${rejected} rejected`);
  }

  if (failed > 0 || unconfirmed > 0) {
    process.exit(failed > 0 ? 1 : 2);
  }
}

main().catch((err) => {
  console.error(`mns ingest: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
