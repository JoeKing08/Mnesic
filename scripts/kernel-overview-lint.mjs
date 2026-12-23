#!/usr/bin/env node
/**
 * kernel-overview-lint — per-clause mechanical interlock for docs/specs/kernel-overview.md
 * (debt-ledger #3: the honest table was chapter-granular; upstream appends/drift could
 * silently outrun it — a conformance claim without mechanical bite is prose, not proof).
 *
 * three mechanical checks:
 * 1. LEAF COVERAGE: every leaf clause of the vendored upstream contract (### X.Y sections;
 *    chapters without subsections count as their own leaf; X.Y.Z folds into X.Y) must
 *    appear in the first column of some row of the 兑现表 — chapter-level rows do NOT
 *    satisfy coverage for chapters that have subclauses.
 * 2. PROBE EXISTENCE: every backticked test/scripts path in a row's probe column must
 *    exist on disk — a probe reference to a missing file is a vacuum-green citation.
 * 3. STATUS LEGALITY: the status column must carry wired-in-production or
 *    implemented-in-fixture — the two-status ruling (xiaoc attack-r1 bite-5) is mechanical,
 *    not decorative.
 */
import fs from 'node:fs';
import path from 'node:path';

const fail = (msg) => { console.error(`kernel-overview-lint: FAIL — ${msg}`); process.exitCode = 1; };

const contract = fs.readFileSync(path.join('docs/specs/upstream-vendored/universal-distributed-kernel.md'), 'utf8');
const overview = fs.readFileSync('docs/specs/kernel-overview.md', 'utf8');

// ---- leaf clauses of the upstream contract ----
const chapterHasSubs = new Map();
for (const m of contract.matchAll(/^### (\d+)\.(\d+)(?:\.(\d+))?\s/gm)) {
  chapterHasSubs.set(m[1], true);
}
const leaves = new Set();
for (const m of contract.matchAll(/^## (\d+)\.\s/gm)) {
  if (!chapterHasSubs.has(m[1])) leaves.add(m[1]);
}
for (const m of contract.matchAll(/^### (\d+\.\d+)(?:\.\d+)?\s/gm)) {
  leaves.add(m[1]); // X.Y.Z folds into X.Y
}

// ---- rows of the 兑现表 ----
const tableSection = overview.slice(overview.indexOf('## 契约兑现表'));
const tableEnd = tableSection.indexOf('\n## ', 10);
const table = (tableEnd > 0 ? tableSection.slice(0, tableEnd) : tableSection);
const coveredClauses = new Set();
let rowCount = 0;
for (const line of table.split('\n')) {
  if (!line.startsWith('|')) continue;
  const cells = line.split('|').map((c) => c.trim());
  if (cells.length < 4) continue;
  const first = cells[1] ?? '';
  if (!first.includes('§') || first.startsWith('上游条款')) continue;
  if (/^---+$/.test(first) || first === '') continue;
  rowCount++;
  for (const m of first.matchAll(/§(\d+(?:\.\d+)?)/g)) coveredClauses.add(m[1]);
  // status legality
  const status = cells[2] ?? '';
  if (!/wired-in-production|implemented-in-fixture/.test(status)) {
    fail(`row '${first.slice(0, 40)}' status column carries neither legal status: '${status.slice(0, 60)}'`);
  }
  // probe existence
  const probeCell = cells[3] ?? '';
  const probePaths = [...probeCell.matchAll(/`((?:test|scripts)\/[^`]+?)`/g)].map((m) => m[1]);
  if (probePaths.length === 0) {
    fail(`row '${first.slice(0, 40)}' cites zero probe paths — evidence-free rows are exactly what this lint exists to kill`);
  }
  for (const p of probePaths) {
    if (!fs.existsSync(p)) fail(`row '${first.slice(0, 40)}' cites missing probe file: ${p}`);
  }
}

const missing = [...leaves].filter((c) => !coveredClauses.has(c)).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
if (missing.length > 0) {
  fail(`upstream leaf clause(s) without a 兑现表 row: ${missing.join(', ')} — chapter-level rows do not cover subclauses; silence is ambiguity`);
}
if (rowCount === 0) fail('zero table rows parsed — the 兑现表 itself is missing or malformed');
if (!process.exitCode) {
  console.log(`kernel-overview-lint: PASS — ${leaves.size} upstream leaf clauses all row-covered, ${rowCount} rows, all probes exist, statuses legal`);
}
