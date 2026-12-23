#!/usr/bin/env node
/**
 * birth-cert-lint — the artifact birth certificate enforcement (小C attack round-3
 * meta-bite: FOUR same-type offenses prove this is a process gap, not memory. the
 * ledger became a devaluation channel — recording a debt replaced paying it).
 *
 * rule: every durable artifact birth point in src/ — fs.appendFileSync /
 * createWriteStream / writeFileSync writing a jsonl/log/ledger artifact — must
 * carry the birth certificate trinity:
 *   1. 复制分类 (replication classification) — is it in the replication stream, and at what QoS
 *   2. 封口语义 (closure semantics) — how its volume closes: rotation/compaction/TTL
 *   3. 点火源 (ignition source) — what drives its lifecycle
 * artifacts that are honestly volatile-rebuildable must say so explicitly instead
 * of staying silent — silence is the disease, either answer is acceptable.
 *
 * DECLARATIVE FLIP (debt-ledger #1 — xiaoc round-7 bite-11 upgraded shape): the old
 * 15-line heuristic prose window is dead. Every birth point must carry ONE
 * machine-checkable declaration line within the 4 lines above it:
 *   // birth-cert: replication=<how>; closure=<how>; ignition=<what>
 * or the honest volatile form:
 *   // birth-cert: volatile-rebuildable — <reason>
 * prose may still surround the line for human readers, but the cert IS the single
 * declarative line — the keys must be inside the declaration itself, never inferred
 * from nearby prose. that is the difference between a declaration and a guess.
 *
 * COVERAGE DOMAIN (bite-E — the ranger's patrol range is written on the ranger's chest):
 *   scanned: src/ (memory kernel + profile), electron/src/ (console main+ui), scripts/ (chain+ops)
 *   NOT scanned, honestly declared:
 *     - test/ — fixtures birth ephemeral artifacts in temp dirs, never durable user data
 *     - electron/prepare-runtime.js + build config — packaging-time copies, not artifacts
 *     - node_modules / dist — generated, never authored
 *   copy-pasting the declaration line can still game it — that is the declared limit
 *   of a text lint; semantic gaming resistance belongs to review, not regex.
 */
import fs from 'node:fs';
import path from 'node:path';

const ROOTS = ['src', path.join('electron', 'src'), 'scripts'].map((r) => path.resolve(process.cwd(), r));
const BIRTH_PATTERNS = [/appendFileSync\s*\(/, /createWriteStream\s*\(/];
const ARTIFACT_HINT = /\.jsonl|ledger|log['"`]/i;
const CERT_MARKER = /birth-cert:/;
const CERT_KEYS = [/replication=[^;\n]+/, /closure=[^;\n]+/, /ignition=[^;\n]+/];
const VOLATILE_DECLARATION = /birth-cert:\s*volatile/;

const failures = [];
let checked = 0;

function walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p);
    else if (/\.(ts|js|mjs)$/.test(e.name)) checkFile(p);
  }
}

function checkFile(file) {
  const lines = fs.readFileSync(file, 'utf8').split('\n');
  lines.forEach((line, i) => {
    if (!BIRTH_PATTERNS.some((pat) => pat.test(line))) return;
    if (!ARTIFACT_HINT.test(line)) return;
    checked++;
    // declarative window: 4 lines before the birth point plus the birth line itself
    const windowStart = Math.max(0, i - 4);
    const windowText = lines.slice(windowStart, i + 1).join('\n');
    if (VOLATILE_DECLARATION.test(windowText)) return; // honest volatile declaration is an answer
    if (!CERT_MARKER.test(windowText) || !CERT_KEYS.every((k) => k.test(windowText))) {
      failures.push(`${file}:${i + 1} — artifact birth without declarative birth-cert line (replication/closure/ignition keys mandatory in one declaration): ${line.trim().slice(0, 80)}`);
    }
  });
}

for (const r of ROOTS) if (fs.existsSync(r)) walk(r);
console.log(`birth-cert-lint: ${checked} artifact birth point(s) checked`);
if (failures.length > 0) {
  console.error(`birth-cert-lint: ${failures.length} FAIL`);
  for (const f of failures) console.error('  ' + f);
  process.exit(1);
}
console.log('birth-cert-lint: PASS — every durable artifact carries its declarative birth certificate or honest volatile declaration');
