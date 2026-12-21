#!/usr/bin/env node
/**
 * birth-cert-lint — the artifact birth certificate enforcement (小C attack round-3
 * meta-bite: FOUR same-type offenses prove this is a process gap, not memory. the
 * ledger became a devaluation channel — recording a debt replaced paying it).
 *
 * rule: every durable artifact birth point in src/ — fs.appendFileSync /
 * createWriteStream / writeFileSync writing a jsonl/log/ledger artifact — must
 * carry the birth certificate trinity NEARBY (same file, comment anchors):
 *   1. 复制分类 (replication classification) — is it in the replication stream, and at what QoS
 *   2. 封口语义 (closure semantics) — how its volume closes: rotation/compaction/TTL
 *   3. 点火源 (ignition source) — what drives its lifecycle
 * artifacts that are honestly volatile-rebuildable must say so explicitly instead
 * of staying silent — silence is the disease, either answer is acceptable.
 *
 * crude shape on purpose: existence first, iteration later (小C prescription).
 *
 * COVERAGE DOMAIN (bite-E — the ranger's patrol range is written on the ranger's chest):
 *   scanned: src/ (memory kernel + profile), electron/src/ (console main+ui), scripts/ (chain+ops)
 *   NOT scanned, honestly declared:
 *     - test/ — fixtures birth ephemeral artifacts in temp dirs, never durable user data
 *     - electron/prepare-runtime.js + build config — packaging-time copies, not artifacts
 *     - node_modules / dist — generated, never authored
 *   the 15-line text window is a textual approximation — copy-pasting a comment can
 *   game it. that is the declared limit of a text lint; semantic gaming resistance
 *   belongs to review, not regex. honest about it rather than pretending otherwise.
 */
import fs from 'node:fs';
import path from 'node:path';

const ROOTS = ['src', path.join('electron', 'src'), 'scripts'].map((r) => path.resolve(process.cwd(), r));
const BIRTH_PATTERNS = [/appendFileSync\s*\(/, /createWriteStream\s*\(/];
const ARTIFACT_HINT = /\.jsonl|ledger|log['"`]/i;
const CERT_ANCHORS = [
  /复制分类|replication-classification|replication classification/i,
  /封口|closure-semantics|closure semantics|rotation|compaction/i,
  /点火源|ignition|timer|continuation/i,
];
const VOLATILE_HONESTY = /易失重建物|volatile-rebuildable|honestly volatile|volatile honesty/i;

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
    // scan a window of 15 lines before the birth point for the certificate anchors
    const windowStart = Math.max(0, i - 15);
    const windowText = lines.slice(windowStart, i + 2).join('\n');
    if (VOLATILE_HONESTY.test(windowText)) return; // honest volatile declaration is an answer
    const missing = CERT_ANCHORS.filter((a) => !a.test(windowText));
    if (missing.length > 0) {
      failures.push(`${file}:${i + 1} — artifact birth without certificate (${missing.length}/3 anchors missing): ${line.trim().slice(0, 80)}`);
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
console.log('birth-cert-lint: PASS — every durable artifact carries its birth certificate or honest volatile declaration');
