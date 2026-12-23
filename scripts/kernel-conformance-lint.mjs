#!/usr/bin/env node
/**
 * kernel-conformance-lint.mjs — 内核对照文档护林 (round-1 小C signed shape)
 *
 * Two mechanical checks:
 * 1. COVERAGE DIFF MUST BE EMPTY: every clause number in the vendored upstream
 *    contract (at the pinned sha recorded in the conformance doc header) must be
 *    covered by the conformance document — silence on a clause is ambiguity, and
 *    ambiguity in a conformance document is a lie by omission.
 * 2. VOCABULARY PURITY: src/core/ must not carry business vocabulary
 *    (memory/mem_/ThreadPass/mns) — the Pure Core semantic purity clause.
 *    Exemptions are public scars: `// conformance-exempt: <reason>` on the line.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(here, '..');
let failures = 0;
const fail = (msg) => { console.error(`kernel-conformance-lint: FAIL — ${msg}`); failures += 1; };

// ---- 1. clause coverage ----
const contract = fs.readFileSync(path.join(root, 'docs/specs/upstream-vendored/universal-distributed-kernel.md'), 'utf8');
const conformance = fs.readFileSync(path.join(root, 'docs/specs/kernel-conformance-v1.md'), 'utf8');

const clauseIds = new Set();
for (const m of contract.matchAll(/^## (\d+)\.\s/gm)) clauseIds.add(m[1]);
for (const m of contract.matchAll(/^### (\d+\.\d+(?:\.\d+)?)\s/gm)) clauseIds.add(m[1]);
// the trailing unnumbered purity section is covered as §P by convention
clauseIds.add('P');

// xiaoc hunt-s2 round-9: mention-is-not-coverage. The old rule counted any inline §X
// reference anywhere in the document — a drive-by "参见 §3.1" was indistinguishable
// from a clause-by-clause treatment. Structural rule: a clause is covered only when it
// appears in a HEADING line (## ...) — every clause must own a section, exactly as the
// lint's own doctrine demands ("silence on a clause is ambiguity" — and a passing
// mention is silence wearing a citation).
const covered = new Set();
const headingLines = conformance.split('\n').filter((l) => l.startsWith('##'));
const boldItemLines = conformance.split('\n').filter((l) => /^\s*[-*]?\s*\*\*§\d/.test(l));
headingLines.push(...boldItemLines);
// bold clause items (- **§X.Y**) are structural per-clause treatment in list form —
// a drive-by inline mention never starts a line as its own bold anchor (xiaoc hunt-s2 round-9)
for (const line of headingLines) {
  for (const m of line.matchAll(/§(\d+(?:\.\d+(?:\.\d+)?)?)/g)) covered.add(m[1]);
  // bare-number enumeration inside headings: "（含 5.1/5.2）" style — subsection ids
  // carried in the same heading as their parent clause
  for (const m of line.matchAll(/[（(]含?\s*(\d+\.\d+(?:\.\d+)?)(?:\s*\/\s*(\d+\.\d+(?:\.\d+)?))*/g)) {
    if (m[1]) covered.add(m[1]);
    if (m[2]) covered.add(m[2]);
  }
  // slash-enumerated trailing ids: 5.1/5.2 — capture the post-slash id with the parent's prefix
  const slashEnum = line.match(/(\d+)\.(\d+)\s*\/\s*(\d+)/);
  if (slashEnum) covered.add(`${slashEnum[1]}.${slashEnum[3]}`);
}
if (/^## 语义纯度/m.test(conformance)) covered.add('P');

const missing = [...clauseIds].filter((c) => !covered.has(c));
if (missing.length > 0) {
  fail(`conformance doc is silent on contract clause(s): ${missing.join(', ')} — silence is ambiguity, ambiguity is a lie by omission`);
} else {
  console.log(`clause coverage: ${clauseIds.size} clauses, diff empty`);
}

// pin declaration must exist
if (!/contract pin/.test(conformance) || !/eb1b7cf0/.test(conformance)) {
  fail('conformance doc must pin the contract sha it covers — unpinned coverage drifts with upstream appends');
}

// ---- 2. core vocabulary purity ----
const VOCAB = /\b(memory|mem_|ThreadPass|mns|Mnesic)\b/i;
const coreDir = path.join(root, 'src/core');
let vocabHits = 0;
for (const f of fs.readdirSync(coreDir).filter((x) => x.endsWith('.ts'))) {
  const lines = fs.readFileSync(path.join(coreDir, f), 'utf8').split('\n');
  lines.forEach((line, i) => {
    if (VOCAB.test(line) && !line.includes('conformance-exempt')) {
      console.error(`  vocab: src/core/${f}:${i + 1}: ${line.trim().slice(0, 100)}`);
      vocabHits += 1;
    }
  });
}
if (vocabHits > 0) {
  fail(`${vocabHits} business-vocabulary hit(s) in src/core/ — Pure Core semantic purity; exempt publicly with '// conformance-exempt: <reason>' or purify`);
} else {
  console.log('core vocabulary purity: clean');
}

if (failures > 0) process.exit(1);
console.log('kernel-conformance-lint: PASS');
