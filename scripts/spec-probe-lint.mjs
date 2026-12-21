#!/usr/bin/env node
/**
 * spec-probe lint (capstone agenda-3, xiaoc-signed mechanical upgrade):
 * the charter-to-summary metamorphosis makes PROBES the living charter, so this
 * lint guards the guarantee chain mechanically — zero discipline ingredients.
 *
 * Rule 1 (probe-reference integrity): every probe name cited in a transformed
 *   summary spec must exist in the test suite. A rotten reference is a lie in
 *   the document whose entire purpose is never lying — CI RED.
 * Rule 2 (sha freshness, xiaoc main bite): a summary spec carries
 *   `describes-truth-as-of: <sha>`; git-log inspection checks whether src/ or
 *   test/ files moved AFTER that sha. Stale is YELLOW (expiry is acceptable —
 *   NOT KNOWING it expired is not). Yellow exits 2, red exits 1.
 * Rule 3 (whitespace in the table is evidence): the probe cross-reference table
 *   is half-generated — `node scripts/spec-probe-lint.mjs --generate` emits the
 *   skeleton from the test suite; humans write only the doctrine narrative layer.
 *   Generated artifacts cannot drift from the suite by construction.
 *
 * Whitelist: work-queue docs (debt ledgers), verdict archives, and PCA-upstream
 * reference pages are NOT truth-claims about current behavior — exempt by list.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SPECS_DIR = path.join(root, 'docs', 'specs');
const TEST_DIR = path.join(root, 'test');

// documents that are work queues / historical archives / upstream references —
// never behavior truth-claims, exempt from transformation and freshness rules
const EXEMPT = new Set([
  'bank-discovery-debt.md',
  'wave6-inventory.md',
  'signoff',
]);

function isExempt(name) {
  for (const x of EXEMPT) {
    if (name === x || name.startsWith(x)) return true;
  }
  return false;
}

/** extract probe names from the test suite: test('NAME ...') first token */
function collectTestNames() {
  const names = new Set();
  for (const f of fs.readdirSync(TEST_DIR).filter((x) => x.endsWith('.test.ts'))) {
    const text = fs.readFileSync(path.join(TEST_DIR, f), 'utf8');
    for (const m of text.matchAll(/test\(\s*'([^'\n]+)'/g)) {
      names.add(m[1]);
      // also register the leading token (e.g. 'MB-L1' from 'MB-L1 (multi-bank ...')
      const tok = m[1].split(/[\s:(]/)[0];
      if (tok) names.add(tok);
    }
  }
  return names;
}

/** probe citations in a spec: backticked tokens matching common probe shapes */
function citationsOf(text) {
  const out = [];
  for (const m of text.matchAll(/`([A-Z][A-Z0-9]*-(?:L\d+|P\d+|G\d+)[^`]*)`/g)) out.push(m[1]);
  return out;
}

function shaOf(text) {
  const m = /describes-truth-as-of:\s*([0-9a-f]{7,40})/.exec(text);
  return m ? m[1] : null;
}

function gitMovedSince(sha) {
  try {
    const out = execSync(`git log --oneline ${sha}..HEAD -- src test`, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    return out.trim().split('\n').filter(Boolean).length;
  } catch {
    return -1; // sha unknown (e.g. unpushed local only) — cannot verify, honest unknown
  }
}

function main() {
  const generate = process.argv.includes('--generate');
  if (generate) {
    const names = [...collectTestNames()].filter((n) => /^(R\d+|S\d+|MB|DUMP|HARVEST)/.test(n)).sort();
    console.log('| probe | doctrine it locks |');
    console.log('| --- | --- |');
    for (const n of names) console.log(`| \`${n}\` | TODO — doctrine narrative (human layer) |`);
    return;
  }
  const testNames = collectTestNames();
  let red = 0;
  let yellow = 0;
  const files = fs.readdirSync(SPECS_DIR).filter((f) => f.endsWith('.md') && !isExempt(f));
  for (const f of files) {
    const text = fs.readFileSync(path.join(SPECS_DIR, f), 'utf8');
    // archive-bannered design-history documents are never behavior claims — archives
    // cannot expire exactly as history cannot expire
    if (text.includes('档案性质声明')) continue;
    // rule 1: citation integrity — only for transformed summaries (they carry the sha header)
    const sha = shaOf(text);
    if (!sha) continue; // untransformed spec — transformation is the migration, tracked separately
    for (const cite of citationsOf(text)) {
      if (!testNames.has(cite)) {
        console.error(`RED ${f}: cites probe \`${cite}\` which does not exist in the test suite — a rotten reference in a document whose purpose is never lying`);
        red++;
      }
    }
    // rule 2: freshness
    const moved = gitMovedSince(sha);
    if (moved > 0) {
      console.error(`YELLOW ${f}: describes-truth-as-of ${sha.slice(0, 8)} but ${moved} commit(s) touched src/ or test/ since — expiry is acceptable, unknowing expiry is not; re-verify and roll the sha`);
      yellow++;
    } else if (moved === -1) {
      console.error(`YELLOW ${f}: sha ${sha.slice(0, 8)} unknown to git history (unpushed?) — freshness unverifiable, honestly unknown`);
      yellow++;
    }
  }
  if (red > 0) {
    console.error(`spec-probe-lint: ${red} RED — rotten probe citations`);
    process.exit(1);
  }
  if (yellow > 0) {
    console.error(`spec-probe-lint: ${yellow} YELLOW — stale or unverifiable specs`);
    // --ci mode: yellow is tolerated in CI (expiry is acceptable, unknowing expiry is
    // not — but a yellow must never fail the gate, only red does). cross-platform by
    // construction: shell-level exit-code branching died on pwsh runners (CI round-1).
    process.exit(process.argv.includes('--ci') ? 0 : 2);
  }
  console.log('spec-probe-lint: green — citations alive, summaries fresh');
}

main();
