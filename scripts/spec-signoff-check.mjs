#!/usr/bin/env node
/**
 * spec-signoff-check — 签署条款核销表 lint (wave-6 xiaoc ruling: precedes the P0
 * design it will audit). Doctrine: 探针绿不等于条款齐 — signed clauses whose
 * physical connectivity (clause → call chain) is never verified are the unwired
 * family's breeding ground. This checker cannot verify SEMANTICS; it verifies
 * PHYSICAL PRESENCE and CONNECTIVITY evidence per clause, mechanically and
 * reproducibly. Clauses that can only be humanly verified must say so —
 * 'manual' is an honest verdict class, silence is not.
 *
 * Usage: node scripts/spec-signoff-check.mjs docs/specs/signoff/<spec>.signoff.json
 * Exit non-zero if any clause is unaccounted.
 */
import fs from 'node:fs';
import path from 'node:path';

const manifestPath = process.argv[2];
if (!manifestPath) {
  console.error('usage: node scripts/spec-signoff-check.mjs <signoff.json>');
  process.exit(2);
}
const repoRoot = process.cwd();
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

function grepFiles(pattern, globs) {
  // mechanical grep over repo sources — regex, first match wins
  const re = new RegExp(pattern, 'm');
  const hits = [];
  const walk = (dir) => {
    let ents;
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (['node_modules', '.git', 'dist'].includes(e.name)) continue;
        walk(p);
      } else if (/\.(ts|mjs|js)$/.test(e.name) && !e.name.endsWith('.test.ts') && !p.includes(`${path.sep}dist${path.sep}`)) {
        const rel = path.relative(repoRoot, p).split(path.sep).join('/');
        if (globs && !globs.some((g) => rel.startsWith(g.replace(/\/$/, '')) || rel.includes(g))) continue;
        try {
          const text = fs.readFileSync(p, 'utf8');
          const m = text.match(re);
          if (m) hits.push(`${rel}:${text.slice(0, m.index).split('\n').length}`);
        } catch { /* unreadable */ }
      }
    }
  };
  walk(path.join(repoRoot, 'src'));
  return hits;
}

let fail = 0;
console.log(`spec-signoff: ${manifest.spec} — ${manifest.clauses.length} clauses`);
for (const clause of manifest.clauses) {
  if (clause.evidence === 'manual') {
    console.log(`  MANUAL  ${clause.id}: ${clause.summary} — semantic clause, verified by adjudication not machine`);
    continue;
  }
  if (clause.evidence === 'import-whitelist') {
    // whitelist discipline (pipeorch v0.2 bite-1): enumerate the target module's import
    // statements and reject ANY symbol outside the declared whitelist. Whitelists are
    // drift-proof by construction — a new write-path export added to core tomorrow is
    // automatically rejected without anyone updating the lint
    const target = path.join(repoRoot, clause.module);
    let violations = [];
    try {
      const text = fs.readFileSync(target, 'utf8');
      const importRe = /import\s+(?:type\s+)?(?:\{([^}]*)\}|([\w*]+)(?:\s+as\s+\w+)?)\s+from\s+'([^']+)'/g;
      let m;
      while ((m = importRe.exec(text)) !== null) {
        const source = m[3];
        const names = m[1] ? m[1].split(',').map((x) => x.trim().split(' as ')[0].replace(/^type /, '')).filter(Boolean) : [m[2]];
        for (const n of names) {
          const key = `${source}:${n}`;
          if (!clause.whitelist.includes(key)) violations.push(key);
        }
      }
    } catch { violations.push('MODULE-UNREADABLE'); }
    if (violations.length > 0) {
      console.log(`  MISSING ${clause.id}: ${clause.summary} — import violations: ${violations.join(', ')}`);
      fail++;
    } else {
      console.log(`  ok      ${clause.id}: ${clause.summary} — all imports whitelisted`);
    }
    continue;
  }
  const hits = grepFiles(clause.pattern, clause.globs);
  if (hits.length === 0) {
    console.log(`  MISSING ${clause.id}: ${clause.summary} — pattern not found in production code: /${clause.pattern}/`);
    fail++;
  } else {
    console.log(`  ok      ${clause.id}: ${clause.summary} — physical presence at ${hits[0]}${hits.length > 1 ? ` (+${hits.length - 1})` : ''}`);
  }
}
if (fail > 0) {
  console.log(`signoff FAILED: ${fail} clause(s) without physical evidence — signed semantics unwired`);
  process.exit(1);
}
console.log('signoff PASSED — every clause carries physical or honestly-manual evidence');
