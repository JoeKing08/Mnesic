/**
 * calibrate-retrieval — wave-1 A.3 gate item: the evidence-track threshold calibration
 * measurement (signed design docs/specs/evidence-semantics-proto31.md).
 *
 * The design forbids a priori threshold numbers in the codebase: every threshold the
 * evidence gate consumes must be bench-derived. This script measures on the DEV split
 * of retrieval-bench-v3 (test split stays frozen under the hostage protocol):
 *
 *   1. negative-control cosine distribution per embedding model — query vs non-must_hit
 *      entries across dev probes — mean/std for z-score normalization, p99 anchor for
 *      the zscore threshold lower bound
 *   2. coverage-threshold tradeoff curve — recall_at_5 vs caseA/caseB noise across a
 *      threshold grid; the work point is chosen at maximal recall subject to zero caseA
 *   3. single-token coverage cap sweep — same tradeoff restricted to single-token probes
 *   4. query-shape distribution disclosure (LOW-4 duty: a cap calibrated on the wrong
 *      shape distribution is a valid number measuring the wrong object)
 *
 * Output: test/fixtures/retrieval-calibration.json (the artifact the runtime ships)
 * plus a disclosure report on stdout. Requires THP_MEMORY_EMBED_URL for the semantic
 * sections; lexical-only calibration degrades gracefully with null semantic stats.
 *
 * Usage: node scripts/calibrate-retrieval.mjs [--write] [--verbose]
 */
import fs from 'node:fs';
import path from 'node:path';
import url from 'node:url';
import os from 'node:os';
import { rankForInput } from '../dist/src/memory/retrieval.js';
import { embedTexts, loadEmbedCache, saveEmbedCache } from '../dist/src/memory/mcp-server.js';
import { sha256Hex } from '../dist/src/core/canonical.js';

const here = path.dirname(url.fileURLToPath(import.meta.url));
const fixtureDir = path.join(here, '..', 'test', 'fixtures', 'retrieval-bench-v3');
const artifactPath = path.join(here, '..', 'test', 'fixtures', 'retrieval-calibration.json');
const args = process.argv.slice(2);
const write = args.includes('--write');
const verbose = args.includes('--verbose');

const corpus = JSON.parse(fs.readFileSync(path.join(fixtureDir, 'corpus.json'), 'utf8'));
const probes = JSON.parse(fs.readFileSync(path.join(fixtureDir, 'probes-dev.half-xiaob.json'), 'utf8'));
const entries = corpus.map((m) => ({
  trust_tier: 'owner_self',
  superseded: false,
  ...m,
  tags: m.tags ?? [],
}));
const nowMs = Date.parse(entries[0]?.recorded_at ?? new Date().toISOString()) + 30 * 24 * 3600 * 1000;

// ─── embedding channel (same wiring as memory-bench) ────────────────────────────────
const model = process.env.THP_MEMORY_EMBED_MODEL ?? 'Xenova/multilingual-e5-small';
let vecOf = null;
let cosine = null;
if (process.env.THP_MEMORY_EMBED_URL) {
  const cacheHome = process.env.BENCH_CACHE_HOME ?? path.join(os.tmpdir(), 'thp-calib-embed-cache');
  const cache = loadEmbedCache(cacheHome, model);
  const hashOf = (t) => sha256Hex(t);
  const entryTexts = entries.map((e) => `${e.content ?? ''} ${e.tags.join(' ')} ${e.category}`);
  const queries = probes.map((p) => p.query);
  const allTexts = [...new Set([...queries, ...entryTexts])];
  const misses = allTexts.filter((t) => !cache.vectors[hashOf(t)]);
  if (misses.length > 0) {
    console.error(`embedding ${misses.length} texts…`);
    const fetched = await embedTexts(misses);
    if (fetched && fetched.length === misses.length) {
      misses.forEach((t, i) => { cache.vectors[hashOf(t)] = fetched[i]; });
      saveEmbedCache(cacheHome, cache);
    } else {
      console.error('WARNING: embedding endpoint unreachable — semantic calibration sections will be null');
    }
  }
  vecOf = (t) => cache.vectors[hashOf(t)] ?? null;
  cosine = (a, b) => {
    if (!a || !b || a.length !== b.length) return 0;
    let dot = 0, na = 0, nb = 0;
    for (let i = 0; i < a.length; i++) { dot += a[i] * b[i]; na += a[i] * a[i]; nb += b[i] * b[i]; }
    return na > 0 && nb > 0 ? dot / (Math.sqrt(na) * Math.sqrt(nb)) : 0;
  };
}

// ─── query-shape distribution disclosure (LOW-4) ────────────────────────────────────
import { tokenize, queryLengthClass } from '../dist/src/memory/retrieval.js';
const shapeCounts = { single_token: 0, multi_token: 0 };
for (const p of probes) shapeCounts[queryLengthClass(tokenize(p.query))] += 1;
const shapeDisclosure = {
  probes_total: probes.length,
  ...shapeCounts,
  warning: shapeCounts.single_token < 3 ? 'single-token probe population too thin — cap calibration is directional, not final' : null,
};

// ─── 1. negative-control cosine distribution ────────────────────────────────────────
const entryTextOf = (e) => `${e.content ?? ''} ${e.tags.join(' ')} ${e.category}`;
let ncStats = null;
let ncP99z = null;
if (vecOf) {
  const ncCosines = [];
  for (const p of probes) {
    const qv = vecOf(p.query);
    if (!qv) continue;
    for (const e of entries) {
      if (p.must_hit.includes(e.memory_id)) continue;
      ncCosines.push(cosine(qv, vecOf(entryTextOf(e))));
    }
  }
  ncCosines.sort((a, b) => a - b);
  const mean = ncCosines.reduce((a, b) => a + b, 0) / ncCosines.length;
  const variance = ncCosines.reduce((a, b) => a + (b - mean) ** 2, 0) / ncCosines.length;
  const std = Math.sqrt(variance);
  const p99 = ncCosines[Math.floor(ncCosines.length * 0.99)];
  ncStats = { mean: +mean.toFixed(4), std: +std.toFixed(4), n: ncCosines.length, p99_cosine: +p99.toFixed(4) };
  ncP99z = std > 0 ? +((p99 - mean) / std).toFixed(3) : null;
}

// ─── 2./3. threshold tradeoff sweep ─────────────────────────────────────────────────
// scorer factory: cosine similarity per entry text, or null abstention
const semanticScorer = vecOf
  ? (entryText, input) => {
      const a = vecOf(entryText);
      const b = vecOf(input);
      if (!a || !b) return null;
      return cosine(a, b);
    }
  : undefined;

const evaluate = (calibration) => {
  let r5 = 0;
  let caseA = 0;
  let caseB = 0;
  const perProbe = {};
  for (const p of probes) {
    const ranked = rankForInput(entries, p.query, {
      topK: 10,
      nowMs,
      semanticScorer,
      semanticModelId: model,
      calibration,
    });
    const ids = ranked.map((r) => r.entry.memory_id);
    const hit5 = p.must_hit.some((g) => ids.slice(0, 5).includes(g)) ? 1 : 0;
    r5 += hit5;
    const goldBest = Math.max(...ranked.filter((r) => p.must_hit.includes(r.entry.memory_id)).map((r) => r.score.value), -1);
    const nonGoldBest = Math.max(...ranked.filter((r) => !p.must_hit.includes(r.entry.memory_id)).map((r) => r.score.value), 0);
    const noiseAbove = nonGoldBest > goldBest && goldBest >= 0;
    if (noiseAbove && !hit5) caseA += 1;
    if (noiseAbove && hit5) caseB += 1;
    perProbe[p.probe_id] = { hit5, noiseAbove };
  }
  return { recall_at_5: +(r5 / probes.length).toFixed(4), case_a: caseA, case_b: caseB, perProbe };
};

const baseCal = {
  version: 1,
  coverage_threshold_multi: 0.05,
  coverage_cap_single: 0.05,
  zscore_threshold: ncP99z ?? 3,
  semantic_negative_control: ncStats ? { [model]: { mean: ncStats.mean, std: ncStats.std } } : {},
  provenance: 'calibration-sweep',
};

// coverage threshold grid — maximal recall subject to zero caseA, then minimal noise
const grid = [0.02, 0.05, 0.08, 0.12, 0.18, 0.25, 0.35];
const sweep = [];
for (const cov of grid) {
  const r = evaluate({ ...baseCal, coverage_threshold_multi: cov });
  sweep.push({ coverage_threshold: cov, ...{ recall_at_5: r.recall_at_5, case_a: r.case_a, case_b: r.case_b } });
  if (verbose) console.error(`cov=${cov}: recall5=${r.recall_at_5} caseA=${r.case_a} caseB=${r.case_b}`);
}
const zeroA = sweep.filter((r) => r.case_a === 0);
const chosen = (zeroA.length > 0 ? zeroA : sweep).reduce((best, cur) =>
  cur.recall_at_5 > best.recall_at_5 || (cur.recall_at_5 === best.recall_at_5 && cur.coverage_threshold < best.coverage_threshold) ? cur : best);

// single-token cap sweep — only meaningful if single-token probes exist in dev split
const singleProbes = probes.filter((p) => queryLengthClass(tokenize(p.query)) === 'single_token');
const capSweep = [];
if (singleProbes.length > 0) {
  for (const cap of [0.0, 0.05, 0.1, 0.2, 0.5, 1.0]) {
    const r = evaluate({ ...baseCal, coverage_threshold_multi: chosen.coverage_threshold, coverage_cap_single: cap });
    capSweep.push({ cap, recall_at_5: r.recall_at_5, case_a: r.case_a, case_b: r.case_b });
  }
}
const capZeroA = capSweep.filter((r) => r.case_a === 0);
const chosenCap = capSweep.length > 0
  ? (capZeroA.length > 0 ? capZeroA : capSweep).reduce((best, cur) => cur.recall_at_5 >= best.recall_at_5 ? cur : best).cap
  : chosen.coverage_threshold; // no single-token probes — cap defers to the threshold value (directional)

const artifact = {
  version: 1,
  coverage_threshold_multi: chosen.coverage_threshold,
  coverage_cap_single: chosenCap,
  zscore_threshold: ncP99z !== null ? Math.max(ncP99z, 2) : 3,
  semantic_negative_control: ncStats ? { [model]: { mean: ncStats.mean, std: ncStats.std } } : {},
  provenance: `calibrate-retrieval dev-split sweep ${new Date().toISOString()} model=${model} probes=${probes.length}`,
};

const report = {
  artifact,
  negative_control: ncStats,
  negative_control_p99_z: ncP99z,
  query_shape_disclosure: shapeDisclosure,
  coverage_sweep: sweep,
  chosen_coverage: chosen,
  single_token_cap_sweep: capSweep,
  chosen_cap: chosenCap,
  notes: [
    'dev-split only — test split frozen under the hostage protocol',
    'zscore_threshold anchored at negative-control p99 z with floor 2 (below 2 the tail mass is too large for a gate)',
    shapeDisclosure.warning,
  ].filter(Boolean),
};

console.log(JSON.stringify(report, null, 2));
if (write) {
  fs.writeFileSync(artifactPath, `${JSON.stringify(artifact, null, 2)}\n`);
  console.error(`calibration artifact written to ${artifactPath}`);
}
