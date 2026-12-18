// lexical negative-control coverage measurement — the legitimate anchor for the
// coverage threshold (xiaoc ruling): distribution of IDF-weighted coverage between
// dev queries and NON-gold entries. p99 anchors the threshold lower bound.
import fs from 'node:fs';
import { tokenize, computeCorpusStats } from '../dist/src/memory/retrieval.js';

const fixtureDir = 'test/fixtures/retrieval-bench-v3';
const corpus = JSON.parse(fs.readFileSync(`${fixtureDir}/corpus.json`, 'utf8'));
const probes = JSON.parse(fs.readFileSync(`${fixtureDir}/probes-dev.half-xiaob.json`, 'utf8'));
const entries = corpus.map((m) => ({ trust_tier: 'owner_self', superseded: false, ...m, tags: m.tags ?? [] }));
const stats = computeCorpusStats(entries);

// replicate the coverage computation from scoreEntryDetailed: idf-weighted fraction
function coverageOf(entry, queryTokens, stats) {
  const entryTokens = tokenize(`${entry.content ?? ''} ${entry.tags.join(' ')} ${entry.category}`);
  let idfSum = 0, idfMatched = 0;
  for (const token of queryTokens) {
    // idf replicated: df0 weighs nothing, else log(1+(size-df+0.5)/(df+0.5))
    const df = stats.df.get(token) ?? 0;
    const w = df === 0 ? 0 : Math.log(1 + (stats.size - df + 0.5) / (df + 0.5));
    idfSum += w;
    if (entryTokens.has(token)) idfMatched += w;
  }
  return idfSum > 0 ? idfMatched / idfSum : 0;
}

const ncCoverages = [];
const goldCoverages = [];
for (const p of probes) {
  const qt = tokenize(p.query);
  for (const e of entries) {
    if (p.must_hit.includes(e.memory_id)) goldCoverages.push(coverageOf(e, qt, stats));
    else ncCoverages.push(coverageOf(e, qt, stats));
  }
}
goldCoverages.sort((a, b) => a - b);
const gn = goldCoverages.length;
const gpct = (q) => goldCoverages[Math.floor(gn * q)];
console.error('GOLD coverage distribution: ' + JSON.stringify({
  n: gn,
  mean: +(goldCoverages.reduce((a, b) => a + b, 0) / gn).toFixed(4),
  p10: +gpct(0.1).toFixed(4),
  p50: +gpct(0.5).toFixed(4),
  min: +goldCoverages[0].toFixed(4),
}));
ncCoverages.sort((a, b) => a - b);
const n = ncCoverages.length;
const pct = (q) => ncCoverages[Math.floor(n * q)];
console.log(JSON.stringify({
  n,
  mean: +(ncCoverages.reduce((a, b) => a + b, 0) / n).toFixed(4),
  p50: +pct(0.5).toFixed(4),
  p90: +pct(0.9).toFixed(4),
  p99: +pct(0.99).toFixed(4),
  max: +ncCoverages[n - 1].toFixed(4),
  zero_share: +(ncCoverages.filter((c) => c === 0).length / n).toFixed(4),
}, null, 1));
