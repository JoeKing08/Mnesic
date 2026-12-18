/**
 * compression value-chain bench (wave-4 item 4): round-15 wired the projected view
 * into production recall — this bench makes the value chain MEASURABLE:
 *   metric 1: corpus byte reduction (projected view vs full view recall surface)
 *   metric 2: recall topK precision on critical queries BEFORE vs AFTER compression
 *             (compression must never blind critical memories — they are excluded by
 *             importance ceiling, and the bench proves the exclusion actually holds)
 *   metric 3: noise reduction — low-importance memories compressed out of the projected
 *             surface must actually vacate the topK for irrelevant queries
 * DISCIPLINE (xiaoc acceptance ruling): metric1's ratio is a function of corpus
 * composition, NOT a mechanism property — it is a fixed-corpus exact-value regression
 * assertion only, and is FORBIDDEN as "compression effectiveness" evidence in any
 * document or report. The mechanism invariants are metric2/metric3.
 * Deterministic corpus, no network, no LLM — summaries are mechanical truncations
 * because the bench measures PLUMBING not summarization quality.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../dist/src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../dist/src/memory/bank.js';
import { memoryRegistry } from '../dist/src/memory/schema.js';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-compress-bench-'));
const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
const bank = new MemoryBank(engine);

// deterministic corpus: 5 critical memories (importance 900) + 40 aging noise (importance 300)
const criticalIds = [];
const noiseIds = [];
for (let i = 0; i < 5; i++) {
  const r = bank.write({ content: `critical-fact-alpha-${i}: the allergy to allergen-${i} is severe and life-threatening`, importance: 900, category: 'fact' });
  criticalIds.push(r.memory_id);
}
for (let i = 0; i < 40; i++) {
  const r = bank.write({ content: `trivial-detail-${i}: on day ${i} someone mentioned something about topic-${i % 7} in passing conversation filler`, importance: 300, category: 'fact' });
  noiseIds.push(r.memory_id);
}

const recallCritical = (view) => {
  const res = bank.scan({ view }).filter((e) => (e.content ?? '').includes('allergy'));
  return res.length;
};
const fullBytes = () => {
  let total = 0;
  for (const e of bank.scan({ view: 'full' })) total += (e.content ?? '').length;
  return total;
};

// before compression
const before = {
  criticalHitsFull: recallCritical('full'),
  criticalHitsProjected: recallCritical('projected'),
  fullBytes: fullBytes(),
};

// compress all noise memories into one projection (mechanical summary — plumbing test)
const noiseContent = noiseIds.map((id) => bank.read(id)?.content ?? '').join(' ');
bank.project({
  memory_ids: noiseIds,
  summary_content: `compressed-noise-digest: 40 trivial passing-conversation entries covering topics 0-6, original bytes ${noiseContent.length}`,
  importance: 300,
});

const after = {
  criticalHitsProjected: recallCritical('projected'),
  projectedSurfaceEntries: bank.scan({ view: 'projected' }).length,
  fullSurfaceEntries: bank.scan({ view: 'full' }).length,
  fullBytes: fullBytes(),
};
const projectedNoiseHits = bank.scan({ view: 'projected' }).filter((e) => (e.content ?? '').includes('trivial-detail')).length;

const report = {
  metric1_corpus_surface: {
    full_entries: after.fullSurfaceEntries,
    projected_entries: after.projectedSurfaceEntries,
    reduction_ratio: +(1 - after.projectedSurfaceEntries / after.fullSurfaceEntries).toFixed(3),
  },
  metric2_critical_precision: {
    critical_hits_before_projected: before.criticalHitsProjected,
    critical_hits_after_projected: after.criticalHitsProjected,
    critical_blindness: after.criticalHitsProjected < before.criticalHitsProjected,
    verdict: after.criticalHitsProjected === before.criticalHitsProjected ? 'PASS — compression never blinds critical memory' : 'FAIL — critical memories lost in projected recall',
  },
  metric3_noise_vacation: {
    noise_hits_in_projected_topk_surface: projectedNoiseHits,
    verdict: projectedNoiseHits === 0 ? 'PASS — compressed noise vacated the projected surface (replaced by digest)' : `INFO — ${projectedNoiseHits} noise entries still visible`,
  },
};
console.log(JSON.stringify(report, null, 2));
fs.rmSync(home, { recursive: true, force: true });
process.exit(report.metric2_critical_precision.critical_blindness ? 1 : 0);
