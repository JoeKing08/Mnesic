/**
 * compression×quality interaction bench (wave-5): the compression plumbing bench
 * proved mechanics; THIS bench measures what compression costs retrieval quality.
 * Shape: corpus of retrievable facts with gold probes -> measure recall@5 BEFORE
 * compression -> compress the noise mass -> measure recall@5 AFTER on the projected
 * production view. Quality regression = the honest price of compression, measured
 * rather than asserted.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../dist/src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../dist/src/memory/bank.js';
import { memoryRegistry } from '../dist/src/memory/schema.js';
import { rankForInput } from '../dist/src/memory/retrieval.js';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-compqual-'));
const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
const bank = new MemoryBank(engine);

// gold facts with natural-language probes — quality measurement needs realistic recall shape
const GOLD = [
  { content: 'user is severely allergic to penicillin — stated allergy, life-threatening reaction history', probe: 'penicillin allergy', importance: 900 },
  { content: 'user prefers coffee americano no sugar, drinks it every morning', probe: 'coffee americano', importance: 500 },
  { content: 'project decision: fleet database uses postgres not sqlite, decided after replication pain', probe: 'postgres database decision', importance: 700 },
  { content: 'user appointment: dentist on the 15th of each month, recurring checkup', probe: 'dentist appointment', importance: 400 },
];
const goldIds = [];
for (const g of GOLD) {
  const r = bank.write({ content: g.content, importance: g.importance, category: 'fact' });
  goldIds.push(r.memory_id);
}
// noise mass — compressible low-importance filler sharing domain vocabulary
const noiseIds = [];
for (let i = 0; i < 60; i++) {
  const r = bank.write({
    content: `routine log entry ${i}: system agent checked memory sync status and updated index records for host configuration ${i % 5}`,
    importance: 300, category: 'fact',
  });
  noiseIds.push(r.memory_id);
}

function recallAt5(view) {
  let hits = 0;
  for (const g of GOLD) {
    const entries = bank.scan({ view }).filter((e) => e.content);
    const ranked = rankForInput(entries, g.probe, {});
    const top5 = ranked.slice(0, 5);
    if (top5.some((s) => (s.entry?.content ?? '').includes(g.content.slice(0, 20)))) hits++;
  }
  return hits / GOLD.length;
}

const before = recallAt5('full');
// compress the noise mass — gold facts deliberately NOT covered (importance ceiling discipline)
bank.project({
  memory_ids: noiseIds,
  summary_content: 'compressed digest: 60 routine system log entries about memory sync status checks and index updates — no user facts',
  importance: 300,
});
const afterProjected = recallAt5('projected');
const afterFull = recallAt5('full');

const report = {
  recall_at_5_before_compression_full: before,
  recall_at_5_after_compression_projected: afterProjected,
  recall_at_5_after_compression_full: afterFull,
  quality_regression_projected: +(before - afterProjected).toFixed(3),
  verdict: afterProjected >= before
    ? 'PASS — compression cost zero quality on uncovered gold facts (they were never in scope)'
    : `REGRESSION ${(before - afterProjected).toFixed(3)} — compression blinded gold facts it should never have touched`,
  honest_note: 'measures scope-discipline not summarization quality — LLM summary fidelity needs quality bench with semantic probes (wave-5 candidate)',
};
console.log(JSON.stringify(report, null, 2));
fs.rmSync(home, { recursive: true, force: true });
process.exit(afterProjected >= before ? 0 : 1);
