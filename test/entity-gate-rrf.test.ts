/**
 * wave-3 regression-pin for the bench-exposed kill: entity gate annotation must be live
 * in rrf fusion mode (the production default), and hop-2 expansion must complete chains
 * there. Pre-fix both were dead code in exactly the configuration production runs.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { rankForInput } from '../src/memory/retrieval.js';
import type { MemoryEntry } from '../src/memory/bank.js';

function mem(id: string, content: string, entities: string[], tier = 'owner_self'): MemoryEntry {
  return {
    memory_id: id, content, importance: 500, category: 'test', tags: [], entities,
    trust_tier: tier as never, valid_from: null, valid_to: null,
    recorded_at: '2026-01-01T00:00:00Z', forgotten: false, superseded: false,
    revision: 1, kind: undefined,
  } as unknown as MemoryEntry;
}

const fakeSemantic = () => 0.5;

test('wave-3: entity annotation live in rrf mode — gate machinery not dead code', () => {
  const entries = [mem('m1', '那种点心她很喜欢', ['花生酱饼干'])];
  const ranked = rankForInput(entries, '花生酱饼干', { fusion: 'rrf', semanticScorer: fakeSemantic, topK: 5 });
  assert.equal(ranked[0]?.evidence.entity_hit, 1, 'hop-1 annotation must exist in rrf mode');
  assert.deepEqual(ranked[0]?.matched_entities, ['花生酱饼干']);
});

test('wave-3: hop-2 chain completion in rrf mode — anchor guarantee passes chained entries', () => {
  // chain: query names 寒假 → bridge memory carries 寒假+mnesic → tail memory carries
  // mnesic only. Pre-fix the tail never surfaced in rrf mode (expansion dead).
  const entries = [
    mem('bridge', '寒假期间的project进展', ['寒假', 'mnesic']),
    mem('tail', '那个技术方案的存储层设计', ['mnesic']),
    mem('noise1', '完全无关的天气记录天天天晴', []),
    mem('noise2', '更多无关内容吃饭睡觉', []),
  ];
  const ranked = rankForInput(entries, '寒假', { fusion: 'rrf', semanticScorer: fakeSemantic, topK: 5 });
  const tail = ranked.find((r) => r.entry.memory_id === 'tail');
  assert.ok(tail, 'chain tail must enter the candidate pool through anchor guarantee');
  assert.equal(tail?.evidence.entity_hit, 2, 'tail carries hop-2 evidence annotation');
});

test('xiaoc-r4-R1: matchEntities is case-insensitive for mixed-case Latin and CJK+Latin entities', () => {
  const entries = [
    mem('m-latin', 'WaveVM architecture notes', ['WaveVM']),
    mem('m-mixed', 'WaveVM内核调度设计', ['WaveVM内核']),
  ];
  const ranked1 = rankForInput(entries, 'tell me about wavevm design', { fusion: 'rrf', semanticScorer: fakeSemantic, topK: 5 });
  const hit1 = ranked1.find((r) => r.entry.memory_id === 'm-latin');
  assert.equal(hit1?.evidence.entity_hit, 1, 'mixed-case Latin entity must match lowercase query');
  assert.deepEqual(hit1?.matched_entities, ['WaveVM']);

  const ranked2 = rankForInput(entries, '讲讲wavevm内核的调度', { fusion: 'rrf', semanticScorer: fakeSemantic, topK: 5 });
  const hit2 = ranked2.find((r) => r.entry.memory_id === 'm-mixed');
  assert.equal(hit2?.evidence.entity_hit, 1, 'mixed-case CJK+Latin entity must match lowercase query');
  assert.deepEqual(hit2?.matched_entities, ['WaveVM内核']);
});
