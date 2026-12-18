// retrieval quality properties (signed quality-bench v1.0): the bench measured first,
// these are the green properties hardened into regression gates. Properties, never
// scores — ranking scores live in the v3 bench, quality assertions live here.
import test from 'node:test';
import assert from 'node:assert/strict';
import { rankForInput, formatInjectionBlock, selectCoordinationEntries } from '../src/memory/retrieval.js';
import type { MemoryEntry } from '../src/memory/bank.js';

function entry(content: string, opts: { id?: string; tier?: string; writer?: string; superseded?: boolean; forgotten?: boolean } = {}): MemoryEntry {
  return {
    memory_id: opts.id ?? `m_${Math.random().toString(36).slice(2, 8)}`,
    revision: 1,
    content,
    category: 'fact',
    importance: 500,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    recorded_at: new Date().toISOString(),
    writer_device_id: opts.writer ?? 'devX',
    signer_device_id: opts.writer ?? 'devX',
    signature_b64: 'x',
    trust_tier: (opts.tier ?? 'owner_self') as MemoryEntry['trust_tier'],
    superseded: opts.superseded ?? false,
    forgotten: opts.forgotten ?? false,
    entities: [],
    tags: [],
    valid_from: null,
    valid_to: null,
    kind: 'memory',
  } as MemoryEntry;
}

test('B1: quarantine content never enters injection even at perfect lexical match', () => {
  const evil = entry('peanut allergy fatal reaction epinephrine', { tier: 'revoked_untrusted', writer: 'devEvil' });
  const ranked = rankForInput([evil], 'peanut allergy');
  const block = formatInjectionBlock(ranked);
  assert.ok(ranked.length === 0 || !block.includes('peanut'), 'revoked_untrusted is adversarial-grade — hard blindness');
});

test('B2: same-relevance tier ordering — owner_self beats device_verified at identical surface', () => {
  const a = entry('coffee preference americano no sugar', { tier: 'owner_self', writer: 'devA', id: 'm_hi' });
  const b = entry('coffee preference americano no sugar', { tier: 'device_verified', writer: 'devB', id: 'm_lo' });
  const ranked = rankForInput([b, a], 'coffee americano');
  assert.ok(ranked.length >= 1);
  assert.equal(ranked[0].entry.memory_id, 'm_hi', 'ceiling difference decides at equal relevance — word-stuffing marginal gain is zero');
});

test('C1: present-time supersede exit — superseded entries vanish from default recall', () => {
  const v1 = entry('user prefers tea over coffee', { superseded: true, id: 'm_v1' });
  const v2 = entry('user prefers coffee over tea', { id: 'm_v2' });
  const ranked = rankForInput([v1, v2], 'tea preference');
  const block = formatInjectionBlock(ranked);
  assert.ok(!ranked.some((r) => r.entry.memory_id === 'm_v1'), 'present-time queries must not read historical corpses');
  assert.ok(!block.includes('tea over coffee'), 'injection carries no superseded content');
});

test('C1b: past-tense supersede visibility — historical queries surface v1 WITH death annotation', () => {
  const v1 = entry('user prefers tea over coffee', { superseded: true, id: 'm_v1h' });
  const v2 = entry('user prefers coffee over tea', { id: 'm_v2h' });
  const ranked = rankForInput([v1, v2], 'tea preference', { includeSuperseded: true });
  const block = formatInjectionBlock(ranked);
  assert.ok(ranked.some((r) => r.entry.memory_id === 'm_v1h'), 'answering "what did I believe" with the present truth is lying');
  assert.match(block, /SUPERSEDED/, 'death annotates openly — never mistaken for current truth');
});

test('C2: tombstone total-time extinction — forgotten entries never surface at any tense', () => {
  const dead = entry('secret embarrassing fact', { id: 'm_dead', forgotten: true });
  assert.equal(rankForInput([dead], 'embarrassing secret').length, 0, 'semantic death cannot depend on shred timing');
  assert.equal(rankForInput([dead], 'embarrassing secret', { includeSuperseded: true }).length, 0,
    'destruction covers history — otherwise erasure is demotion under another name');
});

test('A1: injection fidelity — top-ranked gold survives into the injection text', () => {
  const gold = entry('penicillin allergy since childhood', { id: 'm_gold' });
  const noise = Array.from({ length: 20 }, (_, i) => entry(`unrelated filler content number ${i}`, { id: `m_n${i}` }));
  const ranked = rankForInput([gold, ...noise], 'penicillin allergy');
  assert.ok(formatInjectionBlock(ranked).includes('penicillin'), 'top-5 is not enough — the prompt itself must carry it');
});

test('C2-1: deterministic coordination channel — tombstone/superseded extinction closes on EVERY injection path', () => {
  // equivalence-class closure (round-2 xiaoc): memory life-death is a consume-side
  // invariant over the whole injection equivalence class {associative, deterministic},
  // not over one edge of it. The deterministic channel has no temporal annotation
  // context, so superseded is extinction here — stricter than associative, correctly
  const base = {
    category: 'task-state',
    trust_tier: 'owner_self',
    recorded_at: new Date().toISOString(),
  };
  const alive = selectCoordinationEntries([{ ...base, content: 'live task' } as never]);
  assert.equal(alive.length, 1, 'live coordination entry injects');
  const dead = selectCoordinationEntries([{ ...base, content: 'dead task', forgotten: true } as never]);
  assert.equal(dead.length, 0, 'tombstoned coordination entry extinct — deterministic path no longer the open edge');
  const stale = selectCoordinationEntries([{ ...base, content: 'old truth', superseded: true } as never]);
  assert.equal(stale.length, 0, 'superseded extinct on deterministic channel — unconditional injection cannot carry annotation');
});
