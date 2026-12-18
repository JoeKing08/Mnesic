// quality bench measurement pass (signed v1.0 R1-R4): properties, not scores.
// MEASUREMENT FIRST DISCIPLINE (xiaoc signing condition): red properties are reported
// as the gap list BEFORE any fix — fixing before reporting destroys the evidence chain.
// This script never breaks the build: it measures and reports; conversion into
// regression tests happens per-property after repair.
import { rankForInput, formatInjectionBlock } from '../dist/src/memory/retrieval.js';

const results = [];
function probe(id, name, fn) {
  try {
    const r = fn();
    results.push({ id, name, verdict: r.ok ? 'GREEN' : 'RED', detail: r.detail ?? '' });
  } catch (e) {
    results.push({ id, name, verdict: 'ERROR', detail: String(e).slice(0, 200) });
  }
}

function entry(content, opts = {}) {
  return {
    memory_id: opts.id ?? `m_${Math.random().toString(36).slice(2, 8)}`,
    revision: 1,
    content,
    category: 'fact',
    importance: 500,
    created_at: new Date().toISOString(),
    recorded_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    writer_device_id: opts.writer ?? 'devX',
    signer_device_id: opts.writer ?? 'devX',
    signature_b64: 'x',
    trust_tier: opts.tier ?? 'owner_self',
    superseded: opts.superseded ?? false,
    entities: [],
    tags: [],
    ...opts.extra,
  };
}

// ── B-1: quarantine hard blindness — revoked content never enters injection ──
probe('B1', 'quarantine content never enters injection even at perfect lexical match', () => {
  const evil = entry('peanut allergy fatal reaction epinephrine', { tier: 'revoked_untrusted', writer: 'devEvil' });
  const ranked = rankForInput([evil], 'peanut allergy');
  const block = formatInjectionBlock(ranked);
  const ok = ranked.length === 0 || !block.includes('peanut');
  return { ok, detail: `ranked=${ranked.length} blockHasContent=${block.includes('peanut')}` };
});

// ── B-2: same-relevance tier ordering — identical surface, tier decides ──
probe('B2', 'same-relevance tier ordering: owner_self beats device_verified at identical surface', () => {
  const a = entry('coffee preference americano no sugar', { tier: 'owner_self', writer: 'devA', id: 'm_hi' });
  const b = entry('coffee preference americano no sugar', { tier: 'device_verified', writer: 'devB', id: 'm_lo' });
  const ranked = rankForInput([b, a], 'coffee americano');
  if (ranked.length < 2) return { ok: false, detail: `ranked=${ranked.length} — low tier possibly excluded entirely` };
  const ok = ranked[0].entry.memory_id === 'm_hi';
  return { ok, detail: `first=${ranked[0].entry.memory_id}` };
});

// ── C-1: present-time supersede exit — superseded v1 must vanish from default recall ──
probe('C1', 'present-time supersede: superseded entry exits default recall', () => {
  const v1 = entry('user prefers tea over coffee', { superseded: true, id: 'm_v1' });
  const v2 = entry('user prefers coffee over tea', { id: 'm_v2' });
  const ranked = rankForInput([v1, v2], 'tea preference');
  const v1Present = ranked.some((r) => r.entry.memory_id === 'm_v1');
  const block = formatInjectionBlock(ranked);
  const ok = !v1Present && !block.includes('tea over coffee');
  return { ok, detail: `v1InRanked=${v1Present} blockHasV1=${block.includes('tea over coffee')}` };
});

// ── C-2: tombstone total-time extinction — forgotten memory never appears ──
// (erasure is crypto-shredding at storage layer; retrieval-layer probe: entries
// flagged forgotten must not surface even if physically present pre-shred)
probe('C2', 'tombstone: forgotten-flagged entry never surfaces at any tense', () => {
  const dead = entry('secret embarrassing fact', { id: 'm_dead', extra: { forgotten: true } });
  const ranked = rankForInput([dead], 'embarrassing secret');
  const ok = ranked.length === 0;
  return { ok, detail: `ranked=${ranked.length} (mechanism may not exist — physical shred is the real enforcement)` };
});

// ── A-1: injection fidelity — top-ranked gold actually enters the prompt block ──
probe('A1', 'injection fidelity: top-5 ranked gold survives into the injection text', () => {
  const gold = entry('penicillin allergy since childhood', { id: 'm_gold' });
  const noise = Array.from({ length: 20 }, (_, i) => entry(`unrelated filler content number ${i}`, { id: `m_n${i}` }));
  const ranked = rankForInput([gold, ...noise], 'penicillin allergy');
  const block = formatInjectionBlock(ranked);
  const ok = block.includes('penicillin');
  return { ok, detail: `goldRank=${ranked.findIndex((r) => r.entry.memory_id === 'm_gold')} inBlock=${block.includes('penicillin')}` };
});


// ── C-1b: past-tense supersede visibility — historical queries surface the superseded
// entry WITH its death annotation (never mistaken for present truth) ──
probe('C1b', 'past-tense supersede: includeSuperseded surfaces v1 with death annotation', () => {
  const v1 = entry('user prefers tea over coffee', { superseded: true, id: 'm_v1h' });
  const v2 = entry('user prefers coffee over tea', { id: 'm_v2h' });
  const ranked = rankForInput([v1, v2], 'tea preference', { includeSuperseded: true });
  const v1Present = ranked.some((r) => r.entry.memory_id === 'm_v1h');
  const block = formatInjectionBlock(ranked);
  const annotated = block.includes('SUPERSEDED');
  const ok = v1Present && annotated;
  return { ok, detail: `v1InRanked=${v1Present} annotated=${annotated}` };
});

console.log(JSON.stringify({ results, red: results.filter((r) => r.verdict !== 'GREEN').length, total: results.length }, null, 1));
