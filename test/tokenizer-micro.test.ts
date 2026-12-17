import test from 'node:test';
import assert from 'node:assert/strict';
import { tokenize } from '../src/memory/retrieval.js';

/**
 * Tokenizer micro-test (proto3 B1 spec §2: tokenize quality measured independently of
 * ranking — the two variables never mix). These tests document WHAT the tokenizer is,
 * including its known ceiling — a specification of behavior, not a wishlist.
 */

test('latin words tokenize as whole lowercase words', () => {
  const t = tokenize('Hello World AGENT_host');
  assert.ok(t.has('hello'));
  assert.ok(t.has('world'));
  assert.ok(t.has('agent_host'));
});

test('CJK runs tokenize as bigrams plus unigram fallback channel', () => {
  const t = tokenize('花生酱');
  assert.ok(t.has('花生'));
  assert.ok(t.has('生酱'));
  assert.ok(t.has('u:花'));
  assert.ok(t.has('u:酱'));
});

test('single CJK character survives as itself', () => {
  const t = tokenize('辣');
  assert.ok(t.has('辣'));
});

test('mixed CJK-latin text splits at script boundaries', () => {
  const t = tokenize('favorite editor是vim');
  assert.ok(t.has('favorite'));
  assert.ok(t.has('editor'));
  assert.ok(t.has('vim'));
});

test('cross-script adjacency does not glue tokens together', () => {
  // 'ab中cd' — latin runs and CJK runs tokenize independently; nothing merges across
  const t = tokenize('ab中cd');
  assert.ok(t.has('ab'));
  assert.ok(t.has('cd'));
});

test('known ceiling: no word segmentation inside CJK compounds — bigram overlap is the recall mechanism', () => {
  // 花生酱饼干 produces bigrams 花生/生酱/酱饼/饼干 — a query for 花酱 (not a substring
  // bigram) matches NOTHING despite semantic overlap. This is the documented CJK ceiling
  // the spec requires exposing honestly rather than hiding behind heavy dependencies.
  const t = tokenize('花生酱饼干');
  assert.ok(!t.has('花酱'), 'non-contiguous bigrams do not exist — documented ceiling');
  assert.ok(t.has('酱饼'));
  assert.ok(t.has('饼干'));
});

test('stopword unigrams are excluded from the fallback channel', () => {
  const withStop = tokenize('的了');
  for (const tok of withStop) {
    assert.ok(!tok.startsWith('u:') || ![...'的了'].includes(tok.slice(2)), 'stopword unigrams absent');
  }
});
