import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadEmbedCache, saveEmbedCache, embedCachePath } from '../src/memory/mcp-server.js';

test('wave-2 W2-3: embed cache encrypted at rest — file carries zero plaintext vectors, round-trip exact', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'ec-'));
  const model = 'test-model';
  const vec = Array.from({ length: 384 }, (_, i) => i / 384);
  saveEmbedCache(home, { model, vectors: { abc123: vec } });

  const rawOnDisk = fs.readFileSync(embedCachePath(home), 'utf8');
  assert.equal(rawOnDisk.includes('0.00260416666'), false, 'no plaintext vector values on disk');
  assert.ok(rawOnDisk.includes('"v":2') || rawOnDisk.includes('"v": 2'), 'v2 encrypted envelope');
  assert.equal(rawOnDisk.includes('abc123'), false, 'even content hashes inside the ciphertext');

  const loaded = loadEmbedCache(home, model);
  assert.deepEqual(loaded.vectors.abc123, vec, 'round-trip lossless');
  // wrong model honestly misses — never cross-contaminates
  assert.deepEqual(loadEmbedCache(home, 'other-model').vectors, {}, 'model mismatch misses clean');

  // legacy plaintext migration path: write a v1-shaped file, it loads once and saves encrypted
  fs.writeFileSync(embedCachePath(home), JSON.stringify({ model, vectors: { legacy: [0.5] } }));
  const legacy = loadEmbedCache(home, model);
  assert.deepEqual(legacy.vectors.legacy, [0.5], 'legacy plaintext readable once');
  saveEmbedCache(home, legacy);
  const rawAfter = fs.readFileSync(embedCachePath(home), 'utf8');
  assert.equal(rawAfter.includes('legacy'), false, 'migrated to ciphertext on save');
  fs.rmSync(home, { recursive: true, force: true });
});

test('wave-2 W2-3: encryption overhead measurement — report line honest accounting', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'ecperf-'));
  const model = 'perf-model';
  // realistic cache: 200 entries x 384 dims
  const vectors: Record<string, number[]> = {};
  for (let i = 0; i < 200; i++) vectors[`h${i}`] = Array.from({ length: 384 }, (_, j) => (i * j) / 1000);
  const cache = { model, vectors };
  const N = 30;
  const t0 = performance.now();
  for (let i = 0; i < N; i++) saveEmbedCache(home, cache);
  const saveMs = (performance.now() - t0) / N;
  const t1 = performance.now();
  for (let i = 0; i < N; i++) loadEmbedCache(home, model);
  const loadMs = (performance.now() - t1) / N;
  console.log(`cache crypto cost: save ${saveMs.toFixed(2)}ms load ${loadMs.toFixed(2)}ms per op (200 entries x 384 dims)`);
  assert.ok(loadMs < 50, `load overhead must stay noise-level for interactive recall, got ${loadMs.toFixed(1)}ms`);
  fs.rmSync(home, { recursive: true, force: true });
});
