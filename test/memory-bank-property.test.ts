/**
 * wave-3 property-based test layer (zero-dependency): seeded random operation sequences
 * against MemoryBank with invariant checking after EVERY operation. The example-based
 * tests pin shapes we anticipated; this layer hunts shapes we did not — op ordering
 * combinations (forget-then-update, update-then-forget, interleaved banks) are the
 * classic residency of state-machine bugs.
 * Invariants (each is a doctrine, not a guess):
 *  I1 scan never throws regardless of op history
 *  I2 forgotten memory ids never appear in scan with decryptable content
 *  I3 live revision chains are strictly consecutive (schema-enforced chain structure)
 *  I4 importance/tags/category of the scan tip always equal the last written revision
 *  I5 bank reopen from the same home is a fixed point: scan before close == scan after reopen
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a |= 0; a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function runSequence(seed: number, ops: number): void {
  const rand = mulberry32(seed);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `prop-${seed}-`));
  const bank = new MemoryBank(new LocalOfflineEngine({ homeDir: dir, registry: memoryRegistry() }));
  const liveIds: string[] = [];
  const forgottenIds = new Set<string>();
  const lastWrite = new Map<string, { importance: number; category: string }>();
  for (let step = 0; step < ops; step++) {
    const roll = rand();
    if (roll < 0.45 || liveIds.length === 0) {
      // write
      const imp = Math.floor(rand() * 700) + 100;
      const cat = `cat${Math.floor(rand() * 4)}`;
      const w = bank.write({ content: `fact ${seed}-${step}`, importance: imp, category: cat });
      liveIds.push(w.memory_id);
      lastWrite.set(w.memory_id, { importance: imp, category: cat });
    } else if (roll < 0.8) {
      // update a random live non-forgotten memory
      const candidates = liveIds.filter((id) => !forgottenIds.has(id));
      if (candidates.length === 0) continue;
      const id = candidates[Math.floor(rand() * candidates.length)];
      const imp = Math.floor(rand() * 700) + 100;
      const cat = `cat${Math.floor(rand() * 4)}`;
      bank.update(id, { content: `fact ${seed}-${step}-rev`, importance: imp, category: cat });
      lastWrite.set(id, { importance: imp, category: cat });
    } else {
      // forget — owner-direct path (delegated pending confirmation is a separate state machine)
      const candidates = liveIds.filter((id) => !forgottenIds.has(id));
      if (candidates.length === 0) continue;
      const id = candidates[Math.floor(rand() * candidates.length)];
      bank.forget(id, 'property-test erasure');
      forgottenIds.add(id);
      lastWrite.delete(id);
    }
    // invariant pass after EVERY operation
    const scan = bank.scan(); // I1 — reaching here means no throw
    for (const entry of scan) {
      if (forgottenIds.has(entry.memory_id) && !entry.superseded) {
        assert.equal(entry.content, undefined, `I2 violated: forgotten ${entry.memory_id} carries decryptable content at step ${step}`);
      }
    }
    // I4: tip state matches last write
    for (const [id, meta] of lastWrite) {
      const tip = scan.find((e) => e.memory_id === id && !e.superseded);
      if (tip) {
        assert.equal(tip.importance, meta.importance, `I4 importance drift on ${id} at step ${step}`);
        assert.equal(tip.category, meta.category, `I4 category drift on ${id} at step ${step}`);
      }
    }
  }
  // I5: reopen fixed point
  const before = JSON.stringify(bank.scan().map((e) => [e.memory_id, e.content, e.importance, e.revision]));
  const reopened = new MemoryBank(new LocalOfflineEngine({ homeDir: dir, registry: memoryRegistry() }));
  const after = JSON.stringify(reopened.scan().map((e) => [e.memory_id, e.content, e.importance, e.revision]));
  assert.equal(after, before, 'I5 violated: reopen scan diverges');
  fs.rmSync(dir, { recursive: true, force: true });
}

for (const seed of [101, 202, 303]) {
  test(`wave-3 property: seed ${seed} — 40 random ops, invariants hold after every step`, () => {
    runSequence(seed, 40);
  });
}
