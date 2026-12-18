import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';

test('hallucination filter: genuine quote hits, fabricated quote fails closed', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'hf-'));
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  const w = bank.write({ content: 'the operator prefers window seats on long flights', importance: 500, category: 'preference' });

  // genuine substring hits on the live revision
  assert.equal(bank.verifyEvidenceQuote(w.memory_id, 'window seats').hit, true);
  // empty quote is legal — no claim made
  assert.equal(bank.verifyEvidenceQuote(w.memory_id, '').hit, true);
  // fabricated quote fails closed with honest reason
  const bad = bank.verifyEvidenceQuote(w.memory_id, 'aisle seats');
  assert.equal(bad.hit, false);
  assert.ok(bad.reason?.includes('not a substring'), bad.reason);

  // historical revision plaintext counts: update then quote the OLD content
  bank.update(w.memory_id, { content: 'the operator now prefers aisle seats' });
  assert.equal(bank.verifyEvidenceQuote(w.memory_id, 'window seats').hit, true, 'chain history is evidence too');
  assert.equal(bank.verifyEvidenceQuote(w.memory_id, 'aisle seats').hit, true, 'new revision in chain');
  fs.rmSync(home, { recursive: true, force: true });
});
