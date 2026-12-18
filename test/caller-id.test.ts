import test from 'node:test';
import assert from 'node:assert/strict';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

function bank() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cid-'));
  return new MemoryBank(new LocalOfflineEngine({ homeDir: dir, registry: memoryRegistry() }));
}

test('wave-3: caller-generated memory_id — idempotent identical rewrite, divergent refused', () => {
  const b = bank();
  const w1 = b.write({ content: 'host-maintained fact', importance: 400, category: 'ops', memory_id: 'host-fact-001' });
  assert.equal(w1.memory_id, 'host-fact-001');
  // host crashes and retries — identical rewrite must NOT duplicate
  const w2 = b.write({ content: 'host-maintained fact', importance: 400, category: 'ops', memory_id: 'host-fact-001' });
  assert.equal(w2.txn_id, 'idempotent-noop');
  assert.equal(b.scan().filter((e) => e.memory_id === 'host-fact-001').length, 1, 'exactly one entry — no duplication');
  // divergent rewrite is name-rot — hard refusal
  assert.throws(
    () => b.write({ content: 'different content under the same name', importance: 400, category: 'ops', memory_id: 'host-fact-001' }),
    /already exists with different content/,
  );
  // absent id still mints random
  const w3 = b.write({ content: 'normal write', importance: 300, category: 'ops' });
  assert.notEqual(w3.memory_id, 'host-fact-001');
});
