import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { initDelegate, loadDelegation } from '../src/memory/delegate-init.js';

function homeOf(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-pe-${label}-`));
}

const CLI = path.join(process.cwd(), 'dist', 'src', 'memory', 'memory-sync.js');

test('wave-2 W2-1: delegated forget is a pending request, never a lie — owner confirmation executes', () => {
  const home = homeOf('flow');
  initDelegate(home);
  const delegation = loadDelegation(home);
  assert.ok(delegation, 'delegation fixture present');
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  const w = bank.write({ content: 'medical record the operator wants erased', importance: 500, category: 'health' });

  // delegated forget — the request is recorded, nothing is destroyed
  const result = bank.forget(w.memory_id, 'operator requested erasure', delegation);
  assert.equal(result.pending_owner_confirmation, true, 'delegated erasure must be pending, never silently effective');

  // the memory is ALIVE and honestly annotated — lying about death is forbidden
  const scan = bank.scan({});
  const entry = scan.find((e) => e.memory_id === w.memory_id);
  assert.ok(entry, 'memory still visible — pending is not destruction');
  assert.equal(entry.pending_erasure, true, 'honest liveness annotation');
  assert.ok(entry.content?.includes('medical record'), 'content still decryptable — nothing shredded yet');

  // the pending queue surfaces the request
  const pending = bank.pendingErasures();
  assert.equal(pending.length, 1);
  assert.equal(pending[0].memory_id, w.memory_id);

  // owner confirmation executes real destruction
  const conf = bank.confirmErasure(w.memory_id);
  assert.ok(conf.txn_id, 'owner confirmation commits the real tombstone');
  const scanAfter = bank.scan({});
  assert.equal(scanAfter.find((e) => e.memory_id === w.memory_id), undefined, 'real destruction after confirmation');
  assert.equal(bank.pendingErasures().length, 0, 'executed requests leave the queue');

  // confirming nothing is a refused silent no-op, not a ceremony
  assert.throws(() => bank.confirmErasure(w.memory_id), /no pending erasure/);
});

test('wave-2 W2-1: confirm-erasure CLI — YES executes, non-YES skips (fail-closed destruction)', () => {
  const home = homeOf('cli');
  initDelegate(home);
  const delegation = loadDelegation(home);
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  const a = bank.write({ content: 'erase me alpha', importance: 500, category: 'fact' });
  const b = bank.write({ content: 'erase me beta', importance: 500, category: 'fact' });
  bank.forget(a.memory_id, 'test', delegation!);
  bank.forget(b.memory_id, 'test', delegation!);
  assert.equal(bank.pendingErasures().length, 2);

  // confirm the FIRST in queue order with YES, skip the second
  const order = bank.pendingErasures().map((p) => p.memory_id);
  const out = execFileSync('node', [CLI, 'attest', '--home', home, '--confirm-erasure'], {
    input: 'YES\nno\n',
    encoding: 'utf8',
  });
  const report = JSON.parse(out.slice(out.search(/\{\s*"pending"/))) as {
    confirmed: number;
    results: Array<{ memory_id: string; outcome: string }>;
  };
  assert.equal(report.confirmed, 1, `exactly one executed: ${out.slice(-300)}`);
  const scanAfter = new MemoryBank(new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() })).scan({});
  assert.equal(scanAfter.find((e) => e.memory_id === order[0]), undefined, 'confirmed target destroyed');
  const survivor = scanAfter.find((e) => e.memory_id === order[1]);
  assert.ok(survivor, 'skipped target alive');
  assert.equal(survivor.pending_erasure, true, 'still honestly pending');
});

test('wave-2 W2-1: owner-direct forget (no delegation) still executes immediately — no regression', () => {
  const home = homeOf('direct');
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  const w = bank.write({ content: 'direct erase', importance: 500, category: 'fact' });
  const result = bank.forget(w.memory_id, 'operator direct');
  assert.equal(result.pending_owner_confirmation, undefined, 'owner path unaffected');
  assert.equal(bank.scan({}).find((e) => e.memory_id === w.memory_id), undefined, 'immediate destruction intact');
});
