/**
 * adoption.test.ts — bank-sovereignty v1 §4 probe: unilateral fencing takeover on a copied home.
 * AD-L1: adoption bumps fencing epochs; the bank stays fully operational after takeover
 * AD-L2: preflight refuses a non-home loudly (no silent adoption of nothing)
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { MemoryBank } from '../src/memory/bank.js';

function mkHome(tag: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mns-ad-${tag}-`));
}

function epochOf(home: string, space: string): number {
  const db = new DatabaseSync(path.join(home, 'namespaces', 'memory', 'spaces', space, 'state.sqlite'));
  try {
    const row = db.prepare("SELECT value FROM meta WHERE key = 'global_fencing_epoch'").get() as { value: string } | undefined;
    return Number(row?.value ?? 0);
  } finally {
    db.close();
  }
}

test('AD-L1 (unilateral takeover): adopt on a copied home bumps fencing epoch and the bank writes on', () => {
  const origin = mkHome('orig');
  {
    const engine = new LocalOfflineEngine({ homeDir: origin, registry: memoryRegistry() } as never);
    const bank = new MemoryBank(engine, { spaceId: 'bank' });
    bank.write({ content: 'pre-move memory', importance: 100, category: 'project' });
  }
  // simulate machine migration: home copied byte-wise to the "new machine" path
  const moved = mkHome('moved');
  fs.cpSync(origin, moved, { recursive: true });
  const epochBefore = epochOf(moved, 'bank');

  const cli = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'memory', 'memory-sync.js');
  const out = execFileSync(process.execPath, [cli, 'adopt', '--home', moved], { encoding: 'utf8' });
  assert.match(out, /adoption complete/);

  const epochAfter = epochOf(moved, 'bank');
  assert.ok(epochAfter >= epochBefore + 1000, `epoch must jump by the invalidation margin (${epochBefore} -> ${epochAfter})`);

  // post-takeover the bank is fully operational — adoption is a handover, not a freeze
  const engine2 = new LocalOfflineEngine({ homeDir: moved, registry: memoryRegistry() } as never);
  const bank2 = new MemoryBank(engine2, { spaceId: 'bank' });
  assert.equal(bank2.scan().length, 1);
  bank2.write({ content: 'post-move memory', importance: 100, category: 'project' });
  assert.equal(bank2.scan().filter((e) => !e.superseded).length, 2);
});

test('AD-L2 (preflight honesty): adopt on an empty dir fails loud — never a silent adoption of nothing', () => {
  const empty = mkHome('empty');
  const cli = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'memory', 'memory-sync.js');
  assert.throws(
    () => execFileSync(process.execPath, [cli, 'adopt', '--home', empty], { encoding: 'utf8', stdio: 'pipe' }),
    /non-zero|error/i,
  );
});
