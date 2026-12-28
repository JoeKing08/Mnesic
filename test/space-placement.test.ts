/**
 * space-placement.test.ts — bank-sovereignty v1 §3 probe locks.
 * SP-L1 redirection lands bytes in the external root, not home
 * SP-L2 missing external root is a LOUD throw, never a silent empty rebuild
 * SP-L3 rehome ceremony: copy+verify+registry+readability through the redirect
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { MemoryBank } from '../src/memory/bank.js';
import { loadSpaceLocations, saveSpaceLocations, SpaceLocationMissingError, resolveSpaceRoot } from '../src/profile/local-offline/space-locations.js';

function mkHome(tag: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mns-sp-${tag}-`));
}

test('SP-L1 (redirection): writes to a registry-placed bank land in the external root, never in home', () => {
  const home = mkHome('l1');
  const ext = mkHome('ext');
  saveSpaceLocations(home, { vault: ext });
  assert.equal(resolveSpaceRoot(home, 'memory', 'vault'), ext);

  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
  const vault = new MemoryBank(engine, { spaceId: 'vault' });
  vault.write({ content: 'external placement probe', importance: 100, category: 'project' });

  assert.ok(fs.existsSync(path.join(ext, 'state.sqlite')), 'external root holds the sqlite');
  assert.ok(!fs.existsSync(path.join(home, 'namespaces', 'memory', 'spaces', 'vault', 'state.sqlite')), 'home must NOT hold the redirected bank');
});

test('SP-L2 (loud missing): a missing external root throws loud and creates NOTHING', () => {
  const home = mkHome('l2');
  const ghost = path.join(mkHome('l2x'), 'unmounted-volume', 'vault');
  saveSpaceLocations(home, { vault: ghost });

  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
  assert.throws(
    () => new MemoryBank(engine, { spaceId: 'vault' }).scan(),
    (err) => err instanceof SpaceLocationMissingError || /registered at external location/.test(String(err)),
  );
  assert.ok(!fs.existsSync(ghost), 'the fatal shape — silent empty rebuild — must never happen');
  assert.ok(!fs.existsSync(path.join(home, 'namespaces', 'memory', 'spaces', 'vault')), 'no fallback in-home rebuild either');
});

test('SP-L3 (registry persistence): location entries round-trip and never leak non-absolute values', () => {
  const home = mkHome('l3');
  saveSpaceLocations(home, { vault: path.join(home, 'ext-vault') });
  const loaded = loadSpaceLocations(home);
  assert.equal(loaded.vault, path.join(home, 'ext-vault'));
  // non-absolute garbage is dropped at load (registry hygiene)
  fs.writeFileSync(path.join(home, 'space-locations.json'), JSON.stringify({ vault: 'relative/garbage', bank: 42 }));
  assert.deepEqual(loadSpaceLocations(home), {});
});

test('xiaoc-r7-audit: space-locations fails closed on corrupt registry & ignores prototype keys', () => {
  const home = mkHome('r7');
  try {
    // Prototype keys must never hit Object.prototype
    const resolved = resolveSpaceRoot(home, 'memory', 'toString');
    assert.equal(resolved, path.join(home, 'namespaces', 'memory', 'spaces', 'toString'));

    // Corrupt JSON must throw loudly rather than silently returning {}
    fs.writeFileSync(path.join(home, 'space-locations.json'), '{ truncated json', 'utf8');
    assert.throws(() => loadSpaceLocations(home), SyntaxError);

    // Non-object JSON must also fail closed
    fs.writeFileSync(path.join(home, 'space-locations.json'), 'null', 'utf8');
    assert.throws(() => loadSpaceLocations(home), /malformed/);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});
