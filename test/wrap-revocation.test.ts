import test from 'node:test';
import assert from 'node:assert/strict';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

function home(label: string) { return fs.mkdtempSync(path.join(os.tmpdir(), `wr-${label}-`)); }

test('wave-2 W2-6: wrap carries chain-tip key_revision — ledger-native causal evidence', () => {
  const h = home('carry');
  const bank = new MemoryBank(new LocalOfflineEngine({ homeDir: h, registry: memoryRegistry() }));
  const w = bank.write({ content: 'rev evidence memory', importance: 300, category: 'ops' });
  bank.update(w.memory_id, { content: 'revision two content' });
  const recipEngine = new LocalOfflineEngine({ homeDir: home('recip'), registry: memoryRegistry() });
  const rid = recipEngine.identity.device_id;
  const rpub = recipEngine.identity.encryption_public_key_spki_b64!;
  const wraps = bank.exportWrappedKeys({ targetDeviceId: rid, recipientEncryptionPubB64: rpub });
  assert.equal(wraps.length, 1);
  assert.equal(wraps[0].key_revision, 2, 'wrap binds tip revision at export time');
});

test('wave-2 W2-6: stale wrap refused with revision-aware audit label — never wall-clock', () => {
  // self-targeted wrap: degenerate but mechanically valid, and exactly reproduces the
  // in-transit shape — exported pre-forget, meeting a fold that has since gained the tombstone
  const hA = home('selft');
  const engineA = new LocalOfflineEngine({ homeDir: hA, registry: memoryRegistry() });
  const bankA = new MemoryBank(engineA);
  const w = bankA.write({ content: 'doomed memory', importance: 300, category: 'ops' });
  const rid = engineA.identity.device_id;
  const rpub = engineA.identity.encryption_public_key_spki_b64!;
  const wrap = bankA.exportWrappedKeys({ targetDeviceId: rid, recipientEncryptionPubB64: rpub, memoryIds: [w.memory_id] })[0];
  assert.ok(wrap.key_revision! >= 1, 'wrap carries pre-forget revision evidence');
  // the key already exists locally — remove it so import is a real resurrection attempt
  bankA.forget(w.memory_id, 'operator erasure');
  const report = bankA.importWrappedKeys([wrap]);
  assert.equal(report.imported.length, 0, 'stale wrap must never resurrect the shredded key');
  assert.equal(report.refused_forgotten.length, 1);
  assert.ok(report.refused_forgotten[0].includes('stale-wrap'), `revision-aware audit label, got: ${report.refused_forgotten[0]}`);
  assert.ok(report.refused_forgotten[0].includes('rev 1 <= forget@1'), `causal evidence in label, got: ${report.refused_forgotten[0]}`);
});

