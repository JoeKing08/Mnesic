import test from 'node:test';
import assert from 'node:assert/strict';
import { detectSecretPatterns } from '../src/profile/local-offline/redaction.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { MemoryBank } from '../src/memory/bank.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

function freshBank() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sr-'));
  const engine = new LocalOfflineEngine({ homeDir: dir, registry: memoryRegistry() });
  return { bank: new MemoryBank(engine), dir };
}

test('wave-2 W2-5: detection hits canonical secret shapes, clean content silent', () => {
  assert.ok(detectSecretPatterns('my api_key = "sk-proj-abc123def456ghi789"').length > 0);
  assert.ok(detectSecretPatterns('postgres://admin:hunter2pass@db.internal:5432/prod').length > 0);
  assert.equal(detectSecretPatterns('the user prefers dark mode in all editors').length, 0);
});

test('wave-2 W2-5: warning annotation lands verbatim — content NOT redacted (lossless doctrine)', () => {
  const { bank } = freshBank();
  const secretContent = 'db password for staging: password = "sup3rs3cr3tvalu3"';
  assert.ok(detectSecretPatterns(secretContent).length > 0, 'fixture must hit');
  const w = bank.write({ content: secretContent, importance: 300, category: 'ops', secret_pattern_warning: true });
  const scan = bank.scan();
  const entry = scan.find((e) => e.memory_id === w.memory_id);
  assert.ok(entry, 'entry visible');
  assert.equal(entry!.secret_pattern_warning, true, 'annotation surfaced');
  assert.ok(entry!.content!.includes('sup3rs3cr3tvalu3'), 'content verbatim — lossless, never redacted');
});

test('wave-2 W2-5: annotation never silently dropped across updates', () => {
  const { bank } = freshBank();
  const w = bank.write({ content: 'key = "abcdefgh12345678"', importance: 300, category: 'ops', secret_pattern_warning: true });
  bank.update(w.memory_id, { content: 'rotated — secret removed, now uses vault' });
  const entry = bank.scan().find((e) => e.memory_id === w.memory_id)!;
  assert.equal(entry.secret_pattern_warning, true, 'annotation inherited — erasing warning without erasing memory would be a quiet lie');
  const clean = bank.write({ content: 'totally clean fact', importance: 300, category: 'ops' });
  assert.equal(bank.scan().find((e) => e.memory_id === clean.memory_id)!.secret_pattern_warning, undefined);
});
