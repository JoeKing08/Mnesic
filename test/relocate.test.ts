/**
 * relocate.test.ts — bank-sovereignty v1 §5 probe locks.
 * RL-L1 scan split / RL-L2 read split / RL-L3 tombstone spatial discipline (directed,
 *   never forget-routed; third-space copy immune) / RL-L4 crash-resume completion /
 *   RL-L5 resurrection guards / RL-L6 stream audit evidence.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { MemoryBank } from '../src/memory/bank.js';
import { relocateMemory, resumeRelocations, relocateLedgerPath } from '../src/memory/relocate.js';
import { StreamStore } from '../src/memory/stream-store.js';

function mkHome(tag: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mns-rel-${tag}-`));
}

function mkEngine(home: string): LocalOfflineEngine {
  return new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
}

function seedChain(bank: MemoryBank): { id: string } {
  const w = bank.write({ content: 'revision one content', importance: 300, category: 'project', tags: ['t'] });
  bank.update(w.memory_id, { content: 'revision two content', importance: 400 });
  bank.update(w.memory_id, { content: 'revision three content', importance: 500 });
  return { id: w.memory_id };
}

test('RL-L1+L2 (scan/read split): relocated memory serves from target, never from source — same id, full chain', () => {
  const home = mkHome('l1');
  const engine = mkEngine(home);
  const bank = new MemoryBank(engine, { spaceId: 'bank' });
  const { id } = seedChain(bank);

  const res = relocateMemory(engine, id, 'bank', 'vault', 'test relocation');
  assert.equal(res.revisions_moved, 3);

  // source: read null, scan absent from live view
  assert.equal(bank.read(id), null);
  assert.equal(bank.scan().some((e) => e.memory_id === id), false);
  // metadata evidence surface: annotated relocated_to, not forgotten
  const meta = bank.scan({ include_history: true, include_forgotten_metadata: true }).filter((e) => e.memory_id === id);
  assert.ok(meta.length > 0);
  assert.ok(meta.every((e) => e.relocated_to === 'vault'));
  assert.ok(meta.every((e) => e.forgotten === false));

  // target: full chain intact, same id, byte-identical contents
  const vault = new MemoryBank(engine, { spaceId: 'vault' });
  const tip = vault.read(id);
  assert.ok(tip);
  assert.equal(tip.content, 'revision three content');
  assert.equal(tip.importance, 500);
  const hist = vault.scan({ include_history: true }).filter((e) => e.memory_id === id).sort((a, b) => a.revision - b.revision);
  assert.equal(hist.length, 3);
  assert.equal(hist[0].content, 'revision one content');
  assert.equal(hist[1].content, 'revision two content');
});

test('RL-L3 (spatial discipline): relocate tombstone never forget-routes — a third-space same-id copy is immune', () => {
  const home = mkHome('l3');
  const engine = mkEngine(home);
  const bank = new MemoryBank(engine, { spaceId: 'bank' });
  const vault2 = new MemoryBank(engine, { spaceId: 'vault2' });
  const { id } = seedChain(bank);
  // multi-bank same-id coexistence (system-normal): copy lives in vault2 independently
  vault2.write({ memory_id: id, content: 'revision one content', importance: 300, category: 'project', tags: ['t'] });

  relocateMemory(engine, id, 'bank', 'vault', 'test');

  // the vault2 copy is UNTOUCHED — relocate tombstone lives in bank's history and
  // governs bank alone; it is not forget and never propagates by id
  const surviving = vault2.read(id);
  assert.ok(surviving, 'third-space copy must survive the relocation tombstone');
  assert.equal(vault2.scan({ include_history: true, include_forgotten_metadata: true }).filter((e) => e.memory_id === id)[0].relocated_to, undefined);
});

test('RL-L4 (crash resume): interrupted copying-phase intent completes forward on restart replay', () => {
  const home = mkHome('l4');
  const engine = mkEngine(home);
  const bank = new MemoryBank(engine, { spaceId: 'bank' });
  const { id } = seedChain(bank);

  // simulate crash mid-copy: ledger intent at 'copying' with nothing landed yet
  // (wave-B import is atomic — partial chains are collision evidence, never resumed silently)
  const vault = new MemoryBank(engine, { spaceId: 'vault' });
  const intent = {
    op_id: 'rop-crashsim',
    memory_id: id,
    from_space: 'bank',
    to_space: 'vault',
    reason: 'crash simulation',
    phase: 'copying',
    revisions_total: 3,
    started_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
  fs.writeFileSync(relocateLedgerPath(home), JSON.stringify(intent) + '\n', { mode: 0o600 });

  // restart replay: resumes forward — remaining revisions copied, tombstone committed
  const rr = resumeRelocations(engine);
  assert.equal(rr.resumed, 1);
  assert.equal(rr.failed.length, 0);
  assert.equal(bank.read(id), null);
  const tip = vault.read(id);
  assert.ok(tip);
  assert.equal(tip.content, 'revision three content');
  assert.equal(vault.scan({ include_history: true }).filter((e) => e.memory_id === id).length, 3);
});

test('RL-L5 (resurrection guards): write/update into the vacated space is loud split-brain refusal', () => {
  const home = mkHome('l5');
  const engine = mkEngine(home);
  const bank = new MemoryBank(engine, { spaceId: 'bank' });
  const { id } = seedChain(bank);
  relocateMemory(engine, id, 'bank', 'vault', 'test');

  assert.throws(
    () => bank.write({ memory_id: id, content: 'sneaky resurrection', importance: 100, category: 'project' }),
    /relocated to space 'vault'/,
  );
  assert.throws(
    () => bank.update(id, { content: 'sneaky update' }),
    /relocated to space 'vault'/,
  );
});

test('RL-L6 (audit evidence): relocation leaves operator-action evidence on the home stream tape', () => {
  const home = mkHome('l6');
  const engine = mkEngine(home);
  const bank = new MemoryBank(engine, { spaceId: 'bank' });
  const { id } = seedChain(bank);
  relocateMemory(engine, id, 'bank', 'vault', 'audit probe');

  const store = new StreamStore(home);
  const beacons = fs.readdirSync(path.join(home, 'stream')).filter((f) => f.startsWith('seg-'));
  assert.ok(beacons.length > 0, 'stream segment must exist for the ceremony beacon');
  let found = false;
  for (const seg of beacons) {
    const beacon = seg.replace(/^seg-/, '').replace(/\.jsonl$/, '');
    for (const entry of store.entriesOf(beacon)) {
      const plain = store.readVerbatim(entry);
      if (plain?.user_msg?.includes('[operator relocate ceremony]') && plain.user_msg.includes(id)) found = true;
    }
  }
  assert.ok(found, 'relocate ceremony evidence must be on the stream audit tape');
});

test('RL-L7 (identity continuity is operator-only): relocate never forgets — target chain readable, source key shredded', () => {
  const home = mkHome('l7');
  const engine = mkEngine(home);
  const bank = new MemoryBank(engine, { spaceId: 'bank' });
  const { id } = seedChain(bank);
  relocateMemory(engine, id, 'bank', 'vault', 'test');

  // source: key gone (crypto-shredded) — history bytes lossless but undecryptable
  // scan of source with metadata flag must NOT expose content
  const meta = bank.scan({ include_history: true, include_forgotten_metadata: true }).filter((e) => e.memory_id === id);
  assert.ok(meta.every((e) => e.content === undefined), 'source must never serve content after relocation shred');
});

test('xiaoc-s2-r3-audit: relocateMemory rejects conflicting open intent spaces and non-ENOENT ledger read fails closed', async () => {
  const home = mkHome('s2r3-conflict');
  const engine = mkEngine(home);
  const bank = new MemoryBank(engine, { spaceId: 'bank' });
  const { id } = seedChain(bank);

  const openIntent = {
    op_id: 'rop-open-other',
    memory_id: id,
    from_space: 'bank',
    to_space: 'vault',
    reason: 'pending move',
    phase: 'copying',
    revisions_total: 3,
    started_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
  fs.writeFileSync(relocateLedgerPath(home), JSON.stringify(openIntent) + '\n', { mode: 0o600 });

  assert.throws(
    () => relocateMemory(engine, id, 'bank', 'cold', 'different target'),
    /relocate conflict: open intent rop-open-other/,
    'conflicting open intent route must fail closed instead of silently completing bank->vault',
  );

  // Non-ENOENT ledger error (directory at ledger path -> EISDIR) must fail closed, never return []
  const badHome = mkHome('s2r3-eisdir');
  const badEngine = mkEngine(badHome);
  fs.mkdirSync(relocateLedgerPath(badHome));
  assert.throws(
    () => resumeRelocations(badEngine),
    (err: unknown) => err instanceof Error && (err as NodeJS.ErrnoException).code === 'EISDIR',
    'non-ENOENT ledger read must throw instead of silently returning []',
  );

  // SessionRegistry: non-finite ttlMs rejected and Infinity `at` lines ignored
  const { SessionRegistry } = await import('../src/memory/session-registry.js');
  assert.throws(() => new SessionRegistry(badHome, 'p1', Number.NaN), /ttlMs must be a positive finite number/);
  assert.throws(() => new SessionRegistry(badHome, 'p1', 0), /ttlMs must be a positive finite number/);
  const srHome = mkHome('s2r3-sr');
  const sr = new SessionRegistry(srHome, 'p1', 1000);
  fs.mkdirSync(path.join(srHome, 'session-registry'), { recursive: true });
  fs.writeFileSync(
    path.join(srHome, 'session-registry', 'proc-evil.jsonl'),
    '{"op":"activate","token":"immortal","at":1e309,"base":"b"}\n{"op":"activate","token":"good","at":500,"base":"b"}\n',
  );
  const folded = sr.fold(600);
  assert.equal(folded.has('immortal'), false, 'Infinity timestamp line must be dropped, never immortal');
  assert.equal(folded.has('good'), true);
});
