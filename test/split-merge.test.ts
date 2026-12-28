/**
 * split-merge.test.ts — bank bidirectional morphing probes (round-1 signed shape).
 * SM-L1: split by tag moves exactly the tagged set; verify-split confirms zero remainder
 * SM-L2: execution-time conflict — divergent same-id in target is skipped loud, batch continues
 * SM-L3: convergent byte-identical coexistence is NOT a conflict — the move completes
 * SM-L4: retirement refuses writes on the spot; unretire restores; tombstones still flow
 * SM-L5: merge moves everything live; source is never auto-retired
 * SM-L6: down-classification batch move refuses without --yes — the bulk spillway stays gated
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { MemoryBank } from '../src/memory/bank.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(here, '..', 'src', 'memory', 'memory-sync.js');

function mkHome(tag: string): string {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), `mns-sm-${tag}-`));
  execFileSync(process.execPath, [CLI, 'init', '--home', home], { stdio: 'pipe' });
  return home;
}

function run(args: string[]): { out: string; err: string; ok: boolean } {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });
  return { out: r.stdout ?? '', err: r.stderr ?? '', ok: (r.status ?? 1) === 0 };
}

function openBankAt(home: string, space: string): MemoryBank {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
  return new MemoryBank(engine, { spaceId: space });
}

test('SM-L1: split by tag moves exactly the tagged set; verify-split confirms zero remainder', () => {
  const home = mkHome('l1');
  const bank = openBankAt(home, 'bank');
  bank.write({ content: 'work fact alpha', importance: 100, category: 'project', tags: ['work'] } as never);
  bank.write({ content: 'work fact beta', importance: 100, category: 'project', tags: ['work'] } as never);
  bank.write({ content: 'personal fact', importance: 100, category: 'project', tags: ['personal'] } as never);

  const r = run(['split', '--home', home, '--from', 'bank', '--to', 'workbank', '--tag', 'work', '--reason', 'splitting work out']);
  assert.ok(r.ok, `split runs clean: ${r.err}`);
  assert.match(r.out, /moved: 2/);

  const workbank = openBankAt(home, 'workbank');
  assert.equal(workbank.scan().filter((e) => !e.superseded).length, 2);
  const remaining = openBankAt(home, 'bank').scan().filter((e) => !e.superseded);
  assert.equal(remaining.length, 1);
  assert.equal(remaining[0].content, 'personal fact');

  const v = run(['verify-split', '--home', home, '--from', 'bank', '--tag', 'work']);
  assert.match(v.out, /ZERO live memories/, 'selector-rerun IS the completion proof');
});

test('SM-L2: execution-time conflict — divergent same-id in target is skipped loud, batch continues', () => {
  const home = mkHome('l2');
  const bank = openBankAt(home, 'bank');
  const shared = bank.write({ content: 'shared origin fact', importance: 100, category: 'project', tags: ['mv'] } as never);
  bank.write({ content: 'innocent bystander', importance: 100, category: 'project', tags: ['mv'] } as never);
  // divergent twin in target: same id, DIFFERENT content — independently evolved, never mergeable
  const cold = openBankAt(home, 'cold');
  cold.write({ content: 'a different truth entirely', importance: 100, category: 'project', memory_id: shared.memory_id } as never);

  const r = run(['split', '--home', home, '--from', 'bank', '--to', 'cold', '--tag', 'mv', '--reason', 'test']);
  assert.match(r.err, /CONFLICT-skipped: 1/, 'conflict surfaces loud in the report');
  assert.ok(r.err.includes(shared.memory_id), 'the conflicting id is named');
  assert.match(r.out, /moved: 1/, 'the innocent bystander moved — 3 conflicts never hold 497 hostage');
  assert.equal(openBankAt(home, 'cold').read(shared.memory_id)?.content, 'a different truth entirely', 'target content untouched — never historiography');
});

test('SM-L3: convergent byte-identical coexistence is NOT a conflict — the move completes', () => {
  const home = mkHome('l3');
  const bank = openBankAt(home, 'bank');
  const w = bank.write({ content: 'multi-bank era fact', importance: 100, category: 'project', tags: ['mv'] } as never);
  // byte-identical twin in target (multi-bank write era shape — same bytes, same chain)
  const exported = bank.relocationExport(w.memory_id)!;
  const vault = openBankAt(home, 'vault');
  vault.relocationImport(w.memory_id, exported.revisions.map((r) => r.payload) as never);
  fs.mkdirSync(path.join(home, 'memory-keys', 'vault'), { recursive: true });
  fs.copyFileSync(path.join(home, 'memory-keys', 'bank', `${w.memory_id}.key`), path.join(home, 'memory-keys', 'vault', `${w.memory_id}.key`));

  const r = run(['split', '--home', home, '--from', 'bank', '--to', 'vault', '--tag', 'mv', '--reason', 'converge']);
  assert.ok(r.ok, `convergent move completes: ${r.err}`);
  assert.match(r.out, /moved: 1/, 'byte-identical coexistence is convergence, not conflict');
  assert.ok(!r.err.includes('CONFLICT'), 'no false conflict alarm');
});

test('SM-L4: retirement refuses writes on the spot; unretire restores', () => {
  const home = mkHome('l4');
  const bank = openBankAt(home, 'bank');
  bank.write({ content: 'pre-retirement fact', importance: 100, category: 'project' } as never);

  const noYes = run(['retire', '--home', home, '--space', 'bank', '--reason', 'done with this bank']);
  assert.ok(!noYes.ok, 'retire without --yes refuses — dangerous goods ceremony');
  const r = run(['retire', '--home', home, '--space', 'bank', '--reason', 'done with this bank', '--yes']);
  assert.ok(r.ok, `retire ceremony runs: ${r.err}`);

  assert.throws(() => openBankAt(home, 'bank').write({ content: 'post-retirement write', importance: 100, category: 'project' } as never), /RETIRED/, 'writes die loudly in a retired bank');
  // reads still work — retirement is not deletion
  assert.equal(openBankAt(home, 'bank').scan().filter((e) => !e.superseded).length, 1);

  const u = run(['unretire', '--home', home, '--space', 'bank', '--reason', 'operator changed mind']);
  assert.ok(u.ok);
  openBankAt(home, 'bank').write({ content: 'post-unretirement write', importance: 100, category: 'project' } as never);
  assert.equal(openBankAt(home, 'bank').scan().filter((e) => !e.superseded).length, 2, 'unretire restores write capacity — reversible but loudly bilateral');
});

test('SM-L5: merge moves everything live; source never auto-retired', () => {
  const home = mkHome('l5');
  const small1 = openBankAt(home, 'small1');
  small1.write({ content: 'fact in small one', importance: 100, category: 'project' } as never);
  const small2 = openBankAt(home, 'small2');
  small2.write({ content: 'fact in small two', importance: 100, category: 'project' } as never);

  const r = run(['merge', '--home', home, '--from', 'small1', '--to', 'bigbank', '--reason', 'consolidating']);
  assert.ok(r.ok, `merge runs: ${r.err}`);
  assert.match(r.out, /NOT auto-retired/, 'retirement is its own ceremony, never a merge side-effect');
  assert.equal(openBankAt(home, 'bigbank').scan().filter((e) => !e.superseded).length, 1);
  // the retired-then-verified flow: operator retires explicitly after checking
  const rt = run(['retire', '--home', home, '--space', 'small1', '--reason', 'merged into bigbank', '--yes']);
  assert.ok(rt.ok);
});

test('SM-L6: down-classification batch move refuses without --yes — the bulk spillway stays gated', () => {
  const home = mkHome('l6');
  // declare tiers: vault=2 (higher confidentiality), bank=1
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({
    vault: { classification: 2 },
    bank: { classification: 1 },
  }));
  const vault = openBankAt(home, 'vault');
  vault.write({ content: 'sensitive fact', importance: 100, category: 'project', tags: ['sens'] } as never);

  const refused = run(['split', '--home', home, '--from', 'vault', '--to', 'bank', '--tag', 'sens', '--reason', 'test']);
  assert.ok(!refused.ok, 'down-classification refuses without --yes');
  assert.match(refused.err, /DOWN-CLASSIFICATION/, 'the refusal names the spillway');

  const confirmed = run(['split', '--home', home, '--from', 'vault', '--to', 'bank', '--tag', 'sens', '--reason', 'test', '--yes']);
  assert.ok(confirmed.ok, `operator-confirmed downgrade proceeds: ${confirmed.err}`);
  assert.match(confirmed.err, /WARNING: down-classification/, 'the warning fires even when confirmed');
});

test('SM-L7: replication-time write into a retired bank — accepted but flagged loud (round-2 signed)', () => {
  // federation consistency beats local retirement walls: refusing a replicated write would
  // fork peer history. the window semantics are re-judged from leak to loud historical fact:
  // the write lands, decrypts, and carries post_retirement=true in scan forever.
  const home = mkHome('l7');
  const bank = openBankAt(home, 'bank');
  const w = bank.write({ content: 'pre-retirement baseline', importance: 100, category: 'project' } as never);
  run(['retire', '--home', home, '--space', 'bank', '--reason', 'l7 test', '--yes']);

  // honest replication simulation: replication is byte-VERBATIM payload replay — the peer
  // wrote before the retire verdict reached it, and its encrypted payload rides the sync
  // rail afterwards. we mint the real payload in a sibling space (same machinery, real
  // ciphertext), then replay it into the retired bank through the shared commit primitive
  // (the same rail importSyncPackage drives) — the local write() gate correctly never sees it
  const peer = openBankAt(home, 'vault');
  const peerWrite = peer.write({ content: 'written on a peer before the retire verdict arrived', importance: 100, category: 'project' } as never);
  const peerRaw = (peer as never as { scanRawRecords(): Array<{ payload: Record<string, unknown> }> }).scanRawRecords();
  const replicatedPayload = peerRaw.map((r) => r.payload).find((pl) => (pl as { memory_id?: string }).memory_id === peerWrite.memory_id && (pl as { type?: string }).type === 'mem:write')!;
  const bank2 = openBankAt(home, 'bank');
  (bank2 as never as { commitMemRecords(p: unknown[]): unknown }).commitMemRecords([replicatedPayload]);
  const scan = openBankAt(home, 'bank').scan();
  const flagged = scan.find((e) => e.memory_id === peerWrite.memory_id);
  assert.ok(flagged, 'the replicated write LANDS — federation history never forks over a local lifecycle verdict');
  assert.equal((flagged as { post_retirement?: boolean }).post_retirement, true, 'flagged loud as a post-retirement write');
  // the baseline pre-retirement write carries no flag — annotation is precise, not a blanket smear
  const baseline = scan.find((e) => e.memory_id === w.memory_id);
  assert.ok(baseline && !(baseline as { post_retirement?: boolean }).post_retirement, 'pre-retirement writes stay clean');
  // and after unretire + new write, later writes are clean too — the window is honest about its boundaries
  run(['unretire', '--home', home, '--space', 'bank', '--reason', 'l7 reopen']);
  openBankAt(home, 'bank').write({ content: 'post-unretirement write', importance: 100, category: 'project' } as never);
  const scan2 = openBankAt(home, 'bank').scan();
  const later = scan2.find((e) => e.content === 'post-unretirement write');
  assert.ok(later && !(later as { post_retirement?: boolean }).post_retirement, 'writes after unretire are outside the window');
  // but the historical fact never washes away
  assert.equal((scan2.find((e) => e.memory_id === peerWrite.memory_id) as { post_retirement?: boolean }).post_retirement, true, 'the loud fact is permanent history');
});

test('SM-L8 (xiaob-r1): RELOCATE-CONFLICT never leaves a stuck intent and never hijacks future relocate to another space', () => {
  const home = mkHome('l8');
  const bank = openBankAt(home, 'bank');
  const shared = bank.write({ content: 'origin truth', importance: 100, category: 'project', tags: ['mv'] } as never);
  const cold = openBankAt(home, 'cold');
  cold.write({ content: 'divergent truth in cold', importance: 100, category: 'project', memory_id: shared.memory_id } as never);

  // conflict against 'cold'
  const r = run(['split', '--home', home, '--from', 'bank', '--to', 'cold', '--tag', 'mv', '--reason', 'conflict probe']);
  assert.match(r.err, /CONFLICT-skipped: 1/);

  // ledger must NOT contain an open/stuck copying intent for the skipped memory
  const ledgerPath = path.join(home, 'relocate-ledger.jsonl');
  if (fs.existsSync(ledgerPath)) {
    const open = fs.readFileSync(ledgerPath, 'utf8')
      .split('\n').filter((l) => l.trim().length > 0)
      .map((l) => JSON.parse(l) as { phase: string })
      .filter((i) => i.phase !== 'done');
    assert.equal(open.length, 0, 'pre-mutation RELOCATE-CONFLICT must leave zero open intents in relocate-ledger.jsonl');
  }

  // subsequent relocate of the same memory to a DIFFERENT target space must succeed (not be hijacked by stale 'cold' intent)
  const r2 = run(['relocate', '--home', home, '--id', shared.memory_id, '--from', 'bank', '--to', 'otherbank', '--reason', 'reroute after conflict']);
  assert.ok(r2.ok, `relocate to alternative space succeeds: ${r2.err}`);
  assert.equal(openBankAt(home, 'otherbank').read(shared.memory_id)?.content, 'origin truth');
});

test('SM-L9 (xiaob-r1): single-item mns sync relocate enforces classificationGate on down-classification', () => {
  const home = mkHome('l9');
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({
    vault: { classification: 2 },
    bank: { classification: 1 },
  }));
  const vault = openBankAt(home, 'vault');
  const w = vault.write({ content: 'tier-2 secret', importance: 100, category: 'project' } as never);

  const refused = run(['relocate', '--home', home, '--id', w.memory_id, '--from', 'vault', '--to', 'bank', '--reason', 'single downgrade']);
  assert.ok(!refused.ok, 'single relocate down-classification must refuse without --yes');
  assert.match(refused.err, /DOWN-CLASSIFICATION/);

  const confirmed = run(['relocate', '--home', home, '--id', w.memory_id, '--from', 'vault', '--to', 'bank', '--reason', 'single downgrade', '--yes']);
  assert.ok(confirmed.ok, `single relocate down-classification succeeds with --yes: ${confirmed.err}`);
  assert.equal(openBankAt(home, 'bank').read(w.memory_id)?.content, 'tier-2 secret');
});
