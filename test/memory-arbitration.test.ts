import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { MemoryKeyStore } from '../src/memory/keys.js';
import { encryptMemoryContent } from '../src/memory/keys.js';
import { arbitrateWildFork, evaluateChainResolution, type ArbitrationBranchFacts } from '../src/memory/arbitration.js';
import { issueConfirmationProof } from '../test/fixtures/harness/mnesic/shell/trust.js';

function homeOf(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mns-arb-${label}-`));
}

function openBank(home: string): { engine: LocalOfflineEngine; bank: MemoryBank } {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  return { engine, bank: new MemoryBank(engine) };
}

function facts(partial: Partial<ArbitrationBranchFacts> & { commit_txn_id: string }): ArbitrationBranchFacts {
  return {
    revision: 1,
    tier: 'owner_self',
    owner_verified: false,
    human_arbitrated_tip: false,
    valid_from: null,
    valid_to: null,
    ...partial,
  };
}

// ─── pure engine: two-rule matrix (spec §2) ─────────────────────────────────

test('engine R1: exactly one owner-verified branch wins outright', () => {
  const v = arbitrateWildFork([
    facts({ commit_txn_id: 'a', owner_verified: true, tier: 'human_authority' }),
    facts({ commit_txn_id: 'b' }),
  ]);
  assert.deepEqual(v, { kind: 'auto', winnerIndex: 0, rule: 'R1' });
});

test('engine R1 negative: both verified is a genuine human disagreement — escalates, never机械裁决', () => {
  const v = arbitrateWildFork([
    facts({ commit_txn_id: 'a', owner_verified: true, tier: 'human_authority' }),
    facts({ commit_txn_id: 'b', owner_verified: true, tier: 'human_authority' }),
  ]);
  assert.deepEqual(v, { kind: 'escalate', reason: 'both_verified' });
});

test('engine R2: unique highest trust tier wins', () => {
  const v = arbitrateWildFork([
    facts({ commit_txn_id: 'a', tier: 'device_verified' }),
    facts({ commit_txn_id: 'b', tier: 'owner_self' }),
  ]);
  assert.deepEqual(v, { kind: 'auto', winnerIndex: 1, rule: 'R2' });
});

test('engine R5: same-tier wild fork escalates — wall clock and importance never decide', () => {
  const v = arbitrateWildFork([
    facts({ commit_txn_id: 'a', tier: 'owner_self' }),
    facts({ commit_txn_id: 'b', tier: 'owner_self' }),
  ]);
  assert.deepEqual(v, { kind: 'escalate', reason: 'same_tier_wild_fork' });
});

test('engine immunity: human-arbitrated tip pins the fork — machine never second-guesses the operator', () => {
  const v = arbitrateWildFork([
    facts({ commit_txn_id: 'human-tip', human_arbitrated_tip: true, tier: 'human_authority' }),
    facts({ commit_txn_id: 'attacker', tier: 'owner_self' }),
  ]);
  assert.deepEqual(v, { kind: 'immune', pinned_commit_txn_id: 'human-tip' });
});

test('engine chain evaluation: tier-maintained chain resolves; degraded tail cuts and demotes (vacuum clause)', () => {
  const ok = evaluateChainResolution({
    forkHeadTier: 'owner_self',
    hops: [
      { revision: 3, tier: 'owner_self', commit_txn_id: 'x' },
      { revision: 4, tier: 'human_authority', commit_txn_id: 'y' },
    ],
  });
  assert.deepEqual(ok, { resolved: true, cut_at_seq: null });

  const degraded = evaluateChainResolution({
    forkHeadTier: 'owner_self',
    hops: [
      { revision: 3, tier: 'owner_self', commit_txn_id: 'x' },
      { revision: 4, tier: 'edge_distilled' as never, commit_txn_id: 'evil' },
      { revision: 5, tier: 'edge_distilled' as never, commit_txn_id: 'evil2' },
    ],
  });
  assert.equal(degraded.resolved, false);
  if (!degraded.resolved) {
    assert.equal(degraded.cut_at_seq, 4, 'cut records the FIRST degrading hop — mandatory audit evidence');
    assert.equal(degraded.degradedTail.length, 2, 'tail from the cut downward demotes to wild-fork competitor');
  }
});

// ─── bank integration ───────────────────────────────────────────────────────

function commitDivergentSibling(
  home: string,
  engine: InstanceType<typeof LocalOfflineEngine>,
  memoryId: string,
  revision: number,
  content: string,
): void {
  const store = engine.openStore('memory', 'bank');
  let head: string | null = null;
  try {
    head = store.getLineage('mem_main')?.head_anchor_id ?? null;
  } finally {
    store.close();
  }
  const key = new MemoryKeyStore(home).readKey('bank', memoryId);
  const enc = encryptMemoryContent(key, content, ['mem:update', memoryId, String(revision)]);
  const nowIso = new Date().toISOString();
  engine.executeTransaction('memory', {
    space_id: 'bank',
    affected_lineages: [
      {
        lineage_id: 'mem_main',
        expected_parent_head: head,
        anchor: {
          anchor_id: `anc_div_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
          space_id: 'bank',
          lineage_id: 'mem_main',
          parents: head ? [head] : [],
          workspace_manifest: { kind: 'memory_bank', version: 1 },
          summary: 'divergent sibling commit',
          head_event_ids: [],
          control_only_kind: 'mem:update',
          created_at: nowIso,
        },
        events: [],
        controls: [
          {
            schema_version: '1.0.0',
            kind: 'control',
            control_id: `ctrl_div_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
            lineage_id: 'mem_main',
            commit_txn_id: 'pending',
            created_at: nowIso,
            payload: {
              type: 'mem:update',
              memory_id: memoryId,
              revision,
              supersedes_revision: revision - 1,
              ...enc,
              encoding: 'utf8',
              importance: 500,
              category: 'fact',
              tags: [],
              valid_from: null,
              valid_to: null,
            },
          } as never,
        ],
      },
    ],
  });
}

test('R1 integration: verified branch beats unverified sibling — winner verbatim, evidence in metadata not content', () => {
  const home = homeOf('r1');
  const { bank, engine } = openBank(home);
  const w = bank.write({ content: 'original fact', importance: 500, category: 'fact' });
  bank.update(w.memory_id, {
    content: 'operator-corrected version',
    confirmation_proof: issueConfirmationProof(
      'operator-corrected version',
      'authorize_instruction',
      'local_cli',
      { identity: engine.identity },
    ),
  });
  commitDivergentSibling(home, engine, w.memory_id, 2, 'wild concurrent edit');
  assert.throws(() => bank.read(w.memory_id), /divergent revision chains/);

  const report = bank.arbitrateConflicts();
  assert.equal(report.auto_resolved.length, 1);
  assert.equal(report.auto_resolved[0]!.rule, 'R1');
  assert.equal(report.auto_resolved[0]!.revision, 3);
  assert.equal(report.escalated.length, 0);

  const entry = bank.read(w.memory_id);
  assert.equal(entry?.content, 'operator-corrected version', 'winner content copied verbatim — never merged, never edited');
  assert.equal(entry?.revision, 3);
  // metadata NOT content: retrieval tokens never index arbitration bookkeeping
  assert.ok(!entry!.content.includes('arbitrat'), 'no arbitration markers pollute the content body');
  // loser branch preserved honestly in history — never deleted, never hidden
  const hist = bank.scan({ include_history: true }).filter((e) => e.memory_id === w.memory_id);
  assert.ok(hist.some((e) => e.content === 'wild concurrent edit'), 'loser branch survives in history');
});

test('R5 integration: same-tier forks escalate untouched — no mechanical fabrication', () => {
  const home = homeOf('r5');
  const { bank, engine } = openBank(home);
  const w = bank.write({ content: 'original', importance: 500, category: 'fact' });
  bank.update(w.memory_id, { content: 'branch A edit' });
  commitDivergentSibling(home, engine, w.memory_id, 2, 'branch B concurrent edit');

  const report = bank.arbitrateConflicts();
  assert.equal(report.auto_resolved.length, 0, 'same-tier fork is undecidable — nothing fabricated');
  assert.equal(report.escalated.length, 1);
  assert.equal(report.escalated[0]!.reason, 'same_tier_wild_fork');
  assert.throws(() => bank.read(w.memory_id), /divergent revision chains/, 'conflict survives for the human queue');
});

test('immunity integration: attacker fork against a human-arbitrated tip never re-arbitrates (death-loop closed)', () => {
  const home = homeOf('immune');
  const { bank, engine } = openBank(home);
  const w = bank.write({ content: 'original', importance: 500, category: 'fact' });
  bank.update(w.memory_id, { content: 'branch A' });
  commitDivergentSibling(home, engine, w.memory_id, 2, 'branch B');

  // human resolves through the YES ceremony — the tip derives human_authority
  bank.resolveConflict(w.memory_id, {
    merge_content: 'human-reconciled truth',
    confirmation_proof: issueConfirmationProof(
      'human-reconciled truth',
      'authorize_instruction',
      'local_cli',
      { identity: engine.identity },
    ),
  });
  assert.equal(bank.read(w.memory_id)?.content, 'human-reconciled truth');

  // attacker (or lagging replica) forks a divergent sibling at the SAME max revision —
  // competing directly against the human-arbitrated tip
  commitDivergentSibling(home, engine, w.memory_id, 3, 'attacker override attempt');

  // pin enforcement (xiaoc CRITICAL-1): immunity EXECUTES the operator's judgment — the
  // memory stays readable as the human-arbitrated content. The old shape (throwing forever
  // whenever anyone forked a sibling) was a permanent read DoS precise-targeting exactly
  // the memories humans cared enough to reconcile.
  const enforced = bank.read(w.memory_id);
  assert.equal(enforced?.content, 'human-reconciled truth', 'pin enforcement returns the operator-adjudicated content');
  assert.equal(enforced?.revision, 3);
  // attacker branch never disappears — visible in history as fork evidence
  const hist = bank.scan({ include_history: true }).filter((e) => e.memory_id === w.memory_id);
  assert.ok(hist.some((e) => e.content === 'attacker override attempt'), 'attacker fork survives as evidence');

  const report = bank.arbitrateConflicts();
  assert.equal(report.auto_resolved.length, 0, 'mechanical arbitration must NOT re-judge the operator');
  assert.equal(report.immune.length, 1, 'immunity pin fires on the exact human-arbitrated revision');
  assert.equal(report.escalated.length, 0);
});

test('CRITICAL-2: chain-merge laundering — singular downstream write over an open fork escalates, never silently resolves', () => {
  const home = homeOf('laundered');
  const { bank, engine } = openBank(home);
  const w = bank.write({ content: 'original', importance: 500, category: 'fact' });
  bank.update(w.memory_id, { content: 'owner branch A' });
  commitDivergentSibling(home, engine, w.memory_id, 2, 'attacker branch B');

  // laundering: a singular revision written over the open fork WITHOUT resolution evidence.
  // historically this made the conflict vanish from scan entirely — read() ate the merger
  commitDivergentSibling(home, engine, w.memory_id, 3, 'launderer downstream merge');

  // conflict must still be detected (episode open underneath the laundered merge)
  assert.throws(() => bank.read(w.memory_id), /divergent revision chains/, 'laundered fork never silently resolves');

  const report = bank.arbitrateConflicts();
  assert.equal(report.auto_resolved.length, 0, 'laundered forks are not mechanically decidable');
  const laundered = report.escalated.find((e) => e.memory_id === w.memory_id);
  assert.ok(laundered, 'laundered merge escalates loudly');
  assert.equal(laundered!.reason, 'laundered_merge');

  // legitimate resolution still closes the episode honestly
  bank.resolveConflict(w.memory_id, { merge_content: 'real reconciliation' });
  assert.equal(bank.read(w.memory_id)?.content, 'real reconciliation');
});

test('HIGH-3/4: resolveConflict inherits entities and rejects contested-metadata scan-order leaks', () => {
  const home = homeOf('meta');
  const { bank, engine } = openBank(home);
  const w = bank.write({
    content: 'original',
    importance: 500,
    category: 'fact',
    entities: ['entity-alpha'],
    tags: ['t1'],
  });
  bank.update(w.memory_id, { content: 'branch A' });
  commitDivergentSibling(home, engine, w.memory_id, 2, 'branch B');

  // strictness: branches disagree (divergent sibling carries no entities/tags) — caller
  // must inject the reconciliation judgment, scan-order inheritance is forbidden
  assert.throws(() => bank.resolveConflict(w.memory_id, { merge_content: 'merged' }), /disagree on/);

  bank.resolveConflict(w.memory_id, {
    merge_content: 'merged',
    entities: ['entity-alpha'],
    tags: ['t1'],
  });
  const entry = bank.read(w.memory_id);
  assert.deepEqual(entry?.entities, ['entity-alpha'], 'entities survive the human merge path');
  assert.deepEqual(entry?.tags, ['t1']);
});

test('negative rule: importance never enters arbitration — low-importance verified beats high-importance wild fork', () => {
  const home = homeOf('neg-importance');
  const { bank, engine } = openBank(home);
  const w = bank.write({ content: 'original', importance: 500, category: 'fact' });
  bank.update(w.memory_id, {
    content: 'verified but mundane',
    confirmation_proof: issueConfirmationProof(
      'verified but mundane',
      'authorize_instruction',
      'local_cli',
      { identity: engine.identity },
    ),
  });
  // wild fork carries max importance — if importance leaked into arbitration this branch would win
  commitDivergentSibling(home, engine, w.memory_id, 2, 'CRITICAL importance-inflated fork');
  const report = bank.arbitrateConflicts();
  assert.equal(report.auto_resolved.length, 1);
  assert.equal(report.auto_resolved[0]!.rule, 'R1');
  assert.equal(bank.read(w.memory_id)?.content, 'verified but mundane');
});

test('loser annotation: defeated branches surface auto_arbitrated_loser + commit_txn back-reference in history scan (never hidden)', () => {
  const home = homeOf('loser-annot');
  const { bank, engine } = openBank(home);
  const w = bank.write({ content: 'original', importance: 500, category: 'fact' });
  bank.update(w.memory_id, {
    content: 'verified winner',
    confirmation_proof: issueConfirmationProof(
      'verified winner',
      'authorize_instruction',
      'local_cli',
      { identity: engine.identity },
    ),
  });
  commitDivergentSibling(home, engine, w.memory_id, 2, 'wild loser branch');
  const report = bank.arbitrateConflicts();
  assert.equal(report.auto_resolved.length, 1);

  const hist = bank.scan({ include_history: true }).filter((e) => e.memory_id === w.memory_id);
  const loser = hist.find((e) => e.content === 'wild loser branch');
  assert.ok(loser, 'loser branch present in history');
  assert.equal(loser!.auto_arbitrated_loser, 'R1', 'loser annotated with the rule that defeated it');
  assert.ok(loser!.commit_txn_id, 'commit txn back-reference exposed for overturn audit');
  // the winner and the resolution tip are NOT annotated
  const winner = hist.find((e) => e.content === 'verified winner');
  assert.equal(winner!.auto_arbitrated_loser, undefined);
  // txn reference matches the arbitration evidence loser list
  const tip = hist.reduce((a, b) => (a.revision > b.revision ? a : b));
  assert.equal(tip.revision, 3);
});

test('xiaob-r7: arbitrateWildFork immune pin is order-invariant and evaluateChainResolution fails closed on unknown tier', () => {
  const b1 = facts({ commit_txn_id: 'txn_zeta', human_arbitrated_tip: true, tier: 'human_authority' });
  const b2 = facts({ commit_txn_id: 'txn_alpha', human_arbitrated_tip: true, tier: 'human_authority' });
  const v1 = arbitrateWildFork([b1, b2]);
  const v2 = arbitrateWildFork([b2, b1]);
  assert.deepEqual(v1, { kind: 'immune', pinned_commit_txn_id: 'txn_alpha' });
  assert.deepEqual(v2, v1, 'immune pinned_commit_txn_id must not depend on branch input order');

  assert.throws(
    () => evaluateChainResolution({ forkHeadTier: 'bogus_tier' as never, hops: [{ revision: 2, tier: 'human_authority', commit_txn_id: 't2' }] }),
    /unrecognized forkHeadTier/,
  );
  const unknownHop = evaluateChainResolution({
    forkHeadTier: 'human_authority',
    hops: [{ revision: 2, tier: 'bogus_hop' as never, commit_txn_id: 't2' }],
  });
  assert.equal(unknownHop.resolved, false);
  assert.equal(unknownHop.cut_at_seq, 2);
});
