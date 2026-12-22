/**
 * core-dst-convergence.test.ts — Core DST layer-1: seeded convergence oracle (D-5 migration).
 *
 * Doctrine (kernel contract §8.1 oracle-1 + §6.3 rule-8 + §3.3): monotonic projections must
 * converge to the SAME terminal state under ANY causally-valid replay order — commutative,
 * associative, idempotent. Before this probe the property rested on human confidence in the
 * purity of the functions ("我们相信纯函数写得对") — the exact shape the PCA paradigm hates.
 *
 * Harness: one fixed synthetic journal event DAG (grants, dispatches, revocations, decisions,
 * coordinator re-designation) replayed under N seeded permutations WITH duplication injection
 * (retransmission is a natural distributed failure mode). Oracle: canonical terminal state
 * is byte-identical across all seeds. A divergence is not a test flake — it is proof that
 * replicas watching different merge orders would fork semantically.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { projectJournalState, projectLifecycle, type ProjectedJournalState } from '../src/core/state-machine.js';
import { canonicalJson } from '../src/core/canonical.js';
import type { JournalEventRecord } from '../src/core/types.js';

// deterministic seeded RNG — reproducibility IS the point: a divergence must be replayable
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0; a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function mkEvent(
  id: string,
  type: string,
  preds: string[],
  data: Record<string, unknown>,
  epoch = 0,
): JournalEventRecord {
  return {
    schema_version: '1',
    journal_event_id: id,
    space_id: 'sp-dst',
    coordinator_lineage_id: 'lin-main',
    event_type: type,
    actor_lineage_id: 'lin-main',
    causal_predecessors: preds,
    commit_txn_id: `txn-${id}`,
    coordinator_epoch: epoch,
    created_at: '2026-01-01T00:00:00.000Z',
    data,
  };
}

/** fixed synthetic DAG — the SAME logical history, only replay order varies */
function buildDag(): JournalEventRecord[] {
  const evs: JournalEventRecord[] = [];
  evs.push(mkEvent('je-000', 'core:coordinator_designated', [], {
    coordinator_lineage_id: 'lin-main', coordinator_epoch: 0,
  }));
  // grant tree: parent + child grant (causally ordered), then a sibling grant
  const grantShape = {
    issuer_lineage_id: 'lin-main', grantee_lineage_id: 'lin-main',
    allowed_actions: ['dispatch'], workspace_scope: ['ws-1'],
    max_depth: 2, can_redelegate: true,
  };
  evs.push(mkEvent('je-001', 'core:grant_issued', ['je-000'], {
    ...grantShape, grant_id: 'g-parent', max_total_spawns: 10,
  }));
  evs.push(mkEvent('je-002', 'core:grant_issued', ['je-001'], {
    ...grantShape, grant_id: 'g-child', max_total_spawns: 4, parent_grant_id: 'g-parent',
  }));
  evs.push(mkEvent('je-003', 'core:grant_issued', ['je-001'], {
    ...grantShape, grant_id: 'g-sibling', max_total_spawns: 3, parent_grant_id: 'g-parent',
  }));
  // dispatch consumption on child grant
  evs.push(mkEvent('je-004', 'core:dispatch_committed', ['je-002'], {
    dispatch_id: 'd-1', grant_id: 'g-child', target_lineage_id: 'lin-worker',
  }));
  evs.push(mkEvent('je-005', 'core:dispatch_committed', ['je-004'], {
    dispatch_id: 'd-2', grant_id: 'g-child', target_lineage_id: 'lin-worker',
  }));
  // receipt + decision lifecycle
  evs.push(mkEvent('je-006', 'core:result_receipt_recorded', ['je-004'], {
    receipt_id: 'r-1', dispatch_id: 'd-1', target_id: 'd-1',
    source_lineage_id: 'lin-worker', source_anchor_id: 'anc-1',
    summary: 'work done', artifact_refs: [],
  }));
  evs.push(mkEvent('je-007', 'core:result_accepted', ['je-006'], {
    target_id: 'd-1', reason: 'work verified',
  }));
  // revocation of sibling grant (concurrent with dispatch chain — joins at je-008)
  evs.push(mkEvent('je-008', 'core:grant_revoked', ['je-003', 'je-007'], {
    grant_id: 'g-sibling', reason: 'operator rebalanced quota',
  }));
  // late independent monotonic fact causally concurrent with everything after je-001
  evs.push(mkEvent('je-009', 'core:result_receipt_recorded', ['je-001'], {
    receipt_id: 'r-2', dispatch_id: 'd-2', target_id: 'd-2',
    source_lineage_id: 'lin-worker', source_anchor_id: 'anc-2',
    summary: 'work done too', artifact_refs: [],
  }));
  return evs;
}

/**
 * causally-valid shuffle: a permutation is only honest if every event's predecessors
 * appear before it — replaying a DAG in an order that violates causality is not a
 * distributed systems scenario, it is a type error. Within that constraint the shuffle
 * is adversarial: any causally-valid linearization is fair game.
 */
function causalShuffle(evs: JournalEventRecord[], rand: () => number): JournalEventRecord[] {
  const remaining = new Map(evs.map((e) => [e.journal_event_id, e]));
  const placed = new Set<string>();
  const out: JournalEventRecord[] = [];
  while (remaining.size > 0) {
    const ready = [...remaining.values()].filter((e) =>
      e.causal_predecessors.every((p) => placed.has(p) || !remaining.has(p) && !evs.some((x) => x.journal_event_id === p)),
    );
    // pick a random ready event
    const pick = ready[Math.floor(rand() * ready.length)];
    out.push(pick);
    placed.add(pick.journal_event_id);
    remaining.delete(pick.journal_event_id);
  }
  return out;
}

/** canonical terminal-state fingerprint: order-independent serialization of every map/set */
function fingerprint(state: ProjectedJournalState): string {
  const sortObj = (m: Map<string, unknown>): Record<string, unknown> =>
    Object.fromEntries([...m.entries()].sort(([a], [b]) => a.localeCompare(b)));
  return canonicalJson({
    space_id: state.space_id,
    coordinator_lineage_ids: [...state.coordinator_lineage_ids].sort(),
    has_blocking_conflict: state.has_blocking_conflict,
    conflicts: state.conflicts.map((c) => ({ ...c, event_ids: [...c.event_ids].sort() }))
      .sort((a, b) => canonicalJson(a).localeCompare(canonicalJson(b))),
    receipts: sortObj(state.receipts as Map<string, unknown>),
    decisions: sortObj(state.decisions as Map<string, unknown>),
    grants: Object.fromEntries([...state.grants.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => [k, {
      grant: v.grant,
      remaining_spawns: v.remaining_spawns,
      revoked: v.revoked,
      revoked_by_event_ids: [...v.revoked_by_event_ids].sort(),
      children_grant_ids: [...v.children_grant_ids].sort(),
      used_dispatch_ids: [...v.used_dispatch_ids].sort(),
      consumer_event_ids: [...v.consumer_event_ids].sort(),
    }])),
    revoked_grant_ids: [...state.revoked_grant_ids].sort(),
  });
}

test('DST-CONV-1: monotonic journal projection converges byte-identically across 50 seeded causally-valid permutations', () => {
  const dag = buildDag();
  const baseline = fingerprint(projectJournalState('sp-dst', dag));
  const divergences: string[] = [];
  for (let seed = 1; seed <= 50; seed++) {
    const rand = mulberry32(seed);
    const shuffled = causalShuffle(dag, rand);
    const fp = fingerprint(projectJournalState('sp-dst', shuffled));
    if (fp !== baseline) divergences.push(`seed ${seed}`);
  }
  assert.deepEqual(divergences, [], `permutation divergence — replicas watching different merge orders would fork: ${divergences.join(',')}`);
});

test('DST-CONV-2: duplication injection — byte-identical retransmission collapses silently, terminal state invariant', () => {
  const dag = buildDag();
  const baseline = fingerprint(projectJournalState('sp-dst', dag));
  const divergences: string[] = [];
  for (let seed = 100; seed < 130; seed++) {
    const rand = mulberry32(seed);
    const shuffled = causalShuffle(dag, rand);
    // retransmission storm: duplicate 1-4 random events in place (the network does this for free)
    const dupCount = 1 + Math.floor(rand() * 4);
    const withDups = [...shuffled];
    for (let i = 0; i < dupCount; i++) {
      const idx = Math.floor(rand() * withDups.length);
      withDups.splice(idx, 0, withDups[idx]);
    }
    const fp = fingerprint(projectJournalState('sp-dst', withDups));
    if (fp !== baseline) divergences.push(`seed ${seed}`);
  }
  assert.deepEqual(divergences, [], `duplication divergence — idempotency violated: ${divergences.join(',')}`);
});

test('DST-CONV-3: escrow conservation holds under permutation — spawns never minted, revocation never resurrected', () => {
  const dag = buildDag();
  for (let seed = 200; seed < 230; seed++) {
    const rand = mulberry32(seed);
    const shuffled = causalShuffle(dag, rand);
    const state = projectJournalState('sp-dst', shuffled);
    const parent = state.grants.get('g-parent');
    assert.ok(parent, 'parent grant exists');
    // conservation: children spawns + remaining <= parent total (consumption accounting, never negative)
    assert.ok(parent.remaining_spawns >= 0, `parent remaining never negative (seed ${seed})`);
    assert.ok(parent.remaining_spawns <= 10, `spawns never minted beyond total (seed ${seed})`);
    // revocation is a monotone tombstone — once in the causal past it is always visible
    assert.ok(state.revoked_grant_ids.has('g-sibling'), `revocation never lost (seed ${seed})`);
    const sibling = state.grants.get('g-sibling');
    assert.ok(sibling?.revoked, `revoked grant stays revoked — no resurrection (seed ${seed})`);
  }
});

test('DST-CONV-4: conflicting duplicate content is order-invariant evidence, never first-wins', () => {
  const dag = buildDag();
  // adversarial injection: same event id, divergent content — the projector must exclude
  // BOTH copies identically regardless of which one arrives first in the replay
  const forged = { ...dag[4], data: { ...dag[4].data, dispatch_id: 'd-FORGED' } };
  const results = new Set<string>();
  for (let seed = 300; seed < 320; seed++) {
    const rand = mulberry32(seed);
    const shuffled = causalShuffle(dag, rand);
    // insert the forgery at a random position — sometimes before, sometimes after the honest copy
    const idx = Math.floor(rand() * shuffled.length);
    shuffled.splice(idx, 0, forged);
    const state = projectJournalState('sp-dst', shuffled);
    results.add(canonicalJson({
      conflictKinds: state.conflicts.map((c) => c.kind).sort(),
      childConsumers: [...(state.grants.get('g-child')?.consumer_event_ids ?? [])].sort(),
    }));
  }
  assert.equal(results.size, 1, 'conflict evidence itself must be merge-order invariant — divergent conflict sets across seeds means the audit rail forks');
});

test('DST-CONV-5: lifecycle projection — causal incomparability yields concurrent, never wall-clock cheating', () => {
  // §8.1 oracle-3: two causally-incomparable observations with different states must
  // project to concurrent in BOTH insertion orders — a projection that picks one by
  // observed_at or insertion order is wall-clock fraud in causal clothing.
  const mkObs = (id: string, state: 'active' | 'unavailable', preds: string[], at: string): import('../src/core/types.js').LifecycleObservation => ({
    observation_id: id,
    target_lineage_id: 'lin-x',
    state,
    source: 'probe',
    causal_predecessors: preds,
    observed_at: at,
  });
  // incomparable pair: active (later clock) vs retired (earlier clock) — wall-clock would pick active
  const a = mkObs('obs-a', 'active', [], '2026-01-02T00:00:00.000Z');
  const b = mkObs('obs-b', 'unavailable', [], '2026-01-01T00:00:00.000Z');
  assert.equal(projectLifecycle([a, b]), 'concurrent', 'incomparable states never collapse to one by order');
  assert.equal(projectLifecycle([b, a]), 'concurrent', 'insertion order is not evidence');
  // causal chain: retired causally after active IS legitimate sequencing — the chain decides, not the clock
  const c = mkObs('obs-c', 'unavailable', ['obs-a'], '2026-01-01T00:00:00.000Z');
  assert.equal(projectLifecycle([a, c]), 'unavailable', 'causal successor wins even with an EARLIER wall clock — the clock is not the authority');
  assert.equal(projectLifecycle([c, a]), 'unavailable', 'same under reversed insertion');
  // convergent same-state heads: no conflict, the single state projects
  const d = mkObs('obs-d', 'active', ['obs-a'], '2026-01-03T00:00:00.000Z');
  const e = mkObs('obs-e', 'active', ['obs-a'], '2026-01-03T00:00:00.000Z');
  assert.equal(projectLifecycle([a, d, e]), 'active', 'convergent heads project their shared state');
  // dangling predecessor: causally-invalid input is quarantined, never projected into fiction
  const f = mkObs('obs-f', 'unavailable', ['obs-ghost'], '2026-01-04T00:00:00.000Z');
  assert.equal(projectLifecycle([a, f]), 'active', 'dangling-predecessor observation excluded — invalid causal input projects nothing');
});

test('DST-CONV-6: lifecycle permutation invariance — seeded shuffles of a mixed DAG converge', () => {
  const mkObs = (id: string, state: 'active' | 'unavailable', preds: string[]): import('../src/core/types.js').LifecycleObservation => ({
    observation_id: id, target_lineage_id: 'lin-x', state, source: 'probe',
    causal_predecessors: preds, observed_at: '2026-01-01T00:00:00.000Z',
  });
  const dag = [
    mkObs('l-0', 'active', []),
    mkObs('l-1', 'unavailable', ['l-0']),
    mkObs('l-2', 'active', ['l-0']),
    mkObs('l-3', 'active', ['l-1', 'l-2']),
  ];
  const results = new Set<string>();
  for (let seed = 400; seed < 430; seed++) {
    const rand = mulberry32(seed);
    const shuffled = causalShuffle(dag as never, rand) as never as typeof dag;
    results.add(projectLifecycle(shuffled));
  }
  assert.equal(results.size, 1, );
});

test('DST-CONV-7: unknown event types are never projected — forward-compat convergence', () => {
  // forward-compat doctrine: a replica that does not know a (future) event type must neither
  // crash nor invent meaning — it ignores the type IDENTICALLY on every replica, so convergence
  // is preserved. The if/else chain in the projector is the mechanism; this probe locks it.
  const dag = buildDag();
  const baseline = fingerprint(projectJournalState('sp-dst', dag));
  const withUnknown = [
    ...dag.slice(0, 5),
    mkEvent('je-x1', 'core:quantum_entanglement_declared', ['je-004'], { spooky: true }),
    ...dag.slice(5),
    mkEvent('je-x2', 'core:time_travel_committed', ['je-009'], { flux: 'capacitor' }),
  ];
  const divergences: string[] = [];
  for (let seed = 500; seed < 530; seed++) {
    const rand = mulberry32(seed);
    const shuffled = causalShuffle(withUnknown, rand);
    const fp = fingerprint(projectJournalState('sp-dst', shuffled));
    if (fp !== baseline) divergences.push(`seed ${seed}`);
  }
  assert.deepEqual(divergences, [], `unknown-type events must project to NOTHING — divergence means replicas fork on forward-compat input: ${divergences.join(',')}`);
});

test('DST-CONV-8: generative random DAGs — convergence is not an artifact of one fixed shape', () => {
  // the fixed DAG of CONV-1..4 could in principle be a lucky shape; generative fuzz builds a
  // DIFFERENT random DAG per seed batch and cross-checks permutation convergence within each.
  const failures: string[] = [];
  for (let dagSeed = 600; dagSeed < 615; dagSeed++) {
    const rand = mulberry32(dagSeed);
    // random DAG: 8-14 grants/dispatches/revocations with random causal edges
    const evs: JournalEventRecord[] = [mkEvent('je-000', 'core:coordinator_designated', [], {
      coordinator_lineage_id: 'lin-main', coordinator_epoch: 0,
    })];
    const n = 8 + Math.floor(rand() * 7);
    for (let i = 1; i <= n; i++) {
      const id = `je-${String(i).padStart(3, '0')}`;
      const predCount = Math.floor(rand() * 3);
      const preds: string[] = [];
      for (let k = 0; k < predCount; k++) {
        preds.push(`je-${String(Math.floor(rand() * i)).padStart(3, '0')}`);
      }
      const kind = rand();
      if (kind < 0.4) {
        evs.push(mkEvent(id, 'core:grant_issued', preds, {
          issuer_lineage_id: 'lin-main', grantee_lineage_id: 'lin-main',
          allowed_actions: ['dispatch'], workspace_scope: ['ws-1'],
          max_depth: 1, can_redelegate: false, grant_id: `g-${i}`, max_total_spawns: 2,
        }));
      } else if (kind < 0.7) {
        evs.push(mkEvent(id, 'core:dispatch_committed', preds, {
          dispatch_id: `d-${i}`, grant_id: `g-${1 + Math.floor(rand() * i)}`, target_lineage_id: 'lin-w',
        }));
      } else {
        evs.push(mkEvent(id, 'core:result_receipt_recorded', preds, {
          receipt_id: `r-${i}`, dispatch_id: `d-${i}`, target_id: `d-${i}`,
          source_lineage_id: 'lin-w', source_anchor_id: `a-${i}`,
          summary: 's', artifact_refs: [],
        }));
      }
    }
    const fp0 = fingerprint(projectJournalState('sp-dst', evs));
    for (let perm = 0; perm < 8; perm++) {
      const rand2 = mulberry32(dagSeed * 1000 + perm);
      const fp = fingerprint(projectJournalState('sp-dst', causalShuffle(evs, rand2)));
      if (fp !== fp0) failures.push(`dagSeed ${dagSeed} perm ${perm}`);
    }
  }
  assert.deepEqual(failures, [], `generative divergence: ${failures.join(',')}`);
});
