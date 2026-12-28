/**
 * Conflict auto-arbitration rules engine (docs/specs/conflict-auto-arbitration-proto3.md v3).
 *
 * Pure module: no I/O, no crypto, no schema knowledge — the bank feeds it branch facts
 * and consumes verdicts. Mechanical arbitration never judges factual truth: it only
 * applies the two-phase matrix (causal comparability first, trust tiers second), and
 * anything outside the mechanically decidable envelope escalates to humans.
 *
 * Negative rules (spec §2, load-bearing):
 *  - importance is NEVER an arbitration input — it is a recall weight, not truth evidence
 *    (otherwise max-importance attacker content wins by construction, proto2 pin-3 logic);
 *  - wall-clock ordering alone never decides — offline device clocks are untrusted and
 *    causally-incomparable timestamps are meaningless (sync spec 6.3 isomorphic).
 *  - critical floor (>=850) affects recall only; it never enters grouping or verdicts.
 */
import type { MemoryTrustTier } from './trust.js';
import { TIER_STRENGTH } from './trust.js';

export interface ArbitrationBranchFacts {
  /** commit txn of this branch tip — stable identity for loser references */
  commit_txn_id: string;
  revision: number;
  tier: MemoryTrustTier;
  /**
   * Owner-verified (R1): the branch itself carries a valid operator confirmation proof
   * (human-authority ceremony binds plaintext hash + signature). Sync-imported proofs
   * verify offline by signature — they are signed evidence, not claims, so the v3
   * "local-only" downgrade is satisfied structurally: unverifiable proofs simply never
   * derive human_authority at scan time.
   */
  owner_verified: boolean;
  /**
   * Human-arbitrated resolution tip (immunity pin): this branch is a resolves_conflict
   * revision written through the operator YES ceremony. Immunity pins to this exact
   * revision — it does not extend to the conflict group nor to future supersedes
   * downstream (spec §3, round-2 ruling 5).
   */
  human_arbitrated_tip: boolean;
  valid_from: string | null;
  valid_to: string | null;
}

export type ArbitrationVerdict =
  | { kind: 'auto'; winnerIndex: number; rule: 'R1' | 'R2' }
  | { kind: 'escalate'; reason: 'same_tier_wild_fork' | 'both_verified' }
  | { kind: 'immune'; pinned_commit_txn_id: string };

function tierRank(tier: MemoryTrustTier): number {
  return TIER_STRENGTH.indexOf(tier);
}

/**
 * N-branch wild-fork verdict (stage 2B of the matrix): global unique-survivor semantics —
 * a verdict requires exactly one verified branch (R1) or exactly one highest-tier branch
 * (R2); every multiplicity escalates. No pairwise reduction is performed or needed: the
 * rules form a total preorder, so global and pairwise outcomes coincide — but the
 * implementation is the global check, nothing more clever.
 */
export function arbitrateWildFork(branches: readonly ArbitrationBranchFacts[]): ArbitrationVerdict {
  if (branches.length < 2) {
    throw new Error('arbitrateWildFork requires at least two competing branches');
  }
  // Immunity first (spec §3): any competing branch pinned as a human-arbitrated tip
  // exempts the fork from mechanical arbitration entirely — re-arbitrating it would be
  // the machine second-guessing the operator, i.e. the death loop the immunity exists
  // to close. Note immunity does NOT leak: a fork among other branches is unaffected.
  const pinnedBranches = branches.filter((b) => b.human_arbitrated_tip);
  if (pinnedBranches.length > 0) {
    // xiaob-r7: deterministic selection across merge orders when 2+ competing branches
    // carry human_arbitrated_tip (lexicographically smallest commit_txn_id).
    const canonicalPinned = [...pinnedBranches].sort((a, b) =>
      a.commit_txn_id < b.commit_txn_id ? -1 : a.commit_txn_id > b.commit_txn_id ? 1 : 0,
    )[0]!;
    return { kind: 'immune', pinned_commit_txn_id: canonicalPinned.commit_txn_id };
  }
  // R1 — owner-verified precedence. Exactly one verified branch wins outright;
  // both-verified is a genuine human-vs-human disagreement: mechanical层无权裁决。
  const verified = branches.filter((b) => b.owner_verified);
  if (verified.length === 1) {
    return { kind: 'auto', winnerIndex: branches.indexOf(verified[0]!), rule: 'R1' };
  }
  if (verified.length > 1) {
    return { kind: 'escalate', reason: 'both_verified' };
  }
  // R2 — trust tier precedence. Unique highest tier wins; ties escalate (R5).
  let bestRank = -1;
  let bestCount = 0;
  let bestIndex = -1;
  branches.forEach((b, i) => {
    const r = tierRank(b.tier);
    if (r > bestRank) {
      bestRank = r;
      bestCount = 1;
      bestIndex = i;
    } else if (r === bestRank) {
      bestCount++;
    }
  });
  if (bestCount === 1) {
    return { kind: 'auto', winnerIndex: bestIndex, rule: 'R2' };
  }
  return { kind: 'escalate', reason: 'same_tier_wild_fork' };
}

/**
 * Chain-degradation analysis (stage 2A + vacuum clause, spec §1/round-2 ruling 4).
 *
 * A singular revision causally downstream of a fork resolves it mechanically ONLY when
 * every chain hop from the fork tips down to that revision holds tier >= the fork's
 * head tier (the maximum tier among the divergent tips — the chain-head benchmark,
 * round-2 ruling 3 pinned wording). When a hop degrades below that benchmark:
 *  - the chain is CUT at the first degrading hop (cut_at recorded for audit — backlog
 *    note 2, mandatory evidence);
 *  - the portion up to the cut still resolves the original fork;
 *  - the degraded tail is demoted to a wild-fork competitor in stage 2B — never a
 *    vacuum, never a free pass to the human queue.
 */
export function evaluateChainResolution(input: {
  forkHeadTier: MemoryTrustTier;
  /** chain hops from fork tip downward, in revision order */
  hops: ReadonlyArray<{ revision: number; tier: MemoryTrustTier; commit_txn_id: string }>;
}): { resolved: true; cut_at_seq: null } | { resolved: false; cut_at_seq: number; degradedTail: readonly { revision: number; tier: MemoryTrustTier; commit_txn_id: string }[] } {
  const headRank = tierRank(input.forkHeadTier);
  if (headRank < 0) {
    throw new Error(`evaluateChainResolution: unrecognized forkHeadTier '${String(input.forkHeadTier)}'`);
  }
  for (let i = 0; i < input.hops.length; i++) {
    const hop = input.hops[i]!;
    const hopRank = tierRank(hop.tier);
    if (hopRank < 0 || hopRank < headRank) {
      return {
        resolved: false,
        cut_at_seq: hop.revision,
        degradedTail: input.hops.slice(i),
      };
    }
  }
  return { resolved: true, cut_at_seq: null };
}
