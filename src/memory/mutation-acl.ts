/**
 * mutation-acl predicate unification (signed round-1 narrowing: ZERO behavior change).
 * Mutation authority is provenance-scoped: a remote-channel caller may mutate only
 * remote_delegated-tier memories; owner-tier content is immune at any importance.
 *
 * History: the rule lived hardcoded at three enforcement points (memory_update /
 * memory_forget tool surfaces + distiller executableMutation + distiller dup-update
 * valve). Hardcoded-policy-at-call-site is the caller-discipline family that has died
 * three times in this codebase's history — one predicate, every enforcement point
 * consumes it.
 *
 * What this module deliberately does NOT carry (xiaoc round-1 counter-kill, signed):
 * a mutation_acl entry field. Birth-frozen acl contradicts tier transitions — a memory
 * promoted owner-ward would keep its frozen remote-mutable acl (promotion-as-laundering).
 * The field is deferred until the operator tightening ceremony立项 gives it a real
 * consumer; shipping it now would be an un-ignited schema surface riding a refactor.
 */
export type CallerChannelClass = 'remote-mcp' | 'stdio-local' | string | undefined;

/**
 * The single question: may a caller on this channel mutate (update/close/forget) a
 * memory of this tier? Derivation reads the CURRENT tier at enforcement time —
 * never a birth-frozen copy — so tier transitions (downgrades, future promotions)
 * are honored by construction.
 */
export function mutationAllowedByChannel(targetTier: string | undefined, callerChannelClass: CallerChannelClass): boolean {
  if (callerChannelClass === undefined || callerChannelClass === 'stdio-local') {
    // owner-grade channels are unconstrained by this wall — importance floors and
    // ceremonies govern them separately; this predicate owns ONLY the provenance axis.
    return true;
  }
  // Fail-closed for 'remote-mcp' and any unrecognized non-local channel class.
  return targetTier === 'remote_delegated';
}
