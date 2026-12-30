/**
 * relocate.ts — bank-sovereignty v1 §2/§5: memory identity continuity across spaces.
 * Operator-ceremony ONLY (never an MCP tool — AI can copy content but cannot move identity).
 *
 * Two-phase shape with an intent ledger (crash honesty — stall-family cross-cycle variant):
 *   phase copying     — revision chain re-executed in target (same memory_id, same contents)
 *   phase tombstoning — verify target tip == source tip, then mem:relocate in source + shred
 * A crash anywhere leaves a ledger line the next daemon/CLI start replays FORWARD to
 * completion (intent was operator-signed; rollback would itself need operator authority).
 * Mid-flight both copies live — that is an unfinished intent, not corruption (multi-bank
 * same-id coexistence is system-normal and dedup already digests it).
 *
 * Trust (round-3 open point, honestly fail-visible): re-executed writes in target derive
 * whatever their new commit evidence supports (operator-local ceremony → owner_self). The
 * original tier is recorded in the tombstone origin_trust_tier + ledger as EVIDENCE
 * annotation, never a gating input — tiers derive, they are never asserted.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { MemoryBank } from './bank.js';
import type { LocalOfflineEngine } from '../profile/local-offline/txn-engine.js';
import { StreamStore } from './stream-store.js';
import { beaconForSession } from './beacons.js';
import { canonicalJson } from '../core/canonical.js';
import { rebindProvenanceSpace } from './provenance-index.js';

interface RelocateIntent {
  op_id: string;
  memory_id: string;
  from_space: string;
  to_space: string;
  reason: string;
  phase: 'copying' | 'tombstoning' | 'evidencing' | 'done';
  revisions_total: number;
  relocated_up_to_revision?: number;
  origin_trust_tier?: string;
  started_at: string;
  updated_at: string;
  error?: string;
}

export function relocateLedgerPath(homeDir: string): string {
  return path.join(homeDir, 'relocate-ledger.jsonl');
}

function readLedger(homeDir: string): RelocateIntent[] {
  const file = relocateLedgerPath(homeDir);
  let raw: string;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw err;
  }
  const out: RelocateIntent[] = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed) as RelocateIntent;
      if (parsed && typeof parsed.op_id === 'string' && typeof parsed.memory_id === 'string') {
        out.push(parsed);
      }
    } catch {
      // Tolerate a truncated/corrupt tail line without dropping healthy open intents.
    }
  }
  return out;
}

function writeLedger(homeDir: string, intents: RelocateIntent[]): void {
  const file = relocateLedgerPath(homeDir);
  const tmp = `${file}.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  try {
    fs.writeFileSync(tmp, intents.map((i) => JSON.stringify(i)).join('\n') + '\n', { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* ignore */ }
    throw err;
  }
}

function upsert(homeDir: string, intent: RelocateIntent): void {
  const all = readLedger(homeDir);
  const idx = all.findIndex((i) => i.op_id === intent.op_id);
  intent.updated_at = new Date().toISOString();
  if (idx >= 0) all[idx] = intent; else all.push(intent);
  writeLedger(homeDir, all);
}

/** stream audit event (spec §2: operator sovereignty actions must leave evidence on the
 *  home-level audit tape — who moved what where when). Rides a dedicated ceremony beacon;
 *  the entry is verbatim operator-action evidence, not conversation. */
function auditToStream(homeDir: string, intent: RelocateIntent): void {
  try {
    const beacon = beaconForSession(homeDir, 'operator-relocate-ceremony', 1).beacon;
    const store = new StreamStore(homeDir);
    const seq = store.entriesOf(beacon).length + 1;
    store.append({
      beacon,
      turn_seq: seq,
      verbatim: true,
      user_msg: `[operator relocate ceremony] memory ${intent.memory_id} moved from space '${intent.from_space}' to '${intent.to_space}' — reason: ${intent.reason} (op ${intent.op_id}, revisions ${intent.revisions_total}, origin trust ${intent.origin_trust_tier ?? 'unrecorded'})`,
    });
  } catch {
    // audit failure never blocks the relocation itself — the ledger is the primary evidence
  }
}

export interface RelocateResult {
  memory_id: string;
  revisions_moved: number;
  status: 'completed' | 'resumed-completed';
  origin_trust_tier?: string;
}

/** execute or resume one relocation intent. Idempotent at every step: caller-generated
 *  memory_id writes are exact-idempotency no-ops on identical content, and revisions
 *  already present in the target chain are verified byte-identical then skipped. */
function executeIntent(engine: LocalOfflineEngine, intent: RelocateIntent, resumed = false): RelocateResult {
  const homeDir = engine.homeDir;
  const source = new MemoryBank(engine, { spaceId: intent.from_space });
  const target = new MemoryBank(engine, { spaceId: intent.to_space });
  if (intent.from_space === intent.to_space) throw new Error('relocate within the same space is meaningless');

  // Source plaintext/conflict checks only apply BEFORE tombstoning shreds the source key.
  // During crash-resume of `evidencing`, the source key is already shredded and all needed
  // export material is stashed in the ledger itself.
  let sourceEntries: ReturnType<MemoryBank['scan']> = [];
  if (intent.phase === 'copying' || intent.phase === 'tombstoning') {
    sourceEntries = source.scan({ include_history: true })
      .filter((e) => e.memory_id === intent.memory_id && e.kind !== 'projection')
      .sort((a, b) => a.revision - b.revision);
    if (sourceEntries.length === 0 && intent.phase === 'copying') {
      throw new Error(`cannot relocate ${intent.memory_id} — memory absent from source space '${intent.from_space}'`);
    }
    if (sourceEntries.some((e) => e.conflicted)) {
      throw new Error(`cannot relocate ${intent.memory_id} — open conflict in source; reconcile first (moving a forked chain would fork the target)`);
    }
    if (sourceEntries.some((e) => e.undecryptable)) {
      throw new Error(`cannot relocate ${intent.memory_id} — undecryptable revision in source; cannot move what cannot be read`);
    }
  }

  if (intent.phase === 'copying') {
    // wave-B byte-preserving copy (round-1 signed shape — replaces wave-A re-execution):
    // original payload BYTES are committed verbatim in target — same ciphertext, same every
    // byte — and the entry key is byte-copied (never rewrapped: at-rest keys are raw 32-byte
    // files; moving one is a byte copy, zero cryptographic operations). Trust inheritance
    // then needs no special rule: the original evidence validates against identical bytes.
    const exported = source.relocationExport(intent.memory_id);
    if (!exported) throw new Error(`cannot relocate ${intent.memory_id} — export failed in source`);
    const targetEntries = target.scan({ include_history: true })
      .filter((e) => e.memory_id === intent.memory_id)
      .sort((a, b) => a.revision - b.revision);
    if (targetEntries.length === 0) {
      // persist open intent right before the first mutating write so pre-mutation
      // refusals (same space / absent / source conflict / RELOCATE-CONFLICT) never
      // leave a permanently-stuck intent in relocate-ledger.jsonl
      upsert(homeDir, intent);
      // endorsements travel with the chain (delegation verification in target needs them —
      // byte-copy verbatim, same evidence-preservation shape as the chain itself)
      const endors = source.relocationEndorsementsExport(intent.memory_id);
      if (endors.length > 0) {
        target.relocationImport(intent.memory_id, endors.map((e) => e.payload) as never);
      }
      target.relocationImport(intent.memory_id, exported.revisions.map((r) => r.payload));
    } else {
      // execution-time conflict detection (split/merge round-1 signed — preflight is UX,
      // correctness lives HERE): the target already holds entries for this id. Three shapes:
      //  ① byte-identical full chain  => convergent coexistence (multi-bank write era) — not
      //     a conflict at all; the import is already done, tombstoning proceeds normally
      //  ② byte-identical PREFIX of the source chain => crash-resume partial — but the copy
      //     is a single atomic commit, so a true partial means interference: loud, never merge
      //  ③ ANY byte divergence at the same revision => genuine content conflict. loud refusal
      //     for THIS item — batch callers catch the RELOCATE-CONFLICT marker and continue with
      //     the next item; 3 divergent memories must never hold 497 innocent ones hostage
      const targetExport = target.relocationExport(intent.memory_id);
      const canon = (x: unknown): string => canonicalJson(x as never);
      const targetRevs = targetExport?.revisions ?? [];
      let divergent = false;
      if (targetRevs.length !== exported.revisions.length) {
        divergent = true;
      } else {
        for (let i = 0; i < exported.revisions.length; i++) {
          if (canon(targetRevs[i]?.payload) !== canon(exported.revisions[i]?.payload)) { divergent = true; break; }
        }
      }
      if (divergent) {
        throw new Error(`RELOCATE-CONFLICT: target space '${intent.to_space}' already holds ${intent.memory_id} with DIVERGENT content — merging two independently-evolved chains would be historiography, not storage. operator reconciles per-item (memory_resolve_conflict or manual adjudication); this item is skipped, never merged`);
      }
      // convergent byte-identity: persist intent before key-copy / tombstoning
      upsert(homeDir, intent);
    }
    // key mv: copy key bytes to target key tree (source copy shredded at tombstone time)
    source.relocationKeyCopyTo(intent.memory_id, intent.to_space);
    // decrypt-verify in target before any destruction: unreadable copy = abort before tombstone
    if (!target.read(intent.memory_id)) {
      throw new Error(`relocate verify failed — target cannot read ${intent.memory_id} after byte-copy; ledger intent stays open`);
    }
    // capture origin tier for evidence annotation (display surface, never gating)
    const tipTier = sourceEntries[sourceEntries.length - 1]?.trust_tier;
    if (tipTier && !intent.origin_trust_tier) {
      intent.origin_trust_tier = tipTier;
    }
    // stash export for the evidence phase — kept in the ledger itself so crash-resume
    // needs no source re-read (the source may be partially shredded by then)
    (intent as unknown as Record<string, unknown>).exported = exported;
    upsert(homeDir, intent);
        intent.phase = 'tombstoning';
    upsert(homeDir, intent);
  }

  if (intent.phase === 'tombstoning') {
    // verify: target tip content == source tip content (byte-exact plaintext equality —
    // the ciphertext bytes are already identical by construction of the byte-copy)
    const sourceTip = sourceEntries[sourceEntries.length - 1];
    const targetTip = target.read(intent.memory_id);
    if (!targetTip || !sourceTip || targetTip.content !== sourceTip.content) {
      throw new Error(`relocate verify failed — target tip does not match source tip for ${intent.memory_id}; ledger intent stays open for forensic inspection`);
    }
    const upTo = sourceTip.revision;
    const tsRes = source.relocateTombstone(intent.memory_id, upTo, intent.to_space, intent.reason, intent.origin_trust_tier);
    intent.relocated_up_to_revision = upTo;
    intent.phase = 'evidencing';
    (intent as unknown as Record<string, unknown>).tombstone_txn = tsRes.txn_id;
    upsert(homeDir, intent);
  }

  if (intent.phase === 'evidencing') {
    // wave-B self-contained evidence bundle committed in TARGET (replicates with exactly
    // the space it vouches for — federation peers copying only the target still hold the
    // full evidence; single-hop: everything verifies in SOURCE scope directly).
    const exported = (intent as unknown as Record<string, unknown>).exported as {
      revisions: Array<{ revision: number; payload: Record<string, unknown>; txn_id: string; recorded_at: string; commit_proof: Record<string, unknown> | null }>;
    } | undefined;
    if (!exported) throw new Error(`relocate evidence phase missing export material for ${intent.memory_id} — ledger corrupt`);
    const tsTxn = (intent as unknown as Record<string, unknown>).tombstone_txn as string;
    // the tombstone's own commit proof — verbatim from the source finalized cert
    let tsProof: Record<string, unknown> | null = null;
    let tsPayloadObj: Record<string, unknown> | null = null;
    try {
      if (typeof tsTxn === 'string' && tsTxn.length > 0 && !tsTxn.includes('/') && !tsTxn.includes('\\') && !tsTxn.includes('..')) {
        const certPath = path.join(engine.getLayout('memory', intent.from_space).rootDir, 'transactions', 'committed', `${tsTxn}.finalized.json`);
        const raw = JSON.parse(fs.readFileSync(certPath, 'utf8')) as { certificate?: { commit_intent_proof?: Record<string, unknown> } };
        tsProof = raw.certificate?.commit_intent_proof ?? null;
      }
    } catch { tsProof = null; }
    // tombstone payload reconstruction — the payload fields are deterministic given the inputs
    tsPayloadObj = {
      type: 'mem:relocate',
      memory_id: intent.memory_id,
      relocated_up_to_revision: intent.relocated_up_to_revision ?? intent.revisions_total,
      target_space: intent.to_space,
      reason: intent.reason,
      key_shredded_in_source: true,
      ...(intent.origin_trust_tier ? { origin_trust_tier: intent.origin_trust_tier } : {}),
    };
    // multi-hop cumulative chain (round-2 ruling): if this memory already carries evidence
    // from a previous relocation INTO the source space, the hop chain accumulates — the
    // origin evidence never decapitates, however many times the memory moves house.
    const priorEvidence = source.relocationEvidenceExport(intent.memory_id);
    const priorHops = (priorEvidence as unknown as { hops?: Array<Record<string, unknown>> } | null)?.hops ?? [];
    const originSpace = priorEvidence ? (priorEvidence as unknown as { source_space: string }).source_space : intent.from_space;
    const priorRevisions = priorEvidence ? (priorEvidence as unknown as { revisions?: Array<Record<string, unknown>> }).revisions : undefined;
    target.relocationEvidenceCommit({
      type: 'mem:relocate-evidence',
      memory_id: intent.memory_id,
      source_space: originSpace,
      revisions: (priorRevisions ?? exported.revisions.map((r) => ({
        revision: r.revision,
        original_txn_id: r.txn_id,
        original_recorded_at: r.recorded_at,
        original_payload: r.payload,
        original_commit_proof: r.commit_proof,
      }))) as never,
      hops: [...priorHops, {
        source_space: intent.from_space,
        target_space: intent.to_space,
        payload: tsPayloadObj,
        txn_id: tsTxn,
        commit_proof: tsProof,
      }] as never,
      canonical_version: 1,
    } as never);
    intent.phase = 'done';
    upsert(homeDir, intent);
    try {
      rebindProvenanceSpace(homeDir, intent.memory_id, intent.from_space, intent.to_space);
    } catch {
      // provenance rebind failure never rolls back a completed relocation
    }
    auditToStream(homeDir, intent);
    return {
      memory_id: intent.memory_id,
      revisions_moved: intent.revisions_total,
      status: resumed ? 'resumed-completed' : 'completed',
      ...(intent.origin_trust_tier ? { origin_trust_tier: intent.origin_trust_tier } : {}),
    };
  }
  throw new Error(`relocate intent ${intent.op_id} in terminal phase ${intent.phase}`);
}

/** operator ceremony entry point: move one memory (full revision chain) between spaces. */
export function relocateMemory(
  engine: LocalOfflineEngine,
  memoryId: string,
  fromSpace: string,
  toSpace: string,
  reason: string,
): RelocateResult {
  const homeDir = engine.homeDir;
  // duplicate-intent guard: an open intent for the same memory resumes only when
  // from_space/to_space match; conflicting spaces fail closed instead of silently
  // completing a different relocation route under the caller's request.
  const open = readLedger(homeDir).find((i) => i.memory_id === memoryId && i.phase !== 'done');
  if (open) {
    if (open.from_space === fromSpace && open.to_space === toSpace) {
      return executeIntent(engine, open, true);
    }
    throw new Error(
      `relocate conflict: open intent ${open.op_id} already exists for ${memoryId} (${open.from_space} -> ${open.to_space}); resume it before relocating ${fromSpace} -> ${toSpace}`,
    );
  }
  const source = new MemoryBank(engine, { spaceId: fromSpace });
  const chainLen = source.scan({ include_history: true }).filter((e) => e.memory_id === memoryId && e.kind !== 'projection').length;
  const intent: RelocateIntent = {
    op_id: `rop-${crypto.randomBytes(8).toString('hex')}`,
    memory_id: memoryId,
    from_space: fromSpace,
    to_space: toSpace,
    reason,
    phase: 'copying',
    revisions_total: chainLen,
    started_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
  return executeIntent(engine, intent, false);
}

/** crash replay (spec §5-2): called at daemon/CLI startup — every open intent resumes
 *  FORWARD to completion. Intent evaporation with a half-moved body is the forbidden shape. */
export function resumeRelocations(engine: LocalOfflineEngine): { resumed: number; failed: Array<{ op_id: string; error: string }> } {
  const open = readLedger(engine.homeDir).filter((i) => i.phase !== 'done');
  const failed: Array<{ op_id: string; error: string }> = [];
  let resumed = 0;
  for (const intent of open) {
    try {
      executeIntent(engine, intent, true);
      resumed += 1;
    } catch (err) {
      failed.push({ op_id: intent.op_id, error: err instanceof Error ? err.message : String(err) });
    }
  }
  return { resumed, failed };
}
