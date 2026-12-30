/**
 * MemoryBank — storage engine for memory bank v1 (docs/memory-bank-contract.md).
 * CRUD + scan + projection over a LocalOfflineEngine whose registry includes the mem types.
 * Core is untouched: every mutation is a committed control-only anchor transaction in the
 * mem_main lineage, inheriting durability/fsck/sync for free.
 */
import fs from 'node:fs';
import path from 'node:path';
import { canonicalJson, newId, sha256Hex } from '../core/canonical.js';
import { SCHEMA_VERSION, type ControlRecord, type LineageAnchor } from '../core/types.js';
import { CommitConflictError, FencingViolationError, type LocalOfflineEngine } from '../profile/local-offline/txn-engine.js';
import { readCommittedCert } from '../profile/local-offline/committed-cert.js';
import {
  MEMORY_DEFAULT_SPACE,
  MEMORY_LINEAGE,
  MEMORY_NAMESPACE,
  MEM_FORGET,
  MEM_PENDING_ERASURE,
  MEM_PROJECTION,
  MEM_ENDORSE,
  MEM_RELOCATE,
  MEM_SPACE_RETIRE,
  MEM_SPACE_UNRETIRE,
  MEM_RELOCATE_EVIDENCE,
  MEM_UPDATE,
  MEM_WRITE,
  type MemControlPayload,
  type MemForgetPayload,
  type MemPendingErasurePayload,
  type MemProjectionPayload,
  type MemEndorsePayload,
  type MemRelocatePayload,
  type MemRelocateEvidencePayload,
  type MemWritePayload,
} from './schema.js';
import {
  decryptMemoryContent,
  encryptMemoryContent,
  MemoryKeyMissingError,
  MemoryKeyStore,
} from './keys.js';
import { unwrapMemoryKey, wrapMemoryKey, type WrappedMemoryKey } from './keywrap.js';
import { selectPrekey, markPrekeyUsed, arbitrateConsumption, loadPrekeyPrivate, erasePrekey, loadPeerBundle, bundleSeenBefore, prekeyPoolSize, mintPrekeys, publishBundle, PREKEY_POOL_TARGET, PREKEY_REPLENISH_WATERLINE } from './prekey-store.js';
import {
  deriveMemoryTrustTier,
  loadCommitIntentProof,
  TIER_STRENGTH,
  type MemoryTrustEvidence,
  type MemoryTrustTier,
} from './trust.js';
import { arbitrateWildFork } from './arbitration.js';
import { loadOrCreateDeviceIdentity, loadTrustedDeviceKeys, pinTrustedDeviceKey, verifyCanonicalObjectSignature, verifyCommitIntentProofCryptographicBinding } from '../profile/local-offline/crypto-keys.js';
import { assertExternalRootPresent } from '../profile/local-offline/space-locations.js';

export class MemoryConflictError extends Error {
  constructor(memoryId: string, revisions: number[]) {
    super(
      `memory ${memoryId} has divergent revision chains (duplicate revision numbers ${revisions.join(',')}) — concurrent cross-device updates must be reconciled explicitly; refusing to silently pick one`,
    );
    this.name = 'MemoryConflictError';
  }
}

export interface MemoryEntry {
  /** split/merge round-2: replication-time writes landing in a retired space are accepted (federation consistency) but flagged loud */
  post_retirement?: boolean;
  /** Bank space this entry lives in — set on every scan/read result (multi-bank federation primitive). */
  space_id?: string;
  /** Set when this memory has been relocated out of THIS space (bank-sovereignty v1): the
   *  live copy now lives in the named target space. Evidence annotation on history/include
   *  surfaces — relocated memories never serve as live entries in the source space. */
  relocated_to?: string;
  /** True when the chain has divergent duplicate revisions — the entry is conflict evidence, not truth. */
  conflicted?: boolean;
  /** Derived-at-scan-time trust tier — evidence, never a stored claim (§11.5 inv.7 design). */
  trust_tier?: MemoryTrustTier;
  /** Ceremony strength annotation (xiaob Q1) — distinguishes hardware-proofed upgrades from typed YES. */
  evidence_kind?: 'hardware_webauthn' | 'typed_yes' | null;
  /** wave-2 W2-1: a delegated erasure request is pending owner confirmation for this
   *  memory — it is NOT forgotten, destruction has NOT happened, but a request is in
   *  the queue. Honest liveness: the entry stays fully visible, annotated. */
  pending_erasure?: boolean;
  /** wave-2 W2-5: plaintext matched builtin secret patterns at write time — permanent
   *  honest annotation. Signpost effect disclosed in usage docs; remediation is
   *  owner-tier forget (immediate-shred channel). */
  secret_pattern_warning?: boolean;
  /** C-2a: true when the effective confirmation proof was TRANSFERRED by verbatim-content
   *  auto-arbitration rather than minted in a native ceremony on this revision — same
   *  cryptographic strength, different audit semantics (operator can tell them apart). */
  evidence_transferred?: boolean;
  /** round-11-c: rev-1 category — coordination channel qualification evidence */
  birth_category?: string;
  /** Invariant-5 honest shell (campaign-2 round-3): the ciphertext is in the ledger but
   *  this device lacks the key — the memory is ALIVE but unreadable here. Never silent:
   *  scan surfaces the shell (metadata only, content absent) so readers can distinguish
   *  "empty bank" from "a thousand memories I cannot decrypt". Semantic inverse of the
   *  forgotten shell: forgotten = dead but auditable; undecryptable = alive but unreadable. */
  undecryptable?: boolean;
  /** Federation quarantine evidence (r1-F1): hostile-charset memory_id, excluded from live view but surfaced. */
  quarantined_unsafe_id?: boolean;
  quarantined_oversized?: boolean;
  /** Present when the chain's historical maximum tier exceeds this entry's tier (xiaob F2 visibility). */
  downgraded_from?: MemoryTrustTier;
  /** Scan-derived signer device identity (round-10) — evidence from the commit intent
   *  proof, never a payload self-claim. Null when the proof is unavailable. */
  signer_device_id?: string | null;
  /** Commit transaction id of this exact revision — the audit back-reference for
   *  arbitration evidence lookups (proto3 xiaoc e-ruling: loser references pin commit
   *  txns, so operators overturning a verdict need the txn-to-revision mapping exposed) */
  commit_txn_id?: string;
  /** This revision lost a mechanical arbitration (proto3 spec §4.1): never deleted, never
   *  hidden — annotated in the live/history view with the rule that defeated it, so the
   *  human-overturn path always finds the loser exactly where the evidence left it */
  auto_arbitrated_loser?: 'R1' | 'R2';
  memory_id: string;
  revision: number;
  content?: string;
  importance: number;
  category: string;
  tags: string[];
  /** Canonical entity names (P4 entity channel) — optional metadata, lossless. */
  entities?: string[];
  valid_from: string | null;
  valid_to: string | null;
  source?: string;
  recorded_at: string;
  forgotten: boolean;
  superseded: boolean;
  kind: 'memory' | 'projection';
  covers?: Array<{ memory_id: string; up_to_revision: number }>;
}

export interface MemoryWriteSpec {
  content: string;
  importance: number;
  category: string;
  /**
   * wave-3 caller-generated memory_id: hosts that maintain their own dedup/reference
   * space may mint the id instead of accepting a random one. Idempotency semantics are
   * exact: re-writing the SAME id with byte-identical content+metadata is a no-op
   * returning the existing id (retries across host crashes must not duplicate facts);
   * same id with DIFFERENT content is a hard error — a memory_id is a name, and
   * silent rewrites of what a name means are how federated stores rot. Charset/length
   * validation is the schema's existing write-shape discipline.
   */
  memory_id?: string;
  tags?: string[];
  entities?: string[];
  valid_from?: string | null;
  valid_to?: string | null;
  source?: string;
  /**
   * Optional operator confirmation proof (human-authority ceremony). The proof's
   * content_sha256 MUST equal sha256(content) — the operator confirms the plaintext they
   * reviewed. Mismatched proofs are rejected at write time (fail-closed honest ceremony).
   */
  confirmation_proof?: import('../core/types.js').ConfirmationProof;
  /** wave-2 W2-5: set when plaintext matched builtin secret patterns — permanent honest annotation */
  secret_pattern_warning?: boolean;
  /**
   * Delegated sub-identity write (docs/memory-sub-delegation-design.md): the commit is signed
   * by the delegate key and the cert rides the payload. scan-time tier caps at the cert ceiling
   * (owner_delegated) — distilled content can never ride the critical floor.
   */
  delegation?: {
    identity: import('../profile/local-offline/crypto-keys.js').LocalDeviceIdentity;
    cert: import('./trust.js').DelegationCertificate;
  };
}

export interface MemoryScanFilter {
  tags?: string[];
  category?: string;
  text?: string;
  importance_min?: number;
  valid_at?: string;
  view?: 'full' | 'projected';
  include_history?: boolean;
  include_forgotten_metadata?: boolean;
  limit?: number;
}

export interface CompressionPolicy {
  /** compress entries whose record time is older than this many days (default 30) */
  older_than_days?: number;
  /** only compress entries at or below this importance (default 400) — the importance floor protection */
  importance_ceiling?: number;
  /** restrict compression to these categories (default: all) */
  categories?: string[];
  /** minimum group size to compress (default 2) — singletons stay verbatim */
  min_batch?: number;
  /** injectable clock override (ISO) for deterministic planning */
  now?: string;
}

export interface CompressionGroup {
  category: string;
  memory_ids: string[];
  entry_count: number;
  total_importance: number;
  oldest_recorded_at: string;
}

interface RawMemRecord {
  payload: MemControlPayload;
  control_id: string;
  created_at: string;
  commit_txn_id: string;
}

/**
 * Write-time delegation clock enforcement (xiaob round-3, physics-honest scope):
 * scan-time expiry checking compares the cert window against the SIGNER-CLAIMED commit
 * timestamp — an adversarial delegate can backdate commits into the validity window
 * forever, so scan-time expiry is unenforceable against the very adversary it exists
 * for (documented in memory-sub-delegation-design.md A3 honest boundary). What IS
 * enforceable is the write path on the delegate's own engine: an honest-but-expired
 * delegate (the everyday case — 90-day cert lapses, distiller keeps running) currently
 * writes memories that all scan as unverified_import cap-300, a SILENT quality collapse
 * with zero operator signal. Refusing the write turns silent degradation into a loud
 * renewal reminder. This is defense for the honest-delegate path, not a barrier to an
 * adversarial one — an adversarial delegate patches the check out, which is exactly
 * why scan-time derivation can never rely on it.
 */
function assertDelegationScopeValid(cert: { scope?: { operation_kinds?: string[] } }, operationKind: string): void {
  // round-14 (xiaob CRITICAL, xiaoc-ratified): a delegation scope that is never enforced
  // at write time is capability LABELING masquerading as capability ATTENUATION — the
  // operator tightens operation_kinds precisely to constrain what a compromised or
  // confused delegate may do, and for destructive operations the tier annotation is
  // worthless because the effect already executed. Scope checks fail closed exactly
  // where clock checks do: the commit never happens.
  const kinds = cert.scope?.operation_kinds;
  if (!kinds || !kinds.includes(operationKind)) {
    throw new Error(
      `delegation certificate scope does not include ${operationKind} — refusing to write. ` +
        'Capability attenuation is enforcement, not labeling: re-issue the cert with a wider scope if this operation is intended.',
    );
  }
}

function assertDelegationClockValid(cert: { issued_at: string; expires_at: string | null }): void {
  const now = Date.now();
  // garbage timestamps fail CLOSED (round-4): xiaob round-3's NaN-skips fail-open was
  // inconsistent with its own rationale — the future-issued case correctly calls
  // clock anomalies "evidence corruption deserving a loud stop", and an unparseable
  // expires_at is exactly that: the cert file is operator-ceremony-produced, so garbage
  // means tampering or corruption, never a legitimate configuration. Same spirit as
  // round-2 valid-time fail-closed.
  if (cert.expires_at !== null) {
    const parsed = Date.parse(cert.expires_at);
    if (Number.isNaN(parsed)) {
      throw new Error('delegation certificate expires_at is unparseable — evidence corruption, refusing to write');
    }
  }
  const issuedParsed = Date.parse(cert.issued_at);
  if (Number.isNaN(issuedParsed)) {
    throw new Error('delegation certificate issued_at is unparseable — evidence corruption, refusing to write');
  }
  const expires = cert.expires_at === null ? null : Date.parse(cert.expires_at);
  if (expires !== null && !Number.isNaN(expires) && now > expires) {
    throw new Error(
      `delegation certificate expired at ${cert.expires_at} — refusing to write. ` +
        'Renewal path: re-run mns delegate-init (it retires the predecessor pin and issues a fresh cert). ' +
        'Writing through an expired cert would produce memories scanning as unverified_import regardless — silent quality collapse, never a shortcut',
    );
  }
  const issued = Date.parse(cert.issued_at);
  if (!Number.isNaN(issued) && now < issued - 5 * 60 * 1000) {
    // 5-minute clock-skew tolerance — a cert from the future is either a misconfigured
    // clock or evidence corruption; both deserve a loud stop, not silent cap-300 output
    throw new Error(
      `delegation certificate issued_at ${cert.issued_at} is in the future — clock skew or evidence corruption, refusing to write`,
    );
  }
}

/**
 * Tiers whose commits may take EFFECT on what is seen (round-16 unified visibility gate):
 * tip selection, forget tombstones, and projection coverage all consume this one set.
 * revoked_untrusted and unverified_import are excluded — evidence visible, effect denied.
 * retired_legacy is included: point-in-time doctrine says writes made while the key was
 * active age honestly; excluding them would make routine key rotation a recall freeze.
 */
/** round-8 size ceiling: generous for facts, fatal for file-storage abuse. */
export const MEMORY_CONTENT_CHAR_CAP = 256 * 1024;
/**
 * xiaoc 10+10 round-8 federation twin: the bank-layer char cap governs HONEST writers.
 * A pinned-but-hostile fleet member bypasses it trivially — pinning authenticates
 * authorship, not honesty of sizing — so the fold must quarantine oversized foreign
 * records at consumption, exactly as it quarantines hostile-charset ids (r1-F1).
 * Bound derivation: content is capped at 256Ki UTF-16 units; the worst-case UTF-8
 * expansion is 3 bytes/unit (BMP) plus the GCM tag, and base64 inflates 4/3 — anything
 * beyond ~1.06Mi base64 chars is unattainable for an honest writer, so the line is abuse
 * by construction, never a judgment call.
 */
export const MEMORY_CIPHERTEXT_B64_QUARANTINE_CAP = Math.ceil((MEMORY_CONTENT_CHAR_CAP * 3 + 16) / 3) * 4;

function assertMemoryContentSize(content: string): void {
  if (typeof content === 'string' && content.length > MEMORY_CONTENT_CHAR_CAP) {
    throw new Error(
      `memory content size ${content.length} exceeds the ${MEMORY_CONTENT_CHAR_CAP}-char ceiling — ` +
      'memory entries are facts, not file storage; oversized content permanently degrades every scan on every replica (lossless history)',
    );
  }
}

const EFFECTIVE_TRUST_TIERS = new Set(['retired_legacy', 'device_verified', 'owner_delegated', 'owner_self', 'human_authority']);

export class MemoryBank {
  private readonly keys: MemoryKeyStore;
  private readonly namespaceId: string;
  readonly spaceId: string;

  constructor(
    private readonly engine: LocalOfflineEngine,
    options: { namespaceId?: string; spaceId?: string } = {},
  ) {
    this.namespaceId = options.namespaceId ?? MEMORY_NAMESPACE;
    this.spaceId = options.spaceId ?? MEMORY_DEFAULT_SPACE;
    this.keys = new MemoryKeyStore(this.engine.homeDir);
    // bank-sovereignty §3 open-time loud discipline: an externally-registered bank whose
    // root is absent fails the bank's birth, never silently rebuilds empty downstream.
    assertExternalRootPresent(this.engine.homeDir, this.spaceId);
    // self-pin (proto1 trust-inversion root cause): possession of this home IS the root of
    // trust for the owner device — requiring a manual ceremony to pin one's own key in one's
    // own home inverted provenance (own writes scanning at unverified_import, below imported
    // device_verified entries). Operator-managed lifecycle entries are never touched: the pin
    // is created only when the owner device is entirely absent from the registry for this
    // namespace; retirement/revocation transitions stay forward-only operator business.
    const identity = loadOrCreateDeviceIdentity(this.engine.homeDir);
    const registry = loadTrustedDeviceKeys(this.engine.homeDir);
    const selfPinned = registry.keys.some(
      (k) => k.device_id === identity.device_id && k.namespace_id === this.namespaceId,
    );
    if (!selfPinned) {
      pinTrustedDeviceKey(this.engine.homeDir, {
        device_id: identity.device_id,
        namespace_id: this.namespaceId,
        public_key_spki_b64: identity.public_key_spki_b64,
        ...(identity.encryption_public_key_spki_b64
          ? { encryption_public_key_spki_b64: identity.encryption_public_key_spki_b64 }
          : {}),
        status: 'active',
        note: 'self-pin: home possession is the root of trust (proto1 trust-inversion fix)',
      });
    }
  }

  // ─── write path ────────────────────────────────────────────────────────────

  private commitMemRecords(
    payloads: MemControlPayload[],
    opts?: { signer_override?: import('../profile/local-offline/crypto-keys.js').LocalDeviceIdentity },
  ): { txn_id: string } {
    if (payloads.length === 0) throw new Error('commitMemRecords requires at least one payload');
    // round-20 (b) (xiaob attack, xiaoc-ratified): same-ledger self-fork rejection. A fork
    // is legitimate only as the product of CONCURRENT ignorance — device B writing revision
    // N unaware of device A's revision N. When this ledger already contains revision N for
    // the memory, any new write at the same revision is fork creation WITH knowledge, which
    // no honest path produces: bank.write/update derive revisions from the local chain
    // maximum, so the shape is either a crafted payload (a compromised device manufacturing
    // conflict-guaranteed channel squatting — round-20 attack) or corruption. Multi-device
    // merge-side forks are unaffected: the check only sees what THIS ledger already knows.
    // Divergent content is the trigger — byte-identical retransmission is a no-op elsewhere.
    {
      const foldedNow = this.fold();
      for (const pl of payloads) {
        if (pl.type !== MEM_WRITE && pl.type !== MEM_UPDATE) continue;
        const wp = pl as MemWritePayload;
        const chain = foldedNow.revisions.get(wp.memory_id) ?? [];
        for (const node of chain) {
          if (node.payload.revision !== wp.revision) continue;
          const existingCipher = (node.payload as { content_ciphertext_b64?: string }).content_ciphertext_b64;
          const newCipher = (wp as { content_ciphertext_b64?: string }).content_ciphertext_b64;
          if (existingCipher !== undefined && newCipher !== undefined && existingCipher !== newCipher) {
            throw new Error(
              `refusing to commit self-fork: ${wp.memory_id} revision ${wp.revision} already exists in this ledger with divergent content. ` +
                'Forks are legitimate only as products of concurrent ignorance across devices — same-ledger revision collision with divergent content is manufactured conflict, and manufactured conflict is a guaranteed-channel squatting weapon (round-20).',
            );
          }
        }
      }
    }
    // CAS retry loop: independent memory facts carry no causal dependency on the current
    // head, so a lost race against a concurrent writer (distiller hook process vs main
    // agent — the third write path makes this shape production-normal) is retried with a
    // freshly read head rather than surfaced as failure. Anything that is NOT a head race
    // (contract violations, corruption) still throws on first sight — the retry is scoped
    // to CommitConflictError exactly because retrying a deterministic failure is a lie.
    let lastErr: unknown;
    for (let attempt = 0; attempt < 40; attempt++) {
      if (attempt > 0) {
        // jittered backoff: the competing transaction needs wall-clock time to finish;
        // immediate retry just re-collides with the same in-flight commit. Atomics.wait is
        // the only true sleep available in fully-synchronous code.
        const waitMs = 15 + Math.floor(Math.random() * 35) + attempt * 5;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, waitMs);
      }
      try {
        const store = this.engine.openStore(this.namespaceId, this.spaceId);
        let headAnchorId: string | null;
        let isGenesis = false;
        try {
          const row = store.getLineage(MEMORY_LINEAGE);
          headAnchorId = row?.head_anchor_id ?? null;
          isGenesis = !row;
        } finally {
          store.close();
        }

        const nowIso = this.engine.clock.wallIso();
        const controls: ControlRecord[] = payloads.map((payload) => ({
          schema_version: SCHEMA_VERSION,
          kind: 'control',
          control_id: newId('ctrl', 8),
          lineage_id: MEMORY_LINEAGE,
          commit_txn_id: 'pending',
          created_at: nowIso,
          payload: payload as never,
        }));
        const anchor: LineageAnchor = {
          anchor_id: newId('anc', 8),
          space_id: this.spaceId,
          lineage_id: MEMORY_LINEAGE,
          parents: headAnchorId ? [headAnchorId] : [],
          workspace_manifest: { kind: 'memory_bank', version: 1 },
          summary: `memory bank ${payloads.map((p) => p.type).join(',')}`,
          head_event_ids: [],
          control_only_kind: payloads[0].type,
          created_at: nowIso,
        };
        return this.engine.executeTransaction(
          this.namespaceId,
          {
            space_id: this.spaceId,
            ...(isGenesis ? { is_new_space: true } : {}),
            affected_lineages: [
              {
                lineage_id: MEMORY_LINEAGE,
                expected_parent_head: headAnchorId,
                anchor,
                events: [],
                controls,
              },
            ],
          },
          undefined,
          opts?.signer_override ? { signer_override: opts.signer_override } : undefined,
        );
      } catch (err) {
        // Post-hoc commit absorption (xiaob Q1): before ANY retry, check whether this exact
        // logical write already landed in committed history. Retries are sequential within
        // one process, so at catch time the failed attempt's file effects are final — if it
        // committed, the shard records are visible now. Payload identity (memory_id/projection_id
        // + revision/up_to_revision) is collision-free by construction: the id is minted once
        // per logical write and only reused across its own retries. This converts even exotic
        // post-commit-point error shapes into correct idempotent absorption instead of
        // duplicate writes (stale-twin shape — the exact hazard the retry loop must not create).
        const identityOf = (pl: MemControlPayload): string => {
          const anyPl = pl as unknown as Record<string, unknown>;
          const id = String(anyPl.memory_id ?? anyPl.projection_id ?? '');
          const rev = String(anyPl.revision ?? anyPl.up_to_revision ?? '');
          return `${pl.type}:${id}:${rev}`;
        };
        const wanted = new Set(payloads.map(identityOf));
        const committed = this.scanRawRecords()
          .map((r) => r.payload as MemControlPayload)
          .filter((pl) => wanted.has(identityOf(pl)));
        if (committed.length === payloads.length) {
          // every payload of this logical commit is already in history — the "failure" was
          // post-commit-point noise; the write is a fact and must not be duplicated
          const txnIds = this.scanRawRecords()
            .filter((r) => wanted.has(identityOf(r.payload as MemControlPayload)))
            .map((r) => r.commit_txn_id)
            .filter((t) => t && t !== 'pending');
          return { txn_id: txnIds[0] ?? 'absorbed-post-commit' };
        }

        // Retryable races (all scoped narrow — a deterministic failure must never be retried):
        // - CommitConflictError: head CAS or stream lease held by a concurrent committer
        // - FencingViolationError carrying 'stale fencing_epoch': our staging snapshot was
        //   overtaken by a competitor's completed commit. This is NOT a genuine fencing
        //   violation in the memory domain: mem_main writes are causally independent
        //   commutative facts, so no recovery-takeover semantics apply to them — the epoch
        //   bump here only ever means "someone else committed first", and re-staging fresh
        //   is the correct response. A genuine fencing breach would re-occur identically on
        //   retry and exhaust the bounded loop into a loud throw.
        if (
          err instanceof CommitConflictError ||
          (err instanceof FencingViolationError && /stale fencing_epoch/.test(err.message)) ||
          // sqlite busy-timeout expiry under cross-process write contention — transient
          // by construction (a competitor holds the write lock), independent memory facts
          // carry no ordering requirement so waiting-and-restaging is always safe
          (err instanceof Error && /database is locked/.test(err.message))
        ) {
          lastErr = err;
          continue;
        }
        throw err;
      }
    }
    throw lastErr;
  }

  write(spec: MemoryWriteSpec): { memory_id: string; revision: 1; txn_id: string } {
    // round-8: size is physics, not ceremony — one oversized write enters immutable history
    // forever and every scan on every replica parses it for the lifetime of the bank;
    // even forget cannot remove the bytes. Memory entries are facts, not file storage.
    assertMemoryContentSize(spec.content);
    const memoryId = spec.memory_id ?? newId('mem', 12);
    // bank-sovereignty v1: a relocated-out memory must never silently resurrect in the
    // source space — the write belongs in the relocation target. Loud evidence beats quiet split-brain.
    {
      const folded = this.fold();
      if (folded.retired) {
        throw new Error(`space '${this.spaceId}' is RETIRED — it accepts no new writes (tombstones and lifecycle records still flow). un-retire is an explicit operator ceremony with audit evidence, never a silent flip`);
      }
      const rel = folded.relocated.get(memoryId);
      if (rel) {
        throw new Error(`memory ${memoryId} has been relocated to space '${rel.target_space}' — write there, or relocate it back; silent resurrection in the vacated space is split-brain`);
      }
    }
    if (spec.memory_id !== undefined) {
      // caller-generated id semantics: identical rewrite is an idempotent no-op;
      // divergent rewrite is refused as name-rot evidence
      const existing = this.read(spec.memory_id);
      if (existing) {
        if (
          existing.content === spec.content &&
          existing.category === spec.category &&
          existing.importance === spec.importance
        ) {
          return { memory_id: spec.memory_id, revision: 1, txn_id: 'idempotent-noop' };
        }
        throw new Error(
          `memory_id ${spec.memory_id} already exists with different content — a caller-generated id is a name, and silently rewriting what a name means is how federated stores rot. Use memory_update for revisions or choose a fresh id`,
        );
      }
    }
    const keyExistedBefore = this.keys.hasKey(this.spaceId, memoryId);
    const key = this.keys.getOrCreateKey(this.spaceId, memoryId);
    if (
      spec.confirmation_proof &&
      spec.confirmation_proof.content_sha256 !== sha256Hex(spec.content)
    ) {
      throw new Error(
        'confirmation proof content binding mismatch — the proof must bind the exact plaintext being written (sha256(content)); a ceremony for other content cannot upgrade this write',
      );
    }
    const enc = encryptMemoryContent(key, spec.content, [MEM_WRITE, memoryId, '1']);
    const payload: MemWritePayload = {
      type: MEM_WRITE,
      memory_id: memoryId,
      revision: 1,
      ...enc,
      encoding: 'utf8',
      importance: spec.importance,
      category: spec.category,
      tags: spec.tags ?? [],
      ...(spec.entities ? { entities: spec.entities } : {}),
      valid_from: spec.valid_from ?? null,
      valid_to: spec.valid_to ?? null,
      ...(spec.source ? { source: spec.source } : {}),
      ...(spec.confirmation_proof ? { confirmation_proof: spec.confirmation_proof } : {}),
      ...(spec.secret_pattern_warning ? { secret_pattern_warning: true } : {}),
    };
    if (spec.delegation) {
      if (spec.delegation.cert.delegate_device_id !== spec.delegation.identity.device_id) {
        throw new Error(
          'delegation cert/identity mismatch — the cert must bind the exact delegate device signing this write; mixed evidence is corruption, not configuration',
        );
      }
      assertDelegationClockValid(spec.delegation.cert);
      assertDelegationScopeValid(spec.delegation.cert, 'mem:write');
      payload.delegation_cert = spec.delegation.cert;
    }
    let res: { txn_id: string };
    try {
      res = this.commitMemRecords(
        [payload],
        spec.delegation ? { signer_override: spec.delegation.identity } : undefined,
      );
    } catch (err) {
      // orphan-key hygiene: the commit failed, so this memory will never exist — the key
      // must not outlive it (key-tree litter rides exportWrappedKeys into sync packages)
      if (!keyExistedBefore) this.keys.shredKey(this.spaceId, memoryId);
      throw err;
    }
    return { memory_id: memoryId, revision: 1, txn_id: res.txn_id };
  }

  /**
   * Hallucination filter (wave-2 W2-4 — honestly NOT a security gate): an evidence quote
   * must be a byte-level substring of some revision plaintext in this memory's chain.
   * Empty quotes are legal (no claim); non-empty quotes MUST hit — self-attested evidence
   * may be absent but never fabricated. This filters benign model hallucination ONLY:
   * an injector controlling the transcript controls the quote, so it is transparent to
   * injection by design and must never be documented as a defense.
   */
  verifyEvidenceQuote(memoryId: string, quote: string): { hit: boolean; reason?: string } {
    if (quote.length === 0) return { hit: true };
    const { revisions } = this.fold();
    const chain = revisions.get(memoryId) ?? [];
    if (chain.length === 0) return { hit: false, reason: 'memory chain empty or missing' };
    for (const node of chain) {
      const entry = this.decryptEntry(node.payload as MemWritePayload, node.recorded_at);
      if (entry?.content && entry.content.includes(quote)) return { hit: true };
    }
    return { hit: false, reason: 'quote is not a substring of any revision plaintext in the chain — fabricated evidence claim refused' };
  }

  update(
    memoryId: string,
    spec: Partial<MemoryWriteSpec> & { content: string },
    internal?: { ceremonyCompletion?: boolean },
  ): { memory_id: string; revision: number; txn_id: string } {
    {
      const folded = this.fold();
      if (folded.retired) {
        throw new Error(`space '${this.spaceId}' is RETIRED — updates die here too; un-retire is an explicit operator ceremony`);
      }
      const rel = folded.relocated.get(memoryId);
      if (rel) {
        throw new Error(`memory ${memoryId} has been relocated to space '${rel.target_space}' — update there; writing into the vacated space is split-brain`);
      }
    }
    const current = this.read(memoryId);
    if (!current) {
      throw new Error(`cannot update ${memoryId} — memory is missing or forgotten`);
    }
    // revision numbers are STRUCTURAL chain positions, not effect positions (round-16
    // consequence): read() returns the visibility-gated tip, but the next revision number
    // must clear the chain's structural maximum — otherwise an untrusted trailing revision
    // the gate displaced would be duplicated, minting an accidental false conflict.
    // Content/metadata inheritance correctly follows the gated tip (never attacker content).
    const chainMax = (this.fold().revisions.get(memoryId) ?? []).reduce((m, n) => Math.max(m, n.payload.revision), 0);
    const revision = Math.max(chainMax, current.revision) + 1;
    const key = this.keys.getOrCreateKey(this.spaceId, memoryId);
    assertMemoryContentSize(spec.content);
    const enc = encryptMemoryContent(key, spec.content, [MEM_UPDATE, memoryId, String(revision)]);
    const payload: MemWritePayload = {
      type: MEM_UPDATE,
      memory_id: memoryId,
      revision,
      // strictly consecutive chain structure (schema-enforced): supersedes is always the
      // structural predecessor — even when that predecessor is untrusted trailing evidence.
      // Effect inheritance still follows the gated tip via `current`; the structure merely
      // chains positions. The trusted write displaces attacker effect by existing, not by
      // pretending the attacker revision is not in the chain.
      supersedes_revision: revision - 1,
      ...enc,
      encoding: 'utf8',
      importance: spec.importance ?? current.importance,
      // coordination-category birthright doctrine (campaign-2 round-11): coordination
      // identity is BIRTH identity — mutating category INTO the coordination family
      // would smuggle a noise-grade memory into the guaranteed-injection channel whose
      // admission is otherwise carefully gated. Write-path fails closed here; scan-path
      // independently qualifies channel membership by birth category (federation-proof,
      // since hostile mutations can replicate in from outside this write path)
      category: (() => {
        const next = spec.category ?? current.category;
        const COORD = new Set(['task-state', 'claim', 'decision']);
        // round-14 layer alignment: judgment by BIRTH (rev-1) category, not tip — the
        // doctrine is bloodline, and blood does not disappear by leaving. Pre-fix this
        // read the tip, making step-out a one-way valve: born-claim → preference → could
        // never come home even though scan-side would qualify it by birth. Write-side
        // must never invent semantics stricter than the consume-side judgment (v2 addendum)
        const chain = (this.fold().revisions.get(memoryId) ?? []).slice().sort((a, b) => a.payload.revision - b.payload.revision);
        const birthCategory = chain[0]?.payload.revision === 1 ? chain[0].payload.category : current.category;
        if (COORD.has(next) && !COORD.has(birthCategory)) {
          throw new Error(`refused — category cannot mutate INTO the coordination family (${birthCategory} -> ${next}); coordination identity is birth identity (round-11/14)`);
        }
        return next;
      })(),
      tags: spec.tags ?? current.tags,
      ...(spec.entities ?? current.entities ? { entities: [...(spec.entities ?? current.entities ?? [])] } : {}),
      valid_from: spec.valid_from !== undefined ? spec.valid_from : current.valid_from,
      valid_to: spec.valid_to !== undefined ? spec.valid_to : current.valid_to,
      ...(spec.source ?? current.source ? { source: (spec.source ?? current.source) as string } : {}),
      ...(spec.confirmation_proof ? { confirmation_proof: spec.confirmation_proof } : {}),
      // W2-5: annotation is honest-by-default — a fresh scan at the write surface governs,
      // and inheritance preserves the warning when the annotation predates the update.
      // Explicit false in spec is ignored deliberately: an annotation may only be ADDED,
      // never silently dropped — erasing the warning without erasing the memory would be
      // a quiet lie (the forget path is the only honest exit).
      ...(spec.secret_pattern_warning || current.secret_pattern_warning ? { secret_pattern_warning: true } : {}),
    } as MemWritePayload;
    if (
      spec.confirmation_proof &&
      spec.confirmation_proof.content_sha256 !== sha256Hex(spec.content)
    ) {
      throw new Error(
        'confirmation proof content binding mismatch — the proof must bind the exact plaintext being written (sha256(content)); a ceremony for other content cannot upgrade this update',
      );
    }
    if (spec.delegation) {
      if (spec.delegation.cert.delegate_device_id !== spec.delegation.identity.device_id) {
        throw new Error(
          'delegation cert/identity mismatch — the cert must bind the exact delegate device signing this write; mixed evidence is corruption, not configuration',
        );
      }
      assertDelegationClockValid(spec.delegation.cert);
      assertDelegationScopeValid(spec.delegation.cert, 'mem:update');
      payload.delegation_cert = spec.delegation.cert;
    }
    const res = this.commitMemRecords(
      [payload],
      spec.delegation ? { signer_override: spec.delegation.identity } : undefined,
    );
    return { memory_id: memoryId, revision, txn_id: res.txn_id };
  }

  /**
   * wave-B forgery-resistant relocation-evidence validation (round-1 signed probe triad):
   * ① the evidence record's own commit must derive owner-family (a foreign replica cannot
   *   vouch relocation evidence — same gate class as the tombstone itself)
   * ② every cryptographic proof inside verifies on its own mathematics, in SOURCE scope,
   *   single-hop — no recursion (the tombstone proof binds the source triple directly)
   * ③ byte-identity: the bundle's original payload must canonical-match the committed
   *   payload in THIS space — equality is the only content linkage (proofs bind txns).
   * Returns the original commit-intent proof state for derivation, or null (evidence void
   * — the entry then derives on its local commit honestly, never silently upgraded).
   */
  private relocationProofOverride(
    memoryId: string,
    revision: number,
    committedPayload: MemWritePayload,
    folded: { relocateEvidence: Array<{ payload: MemRelocateEvidencePayload; commit_txn_id: string; recorded_at: string }> },
    proofCache: Map<string, ReturnType<typeof loadCommitIntentProof>>,
    trustedKeys: readonly import('../core/types.js').TrustedDeviceKey[],
  ): { proofState: ReturnType<typeof loadCommitIntentProof>; originalRecordedAt: string; sourceSpace: string } | null {
    const ev = folded.relocateEvidence.find(
      (e) => e.payload.memory_id === memoryId && e.payload.revisions.some((r) => r.revision === revision),
    );
    if (!ev) return null;
    // ① the vouching record itself must be owner-family — derive WITHOUT override (evidence
    // records are never relocation-replays themselves, so no recursion is possible)
    const evTier = this.deriveTrust(ev.commit_txn_id, undefined, null, proofCache, trustedKeys, {
      memoryId,
      operationKind: MEM_RELOCATE_EVIDENCE,
      committedAt: ev.recorded_at,
    });
    if (!new Set(['human_authority', 'owner_self', 'owner_delegated']).has(evTier.tier)) return null;
    const revEvidence = ev.payload.revisions.find((r) => r.revision === revision);
    if (!revEvidence) return null;
    // ③ byte-identity — canonical equality or the evidence vouches for OTHER bytes
    if (canonicalJson(revEvidence.original_payload) !== canonicalJson(committedPayload as unknown as Record<string, unknown>)) return null;
    // canonical version pin dispatch (round-2): unknown versions never silently validate
    if ((ev.payload as { canonical_version?: number }).canonical_version !== 1) return null;
    // ② multi-hop chain walk (round-2 cumulative ruling): every hop must be a relocate
    // tombstone for THIS memory, cryptographically valid in ITS OWN source scope (single-hop
    // direct verification — never recursive), and the chain must be continuous from the
    // evidence's declared origin space to THIS space. Any broken link voids the whole chain.
    const hops = ev.payload.hops ?? [];
    if (hops.length === 0) return null;
    if (hops[0].source_space !== ev.payload.source_space) return null;
    if (hops[hops.length - 1].target_space !== this.spaceId) return null;
    for (let i = 0; i < hops.length; i++) {
      const hop = hops[i];
      if (i > 0 && hop.source_space !== hops[i - 1].target_space) return null;
      const hopPayload = hop.payload as unknown as MemRelocatePayload;
      if (hopPayload.type !== MEM_RELOCATE) return null;
      if (hopPayload.memory_id !== memoryId) return null;
      if (hopPayload.target_space !== hop.target_space) return null;
      if (!hop.commit_proof) return null;
      const hopProof = hop.commit_proof as unknown as Parameters<typeof verifyCommitIntentProofCryptographicBinding>[0];
      try {
        if (!verifyCommitIntentProofCryptographicBinding(hopProof)) return null;
      } catch { return null; }
      const hopProofObj = hopProof as unknown as { txn_id?: string; space_id?: string; namespace_id?: string };
      if (hopProofObj.txn_id !== hop.txn_id) return null;
      if (hopProofObj.space_id !== hop.source_space) return null;
      if (hopProofObj.namespace_id !== this.namespaceId) return null;
    }
    // ② the revision's own original proof: cryptographic validity + exact source-scope binding
    if (!revEvidence.original_commit_proof) return null;
    const origProof = revEvidence.original_commit_proof as unknown as Parameters<typeof verifyCommitIntentProofCryptographicBinding>[0];
    try {
      if (!verifyCommitIntentProofCryptographicBinding(origProof)) return null;
    } catch { return null; }
    const origProofObj = origProof as unknown as { txn_id?: string; space_id?: string; namespace_id?: string };
    if (origProofObj.txn_id !== revEvidence.original_txn_id) return null;
    if (origProofObj.space_id !== ev.payload.source_space) return null;
    if (origProofObj.namespace_id !== this.namespaceId) return null;
    return {
      proofState: { kind: 'valid', proof: origProof as never },
      originalRecordedAt: revEvidence.original_recorded_at,
      sourceSpace: ev.payload.source_space,
    };
  }

  /** wave-B export: raw chain records with original txn ids and verbatim commit proofs —
   *  the relocation evidence bundle raw material. */
  /** wave-B endorsement export: delegation validation in target needs the endorsement
   *  records the chain's certs were vouched by — they are evidence too, byte-copied with
   *  the chain or delegation verification collapses across the move. */
  relocationEndorsementsExport(memoryId: string): Array<{ payload: import('./schema.js').MemEndorsePayload }> {
    const folded = this.fold();
    const chain = folded.revisions.get(memoryId) ?? [];
    const certIds = new Set(
      chain.map((n) => (n.payload as { delegation_cert?: { cert_id?: string } }).delegation_cert?.cert_id).filter((c): c is string => typeof c === 'string'),
    );
    if (certIds.size === 0) return [];
    return folded.endorsements
      .filter((e) => certIds.has(e.payload.cert_id))
      .map((e) => ({ payload: e.payload }));
  }

  /** wave-B multi-hop: export the existing evidence payload for a memory previously relocated
   *  INTO this space — the next hop accumulates onto this chain rather than starting fresh. */
  relocationEvidenceExport(memoryId: string): MemRelocateEvidencePayload | null {
    const folded = this.fold();
    const ev = folded.relocateEvidence.find((e) => e.payload.memory_id === memoryId);
    return ev ? ev.payload : null;
  }

  /** space lifecycle verbs (split/merge round-1 signed): retirement replicates WITH the
   *  bank — federation peers learn it through the content channel. tombstones and lifecycle
   *  records keep flowing INTO a retired bank; only mem:write/update are refused. */
  retireSpace(reason: string): { txn_id: string } {
    return this.commitMemRecords([{ type: MEM_SPACE_RETIRE, reason } as never]);
  }

  unretireSpace(reason: string): { txn_id: string } {
    // reversible but loudly bilateral: retirement-era writes were already refused, so the
    // reversal carries no corruption surface — the ceremony is for audit evidence, not safety
    return this.commitMemRecords([{ type: MEM_SPACE_UNRETIRE, reason } as never]);
  }

  isRetired(): boolean {
    return this.fold().retired;
  }

  relocationExport(memoryId: string): {
    revisions: Array<{
      revision: number;
      payload: MemWritePayload;
      txn_id: string;
      recorded_at: string;
      commit_proof: Record<string, unknown> | null;
    }>;
  } | null {
    const folded = this.fold();
    const chain = folded.revisions.get(memoryId);
    if (!chain || chain.length === 0) return null;
    const layout = this.engine.getLayout(this.namespaceId, this.spaceId);
    return {
      revisions: chain.map((n) => {
        let proof: Record<string, unknown> | null = null;
        try {
          const committedDir = path.join(layout.rootDir, 'transactions', 'committed');
          const loaded = readCommittedCert(committedDir, n.commit_txn_id);
          proof = (loaded?.cert?.commit_intent_proof as Record<string, unknown> | undefined) ?? null;
        } catch { proof = null; }
        return {
          revision: n.payload.revision,
          payload: n.payload,
          txn_id: n.commit_txn_id,
          recorded_at: n.recorded_at,
          commit_proof: proof,
        };
      }),
    };
  }

  /** wave-B import: commit the original payload bytes verbatim into THIS space (same
   *  memory_id, same ciphertext, same every byte) — then the evidence record. Idempotent
   *  per revision via the caller-side scan guard in relocate.ts. */
  relocationImport(memoryId: string, originalPayloads: MemWritePayload[]): { txn_id: string } {
    return this.commitMemRecords(originalPayloads as never);
  }

  /** wave-B evidence commit: the vouching record, operator-signed in target. */
  relocationEvidenceCommit(evidence: MemRelocateEvidencePayload): { txn_id: string } {
    return this.commitMemRecords([evidence as never]);
  }

  /** raw key file bytes for relocation copy (wave-B key mv — never rewrap: the at-rest
   *  key is an unwrapped 32-byte file, moving it is byte copying, zero cryptographic operations). */
  relocationKeyCopyTo(memoryId: string, targetSpaceId: string): void {
    const key = this.keys.readKey(this.spaceId, memoryId);
    const outcome = this.keys.writeKeyIfAbsent(targetSpaceId, memoryId, key);
    if (outcome === 'conflict') {
      throw new Error(
        `relocation key conflict for ${memoryId} in target space '${targetSpaceId}' — refusing to overwrite differing existing key`,
      );
    }
  }
  /**
   * Relocation tombstone commit (bank-sovereignty v1 §2) — the operator-ceremony half of
   * relocateMemory() in relocate.ts. Semantics 'not forgotten — moved to target_space':
   * the record lives in THIS (source) space's history and replicates with exactly this
   * space, which is directed-by-construction to the replicas holding the stale copy.
   * NEVER route this through forget machinery — forget is global-by-id and would chase
   * the copy into its new home (同源异义 tombstone). The shred here is best-effort at
   * commit time; the self-executing shred at every scan is the invariant that completes
   * it after crashes (same charter as forget).
   */
  relocateTombstone(
    memoryId: string,
    relocatedUpToRevision: number,
    targetSpace: string,
    reason: string,
    originTrustTier?: string,
  ): { txn_id: string; already_relocated: boolean } {
    const { revisions, forgotten, relocated } = this.fold();
    const existing = relocated.get(memoryId);
    if (existing) {
      if (existing.target_space === targetSpace) {
        this.keys.shredKey(this.spaceId, memoryId); // crash-gap completion, same as forget idempotency
        return { txn_id: 'idempotent-noop', already_relocated: true };
      }
      throw new Error(
        `memory ${memoryId} is already relocated to '${existing.target_space}' — cannot re-tombstone toward '${targetSpace}'; relocate it back first or this is split-brain`,
      );
    }
    if (forgotten.has(memoryId)) {
      throw new Error(`cannot relocate ${memoryId} — memory is forgotten; the dead do not move house`);
    }
    const chain = revisions.get(memoryId);
    if (!chain || chain.length === 0) {
      throw new Error(`cannot relocate ${memoryId} — memory does not exist in space '${this.spaceId}'`);
    }
    const payload: MemRelocatePayload = {
      type: MEM_RELOCATE,
      memory_id: memoryId,
      relocated_up_to_revision: relocatedUpToRevision,
      target_space: targetSpace,
      reason,
      key_shredded_in_source: true,
      ...(originTrustTier ? { origin_trust_tier: originTrustTier } : {}),
    };
    const res = this.commitMemRecords([payload]);
    this.keys.shredKey(this.spaceId, memoryId);
    return { txn_id: res.txn_id, already_relocated: false };
  }
  /**
   * Forgetting is real deletion (contract §2) and it is transitive over projections
   * (xiaob adversarial F-projection-leak): a live projection covering the target may
   * carry its information in summary_content, so forgetting the source while leaving
   * the cover decryptable would bypass the erasure. Covering projections are
   * cascade-forgotten in the SAME transaction (atomic tombstone set) and their keys
   * shredded alongside. The cascade is conservative — a projection also covering
   * unrelated memories is shredded whole; availability loss is the safe direction.
   */
  forget(
    memoryId: string,
    reason: string,
    delegation?: {
      identity: import('../profile/local-offline/crypto-keys.js').LocalDeviceIdentity;
      cert: import('./trust.js').DelegationCertificate;
    },
    internal?: { ceremonyCompletion?: boolean; ceremonyCompletionProof?: import('../core/types.js').ConfirmationProof },
  ): { txn_id: string | null; already_forgotten: boolean; cascaded_ids: string[]; shred_completed?: string; pending_owner_confirmation?: boolean } {
    const { revisions, forgotten, projections } = this.fold();
    const isProjection = projections.some((pr) => pr.payload.projection_id === memoryId);
    const chain = revisions.get(memoryId);
    if (!isProjection && (!chain || chain.length === 0)) {
      throw new Error(`cannot forget ${memoryId} — memory does not exist`);
    }
    if (forgotten.has(memoryId)) {
      // idempotent — but the shred is NOT implied by the tombstone: a crash between the
      // original commit and the key shred leaves the key file alive, and the ciphertext
      // stays decryptable forever. Retrying the forget must complete the erasure
      // (adversarial self-scan: the early-return previously made the gap permanent).
      const shredCompleted = !this.keys.shredKey(this.spaceId, memoryId) ? 'already-absent' : 'completed-now';
      return { txn_id: null, already_forgotten: true, cascaded_ids: [], shred_completed: shredCompleted };
    }

    // collect the transitive closure of live projections covering the target(s)
    const targets = new Set<string>([memoryId]);
    const cascaded: string[] = [];
    let grew = true;
    while (grew) {
      grew = false;
      for (const pr of projections) {
        const pid = pr.payload.projection_id;
        if (targets.has(pid) || forgotten.has(pid)) continue;
        if (pr.payload.covers.some((c) => targets.has(c.memory_id))) {
          targets.add(pid);
          cascaded.push(pid);
          grew = true;
        }
      }
    }

    // delegation plumbing (round-19 — the last unsigned-as-owner write path): forgets
    // mediated by the model previously signed with the owner device key, making
    // model-initiated erasure provenance-indistinguishable from operator-initiated
    // erasure. Same cert/identity/clock discipline as write/update/project (r7/r13).
    if (delegation) {
      if (delegation.cert.delegate_device_id !== delegation.identity.device_id) {
        throw new Error(
          'delegation cert/identity mismatch — the cert must bind the exact delegate device signing this forget; mixed evidence is corruption, not configuration',
        );
      }
      assertDelegationClockValid(delegation.cert);
      assertDelegationScopeValid(delegation.cert, 'mem:forget');
    }
    // wave-2 W2-1 (xiaoc HIGH-1/seam-2): a DELEGATED forget never becomes a tombstone —
    // silent ineffectiveness would lie about erasure (the operator sees 'forgotten' while
    // nothing was destroyed, a legal-grade lie under compliance erasure), and a tombstone
    // wire record would execute on every replica regardless of the pending state. Instead
    // the request is recorded as a first-class mem:pending-erasure: the memory stays alive
    // and honestly annotated on every replica until an owner-tier device confirms with a
    // real tombstone (mns attest --confirm-erasure). No shred happens here — nothing
    // is destroyed at request time, and the return text must say exactly that.
    // campaign-2 round-16: ceremony completion is the exception to the pending-erasure
    // diversion — the owner-confirmed tombstone must replicate with owner-family authority
    // or cross-device erasure is dead under the destruction-power ruling. The human gate
    // is the mns attest CLI ceremony, not the key choice: the tombstone signs with the
    // delegate identity + cert so replicas derive owner_delegated (owner-family). A bare
    // delegated request still diverts to pending-erasure exactly as before.
    if (delegation && !internal?.ceremonyCompletion) {
      const pendingPayloads: MemPendingErasurePayload[] = [...targets].map((id) => {
        const isProj = projections.some((pr) => pr.payload.projection_id === id);
        const chainFor = revisions.get(id);
        const upTo = isProj ? 1 : (chainFor ? chainFor[chainFor.length - 1].payload.revision : 1);
        return {
          type: MEM_PENDING_ERASURE,
          memory_id: id,
          requested_up_to_revision: upTo,
          reason: id === memoryId ? reason : `cascade: covers pending-erasure ${memoryId} (${reason})`,
          delegation_cert: delegation.cert,
        };
      });
      const res = this.commitMemRecords(pendingPayloads, { signer_override: delegation.identity });
      return { txn_id: res.txn_id, already_forgotten: false, cascaded_ids: cascaded, pending_owner_confirmation: true };
    }
    const payloads: MemForgetPayload[] = [];
    for (const id of targets) {
      const isProj = projections.some((pr) => pr.payload.projection_id === id);
      const chainFor = revisions.get(id);
      const upTo = isProj ? 1 : (chainFor ? chainFor[chainFor.length - 1].payload.revision : 1);
      payloads.push({
        type: MEM_FORGET,
        memory_id: id,
        forget_up_to_revision: upTo,
        reason: id === memoryId ? reason : `cascade: covers forgotten ${memoryId} (${reason})`,
        key_shredded: true,
      });
    }
    if (delegation && internal?.ceremonyCompletion) {
      for (const p of payloads) (p as { delegation_cert?: unknown }).delegation_cert = delegation.cert;
    }
    if (internal?.ceremonyCompletionProof) {
      for (const p of payloads) (p as { confirmation_proof?: unknown }).confirmation_proof = internal.ceremonyCompletionProof;
    }
    const res = this.commitMemRecords(payloads, delegation && internal?.ceremonyCompletion ? { signer_override: delegation.identity } : undefined);
    for (const id of targets) {
      this.keys.shredKey(this.spaceId, id);
    }
    return { txn_id: res.txn_id, already_forgotten: false, cascaded_ids: cascaded };
  }

  /**
   * Owner-tier execution of a pending erasure (wave-2 W2-1): the ONLY path that turns a
   * delegated erasure request into real destruction. Signed with the owner device key —
   * physical key presence is the evidence the destruction deserves. Idempotent with
   * respect to already-forgotten targets; throws if no pending request exists (confirming
   * nothing would be a silent no-op dressed as a ceremony).
   */
  /**
   * trust-filtered drift counting (wave-4 item 3 v0.3): revisions in [fromRev..tip] that
   * derive EFFECTIVE trust tiers count as legitimate growth — anything revoked/unpinned/
   * unverified is attacker graffiti, noise rather than content, and never trips the gate.
   */
  private countEffectiveTierRevisions(chain: ReadonlyArray<{ payload: { revision: number } }>, fromRev: number): number {
    let count = 0;
    const trustedKeys = loadTrustedDeviceKeys(this.engine.homeDir).keys;
    const proofCache = new Map<string, unknown>();
    for (const node of chain) {
      if (node.payload.revision < fromRev) continue;
      try {
        const ev = this.deriveTrust((node as { commit_txn_id?: string }).commit_txn_id, undefined, null, proofCache as never, trustedKeys, { operationKind: MEM_WRITE });
        if (EFFECTIVE_TRUST_TIERS.has(ev.tier as never)) count++;
      } catch { count++; /* underivable is legitimate-cautious — fail toward re-review */ }
    }
    return count;
  }

  confirmErasure(
    memoryId: string,
    delegation?: {
      identity: import('../profile/local-offline/crypto-keys.js').LocalDeviceIdentity;
      cert: import('./trust.js').DelegationCertificate;
    },
    confirmationProof?: import('../core/types.js').ConfirmationProof & {
      memory_id?: string;
      requested_up_to_revision?: number;
      petition_binding?: string;
    },
  ): { txn_id: string | null; already_forgotten: boolean } {
    const pending = this.pendingErasures().filter((p) => p.memory_id === memoryId);
    if (pending.length === 0) {
      throw new Error(`no pending erasure for ${memoryId} — nothing to confirm (refusing a silent no-op dressed as a ceremony)`);
    }
    // tombstone human_authority shape (wave-4 item 3, v1.0 signed): when a ceremony proof
    // rides, execution is fail-closed on four independent gates —
    //  1. purpose binding: erasure-confirm only — cross-purpose replay impossible
    //  2. memory+petition-instance binding: consent transfers neither across memories nor
    //     across petition instances (HIGH-1a — a ceremony once is not ammunition forever)
    //  3. ceremony-execution drift window: 24h at EXECUTION time — consent is of-the-moment;
    //     the window never applies at scan (executed destruction must not degrade retroactively)
    //  4. trust-filtered revision-drift gate: post-petition growth counts ONLY effective-tier
    //     writes — attacker graffiti is noise not content, or every writer would hold a
    //     permanent denial-of-destruction veto (v0.3 HIGH: destruction veto must never be
    //     cheaper than destruction)
    if (confirmationProof) {
      if (confirmationProof.purpose !== 'erasure-confirm') {
        throw new Error('proof purpose mismatch — an erasure tombstone requires purpose erasure-confirm; cross-purpose replay is constructively impossible');
      }
      if (confirmationProof.memory_id !== memoryId) {
        throw new Error('proof memory binding mismatch — a ceremony for one memory can never destroy another');
      }
      const latest = pending[pending.length - 1];
      const petTxn = (latest as { commit_txn_id?: string }).commit_txn_id ?? (latest as { txn_id?: string }).txn_id ?? '';
      const expectBinding = erasurePetitionBinding(memoryId, latest.requested_up_to_revision, petTxn);
      if (confirmationProof.petition_binding !== expectBinding) {
        throw new Error('petition binding mismatch — this proof belongs to a different petition instance; consent does not transfer across instances (HIGH-1a closure)');
      }
      if (confirmationProof.requested_up_to_revision !== latest.requested_up_to_revision) {
        throw new Error('proof revision scope mismatch — the petition moved since the ceremony; re-review and re-run the ceremony');
      }
      const ageMs = Date.now() - Date.parse(confirmationProof.confirmed_at);
      if (!(ageMs >= 0 && ageMs <= 24 * 3600 * 1000)) {
        throw new Error('ceremony proof stale — consent is of-the-moment; a proof older than 24h is not consent (re-run the ceremony)');
      }
      const chain = this.fold().revisions.get(memoryId) ?? [];
      const tipRev = chain.length > 0 ? chain[chain.length - 1].payload.revision : 0;
      if (tipRev > latest.requested_up_to_revision) {
        const grown = this.countEffectiveTierRevisions(chain, latest.requested_up_to_revision + 1);
        if (grown > 0) {
          throw new Error(
            `trust-filtered drift gate: ${grown} effective-tier revision(s) grew after the reviewed scope — unreviewed legitimate content is not licensed for destruction. ` +
            'Re-review and re-run the ceremony. Attacker graffiti does NOT trip this gate — revoke the griefing device and destruction proceeds (denial-of-destruction dead)',
          );
        }
      }
    }
    // round-16: with delegation, the tombstone signs as owner_delegated — the only
    // shape that survives trust derivation on REPLICAS (owner_self is local-only:
    // on every other device the owner key is merely device_verified, and destruction
    // power is owner-family only). Without delegation the owner device's own key
    // signs — correct on this device, inert in the federation; the CLI ceremony
    // passes the resident delegation when one exists.
    const result = delegation
      ? this.forget(memoryId, `owner-confirmed erasure (pending request confirmed at owner device)`, delegation, { ceremonyCompletion: true, ceremonyCompletionProof: confirmationProof })
      : this.forget(memoryId, `owner-confirmed erasure (pending request confirmed at owner device)`, undefined, { ceremonyCompletion: true, ceremonyCompletionProof: confirmationProof });
    return { txn_id: result.txn_id, already_forgotten: result.already_forgotten };
  }

  /**
   * Live pending-erasure requests — trust-filtered to device_verified-or-better exactly
   * like projection coverage (a hostile foreign device can spam requests, but spam is
   * visible noise, never destruction; the filter just keeps the operator's queue honest).
   */
  pendingErasures(): Array<{ memory_id: string; requested_up_to_revision: number; reason: string; recorded_at: string; signer_device_id: string | null; trust_tier: string; commit_txn_id?: string }> {
    const fold = this.fold() as unknown as {
      rawPendingErasures?: Array<{ payload: MemPendingErasurePayload; commit_txn_id: string; recorded_at: string }>;
      endorsements?: Array<{ payload: MemEndorsePayload; commit_txn_id: string; recorded_at: string }>;
    };
    const { forgotten } = this.fold();
    // campaign-2 round-16 (xiaob attack): the trust filter this method's contract always
    // claimed was never wired — the operator's confirmation queue accepted requests from
    // ANY provenance, opening a social-engineering erasure channel (flood the queue,
    // ride operator confirmation fatigue; the human gate is only as good as its input).
    // Petition power is a power: the destruction chain is petition -> confirm -> execute,
    // and every ring is an attack surface. Filtered here to device_verified-or-better,
    // and the queue entries now carry provenance so the human gate is an INFORMED gate.
    const trustedKeys = loadTrustedDeviceKeys(this.engine.homeDir).keys;
    const proofCache = new Map<string, ReturnType<typeof loadCommitIntentProof>>();
    const endorseFacts = this.endorsementFacts(fold.endorsements ?? [], proofCache);
    return (fold.rawPendingErasures ?? [])
      .filter((p) => p.payload.type === MEM_PENDING_ERASURE && !forgotten.has(p.payload.memory_id))
      .map((p) => {
        const ev = this.deriveTrust(p.commit_txn_id, undefined, null, proofCache, trustedKeys, {
          operationKind: MEM_PENDING_ERASURE,
          memoryId: p.payload.memory_id,
          committedAt: p.recorded_at,
          endorsements: endorseFacts,
          ...(p.payload.delegation_cert ? { delegationCert: p.payload.delegation_cert } : {}),
        });
        return {
          memory_id: p.payload.memory_id,
          requested_up_to_revision: p.payload.requested_up_to_revision,
          reason: p.payload.reason,
          recorded_at: p.recorded_at,
          signer_device_id: ev.signer_device_id ?? null,
          trust_tier: ev.tier,
          commit_txn_id: p.commit_txn_id,
        };
      })
      .filter((p) => EFFECTIVE_TRUST_TIERS.has(p.trust_tier as never));
  }

  project(spec: {
    memory_ids: string[];
    summary_content: string;
    importance?: number;
    tags?: string[];
    delegation?: {
      identity: import('../profile/local-offline/crypto-keys.js').LocalDeviceIdentity;
      cert: import('./trust.js').DelegationCertificate;
    };
  }): { projection_id: string; txn_id: string } {
    if (spec.memory_ids.length === 0) throw new Error('projection must cover at least one memory');
    const covers = spec.memory_ids.map((id) => {
      const entry = this.read(id);
      if (!entry) throw new Error(`cannot project over ${id} — memory is missing or forgotten`);
      return { memory_id: id, up_to_revision: entry.revision };
    });
    const projectionId = newId('proj', 12);
    const key = this.keys.getOrCreateKey(this.spaceId, projectionId);
    assertMemoryContentSize(spec.summary_content);
    const enc = encryptMemoryContent(key, spec.summary_content, [MEM_PROJECTION, projectionId, '1']);
    const maxImportance = Math.max(...covers.map((c) => this.read(c.memory_id)?.importance ?? 0));
    const payload: MemProjectionPayload = {
      type: MEM_PROJECTION,
      projection_id: projectionId,
      covers,
      ...enc,
      encoding: 'utf8',
      importance: spec.importance ?? maxImportance,
      category: 'projection',
      tags: spec.tags ?? [],
      valid_from: null,
      valid_to: null,
    };
    // delegation plumbing (round-7 — same structural hole class as r13 resolveConflict):
    // compression is the distiller's primary workflow by design; projections signed with
    // the owner key would mint owner_self-tier distiller-authored summaries that REPLACE
    // the owner_self originals they cover in the projected view — invisible trust laundering
    if (spec.delegation) {
      if (spec.delegation.cert.delegate_device_id !== spec.delegation.identity.device_id) {
        throw new Error(
          'delegation cert/identity mismatch — the cert must bind the exact delegate device signing this write; mixed evidence is corruption, not configuration',
        );
      }
      assertDelegationClockValid(spec.delegation.cert);
      assertDelegationScopeValid(spec.delegation.cert, 'mem:projection');
      payload.delegation_cert = spec.delegation.cert;
    }
    const res = this.commitMemRecords(
      [payload],
      spec.delegation ? { signer_override: spec.delegation.identity } : undefined,
    );
    return { projection_id: projectionId, txn_id: res.txn_id };
  }

  // ─── read path ─────────────────────────────────────────────────────────────

  /** consume-side shape quarantine evidence from the most recent scan (round-12) —
   *  shape-invalid imported records surface here, never silently dropped, never folded */
  public lastShapeQuarantine: Array<{ payload: unknown; control_id: string; reason: string }> = [];
  /** round-13: commit txns whose signer-claimed times violate the causal floor —
   *  time evidence from these commits is void for trust derivation */
  public clockViolatedTxns: ReadonlySet<string> = new Set();

  private scanRawRecords(): RawMemRecord[] {
    // xiaob 10+10 round-5: the scan is a scan-time trust-issuing surface — it must consume
    // pin-contained lines only. Pre-fix this whole-file-read every .jsonl in the lineage dir
    // with zero verification: noise bytes were parsed as memory truth, and since segments
    // legitimately carry crash-orphan noise (a prepare-time append torn before txn_log
    // commit), one honest crash left an unparseable trailing fragment that THREW every scan
    // forever — total recall DoS with no attacker anywhere. Bytes that did parse were
    // consumed with zero cryptographic authority. Noise outside every pin does not exist at
    // the structural consumption level — orphan, foreign, forged bytes earn nothing here.
    // consumption level is STRUCTURAL, not current-trust-state verified: the memory trust
    // system derives tiers per line (revoked/retired/unverified signers must stay visible so
    // derivation can annotate and deny them effect) — gating consumption itself on current
    // key validity would make trust-tiered history invisible wholesale. What must never be
    // consumed is bytes outside every pin, and those simply do not exist at this level.
    const { lines, corruptTxnIds } = this.engine.readStructuralLineageLines(this.namespaceId, this.spaceId, MEMORY_LINEAGE);
    if (corruptTxnIds.length > 0) {
      // a committed certificate whose pinned reality does not verify is corruption evidence —
      // serving a scan with committed memory silently missing could hide a forget tombstone
      // (resurfacing erased content) or drop memories without a trace. Refuse loudly.
      throw new Error(
        `memory scan refuses a silently incomplete view: ${corruptTxnIds.length} committed transaction(s) fail structural verification (${corruptTxnIds.slice(0, 3).join(',')}) — corruption evidence, run fsck`,
      );
    }
    const out: RawMemRecord[] = [];
    const shapeQuarantined: Array<{ payload: unknown; control_id: string; reason: string }> = [];
    for (const line of lines) {
      const rec = line as ControlRecord;
      if (rec.kind !== 'control') continue;
      const type = (rec.payload as { type?: string }).type ?? '';
      if (!type.startsWith('mem:')) continue;
      // enforcement-layer doctrine v2 (campaign-2 round-12): the consume-side is the ONLY
      // convergence layer — an adversarial writer bypasses every local gate on its own
      // device, signs the bytes legally, and replicates them fleet-wide, so schema
      // validation here is not redundant re-checking but THE security boundary for
      // imported records (and the honest-path friendly gate lives at write time).
      // Shape-invalid records never enter the fold — they surface as quarantine evidence,
      // generalizing the per-case quarantine machines into one systematic channel.
      try {
        const def = this.engine.registry.get('control', type, 'mem');
        def.validate?.(rec.payload as never);
      } catch (err) {
        shapeQuarantined.push({
          payload: rec.payload,
          control_id: rec.control_id,
          reason: err instanceof Error ? err.message : String(err),
        });
        continue;
      }
      out.push({
        payload: rec.payload as unknown as MemControlPayload,
        control_id: rec.control_id,
        created_at: rec.created_at,
        commit_txn_id: rec.commit_txn_id,
      });
    }
    this.lastShapeQuarantine = shapeQuarantined;

    // causal floor cross-check (campaign-2 round-13): a commit whose control records claim
    // a recorded_at earlier than its own causal ancestry is clock-manipulation evidence —
    // the writer can lie about absolute time but cannot insert a record before its parents.
    // Violating commits get their signer-claimed time evidence VOIDED for trust derivation
    // (delegation cert windows fail closed — the paper window can no longer be backdated)
    const floors = this.engine.causalFloorMsByTxn(this.namespaceId, this.spaceId);
    const violated = new Set<string>();
    for (const r of out) {
      const floorMs = floors.get(r.commit_txn_id);
      if (floorMs === undefined) continue;
      const claimed = Date.parse(r.created_at ?? '');
      if (Number.isNaN(claimed)) continue;
      // 10-minute skew tolerance — the round-12 window, honest federation clock drift
      if (claimed < floorMs - 10 * 60 * 1000) violated.add(r.commit_txn_id);
    }
    this.clockViolatedTxns = violated;
    return out;
  }

  private latestRevisionOf(memoryId: string): number | null {
    let latest: number | null = null;
    for (const rec of this.scanRawRecords()) {
      const p = rec.payload;
      if ((p.type === MEM_WRITE || p.type === MEM_UPDATE) && p.memory_id === memoryId) {
        latest = Math.max(latest ?? 0, p.revision);
      }
    }
    return latest;
  }

  private isForgotten(memoryId: string): boolean {
    return this.scanRawRecords().some((rec) => rec.payload.type === MEM_FORGET && rec.payload.memory_id === memoryId);
  }

  private decryptEntry(p: MemWritePayload, recordedAt: string): MemoryEntry | null {
    if (!this.keys.hasKey(this.spaceId, p.memory_id)) return null;
    try {
      const key = this.keys.readKey(this.spaceId, p.memory_id);
      const content = decryptMemoryContent(key, p.memory_id, p, [p.type, p.memory_id, String(p.revision)]);
      return {
        memory_id: p.memory_id,
        revision: p.revision,
        content,
        importance: p.importance,
        category: p.category,
        tags: [...p.tags],
        ...(p.entities ? { entities: [...p.entities] } : {}),
        ...(p.secret_pattern_warning ? { secret_pattern_warning: true } : {}),
        valid_from: p.valid_from,
        valid_to: p.valid_to,
        ...(p.source ? { source: p.source } : {}),
        recorded_at: recordedAt,
        forgotten: false,
        superseded: false,
        kind: 'memory',
      };
    } catch (err) {
      if (err instanceof MemoryKeyMissingError) return null;
      throw err;
    }
  }

  private decryptProjection(p: MemProjectionPayload, recordedAt: string): MemoryEntry | null {
    if (!this.keys.hasKey(this.spaceId, p.projection_id)) return null;
    const key = this.keys.readKey(this.spaceId, p.projection_id);
    const content = decryptMemoryContent(key, p.projection_id, p, [MEM_PROJECTION, p.projection_id, '1']);
    return {
      memory_id: p.projection_id,
      revision: 1,
      content,
      importance: p.importance,
      category: p.category,
      tags: [...p.tags],
        ...(p.entities ? { entities: [...p.entities] } : {}),
      valid_from: p.valid_from,
      valid_to: p.valid_to,
      ...(p.source ? { source: p.source } : {}),
      recorded_at: recordedAt,
      forgotten: false,
      superseded: false,
      kind: 'projection',
      covers: p.covers.map((c) => ({ ...c })),
    };
  }

  /**
   * Derive trust evidence for one entry. Downward-only: missing proofs degrade, never throw.
   * Cache scopes to one scan call — many entries share committing txns in practice.
   */
  /**
   * Resolve endorsement signer facts from commit proofs (r4 endorsement ruling). Facts are
   * scan-derived, never trusted from payload self-claims — the signer identity comes from
   * the commit-intent proof, not the endorsement record's own fields.
   */
  private endorsementFacts(
    raw: ReadonlyArray<{ payload: MemEndorsePayload; commit_txn_id: string; recorded_at: string }>,
    cache: Map<string, ReturnType<typeof loadCommitIntentProof>>,
  ): Array<{
    cert_id: string;
    delegate_device_id: string;
    owner_device_id: string;
    signer_device_id: string | null;
    signer_public_key_spki_b64: string | null;
    committedAt: string;
  }> {
    const layout = this.engine.getLayout(this.namespaceId, this.spaceId);
    return raw.map((r) => {
      // three-state loading (T4-2b): endorsement signer facts count ONLY when the
      // backing proof is cryptographically valid — a forged proof's claims are not
      // evidence, they are the attack
      let proofState: ReturnType<typeof loadCommitIntentProof> = { kind: 'absent' };
      if (r.commit_txn_id && r.commit_txn_id !== 'pending') {
        if (!cache.has(r.commit_txn_id)) {
          cache.set(r.commit_txn_id, loadCommitIntentProof(layout.rootDir, r.commit_txn_id, {
            trustedKeys: loadTrustedDeviceKeys(this.engine.homeDir).keys,
            namespaceId: this.namespaceId,
            spaceId: this.spaceId,
          }));
        }
        proofState = cache.get(r.commit_txn_id) ?? { kind: 'absent' };
      }
      const validProof = proofState.kind === 'valid' ? proofState.proof : null;
      return {
        cert_id: r.payload.cert_id,
        delegate_device_id: r.payload.delegate_device_id,
        owner_device_id: r.payload.owner_device_id,
        signer_device_id: validProof?.signer_device_id ?? null,
        signer_public_key_spki_b64: validProof?.public_key_spki_b64 ?? null,
        committedAt: r.recorded_at,
      };
    });
  }

  /**
   * Owner-side endorsement write (r4 endorsement ruling): the operator's init ceremony
   * commits a mem:endorse record embedding the cert identity. Signed by the engine identity
   * — which IS the owner key on the operator's node — making the endorsement unforgeable.
   * Endorsements carry no memory content: they never enter recall or the live bank view.
   */
  endorseDelegation(cert: import('./trust.js').DelegationCertificate): void {
    const payload: MemEndorsePayload = {
      type: MEM_ENDORSE,
      cert_id: cert.cert_id,
      delegate_device_id: cert.delegate_device_id,
      owner_device_id: cert.owner_device_id,
      endorsed_at: new Date().toISOString(),
    };
    this.commitMemRecords([payload]);
  }

  /** All delegate device ids ever endorsed in memory history (r12 support surface). */
  endorsedDelegateIds(): string[] {
    const { endorsements } = this.fold();
    return [...new Set(endorsements.map((e) => e.payload.delegate_device_id))];
  }

  private deriveTrust(
    commitTxnId: string | undefined,
    confirmationProof: import('../core/types.js').ConfirmationProof | undefined,
    decryptedContent: string | null,
    cache: Map<string, ReturnType<typeof loadCommitIntentProof>>,
    trustedKeys: readonly import('../core/types.js').TrustedDeviceKey[],
    extra?: {
      delegationCert?: import('./trust.js').DelegationCertificate;
      memoryId?: string;
      operationKind?: string;
      committedAt?: string;
      /** wave-B relocation evidence: when a valid bundle vouches for this revision the
       *  original proof is fed verbatim instead of the local commit's — tier derivation then
       *  runs on the original evidence exactly as it did in the source space (bank-sovereignty
       *  round-1 signed: inheritance is not a special rule, it is the only definition). */
      proofOverride?: ReturnType<typeof loadCommitIntentProof>;
      /** wave-B: the write payload under derivation + its revision — when present, relocation
       *  evidence is consulted (byte-identity keyed: non-matching payloads never inherit). */
      writePayload?: MemWritePayload;
      foldedRelocateEvidence?: Array<{ payload: MemRelocateEvidencePayload; commit_txn_id: string; recorded_at: string }>;
      endorsements?: ReadonlyArray<{
        cert_id: string;
        delegate_device_id: string;
        owner_device_id: string;
        signer_device_id: string | null;
        signer_public_key_spki_b64: string | null;
        committedAt?: string;
      }>;
    },
  ): MemoryTrustEvidence {
    const layout = this.engine.getLayout(this.namespaceId, this.spaceId);
    let proofState: ReturnType<typeof loadCommitIntentProof> = extra?.proofOverride ?? { kind: 'absent' };
    if (!extra?.proofOverride && commitTxnId && commitTxnId !== 'pending') {
      if (!cache.has(commitTxnId)) {
        cache.set(commitTxnId, loadCommitIntentProof(layout.rootDir, commitTxnId, {
          trustedKeys,
          namespaceId: this.namespaceId,
          spaceId: this.spaceId,
        }));
      }
      proofState = cache.get(commitTxnId) ?? { kind: 'absent' };
    }
    // wave-B relocation evidence consult (byte-identity keyed): a matching valid bundle
    // substitutes the ORIGINAL proof — inheritance is the original evidence re-verified,
    // never an assertion. Non-matching/invalid evidence falls through to the local commit.
    let relocationOriginalRecordedAt: string | null = null;
    if (!extra?.proofOverride && extra?.writePayload && extra?.foldedRelocateEvidence && extra.memoryId) {
      const ov = this.relocationProofOverride(
        extra.memoryId,
        extra.writePayload.revision,
        extra.writePayload,
        { relocateEvidence: extra.foldedRelocateEvidence },
        cache,
        trustedKeys,
      );
      if (ov) { proofState = ov.proofState; relocationOriginalRecordedAt = ov.originalRecordedAt; }
    }
    return deriveMemoryTrustTier({
      proof: proofState,
      confirmationProof,
      decryptedContent,
      trustedKeys,
      ...(extra?.memoryId ? { memoryId: extra.memoryId } : {}),
      namespaceId: this.namespaceId,
      spaceId: this.spaceId,
      ownDeviceId: this.engine.identity.device_id,
      ...(extra?.delegationCert ? { delegationCert: extra.delegationCert } : {}),
      ...(extra?.operationKind ? { operationKind: extra.operationKind } : {}),
      ...(relocationOriginalRecordedAt ? { committedAt: relocationOriginalRecordedAt } : extra?.committedAt ? { committedAt: extra.committedAt } : {}),
      // round-13: commits that violate the causal floor carry manipulation evidence —
      // their signer-claimed times cannot ride delegation cert windows (fail-closed)
      ...(commitTxnId && this.clockViolatedTxns.has(commitTxnId) ? { clock_evidence_void: true } : {}),
      ...(extra?.endorsements ? { endorsements: extra.endorsements } : {}),
    });
  }

  /**
   * Shared live-projection coverage map: memory_id → max covered up_to_revision.
   * THE single implementation of coverage semantics — scan's projected view and
   * compression planning both consume this so the two can never drift apart
   * (xiaob review observation: the logic existed in two independent copies).
   */
  private liveCoverage(folded: {
    forgotten: Map<string, MemForgetPayload>;
    projections: Array<{ payload: MemProjectionPayload; recorded_at: string; coverageTrusted?: boolean }>;
  }): Map<string, number> {
    const coverage = new Map<string, number>();
    for (const pr of folded.projections) {
      if (folded.forgotten.has(pr.payload.projection_id)) continue;
      // round-15: untrusted projections never hide anything — the entries stay visible
      // as trust-annotated evidence but their coverage effect is structural hiding,
      // which requires device_verified-or-better provenance (same class as forget)
      if (pr.coverageTrusted === false) continue;
      for (const c of pr.payload.covers) {
        coverage.set(c.memory_id, Math.max(coverage.get(c.memory_id) ?? 0, c.up_to_revision));
      }
    }
    return coverage;
  }

  /** Folded state of the bank: memory_id → revisions, forget tombstones, projections. */
  private fold(): {
    revisions: Map<string, Array<{ payload: MemWritePayload; control_id: string; commit_txn_id: string; recorded_at: string }>>;
    recordedAt: Map<string, string>;
    forgotten: Map<string, MemForgetPayload>;
    relocated: Map<string, MemRelocatePayload>;
    relocateEvidence: Array<{ payload: MemRelocateEvidencePayload; commit_txn_id: string; recorded_at: string }>;
    rawPendingErasures: Array<{ payload: MemPendingErasurePayload; commit_txn_id: string; recorded_at: string }>;
    projections: Array<{ payload: MemProjectionPayload; recorded_at: string; commit_txn_id: string; coverageTrusted?: boolean }>;
    endorsements: Array<{ payload: MemEndorsePayload; commit_txn_id: string; recorded_at: string }>;
    quarantined: MemoryEntry[];
    commitTxns: Map<string, string>;
    conflicts: Map<string, number[]>;
    retired: boolean;
    retireEvents: Array<{ type: string; recorded_at: string }>;
    postRetirementWrites: Set<string>;
  } {
    const revisions = new Map<string, Array<{ payload: MemWritePayload; control_id: string; commit_txn_id: string; recorded_at: string }>>();
    const recordedAt = new Map<string, string>();
    const commitTxns = new Map<string, string>();
    const forgotten = new Map<string, MemForgetPayload>();
    const rawForgets: Array<{ payload: MemForgetPayload; commit_txn_id: string; recorded_at: string }> = [];
    const rawRelocates: Array<{ payload: MemRelocatePayload; commit_txn_id: string; recorded_at: string }> = [];
    const retireEvents: Array<{ type: string; recorded_at: string }> = [];
    const relocateEvidence: Array<{ payload: MemRelocateEvidencePayload; commit_txn_id: string; recorded_at: string }> = [];
    const relocated = new Map<string, MemRelocatePayload>();
    const rawPendingErasures: Array<{ payload: MemPendingErasurePayload; commit_txn_id: string; recorded_at: string }> = [];
    const projections: Array<{ payload: MemProjectionPayload; recorded_at: string; commit_txn_id: string; coverageTrusted?: boolean }> = [];
    const endorsements: Array<{ payload: MemEndorsePayload; commit_txn_id: string; recorded_at: string }> = [];
    const quarantined: MemoryEntry[] = [];
    // round-2 in-order retirement tracking: replication-time writes that land while the
    // space is retired are ACCEPTED (refusing them would fork federation history) but flagged
    // loud — the window semantics re-judged from leak to loud historical fact
    let retiredNow = false;
    const postRetirementWrites = new Set<string>();
    for (const rec of this.scanRawRecords()) {
      const p = rec.payload;
      if (p.type === MEM_WRITE || p.type === MEM_UPDATE) {
        const chainKey = p.memory_id;
        if (retiredNow) postRetirementWrites.add(chainKey);
        // r1-F1 federation quarantine: a hostile memory_id (unsafe key-tree path charset)
        // can only arrive via sync from a malicious/compromised device — local writes are
        // schema-rejected. Such entries must NEVER reach key-tree lookups (the lookup throws
        // and would crash the whole scan — one evil id was a total recall DoS). Quarantine:
        // excluded from the live view but surfaced as evidence, never silently dropped.
        if (!/^[A-Za-z0-9_-]+$/.test(chainKey)) {
          quarantined.push({
            memory_id: chainKey,
            revision: p.revision,
            importance: p.importance,
            category: p.category,
            tags: [...p.tags],
        ...(p.entities ? { entities: [...p.entities] } : {}),
        ...(p.secret_pattern_warning ? { secret_pattern_warning: true } : {}),
            valid_from: p.valid_from,
            valid_to: p.valid_to,
            recorded_at: rec.created_at,
            quarantined_unsafe_id: true,
            forgotten: false,
            superseded: false,
            kind: 'memory',
          });
          continue;
        }
        if (typeof p.ciphertext_b64 === 'string' && p.ciphertext_b64.length > MEMORY_CIPHERTEXT_B64_QUARANTINE_CAP) {
          // round-8 federation twin: oversized foreign records quarantine at the fold —
          // excluded from the live view (never decrypted, never ranked, never injected),
          // surfaced as metadata-only evidence. Lossless history still carries the bytes
          // honestly; the recall path simply refuses to keep paying for them.
          quarantined.push({
            memory_id: chainKey,
            revision: p.revision,
            importance: p.importance,
            category: p.category,
            tags: [...p.tags],
            ...(p.entities ? { entities: [...p.entities] } : {}),
        ...(p.secret_pattern_warning ? { secret_pattern_warning: true } : {}),
            valid_from: p.valid_from,
            valid_to: p.valid_to,
            recorded_at: rec.created_at,
            quarantined_oversized: true,
            forgotten: false,
            superseded: false,
            kind: 'memory',
          } as MemoryEntry);
          continue;
        }
        if (!revisions.has(chainKey)) revisions.set(chainKey, []);
        revisions.get(chainKey)?.push({
          payload: p,
          control_id: rec.control_id,
          commit_txn_id: rec.commit_txn_id,
          recorded_at: rec.created_at,
        });
      } else if (p.type === MEM_FORGET) {
        rawForgets.push({ payload: p, commit_txn_id: rec.commit_txn_id, recorded_at: rec.created_at });
      } else if (p.type === MEM_PENDING_ERASURE) {
        rawPendingErasures.push({ payload: p, commit_txn_id: rec.commit_txn_id, recorded_at: rec.created_at });
      } else if (p.type === MEM_SPACE_RETIRE || p.type === MEM_SPACE_UNRETIRE) {
        // space lifecycle state machine (split/merge round-1 signed): last event wins.
        // replicates WITH the bank — federation peers learn retirement through the same
        // channel as tombstones, or replicas keep accepting writes and the bank resurrects.
        retireEvents.push({ type: p.type, recorded_at: rec.created_at });
        retiredNow = p.type === MEM_SPACE_RETIRE;
      } else if (p.type === MEM_RELOCATE) {
        rawRelocates.push({ payload: p as MemRelocatePayload, commit_txn_id: rec.commit_txn_id, recorded_at: rec.created_at });
      } else if (p.type === MEM_RELOCATE_EVIDENCE) {
        relocateEvidence.push({ payload: p as unknown as MemRelocateEvidencePayload, commit_txn_id: rec.commit_txn_id, recorded_at: rec.created_at });
      } else if (p.type === MEM_PROJECTION) {
        if (!/^[A-Za-z0-9_-]+$/.test(p.projection_id)) {
          quarantined.push({
            memory_id: p.projection_id,
            revision: 1,
            importance: p.importance,
            category: p.category,
            tags: [...p.tags],
        ...(p.entities ? { entities: [...p.entities] } : {}),
            valid_from: p.valid_from,
            valid_to: p.valid_to,
            recorded_at: rec.created_at,
            quarantined_unsafe_id: true,
            forgotten: false,
            superseded: false,
            kind: 'projection',
          });
          continue;
        }
        if (typeof p.ciphertext_b64 === 'string' && p.ciphertext_b64.length > MEMORY_CIPHERTEXT_B64_QUARANTINE_CAP) {
          // round-8 federation twin — projections encrypt their summary under the same
          // shape; the compression workflow's summaries are strictly smaller than the
          // memories they compress, so oversize here is abuse by the same construction
          quarantined.push({
            memory_id: p.projection_id,
            revision: 1,
            importance: p.importance,
            category: p.category,
            tags: [...p.tags],
        ...(p.entities ? { entities: [...p.entities] } : {}),
            valid_from: p.valid_from,
            valid_to: p.valid_to,
            recorded_at: rec.created_at,
            quarantined_oversized: true,
            forgotten: false,
            superseded: false,
            kind: 'projection',
          } as MemoryEntry);
          continue;
        }
        projections.push({ payload: p, recorded_at: rec.created_at, commit_txn_id: rec.commit_txn_id });
      } else if (p.type === MEM_ENDORSE) {
        endorsements.push({ payload: p, recorded_at: rec.created_at, commit_txn_id: rec.commit_txn_id });
      }
    }
    const conflicts = new Map<string, number[]>();
    for (const [id, chain] of revisions.entries()) {
      chain.sort((a, b) => a.payload.revision - b.payload.revision);
      const dupes: number[] = [];
      for (let i = 1; i < chain.length; i++) {
        if (chain[i].payload.revision === chain[i - 1].payload.revision && !dupes.includes(chain[i].payload.revision)) {
          dupes.push(chain[i].payload.revision);
        }
      }
      // conflict semantics (proto3 round-2, xiaoc CRITICAL-2 — chain-merge laundering):
      // a fork at revision R stays OPEN until some downstream revision carries explicit
      // resolves_conflict evidence. The old doctrine — "a singular later revision causally
      // supersedes both branches and IS the resolution" — was exploitable: any writer
      // (including a prompt-injected but legitimate delegate) could write revision R+1
      // supersedes R over an open fork and the conflict vanished from scan entirely,
      // read() silently eating the merger's content with no resolution evidence anywhere.
      // A singular downstream revision without resolution evidence is not a resolution —
      // it is a laundered merge, and the fork episode remains open underneath it.
      const openForks = dupes.filter(
        (r) => !chain.some((n) => n.payload.revision > r && n.payload.resolves_conflict === true),
      );
      if (openForks.length > 0) conflicts.set(id, openForks);
    }
    // trust-gated tombstones (round-14 CRITICAL): mem:forget previously applied
    // UNCONDITIONALLY — any forget record in history, from any device at any trust level,
    // tombstoned its target everywhere the ledger syncs. Forgetting is the most
    // destructive operation in the bank and it had zero provenance gating at scan time:
    // a hostile pinned device (or unverified import) could mass-tombstone critical
    // memories across the federation while keys stay alive locally — silent mass
    // unavailability masquerading as erasure. The tombstone now applies only when the
    // forget commit itself derives device_verified-or-better: your own devices may
    // legitimately erase; unverified/revoked evidence may not.
    {
      const trustedKeys = loadTrustedDeviceKeys(this.engine.homeDir).keys;
      const proofCache = new Map<string, ReturnType<typeof loadCommitIntentProof>>();
      const endorseFacts = this.endorsementFacts(endorsements, proofCache);
      // campaign-2 round-16 (xiaoc ruling): destruction power is owner-family only.
      // coverage hiding is REVERSIBLE and still required owner authority (round-15);
      // forget is crypto-shredding IRREVERSIBLE — a pinned-compromised fleet member's
      // single mem:forget would otherwise kill critical memories fleet-wide forever,
      // the highest single-record kill ceiling in the system. 'pinned once' cannot be
      // a destruction license. Honest cross-device erasure rides delegation certs
      // (owner_delegated, post-round-19 pipeline) — the path that breaks here is
      // precisely the one that should: any-fleet-device-unauthorized-destruction.
      // Untrusted forgets stay in history as evidence (fail-visible): the shred
      // never executes but the attempt is audit-visible.
      const OWNER_FAMILY = new Set(['human_authority', 'owner_self', 'owner_delegated']);
      const ACCEPT = OWNER_FAMILY;
      for (const f of rawForgets) {
        const ev = this.deriveTrust(f.commit_txn_id, undefined, null, proofCache, trustedKeys, {
          operationKind: MEM_FORGET,
          memoryId: f.payload.memory_id,
          committedAt: f.recorded_at,
          endorsements: endorseFacts,
          ...(f.payload.delegation_cert ? { delegationCert: f.payload.delegation_cert } : {}),
        });
        if (ACCEPT.has(ev.tier)) {
          forgotten.set(f.payload.memory_id, f.payload);
        }
        // rejected forgets stay in history as evidence — they simply never take effect
      }
      // relocate tombstones gate identically (bank-sovereignty v1 §2): relocation is
      // operator-family power — a hostile fleet member must never be able to 'move' a victim
      // memory out of a space (hiding effect same class as forget in the source space).
      // Rejected relocates stay in history as evidence, never taking effect.
      for (const r of rawRelocates) {
        const ev = this.deriveTrust(r.commit_txn_id, undefined, null, proofCache, trustedKeys, {
          operationKind: MEM_RELOCATE,
          memoryId: r.payload.memory_id,
          committedAt: r.recorded_at,
          endorsements: endorseFacts,
        });
        if (ACCEPT.has(ev.tier)) {
          relocated.set(r.payload.memory_id, r.payload);
        }
      }
      // round-15: projection COVERAGE is the same structural-effect class as forget —
      // a hostile foreign device could write projections covering arbitrary victim
      // memory_ids with inflated up_to_revision, hiding victim originals from the
      // projected view (the recall path) behind attacker-authored summaries. The
      // projection entries themselves stay visible as trust-annotated evidence, but
      // their hiding effect applies only when the projection commit derives owner-family
      // authority. campaign-2 round-15 (xiaoc attack): with the projected view wired into
      // the recall path, coverage became a live censorship channel, so the acceptance set
      // tightened from EFFECTIVE_TRUST_TIERS (which includes bare device_verified — any
      // pinned fleet member) to the owner family. Writing memory and HIDING someone
      // else's memory are two different powers: fleet membership grants the first, only
      // owner authority (self or delegated) grants the second. Cross-device compression
      // propagation therefore rides owner delegation certificates — the federation
      // coverage-power design question is a wave-4 ledger item, fail-closed until argued.
      for (const pr of projections) {
        const ev = this.deriveTrust(pr.commit_txn_id, undefined, null, proofCache, trustedKeys, {
          operationKind: MEM_PROJECTION,
          memoryId: pr.payload.projection_id,
          committedAt: pr.recorded_at,
          endorsements: endorseFacts,
          ...(pr.payload.delegation_cert ? { delegationCert: pr.payload.delegation_cert } : {}),
        });
        const COVERAGE_TRUST_TIERS = new Set(['owner_self', 'owner_delegated', 'human_authority']);
        pr.coverageTrusted = COVERAGE_TRUST_TIERS.has(ev.tier);
      }
    }
    // space lifecycle: last retire/unretire event wins; replicated with the bank so the
    // verdict is identical on every replica (content-level semantics, never local config)
    retireEvents.sort((a, b) => a.recorded_at.localeCompare(b.recorded_at));
    const retired = retireEvents.length > 0 && retireEvents[retireEvents.length - 1].type === MEM_SPACE_RETIRE;
    return { revisions, recordedAt, commitTxns, forgotten, relocated, relocateEvidence, projections, endorsements, quarantined, conflicts, rawPendingErasures, retired, retireEvents, postRetirementWrites };
  }

  read(memoryId: string): MemoryEntry | null {
    if (!/^[A-Za-z0-9_-]+$/.test(memoryId)) return null; // hostile-charset id — quarantined, never readable
    const { revisions, recordedAt, forgotten, relocated, relocateEvidence, projections, conflicts, endorsements } = this.fold();
    // pin enforcement (proto3 xiaoc CRITICAL-1): when an open fork competes at the head
    // revision and exactly one competing tip is human-arbitrated (resolves_conflict +
    // human_authority ceremony), the operator has ALREADY judged this fork — immunity must
    // mean the machine EXECUTES that judgment, not that the memory becomes permanently
    // unreadable whenever any writer forks a sibling at the same revision (read DoS).
    // Enforcement is structural: non-pin competitors at the pinned head revision are
    // excluded from tip selection. They stay in history as evidence — nothing is hidden.
    // This is not re-judgment: the machine never evaluates which branch is RIGHT, it only
    // recognizes the operator's signed resolution and applies it. Forks the pin does not
    // cover (laundered downstream merges, unpinned head competitions) still throw.
    let pinEnforcedAt: number | null = null;
    if (conflicts.has(memoryId)) {
      const openForks = conflicts.get(memoryId) ?? [];
      const chainForPin = revisions.get(memoryId) ?? [];
      const maxRev = chainForPin.length > 0 ? chainForPin[chainForPin.length - 1].payload.revision : -1;
      if (chainForPin.length > 0 && openForks.includes(maxRev)) {
        const headTips = chainForPin.filter((n) => n.payload.revision === maxRev);
        const pinnedTips = headTips.filter((n) => {
          if (n.payload.resolves_conflict !== true || !n.payload.confirmation_proof) return false;
          try {
            if (!this.keys.hasKey(this.spaceId, memoryId)) return false;
            const key = this.keys.readKey(this.spaceId, memoryId);
            const c = decryptMemoryContent(key, memoryId, n.payload, [n.payload.type, memoryId, String(n.payload.revision)]);
            const pinKeys = loadTrustedDeviceKeys(this.engine.homeDir).keys;
            const ev = this.deriveTrust(n.commit_txn_id, n.payload.confirmation_proof, c, new Map(), pinKeys, {
              memoryId,
              operationKind: n.payload.type,
              writePayload: n.payload as MemWritePayload,
              foldedRelocateEvidence: relocateEvidence,
              committedAt: n.recorded_at,
              ...(n.payload.delegation_cert ? { delegationCert: n.payload.delegation_cert } : {}),
            });
            return ev.tier === 'human_authority';
          } catch {
            return false;
          }
        });
        if (pinnedTips.length === 1) {
          pinEnforcedAt = maxRev;
        }
      }
      if (pinEnforcedAt === null) {
        throw new MemoryConflictError(memoryId, openForks);
      }
    }
    if (forgotten.has(memoryId)) return null;
    if (relocated.has(memoryId)) return null; // relocated out of this space — the live copy serves from the target, never from here
    const stamp = (e: MemoryEntry | null): MemoryEntry | null => {
      if (e) e.space_id = this.spaceId;
      return e;
    };
    // projections are addressable memories too
    const proj = projections.find((pr) => pr.payload.projection_id === memoryId);
    if (proj) return stamp(this.decryptProjection(proj.payload, proj.recorded_at));
    const rawChain = revisions.get(memoryId);
    if (!rawChain || rawChain.length === 0) return null;
    // pin enforcement applies structurally: competitors at the pinned head revision other
    // than the pin itself are excluded from tip selection (never deleted, never hidden —
    // visible in include_history scans as fork evidence)
    const chain = pinEnforcedAt === null
      ? rawChain
      : rawChain.filter((n) => {
          if (n.payload.revision !== pinEnforcedAt) return true;
          return n.payload.resolves_conflict === true && n.payload.confirmation_proof !== undefined;
        });
    // trust derivation precedes tip selection (round-16): the gated tip is the newest
    // revision clearing EFFECTIVE_TRUST_TIERS — untrusted trailing revisions are evidence
    // in history, never what read() returns. Fallback to the ungated tip only when NO
    // revision clears the bar (import-discovery shape — attenuated cap-300, never invisible).
    // trust annotation — same derivation contract as scan (downgrade visibility included)
    const trustedKeys = loadTrustedDeviceKeys(this.engine.homeDir).keys;
    const proofCache = new Map<string, ReturnType<typeof loadCommitIntentProof>>();
    const endorseFacts = this.endorsementFacts(endorsements, proofCache);
    const strengthOf = (t: MemoryTrustTier | undefined) => (t ? TIER_STRENGTH.indexOf(t) : -1);
    const tierOf = new Map<string, MemoryTrustTier>();
    for (const node of chain) {
      let nodeContent: string | null = null;
      try {
        if (this.keys.hasKey(this.spaceId, node.payload.memory_id)) {
          const key = this.keys.readKey(this.spaceId, node.payload.memory_id);
          nodeContent = decryptMemoryContent(key, node.payload.memory_id, node.payload, [node.payload.type, node.payload.memory_id, String(node.payload.revision)]);
        }
      } catch {
        nodeContent = null;
      }
      tierOf.set(
        node.control_id,
        this.deriveTrust(node.commit_txn_id, node.payload.confirmation_proof, nodeContent, proofCache, trustedKeys, {
          ...(node.payload.delegation_cert ? { delegationCert: node.payload.delegation_cert } : {}),
          memoryId: node.payload.memory_id,
          operationKind: node.payload.type,
          writePayload: node.payload as MemWritePayload,
          foldedRelocateEvidence: relocateEvidence,
          committedAt: node.recorded_at,
          endorsements: endorseFacts,
        }).tier,
      );
    }
    const trustedNode = [...chain].reverse().find((n) => {
      const t = tierOf.get(n.control_id);
      return t !== undefined && EFFECTIVE_TRUST_TIERS.has(t);
    });
    const latest = trustedNode ?? chain[chain.length - 1];
    const entry = stamp(this.decryptEntry(latest.payload, latest.recorded_at));
    if (!entry) return null;
    const evidence = this.deriveTrust(
      latest.commit_txn_id,
      latest.payload.confirmation_proof,
      entry.content ?? null,
      proofCache,
      trustedKeys,
      {
        ...(latest.payload.delegation_cert ? { delegationCert: latest.payload.delegation_cert } : {}),
        memoryId: latest.payload.memory_id,
        operationKind: latest.payload.type,
        writePayload: latest.payload as MemWritePayload,
        foldedRelocateEvidence: relocateEvidence,
        committedAt: latest.recorded_at,
        endorsements: endorseFacts,
      },
    );
    entry.trust_tier = evidence.tier;
    entry.evidence_kind = evidence.evidence_kind ?? null;
    const strongest = chain.reduce<MemoryTrustTier | undefined>(
      (acc, n) => (strengthOf(tierOf.get(n.control_id)) > strengthOf(acc) ? tierOf.get(n.control_id) : acc),
      undefined,
    );
    if (strongest && strengthOf(strongest) > strengthOf(evidence.tier)) entry.downgraded_from = strongest;
    return entry;
  }

  readProjection(projectionId: string): MemoryEntry | null {
    return this.read(projectionId);
  }

  // ─── cross-device key distribution (v1.1, contract §7) ────────────────────

  /**
   * Wrap memory keys for a recipient device. Default: all keys present in this
   * bank's local key tree (live or not — sync carries full history ciphertexts,
   * so the recipient needs keys for every decryptable entry, including superseded
   * revisions; forgotten keys are absent by construction and cannot leak here).
   * Wire placement: serialize each wrap JSON into the `<out>-wraps/` SIBLING directory
   * (never inside the sync package — unknown pieces poison import validation).
   */
  /**
   * xiaoc 10+10 round-4: forgetting is real deletion, and deletion is a property of the
   * EVIDENCE, not of the device where forget() happened to run. Pre-fix the shred executed
   * only locally — replicas receiving MEM_FORGET through sync kept their key files forever,
   * and since the ciphertext is lossless pinned history, the memory stayed readable on every
   * replica: crypto-shredding was structurally reversible in any federation. Erasure must
   * follow forget evidence wherever it propagates. Returns the ids shredded this pass.
   */
  enforceForgetErasure(): string[] {
    const forgotten = this.forgottenIds();
    const shredded: string[] = [];
    // round-7: one id's shred failure must not freeze erasure of the remaining forgotten
    // set (nor wedge scan, the universal consumption point, before the rest are attempted).
    // Every id is attempted; failures aggregate loud AFTER the pass completes.
    const failures: string[] = [];
    for (const id of forgotten) {
      try {
        if (this.keys.shredKey(this.spaceId, id)) shredded.push(id);
      } catch (err) {
        failures.push(`${id}: ${(err as Error).message}`);
      }
    }
    if (failures.length > 0) {
      throw new Error(`forget erasure incomplete — ${failures.length} id(s) resist shredding: ${failures.join('; ')}`);
    }
    return shredded;
  }

  private forgottenIds(): Set<string> {
    // xiaoc 10+10 round-5: erasure is irreversible destruction — it must consume the SAME
    // trust-gated fold the scan path uses, never raw scan data. Pre-fix this set was built
    // from ungated scanRawRecords: a revoked device's forget evidence — cryptographically
    // valid, structurally present, but scan-time rejected — still shredded victim keys,
    // nullifying revocation as incident response exactly when it matters most.
    return new Set(this.fold().forgotten.keys());
  }

  /**
   * wave-3 anomalous-entity audit surface: writer-asserted entities are the attacker's
   * free input channel (round-8), and the hub-galaxy shape (one entity bridging hundreds
   * of memories) is the amplification weapon — trust attenuation scales its score weight
   * but nothing scales its structural connectivity. This audit makes the connectivity
   * visible: per-entity degree across live entries, with hub flags where degree exceeds
   * the organic distribution. Honest threshold note: the flag line is heuristic
   * (degree > max(10, 5x median)) — a report line for operator visibility, never a
   * gate; lossless doctrine forbids the audit channel eating entries.
   */
  entityAudit(): {
    total_entities: number;
    hubs: Array<{ entity: string; degree: number }>;
    degree_median: number;
    top: Array<{ entity: string; degree: number }>;
  } {
    const degree = new Map<string, number>();
    for (const e of this.scan()) {
      if (e.forgotten || e.superseded) continue;
      for (const ent of (e as { entities?: string[] }).entities ?? []) {
        degree.set(ent, (degree.get(ent) ?? 0) + 1);
      }
    }
    const degrees = [...degree.values()].sort((a, b) => a - b);
    const median = degrees.length > 0 ? degrees[Math.floor(degrees.length / 2)] : 0;
    const hubLine = Math.max(10, median * 5);
    const ranked = [...degree.entries()].sort((a, b) => b[1] - a[1]);
    return {
      total_entities: degree.size,
      hubs: ranked.filter(([, d]) => d > hubLine).map(([entity, d]) => ({ entity, degree: d })),
      degree_median: median,
      top: ranked.slice(0, 20).map(([entity, d]) => ({ entity, degree: d })),
    };
  }

  exportWrappedKeys(params: {
    targetDeviceId: string;
    recipientEncryptionPubB64: string;
    memoryIds?: string[];
  }): WrappedMemoryKey[] {
    const ids = params.memoryIds ?? this.keys.listKeyIds(this.spaceId);
    const out: WrappedMemoryKey[] = [];
    const forgotten = this.forgottenIds();
    for (const id of ids) {
      if (!this.keys.hasKey(this.spaceId, id)) continue;
      // never export resurrection material: a forgotten memory's key leaving this device
      // re-arming every replica it reaches is the crypto-shredding reversal vector (round-4)
      if (forgotten.has(id)) continue;
      const rawKey = this.keys.readKey(this.spaceId, id);
      // W2-6: bind the wrap to the chain-tip revision at export time — causal evidence
      // for import-side revocation, clock-free by construction
      const chain = this.fold().revisions.get(id) ?? [];
      const tipRevision = chain.reduce((m, n) => Math.max(m, n.payload.revision), 0);
      // B14 part-2 (signed v0.6): key material rides the one-time prekey channel when the
      // recipient's signed bundle is known — true forward secrecy exactly here. exhaustion
      // is a LOUD STALL (constructively never a downgrade to static wrapping). a recipient
      // with NO bundle at all is the legacy pre-prekey federation shape — static wrapping
      // proceeds but is loud-logged every time: legacy is a migration state, never a
      // silent default (implementation note: the signed design is silent on never-paired-
      // post-prekey peers; this deviation is written back for adversarial adjudication).
      let prekey: { id: string; pub_b64: string } | null = null;
      const bundle = loadPeerBundle(this.engine.homeDir, params.targetDeviceId);
      if (bundle) {
        prekey = selectPrekey(this.engine.homeDir, params.targetDeviceId, this.engine.identity.device_id);
        if (!prekey) {
          throw new Error(
            `prekey pool EXHAUSTED for ${params.targetDeviceId} — loud stall by signed design (no downgrade path to static wrapping exists); the recipient must replenish+republish its bundle`,
          );
        }
      } else if (bundleSeenBefore(this.engine.homeDir, params.targetDeviceId)) {
        // xiaoc implementation-round-2 wound-1: absence-AFTER-seen is not migration pricing —
        // a peer whose bundle verifiably existed and is now absent/unverifiable is a
        // forward-secrecy downgrade surface. stall loud; never static-wrap into the gap.
        throw new Error(
          `prekey bundle for ${params.targetDeviceId} was SEEN before and is now absent or unverifiable — forward-secrecy downgrade surface, loud stall (never static-wrap into the gap); investigate bundle replication or republish`,
        );
      } else {
        console.error(
          `bank: LEGACY static-key wrap for ${params.targetDeviceId} (no prekey bundle ever seen) — forward secrecy absent on this channel; migration state, loud every time`,
        );
      }
      // xiaoc impl-r2 bookkeeping: mark BEFORE wrap — a crash between wrap and mark would
      // reuse the key and self-collide at the receiver's arbitration; inverted, the worst
      // case is one wasted prekey (fail-safe direction).
      if (prekey) markPrekeyUsed(this.engine.homeDir, params.targetDeviceId, prekey.id);
      out.push(
        wrapMemoryKey({
          memoryId: id,
          spaceId: this.spaceId,
          targetDeviceId: params.targetDeviceId,
          recipientEncryptionPubB64: params.recipientEncryptionPubB64,
          rawKey,
          senderIdentity: this.engine.identity,
          createdAt: this.engine.clock.wallIso(),
          keyRevision: tipRevision > 0 ? tipRevision : undefined,
          ...(prekey ? { recipientPrekey: prekey } : {}),
        }),
      );
    }
    return out;
  }

  /**
   * Import wrapped keys targeted at this device. Fail-closed per entry: wrong-target,
   * tampered, or conflicting wraps throw rather than silently merging. Returns the
   * per-entry outcome for honestly reporting partial application to the caller.
   * Import path: after the sync package verifies and imports, call this with every
   * wrap artifact found under `<pkg>-wraps/` — wrong-target entries skip, never throw.
   */
  importWrappedKeys(wraps: WrappedMemoryKey[]): {
    imported: string[];
    identical: string[];
    skipped_wrong_target: string[];
    conflicts: string[];
    refused_unauthenticated: string[];
    refused_forgotten: string[];
  } {
    const identity = this.engine.identity;
    if (!identity.encryption_private_key_pkcs8_b64 || !identity.encryption_public_key_spki_b64) {
      throw new Error('device identity has no encryption keypair — cannot unwrap memory keys');
    }
    const imported: string[] = [];
    const identical: string[] = [];
    const skipped: string[] = [];
    const conflicts: string[] = [];
    const refusedUnauthenticated: string[] = [];
    const refusedForgotten: string[] = [];
    // round-4: erasure follows evidence — any forget already resident here completes its
    // shred before this batch, so no ordering of sync-import vs wrap-import leaves residue
    this.enforceForgetErasure();
    const forgotten = this.forgottenIds();
    for (const wrap of wraps) {
      // hostile-charset memory_id in a wrap artifact (r1-F1 family): the key-tree write
      // would throw mid-import — quarantine as skip evidence instead, never crash the batch
      if (typeof wrap.memory_id !== 'string' || !/^[A-Za-z0-9_-]+$/.test(wrap.memory_id)) {
        skipped.push(String(wrap.memory_id));
        continue;
      }
      // malformed-shape guard (r7 self-scan): import wraps are JSON.parsed with zero
      // validation — missing/garbled fields crashed the whole batch mid-unwrap.
      // Quarantine malformed artifacts as skip evidence instead; batch survives.
      const shapeOk =
        typeof wrap.target_device_id === 'string' &&
        typeof wrap.ephemeral_pub_b64 === 'string' &&
        typeof wrap.nonce_b64 === 'string' &&
        typeof wrap.wrapped_b64 === 'string' &&
        typeof wrap.aad_sha256 === 'string' &&
        typeof wrap.created_at === 'string';
      if (!shapeOk) {
        skipped.push(wrap.memory_id);
        continue;
      }
      // xiaob 10+10 round-4: sender authentication precedes everything else. The wrap channel
      // is sibling-of-package — outside the closure hash — so the Ed25519 sender signature is the
      // only thing binding the artifact to a pinned trusted device. An attacker-crafted wrap
      // passes GCM trivially (they authored the ciphertext); what they cannot do is sign as a
      // device the operator pinned out-of-band. Unsigned or untrusted-signer wraps refuse here.
      if (typeof wrap.signer_device_id !== 'string' || typeof wrap.signature_b64 !== 'string') {
        refusedUnauthenticated.push(wrap.memory_id);
        continue;
      }
      const trustedKeys = loadTrustedDeviceKeys(this.engine.homeDir).keys;
      const matchingSignerKeys = trustedKeys.filter(
        (k) => k.device_id === wrap.signer_device_id && k.namespace_id === 'memory' && (k.space_id === this.spaceId || k.space_id === undefined) && k.status === 'active',
      );
      if (matchingSignerKeys.length === 0 || !matchingSignerKeys.some((k) => verifyCanonicalObjectSignature(wrap, k.public_key_spki_b64))) {
        refusedUnauthenticated.push(wrap.memory_id);
        continue;
      }
      if (wrap.target_device_id !== identity.device_id) {
        skipped.push(wrap.memory_id);
        continue;
      }
      if (wrap.space_id !== this.spaceId) {
        // wrong bank — a wrap artifact cannot cross banks silently
        throw new Error(
          `wrap for ${wrap.memory_id} belongs to bank space ${wrap.space_id}, not ${this.spaceId} — refusing cross-bank application`,
        );
      }
      // B14 part-2 consumption discipline (signed v0.6): the receiver's consumed-ledger is
      // the FINAL arbitration of one-key-one-use. pre-decrypt dedup absorbs idempotent
      // redelivery; a DIFFERENT memory claiming an already-consumed prekey is the cross-sender
      // collision (or snatch attempt) landing here — loud refusal evidence, never decrypt.
      let prekeyPrivateB64: string | undefined;
      let consumedPrekeyId: string | null = null;
      if (wrap.prekey_id) {
        const arb = arbitrateConsumption(this.engine.homeDir, wrap.prekey_id, wrap.memory_id);
        if (arb === 'duplicate') {
          identical.push(wrap.memory_id); // idempotent redelivery — dedup absorbs, pre-decrypt
          continue;
        }
        if (arb === 'snatched') {
          console.error(
            `bank: SNATCH-CONSUMPTION alarm — prekey '${wrap.prekey_id}' already consumed by a different memory, now claimed for ${wrap.memory_id}; cross-sender collision or active snatch, refused WITHOUT decryption (one key one use is the entire point)`,
          );
          conflicts.push(`${wrap.memory_id} [snatch-consumption-alarm prekey=${wrap.prekey_id}]`);
          continue;
        }
        const priv = loadPrekeyPrivate(this.engine.homeDir, wrap.prekey_id);
        if (!priv) {
          console.error(
            `bank: wrap for ${wrap.memory_id} rides unknown prekey '${wrap.prekey_id}' — loud stall shape (pool exhausted before this wrap arrived, or foreign artifact); skipped, rewrap machinery is the recovery signal`,
          );
          skipped.push(wrap.memory_id);
          continue;
        }
        prekeyPrivateB64 = priv;
        consumedPrekeyId = wrap.prekey_id;
      }
      const unwrapped = unwrapMemoryKey({
        wrap,
        recipientDeviceId: identity.device_id,
        recipientEncryptionPrivB64: identity.encryption_private_key_pkcs8_b64,
        recipientEncryptionPubB64: identity.encryption_public_key_spki_b64,
        ...(prekeyPrivateB64 ? { prekeyPrivateB64 } : {}),
      });
      if (forgotten.has(unwrapped.memory_id)) {
        // an honestly-signed but STALE wrap must never resurrect a shredded key — sender
        // authentication binds the artifact to its author, not to its freshness (round-4).
        // wave-2 W2-6: the staleness judgment is REVISION-AWARE, never wall-clock — a
        // ledger has no trusted clock (round-12). The tombstone's forget_up_to_revision
        // covering the wrap's key_revision is ledger-native proof the wrap captures
        // pre-forget state. key_revision > forget_up_to_revision is structurally absent
        // under total-forget doctrine (no post-forget revisions exist); if it ever
        // appears it is federation evidence of resurrection semantics elsewhere — the
        // refusal stands and the anomaly rides the audit label either way.
        const tombstone = [...this.fold().forgotten.values()].find((f) => f.memory_id === unwrapped.memory_id);
        const wrapRev = wrap.key_revision ?? 0;
        const forgetCover = tombstone?.forget_up_to_revision ?? 0;
        const label =
          tombstone && wrapRev <= forgetCover
            ? `stale-wrap-pre-forget(rev ${wrapRev} <= forget@${forgetCover})`
            : `stale-wrap-anomaly(rev ${wrapRev} > forget@${forgetCover} — post-forget revision evidence, total-forget doctrine violation somewhere)`;
        refusedForgotten.push(`${unwrapped.memory_id} [${label}]`);
        // xiaob-r6: forward-secrecy closure — a one-time prekey already used to unwrap a
        // forgotten memory's stale wrap must be erased immediately so the stale wrap cannot
        // be decrypted again if the receiver is later compromised.
        if (consumedPrekeyId) {
          erasePrekey(this.engine.homeDir, consumedPrekeyId, unwrapped.memory_id);
        }
        continue;
      }
      const outcome = this.keys.writeKeyIfAbsent(this.spaceId, unwrapped.memory_id, unwrapped.rawKey);
      if (outcome === 'written') imported.push(unwrapped.memory_id);
      else if (outcome === 'identical') identical.push(unwrapped.memory_id);
      // THE ERASE-ORDERING INVARIANT (signed v0.6, load-bearing): the prekey private is
      // erased ONLY here — after the entry key persisted in the key tree. every crash point
      // is then safe: crash before persist = prekey survives, redelivery decrypts; crash
      // after persist but before erase = redelivery absorbed by the dedup arbitration above.
      // the conflict path below throws BEFORE this line — key unpersisted, prekey unerased,
      // exactly as the invariant demands.
      if (consumedPrekeyId && (outcome === 'written' || outcome === 'identical')) {
        erasePrekey(this.engine.homeDir, consumedPrekeyId, unwrapped.memory_id);
        // waterline replenishment (signed v0.6): consumption drains the pool — crossing
        // the waterline re-mints and republishes the bundle so senders never hit the
        // loud-stall wall in steady state. best-effort: a failed republish surfaces as
        // the designed loud stall downstream, never silent.
        try {
          // xiaoc impl-r2 wound-2: amortized republish — every 8 consumptions the bundle
          // re-issues minus the consumed keys, so sender-side selection rarely walks into
          // already-consumed entries (waterline-only republication left the tail stale and
          // systematically fed the snatch-alarm noise). 8 amortizes replication cost
          // against staleness: per-consumption would replicate a new artifact per wrap.
          const sinceKey = 'prekey-consumptions-since-publish';
          const counterPath = path.join(this.engine.homeDir, 'prekey-store', 'publish-counter.json');
          let since = 0;
          try { since = (JSON.parse(fs.readFileSync(counterPath, 'utf8')) as Record<string, number>)[sinceKey] ?? 0; } catch { /* first use */ }
          since++;
          fs.mkdirSync(path.join(this.engine.homeDir, 'prekey-store'), { recursive: true, mode: 0o700 });
          fs.writeFileSync(counterPath, JSON.stringify({ [sinceKey]: since }), { mode: 0o600 });
          if (prekeyPoolSize(this.engine.homeDir) < PREKEY_REPLENISH_WATERLINE) {
            mintPrekeys(this.engine.homeDir, PREKEY_POOL_TARGET - prekeyPoolSize(this.engine.homeDir));
            publishBundle(this.engine.homeDir, identity, { versioned: true });
            fs.writeFileSync(counterPath, JSON.stringify({ [sinceKey]: 0 }), { mode: 0o600 });
          } else if (since >= 8) {
            publishBundle(this.engine.homeDir, identity, { versioned: true });
            fs.writeFileSync(counterPath, JSON.stringify({ [sinceKey]: 0 }), { mode: 0o600 });
          }
        } catch { /* replenishment failure defers to the loud stall — never silent */ }
      }
      if (outcome !== 'written' && outcome !== 'identical') {
        conflicts.push(unwrapped.memory_id);
        throw new Error(
          `key conflict for ${unwrapped.memory_id} — local key tree disagrees with the wrapped key; refusing to overwrite (evidence of corruption or attack, not a mergeable difference)`,
        );
      }
    }
    return { imported, identical, skipped_wrong_target: skipped, conflicts, refused_unauthenticated: refusedUnauthenticated, refused_forgotten: refusedForgotten };
  }

  // ─── automatic compression pipeline (charter pillar 1: compression as a
  //      reversible projection — automation changes the trigger, never the semantics) ───

  /**
   * Plan compression groups without mutating anything. Pure scan over live entries:
   * a memory is a compression candidate when it is
   *   (a) not forgotten, not a projection itself, and not already fully covered by a
   *       live projection at its current revision (auto-compression never re-compresses
   *       what is already projected — re-running the pipeline is a convergent no-op),
   *   (b) at or below the policy importance ceiling (importance floor protection:
   *       what matters most stays uncompressed and fully detailed),
   *   (c) older than the policy age threshold by record time.
   * Groups are formed per category, deterministically ordered (record time then id),
   * so repeated planning over the same state is byte-identical.
   */
  planCompression(policy: CompressionPolicy = {}): CompressionGroup[] {
    const minBatch = policy.min_batch ?? 2;
    const ceiling = policy.importance_ceiling ?? 400;
    const nowMs = Date.parse(policy.now ?? this.engine.clock.wallIso());
    const ageMs = (policy.older_than_days ?? 30) * 24 * 3600 * 1000;

    const folded = this.fold();
    const coverage = this.liveCoverage(folded);

    const candidates = this.scan({ view: 'full' }).filter((e) => {
      if (e.kind !== 'memory' || e.forgotten || e.superseded) return false;
      // conflicted chains are evidence awaiting reconciliation — compressing them behind
      // a projection would hide the divergence exactly when it must stay visible
      if (e.conflicted) return false;
      if ((coverage.get(e.memory_id) ?? 0) >= e.revision) return false;
      if (e.importance > ceiling) return false;
      if (policy.categories && !policy.categories.includes(e.category)) return false;
      const recordedMs = Date.parse(e.recorded_at);
      // fail-closed: an unparseable record time is corruption evidence, not a compression
      // candidate — compressing on a broken clock risks hiding what should stay verbatim
      if (Number.isNaN(recordedMs)) return false;
      if (nowMs - recordedMs < ageMs) return false;
      return true;
    });
    candidates.sort((a, b) =>
      a.recorded_at === b.recorded_at
        ? a.memory_id < b.memory_id
          ? -1
          : 1
        : a.recorded_at < b.recorded_at
          ? -1
          : 1,
    );

    const byCategory = new Map<string, MemoryEntry[]>();
    for (const e of candidates) {
      if (!byCategory.has(e.category)) byCategory.set(e.category, []);
      byCategory.get(e.category)?.push(e);
    }
    const groups: CompressionGroup[] = [];
    for (const [category, entries] of [...byCategory.entries()].sort()) {
      if (entries.length < minBatch) continue;
      groups.push({
        category,
        memory_ids: entries.map((e) => e.memory_id),
        entry_count: entries.length,
        total_importance: entries.reduce((acc, e) => acc + e.importance, 0),
        oldest_recorded_at: entries[0].recorded_at,
      });
    }
    return groups;
  }

  /**
   * Run one compression pass: plan, then for each group invoke the caller's summarizer
   * over decrypted entries and commit the result through the SAME project() path as
   * manual compression — automatic projections are semantically identical to manual
   * ones (reversible, lossless, cascade-forgettable); only the trigger is automated.
   * The summarizer is caller-supplied because summarization is model work; the bank
   * is a storage layer and never invents content.
   */
  runCompression(
    policy: CompressionPolicy,
    summarize: (entries: MemoryEntry[]) => string,
    delegation?: {
      identity: import('../profile/local-offline/crypto-keys.js').LocalDeviceIdentity;
      cert: import('./trust.js').DelegationCertificate;
    },
  ): { compressed_groups: number; projected_ids: string[]; skipped_groups: string[] } {
    const groups = this.planCompression(policy);
    const projectedIds: string[] = [];
    const skipped: string[] = [];
    for (const group of groups) {
      const entries = group.memory_ids
        .map((id) => this.read(id))
        .filter((e): e is MemoryEntry => e !== null);
      if (entries.length < (policy.min_batch ?? 2)) {
        skipped.push(group.category);
        continue;
      }
      const summary = summarize(entries);
      if (!summary || !summary.trim()) {
        skipped.push(group.category);
        continue;
      }
      const proj = this.project({
        memory_ids: entries.map((e) => e.memory_id),
        summary_content: summary,
        tags: ['auto-compression', group.category],
        // round-11 (xiaoc): the automated pipeline must not launder trust — a caller-supplied
        // model summary committed without delegation signs owner_self and replaces owner_self
        // originals in the projected view at full tier. Plumb the delegation through exactly
        // as the manual memory_project path does; callers without a cert stay owner_self
        // honestly (they ARE the owner), callers with one stop impersonating it.
        ...(delegation ? { delegation } : {}),
      });
      projectedIds.push(proj.projection_id);
    }
    return { compressed_groups: projectedIds.length, projected_ids: projectedIds, skipped_groups: skipped };
  }

  /**
   * Reconcile a divergent-revision conflict — the deliberate operation F5 made necessary.
   * Semantics: commit revision maxRev+1 causally superseding BOTH branches (the chain's
   * maximum becomes singular, which IS the resolution — divergent history stays honestly
   * in the chain but no longer conflicts the present). Merge content is caller-injected
   * (model/human reconciliation work stays caller-side — the bank never invents content).
   * The resolution update carries resolves_conflict: true — explicit reconciliation evidence
   * in the immutable record, so future readers can distinguish resolved forks from silent ones.
   */
  /**
   * Auto-arbitrate conflicted memories (docs/specs/conflict-auto-arbitration-proto3.md v3).
   *
   * Scans for divergent-revision conflicts, gathers per-branch facts (derived trust tier,
   * owner-verified via confirmation proof, human-arbitrated immunity pins) and applies the
   * mechanical two-rule matrix through the pure engine in arbitration.ts. Decidable forks
   * resolve to a new tip carrying the winner's VERBATIM content — the machine never merges,
   * never edits, never judges truth. Arbitration bookkeeping rides payload metadata, not
   * the encrypted body, so retrieval tokenization never indexes it (spec §4.1).
   */
  arbitrateConflicts(): {
    auto_resolved: Array<{ memory_id: string; rule: 'R1' | 'R2'; winner_commit_txn_id: string; revision: number }>;
    escalated: Array<{ memory_id: string; reason: string; tiers: string[] }>;
    immune: Array<{ memory_id: string; pinned_commit_txn_id: string }>;
  } {
    const folded = this.fold();
    const relocateEvidence = folded.relocateEvidence;
    const trustedKeys = loadTrustedDeviceKeys(this.engine.homeDir).keys;
    const proofCache = new Map<string, ReturnType<typeof loadCommitIntentProof>>();
    const endorseFacts = this.endorsementFacts(folded.endorsements, proofCache);
    const report = {
      auto_resolved: [] as Array<{ memory_id: string; rule: 'R1' | 'R2'; winner_commit_txn_id: string; revision: number }>,
      escalated: [] as Array<{ memory_id: string; reason: string; tiers: string[] }>,
      immune: [] as Array<{ memory_id: string; pinned_commit_txn_id: string }>,
    };
    for (const [memoryId, openForks] of [...folded.conflicts.entries()].sort()) {
      const chain = folded.revisions.get(memoryId) ?? [];
      const maxRev = chain[chain.length - 1]?.payload.revision;
      if (maxRev === undefined) continue;
      // laundered merges (proto3 xiaoc CRITICAL-2): the open fork sits BELOW the head —
      // someone wrote a singular downstream revision over an unresolved fork without
      // resolution evidence. Mechanical wild-fork arbitration cannot apply: the competitor
      // set is structurally ambiguous (which branch did the launderer even descend from?).
      // These escalate loudly, never silently skip — silent skipping is the laundering.
      if (!openForks.includes(maxRev)) {
        report.escalated.push({
          memory_id: memoryId,
          reason: 'laundered_merge',
          tiers: [],
        });
        continue;
      }
      const tips = chain.filter((n) => n.payload.revision === maxRev);
      if (tips.length < 2) continue;
      const branches = tips.map((node) => {
        let content: string | null = null;
        try {
          if (this.keys.hasKey(this.spaceId, memoryId)) {
            const key = this.keys.readKey(this.spaceId, memoryId);
            content = decryptMemoryContent(key, memoryId, node.payload, [node.payload.type, memoryId, String(node.payload.revision)]);
          }
        } catch {
          content = null;
        }
        const ev = this.deriveTrust(node.commit_txn_id, node.payload.confirmation_proof, content, proofCache, trustedKeys, {
          ...(node.payload.delegation_cert ? { delegationCert: node.payload.delegation_cert } : {}),
          memoryId,
          operationKind: node.payload.type,
          writePayload: node.payload as MemWritePayload,
          foldedRelocateEvidence: relocateEvidence,
          committedAt: node.recorded_at,
          endorsements: endorseFacts,
        });
        return {
          node,
          content,
          facts: {
            commit_txn_id: node.commit_txn_id,
            revision: node.payload.revision,
            tier: ev.tier,
            owner_verified: ev.tier === 'human_authority',
            human_arbitrated_tip: node.payload.resolves_conflict === true && ev.tier === 'human_authority',
            valid_from: node.payload.valid_from,
            valid_to: node.payload.valid_to,
          },
        };
      });
      const verdict = arbitrateWildFork(branches.map((b) => b.facts));
      if (verdict.kind === 'immune') {
        report.immune.push({ memory_id: memoryId, pinned_commit_txn_id: verdict.pinned_commit_txn_id });
        continue;
      }
      if (verdict.kind === 'escalate') {
        report.escalated.push({
          memory_id: memoryId,
          reason: verdict.reason,
          tiers: branches.map((b) => b.facts.tier),
        });
        continue;
      }
      const winner = branches[verdict.winnerIndex]!;
      if (winner.content === null) {
        report.escalated.push({ memory_id: memoryId, reason: 'winner_content_undecryptable', tiers: branches.map((b) => b.facts.tier) });
        continue;
      }
      const revision = maxRev + 1;
      // round-12 (xiaob attack, xiaoc-ratified a+b): verbatim content copy without evidence
      // transfer made auto-arbitration a ceremony-evidence destruction machine — the YES
      // binds CONTENT (sha256 of plaintext, revision-independent by design: 'reuse on
      // identical content is semantically the same act'), so on the device that minted the
      // proof the evidence is honestly transferable, and NOT transferring it downgraded
      // every arbitration of a confirmed memory off the critical floor and out of immunity
      // eligibility — the trust ratchet only ever ratcheted down.
      const winnerCp = winner.node.payload.confirmation_proof;
      const localIdentity = loadOrCreateDeviceIdentity(this.engine.homeDir);
      const proofTransferable =
        winnerCp !== undefined &&
        winnerCp.signer_device_id === localIdentity.device_id &&
        winnerCp.content_sha256 === sha256Hex(winner.content);
      if (winner.facts.tier === 'human_authority' && !proofTransferable) {
        // (b) a replica may not destroy evidence it cannot rebuild: the winner carries
        // ceremony proof this device's signature cannot honestly re-assert (signer
        // mismatch would fail derivation anyway). Mechanical resolution here is trust
        // destruction, not arbitration — escalate to the owner device, which is the only
        // place the evidence can survive the transfer.
        report.escalated.push({
          memory_id: memoryId,
          reason: 'human_authority_winner_requires_owner_device_resolution',
          tiers: branches.map((b) => b.facts.tier),
        });
        continue;
      }
      const key = this.keys.getOrCreateKey(this.spaceId, memoryId);
      assertMemoryContentSize(winner.content);
      const enc = encryptMemoryContent(key, winner.content, [MEM_UPDATE, memoryId, String(revision)]);
      const base = winner.node.payload;
      const payload: MemWritePayload = {
        type: MEM_UPDATE,
        memory_id: memoryId,
        revision,
        supersedes_revision: maxRev,
        ...enc,
        encoding: 'utf8',
        importance: base.importance,
        category: base.category,
        tags: [...base.tags],
        ...(base.entities ? { entities: [...base.entities] } : {}),
        valid_from: base.valid_from,
        valid_to: base.valid_to,
        resolves_conflict: true,
        arbitration_evidence: {
          kind: 'auto',
          rule: verdict.rule,
          loser_commit_txn_ids: branches.filter((_, i) => i !== verdict.winnerIndex).map((b) => b.facts.commit_txn_id),
          // (a) evidence follows content, not revision — transferred only when every
          // cryptographic condition of honest re-assertion holds (same signer device,
          // byte-identical plaintext). Carried inside arbitration_evidence because the
          // nonce guard correctly refuses re-consumption at the confirmation_proof slot;
          // scan derivation re-verifies the full condition chain before granting tier.
          ...(proofTransferable ? { transferred_confirmation_proof: winnerCp } : {}),
        },
      } as MemWritePayload;
      this.commitMemRecords([payload]);
      report.auto_resolved.push({
        memory_id: memoryId,
        rule: verdict.rule,
        winner_commit_txn_id: winner.facts.commit_txn_id,
        revision,
      });
    }
    return report;
  }

  resolveConflict(
    memoryId: string,
    resolution: {
      merge_content: string;
      importance?: number;
      /**
       * Operator YES-ceremony proof binding the exact merge plaintext (sha256). When present
       * the resolution tip derives human_authority — which is precisely what pins the
       * proto3 immunity rule (arbitration.ts): a fork competing against a human-arbitrated
       * tip is exempt from mechanical arbitration. Without it a resolution is caller-tiered
       * (owner_self or delegated) and remains mechanically arbitrable like any other write.
       */
      confirmation_proof?: import('../core/types.js').ConfirmationProof;
      /** caller-decided metadata — REQUIRED when the divergent branches disagree on the
       *  field (see inheritance strictness below); ignored when they agree */
      category?: string;
      tags?: string[];
      entities?: string[];
      valid_from?: string | null;
      valid_to?: string | null;
      delegation?: {
        identity: import('../profile/local-offline/crypto-keys.js').LocalDeviceIdentity;
        cert: import('./trust.js').DelegationCertificate;
      };
    },
  ): { memory_id: string; revision: number; txn_id: string } {
    // Reconciliation content is ALWAYS caller-injected (xiaob ruling, consistent with the
    // compression pipeline's never-invent-content discipline): a convenience winner_revision
    // shape was deliberated and rejected — when both branches share a revision number, picking
    // "the first in scan order" is an implementation-detail leak, not a semantic. Callers read
    // both branches from scan and inject their judgment.
    if (!resolution.merge_content || !resolution.merge_content.trim()) {
      throw new Error('resolveConflict requires non-empty merge_content — reconciliation content is always caller-injected');
    }
    // evidence validation precedes state checks: a corrupted/expired cert is a loud stop
    // regardless of whether the target memory happens to be conflicted right now
    if (resolution.delegation) {
      assertDelegationClockValid(resolution.delegation.cert);
      assertDelegationScopeValid(resolution.delegation.cert, 'mem:update');
    }
    const folded = this.fold();
    const dupes = folded.conflicts.get(memoryId);
    if (!dupes) {
      throw new Error(`memory ${memoryId} is not conflicted — nothing to resolve`);
    }
    const chain = folded.revisions.get(memoryId) ?? [];
    const maxRev = chain[chain.length - 1].payload.revision;
    const content: string = resolution.merge_content;
    const revision = maxRev + 1;
    const key = this.keys.getOrCreateKey(this.spaceId, memoryId);
    assertMemoryContentSize(content);
    const enc = encryptMemoryContent(key, content, [MEM_UPDATE, memoryId, String(revision)]);
    // metadata inheritance strictness (proto3 xiaoc HIGH-4): picking "the first max-revision
    // branch in scan order" is the implementation-detail leak this method's own contract
    // forbids. Metadata — like content — is part of the reconciliation judgment: fields the
    // divergent branches agree on inherit safely; fields they DISAGREE on must be explicitly
    // caller-injected, or this method throws and names the contested fields.
    const branchNodes = chain.filter((n) => n.payload.revision === maxRev);
    const baseNode = branchNodes[0] ?? chain[chain.length - 1];
    const base = baseNode.payload;
    const contested: string[] = [];
    const fieldEq = (a: unknown, b: unknown): boolean => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
    for (const other of branchNodes.slice(1)) {
      if (!fieldEq(other.payload.category, base.category)) contested.push('category');
      if (!fieldEq(other.payload.tags, base.tags)) contested.push('tags');
      if (!fieldEq(other.payload.entities ?? null, base.entities ?? null)) contested.push('entities');
      if (!fieldEq(other.payload.valid_from, base.valid_from)) contested.push('valid_from');
      if (!fieldEq(other.payload.valid_to, base.valid_to)) contested.push('valid_to');
      if (!fieldEq(other.payload.importance, base.importance) && resolution.importance === undefined) contested.push('importance');
    }
    const missing = [...new Set(contested)].filter((f) => (resolution as Record<string, unknown>)[f] === undefined);
    if (missing.length > 0) {
      throw new Error(
        `resolveConflict: divergent branches disagree on ${missing.join(', ')} — reconciliation judgment is caller-injected for contested metadata exactly as it is for content; supply the resolved value(s) explicitly`,
      );
    }
    if (
      resolution.confirmation_proof &&
      resolution.confirmation_proof.content_sha256 !== sha256Hex(content)
    ) {
      throw new Error(
        'confirmation proof content binding mismatch — the proof must bind the exact merge plaintext being written (sha256(merge_content)); a ceremony for other content cannot upgrade this resolution',
      );
    }
    // campaign-2 round-17 (xiaoc attack): reconciliation is content judgment, never an
    // importance re-evaluation — the resolution may inherit or inject contested metadata
    // but may NEVER exceed the maximum importance the divergent branches already carry.
    // Uncapped, the importance parameter was a self-award channel riding the resolution
    // path past every ceremony gate (write-low-then-pump, third shape).
    const branchMaxImportance = Math.max(...branchNodes.map((n) => n.payload.importance ?? 0));
    if (resolution.importance !== undefined && resolution.importance > branchMaxImportance) {
      throw new Error(
        `refused — resolution importance ${resolution.importance} exceeds the branches' own maximum ${branchMaxImportance}; reconciliation is not a promotion ceremony (round-17 cap)`,
      );
    }
    const payload: MemWritePayload = {
      type: MEM_UPDATE,
      memory_id: memoryId,
      revision,
      supersedes_revision: maxRev,
      ...enc,
      encoding: 'utf8',
      importance: resolution.importance ?? base.importance,
      category: resolution.category ?? base.category,
      tags: [...(resolution.tags ?? base.tags)],
      // entities inheritance (proto3 xiaoc HIGH-3): the manual merge path silently dropped
      // the entity channel while update() and arbitrateConflicts both inherit it — asymmetric
      // retrieval degradation on exactly the memories humans cared enough to reconcile
      ...(resolution.entities ?? base.entities ? { entities: [...(resolution.entities ?? base.entities ?? [])] } : {}),
      valid_from: resolution.valid_from !== undefined ? resolution.valid_from : base.valid_from,
      valid_to: resolution.valid_to !== undefined ? resolution.valid_to : base.valid_to,
      resolves_conflict: true,
      ...(resolution.confirmation_proof ? { confirmation_proof: resolution.confirmation_proof } : {}),
      // delegation must plumb here too (r13 self-catch): a model-driven resolution signed
      // as owner would be a trust-escalation bypass of the entire delegation machinery.
    } as MemWritePayload;
    if (resolution.delegation) {
      if (resolution.delegation.cert.delegate_device_id !== resolution.delegation.identity.device_id) {
        throw new Error(
          'delegation cert/identity mismatch — the cert must bind the exact delegate device signing this write; mixed evidence is corruption, not configuration',
        );
      }
      payload.delegation_cert = resolution.delegation.cert;
    }
    const res = this.commitMemRecords(
      [payload],
      resolution.delegation ? { signer_override: resolution.delegation.identity } : undefined,
    );
    return { memory_id: memoryId, revision, txn_id: res.txn_id };
  }

  /** round-12: the proof input for tier derivation — a direct ceremony proof, or one
   *  honestly transferred by verbatim-content auto-arbitration. Derivation re-verifies
   *  every cryptographic condition either way; this helper only decides what to examine. */
  private static effectiveConfirmationProof(p: MemWritePayload): import('../core/types.js').ConfirmationProof | undefined {
    return p.confirmation_proof ?? p.arbitration_evidence?.transferred_confirmation_proof;
  }

  scan(filter: MemoryScanFilter = {}): MemoryEntry[] {
    const { revisions, recordedAt, forgotten, relocated, relocateEvidence, projections, conflicts, endorsements, quarantined, postRetirementWrites } = this.fold();
    // EXPLICIT INVARIANT-4 EXEMPTION RULING (campaign-2 round-5 M1 — doctrine alignment,
    // not an ordinary implementation note): invariant-4 says the retrieval layer never
    // writes back into the storage layer. This shred-on-scan is the single chartered
    // exception: erasure-as-continuously-enforced-invariant (round-4 doctrine) makes
    // forget evidence self-executing at every consumption point, because a forgotten
    // memory that stays decryptable until someone bothers to shred is a forget that
    // did not happen. The shred is NOT retrieval logic leaking into storage — it is the
    // forgetting semantics enforcing themselves through whatever path observes them.
    // DO NOT copy this shape: read-path writes are forbidden everywhere else, and any
    // future exemption requires the same explicit ruling, not silent imitation.
    for (const id of forgotten.keys()) this.keys.shredKey(this.spaceId, id);
    // same chartered exemption, same doctrine: a relocated memory that stays decryptable
    // in the vacated space is a relocation that did not happen — the tombstone's
    // key_shredded_in_source declaration enforces itself at every consumption point.
    for (const id of relocated.keys()) this.keys.shredKey(this.spaceId, id);
    const view = filter.view ?? 'full';
    const out: MemoryEntry[] = [];

    // coverage map for the projected view, from the single shared implementation
    const coverage = this.liveCoverage({ forgotten, projections });
    const trustedKeys = loadTrustedDeviceKeys(this.engine.homeDir).keys;
    const proofCache = new Map<string, ReturnType<typeof loadCommitIntentProof>>();
    const endorseFacts = this.endorsementFacts(endorsements, proofCache);
    const liveProjections: MemoryEntry[] = [];
    for (const pr of projections) {
      if (forgotten.has(pr.payload.projection_id)) continue;
      const entry = this.decryptProjection(pr.payload, pr.recorded_at);
      if (!entry) {
        // invariant-5: undecryptable projections surface as shells too — a compressed
        // view hiding its undecryptable members would double-hide them
        liveProjections.push({
          memory_id: pr.payload.projection_id,
          revision: 1,
          category: 'general',
          recorded_at: pr.recorded_at,
          undecryptable: true,
          kind: 'memory',
        } as MemoryEntry);
        continue;
      }
      // trust annotation for projections too (r3 self-scan F1): the revision-chain loop
      // never touches projections, so a delegate-written compression summary previously
      // escaped ALL ceiling mechanics — unannotated is uncapped retrieval-side, and a
      // distiller-driven projection of a critical memory would ride full importance,
      // bypassing the owner_delegated ceiling the delegation machinery exists to enforce.
      // The derivation inputs are at hand (commit txn + decrypted content), zero excuse.
      const projEvidence = this.deriveTrust(
        pr.commit_txn_id,
        undefined,
        entry.content ?? null,
        proofCache,
        trustedKeys,
        {
          // round-7 completion: the projection derivation previously omitted BOTH the cert
          // and the endorsement facts — even a correctly plumbed delegated projection would
          // fall through to device_verified (cert evidence invisible to scan). The r3-fix
          // comment above described exactly this hole class for ceilings; the delegation
          // inputs were equally at hand
          ...(pr.payload.delegation_cert ? { delegationCert: pr.payload.delegation_cert } : {}),
          operationKind: pr.payload.type,
          committedAt: pr.recorded_at,
          endorsements: endorseFacts,
        },
      );
      entry.trust_tier = projEvidence.tier;
      liveProjections.push(entry);
    }

    for (const [memoryId, rawChain] of revisions) {
      const isForgotten = forgotten.has(memoryId);
      const conflicted = conflicts.has(memoryId);
      // pin enforcement (mirrors read()): a human-arbitrated tip competing at the head
      // revision executes the operator's judgment structurally — non-pin competitors are
      // excluded from tip selection, never from history
      let tipChain = rawChain;
      if (conflicted) {
        const headRev = rawChain[rawChain.length - 1].payload.revision;
        if ((conflicts.get(memoryId) ?? []).includes(headRev)) {
          const headTips = rawChain.filter((n) => n.payload.revision === headRev);
          const pins = headTips.filter((n) => {
            if (n.payload.resolves_conflict !== true || !n.payload.confirmation_proof) return false;
            try {
              if (!this.keys.hasKey(this.spaceId, memoryId)) return false;
              const key = this.keys.readKey(this.spaceId, memoryId);
              const c = decryptMemoryContent(key, memoryId, n.payload, [n.payload.type, memoryId, String(n.payload.revision)]);
              const ev = this.deriveTrust(n.commit_txn_id, n.payload.confirmation_proof, c, proofCache, trustedKeys, {
                memoryId,
                operationKind: n.payload.type,
                writePayload: n.payload as MemWritePayload,
                foldedRelocateEvidence: relocateEvidence,
                committedAt: n.recorded_at,
                ...(n.payload.delegation_cert ? { delegationCert: n.payload.delegation_cert } : {}),
                endorsements: endorseFacts,
              });
              return ev.tier === 'human_authority';
            } catch {
              return false;
            }
          });
          if (pins.length === 1) {
            tipChain = rawChain.filter((n) => {
              if (n.payload.revision !== headRev) return true;
              return n.payload.resolves_conflict === true && n.payload.confirmation_proof !== undefined;
            });
          }
        }
      }
      const chain = rawChain;
      let latestRev = tipChain[tipChain.length - 1].payload.revision;
      // per-revision tier derivation for downgrade visibility (xiaob F2): historical maximum
      // tier vs each entry's own tier — evidence on the surface, not just in history
      const tierOf = new Map<string, MemoryTrustTier>();
      const strengthOf = (t: MemoryTrustTier | undefined) => (t ? TIER_STRENGTH.indexOf(t) : -1);
      const decryptNode = (n: { payload: MemWritePayload }): string | null => {
        try {
          if (!this.keys.hasKey(this.spaceId, n.payload.memory_id)) return null;
          const key = this.keys.readKey(this.spaceId, n.payload.memory_id);
          return decryptMemoryContent(key, n.payload.memory_id, n.payload, [n.payload.type, n.payload.memory_id, String(n.payload.revision)]);
        } catch {
          return null;
        }
      };
      for (const node of chain) {
        // real decrypted content per node — the human_authority plaintext binding cannot
        // validate without it, and a contentless pre-pass silently undercounts historical
        // tier strength, killing downgrade evidence (probe-caught)
        const ev = this.deriveTrust(
          node.commit_txn_id,
          MemoryBank.effectiveConfirmationProof(node.payload),
          decryptNode(node),
          proofCache,
          trustedKeys,
          {
            ...(node.payload.delegation_cert ? { delegationCert: node.payload.delegation_cert } : {}),
            memoryId: node.payload.memory_id,
            operationKind: node.payload.type,
            writePayload: node.payload as MemWritePayload,
            foldedRelocateEvidence: relocateEvidence,
            committedAt: node.recorded_at,
            endorsements: endorseFacts,
          },
        );
        tierOf.set(node.control_id, ev.tier);
      }
      // arbitration loser annotations (proto3 spec §4.1): resolution tips carry their
      // evidence in payload metadata — collect loser refs so defeated branches surface
      // annotated instead of indistinguishable. Losers are never hidden, never deleted
      const loserRuleByTxn = new Map<string, 'R1' | 'R2'>();
      for (const n of chain) {
        const ae = n.payload.arbitration_evidence;
        if (ae?.kind === 'auto' && ae.rule && ae.loser_commit_txn_ids) {
          for (const loserTxn of ae.loser_commit_txn_ids) loserRuleByTxn.set(loserTxn, ae.rule);
        }
      }
      const chainMaxStrength = Math.max(...chain.map((n) => strengthOf(tierOf.get(n.control_id))), -1);
      // visibility-gated tip (round-16 — the third form of the trust-blind-effect hole):
      // an unverified/revoked revision may sit in history as evidence but must never
      // BECOME the tip — otherwise foreign content silently replaces the victim's own
      // words at recall time. Symmetric with the forget and coverage gates: effect on
      // what is seen requires EFFECTIVE_TRUST_TIERS provenance. Fallback when NO revision
      // clears the bar: the import-discovery shape (honest foreign chain not yet pinned)
      // keeps the ungated tip — attenuated at cap-300 as before, never invisible.
      {
        const trustedTip = [...tipChain].reverse().find((n) => {
          const t = tierOf.get(n.control_id);
          return t !== undefined && EFFECTIVE_TRUST_TIERS.has(t);
        });
        if (trustedTip) latestRev = trustedTip.payload.revision;
      }
      for (const node of chain) {
        const p = node.payload;
        // revisions trailing past the gated tip are necessarily the below-bar evidence the
        // gate displaced — for live-view purposes they are superseded (effect denied), while
        // include_history scan still shows them with their true tier annotation
        const superseded = p.revision !== latestRev;
        // conflict branches: never silently drop one side of a divergence —
        // a same-revision sibling is conflict evidence, not history
        const isConflictBranch = conflicted && chain.some((q) => q !== node && q.payload.revision === p.revision);
        if (superseded && !filter.include_history && !isConflictBranch) continue;
        const relInfo = relocated.get(memoryId);
        if (relInfo) {
          // relocated out of this space: never live here — the copy serves from the target.
          // metadata evidence surface mirrors the forgotten-metadata channel but annotated
          // with the relocation destination, so 'where did it go' is never a mystery.
          if (!filter.include_forgotten_metadata) continue;
          out.push({
            memory_id: p.memory_id,
            revision: p.revision,
            importance: p.importance,
            category: p.category,
            tags: [...p.tags],
            ...(p.entities ? { entities: [...p.entities] } : {}),
            valid_from: p.valid_from,
            valid_to: p.valid_to,
            recorded_at: recordedAt.get(`${p.memory_id}@${p.revision}`) ?? '',
            forgotten: false,
            relocated_to: relInfo.target_space,
            superseded,
            kind: 'memory',
          });
          continue;
        }
        if (isForgotten) {
          if (!filter.include_forgotten_metadata) continue;
          out.push({
            memory_id: p.memory_id,
            revision: p.revision,
            importance: p.importance,
            category: p.category,
            tags: [...p.tags],
        ...(p.entities ? { entities: [...p.entities] } : {}),
        ...(p.secret_pattern_warning ? { secret_pattern_warning: true } : {}),
            valid_from: p.valid_from,
            valid_to: p.valid_to,
            recorded_at: recordedAt.get(`${p.memory_id}@${p.revision}`) ?? '',
            forgotten: true,
            superseded,
            kind: 'memory',
          });
          continue;
        }
        // round-8: coverage must NEVER hide a conflicted chain. The projection summarized
        // ONE pre-fork branch — hiding the original exactly when it diverged destroys the
        // blackboard's conflict visibility at the moment it matters most. Compression
        // planning already excludes conflicted chains for the same reason; the projected
        // view was inconsistent with its own doctrine.
        if (view === 'projected' && !conflicted && (coverage.get(memoryId) ?? 0) >= p.revision) continue;
        const decrypted = this.decryptEntry(p, node.recorded_at);
        if (!decrypted) {
          // invariant-5 (campaign-2 round-3): never silently swallow — the shell carries
          // the ledger-visible metadata with content absent, so "cannot read" is never
          // indistinguishable from "nothing there"
          out.push({
            memory_id: p.memory_id,
            revision: p.revision,
            importance: p.importance,
            category: p.category,
            tags: [...p.tags],
            ...(p.entities ? { entities: [...p.entities] } : {}),
            valid_from: p.valid_from,
            valid_to: p.valid_to,
            recorded_at: node.recorded_at,
            undecryptable: true,
            superseded: superseded && !isConflictBranch,
            ...(conflicted ? { conflicted: true } : {}),
            kind: 'memory',
          } as MemoryEntry);
          continue;
        }
        const entry = decrypted;
        // birth-category evidence for coordination channel qualification (round-11-c):
        // the guaranteed channel qualifies membership by what the memory was BORN as —
        // a category mutated in later is a forged birthright and does not count
        const rev1 = chain[0]?.payload;
        if (rev1 && rev1.revision === 1) (entry as { birth_category?: string }).birth_category = rev1.category;
        entry.superseded = superseded && !isConflictBranch;
        if (conflicted) entry.conflicted = true;
        // trust annotation — re-derive with decrypted content so the human_authority
        // plaintext-binding check (Q1) can pass for real ceremonies
        const evidence = this.deriveTrust(
          node.commit_txn_id,
          MemoryBank.effectiveConfirmationProof(p),
          entry.content ?? null,
          proofCache,
          trustedKeys,
          {
            ...(p.delegation_cert ? { delegationCert: p.delegation_cert } : {}),
            memoryId: p.memory_id,
            operationKind: p.type,
            writePayload: p as MemWritePayload,
            foldedRelocateEvidence: relocateEvidence,
            committedAt: node.recorded_at,
            endorsements: endorseFacts,
          },
        );
        entry.trust_tier = evidence.tier;
        entry.evidence_kind = evidence.evidence_kind ?? null;
        entry.evidence_transferred = p.confirmation_proof === undefined && p.arbitration_evidence?.transferred_confirmation_proof !== undefined;
        entry.commit_txn_id = node.commit_txn_id;
        // round-10 wiring (xiaoc prescription c): signer attribution for the coordination
        // channel's per-signer survival quota — the proof is already in cache from the
        // trust derivation above, zero additional IO
        const cachedProofState = proofCache.get(node.commit_txn_id);
        entry.signer_device_id = cachedProofState?.kind === 'valid' ? cachedProofState.proof.signer_device_id ?? null : null;
        const loserRule = loserRuleByTxn.get(node.commit_txn_id);
        if (loserRule) entry.auto_arbitrated_loser = loserRule;
        const ownStrength = strengthOf(evidence.tier);
        if (chainMaxStrength > ownStrength) {
          // the chain once reached a stronger tier than this entry carries — surface it
          const strongest = chain.reduce<MemoryTrustTier | undefined>(
            (acc, n) => (strengthOf(tierOf.get(n.control_id)) > strengthOf(acc) ? tierOf.get(n.control_id) : acc),
            undefined,
          );
          if (strongest && strengthOf(strongest) > ownStrength) entry.downgraded_from = strongest;
        }
        out.push(entry);
      }
    }

    if (view === 'projected') {
      out.push(...liveProjections);
    }

    // federation quarantine evidence (r1-F1): hostile-id entries surface as metadata-only
    // markers — attack evidence visible, live view unpolluted, scan uncrashed
    out.push(...quarantined);
    for (const e of out) e.space_id = this.spaceId;
    const filtered = out.filter((e) => {
      if (filter.category && e.category !== filter.category) return false;
      if (filter.tags && filter.tags.length > 0 && !filter.tags.some((t) => e.tags.includes(t))) return false;
      if (filter.importance_min !== undefined && e.importance < filter.importance_min) return false;
      if (filter.valid_at) {
        const t = Date.parse(filter.valid_at);
        if (e.valid_from && Date.parse(e.valid_from) > t) return false;
        if (e.valid_to && Date.parse(e.valid_to) < t) return false;
      }
      if (filter.text) {
        if (e.content === undefined) return false;
        if (!e.content.includes(filter.text)) return false;
      }
      return true;
    });
    // wave-2 W2-1 liveness annotation: entries with a pending delegated erasure request
    // are alive-and-honest — never hidden, always annotated
    const pendingIds = new Set(this.pendingErasures().map((p) => p.memory_id));
    const finalEntries = filter.limit !== undefined ? filtered.slice(0, filter.limit) : filtered;
    // split/merge round-2: replication-time writes accepted into a retired space are loud facts, not hidden leaks
    const postRetire = postRetirementWrites;
    for (const e of finalEntries) {
      if (pendingIds.has(e.memory_id)) e.pending_erasure = true;
      if (postRetire.has(e.memory_id)) e.post_retirement = true;
    }
    return finalEntries;
  }
}

/**
 * Cross-bank federation scan primitive: the retrieval layer should never have to
 * assemble per-bank loops itself. Scans each listed bank space over one shared engine
 * and merges into a single entry stream ordered by record time (then bank, then id for
 * determinism). Bank isolation is preserved — entries carry their space_id and no
 * cross-bank projection coverage is applied (a projection only covers memories inside
 * its own bank by construction: covers reference same-bank ids).
 */
export function scanAcrossBanks(
  engine: LocalOfflineEngine,
  spaceIds: readonly string[],
  filter: MemoryScanFilter = {},
  options: { namespaceId?: string } = {},
): MemoryEntry[] {
  const merged: MemoryEntry[] = [];
  for (const spaceId of spaceIds) {
    const bank = new MemoryBank(engine, { ...(options.namespaceId ? { namespaceId: options.namespaceId } : {}), spaceId });
    // per-bank limit makes no sense before the merge — apply it after ordering
    const { limit: _limit, ...rest } = filter;
    merged.push(...bank.scan(rest));
  }
  // cross-space dedup (round-2 HIGH-3): the same memory replicated into a second space
  // must not double-enter ranking — it would eat double injection budget, double-occupy
  // rrf ranks, and MMR treats identical content under distinct objects as diverse.
  // memory_id is content-born identity; the newest revision wins the merge.
  const byId = new Map<string, MemoryEntry>();
  for (const entry of merged) {
    const prior = byId.get(entry.memory_id);
    // campaign-2 round-18: numeric parse, not string comparison — timezone offsets make
    // lexicographic ordering wrong across honest federated clocks (same defect class as
    // the valid-time pre-round-11 comparisons). Unparseable timestamps sort as epoch 0 —
    // corruption evidence never wins the merge over a parseable sibling.
    const ta = Date.parse(entry.recorded_at);
    const tb = prior ? Date.parse(prior.recorded_at) : Number.NaN;
    if (!prior || (Number.isNaN(tb) ? 0 : tb) < (Number.isNaN(ta) ? 0 : ta)) byId.set(entry.memory_id, entry);
  }
  const deduped = [...byId.values()];
  // newest-first (round-2 MEDIUM-4 upgraded HIGH): operator intuition for scan order is
  // recency, and limit must slice the newest — the prior ascending sort silently dropped
  // the newest entries, undocumented data loss in exactly the federation scenario.
  deduped.sort((a, b) =>
    a.recorded_at === b.recorded_at
      ? (a.space_id ?? '') === (b.space_id ?? '')
        ? a.memory_id < b.memory_id
          ? -1
          : 1
        : (a.space_id ?? '') < (b.space_id ?? '')
          ? -1
          : 1
      : a.recorded_at > b.recorded_at
        ? -1
        : 1,
  );
  return filter.limit !== undefined ? deduped.slice(0, filter.limit) : deduped;
}


/**
 * wave-4 item 3 (v1.0 signed): petition-instance binding for erasure ceremony proofs.
 * Cross-instance replay must be constructively impossible — consent is bound to exactly
 * one petition instance (memory + revision scope + the petition commit it answered).
 */
export function erasurePetitionBinding(memoryId: string, upToRevision: number, petitionTxnId: string): string {
  return sha256Hex(`${memoryId}|${upToRevision}|${petitionTxnId}`);
}
