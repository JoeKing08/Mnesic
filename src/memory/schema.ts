/**
 * Memory bank v1 record schema (docs/memory-bank-contract.md).
 * Application-layer control record types in the `mem` namespace — Pure Core carries them
 * as opaque payload facts; all memory semantics live here.
 */
import { type RecordTypeDefinition, RecordTypeRegistry } from '../core/registry.js';
import { coreRecordTypes } from '../core/core-types.js';
import { HIGHEST_TIERS, type OperationPolicy } from '../core/types.js';

export const MEM_WRITE = 'mem:write';
export const MEM_UPDATE = 'mem:update';
export const MEM_FORGET = 'mem:forget';
export const MEM_PENDING_ERASURE = 'mem:pending-erasure';
export const MEM_RELOCATE = 'mem:relocate';
export const MEM_RELOCATE_EVIDENCE = 'mem:relocate-evidence';
export const MEM_SPACE_RETIRE = 'mem:space-retire';
export const MEM_SPACE_UNRETIRE = 'mem:space-unretire';
export const MEM_PROJECTION = 'mem:projection';
export const MEM_ENDORSE = 'mem:endorse';
export const MEM_PRESENCE = 'mem:presence';

export const MEMORY_NAMESPACE = 'memory';
export const MEMORY_DEFAULT_SPACE = 'bank';
export const MEMORY_LINEAGE = 'mem_main';

const monotonic: OperationPolicy = { policy: 'monotonic', latency: 'sync' };

export const MEM_CONTROL_POLICIES = {
  [MEM_WRITE]: monotonic,
  [MEM_UPDATE]: monotonic,
  [MEM_FORGET]: monotonic,
  [MEM_PENDING_ERASURE]: monotonic,
  [MEM_RELOCATE]: monotonic,
  [MEM_RELOCATE_EVIDENCE]: monotonic,
  [MEM_SPACE_RETIRE]: monotonic,
  [MEM_SPACE_UNRETIRE]: monotonic,
  [MEM_PROJECTION]: monotonic,
  [MEM_ENDORSE]: monotonic,
  [MEM_PRESENCE]: monotonic,
} as const satisfies Record<string, OperationPolicy>;

export interface MemWritePayload {
  type: 'mem:write' | 'mem:update';
  memory_id: string;
  revision: number;
  /** Present on mem:update — the revision this record supersedes. */
  supersedes_revision?: number;
  aad_sha256: string;
  nonce_b64: string;
  ciphertext_b64: string;
  encoding: 'utf8';
  importance: number;
  category: string;
  tags: string[];
  /** Canonical entity names extracted from the content (P4 entity channel) — lowercase proper-noun
   *  strings (people/projects/places/orgs). Query-side matching is lexical subset, zero-dependency. */
  entities?: string[];
  valid_from: string | null;
  valid_to: string | null;
  source?: string;
  /** Set on the update that resolves a divergent-revision conflict — explicit reconciliation evidence. */
  resolves_conflict?: boolean;
  /**
   * Auto-arbitration evidence (docs/specs/conflict-auto-arbitration-proto3.md §4):
   * metadata NOT content — the winner's verbatim text rides the encrypted body unmarked,
   * so retrieval tokenization never indexes arbitration bookkeeping. loser refs pin the
   * defeated branch commits for audit/overturn; rule records which mechanical rule fired.
   */
  arbitration_evidence?: {
    kind: 'auto' | 'human';
    rule?: 'R1' | 'R2';
    loser_commit_txn_ids?: string[];
    cut_at_seq?: number | null;
    /** round-12: ceremony evidence transferred across a verbatim-content resolution.
     *  Carried HERE, not in confirmation_proof, because the engine's nonce guard rightly
     *  consumes single-use proofs — and the proof's original use already consumed it.
     *  Scan-side derivation treats this as the confirmationProof input and re-verifies
     *  every cryptographic condition (signer equality, content binding, signature) —
     *  so nothing here can fabricate tier, it can only honestly preserve it. */
    transferred_confirmation_proof?: import('../core/types.js').ConfirmationProof;
  };
  /**
   * wave-2 W2-5: permanent annotation that the plaintext matched builtin secret patterns
   * at write time. Lossless doctrine means the content stores VERBATIM — this marker is
   * the honest disclosure surface. WARNING (signpost effect, operator-disclosed): the
   * marker travels with replication to every replica, so an attacker reading scan output
   * can use it to locate which memories hold secrets. Honesty over concealment —
   * disclosed in usage docs. Remediation channel: owner-tier forget shreds immediately.
   */
  secret_pattern_warning?: boolean;
  /**
   * Optional operator confirmation proof (human-authority ceremony). The proof's
   * content_sha256 must bind the PLAINTEXT content hash — the operator confirms what
   * they see. Scan-time tier derivation verifies binding equality + signature.
   */
  confirmation_proof?: import('../core/types.js').ConfirmationProof;
  delegation_cert?: import('./trust.js').DelegationCertificate;
}

export interface MemUpdatePayload extends MemWritePayload {
  supersedes_revision: number;
}

export interface MemForgetPayload {
  type: 'mem:forget';
  memory_id: string;
  forget_up_to_revision: number;
  reason: string;
  key_shredded: true;
  /**
   * Delegated erasure evidence (round-19): forgets mediated by the model previously
   * signed with the OWNER key — provenance fraud indistinguishable from operator-initiated
   * erasure. The cert rides the tombstone exactly as it rides writes/projections.
   */
  delegation_cert?: import('./trust.js').DelegationCertificate;
}

/**
 * Delegated erasure REQUEST (wave-2 W2-1, xiaoc seam-2 option-b): a delegate-tier forget
 * never becomes a tombstone — pending erasure is a first-class REQUEST record type, not a
 * tombstone variant, so no fold anywhere can mistake it for destruction. It replicates as
 * what it is (a request) on every replica: the memory stays alive and honestly annotated
 * everywhere until an owner-tier device commits the real mem:forget. Never carrying key
 * material or content, the request is cheap audit noise in the worst case.
 */
export interface MemPendingErasurePayload {
  type: 'mem:pending-erasure';
  memory_id: string;
  requested_up_to_revision: number;
  reason: string;
  delegation_cert?: import('./trust.js').DelegationCertificate;
}

/**
 * Relocation tombstone (bank-sovereignty v1 §2 — 同源异义 tombstone family): semantic
 * "not forgotten — moved to target_space". MUST never be consumed as forget evidence:
 * forget routes by memory_id to every holding bank and would chase the copy into its
 * new home. The relocate tombstone lives in the SOURCE space history, replicating with
 * exactly that space — directed-by-construction to the replicas holding the stale copy.
 * Trust-gated owner-family at fold time, same acceptance set as forget (relocation is
 * operator-family power). key_shredded_in_source: the source copy is crypto-shredded —
 * history bytes stay lossless but undecryptable, the live content lives only in target.
 */
export interface MemRelocatePayload {
  type: 'mem:relocate';
  memory_id: string;
  relocated_up_to_revision: number;
  target_space: string;
  reason: string;
  key_shredded_in_source: true;
  /** original trust tier recorded as EVIDENCE annotation only — display surface, never
   *  a gating input (tiers derive, they are never asserted). round-3 trust-inheritance
   *  design pending; until then relocated chains re-derive honestly in target. */
  origin_trust_tier?: string;
}
/**
 * Relocation evidence bundle (wave-B, bank-sovereignty round-1 signed shape): committed in
 * the TARGET space at relocation time so it replicates with exactly the space whose memories
 * it vouches for — federation peers copying only the target still hold the full evidence.
 * Self-contained single-hop shape: every element verifies under the SOURCE scope directly,
 * no recursion. Byte-identity is the only content linkage (commit-intent proofs bind txns,
 * not content): scan-side compares bundle record bytes against committed payload bytes —
 * mechanical equality or the evidence is void. Contains ciphertext bytes: same protection
 * level as the target payload itself; after source shred these bytes are same-byte twins
 * of the target payload — erasure is measured by KEY destruction, never byte copies.
 */
/** space lifecycle state machine, generation one (split/merge round-1 signed): retire is
 *  CONTENT-LEVEL semantics — it replicates with the bank like a tombstone does, because
 *  federation peers must learn the retirement or their replicas keep accepting writes
 *  and the retired bank resurrects through replication backflow. location never travels,
 *  but retirement always does — the two rulings are opposites by nature, not by accident. */
export interface MemSpaceRetirePayload {
  type: 'mem:space-retire';
  /** why the operator retired this bank — audit-trail honesty, never machine-gated */
  reason: string;
}

/** reversible but loudly bilateral (signed): retirement-era writes were already refused,
 *  so reversal carries no corruption surface — but it is a ceremony with audit evidence,
 *  never a silent config flip. */
export interface MemSpaceUnretirePayload {
  type: 'mem:space-unretire';
  reason: string;
}

export interface MemRelocateEvidencePayload {
  type: 'mem:relocate-evidence';
  memory_id: string;
  source_space: string;
  /** per-revision original evidence: the payload bytes as committed in source plus the
   *  original commit-intent proof object and the txn id it binds (source-scope triple). */
  revisions: Array<{
    revision: number;
    original_txn_id: string;
    original_recorded_at: string;
    original_payload: Record<string, unknown>;
    original_commit_proof: Record<string, unknown> | null;
  }>;
  /** multi-hop cumulative hop chain (round-2 bite: single-hop termination covers ONE move;
   *  A->B->C accumulates hops — each hop is the relocate tombstone committed in that hop
   *  source space, with its own commit proof, verifiable in ITS source scope directly.
   *  chain continuity: hops[0].source_space == evidence source_space, hops[i].source ==
   *  hops[i-1].target, final hop target == the space this evidence lives in. cumulative by
   *  signed ruling: relocation is a rare operator ceremony, linear growth acceptable — the
   *  alternative (collapsed references) decapitates the chain for partial-replication peers. */
  hops: Array<{
    source_space: string;
    target_space: string;
    payload: Record<string, unknown>;
    txn_id: string;
    commit_proof: Record<string, unknown> | null;
  }>;
  /** canonicalization algorithm version pin (round-2 small-bite: evidence validity never
   *  mortgages itself to a library function never refactoring — version dispatch explicit). */
  canonical_version: 1;
}
export interface MemProjectionPayload {
  type: 'mem:projection';
  projection_id: string;
  covers: Array<{ memory_id: string; up_to_revision: number }>;
  aad_sha256: string;
  nonce_b64: string;
  ciphertext_b64: string;
  encoding: 'utf8';
  importance: number;
  category: string;
  tags: string[];
  /** Entity channel carried through compression — union of covered entities when present. */
  entities?: string[];
  valid_from: string | null;
  valid_to: string | null;
  source?: string;
  /**
   * Delegated compression evidence (round-7): projections are the distiller's main
   * battlefield — without cert plumbing they sign owner_self and launder trust.
   */
  delegation_cert?: import('./trust.js').DelegationCertificate;
}

/**
 * Owner endorsement of a delegation certificate (r4 endorsement ruling, xiaob refinement):
 * a committed record embedding the cert_id, signed by the cert's owner device itself.
 * Scan accepts a delegation cert only when its endorsement exists in history — minting
 * one is cryptographically impossible without the owner key, and a self-endorsed attack
 * cert delegates authority the attacker already had (zero incremental grant). Carries no
 * memory content: never enters recall, projections or the live bank view.
 */
export interface MemEndorsePayload {
  type: 'mem:endorse';
  cert_id: string;
  delegate_device_id: string;
  owner_device_id: string;
  endorsed_at: string;
}

export type MemControlPayload = MemWritePayload | MemUpdatePayload | MemForgetPayload | MemProjectionPayload | MemEndorsePayload | MemPendingErasurePayload | MemRelocatePayload | MemRelocateEvidencePayload | MemSpaceRetirePayload | MemSpaceUnretirePayload;

const hex64 = (v: unknown): v is string => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
const isoOrNull = (v: unknown): boolean =>
  v === null || (typeof v === 'string' && !Number.isNaN(Date.parse(v)));
const boundedString = (v: unknown, max: number): v is string =>
  typeof v === 'string' && v.trim().length > 0 && v.length <= max;
/** metadata fields rendered into scaffolding zones must never carry control characters —
 *  a newline in a category is a fence-escape weapon, not typography (round-6). Content is
 *  deliberately NOT constrained this way: it lives inside the data fence and may be any text. */
const scaffoldSafeString = (v: unknown, max: number): v is string =>
  boundedString(v, max) && ![...(v as string)].some((c) => {
    const code = c.codePointAt(0) ?? 0;
    return code < 0x20 || code === 0x7f;
  });
const tagsValid = (v: unknown): v is string[] =>
  Array.isArray(v) && v.length <= 64 && v.every((t) => scaffoldSafeString(t, 128));
const importanceValid = (v: unknown): v is number =>
  Number.isSafeInteger(v) && (v as number) >= 0 && (v as number) <= 1000;

/** entities are canonical lowercase names — bounded count and length, hostile-federation discipline */
const entitiesValid = (v: unknown): v is string[] =>
  Array.isArray(v) && v.length <= 16 && v.every((e) => scaffoldSafeString(e, 64));

function validateEncryptedBody(p: {
  aad_sha256?: unknown; nonce_b64?: unknown; ciphertext_b64?: unknown; encoding?: unknown;
}): boolean {
  if (!hex64(p.aad_sha256)) return false;
  if (!boundedString(p.nonce_b64, 128)) return false;
  if (!boundedString(p.ciphertext_b64, 8 * 1024 * 1024)) return false;
  return p.encoding === 'utf8';
}

function validateMetadata(p: {
  importance?: unknown; category?: unknown; tags?: unknown; entities?: unknown; valid_from?: unknown; valid_to?: unknown;
}): boolean {
  if (!importanceValid(p.importance)) return false;
  if (!scaffoldSafeString(p.category, 128)) return false;
  if (!tagsValid(p.tags)) return false;
  if (p.entities !== undefined && !entitiesValid(p.entities)) return false;
  if (!isoOrNull(p.valid_from) || !isoOrNull(p.valid_to)) return false;
  if (
    typeof p.valid_from === 'string' && typeof p.valid_to === 'string' &&
    Date.parse(p.valid_to) < Date.parse(p.valid_from)
  ) return false;
  // claim lease invariant at the INVARIANT layer (campaign-2 round-10): a claim is a
  // lease, and a lease without an end is not a lease — this enforcement belongs here
  // because the schema validator is the ONE door every write path must pass (MCP tool,
  // direct API, replication import, future host adapters). The MCP-layer check stays
  // as the fail-instructive friendly layer; this layer fails closed for everyone.
  if (p.category === 'claim' && typeof p.valid_to !== 'string') return false;
  return true;
}

function validateWriteShape(type: 'mem:write' | 'mem:update') {
  return (payload: MemWritePayload): void => {
    const ok =
      payload.type === type &&
      boundedString(payload.memory_id, 128) &&
      // safe key-tree path component charset (r1-F1): memory_id becomes a filename in the
      // key tree — anything else is a hostile-federation shape, rejected at write time here
      // and quarantined at scan time in the bank (defense in depth, both directions)
      /^[A-Za-z0-9_-]+$/.test(payload.memory_id) &&
      Number.isSafeInteger(payload.revision) && payload.revision >= 1 &&
      (type === 'mem:write'
        ? payload.revision === 1 && payload.supersedes_revision === undefined
        : Number.isSafeInteger(payload.supersedes_revision) &&
          (payload.supersedes_revision as number) === payload.revision - 1) &&
      validateEncryptedBody(payload) &&
      validateMetadata(payload) &&
      (payload.resolves_conflict === undefined || typeof payload.resolves_conflict === 'boolean') &&
      (payload.secret_pattern_warning === undefined || typeof payload.secret_pattern_warning === 'boolean') &&
      (payload.arbitration_evidence === undefined ||
        (typeof payload.arbitration_evidence === 'object' && payload.arbitration_evidence !== null &&
          ((payload.arbitration_evidence as { kind?: unknown }).kind === 'auto' ||
            (payload.arbitration_evidence as { kind?: unknown }).kind === 'human'))) &&
      (payload.confirmation_proof === undefined ||
        (typeof payload.confirmation_proof === 'object' && payload.confirmation_proof !== null &&
          typeof (payload.confirmation_proof as { content_sha256?: unknown }).content_sha256 === 'string')) &&
      (payload.source === undefined || boundedString(payload.source, 256)) &&
      (payload.delegation_cert === undefined ||
        (typeof payload.delegation_cert === 'object' && payload.delegation_cert !== null &&
          boundedString((payload.delegation_cert as { delegate_device_id?: unknown }).delegate_device_id, 128) &&
          typeof (payload.delegation_cert as { signature_b64?: unknown }).signature_b64 === 'string'));
    if (!ok) throw new Error(`${type} requires a structurally valid memory payload`);
  };
}

function memControl<T extends MemControlPayload>(
  type: T['type'],
  validate: (payload: never) => void,
): RecordTypeDefinition<T> {
  return {
    domain: 'control',
    type,
    namespace: 'mem',
    contract_version: 'mem.record.1',
    policy: MEM_CONTROL_POLICIES[type],
    // Same durability basis as core/mnesic control types — signed commit-intent proofs,
    // synchronous=FULL sqlite, rename+fsync commit point (POSIX; Windows caveat per core audit).
    tiers: { ...HIGHEST_TIERS },
    validate,
  };
}

const confirmationEvidence = (payload: { confirmation_proof?: import('../core/types.js').ConfirmationProof }) =>
  payload.confirmation_proof ? [payload.confirmation_proof] : [];

export const MEMORY_RECORD_TYPES: readonly RecordTypeDefinition[] = [
  {
    ...memControl<MemWritePayload>(MEM_WRITE, validateWriteShape('mem:write') as never),
    // operator confirmation nonces are single-use — consumed atomically with the commit
    // by the engine's evidence machinery, so a ceremony cannot be reused even at write time
    evidence: confirmationEvidence as never,
  },
  {
    ...memControl<MemUpdatePayload>(MEM_UPDATE, validateWriteShape('mem:update') as never),
    evidence: confirmationEvidence as never,
  },
  memControl<MemForgetPayload>(MEM_FORGET, ((payload: MemForgetPayload): void => {
    const ok =
      payload.type === MEM_FORGET &&
      boundedString(payload.memory_id, 128) &&
      /^[A-Za-z0-9_-]+$/.test(payload.memory_id) &&
      Number.isSafeInteger(payload.forget_up_to_revision) && payload.forget_up_to_revision >= 1 &&
      boundedString(payload.reason, 512) &&
      payload.key_shredded === true &&
      (payload.delegation_cert === undefined ||
        (typeof payload.delegation_cert === 'object' && payload.delegation_cert !== null &&
          boundedString((payload.delegation_cert as { delegate_device_id?: unknown }).delegate_device_id, 128) &&
          typeof (payload.delegation_cert as { signature_b64?: unknown }).signature_b64 === 'string'));
    if (!ok) throw new Error('mem:forget requires a structurally valid forget payload');
  }) as never),
  memControl<MemPendingErasurePayload>(MEM_PENDING_ERASURE, ((payload: MemPendingErasurePayload): void => {
    const ok =
      payload.type === MEM_PENDING_ERASURE &&
      boundedString(payload.memory_id, 128) &&
      /^[A-Za-z0-9_-]+$/.test(payload.memory_id) &&
      Number.isSafeInteger(payload.requested_up_to_revision) && payload.requested_up_to_revision >= 1 &&
      boundedString(payload.reason, 512) &&
      (payload.delegation_cert === undefined ||
        (typeof payload.delegation_cert === 'object' && payload.delegation_cert !== null &&
          boundedString((payload.delegation_cert as { delegate_device_id?: unknown }).delegate_device_id, 128) &&
          typeof (payload.delegation_cert as { signature_b64?: unknown }).signature_b64 === 'string'));
    if (!ok) throw new Error('mem:pending-erasure requires a structurally valid payload');
  }) as never),
  memControl<MemRelocatePayload>(MEM_RELOCATE, ((payload: MemRelocatePayload): void => {
    const ok =
      payload.type === MEM_RELOCATE &&
      boundedString(payload.memory_id, 128) &&
      /^[A-Za-z0-9_-]+$/.test(payload.memory_id) &&
      Number.isSafeInteger(payload.relocated_up_to_revision) && payload.relocated_up_to_revision >= 1 &&
      boundedString(payload.target_space, 128) &&
      /^[A-Za-z0-9_-]+$/.test(payload.target_space) &&
      boundedString(payload.reason, 512) &&
      payload.key_shredded_in_source === true &&
      (payload.origin_trust_tier === undefined || boundedString(payload.origin_trust_tier, 64));
    if (!ok) throw new Error('mem:relocate requires a structurally valid relocate payload');
  }) as never),  memControl<MemRelocateEvidencePayload>(MEM_RELOCATE_EVIDENCE, ((payload: MemRelocateEvidencePayload): void => {
    const ok =
      payload.type === MEM_RELOCATE_EVIDENCE &&
      boundedString(payload.memory_id, 128) &&
      /^[A-Za-z0-9_-]+$/.test(payload.memory_id) &&
      boundedString(payload.source_space, 128) &&
      Array.isArray(payload.revisions) && payload.revisions.length > 0 && payload.revisions.length <= 4096 &&
      payload.revisions.every(
        (r) => Number.isSafeInteger(r?.revision) && r.revision >= 1 &&
          boundedString(r?.original_txn_id, 256) &&
          typeof r?.original_recorded_at === 'string' &&
          typeof r?.original_payload === 'object' && r.original_payload !== null,
      ) &&
      Array.isArray(payload.hops) && payload.hops.length > 0 && payload.hops.length <= 64 &&
      payload.hops.every((h) => boundedString(h?.source_space, 128) && boundedString(h?.target_space, 128) && typeof h?.payload === 'object' && h.payload !== null && boundedString(h?.txn_id, 256)) &&
      payload.canonical_version === 1;
    if (!ok) throw new Error('mem:relocate-evidence requires a structurally valid evidence payload');
  }) as never),  memControl<MemSpaceRetirePayload>(MEM_SPACE_RETIRE, ((payload: MemSpaceRetirePayload): void => {
    const ok = payload.type === MEM_SPACE_RETIRE && boundedString(payload.reason, 512);
    if (!ok) throw new Error('mem:space-retire requires a structurally valid payload');
  }) as never),
  memControl<MemSpaceUnretirePayload>(MEM_SPACE_UNRETIRE, ((payload: MemSpaceUnretirePayload): void => {
    const ok = payload.type === MEM_SPACE_UNRETIRE && boundedString(payload.reason, 512);
    if (!ok) throw new Error('mem:space-unretire requires a structurally valid payload');
  }) as never),
  memControl<MemProjectionPayload>(MEM_PROJECTION, ((payload: MemProjectionPayload): void => {
    const ok =
      payload.type === MEM_PROJECTION &&
      boundedString(payload.projection_id, 128) &&
      /^[A-Za-z0-9_-]+$/.test(payload.projection_id) &&
      Array.isArray(payload.covers) && payload.covers.length > 0 && payload.covers.length <= 4096 &&
      payload.covers.every(
        (c) => boundedString(c?.memory_id, 128) && Number.isSafeInteger(c?.up_to_revision) && c.up_to_revision >= 1,
      ) &&
      validateEncryptedBody(payload) &&
      validateMetadata(payload) &&
      (payload.delegation_cert === undefined ||
        (typeof payload.delegation_cert === 'object' && payload.delegation_cert !== null &&
          boundedString((payload.delegation_cert as { delegate_device_id?: unknown }).delegate_device_id, 128) &&
          typeof (payload.delegation_cert as { signature_b64?: unknown }).signature_b64 === 'string'));
    if (!ok) throw new Error('mem:projection requires a structurally valid projection payload');
  }) as never),
  memControl<MemEndorsePayload>(MEM_ENDORSE, ((payload: MemEndorsePayload): void => {
    const ok =
      payload.type === MEM_ENDORSE &&
      boundedString(payload.cert_id, 128) &&
      boundedString(payload.delegate_device_id, 128) &&
      boundedString(payload.owner_device_id, 128) &&
      boundedString(payload.endorsed_at, 64) &&
      !Number.isNaN(Date.parse(payload.endorsed_at));
    if (!ok) throw new Error('mem:endorse requires a structurally valid endorsement payload');
  }) as never),
  {
    // mem:presence (presence/claim v1 + campaign-2 round-1 doctrine repair): heartbeats are
    // CONTROL facts (fencing inputs, same family as leases/revocations) — principle 2 of
    // 0.1.2.1 demands they live in the ONE type system with ONE validation path. The sidecar
    // jsonl files are a pure PHYSICAL channel (which principle 2 explicitly permits); the
    // semantics — structural validation, signer==claimant, trim authorization — are declared
    // here in the type system, not re-implemented outside it.
    // tiers (campaign-2 round-2 correction): durability=async_buffered — the sidecar file
    // SURVIVES process restarts and is the authoritative liveness evidence store, so the
    // v1.2 ephemeral declaration was label-laundering (§0.1.2.6: ephemeral means pure-memory,
    // gone with the process — the exemption follows the physical fact, never the label).
    // Trimming is legalized honestly instead: conflict_evidence=deterministic with
    // loss_tolerant justification — superseded beats are semantically dead weight, the
    // freshest-beat-wins+trim-100 rule is explicit at registration, and the disappearance
    // of trimmed beats is the outcome of a declared rule, exactly as §0.1.2.6 pt.3 requires.
    // attestation=per_record (each beat self-signed).
    domain: 'control',
    type: MEM_PRESENCE,
    namespace: 'mem',
    contract_version: 'mem.record.1',
    policy: monotonic,
    tiers: { attestation: 'per_record', conflict_evidence: 'deterministic', durability: 'async_buffered', deterministic_rule_ref: 'freshest-beat-wins+trim-100', deterministic_justification: 'loss_tolerant' },
    validate: ((payload: {
      type?: unknown; instance_id?: unknown; beat_seq?: unknown; wall_iso?: unknown;
      signer_device_id?: unknown; public_key_spki_b64?: unknown; signature_b64?: unknown;
    }): void => {
      const ok =
        payload.type === MEM_PRESENCE &&
        boundedString(payload.instance_id, 128) &&
        Number.isSafeInteger(payload.beat_seq) && (payload.beat_seq as number) >= 1 &&
        boundedString(payload.wall_iso, 64) && !Number.isNaN(Date.parse(payload.wall_iso as string)) &&
        boundedString(payload.signer_device_id, 128) &&
        typeof payload.public_key_spki_b64 === 'string' &&
        typeof payload.signature_b64 === 'string' &&
        // presence identity invariant, dual-shape (S1 middle ring):
        //  legacy shape — instance_id == signer_device_id (instance==device constructed fact)
        //  cert-chain shape — instance_id != signer_device_id is legal ONLY when the beat
        //  carries an instance cert whose binding is internally consistent: cert names this
        //  instance, cert issuer is the claimed signer device, cert pubkey is the signing key.
        //  Cryptographic verification is NOT the type system job (scan-time layer does it) —
        //  but structural incoherence is forgery evidence the type system refuses outright.
        (payload.signer_device_id === payload.instance_id ||
          (typeof (payload as { instance_cert?: unknown }).instance_cert === 'object' &&
            (payload as { instance_cert?: { instance_id?: unknown; issuer_device_id?: unknown; instance_public_key_spki_b64?: unknown } }).instance_cert !== null &&
            ((payload as never) as { instance_cert: { instance_id?: unknown; issuer_device_id?: unknown; instance_public_key_spki_b64?: unknown } }).instance_cert.instance_id === payload.instance_id &&
            ((payload as never) as { instance_cert: { issuer_device_id?: unknown } }).instance_cert.issuer_device_id === payload.signer_device_id &&
            ((payload as never) as { instance_cert: { instance_public_key_spki_b64?: unknown } }).instance_cert.instance_public_key_spki_b64 === payload.public_key_spki_b64));
      if (!ok) throw new Error('mem:presence requires a structurally valid self-signed beat');
    }) as never,
  },
];

export function memoryRegistry(): RecordTypeRegistry {
  return new RecordTypeRegistry([...coreRecordTypes(), ...MEMORY_RECORD_TYPES]);
}
