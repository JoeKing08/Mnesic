/**
 * Memory trust-tier derivation (docs/memory-provenance-trust-design.md, charter §11.5 inv.7).
 * Tiers are a deterministic FUNCTION of verifiable facts — committing device, key lifecycle
 * status at the reading node, operator confirmation proof content-binding — derived at scan
 * time, never stored. A stored tier is a claim; a derived tier is evidence.
 */
import crypto from 'node:crypto';
import { verifyCommitIntentProofCryptographicBinding, verifyCommitIntentProofSignature } from '../profile/local-offline/crypto-keys.js';
import fs from 'node:fs';
import path from 'node:path';
import { canonicalJson, sha256Hex } from '../core/canonical.js';
import type { CommitIntentProof, ConfirmationProof, DeviceKeyStatus, TrustedDeviceKey } from '../core/types.js';
import { parseCertFilePayload } from '../profile/local-offline/committed-cert.js';

export type MemoryTrustTier =
  | 'human_authority'
  | 'owner_self'
  | 'owner_delegated'
  | 'device_verified'
  | 'remote_delegated' /* wave-7 H1/M1 （小C round-1): external-input-face bytes — provenance
                          quality ranks BELOW retired_legacy, because retired bytes were once fully
                          verified honest history (evidence chain complete, merely old) while remote
                          input is provably unverifiable NOW (witness leg three is structurally false).
                          Monotonic provenance quality is doctrine, not taste. */
  | 'retired_legacy'
  | 'unverified_import'
  | 'revoked_untrusted';

/** Ordering for downgrade detection — higher index = stronger tier. */
export const TIER_STRENGTH: readonly MemoryTrustTier[] = [
  'revoked_untrusted',
  'unverified_import',
  'remote_delegated',
  'retired_legacy',
  'device_verified',
  'owner_delegated',
  'owner_self',
  'human_authority',
];

/**
 * Point-in-time effective key status (r4-fix, docs/memory-sub-delegation-design A4 doctrine):
 * a write committed at `committedAt` is judged by the key status IN EFFECT at that moment,
 * not the scan-time status. Routine rotation/retirement must not retroactively erase the
 * trust of legitimate history — revocation-as-compromise remains distinguishable only by
 * WHEN it happened, and the status_history log (recorded at the mutation write path) is
 * the evidence. Entries lacking status_history (pinned before r4-fix) or writes lacking a
 * commit timestamp conservatively fall back to scan-time status.
 */
// xiaoc s2 round-9: instants must compare NUMERICALLY. Revocation/retirement history is
// written with millisecond-precision ISO but committedAt is signer-claimed content — string
// comparison is not instant ordering across precision/offset variants: '...00.0001Z' is
// 0.1ms AFTER '...00.000Z' numerically but sorts BEFORE it lexicographically ('1' < 'Z'),
// and '+08:00' offsets reorder arbitrarily. A compromised pinned device — exactly the threat
// revocation exists for — could nullify its own revocation by precision-crafting committedAt.
// Unparseable input is broken evidence: it must not benefit the signer, so it falls back to
// the entry's current status (the most restrictive answer available without a time machine).
function parseInstantMs(iso: string | undefined): number | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? null : ms;
}

export function effectiveKeyStatusAt(
  entry: TrustedDeviceKey,
  committedAt: string | undefined,
): DeviceKeyStatus {
  const history = entry.status_history;
  if (!history || history.length === 0 || !committedAt) return entry.status;
  const committedMs = parseInstantMs(committedAt);
  if (committedMs === null) return entry.status;
  // initial pin state is active; each transition applies from its timestamp forward.
  // Order-independent across unsorted history arrays: pick the latest applicable timestamp,
  // breaking exact-timestamp ties in favor of the stricter status (revoked > retired > active).
  const statusSeverity: Record<DeviceKeyStatus, number> = { active: 0, retired: 1, revoked: 2 };
  let effective: DeviceKeyStatus = 'active';
  let latestMs = Number.NEGATIVE_INFINITY;
  let sawApplicable = false;
  for (const h of history) {
    const atMs = parseInstantMs(h.at);
    if (atMs !== null && atMs <= committedMs) {
      if (
        !sawApplicable ||
        atMs > latestMs ||
        (atMs === latestMs && statusSeverity[h.status] > statusSeverity[effective])
      ) {
        effective = h.status;
        latestMs = atMs;
        sawApplicable = true;
      }
    }
  }
  const pinnedMs = parseInstantMs(entry.pinned_at);
  if (!sawApplicable && pinnedMs !== null && committedMs < pinnedMs) {
    // write predates the pin itself — impossible for a legitimately signed commit;
    // conservative scan-time fallback
    return entry.status;
  }
  return effective;
}

/**
 * Delegation certificate (docs/memory-sub-delegation-design.md §4.1). Carried inside the
 * signed mem payload — xiaob's pivot: cert in the payload evidence region has identical
 * tamper resistance (stripping/replacing it breaks the commit signature coverage) and
 * keeps core types literally untouched.
 */
export interface DelegationCertificate {
  schema_version: 1;
  cert_id: string;
  delegate_device_id: string;
  delegate_public_key_spki_b64: string;
  owner_device_id: string;
  owner_public_key_spki_b64: string;
  scope: {
    namespaces: string[];
    operation_kinds: string[];
    tier_ceiling: MemoryTrustTier;
    /** wave-7 P-B: remote-MCP channel provenance marker. When present, the write
     * entered through an external input face with no device identity — derivation
     * hard-caps the tier at remote_delegated regardless of the claimed ceiling
     * (trust inversion is not a configuration). */
    channel_class?: 'remote-mcp';
    channel_label?: string;
  };
  issued_at: string;
  expires_at: string | null;
  revocation_check: 'trusted-keys-presence';
  signature_b64: string;
}

/** Verify the owner signature over the canonical unsigned certificate. */
export function verifyDelegationCertificate(cert: DelegationCertificate): boolean {
  if (!cert.signature_b64 || !cert.owner_public_key_spki_b64) return false;
  const { signature_b64: _sig, ...unsigned } = cert;
  try {
    const pubKey = crypto.createPublicKey({
      key: Buffer.from(cert.owner_public_key_spki_b64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    return crypto.verify(
      null,
      Buffer.from(canonicalJson(unsigned), 'utf8'),
      pubKey,
      Buffer.from(cert.signature_b64, 'base64'),
    );
  } catch {
    return false;
  }
}

export interface MemoryTrustEvidence {
  tier: MemoryTrustTier;
  signer_device_id: string | null;
  key_status: string | null;
  proof_present: boolean;
  confirmation_proof_present: boolean;
  /** xiaob Q1 ruling: same tier, evidence-kind annotation distinguishes ceremony strength. */
  evidence_kind?: 'hardware_webauthn' | 'typed_yes' | null;
  /** T4-2b ignition channel: present only when the commit proof was FORGED (not absent) —
   *  forgery is active malice, never silent downgrade; consumers surface this to the
   *  quarantine/fork evidence plane (signed amendment: downgrade is mercy for honesty,
   *  never shelter for forgery) */
  forgery_evidence?: string;
}

function verifyEd25519ProofSignature(proof: ConfirmationProof): boolean {
  if (!proof.signature_b64 || !proof.public_key_spki_b64 || !proof.signer_device_id) return false;
  const { signature_b64: _sig, ...unsigned } = proof;
  try {
    const pubKey = crypto.createPublicKey({
      key: Buffer.from(proof.public_key_spki_b64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    return crypto.verify(
      null,
      Buffer.from(canonicalJson(unsigned), 'utf8'),
      pubKey,
      Buffer.from(proof.signature_b64, 'base64'),
    );
  } catch {
    return false;
  }
}

/** Load the commit intent proof for a committed transaction; null if the cert is missing/invalid. */
/** T4-2b three-state proof loading (signed amendment, 小C type-system-as-referee ruling):
 *  null-squashing is FORBIDDEN — 'absent' and 'forged' are different propositions and
 *  every consumer must face both. Tier derivation treats forged as absent-grade
 *  (downgrade); the forgery_evidence field carries the ignition to the evidence surface.
 *  Verification happens AT LOAD — there is no legal path to an unverified proof object */
export type CommitIntentProofState =
  | { kind: 'absent' }
  | { kind: 'valid'; proof: CommitIntentProof }
  | { kind: 'forged'; reason: string; claimed_signer: string | null };

export function loadCommitIntentProof(
  spaceRootDir: string,
  txnId: string,
  verify: { trustedKeys: readonly TrustedDeviceKey[]; namespaceId: string; spaceId: string },
): CommitIntentProofState {
  if (
    typeof txnId !== 'string' ||
    !/^[A-Za-z0-9._-]+$/.test(txnId) ||
    txnId === '.' ||
    txnId === '..' ||
    txnId.includes('..')
  ) {
    return { kind: 'absent' };
  }
  try {
    const certPath = path.join(spaceRootDir, 'transactions', 'committed', `${txnId}.finalized.json`);
    if (!fs.existsSync(certPath)) return { kind: 'absent' };
    const payload = parseCertFilePayload(fs.readFileSync(certPath, 'utf8'));
    const proof = payload.cert.commit_intent_proof ?? null;
    if (!proof) return { kind: 'absent' };
    // local_hash_integrity asserts nothing cryptographic by construction (single-device
    // TCB meaning) — still verify scope binding so a cross-space/cross-txn cert cannot
    // masquerade here; deriveMemoryTrustTier enforces that only ed25519_signed proofs
    // earn cryptographic trust tiers (never owner_self/device_verified via unsigned mode).
    const scopeOk = proof.txn_id === txnId && proof.namespace_id === verify.namespaceId && proof.space_id === verify.spaceId;
    if (proof.mode === 'local_hash_integrity') {
      if (!scopeOk) {
        return {
          kind: 'forged',
          reason: 'local_hash_integrity proof scope mismatch — claims the wrong transaction/space',
          claimed_signer: proof.signer_device_id ?? null,
        };
      }
      return { kind: 'valid', proof };
    }
    // responsibility cut (r4 regression lesson): the loader judges AUTHENTICITY — is
    // this signature cryptographically genuine. Authority (key status, revocation
    // timing, trust epochs) is the tier layer's business and it already implements
    // point-in-time semantics precisely. A revoked key's signature is still a true
    // signature; what it EARNS is the tier layer's call. Folding status into the
    // loader destroyed pre-revocation write-time tiers wholesale
    const sigOk = verifyCommitIntentProofCryptographicBinding(proof);
    if (!scopeOk || !sigOk) {
      return {
        kind: 'forged',
        reason: !scopeOk ? 'proof scope mismatch — claims the wrong transaction/space' : 'cryptographic signature invalid',
        claimed_signer: proof.signer_device_id ?? null,
      };
    }
    // active-malice second shape: claims a PINNED identity in this namespace/space scope
    // with key material that contradicts every pinned entry for that scope — genuine
    // signature, false attribution. Scope-filtering and checking all matching entries
    // avoids false-positive forgery when a device has space-specific or rotated keys
    // (xiaoc-r7). Off-book signers are NOT forged (honest foreign replication is
    // indistinguishable) — they degrade in the tier layer as unverified.
    const scopedPins = verify.trustedKeys.filter(
      (k) =>
        k.device_id === proof.signer_device_id &&
        k.namespace_id === verify.namespaceId &&
        (k.space_id === verify.spaceId || k.space_id === undefined),
    );
    if (scopedPins.length > 0 && !scopedPins.some((k) => k.public_key_spki_b64 === proof.public_key_spki_b64)) {
      return {
        kind: 'forged',
        reason: `pinned identity ${proof.signer_device_id} claimed with contradicting key material — false attribution`,
        claimed_signer: proof.signer_device_id ?? null,
      };
    }
    return { kind: 'valid', proof };
  } catch {
    return { kind: 'absent' };
  }
}

/**
 * Derive the trust tier of one memory revision. Downward-only failure semantics: any missing
 * or unverifiable input degrades the tier, never raises it and never throws.
 */
export function deriveMemoryTrustTier(inputs: {
  proof: CommitIntentProofState;
  confirmationProof: ConfirmationProof | undefined;
  decryptedContent: string | null;
  trustedKeys: readonly TrustedDeviceKey[];
  memoryId?: string;
  namespaceId: string;
  spaceId: string;
  ownDeviceId: string;
  delegationCert?: DelegationCertificate;
  operationKind?: string;
  committedAt?: string;
  /**
   * Owner-endorsement facts collected across the scan (r4 endorsement ruling): each entry
   * is a committed mem:endorse record with its commit-proof signer facts. A delegation cert
   * is accepted only when an endorsement exists binding THIS cert_id, signed by the cert's
   * owner key — minting one without the owner key is cryptographically impossible, and a
   * self-endorsed attacker cert delegates only authority the attacker already had.
   */
  endorsements?: ReadonlyArray<{
    cert_id: string;
    delegate_device_id: string;
    owner_device_id: string;
    signer_device_id: string | null;
    signer_public_key_spki_b64: string | null;
    committedAt?: string;
  }>;
}): MemoryTrustEvidence {
  const { proof: proofState, trustedKeys, namespaceId, spaceId, ownDeviceId } = inputs;
  // three-state unwrap: forged and absent both degrade — but forged additionally
  // carries evidence to the surface (the consumer-visible forgery_evidence field)
  const forgedEvidence = proofState.kind === 'forged'
    ? `commit intent proof forged/invalid for claimed signer ${proofState.claimed_signer ?? 'unknown'}: ${proofState.reason}`
    : null;
  const proof = proofState.kind === 'valid' ? proofState.proof : null;
  // NOTE: forged inputs exit through the early return below carrying forgery_evidence —
  // every path past that gate has a VALID proof, so no other return needs the field
  if (!proof || !proof.signer_device_id) {
    // missing cert (incomplete sync) — cannot verify anything beyond presence
    return {
      tier: 'unverified_import',
      signer_device_id: proofState.kind === 'forged' ? proofState.claimed_signer : null,
      key_status: null,
      proof_present: false,
      confirmation_proof_present: inputs.confirmationProof !== undefined,
      ...(forgedEvidence ? { forgery_evidence: forgedEvidence } : {}),
    };
  }
  const signerId = proof.signer_device_id;
  // xiaoc-r7: match verifyCommitIntentProofSignature precedence — prefer space-scoped
  // pins over namespace-wide pins, and within a scope prefer the entry whose key material
  // matches proof.public_key_spki_b64 (so rotated or space-specific keys are never
  // shadowed or falsely flagged revoked by an earlier entry for the same device_id).
  const spacePins = trustedKeys.filter(
    (k) => k.device_id === signerId && k.namespace_id === namespaceId && k.space_id === spaceId,
  );
  const globalPins = trustedKeys.filter(
    (k) => k.device_id === signerId && k.namespace_id === namespaceId && k.space_id === undefined,
  );
  const matchKey = (pins: readonly TrustedDeviceKey[]): TrustedDeviceKey | undefined =>
    (proof.public_key_spki_b64
      ? pins.find((k) => k.public_key_spki_b64 === proof.public_key_spki_b64)
      : undefined) ?? pins[0];
  const ledgerEntry =
    spacePins.length > 0 ? matchKey(spacePins) : matchKey(globalPins);
  const keyStatus = ledgerEntry?.status ?? null;
  const committedAtInput = inputs.committedAt;
  const effectiveStatus = ledgerEntry ? effectiveKeyStatusAt(ledgerEntry, committedAtInput) : null;
  const keyMaterialMatches =
    proof.mode === 'ed25519_signed' &&
    ledgerEntry !== undefined &&
    proof.public_key_spki_b64 !== undefined &&
    ledgerEntry.public_key_spki_b64 === proof.public_key_spki_b64;

  // revoked dominates everything — but only point-in-time: writes committed BEFORE the
  // revocation transition keep their write-time tier (r4-fix; compromise-time is unknowable,
  // but rotation/retirement are the normal paths and retroactive erasure is doctrine suicide)
  if (ledgerEntry && effectiveStatus === 'revoked') {
    return {
      tier: 'revoked_untrusted',
      signer_device_id: signerId,
      key_status: keyStatus,
      proof_present: true,
      confirmation_proof_present: inputs.confirmationProof !== undefined,
    };
  }

  // delegation dominates when a cert rides the payload (docs/memory-sub-delegation-design §4.4):
  // every field of the chain must verify or the shape is evidence-corrupted. Ceremony proofs on
  // delegated writes are ignored by design (A9 — operator upgrade path is rewrite-as-owner,
  // which is semantically more honest: the human takes OVER the memory rather than confirming
  // the distiller's inference).
  const dc = inputs.delegationCert;
  if (dc) {
    const ownerEntryScan = trustedKeys.find(
      (k) =>
        k.device_id === dc.owner_device_id &&
        k.public_key_spki_b64 === dc.owner_public_key_spki_b64 &&
        k.namespace_id === namespaceId &&
        (k.space_id === undefined || k.space_id === spaceId),
    ) ?? trustedKeys.find(
      // owner keys pinned without a space binding still count — pin granularity varies
      (k) =>
        k.device_id === dc.owner_device_id &&
        k.public_key_spki_b64 === dc.owner_public_key_spki_b64,
    );
    const ownerEntry =
      ownerEntryScan && effectiveKeyStatusAt(ownerEntryScan, inputs.committedAt) === 'active'
        ? ownerEntryScan
        : undefined;
    // xiaoc s2 round-9: same instant-comparison defect class — signer-claimed committedAt
    // with crafted precision/offset could string-compare inside the cert window while being
    // numerically outside it. Numeric parse; unparseable evidence does not benefit the signer.
    const committedMs = parseInstantMs(inputs.committedAt);
    const issuedMs = parseInstantMs(dc.issued_at);
    const expiresMs = dc.expires_at === null ? null : parseInstantMs(dc.expires_at);
    // campaign-2 round-13: when the commit violates the causal floor, its signer-claimed
    // time is manipulation evidence, never time evidence — the cert window fails CLOSED.
    // expires_at is otherwise an honest-writer guardrail + audit evidence (revocation is
    // the adversarial termination mechanism) — the causal floor is the adversarial bite
    const timeEvidenceVoid = Boolean((inputs as { clock_evidence_void?: boolean }).clock_evidence_void);
    const timeValid =
      !timeEvidenceVoid &&
      committedMs !== null &&
      issuedMs !== null &&
      committedMs >= issuedMs &&
      (dc.expires_at === null || (expiresMs !== null && committedMs <= expiresMs));
    const chainValid =
      verifyDelegationCertificate(dc) &&
      dc.delegate_device_id === signerId &&
      dc.delegate_public_key_spki_b64 === proof.public_key_spki_b64 &&
      // r4-containment: a certificate whose issuer IS the delegate is a self-minted
      // escalation shape — scan cannot distinguish it from a legitimate one, so the
      // shape itself is evidence-corrupted (probe-empiricized: without this check a
      // delegate mints itself human_authority and rides the critical floor)
      dc.owner_device_id !== dc.delegate_device_id &&
      // endorsement: the cert must be backed by an owner-signed mem:endorse record in
      // committed history — binding cert_id + owner key material. Absent endorsement the
      // cert is an unbacked claim and the chain fails closed
      (inputs.endorsements ?? []).some(
        (e) =>
          e.cert_id === dc.cert_id &&
          e.delegate_device_id === dc.delegate_device_id &&
          e.owner_device_id === dc.owner_device_id &&
          e.signer_device_id === dc.owner_device_id &&
          e.signer_public_key_spki_b64 === dc.owner_public_key_spki_b64,
      ) &&
      ownerEntry !== undefined &&
      Boolean(dc.scope) &&
      typeof dc.scope === 'object' &&
      Array.isArray(dc.scope.namespaces) &&
      Array.isArray(dc.scope.operation_kinds) &&
      TIER_STRENGTH.includes(dc.scope.tier_ceiling) &&
      dc.scope.namespaces.includes(namespaceId) &&
      // round-14 xiaoc addendum: undefined operationKind must fail CLOSED (count as
      // out-of-scope), not skip the check — otherwise a caller omitting the kind
      // laundering-scopes the evidence into full chain validity. Every in-tree caller
      // passes the kind; an absent kind is exactly the corruption the check exists for.
      (inputs.operationKind !== undefined && dc.scope.operation_kinds.includes(inputs.operationKind)) &&
      timeValid &&
      ledgerEntry !== undefined &&
      keyMaterialMatches &&
      effectiveStatus === 'active';
    if (chainValid) {
      // r4-containment: delegation is authority REDUCTION, never full transfer — the
      // ceiling can never exceed owner_delegated regardless of what the cert claims.
      // Scan cannot verify issuer authority (any trusted-active key signs validly),
      // so claims above owner_delegated are capped, never honored: full-authority
      // transfer is key copying and must be done as key copying, not certification.
      let ceiling: MemoryTrustTier =
        dc.scope.tier_ceiling === 'human_authority' || dc.scope.tier_ceiling === 'owner_self'
          ? 'owner_delegated'
          : dc.scope.tier_ceiling;
      // wave-7 P-B signed cap (H1): the remote-mcp channel is an external input face —
      // bytes entering through it can never stand higher than remote_delegated no matter
      // what the cert claims or who signed. Cap only downward: never elevate a weaker
      // ceiling (e.g. unverified_import/revoked_untrusted) up to remote_delegated.
      if (
        dc.scope.channel_class === 'remote-mcp' &&
        TIER_STRENGTH.indexOf(ceiling) > TIER_STRENGTH.indexOf('remote_delegated')
      ) {
        ceiling = 'remote_delegated';
      }
      return {
        tier: ceiling,
        signer_device_id: signerId,
        key_status: keyStatus,
        proof_present: true,
        confirmation_proof_present: inputs.confirmationProof !== undefined,
      };
    }
    return {
      tier: 'unverified_import',
      signer_device_id: signerId,
      key_status: keyStatus,
      proof_present: true,
      confirmation_proof_present: inputs.confirmationProof !== undefined,
    };
  }

  // hardware-bound ceremony (memory-hardware-ceremony-design.md): the assertion is scan-time
  // verifiable committed evidence — physical actuation unforgeable by any software action.
  // Same human_authority tier as typed YES (Q1 ruling) but annotated evidence_kind so audit
  // can distinguish ceremony strength. Replay needs no scan-time nonce state: the challenge
  // binds memory_id+content hash+nonce, so reuse on different content or memory fails the
  // binding equality, and reuse on identical content is semantically the same act.

  // human_authority: operator confirmation proof with VALID signature from a trusted-active
  // signer AND content binding equal to THIS revision's decrypted plaintext hash (xiaob Q1 —
  // the binding equality is the scan-time defense, since nonce consumption is write-time only)
  const cp = inputs.confirmationProof;
  // erasure-confirm branch (wave-4 item 3, v1.0 signed): destruction ceremony proofs
  // can never satisfy content-equality — the content is destroyed, that is the whole
  // point. The scan-time defenses collapse to the dimensions that survive destruction:
  // purpose binding (erasure-confirm only), object binding (memory_id match — cross-memory
  // replay dead), signer/key material match, signature validity. Instance binding and
  // the 24h window were execution-time gates (a legitimately executed destruction must
  // not retroactively degrade) — the tombstone is a fact once committed.
  if (
    cp &&
    cp.purpose === 'erasure-confirm' &&
    inputs.memoryId !== undefined &&
    (cp as { memory_id?: string }).memory_id === inputs.memoryId &&
    ledgerEntry &&
    effectiveStatus === 'active' &&
    keyMaterialMatches &&
    cp.signer_device_id === signerId &&
    cp.public_key_spki_b64 === proof.public_key_spki_b64 &&
    verifyEd25519ProofSignature(cp)
  ) {
    return {
      tier: 'human_authority',
      signer_device_id: signerId,
      key_status: keyStatus,
      proof_present: true,
      confirmation_proof_present: true,
      evidence_kind: 'typed_yes',
    };
  }
  if (
    cp &&
    // reverse-audit Q-1 (xiaoc ruling, probe-empiricized): purpose binding is mandatory.
    // Erasure-confirm proofs sign the DESTROYED plaintext hash — copied into a same-plaintext
    // live write they satisfy every other condition of this branch, laundering a destruction
    // confirmation into a fact ratification. bank.ts write-side declares cross-purpose replay
    // constructively impossible; this branch now enforces the same proposition at scan time.
    // Shape note (evidence-driven refinement): purpose is application-defined and open-ended
    // (core/types.ts — ratification-grade uses in the wild include mns attest AND
    // authorize_instruction), so the closure is a blacklist of the destruction domain,
    // not a one-entry whitelist.
    cp.purpose !== 'erasure-confirm' &&
    inputs.decryptedContent !== null &&
    ledgerEntry &&
    effectiveStatus === 'active' &&
    keyMaterialMatches &&
    cp.signer_device_id === signerId &&
    cp.public_key_spki_b64 === proof.public_key_spki_b64 &&
    cp.content_sha256 === sha256Hex(inputs.decryptedContent) &&
    verifyEd25519ProofSignature(cp)
  ) {
    return {
      tier: 'human_authority',
      signer_device_id: signerId,
      key_status: keyStatus,
      proof_present: true,
      confirmation_proof_present: true,
      evidence_kind: 'typed_yes',
    };
  }

  if (!ledgerEntry || !keyMaterialMatches) {
    return {
      tier: 'unverified_import',
      signer_device_id: signerId,
      key_status: keyStatus,
      proof_present: true,
      confirmation_proof_present: cp !== undefined,
    };
  }
  if (effectiveStatus === 'retired') {
    return {
      tier: 'retired_legacy',
      signer_device_id: signerId,
      key_status: keyStatus,
      proof_present: true,
      confirmation_proof_present: cp !== undefined,
    };
  }
  // active key, no valid operator proof
  if (signerId === ownDeviceId) {
    return {
      tier: 'owner_self',
      signer_device_id: signerId,
      key_status: keyStatus,
      proof_present: true,
      confirmation_proof_present: cp !== undefined,
    };
  }
  return {
    tier: 'device_verified',
    signer_device_id: signerId,
    key_status: keyStatus,
    proof_present: true,
    confirmation_proof_present: cp !== undefined,
  };
}
