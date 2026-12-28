/**
 * Dual-shape readers for committed transaction certificate files.
 *
 * Layout evolution (shard consolidation phase 3, measured in pca-bench: every committed
 * transaction used to cost three immutable files — shard + manifest + cert — each paying
 * the full publish ceremony): new transactions embed the manifest inside the certificate
 * file as a wrapper `{ certificate, embedded_manifest }`, eliminating the separate
 * `.manifest.json` publication. The certificate object itself is unchanged — the wrapper
 * is a file-layout concern, not a type change.
 *
 * Readers must accept BOTH shapes forever: old committed transactions (and transactions
 * written by the online-consensus / shared-log-cloud-object profiles, which still publish
 * the pair) carry a bare certificate in `.finalized.json` plus a separate `.manifest.json`.
 * The immutable-ledger doctrine means old-shape files never go away.
 */
import fs from 'node:fs';
import path from 'node:path';
import type { TransactionFinalizationCertificate, TransactionManifest } from '../../core/types.js';
import { canonicalSha256 } from '../../core/canonical.js';

export interface CertFilePayload {
  cert: TransactionFinalizationCertificate;
  /** present only in the new wrapper shape — null means the manifest lives in the separate file */
  embeddedManifest: TransactionManifest | null;
}

export function parseCertFilePayload(raw: string): CertFilePayload {
  const parsed: unknown = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('committed certificate file must be a JSON object');
  }
  const obj = parsed as Record<string, unknown>;
  if ('certificate' in obj) {
    if (!obj.certificate || typeof obj.certificate !== 'object' || Array.isArray(obj.certificate)) {
      throw new Error('committed certificate wrapper has invalid certificate field');
    }
    const emb = obj.embedded_manifest;
    if (emb !== undefined && emb !== null && (typeof emb !== 'object' || Array.isArray(emb))) {
      throw new Error('committed certificate wrapper has invalid embedded_manifest field');
    }
    return {
      cert: obj.certificate as TransactionFinalizationCertificate,
      embeddedManifest: (emb as TransactionManifest | undefined | null) ?? null,
    };
  }
  return { cert: obj as unknown as TransactionFinalizationCertificate, embeddedManifest: null };
}

function isSafeTxnId(txnId: string): boolean {
  return (
    typeof txnId === 'string' &&
    txnId.length > 0 &&
    txnId !== '.' &&
    txnId !== '..' &&
    !txnId.includes('/') &&
    !txnId.includes('\\') &&
    !txnId.includes('..') &&
    !txnId.includes(':') &&
    !txnId.includes('\0')
  );
}

/** reads the certificate for a committed transaction, or null when absent */
export function readCommittedCert(
  txnsCommittedDir: string,
  txnId: string,
): CertFilePayload | null {
  if (!isSafeTxnId(txnId)) return null;
  const certPath = path.join(txnsCommittedDir, `${txnId}.finalized.json`);
  if (!fs.existsSync(certPath)) return null;
  return parseCertFilePayload(fs.readFileSync(certPath, 'utf8'));
}

/**
 * reads the manifest for a committed transaction regardless of layout shape:
 * embedded in the wrapper certificate file when present, separate `.manifest.json`
 * otherwise. null when neither exists.
 */
export function readCommittedManifest(
  txnsCommittedDir: string,
  txnId: string,
): TransactionManifest | null {
  if (!isSafeTxnId(txnId)) return null;
  const payload = readCommittedCert(txnsCommittedDir, txnId);
  if (payload?.embeddedManifest) return payload.embeddedManifest;
  const manifestPath = path.join(txnsCommittedDir, `${txnId}.manifest.json`);
  if (!fs.existsSync(manifestPath)) return null;
  const parsed: unknown = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`committed manifest file for ${txnId} must be a JSON object`);
  }
  return parsed as TransactionManifest;
}

/**
 * Scan-time digest binding (xiaoc shard3-review finding): consumers that grant trust effects
 * from committed artifacts at scan time — before/outside fsck deep verification — must check
 * the manifest they trust IS the one the certificate pins. The check is three-way:
 * cert.manifest_hash === manifest.manifest_hash === digest(unsigned manifest). Anything less
 * lets a rewritten manifest (cert untouched) launder forged content into scan-time trust.
 */
export function certBindsManifest(
  cert: { manifest_hash?: unknown } | null | undefined,
  manifest: Record<string, unknown> | null | undefined,
): boolean {
  if (!cert || typeof cert !== 'object' || Array.isArray(cert) || !manifest || typeof manifest !== 'object' || Array.isArray(manifest)) return false;
  const { manifest_hash: scannedHash, ...unsignedManifest } = manifest;
  return (
    typeof scannedHash === 'string' &&
    /^[0-9a-f]{64}$/.test(scannedHash) &&
    cert.manifest_hash === scannedHash &&
    canonicalSha256(unsignedManifest) === scannedHash
  );
}
