#!/usr/bin/env node
/**
 * delegate-init — the operator ceremony that births a distiller sub-identity.
 *
 * One-time, operator-present operation: generates the delegate Ed25519 keypair,
 * signs the delegation certificate with the OWNER device key, pins the delegate
 * in the trusted-keys registry, and writes the identity+cert where the distiller
 * can pick them up. After this, distiller writes are scan-time distinguishable
 * from owner writes — the owner-local verification-grade trust demotion (F2 fix).
 *
 * Usage:
 *   node dist/src/memory/delegate-init.js --home ~/.thp-memory [--days 90] [--ceiling owner_delegated] [--confirm-high-ceiling]
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { loadOrCreateDeviceIdentity, pinTrustedDeviceKey, updateTrustedDeviceKeyStatus, loadTrustedDeviceKeys } from '../profile/local-offline/crypto-keys.js';
import { canonicalJson, newId } from '../core/canonical.js';
import type { DelegationCertificate, MemoryTrustTier } from './trust.js';
import { LocalOfflineEngine } from '../profile/local-offline/txn-engine.js';
import { MemoryBank } from './bank.js';
import { memoryRegistry } from './schema.js';

export interface DelegateInitResult {
  delegate_device_id: string;
  cert_id: string;
  expires_at: string | null;
  identity_path: string;
  cert_path: string;
}

export function initDelegate(homeDir: string, options: {
  days?: number;
  ceiling?: MemoryTrustTier;
  nowIso?: string;
} = {}): DelegateInitResult {
  // r4-containment consequence: ceiling is fixed, not an option. Scan-time derivation
  // hard-caps anything above owner_delegated regardless of what the cert claims, so a
  // configurable ceiling could only ever be a lie about what the cert will do. Full-authority
  // delegation does not exist: needing owner_self means rewrite-as-owner via YES/NO.
  const ceiling: MemoryTrustTier = 'owner_delegated';
  if (options.ceiling && options.ceiling !== 'owner_delegated') {
    throw new Error(
      `ceiling '${options.ceiling}' is not certifiable — derivation hard-caps everything above owner_delegated; ` +
      'issuing such a cert would mint a lie. Use rewrite-as-owner (YES/NO ceremony) instead',
    );
  }
  const owner = loadOrCreateDeviceIdentity(homeDir);

  // delegate keypair — raw ed25519, stored outside the owner's key tree (physical
  // isolation is semantic isolation: no delegate key material on machines that don't distill)
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const delegateIdentity = {
    device_id: newId('dev', 8),
    public_key_spki_b64: Buffer.from(publicKey.export({ type: 'spki', format: 'der' })).toString('base64'),
    private_key_pkcs8_b64: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'der' })).toString('base64'),
    created_at: new Date().toISOString(),
  };

  const nowIso = options.nowIso ?? new Date().toISOString();
  const expiresAt = options.days && options.days > 0
    ? new Date(Date.parse(nowIso) + options.days * 86400000).toISOString()
    : null;
  const unsigned = {
    schema_version: 1 as const,
    cert_id: newId('delg', 8),
    delegate_device_id: delegateIdentity.device_id,
    delegate_public_key_spki_b64: delegateIdentity.public_key_spki_b64,
    owner_device_id: owner.device_id,
    owner_public_key_spki_b64: owner.public_key_spki_b64,
    scope: {
      namespaces: ['memory'],
      // mem:projection included (round-13): compression is the distiller's primary workflow
      // — a cert without it mints projections that scan as unverified_import (round-7's
      // delegation plumbing would be operationally dead). Renewal path for already-issued
      // certs: re-run this ceremony; the predecessor pin retires automatically
      // campaign-2 round-16: mem:pending-erasure must be in scope or every delegated
      // erasure REQUEST derives unverified under the petition-gate trust filter — the
      // round-13 lesson class (cert scope missing the kind = fix dead in deployment)
      operation_kinds: ['mem:write', 'mem:update', 'mem:projection', 'mem:forget', 'mem:pending-erasure'],
      tier_ceiling: ceiling,
    },
    issued_at: nowIso,
    expires_at: expiresAt,
    revocation_check: 'trusted-keys-presence' as const,
  };
  const ownerPriv = crypto.createPrivateKey({
    key: Buffer.from(owner.private_key_pkcs8_b64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const signature = crypto.sign(null, Buffer.from(canonicalJson(unsigned), 'utf8'), ownerPriv);
  const cert: DelegationCertificate = { ...unsigned, signature_b64: signature.toString('base64') };

  // pin the delegate in trusted keys — commit proofs signed by it must verify at fsck,
  // and revocation becomes the standard forward-only status transition (A4 semantics)
  // no encryption keypair pinned (round-14): the delegate signs but never RECEIVES wrapped
  // keys — pinning an empty-string encryption_public_key_spki_b64 was a semantic lie that
  // defeated the field's optionality (presence-as-empty) and the 'as never' cast masked it.
  // Absent means absent; the field is optional precisely for signing-only identities.
  pinTrustedDeviceKey(homeDir, {
    device_id: delegateIdentity.device_id,
    public_key_spki_b64: delegateIdentity.public_key_spki_b64,
    namespace_id: 'memory',
    space_id: 'bank',
    status: 'active',
  });

  const dir = path.join(homeDir, 'delegate');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const identityPath = path.join(dir, 'delegate-identity.json');
  const certPath = path.join(dir, 'delegate-cert.json');
  fs.writeFileSync(identityPath, JSON.stringify(delegateIdentity, null, 2), { mode: 0o600 });
  fs.writeFileSync(certPath, JSON.stringify(cert, null, 2), { mode: 0o600 });

  // r4 endorsement ruling: commit the owner-signed mem:endorse record as part of the
  // ceremony itself — scan accepts the cert only when this endorsement exists in history.
  // Signed by the ephemeral engine's identity, which IS the owner key on this node, so the
  // endorsement is unforgeable; without it every delegated write degrades to unverified_import.
  const engine = new LocalOfflineEngine({ homeDir, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  bank.endorseDelegation(cert);

  // predecessor retirement (r12 self-scan): re-running this ceremony (routine renewal at
  // expiry) previously left every PRIOR delegate pinned active — stale live pins whose key
  // material may survive in backups, each a valid delegated write path the operator believes
  // dead. Endorsement history is the only durable record of past delegate ids (the cert files
  // are overwritten each run), so retire exactly the endorsed-and-still-active predecessors.
  const predecessors = bank.endorsedDelegateIds().filter((id) => id !== cert.delegate_device_id);
  const registry = loadTrustedDeviceKeys(homeDir).keys;
  for (const prev of predecessors) {
    const pin = registry.find((k) => k.device_id === prev && k.namespace_id === 'memory');
    if (pin && pin.status === 'active') {
      updateTrustedDeviceKeyStatus(homeDir, prev, 'memory', 'retired');
    }
  }

  return {
    delegate_device_id: delegateIdentity.device_id,
    cert_id: cert.cert_id,
    expires_at: expiresAt,
    identity_path: identityPath,
    cert_path: certPath,
  };
}


/**
 * wave-7 P-B: birth a remote-MCP channel identity. The channel is an external input
 * face with no device identity of its own — writes entering through it are signed by
 * this delegate key and capped at remote_delegated by mechanism (trust.ts H1 cap),
 * never higher, no matter what any cert claims. One identity per label so audit
 * attribution keeps channel granularity (M2): which conduit a write arrived through
 * is exactly the label on its signer's device id.
 */
export function initRemoteChannel(homeDir: string, label: string, options: {
  days?: number;
  nowIso?: string;
} = {}): DelegateInitResult {
  if (!/^[a-z0-9][a-z0-9-]{0,31}$/.test(label)) {
    throw new Error('label must be lowercase alnum-dash, 1-32 chars — it becomes part of the pinned device id');
  }
  const owner = loadOrCreateDeviceIdentity(homeDir);
  const deviceId = `remote-mcp-host-${label}`;
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const delegateIdentity = {
    device_id: deviceId,
    public_key_spki_b64: Buffer.from(publicKey.export({ type: 'spki', format: 'der' })).toString('base64'),
    private_key_pkcs8_b64: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'der' })).toString('base64'),
    created_at: new Date().toISOString(),
  };
  const nowIso = options.nowIso ?? new Date().toISOString();
  const expiresAt = options.days && options.days > 0
    ? new Date(Date.parse(nowIso) + options.days * 86400000).toISOString()
    : null;
  const unsigned = {
    schema_version: 1 as const,
    cert_id: newId('delg', 8),
    delegate_device_id: deviceId,
    delegate_public_key_spki_b64: delegateIdentity.public_key_spki_b64,
    owner_device_id: owner.device_id,
    owner_public_key_spki_b64: owner.public_key_spki_b64,
    scope: {
      namespaces: ['memory'],
      operation_kinds: ['mem:write', 'mem:update', 'mem:projection', 'mem:forget', 'mem:pending-erasure'],
      tier_ceiling: 'remote_delegated' as MemoryTrustTier,
      channel_class: 'remote-mcp' as const,
      channel_label: label,
    },
    issued_at: nowIso,
    expires_at: expiresAt,
    revocation_check: 'trusted-keys-presence' as const,
  };
  const ownerPriv = crypto.createPrivateKey({
    key: Buffer.from(owner.private_key_pkcs8_b64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const signature = crypto.sign(null, Buffer.from(canonicalJson(unsigned), 'utf8'), ownerPriv);
  const cert: DelegationCertificate = { ...unsigned, signature_b64: signature.toString('base64') };

  pinTrustedDeviceKey(homeDir, {
    device_id: deviceId,
    public_key_spki_b64: delegateIdentity.public_key_spki_b64,
    namespace_id: 'memory',
    space_id: 'bank',
    status: 'active',
  });

  const dir = path.join(homeDir, 'delegate');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const identityPath = path.join(dir, `remote-mcp-${label}-identity.json`);
  const certPath = path.join(dir, `remote-mcp-${label}-cert.json`);
  fs.writeFileSync(identityPath, JSON.stringify(delegateIdentity, null, 2), { mode: 0o600 });
  fs.writeFileSync(certPath, JSON.stringify(cert, null, 2), { mode: 0o600 });

  const engine = new LocalOfflineEngine({ homeDir, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  bank.endorseDelegation(cert);

  return {
    delegate_device_id: deviceId,
    cert_id: cert.cert_id,
    expires_at: expiresAt,
    identity_path: identityPath,
    cert_path: certPath,
  };
}

export function loadRemoteChannel(homeDir: string, label: string): {
  identity: { device_id: string; public_key_spki_b64: string; private_key_pkcs8_b64: string; created_at: string };
  cert: DelegationCertificate;
} {
  const dir = path.join(homeDir, 'delegate');
  const identityPath = path.join(dir, `remote-mcp-${label}-identity.json`);
  const certPath = path.join(dir, `remote-mcp-${label}-cert.json`);
  if (!fs.existsSync(identityPath) || !fs.existsSync(certPath)) {
    throw new Error(
      `remote channel '${label}' not initialized — run: memory-sync remote-init --home <dir> --label ${label}`,
    );
  }
  return {
    identity: JSON.parse(fs.readFileSync(identityPath, 'utf8')),
    cert: JSON.parse(fs.readFileSync(certPath, 'utf8')),
  };
}

export function loadDelegation(homeDir: string): {
  identity: { device_id: string; public_key_spki_b64: string; private_key_pkcs8_b64: string; created_at: string };
  cert: DelegationCertificate;
} | null {
  const identityPath = path.join(homeDir, 'delegate', 'delegate-identity.json');
  const certPath = path.join(homeDir, 'delegate', 'delegate-cert.json');
  if (!fs.existsSync(identityPath) || !fs.existsSync(certPath)) return null;
  try {
    return {
      identity: JSON.parse(fs.readFileSync(identityPath, 'utf8')),
      cert: JSON.parse(fs.readFileSync(certPath, 'utf8')),
    };
  } catch {
    return null;
  }
}

const invokedDirectly = process.argv[1]?.replace(/\\/g, '/').includes('memory/delegate-init');
if (invokedDirectly) {
  const homeIdx = process.argv.indexOf('--home');
  const home = homeIdx >= 0 ? process.argv[homeIdx + 1] : path.join(process.env.HOME ?? process.env.USERPROFILE ?? '.', '.thp-memory');
  const daysIdx = process.argv.indexOf('--days');
  const neverExpires = process.argv.includes('--never-expires');
  const days = daysIdx >= 0 ? Number(process.argv[daysIdx + 1]) : 90;
  const ceilIdx = process.argv.indexOf('--ceiling');
  const ceiling = ceilIdx >= 0 ? process.argv[ceilIdx + 1] as MemoryTrustTier : undefined;
  try {
    const r = initDelegate(home, { ...(neverExpires ? { never_expires: true } : { days }), ...(ceiling ? { ceiling } : {}) });
    process.stdout.write(`delegate ${r.delegate_device_id} initialized, cert ${r.cert_id}, expires ${r.expires_at ?? 'never'}\n`);
  } catch (err) {
    process.stderr.write(`delegate-init failed: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  }
}
