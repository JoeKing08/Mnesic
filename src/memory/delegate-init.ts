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
 *   node dist/src/memory/delegate-init.js --home ~/.mns [--days 90] [--ceiling owner_delegated] [--confirm-high-ceiling]
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { loadOrCreateDeviceIdentity, pinTrustedDeviceKey, updateTrustedDeviceKeyStatus, loadTrustedDeviceKeys } from '../profile/local-offline/crypto-keys.js';
import { ensureExclusiveAcl } from '../profile/local-offline/acl-and-fs.js';
import { canonicalJson, newId } from '../core/canonical.js';
import type { DelegationCertificate, MemoryTrustTier } from './trust.js';
import { LocalOfflineEngine } from '../profile/local-offline/txn-engine.js';
import { MemoryBank } from './bank.js';
import { memoryRegistry } from './schema.js';

function writeFileAtomic(filePath: string, data: string, exclusive = false): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.tmp-${process.pid}-${crypto.randomBytes(8).toString('hex')}`;
  const bytes = Buffer.from(data, 'utf8');
  const fd = fs.openSync(tmp, 'wx', 0o600);
  let closed = false;
  try {
    let written = 0;
    while (written < bytes.length) {
      const n = fs.writeSync(fd, bytes, written, bytes.length - written, written);
      if (n <= 0) throw new Error(`short write for ${path.basename(filePath)} (${written}/${bytes.length} bytes)`);
      written += n;
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    closed = true;
    if (exclusive) ensureExclusiveAcl(tmp, 'file');
    fs.renameSync(tmp, filePath);
    if (exclusive) ensureExclusiveAcl(filePath, 'file');
  } catch (err) {
    if (!closed) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
    try { fs.rmSync(tmp, { force: true }); } catch { /* ignore cleanup failure */ }
    throw err;
  }
}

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
  writeFileAtomic(identityPath, JSON.stringify(delegateIdentity, null, 2), true);
  writeFileAtomic(certPath, JSON.stringify(cert, null, 2));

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
  // lineage filter (same ruling): local renewal retires ONLY local-lineage predecessors —
  // bare id-list retirement was a dormant cross-channel killer of every remote pin.
  const predecessors = bank
    .endorsedDelegateIds()
    .filter((id) => id !== cert.delegate_device_id && !id.startsWith('remote-mcp-host-'));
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
export type EgressLevel = 'strict' | 'standard' | 'open';

export function initRemoteChannel(homeDir: string, label: string, options: {
  days?: number;
  nowIso?: string;
  /** xiaoc BITE-1 (proto2 nail-4 graduation): REQUIRED, no default — the operator must
   *  speak the choice at the registration ceremony itself. An unusable implicit default
   *  is not a safe default, it is a rubber-stamp factory: strict-by-default would empty
   *  edge recall (owner_self is the bulk of a personal bank), training operators to
   *  flip config without thinking. Legacy certs missing the field resolve to strict
   *  at load — fail-closed applies to existing channels, new channels are all awake choices. */
  egress: EgressLevel;
}): DelegateInitResult {
  if (!options.egress || !['strict', 'standard', 'open'].includes(options.egress)) {
    throw new Error("--egress is REQUIRED: strict | standard | open — egress level is the operator's explicit ceremony choice (proto2 nail-4); there is no default because defaults get rubber-stamped");
  }
  if (!/^[a-z0-9][a-z0-9-]{0,31}$/.test(label)) {
    throw new Error('label must be lowercase alnum-dash, 1-32 chars — it becomes part of the pinned device id');
  }
  const owner = loadOrCreateDeviceIdentity(homeDir);
  // generational device id (P-E6 red-green, xiaoc ruling): local delegates have minted a
  // fresh identity per ceremony since the beginning — renewal IS rotation, and the pin
  // registry's forward-only doctrine stays intact. Remote channels mirror that shape;
  // the label lives in the cert scope, attribution lineage is the channel_label.
  const deviceId = `remote-mcp-host-${label}${newId('', 4)}`;  // newId('',4) yields '_xxxxxxxx' — generational suffix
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
      // xiaoc BITE-2: egress level lives INSIDE the signed cert — tampering invalidates
      // the signature and load refuses (fail-closed free). Changing the level requires
      // re-running the owner ceremony (supersede re-sign) — a text editor must never be
      // able to edit a security level.
      egress_level: options.egress,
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
  writeFileAtomic(identityPath, JSON.stringify(delegateIdentity, null, 2), true);
  writeFileAtomic(certPath, JSON.stringify(cert, null, 2));

  const engine = new LocalOfflineEngine({ homeDir, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  bank.endorseDelegation(cert);

  // predecessor retirement WITH LINEAGE FILTER (xiaoc ruling — dormant cross-channel
  // killer fix): retire only SAME-LINEAGE predecessors (same channel_label remote pins).
  // Endorsement history mixes local delegates and every remote label — retiring by bare
  // id-list lets one lineage's renewal silently kill another lineage's live channel.
  const predecessors = bank
    .endorsedDelegateIds()
    .filter((id) => id !== cert.delegate_device_id && id.startsWith(`remote-mcp-host-${label}_`));
  const registryKeys = loadTrustedDeviceKeys(homeDir).keys;
  for (const prev of predecessors) {
    const pin = registryKeys.find((k) => k.device_id === prev && k.namespace_id === 'memory');
    if (pin && pin.status === 'active') {
      updateTrustedDeviceKeyStatus(homeDir, prev, 'memory', 'retired');
    }
  }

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
  if (!/^[a-z0-9][a-z0-9-]{0,31}$/.test(label)) {
    throw new Error(`remote channel label '${label}' is invalid — must be lowercase alnum-dash, 1-32 chars`);
  }
  const dir = path.join(homeDir, 'delegate');
  const identityPath = path.join(dir, `remote-mcp-${label}-identity.json`);
  const certPath = path.join(dir, `remote-mcp-${label}-cert.json`);
  if (!fs.existsSync(identityPath) || !fs.existsSync(certPath)) {
    throw new Error(
      `remote channel '${label}' not initialized — run: mns sync remote-init --home <dir> --label ${label}`,
    );
  }
  const owner = loadOrCreateDeviceIdentity(homeDir);
  const identity = JSON.parse(fs.readFileSync(identityPath, 'utf8'));
  const cert = JSON.parse(fs.readFileSync(certPath, 'utf8')) as DelegationCertificate;
  // load-time signature verification (proto2 nail-4 graduation + xiaoc-r4 owner-key pinning):
  // egress level security depends on cert integrity bound to THIS home's actual owner key —
  // never trust a self-claimed owner_public_key_spki_b64 inside the cert file, or an editor
  // could swap in their own keypair and re-sign egress_level='open'. Fail closed, loudly.
  if (cert.owner_device_id !== owner.device_id || cert.owner_public_key_spki_b64 !== owner.public_key_spki_b64) {
    throw new Error(
      `remote channel '${label}' cert owner key mismatch — cert claims owner '${cert.owner_device_id}' ` +
        `instead of local owner '${owner.device_id}'. Refusing self-signed/foreign cert: re-run mns sync remote-init.`,
    );
  }
  const scope = cert.scope as { channel_class?: string; channel_label?: string } | undefined;
  if (
    cert.delegate_device_id !== identity.device_id ||
    cert.delegate_public_key_spki_b64 !== identity.public_key_spki_b64 ||
    scope?.channel_class !== 'remote-mcp' ||
    scope?.channel_label !== label
  ) {
    throw new Error(
      `remote channel '${label}' cert identity/scope binding mismatch — refusing tampered or swapped channel files.`,
    );
  }
  const { signature_b64, ...unsigned } = cert;
  const ownerPub = crypto.createPublicKey({
    key: Buffer.from(owner.public_key_spki_b64, 'base64'),
    format: 'der',
    type: 'spki',
  });
  const ok = typeof signature_b64 === 'string' && crypto.verify(null, Buffer.from(canonicalJson(unsigned), 'utf8'), ownerPub, Buffer.from(signature_b64, 'base64'));
  if (!ok) {
    throw new Error(
      `remote channel '${label}' cert signature INVALID — the certificate was tampered with after signing ` +
        '(egress level or scope edited?). A text editor must never edit a security level: re-run mns sync remote-init to re-mint through the owner ceremony.',
    );
  }
  return { identity, cert };
}

/** resolve the egress level of a channel cert — legacy certs missing the signed field
 *  resolve to strict (fail-closed applies to existing channels; new channels are awake choices). */
export function resolveEgressLevel(cert: DelegationCertificate): EgressLevel {
  const level = (cert.scope as { egress_level?: string }).egress_level;
  return level === 'standard' || level === 'open' ? level : 'strict';
}

export function loadDelegation(homeDir: string): {
  identity: { device_id: string; public_key_spki_b64: string; private_key_pkcs8_b64: string; created_at: string };
  cert: DelegationCertificate;
} | null {
  const identityPath = path.join(homeDir, 'delegate', 'delegate-identity.json');
  const certPath = path.join(homeDir, 'delegate', 'delegate-cert.json');
  if (!fs.existsSync(identityPath) || !fs.existsSync(certPath)) return null;
  try {
    const identity = JSON.parse(fs.readFileSync(identityPath, 'utf8')) as {
      device_id?: unknown;
      public_key_spki_b64?: unknown;
      private_key_pkcs8_b64?: unknown;
      created_at?: unknown;
    };
    const cert = JSON.parse(fs.readFileSync(certPath, 'utf8')) as DelegationCertificate;
    if (
      !identity ||
      typeof identity !== 'object' ||
      typeof identity.device_id !== 'string' ||
      typeof identity.public_key_spki_b64 !== 'string' ||
      typeof identity.private_key_pkcs8_b64 !== 'string' ||
      !cert ||
      typeof cert !== 'object' ||
      typeof cert.signature_b64 !== 'string'
    ) {
      return null;
    }
    const owner = loadOrCreateDeviceIdentity(homeDir);
    if (
      cert.owner_device_id !== owner.device_id ||
      cert.owner_public_key_spki_b64 !== owner.public_key_spki_b64 ||
      cert.delegate_device_id !== identity.device_id ||
      cert.delegate_public_key_spki_b64 !== identity.public_key_spki_b64
    ) {
      console.error('delegate-init: refusing delegate cert with owner/delegate identity or key mismatch');
      return null;
    }
    const { signature_b64, ...unsigned } = cert;
    const ownerPub = crypto.createPublicKey({
      key: Buffer.from(owner.public_key_spki_b64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    const ok = crypto.verify(
      null,
      Buffer.from(canonicalJson(unsigned), 'utf8'),
      ownerPub,
      Buffer.from(signature_b64, 'base64'),
    );
    if (!ok) {
      console.error('delegate-init: refusing delegate cert with invalid owner signature');
      return null;
    }
    return {
      identity: identity as { device_id: string; public_key_spki_b64: string; private_key_pkcs8_b64: string; created_at: string },
      cert,
    };
  } catch {
    return null;
  }
}

function cliFlagValue(argv: string[], flag: string): string | undefined {
  const idx = argv.indexOf(flag);
  if (idx < 0 || idx + 1 >= argv.length) return undefined;
  const val = argv[idx + 1];
  return val.startsWith('--') ? undefined : val;
}

const invokedDirectly = process.argv[1]?.replace(/\\/g, '/').includes('memory/delegate-init');
if (invokedDirectly) {
  const home = cliFlagValue(process.argv, '--home') ?? path.join(process.env.HOME ?? process.env.USERPROFILE ?? '.', '.mns');
  const daysRaw = cliFlagValue(process.argv, '--days');
  const neverExpires = process.argv.includes('--never-expires');
  const days = daysRaw !== undefined ? Number(daysRaw) : 90;
  if (!neverExpires && (!Number.isFinite(days) || days <= 0)) {
    process.stderr.write('delegate-init failed: --days must be a positive number (or pass --never-expires)\n');
    process.exit(1);
  }
  const ceiling = cliFlagValue(process.argv, '--ceiling') as MemoryTrustTier | undefined;
  try {
    const r = initDelegate(home, { days: neverExpires ? 0 : days, ...(ceiling ? { ceiling } : {}) });
    process.stdout.write(`delegate ${r.delegate_device_id} initialized, cert ${r.cert_id}, expires ${r.expires_at ?? 'never'}\n`);
  } catch (err) {
    process.stderr.write(`delegate-init failed: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  }
}
