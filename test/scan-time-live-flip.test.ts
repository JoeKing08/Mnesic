/**
 * wave-5 bench item: scan-time derivation live-flip probe (piggyback acceptance
 * criterion 5, xiaoc signed). The read-time derivation property must be LIVE visible:
 * the SAME write, scanned before and after revocation evidence arrives, flips tier
 * with zero rewriting — evidence late-arrival healing is a scan-time fact, not a
 * data-migration fact. This is the property the whole retroactive-precision design
 * stands on: if derivation were write-time-cached, no flip could ever happen.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { canonicalJson, newId } from '../src/core/canonical.js';
import { loadTrustedDeviceKeys, saveTrustedDeviceKeys } from '../src/profile/local-offline/crypto-keys.js';
import { initDelegate, loadDelegation } from '../src/memory/delegate-init.js';
import { pinTrustedDeviceKey } from '../src/profile/local-offline/crypto-keys.js';

function homeOf(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mns-liveflip-${label}-`));
}

test('scan-time live flip: compromise-window write flips owner_delegated → revoked_untrusted when backdated revocation evidence arrives — zero rewriting', async () => {
  const home = homeOf('flip');
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  const del = initDelegate(home, { days: 90 });
  const delegation = loadDelegation(home);
  assert.ok(delegation);
  pinTrustedDeviceKey(home, {
    device_id: del.delegate_device_id,
    public_key_spki_b64: (delegation!.identity as { public_key_spki_b64: string }).public_key_spki_b64,
    namespace_id: 'memory',
    status: 'active',
    key_class: 'signing',
    pinned_txn_ids: [],
  } as never);
  bank.endorseDelegation(delegation!.cert as never);

  // T3: attacker (or honest process) writes during what will LATER be known as the
  // compromise window — at scan time right now, no revocation evidence exists anywhere
  const written = bank.write({
    content: 'written during compromise window',
    importance: 500,
    category: 'inference',
    delegation: { identity: delegation!.identity as never, cert: delegation!.cert as never },
  });
  const tierBefore = bank.read(written.memory_id)?.trust_tier;
  assert.equal(tierBefore, 'owner_delegated', 'pre-evidence scan: write derives its apparent tier');

  // evidence arrives (federation sync of the revocation transition — backdated to the
  // compromise moment T2 which PREDATES the write). Test-level honesty: federation
  // transitions carry their own issue timestamps, so injecting the backdated transition
  // into status_history is exactly what evidence replication does — not a fixture hack.
  const reg = loadTrustedDeviceKeys(home);
  const key = reg.keys.find((k) => k.device_id === del.delegate_device_id);
  assert.ok(key);
  const compromiseT2 = new Date(Date.now() - 60_000).toISOString(); // one minute ago — before the write
  key!.status = 'revoked';
  key!.status_history = [...(key!.status_history ?? []), { status: 'revoked', at: compromiseT2 }];
  saveTrustedDeviceKeys(home, reg);

  // SAME write, scanned again — the tier must flip live. No rewrite, no migration,
  // no rebuilding: derivation is read-time or the whole design is a lie.
  const tierAfter = bank.read(written.memory_id)?.trust_tier;
  assert.equal(
    tierAfter,
    'revoked_untrusted',
    `live flip required: evidence arrival must re-grade existing scan results (got ${tierAfter}) — ` +
    'write-time-cached derivation would leave the compromised write permanently laundered',
  );
  fs.rmSync(home, { recursive: true, force: true });
});

test('scan-time live flip counterpart: pre-compromise honest write does NOT flip — precision cutting is exact, not collective punishment', async () => {
  const home = homeOf('noflip');
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  const del = initDelegate(home, { days: 90 });
  const delegation = loadDelegation(home);
  assert.ok(delegation);
  pinTrustedDeviceKey(home, {
    device_id: del.delegate_device_id,
    public_key_spki_b64: (delegation!.identity as { public_key_spki_b64: string }).public_key_spki_b64,
    namespace_id: 'memory',
    status: 'active',
    key_class: 'signing',
    pinned_txn_ids: [],
  } as never);
  bank.endorseDelegation(delegation!.cert as never);

  // honest write BEFORE the compromise window
  const written = bank.write({
    content: 'honest write before compromise',
    importance: 500,
    category: 'inference',
    delegation: { identity: delegation!.identity as never, cert: delegation!.cert as never },
  });
  assert.equal(bank.read(written.memory_id)?.trust_tier, 'owner_delegated');

  // revocation backdated to a compromise moment AFTER the honest write — the write
  // predates the compromise, so it must survive: retroactive collective amnesia is
  // doctrine suicide (core/types.ts), and the scan-time read must prove it live
  const reg = loadTrustedDeviceKeys(home);
  const key = reg.keys.find((k) => k.device_id === del.delegate_device_id);
  const compromiseAfterWrite = new Date(Date.now() + 60_000).toISOString(); // future — after the write
  key!.status = 'revoked';
  key!.status_history = [...(key!.status_history ?? []), { status: 'revoked', at: compromiseAfterWrite }];
  saveTrustedDeviceKeys(home, reg);

  assert.equal(
    bank.read(written.memory_id)?.trust_tier,
    'owner_delegated',
    'pre-compromise honest write must NOT flip — collective punishment is the doctrine suicide this machine exists to prevent',
  );
  fs.rmSync(home, { recursive: true, force: true });
});

test('xiaoc-r8-audit: trust.ts guards loadCommitIntentProof traversal, order-independent status_history & remote-mcp downward-only cap', async () => {
  const { loadCommitIntentProof, effectiveKeyStatusAt, deriveMemoryTrustTier } = await import('../src/memory/trust.js');
  const { signCanonicalObject } = await import('../src/profile/local-offline/crypto-keys.js');

  // 1. loadCommitIntentProof refuses traversal txnId
  assert.deepEqual(
    loadCommitIntentProof('C:\\nonexistent', '../escape', { trustedKeys: [], namespaceId: 'memory', spaceId: 'bank' }),
    { kind: 'absent' },
  );
  assert.deepEqual(
    loadCommitIntentProof('C:\\nonexistent', 'a/b', { trustedKeys: [], namespaceId: 'memory', spaceId: 'bank' }),
    { kind: 'absent' },
  );

  // 2. effectiveKeyStatusAt is order-independent when status_history is unsorted
  const unsortedEntry = {
    device_id: 'dev_unsorted',
    namespace_id: 'memory',
    public_key_spki_b64: 'k',
    status: 'revoked' as const,
    pinned_at: '2026-01-01T00:00:00.000Z',
    pinned_txn_ids: [],
    status_history: [
      { status: 'revoked' as const, at: '2026-06-01T00:00:00.000Z' },
      { status: 'retired' as const, at: '2026-03-01T00:00:00.000Z' },
    ],
  };
  assert.equal(effectiveKeyStatusAt(unsortedEntry, '2026-07-01T00:00:00.000Z'), 'revoked');
  assert.equal(effectiveKeyStatusAt(unsortedEntry, '2026-04-01T00:00:00.000Z'), 'retired');

  // 3. remote-mcp channel_class caps downward only — never elevates unverified_import to remote_delegated
  const home = homeOf('r8cap');
  const delHome = homeOf('r8del');
  try {
    const ownerEng = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
    const delEng = new LocalOfflineEngine({ homeDir: delHome, registry: memoryRegistry() });
    const unsignedCert = {
      schema_version: 1 as const,
      cert_id: 'cert_r8_weak',
      delegate_device_id: delEng.identity.device_id,
      delegate_public_key_spki_b64: delEng.identity.public_key_spki_b64,
      owner_device_id: ownerEng.identity.device_id,
      owner_public_key_spki_b64: ownerEng.identity.public_key_spki_b64,
      scope: {
        namespaces: ['memory'],
        operation_kinds: ['mem:write'],
        tier_ceiling: 'unverified_import' as const,
        channel_class: 'remote-mcp' as const,
      },
      issued_at: '2026-01-01T00:00:00.000Z',
      expires_at: null,
      revocation_check: 'trusted-keys-presence' as const,
    };
    const signedCert = signCanonicalObject(ownerEng.identity, unsignedCert);
    const trustedKeys = [
      {
        device_id: ownerEng.identity.device_id,
        namespace_id: 'memory',
        public_key_spki_b64: ownerEng.identity.public_key_spki_b64,
        status: 'active' as const,
        pinned_at: '2026-01-01T00:00:00.000Z',
        pinned_txn_ids: [],
      },
      {
        device_id: delEng.identity.device_id,
        namespace_id: 'memory',
        public_key_spki_b64: delEng.identity.public_key_spki_b64,
        status: 'active' as const,
        pinned_at: '2026-01-01T00:00:00.000Z',
        pinned_txn_ids: [],
      },
    ];
    const derived = deriveMemoryTrustTier({
      proof: {
        kind: 'valid',
        proof: {
          mode: 'ed25519',
          txn_id: 'txn_r8',
          namespace_id: 'memory',
          space_id: 'bank',
          signer_device_id: delEng.identity.device_id,
          public_key_spki_b64: delEng.identity.public_key_spki_b64,
          signature_b64: 'sig',
        } as never,
      },
      confirmationProof: undefined,
      decryptedContent: 'hello',
      trustedKeys,
      namespaceId: 'memory',
      spaceId: 'bank',
      ownDeviceId: ownerEng.identity.device_id,
      delegationCert: signedCert,
      operationKind: 'mem:write',
      committedAt: '2026-02-01T00:00:00.000Z',
      endorsements: [
        {
          cert_id: 'cert_r8_weak',
          delegate_device_id: delEng.identity.device_id,
          owner_device_id: ownerEng.identity.device_id,
          signer_device_id: ownerEng.identity.device_id,
          signer_public_key_spki_b64: ownerEng.identity.public_key_spki_b64,
        },
      ],
    });
    assert.equal(derived.tier, 'unverified_import', 'remote-mcp must never elevate unverified_import up to remote_delegated');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(delHome, { recursive: true, force: true });
  }
});
