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
