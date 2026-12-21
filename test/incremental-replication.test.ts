/**
 * Incremental replication probes — the stall family (wave-8 P-W1′ discovery).
 * First-write replication was the only shape ever probe-locked; second-and-later
 * appends to unsealed shards silently stalled forever (waterline amnesia across
 * receiver reconstructions). These probes lock the fix.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { Orchestrator } from '../src/profile/local-offline/orchestration.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { pinTrustedDeviceKey } from '../src/profile/local-offline/crypto-keys.js';
import { recordGenesisCeremony, activationIgnition } from '../src/memory/activation.js';

function setupPair() {
  const hA = fs.mkdtempSync(path.join(os.tmpdir(), 'incA-'));
  const hB = fs.mkdtempSync(path.join(os.tmpdir(), 'incB-'));
  const engA = new LocalOfflineEngine({ homeDir: hA, registry: memoryRegistry() });
  const bankA = new MemoryBank(engA);
  const idA = engA.identity.device_id;
  const engB = new LocalOfflineEngine({ homeDir: hB, registry: memoryRegistry() });
  const idB = engB.identity.device_id;
  fs.writeFileSync(path.join(hA, 'federation.json'), JSON.stringify({ peers: [{ peer_device_id: idB, egress_dir: path.join(hB, 'federation-ingress', idA), banks: ['bank'] }] }));
  fs.writeFileSync(path.join(hB, 'federation.json'), JSON.stringify({ peers: [{ peer_device_id: idA, egress_dir: path.join(hA, 'federation-ingress', idB), banks: ['bank'] }] }));
  pinTrustedDeviceKey(hA, { device_id: idB, namespace_id: 'memory', space_id: 'bank', public_key_spki_b64: engB.identity.public_key_spki_b64, status: 'active' } as never);
  pinTrustedDeviceKey(hB, { device_id: idA, namespace_id: 'memory', space_id: 'bank', public_key_spki_b64: engA.identity.public_key_spki_b64, status: 'active' } as never);
  recordGenesisCeremony(hA, { consent_only: true } as never);
  recordGenesisCeremony(hB, { consent_only: true } as never);
  const bankB = new MemoryBank(engB);
  const pump = (rounds = 6): void => {
    for (let i = 0; i < rounds; i++) {
      new Orchestrator(hA).runCycle();
      new Orchestrator(hB).runCycle();
    }
  };
  return { hA, hB, engA, engB, bankA, bankB, pump };
}

test('P-INC1: second write replicates — incremental appends to unsealed shards cross the pipe', () => {
  const { hA, hB, engB, bankA, bankB, pump } = setupPair();
  try {
    bankA.write({ content: 'first memory', importance: 500, category: 'fact' });
    pump();
    activationIgnition(hB, engB)();
    assert.strictEqual(bankB.scan({}).length, 1, 'precondition: first write replicates');

    bankA.write({ content: 'second memory', importance: 500, category: 'fact' });
    pump();
    for (let i = 0; i < 3; i++) activationIgnition(hB, engB)();
    // entries, not plaintext content: the pipe's promise is byte/entry replication —
    // content decryption is the key-distribution layer's job (wave-8 keywrap piece),
    // which this harness deliberately does not wire. Asserting content here would
    // measure the wrong layer.
    assert.strictEqual(bankB.scan({}).length, 2, 'second write must replicate — append-only growth is the steady state of every memory bank, not an edge case');
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});

test('P-INC2: three-generation chain — write/forget-confirmation-shape appends all cross (waterline monotonicity across many cycles)', () => {
  const { hA, hB, engB, bankA, bankB, pump } = setupPair();
  try {
    for (const tag of ['gen-one', 'gen-two', 'gen-three']) {
      bankA.write({ content: `memory ${tag}`, importance: 500, category: 'fact' });
      pump();
      activationIgnition(hB, engB)();
    }
    assert.strictEqual(bankB.scan({}).length, 3, 'all three generations replicated — no generation may strand (entries not content: decryption is the key-distribution layer, deliberately unwired here)');
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});
