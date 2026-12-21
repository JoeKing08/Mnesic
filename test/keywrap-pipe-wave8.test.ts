/**
 * wave-8 signed v0.3 vertical-slice probes: pipe-carried key distribution.
 * Two-device federation topology (same harness shape as semantic-arrival-wave6fix):
 * A authors a memory; replication carries bytes to B; B lacks the key — the rewrap
 * signal loop must close end-to-end through the PIPE, with zero operator action.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { createHash } from 'node:crypto';
import { Orchestrator } from '../src/profile/local-offline/orchestration.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { pinTrustedDeviceKey } from '../src/profile/local-offline/crypto-keys.js';
import { recordGenesisCeremony, activationIgnition } from '../src/memory/activation.js';
import { memoryAfterCycleFactory } from '../src/memory/after-cycle.js';
import { initDelegate, loadDelegation } from '../src/memory/delegate-init.js';
import { keyDistributionCycle, activeRewrapRequests, rebroadcastRewrapNeed } from '../src/memory/rewrap.js';

function homeOf(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `w8pipe-${label}-`));
}

function writeFed(h: string, peers: Array<{ peer_device_id: string; egress_dir: string; banks: string[] }>): void {
  fs.writeFileSync(path.join(h, 'federation.json'), JSON.stringify({ peers }, null, 2));
}

function engineOf(h: string): LocalOfflineEngine {
  return new LocalOfflineEngine({ homeDir: h, registry: memoryRegistry() });
}

function cycle(h: string, engine: LocalOfflineEngine, bank: MemoryBank): void {
  keyDistributionCycle({
    homeDir: h,
    identity: engine.identity as never,
    scanUndecryptableCount: () => bank.scan({}).filter((e) => (e as { undecryptable?: boolean }).undecryptable).length,
    exportWraps: (t, pub) => bank.exportWrappedKeys({ targetDeviceId: t, recipientEncryptionPubB64: pub }),
    importWraps: (wraps) => bank.importWrappedKeys(wraps as never),
  });
}

function pump(hA: string, hB: string, rounds = 6): void {
  // waterline pacing: ANNOUNCE/DATA frames cross one hop per cycle — convergence is
  // eventual by design; the probe pumps enough rounds for the artifact to materialize
  for (let i = 0; i < rounds; i++) {
    new Orchestrator(hA).runCycle();
    new Orchestrator(hB).runCycle();
  }
}

function pair() {
  const hA = homeOf('A');
  const hB = homeOf('B');
  const engA = engineOf(hA);
  const bankA = new MemoryBank(engA);
  bankA.write({ content: 'pipe key distribution probe fact', importance: 500, category: 'fact' });
  const idA = engA.identity.device_id;
  const engB = engineOf(hB);
  const idB = engB.identity.device_id;
  const ingressA = path.join(hA, 'federation-ingress', idB);
  const ingressB = path.join(hB, 'federation-ingress', idA);
  writeFed(hA, [{ peer_device_id: idB, egress_dir: ingressB, banks: ['bank'] }]);
  writeFed(hB, [{ peer_device_id: idA, egress_dir: ingressA, banks: ['bank'] }]);
  pinTrustedDeviceKey(hB, {
    device_id: idA, namespace_id: 'memory', space_id: 'bank',
    public_key_spki_b64: engA.identity.public_key_spki_b64, status: 'active',
  } as never);
  pinTrustedDeviceKey(hA, {
    device_id: idB, namespace_id: 'memory', space_id: 'bank',
    public_key_spki_b64: engB.identity.public_key_spki_b64, status: 'active',
  } as never);
  recordGenesisCeremony(hB, { consent_only: true } as never);
  recordGenesisCeremony(hA, { consent_only: true } as never);
  return { hA, hB, engA, engB, bankA };
}

test('P-W4 vertical slice: rewrap signal loop closes end-to-end through the pipe — B goes from undecryptable to readable with zero operator action', () => {
  const { hA, hB, engA, engB, bankA } = pair();
  const bankB = new MemoryBank(engB);
  try {
    // phase 1: memory bytes replicate A->B; B activates; content arrives WITHOUT key
    pump(hA, hB);
    activationIgnition(hB, engB)();
    const scanBefore = bankB.scan({});
    assert.ok(scanBefore.length > 0, 'precondition: memory enumerable on B');
    // undecryptable present — the need exists (key never traveled yet)
    const undecBefore = scanBefore.filter((e) => (e as { undecryptable?: boolean }).undecryptable).length;
    assert.ok(undecBefore > 0, 'precondition: B cannot decrypt — the rewrap need is real');

    // phase 2: B key-cycle — detects need, broadcasts rewrap-needed
    cycle(hB, engB, bankB);
    const ownRewrapDir = path.join(hB, 'rewrap');
    const ownFiles = (): string[] => fs.existsSync(ownRewrapDir) ? fs.readdirSync(ownRewrapDir).filter((f) => f.startsWith(`${engB.identity.device_id}.seq`)) : [];
    assert.ok(ownFiles().length > 0, 'B rebroadcasts its need as immutable seq artifacts');
    // silence-is-receipt sanity: A holds keys, scans zero undecryptable, never broadcasts
    cycle(hA, engA, bankA);
    const aRewrapDir = path.join(hA, 'rewrap');
    const aFiles = fs.existsSync(aRewrapDir) ? fs.readdirSync(aRewrapDir).filter((f) => f.startsWith(`${engA.identity.device_id}.seq`)) : [];
    assert.strictEqual(aFiles.length, 0, 'A has no need — silence is the healthy state, never broadcast');

    // phase 3: B's signal rides the pipe to A
    pump(hA, hB);
    const requestsSeenByA = activeRewrapRequests(hA, engA.identity.device_id);
    assert.ok(requestsSeenByA.length >= 1, 'A sees B rewrap-needed through the PIPE (rep-inbox, not local files)');
    assert.strictEqual(requestsSeenByA[0]!.requester_device_id, engB.identity.device_id);

    // phase 4: A key-cycle — answers with fresh wraps emitted as pipe artifacts
    cycle(hA, engA, bankA);
    const aWrapDir = path.join(hA, 'keywrap');
    assert.ok(fs.existsSync(aWrapDir) && fs.readdirSync(aWrapDir).some((f) => f.endsWith(`.${engB.identity.device_id}.wrap.json`)),
      'A emits key_wrap pipe artifacts targeting B');

    // phase 5: wraps ride the pipe A->B; B key-cycle imports + destroys courier copies
    pump(hA, hB);
    cycle(hB, engB, bankB);
    const scanAfter = bankB.scan({});
    const entry = scanAfter.find((e) => (e.content ?? '').includes('pipe key distribution probe fact'));
    assert.ok(entry, 'B now READS the memory — key distribution closed end-to-end through the pipe, zero operator action');
    assert.ok(!(entry as unknown as { undecryptable?: boolean }).undecryptable, 'entry is genuinely decrypted, not a shell');

    // phase 6: the semantic receipt — B's need is gone, broadcasting stops (silence = receipt)
    const countAfter = ownFiles().length;
    cycle(hB, engB, bankB);
    assert.strictEqual(ownFiles().length, countAfter, 'need satisfied → broadcasting stops — cessation IS the receipt (signed binding shape)');
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});

test('P-W4b idempotent rebroadcast: need persists → seq increments every cycle (continuous presence, never delivery-guarantee)', () => {
  const { hB, engB, bankA } = (() => {
    const p = pair();
    return { hB: p.hB, engB: p.engB, bankA: p.bankA };
  })();
  void bankA;
  const bankB = new MemoryBank(engB);
  try {
    // fabricate the need without any replication: write-then-shred is wrong (that's forget) —
    // honest shape: B genuinely cannot decrypt because it never had the key. Simulate by
    // direct call count semantics: a positive count must emit, every time, seq ascending.
    const id = engB.identity as never;
    const r1 = rebroadcastRewrapNeed(hB, id, 3);
    const r2 = rebroadcastRewrapNeed(hB, id, 3);
    const r3 = rebroadcastRewrapNeed(hB, id, 0);
    assert.ok(r1 && r2, 'persistent need emits every cycle');
    assert.strictEqual(r2!.seq, r1!.seq + 1, 'seq ascends — each cycle is a fresh presence proof');
    assert.strictEqual(r3, null, 'zero need is silence, never a broadcast');
  } finally {
    fs.rmSync(hB, { recursive: true, force: true });
  }
});


test('P-W2 crash-window conservation: crash between bytes-ack and import-complete — key material never reaches zero-copy state, recovery completes the loop', () => {
  const { hA, hB, engA, engB, bankA } = pair();
  const bankB = new MemoryBank(engB);
  try {
    pump(hA, hB);
    activationIgnition(hB, engB)();
    cycle(hB, engB, bankB);
    pump(hA, hB);
    cycle(hA, engA, bankA); // A answers
    pump(hA, hB); // wrap bytes cross into B's rep-inbox — byte-level arrival

    // CRASH WINDOW: B dies here — after wrap bytes landed in rep-inbox but BEFORE
    // keyDistributionCycle duty-3 runs. Assert conservation: key material non-zero-copy.
    const keyFilesA = fs.readdirSync(path.join(hA, 'memory-keys', 'bank')).filter((f) => f.endsWith('.key'));
    assert.ok(keyFilesA.length > 0, 'conservation backstop: A key tree intact — wraps are re-derivable couriers, never the residence');
    const inboxB = path.join(hB, 'rep-inbox');
    const ledgerB = fs.readFileSync(path.join(hB, 'rep-waterline-ledger.jsonl'), 'utf8');
    const wrapLines = ledgerB.split('\n').filter((l) => l.includes('keywrap/'));
    assert.ok(wrapLines.length > 0, 'precondition: wrap artifact waterline exists on B');
    let inboxCopies = 0;
    for (const l of wrapLines) {
      try {
        const e = JSON.parse(l) as { artifact_path: string };
        const digest = createHash('sha256').update(e.artifact_path).digest('hex').slice(0, 32);
        if (fs.existsSync(path.join(inboxB, digest))) inboxCopies++;
      } catch { /* skip */ }
    }
    assert.ok(inboxCopies > 0, 'crash window: courier copies SURVIVE in rep-inbox — byte-arrival alone never triggers destruction');

    // RECOVERY: B reboots; the cycle resumes exactly where it crashed — import completes
    const bankB2 = new MemoryBank(engineOf(hB));
    cycle(hB, engineOf(hB), bankB2);
    const entry = bankB2.scan({}).find((e) => (e.content ?? '').includes('pipe key distribution probe fact'));
    assert.ok(entry, 'recovery: import completes after crash — the loop is crash-safe end-to-end');
    // post-import: courier copies destroyed (overwrite+unlink ran)
    let survivors = 0;
    for (const l of wrapLines) {
      try {
        const e = JSON.parse(l) as { artifact_path: string };
        const digest = createHash('sha256').update(e.artifact_path).digest('hex').slice(0, 32);
        if (fs.existsSync(path.join(inboxB, digest))) survivors++;
      } catch { /* skip */ }
    }
    assert.strictEqual(survivors, 0, 'post-import: courier copies destroyed — consumption authorizes destruction, nothing else does');
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});

test('P-W1′ pipe-apply residue window: forget replicates through pipe, B never scans — the production afterCycle hook alone shreds B key (eager enforcement, not scan luck)', () => {
  const { hA, hB, engA, engB, bankA } = pair();
  try {
    // memory replicates to B — B has key file resident
    pump(hA, hB);
    activationIgnition(hB, engB)();
    const bankB = new MemoryBank(engB);
    const mid = bankA.scan({}).find((e) => (e.content ?? '').includes('pipe key distribution probe fact'))?.memory_id
      ?? bankA.scan({})[0]?.memory_id;
    assert.ok(mid, 'precondition: memory exists');
    const keyFileB = path.join(hB, 'memory-keys', 'bank', `${mid}.key`);
    // B may not have the key yet if distribution cycle ran — force the state: key must be present for the probe to mean anything
    // (if absent, run the full distribution loop once so the key genuinely resides on B)
    if (!fs.existsSync(keyFileB)) {
      cycle(hB, engB, bankB);
      pump(hA, hB);
      cycle(hA, engA, bankA);
      pump(hA, hB);
      cycle(hB, engB, bankB);
    }
    assert.ok(fs.existsSync(keyFileB), 'precondition: B holds the key file — residue window is real');

    // owner-delegated honest forget on A (round-16 ruling shape — bare device erasure power is revoked)
    initDelegate(hA, { days: 90 });
    const delegation = loadDelegation(hA)!;
    pinTrustedDeviceKey(hB, {
      device_id: delegation.identity.device_id, namespace_id: 'memory', space_id: 'bank',
      public_key_spki_b64: delegation.identity.public_key_spki_b64, status: 'active',
    } as never);
    pinTrustedDeviceKey(hA, {
      device_id: delegation.identity.device_id, namespace_id: 'memory', space_id: 'bank',
      public_key_spki_b64: delegation.identity.public_key_spki_b64, status: 'active',
    } as never);
    bankA.forget(mid!, 'P-W1 prime residue window probe', delegation);
    bankA.confirmErasure(mid!, delegation);

    // forget evidence rides the pipe; B NEVER SCANS. Only the production afterCycle hook runs.
    pump(hA, hB);
    const hook = memoryAfterCycleFactory(hB, (h) => { const engine = new LocalOfflineEngine({ homeDir: h, registry: memoryRegistry() }); return { engine, bank: new MemoryBank(engine) }; });
    hook();
    assert.ok(!fs.existsSync(keyFileB), 'eager enforcement: key shredded by pipe-cycle hook alone — the residue window is closed at the semantic layer, no scan required');
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});

test('P-W5 sweep: superseded rewrap broadcasts are reclaimed (TTL path) — courier artifacts never litter the pipe forever', () => {
  const hA = homeOf('sweep');
  try {
    const engA = engineOf(hA);
    // minimal federation config so unionRegistry is non-empty (sweep early-returns otherwise)
    writeFed(hA, [{ peer_device_id: 'peer-x', egress_dir: path.join(hA, 'federation-ingress', 'peer-x'), banks: ['bank'] }]);
    const dir = path.join(hA, 'rewrap');
    fs.mkdirSync(dir, { recursive: true });
    const stale = path.join(dir, `${engA.identity.device_id}.seq000001.json`);
    const fresh = path.join(dir, `${engA.identity.device_id}.seq000002.json`);
    fs.writeFileSync(stale, '{}');
    fs.writeFileSync(fresh, '{}');
    // backdate the stale one beyond the 24h TTL
    const old = new Date(Date.now() - 25 * 3600 * 1000);
    fs.utimesSync(stale, old, old);
    new Orchestrator(hA).runCycle();
    assert.ok(!fs.existsSync(stale), 'stale broadcast swept — TTL authorizes destruction of superseded courier artifacts');
    assert.ok(fs.existsSync(fresh), 'fresh broadcast survives — sweep never blind-destroys in-window signals');
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
  }
});
