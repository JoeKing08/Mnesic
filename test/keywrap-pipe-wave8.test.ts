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

test('xiaob-r2-RW1: activeRewrapRequests rejects forged/unsigned/pinned-mismatch requests and keyDistributionCycle destroys dotted memory_id wraps', () => {
  const hA = homeOf('rw1a');
  const hB = homeOf('rw1b');
  try {
    const engA = engineOf(hA);
    const engB = engineOf(hB);
    const dirA = path.join(hA, 'rewrap');
    fs.mkdirSync(dirA, { recursive: true });
    // 1. Forged high-seq request claiming to be B with attacker encryption pubkey and invalid signature
    const legit = rebroadcastRewrapNeed(hB, engB.identity as never, 2)!;
    fs.writeFileSync(path.join(dirA, `${engB.identity.device_id}.seq000001.json`), JSON.stringify(legit));
    const forged = {
      ...legit,
      seq: 999999,
      encryption_public_key_spki_b64: 'ATTACKER_KEY_B64',
      signature_b64: 'AAAA',
    };
    fs.writeFileSync(path.join(dirA, `${engB.identity.device_id}.seq999999.json`), JSON.stringify(forged));
    const active = activeRewrapRequests(hA, engA.identity.device_id);
    assert.equal(active.length, 1);
    assert.equal(active[0]!.seq, 1, 'forged high-seq request ignored; legitimate signed request wins');
    assert.equal(active[0]!.encryption_public_key_spki_b64, engB.identity.encryption_public_key_spki_b64);

    // 2. Pinned peer key mismatch: even a self-signed request from another key claiming B's device_id is rejected
    fs.writeFileSync(path.join(hA, 'cluster-peers.json'), JSON.stringify({
      peers: [{ peer_device_id: engB.identity.device_id, public_key_spki_b64: 'PINNED_DIFFERENT_KEY', pairing_secret_b64: 'x' }],
    }));
    const activeMismatch = activeRewrapRequests(hA, engA.identity.device_id);
    assert.equal(activeMismatch.length, 0, 'pinned peer pubkey mismatch rejected');

    // 3. Dotted memory_id wrap file is destroyed after import
    const wrapDir = path.join(hA, 'keywrap');
    fs.mkdirSync(wrapDir, { recursive: true });
    const dottedId = 'mem.v2.dotted';
    const wrapFile = path.join(wrapDir, `${dottedId}.${engA.identity.device_id}.wrap.json`);
    fs.writeFileSync(wrapFile, JSON.stringify({ memory_id: dottedId }));
    const res = keyDistributionCycle({
      homeDir: hA,
      identity: engA.identity as never,
      scanUndecryptableCount: () => 0,
      exportWraps: () => [],
      importWraps: () => ({ imported: [dottedId], identical: [] }),
    });
    assert.equal(res.consumed, 1, 'dotted memory_id wrap counted as consumed');
    assert.equal(fs.existsSync(wrapFile), false, 'dotted memory_id wrap file destroyed');
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});

test('xiaoc-r4-K1: unwrapMemoryKey wraps malformed nonce/fields/prekeyPrivateB64 into KeyWrapError', async () => {
  const crypto = await import('node:crypto');
  const { unwrapMemoryKey, KeyWrapError } = await import('../src/memory/keywrap.js');
  const pair = crypto.generateKeyPairSync('x25519');
  const pubB64 = Buffer.from(pair.publicKey.export({ type: 'spki', format: 'der' })).toString('base64');
  const privB64 = Buffer.from(pair.privateKey.export({ type: 'pkcs8', format: 'der' })).toString('base64');
  const aad = Buffer.from(`mnesic.keywrap.v1|m1|bank|dev-a`, 'utf8');
  const aadSha = crypto.createHash('sha256').update(aad).digest('hex');
  const baseWrap = {
    version: 1 as const,
    memory_id: 'm1',
    space_id: 'bank',
    target_device_id: 'dev-a',
    ephemeral_pub_b64: pubB64,
    nonce_b64: Buffer.alloc(12, 1).toString('base64'),
    wrapped_b64: Buffer.alloc(48, 2).toString('base64'),
    aad_sha256: aadSha,
    created_at: new Date().toISOString(),
    signer_device_id: 'dev-sender',
    signature_b64: 'AAAA',
  };

  // 1. Short nonce (4 bytes instead of 12)
  assert.throws(
    () => unwrapMemoryKey({
      wrap: { ...baseWrap, nonce_b64: Buffer.alloc(4, 1).toString('base64') } as never,
      recipientDeviceId: 'dev-a',
      recipientEncryptionPrivB64: privB64,
      recipientEncryptionPubB64: pubB64,
    }),
    (err: unknown) => err instanceof KeyWrapError,
    'short nonce must throw KeyWrapError instead of raw crypto RangeError',
  );

  // 2. Missing required string field
  assert.throws(
    () => unwrapMemoryKey({
      wrap: { ...baseWrap, wrapped_b64: undefined } as never,
      recipientDeviceId: 'dev-a',
      recipientEncryptionPrivB64: privB64,
      recipientEncryptionPubB64: pubB64,
    }),
    (err: unknown) => err instanceof KeyWrapError,
    'missing wrapped_b64 must throw KeyWrapError instead of TypeError',
  );

  // 3. Malformed prekeyPrivateB64
  assert.throws(
    () => unwrapMemoryKey({
      wrap: { ...baseWrap, prekey_id: 'pk-1' } as never,
      recipientDeviceId: 'dev-a',
      recipientEncryptionPrivB64: privB64,
      recipientEncryptionPubB64: pubB64,
      prekeyPrivateB64: 'NOT_A_VALID_PKCS8_KEY',
    }),
    (err: unknown) => err instanceof KeyWrapError,
    'malformed prekeyPrivateB64 must throw KeyWrapError instead of raw DER error',
  );
});

test('xiaoc-r5-A1: memoryAfterCycleFactory routes multi-space wraps without cross-bank crash and eagerly shreds non-default space keys', async () => {
  const { memoryAfterCycleFactory } = await import('../src/memory/after-cycle.js');
  const { MemoryKeyStore } = await import('../src/memory/keys.js');
  const hA = homeOf('r5a');
  const hB = homeOf('r5b');
  try {
    const engA = engineOf(hA);
    const engB = engineOf(hB);
    pinTrustedDeviceKey(hB, {
      device_id: engA.identity.device_id,
      namespace_id: 'memory',
      space_id: 'work',
      public_key_spki_b64: engA.identity.public_key_spki_b64,
      status: 'active',
    });

    const bankAWork = new MemoryBank(engA, { spaceId: 'work' });
    const bankBDefault = new MemoryBank(engB);
    const bankBWork = new MemoryBank(engB, { spaceId: 'work' });
    const ksB = new MemoryKeyStore(hB);

    // Create a memory in A's 'work' space, export wrapped key for B, drop it into B's keywrap/
    const wA = bankAWork.write({ content: 'work secret alpha', category: 'fact', importance: 700, tags: [] });
    const wraps = bankAWork.exportWrappedKeys({
      targetDeviceId: engB.identity.device_id,
      recipientEncryptionPubB64: engB.identity.encryption_public_key_spki_b64!,
    });
    assert.equal(wraps.length, 1);
    const wrapDirB = path.join(hB, 'keywrap');
    fs.mkdirSync(wrapDirB, { recursive: true });
    const wrapPath = path.join(wrapDirB, `${wA.memory_id}.${engB.identity.device_id}.wrap.json`);
    fs.writeFileSync(wrapPath, JSON.stringify(wraps[0]));

    // Ensure both 'bank' and 'work' exist on B; also write & forget a memory in B's 'work' space
    bankBDefault.write({ content: 'default seed', category: 'fact', importance: 500, tags: [] });
    const wB = bankBWork.write({ content: 'to be forgotten in work', category: 'fact', importance: 500, tags: [] });
    bankBWork.forget(wB.memory_id, 'r5 test');
    // Simulate a leftover key file in 'work' space (as if replicated before eager shred)
    ksB.writeKeyIfAbsent('work', wB.memory_id, Buffer.alloc(32, 7));
    assert.equal(ksB.hasKey('work', wB.memory_id), true);

    // Run production afterCycle hook on B: must import 'work' wrap without throwing AND shred 'work' forgotten key
    const afterCycle = memoryAfterCycleFactory(hB, () => ({ engine: engB, bank: bankBDefault }));
    afterCycle();

    assert.equal(ksB.hasKey('work', wB.memory_id), false, 'non-default space forgotten key must be eagerly shredded by afterCycle');
    assert.equal(fs.existsSync(wrapPath), false, 'non-default space wrap must be routed to work bank and consumed');
    assert.equal(ksB.hasKey('work', wA.memory_id), true, 'work-space wrapped key must be imported into work key store');
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});

test('xiaob-r5-audit: activeRewrapRequests rejects path-traversal requester_device_id and Duty-3 destroys wraps by parsed memory_id', async () => {
  const nodeCrypto = await import('node:crypto');
  const { canonicalJson } = await import('../src/core/canonical.js');
  const h = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-r5-rewrap-'));
  try {
    const eng = new LocalOfflineEngine({ homeDir: h, registry: memoryRegistry() });
    const evilKp = nodeCrypto.generateKeyPairSync('ed25519');
    const evilPub = Buffer.from(evilKp.publicKey.export({ type: 'spki', format: 'der' })).toString('base64');
    const unsigned = {
      type: 'rewrap-needed' as const,
      requester_device_id: '../../escaped-target',
      seq: 1,
      wall_iso: new Date().toISOString(),
      undecryptable_count: 3,
      encryption_public_key_spki_b64: eng.identity.encryption_public_key_spki_b64 ?? '',
      signer_device_id: '../../escaped-target',
      public_key_spki_b64: evilPub,
    };
    const sig = nodeCrypto.sign(null, Buffer.from(canonicalJson(unsigned), 'utf8'), evilKp.privateKey).toString('base64');
    const rdir = path.join(h, 'rewrap');
    fs.mkdirSync(rdir, { recursive: true });
    fs.writeFileSync(path.join(rdir, 'evil.seq000001.json'), JSON.stringify({ ...unsigned, signature_b64: sig }));

    const reqs = activeRewrapRequests(h, eng.identity.device_id);
    assert.equal(reqs.length, 0, 'path-traversal requester_device_id must be rejected');

    // Duty-3: filename prefix differs from parsed memory_id — must still destroy by parsed memory_id
    const wdir = path.join(h, 'keywrap');
    fs.mkdirSync(wdir, { recursive: true });
    const weirdWrapPath = path.join(wdir, `alias-name.${eng.identity.device_id}.wrap.json`);
    fs.writeFileSync(weirdWrapPath, JSON.stringify({ memory_id: 'mem_real_123', target_device_id: eng.identity.device_id }));
    const res = keyDistributionCycle({
      homeDir: h,
      identity: eng.identity,
      scanUndecryptableCount: () => 0,
      exportWraps: () => [],
      importWraps: () => ({ imported: ['mem_real_123'], identical: [] }),
    });
    assert.equal(res.consumed, 1);
    assert.equal(fs.existsSync(weirdWrapPath), false, 'consumed wrap must be destroyed using parsed memory_id');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('xiaob-r7-audit: unwrapMemoryKey rejects null/array wraps, empty prekey_id, and oversized wrapped_b64 with KeyWrapError', async () => {
  const nodeCrypto = await import('node:crypto');
  const { unwrapMemoryKey, wrapMemoryKey, KeyWrapError } = await import('../src/memory/keywrap.js');
  const h = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-r7-keywrap-'));
  try {
    const eng = new LocalOfflineEngine({ homeDir: h, registry: memoryRegistry() });
    const kp = nodeCrypto.generateKeyPairSync('x25519');
    const pub = Buffer.from(kp.publicKey.export({ type: 'spki', format: 'der' })).toString('base64');
    const priv = Buffer.from(kp.privateKey.export({ type: 'pkcs8', format: 'der' })).toString('base64');
    const rawKey = nodeCrypto.randomBytes(32);

    assert.throws(
      () => unwrapMemoryKey({ wrap: null as never, recipientDeviceId: 'dev-b', recipientEncryptionPrivB64: priv, recipientEncryptionPubB64: pub }),
      KeyWrapError,
    );
    assert.throws(
      () => unwrapMemoryKey({ wrap: [] as never, recipientDeviceId: 'dev-b', recipientEncryptionPrivB64: priv, recipientEncryptionPubB64: pub }),
      KeyWrapError,
    );

    const valid = wrapMemoryKey({
      memoryId: 'mem_r7',
      spaceId: 'bank',
      targetDeviceId: 'dev-b',
      recipientEncryptionPubB64: pub,
      rawKey,
      senderIdentity: eng.identity,
    });
    // Empty prekey_id must never silently fall back to static key
    assert.throws(
      () => unwrapMemoryKey({ wrap: { ...valid, prekey_id: '' }, recipientDeviceId: 'dev-b', recipientEncryptionPrivB64: priv, recipientEncryptionPubB64: pub }),
      KeyWrapError,
    );
    // Oversized wrapped_b64 (extra bytes beyond 32+16) must be rejected before decryption
    assert.throws(
      () => unwrapMemoryKey({
        wrap: { ...valid, wrapped_b64: Buffer.alloc(128, 1).toString('base64') },
        recipientDeviceId: 'dev-b',
        recipientEncryptionPrivB64: priv,
        recipientEncryptionPubB64: pub,
      }),
      KeyWrapError,
    );
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('xiaob-s2-r4-audit: activeRewrapRequests refuses revoked peers and unpinned strangers when trust anchors exist, and rebroadcastRewrapNeed rejects NaN', () => {
  const hA = homeOf('s2r4a');
  const hB = homeOf('s2r4b');
  const hStranger = homeOf('s2r4s');
  try {
    const engA = engineOf(hA);
    const engB = engineOf(hB);
    const engS = engineOf(hStranger);
    assert.equal(rebroadcastRewrapNeed(hB, engB.identity as never, Number.NaN), null, 'NaN undecryptableCount must not broadcast');

    // Pin B as active in hA
    pinTrustedDeviceKey(hA, {
      device_id: engB.identity.device_id,
      namespace_id: 'memory',
      space_id: 'bank',
      public_key_spki_b64: engB.identity.public_key_spki_b64,
      status: 'active',
    } as never);
    const reqB = rebroadcastRewrapNeed(hB, engB.identity as never, 1)!;
    const reqS = rebroadcastRewrapNeed(hStranger, engS.identity as never, 1)!;
    const dirA = path.join(hA, 'rewrap');
    fs.mkdirSync(dirA, { recursive: true });
    fs.writeFileSync(path.join(dirA, `${engB.identity.device_id}.seq000001.json`), JSON.stringify(reqB));
    fs.writeFileSync(path.join(dirA, `${engS.identity.device_id}.seq000001.json`), JSON.stringify(reqS));

    // Only pinned active B is admitted; unpinned stranger is refused fail-closed
    const admitted = activeRewrapRequests(hA, engA.identity.device_id);
    assert.equal(admitted.length, 1);
    assert.equal(admitted[0]!.requester_device_id, engB.identity.device_id);

    // Revoke B in trusted-device-keys.json -> B is now refused too
    const regPath = path.join(hA, 'trusted-device-keys.json');
    const reg = JSON.parse(fs.readFileSync(regPath, 'utf8')) as { keys: Array<{ status: string }> };
    reg.keys[0]!.status = 'revoked';
    fs.writeFileSync(regPath, JSON.stringify(reg, null, 2));
    assert.equal(activeRewrapRequests(hA, engA.identity.device_id).length, 0, 'revoked peer must never receive fresh key wraps');
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
    fs.rmSync(hStranger, { recursive: true, force: true });
  }
});

test('xiaoc-s2-r5-audit: key-rotation multi-entry trust in stream-forget/rewrap/presence and atomic delegate-identity write', async () => {
  const nodeCrypto = await import('node:crypto');
  const { streamForgetTrustDecision } = await import('../src/memory/stream-forget.js');
  const { initDelegate } = await import('../src/memory/delegate-init.js');
  const { scanLiveness, beatPresence } = await import('../src/memory/presence.js');
  const { bootstrapInstance } = await import('../src/memory/instance-cert.js');

  const hA = homeOf('s2r5a');
  const hB = homeOf('s2r5b');
  try {
    const engA = engineOf(hA);
    const engB = engineOf(hB);
    const oldKp = nodeCrypto.generateKeyPairSync('ed25519');
    const oldPub = Buffer.from(oldKp.publicKey.export({ type: 'spki', format: 'der' })).toString('base64');
    const oldPriv = Buffer.from(oldKp.privateKey.export({ type: 'pkcs8', format: 'der' })).toString('base64');
    const oldDeviceId = {
      device_id: engB.identity.device_id,
      public_key_spki_b64: oldPub,
      private_key_pkcs8_b64: oldPriv,
      created_at: '2026-01-01T00:00:00.000Z',
    };

    // Registry with retired old key FIRST, then active rotated key for same device_id
    const regPath = path.join(hA, 'trusted-device-keys.json');
    fs.writeFileSync(regPath, JSON.stringify({
      schema_version: 1,
      keys: [
        { device_id: engB.identity.device_id, namespace_id: 'memory', space_id: 'bank', public_key_spki_b64: oldPub, status: 'retired', pinned_at: '2026-01-01T00:00:00.000Z' },
        { device_id: engB.identity.device_id, namespace_id: 'memory', space_id: 'bank', public_key_spki_b64: engB.identity.public_key_spki_b64, status: 'active', pinned_at: '2026-01-02T00:00:00.000Z' },
      ],
    }, null, 2));

    // 1. stream-forget: rotated active key admitted past earlier retired entry; retired key refused
    const activeArt = { schema_version: 1, batch_id: 'b1', device_id: engB.identity.device_id, public_key_spki_b64: engB.identity.public_key_spki_b64, entries: [], created_at: '2026-01-02T00:00:00.000Z', signature_b64: '' } as never;
    const retiredArt = { schema_version: 1, batch_id: 'b2', device_id: engB.identity.device_id, public_key_spki_b64: oldPub, entries: [], created_at: '2026-01-02T00:00:00.000Z', signature_b64: '' } as never;
    assert.equal(streamForgetTrustDecision(hA, activeArt).admitted, true, 'rotated active key must not be shadowed by earlier retired entry');
    assert.equal(streamForgetTrustDecision(hA, retiredArt).admitted, false, 'retired key must remain refused');

    // 2. rewrap: rotated active key admitted when earlier key is retired
    const reqB = rebroadcastRewrapNeed(hB, engB.identity as never, 1)!;
    const dirA = path.join(hA, 'rewrap');
    fs.mkdirSync(dirA, { recursive: true });
    fs.writeFileSync(path.join(dirA, `${engB.identity.device_id}.seq000001.json`), JSON.stringify(reqB));
    assert.equal(activeRewrapRequests(hA, engA.identity.device_id).length, 1, 'rewrap must admit rotated active key when older key is retired');

    // 3. presence: conflicting active + retired entries for same (device_id, pub) -> fail-closed
    const oldInst = bootstrapInstance(oldDeviceId);
    beatPresence(hA, oldDeviceId, 1, undefined, oldInst);
    // Add duplicate active entry for oldPub alongside retired entry -> retired/revoked must win
    const reg2 = JSON.parse(fs.readFileSync(regPath, 'utf8')) as { keys: Array<Record<string, unknown>> };
    reg2.keys.push({ device_id: engB.identity.device_id, namespace_id: 'memory', space_id: 'bank', public_key_spki_b64: oldPub, status: 'active', pinned_at: '2026-01-03T00:00:00.000Z' });
    fs.writeFileSync(regPath, JSON.stringify(reg2, null, 2));
    assert.equal(streamForgetTrustDecision(hA, retiredArt).admitted, false, 'duplicate active entry must never override retired/revoked entry for same key');
    const live = scanLiveness(hA, new Set([oldInst.identity.instance_id]));
    const oldLive = live.find((l) => l.instance_id === oldInst.identity.instance_id);
    assert.equal(oldLive?.quarantined ?? true, true, 'presence must quarantine/reject key with any retired/revoked entry even if active entry also exists');

    // 4. initDelegate atomic exclusive write leaves no .tmp- debris
    initDelegate(hA, { days: 7 });
    const delegateDir = path.join(hA, 'delegate');
    assert.equal(fs.existsSync(path.join(delegateDir, 'delegate-identity.json')), true);
    const tmpLeft = fs.readdirSync(delegateDir).filter((f) => f.includes('.tmp-'));
    assert.equal(tmpLeft.length, 0, 'delegate-init must not leave .tmp- files behind');
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});

test('proactive Duty-2b respects federation bank routing, skips retired device keys, and records proactive_sent against prekey re-burn', () => {
  const hA = homeOf('proact-a');
  const hB = homeOf('proact-b');
  try {
    const engA = engineOf(hA);
    const engB = engineOf(hB);
    const idB = engB.identity.device_id;

    // Pair B in cluster-peers.json + trusted-device-keys.json, but federate ONLY 'bank' (not 'private-vault')
    fs.writeFileSync(
      path.join(hA, 'cluster-peers.json'),
      JSON.stringify({
        peers: [
          {
            peer_device_id: idB,
            public_key_spki_b64: engB.identity.public_key_spki_b64,
            encryption_public_key_spki_b64: engB.identity.encryption_public_key_spki_b64,
            pairing_secret_b64: 'x',
          },
        ],
      }, null, 2),
    );
    writeFed(hA, [{ peer_device_id: idB, egress_dir: path.join(hB, 'federation-ingress', engA.identity.device_id), banks: ['bank'] }]);
    pinTrustedDeviceKey(hA, {
      device_id: idB,
      namespace_id: 'memory',
      space_id: 'bank',
      public_key_spki_b64: engB.identity.public_key_spki_b64,
      status: 'active',
    } as never);

    const bankShared = new MemoryBank(engA, { spaceId: 'bank' });
    const bankPrivate = new MemoryBank(engA, { spaceId: 'private-vault' });
    const sharedMem = bankShared.write({ content: 'shared proactive fact', category: 'fact', importance: 600 });
    const privateMem = bankPrivate.write({ content: 'private unrouted secret', category: 'fact', importance: 600 });

    const afterA = memoryAfterCycleFactory(hA, () => ({ engine: engA, bank: bankShared }));
    afterA();

    const wrapDir = path.join(hA, 'keywrap');
    const emitted1 = fs.existsSync(wrapDir) ? fs.readdirSync(wrapDir).filter((f) => f.endsWith('.wrap.json')) : [];
    assert.equal(emitted1.includes(`${sharedMem.memory_id}.${idB}.wrap.json`), true, 'federated bank memory must get proactive wrap');
    assert.equal(emitted1.includes(`${privateMem.memory_id}.${idB}.wrap.json`), false, 'unrouted private-vault memory must never leak proactive wrap');

    // Simulate keywrap/ cleanup after delivery: re-running afterCycle must NOT re-emit wraps for proactive_sent IDs
    for (const f of emitted1) fs.unlinkSync(path.join(wrapDir, f));
    afterA();
    const emitted2 = fs.readdirSync(wrapDir).filter((f) => f.endsWith('.wrap.json'));
    assert.equal(emitted2.length, 0, 'proactive_sent tracking must prevent re-emitting wraps and burning one-time prekeys');

    // Retire B's key in trusted-device-keys.json -> new memories must NOT be proactively wrapped to retired key
    const regPath = path.join(hA, 'trusted-device-keys.json');
    const reg = JSON.parse(fs.readFileSync(regPath, 'utf8')) as { keys: Array<{ status: string }> };
    reg.keys[0]!.status = 'retired';
    fs.writeFileSync(regPath, JSON.stringify(reg, null, 2));

    const postRetireMem = bankShared.write({ content: 'written after B retired', category: 'fact', importance: 600 });
    afterA();
    const emitted3 = fs.readdirSync(wrapDir).filter((f) => f.endsWith('.wrap.json'));
    assert.equal(
      emitted3.includes(`${postRetireMem.memory_id}.${idB}.wrap.json`),
      false,
      'retired device key must never receive proactive wraps',
    );
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});
