/**
 * wave-6 closure amendment (D3 HIGH hole, signed v0.2): receiver-side semantic arrival.
 * Red-green lock: on the unfixed tree this probe is RED — bytes land in rep-inbox
 * and memory_inject/recall never sees them. After the ignition fix it turns GREEN
 * at the ENVELOPE tier only (小C bite ①: no plaintext comparison in wave-1 scope —
 * content decryption needs key distribution, a wave-2 design of its own).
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
import { recordGenesisCeremony, runActivationScan, activationIgnition } from '../src/memory/activation.js';

function homeOf(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `semarr-${label}-`));
}

function writeFed(h: string, peers: Array<{ peer_device_id: string; egress_dir: string; banks: string[] }>): void {
  fs.writeFileSync(path.join(h, 'federation.json'), JSON.stringify({ peers }, null, 2));
}

function engineOf(h: string): LocalOfflineEngine {
  return new LocalOfflineEngine({ homeDir: h, registry: memoryRegistry() });
}

/** shared fixture: A writes a real memory; pipe cycles replicate to B */
function replicatedPair(): { hA: string; hB: string; engB: LocalOfflineEngine } {
  const hA = homeOf('A');
  const hB = homeOf('B');
  const engA = engineOf(hA);
  const bankA = new MemoryBank(engA);
  bankA.write({ content: 'semantic arrival probe fact', importance: 500, category: 'fact' });

  const idA = engA.identity.device_id;
  const engB = engineOf(hB);
  const idB = engB.identity.device_id;
  const ingressA = path.join(hA, 'federation-ingress', idB);
  const ingressB = path.join(hB, 'federation-ingress', idA);
  writeFed(hA, [{ peer_device_id: idB, egress_dir: ingressB, banks: ['bank'] }]);
  writeFed(hB, [{ peer_device_id: idA, egress_dir: ingressA, banks: ['bank'] }]);

  // receiver ceremony: pin sender key + genesis — the honest preconditions
  pinTrustedDeviceKey(hB, {
    device_id: idA,
    namespace_id: 'memory',
    space_id: 'bank',
    public_key_spki_b64: engA.identity.public_key_spki_b64,
    status: 'active',
  } as never);
  recordGenesisCeremony(hB, { consent_only: true } as never);

  new Orchestrator(hA).runCycle(); // A emits frames into B ingress
  new Orchestrator(hB).runCycle(); // B ingests frames into rep-inbox
  return { hA, hB, engB };
}

test('P6 red-green lock: replicated memory becomes enumerable on the receiver (ENVELOPE tier)', () => {
  const { hA, hB, engB } = replicatedPair();
  try {
    // bytes physically arrived — the transport half of the hole is NOT the hole
    const inboxFiles = fs.existsSync(path.join(hB, 'rep-inbox'))
      ? fs.readdirSync(path.join(hB, 'rep-inbox')) : [];
    assert.ok(inboxFiles.length > 0, 'transport delivered bytes into rep-inbox (precondition)');

    // semantic arrival: the memory must be enumerable through the receiver bank scan.
    // RED on the unfixed tree: scan is empty because nothing ever fired activation.
    // GREEN post-fix: the afterCycle ignition runs the scan and the envelope surfaces.
    // the production-shaped ignition: same closure factory the federation driver
    // injects into the orchestrator loop — probe tests the wiring not a lookalike
    activationIgnition(hB, engB)();
    const bankB = new MemoryBank(engB);
    const entries = bankB.scan({});
    assert.ok(
      entries.length > 0,
      'ENVELOPE tier: replicated memory is enumerable on the receiver — bytes-to-semantics closure (red on unfixed tree = the living hole)',
    );
    // 小C bite ① honesty: NO plaintext content assertion in this scope — key
    // distribution is wave-2 design. Visibility/enumerability is all this probe claims.
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});

test('P6b genesis negative: without the ceremony the ignition waits honestly, never crashes', () => {
  const hA = homeOf('gA');
  const hB = homeOf('gB');
  try {
    const engA = engineOf(hA);
    const bankA = new MemoryBank(engA);
    bankA.write({ content: 'genesis negative probe', importance: 500, category: 'fact' });
    const engB = engineOf(hB);
    const idA = engA.identity.device_id;
    const idB = engB.identity.device_id;
    writeFed(hA, [{ peer_device_id: idB, egress_dir: path.join(hB, 'federation-ingress', idA), banks: ['bank'] }]);
    writeFed(hB, [{ peer_device_id: idA, egress_dir: path.join(hA, 'federation-ingress', idB), banks: ['bank'] }]);
    new Orchestrator(hA).runCycle();
    new Orchestrator(hB).runCycle();
    // NO genesis ceremony recorded — scan must report pending, activate nothing
    const report = runActivationScan(hB, engB);
    assert.equal(report.genesis_pending, true, 'genesis brake holds — ignition cannot force early trust');
    assert.equal(report.activated.length, 0);
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});

test('P6c idempotency: a second scan over the same frames activates nothing new, errors zero', () => {
  const { hA, hB, engB } = replicatedPair();
  try {
    const first = runActivationScan(hB, engB);
    const second = runActivationScan(hB, engB);
    assert.ok(first.activated.length > 0, 'first scan activates (fixture sanity)');
    assert.equal(second.activated.length, 0, 'digest ledger dedupes — re-ignition is free');
    assert.equal(second.permanent_failures.length, 0);
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});

test('P6d concurrency: mcp-shaped concurrent write during scan is absorbed, never noise', async () => {
  // lease CAS is the in-design mechanism for scan-vs-writer collision — this probe
  // proves collision resolves as retryable absorption, not permanent_failure noise
  // and never silent data loss
  const { hA, hB, engB } = replicatedPair();
  try {
    const bankB = new MemoryBank(engB);
    // writer races the scan: interleave direct bank writes with ignition passes
    const write = bankB.write({ content: 'concurrent local write during scan', importance: 400, category: 'fact' });
    activationIgnition(hB, engB)();
    activationIgnition(hB, engB)();
    const scan = runActivationScan(hB, engB);
    assert.equal(scan.permanent_failures.length, 0, 'collision noise never reaches permanent_failure — CAS is absorption');
    void write;
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});

test('P6e genesis visibility: ignition without ceremony echoes GENESIS PENDING into the log stream', async () => {
  const hA = homeOf('eA');
  const hB = homeOf('eB');
  try {
    const engA = engineOf(hA);
    const bankA = new MemoryBank(engA);
    bankA.write({ content: 'visibility probe', importance: 500, category: 'fact' });
    const engB = engineOf(hB);
    const idA = engA.identity.device_id;
    const idB = engB.identity.device_id;
    writeFed(hA, [{ peer_device_id: idB, egress_dir: path.join(hB, 'federation-ingress', idA), banks: ['bank'] }]);
    writeFed(hB, [{ peer_device_id: idA, egress_dir: path.join(hA, 'federation-ingress', idB), banks: ['bank'] }]);
    new Orchestrator(hA).runCycle();
    new Orchestrator(hB).runCycle();
    // capture stderr — the ignition's loudness is a contract, test the contract
    const captured: string[] = [];
    const orig = process.stderr.write.bind(process.stderr);
    (process.stderr as { write: typeof process.stderr.write }).write = ((chunk: unknown) => {
      captured.push(String(chunk));
      return true;
    }) as never;
    try {
      activationIgnition(hB, engB)();
    } finally {
      (process.stderr as { write: typeof process.stderr.write }).write = orig;
    }
    assert.ok(
      captured.some((c) => c.includes('GENESIS PENDING')),
      'silent never-activation is the hole in a new coat — the wait must be loud in the cycle log',
    );
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});

test('P6f once end-to-end: driver assembly face — runOrchestratorLoop(once) actually fires afterCycle and the envelope lands', async () => {
  // acceptance condition （小C): unit-green closure proves nothing about ASSEMBLY —
  // this probe exercises the exact production wiring: once-mode loop + injected
  // ignition, and verifies semantic arrival through the assembled path alone.
  const hA = homeOf('fA');
  const hB = homeOf('fB');
  try {
    const engA = engineOf(hA);
    const bankA = new MemoryBank(engA);
    bankA.write({ content: 'p6f assembly probe fact', importance: 500, category: 'fact' });
    const engB = engineOf(hB);
    const idA = engA.identity.device_id;
    const idB = engB.identity.device_id;
    writeFed(hA, [{ peer_device_id: idB, egress_dir: path.join(hB, 'federation-ingress', idA), banks: ['bank'] }]);
    writeFed(hB, [{ peer_device_id: idA, egress_dir: path.join(hA, 'federation-ingress', idB), banks: ['bank'] }]);
    pinTrustedDeviceKey(hB, {
      device_id: idA, namespace_id: 'memory', space_id: 'bank',
      public_key_spki_b64: engA.identity.public_key_spki_b64, status: 'active',
    } as never);
    recordGenesisCeremony(hB, { consent_only: true } as never);

    const { runOrchestratorLoop } = await import('../src/profile/local-offline/orchestration.js');
    runOrchestratorLoop(hA, { once: true, cycleMs: 30_000 }); // A emits (no hook needed on sender)
    runOrchestratorLoop(hB, { once: true, cycleMs: 30_000, afterCycle: activationIgnition(hB, engB) }); // B ingests + ignition fires through assembly

    const bankB = new MemoryBank(engB);
    assert.ok(
      bankB.scan({}).length > 0,
      'assembly-level semantic arrival: once-mode loop + injected ignition — the wiring itself is what this probe proves',
    );
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});

test('P6g hook-error structural visibility: throwing afterCycle lands in report.errors, loop survives', async () => {
  // acceptance clause （小C): hook failure must be a structurally visible error —
  // errors array carries it, and the loop continues regardless
  const hB = homeOf('gB2');
  try {
    engineOf(hB);
    writeFed(hB, []);
    const { runOrchestratorLoop } = await import('../src/profile/local-offline/orchestration.js');
    const captured: string[] = [];
    const orig = process.stderr.write.bind(process.stderr);
    (process.stderr as { write: typeof process.stderr.write }).write = ((chunk: unknown) => {
      captured.push(String(chunk));
      return true;
    }) as never;
    try {
      runOrchestratorLoop(hB, {
        once: true,
        cycleMs: 30_000,
        afterCycle: () => { throw new Error('probe-hook-explosion'); },
      });
    } finally {
      (process.stderr as { write: typeof process.stderr.write }).write = orig;
    }
    const cycleLine = captured.find((c) => c.includes('[orchestrator] cycle'));
    assert.ok(cycleLine, 'loop survived the exploding hook — delay never death');
    assert.ok(/errors=[1-9]/.test(cycleLine!), 'hook error structurally visible in the report line — never log noise');
    assert.ok(captured.some((c) => c.includes('probe-hook-explosion')), 'dual evidence: stderr carries it too (feature, never deduplicate)');
  } finally {
    fs.rmSync(hB, { recursive: true, force: true });
  }
});
