// wave-6 P0 orchestration probes (signed pipe-orchestration v1.0)
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { Orchestrator, registryFor, runOrchestratorLoop } from '../src/profile/local-offline/orchestration.js';
import { quorumAcked } from '../src/profile/local-offline/replication.js';
import { loadOrCreateDeviceIdentity } from '../src/profile/local-offline/crypto-keys.js';
import { scanArtifacts } from '../src/profile/local-offline/replication.js';

function home(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `orch-${label}-`));
}

function writeFed(h: string, peers: Array<{ peer_device_id: string; egress_dir: string; banks: string[] }>): void {
  fs.writeFileSync(path.join(h, 'federation.json'), JSON.stringify({ peers }, null, 2));
}

test('P0-1: per-bank registry derivation — closed set, absent means nowhere', () => {
  const cfg = { peers: [
    { peer_device_id: 'devY', egress_dir: '/tmp/x', banks: ['bankA'] },
    { peer_device_id: 'devZ', egress_dir: '/tmp/y', banks: ['bankB'] },
  ] };
  assert.deepEqual(registryFor(cfg, 'bankA'), ['devY']);
  assert.deepEqual(registryFor(cfg, 'bankB'), ['devZ']);
  assert.deepEqual(registryFor(cfg, 'bankC'), [], 'unscoped bank replicates nowhere — default closed');
});

test('P0-2: signed amendment — empty-registry quorum is FALSE', () => {
  const h = home('emptyq');
  try {
    assert.equal(quorumAcked(h, 'presence/x.seg1.jsonl', 100, []), false,
      'empty registry never authorizes — peer shrinkage mid-flight cannot delete unreplicated bytes');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('P0-3: orchestration cycle end-to-end — scoped bank replicates, unscoped leaks nothing', () => {
  const hA = home('A');
  const hB = home('B');
  try {
    for (const [h, banks] of [[hA, ['bankA', 'bankSecret']], [hB, ['bankA']]] as Array<[string, string[]]>) {
      for (const b of banks) {
        const root = path.join(h, 'namespaces', 'memory', 'spaces', b, 'history', 'committed', 'mem_main');
        fs.mkdirSync(root, { recursive: true });
        fs.writeFileSync(path.join(root, 'shard1.jsonl'), JSON.stringify({ hello: b }) + '\n');
      }
    }
    const ingressA = path.join(hA, 'federation-ingress', 'devB');
    const ingressB = path.join(hB, 'federation-ingress', 'devA');
    writeFed(hA, [{ peer_device_id: 'devB', egress_dir: ingressB, banks: ['bankA'] }]);
    writeFed(hB, [{ peer_device_id: 'devA', egress_dir: ingressA, banks: ['bankA'] }]);
    const orchA = new Orchestrator(hA);
    const rptA = orchA.runCycle();
    assert.ok(rptA.errors.length === 0, `A cycle clean — got ${rptA.errors.join(';')}`);
    assert.ok(rptA.emitted_frames > 0, 'A emitted frames for scoped bankA');
    const batchFile = fs.readdirSync(ingressB).filter((f) => f.endsWith('.json'))[0];
    assert.ok(batchFile, 'batch materialized in B ingress');
    const batchText = fs.readFileSync(path.join(ingressB, batchFile), 'utf8');
    assert.ok(!batchText.includes('bankSecret'), 'unscoped bank bytes never leave the device — per-bank scoping is physical');
    assert.ok(batchText.includes('bankA'), 'scoped bank bytes flow');
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});

test('P0-4 five-ring closure: outbound artifact + ack return + waterline + quorum + deletion', () => {
  // signed §3.7⑤ closing gate — the half-loop P0-3 proved bytes leave; this proves
  // the deletion-authority loop physically closes end to end
  const hA = home('fiveringA');
  const hB = home('fiveringB');
  try {
    const idA = loadOrCreateDeviceIdentity(hA).device_id;
    const idB = loadOrCreateDeviceIdentity(hB).device_id;
    const ingressA = path.join(hA, 'federation-ingress', idB);
    const ingressB = path.join(hB, 'federation-ingress', idA);
    writeFed(hA, [{ peer_device_id: idB, egress_dir: ingressB, banks: ['bankA'] }]);
    writeFed(hB, [{ peer_device_id: idA, egress_dir: ingressA, banks: ['bankA'] }]);
    // one bank artifact + one presence stream on A
    const bankRoot = path.join(hA, 'namespaces', 'memory', 'spaces', 'bankA', 'history', 'committed', 'mem_main');
    fs.mkdirSync(bankRoot, { recursive: true });
    fs.writeFileSync(path.join(bankRoot, 'shard1.jsonl'), JSON.stringify({ hello: 'bankA' }) + '\n');
    const presRoot = path.join(hA, 'presence');
    fs.mkdirSync(presRoot, { recursive: true });
    const w = Math.floor(Date.now() / (5 * 60 * 1000)) - 2; // sealed window
    const presFile = `mem_main.inst-test.seg${w}.jsonl`;
    fs.writeFileSync(path.join(presRoot, presFile), JSON.stringify({ beat: 1 }) + '\n');
    const presSize = fs.statSync(path.join(presRoot, presFile)).size;

    const orchA = new Orchestrator(hA);
    const orchB = new Orchestrator(hB);
    // ring 1 outbound + ring 2 ingest happens across alternating cycles:
    orchA.runCycle(); // A emits bank+presence+ctl frames into B ingress
    orchB.runCycle(); // B ingests; B emits signed ack artifact into B ctl/ack
    orchB.runCycle(); // B emits ctl/ack frames back into A ingress
    const rptA2 = orchA.runCycle(); // A ingests ack frames; drain absorbs into A ledger

    // ring 2 evidence: ack frames physically returned
    const ledgerRaw = fs.existsSync(path.join(hA, 'rep-ack-ledger.jsonl'))
      ? fs.readFileSync(path.join(hA, 'rep-ack-ledger.jsonl'), 'utf8') : '';
    assert.ok(ledgerRaw.includes(idB), 'ring2: ack return — B-signed witness entries in A ledger');

    // ring 3: waterline progression — sender-side mirror sees confirmed offsets
    const wl = (orchA as never as { loadPeerWaterlines(p: string): Map<string, number> }).loadPeerWaterlines(idB);
    assert.ok(wl.size > 0, 'ring3: waterlines advanced past zero');

    // ring 4: quorum — presence artifact fully confirmed by the union registry member
    const rel = `presence/${presFile}`;
    assert.equal(quorumAcked(hA, rel, presSize, [idB]), true, 'ring4: quorum holds for fully replicated artifact');

    // ring 5: deletion authority fires — sweep removes the quorum-covered presence file
    orchA.runCycle();
    assert.ok(!fs.existsSync(path.join(presRoot, presFile)), 'ring5: quorum-authorized deletion physically executed');
    void rptA2;
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});

test('P0-5 dual-track disjointness: bank-root forgeries never enter either pipe', () => {
  // 小C closing-review probe: dual-track non-intersection as negative evidence.
  // Forge a presence-prefixed file inside a bank root — reserved-word enforcement
  // refuses it in the bank track; the device-global track never scans bank roots
  const h = home('disjoint');
  try {
    const spaceRoot = path.join(h, 'spaces', 'bankA');
    fs.mkdirSync(path.join(spaceRoot, 'presence'), { recursive: true });
    fs.writeFileSync(path.join(spaceRoot, 'presence', 'forged.seg1.jsonl'), 'x');
    fs.writeFileSync(path.join(spaceRoot, 'legit.jsonl'), 'y');
    // track 1: bank scan without homeDir — forgery refused, legit artifact passes
    const bankOnly = scanArtifacts(spaceRoot);
    assert.ok(!bankOnly.some((a) => a.artifact_path.includes('forged')), 'forgery refused in bank track');
    // track 2: bank scan WITH homeDir — device-global artifacts appear but the
    // forgery STILL refused: the two tracks classify disjoint artifact sets
    const withDg = scanArtifacts(spaceRoot, h);
    assert.ok(!withDg.some((a) => a.artifact_path.includes('forged')), 'forgery refused even with device-global walk active');
    // no artifact_path appears twice — zero double-pipe membership
    const paths = withDg.map((a) => a.artifact_path);
    assert.equal(new Set(paths).size, paths.length, 'no artifact rides both pipes — disjointness is physical');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('P0-6 M1 assert self-evidence: startup fail-fast quotes the corrected inequality', () => {
  const h = home('ffprobe');
  try {
    let threw = '';
    try {
      runOrchestratorLoop(h, { once: true, cycleMs: 400000 });
    } catch (e) {
      threw = (e as Error).message;
    }
    assert.ok(threw.includes('window+2'), 'error text quotes the corrected inequality with window term');
    assert.ok(threw.includes('300000'), 'error text carries the measured window value (single-source 5min)');
    assert.ok(threw.includes('400000'), 'error text carries the measured cycle value');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('xiaob-r4: externally-placed bank in space-locations.json replicates via Orchestrator', () => {
  const hA = home('extA');
  const hB = home('extB');
  const extRoot = home('extBankRoot');
  try {
    const extHistory = path.join(extRoot, 'history', 'committed', 'mem_main');
    fs.mkdirSync(extHistory, { recursive: true });
    fs.writeFileSync(path.join(extHistory, 'shard1.jsonl'), JSON.stringify({ from: 'external-volume' }) + '\n');
    fs.writeFileSync(path.join(hA, 'space-locations.json'), JSON.stringify({ bankExt: extRoot }, null, 2));

    const ingressB = path.join(hB, 'federation-ingress', 'devA');
    writeFed(hA, [{ peer_device_id: 'devB', egress_dir: ingressB, banks: ['bankExt'] }]);
    const orchA = new Orchestrator(hA);
    const rptA = orchA.runCycle();
    assert.equal(rptA.errors.length, 0);
    assert.ok(rptA.emitted_frames > 0, 'externally-placed bank must emit replication frames');
    const batchFile = fs.readdirSync(ingressB).find((f) => f.endsWith('.json'));
    assert.ok(batchFile, 'batch file materialized for external bank');
    const batchText = fs.readFileSync(path.join(ingressB, batchFile!), 'utf8');
    assert.ok(batchText.includes('bankExt'), 'external bank space_id present in wire batch');
    assert.ok(batchText.includes('shard1.jsonl'), 'external bank shard path present in wire batch');
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
    fs.rmSync(extRoot, { recursive: true, force: true });
  }
});

test('xiaob-r3-audit: loadAckLedger & loadPeerWaterlines fail closed on malformed JSON and tampered chain', async () => {
  const { loadAckLedger } = await import('../src/profile/local-offline/replication.js');
  const crypto = await import('node:crypto');
  const h = home('ack-failclosed');
  try {
    const ledgerPath = path.join(h, 'rep-ack-ledger.jsonl');
    // Build a valid genesis entry
    const entry1 = {
      v: 1,
      receiver_device_id: 'devB',
      artifact_path: 'history/committed/mem_main/shard1.jsonl',
      confirmed_offset: 128,
      bytes_sha256: 'abc',
      at: new Date().toISOString(),
      prev_hash: 'genesis',
      chain_hash: '',
    };
    entry1.chain_hash = crypto.createHash('sha256')
      .update(`devB|${entry1.artifact_path}:${entry1.confirmed_offset}:${entry1.bytes_sha256}:genesis`)
      .digest('hex');

    // 1) Valid ledger works
    fs.writeFileSync(ledgerPath, JSON.stringify(entry1) + '\n');
    const ok = loadAckLedger(h);
    assert.equal(ok.corrupt, false);
    assert.equal(ok.latest.get(`devB|${entry1.artifact_path}`), 128);
    const orch = new Orchestrator(h);
    const wlOk = (orch as never as { loadPeerWaterlines(p: string): Map<string, number> }).loadPeerWaterlines('devB');
    assert.equal(wlOk.get(entry1.artifact_path), 128);

    // 2) Torn/malformed JSON tail MUST mark corrupt=true and fail closed
    fs.writeFileSync(ledgerPath, JSON.stringify(entry1) + '\n{"receiver_device_id":"devB",TRUNCATED\n');
    const torn = loadAckLedger(h);
    assert.equal(torn.corrupt, true, 'malformed JSON tail must fail closed with corrupt=true');
    assert.equal(torn.latest.size, 0, 'corrupt ledger must return empty latest map');
    const wlTorn = (orch as never as { loadPeerWaterlines(p: string): Map<string, number> }).loadPeerWaterlines('devB');
    assert.equal(wlTorn.size, 0, 'loadPeerWaterlines must fail closed on torn ack ledger');

    // 3) Tampered chain_hash MUST NOT be trusted by loadPeerWaterlines
    const tampered = { ...entry1, confirmed_offset: 999999 };
    fs.writeFileSync(ledgerPath, JSON.stringify(tampered) + '\n');
    const bad = loadAckLedger(h);
    assert.equal(bad.corrupt, true, 'tampered offset with invalid chain_hash must fail closed');
    const wlTampered = (orch as never as { loadPeerWaterlines(p: string): Map<string, number> }).loadPeerWaterlines('devB');
    assert.equal(wlTampered.size, 0, 'loadPeerWaterlines must refuse tampered ack offsets');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});
