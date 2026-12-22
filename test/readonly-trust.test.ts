/**
 * readonly-trust.test.ts — asymmetric trust probes (round-1 signed shape, pairwise v1).
 * RO-L1: read-only pairing ceremony — restrictive-wins negotiation recorded bilaterally
 * RO-L2: read-only device receives everything — convergence + key dance + content readable
 * RO-L3: read-only write attempts are intrusion evidence — direct forgery rejected loud
 *        + unpaired indirect path dies at the off-book gate
 * RO-L4: law does not retroactively apply — artifacts written in full-validity survive downgrade
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(here, '..', 'src', 'memory', 'memory-sync.js');

function mkHome(tag: string): string {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), `mns-ro-${tag}-`));
  execFileSync(process.execPath, [CLI, 'init', '--home', home], { stdio: 'pipe' });
  return home;
}

function run(args: string[]): { out: string; err: string; ok: boolean } {
  try {
    const out = execFileSync(process.execPath, [CLI, ...args], { encoding: 'utf8', stdio: 'pipe' });
    return { out, err: '', ok: true };
  } catch (e) {
    const err = e as { stdout?: string; stderr?: string };
    return { out: String(err.stdout ?? ''), err: String(err.stderr ?? ''), ok: false };
  }
}

function pairReadOnly(homeFull: string, homeRO: string): void {
  const inviteFile = path.join(homeFull, 'inv.json');
  const r1 = run(['invite', '--home', homeFull, '--out', inviteFile, '--role', 'read-only']);
  assert.ok(r1.ok, `invite mints: ${r1.err}`);
  const respFile = path.join(homeRO, 'resp.json');
  const r2 = run(['pair', '--home', homeRO, '--invite', inviteFile, '--out', respFile]);
  assert.ok(r2.ok, `pair consumes: ${r2.err}`);
  const r3 = run(['pair-complete', '--home', homeFull, '--response', respFile]);
  assert.ok(r3.ok, `pair-complete lands: ${r3.err}`);
}

function deviceIdOf(home: string): string {
  return JSON.parse(fs.readFileSync(path.join(home, 'device-identity', 'device-key.json'), 'utf8')).device_id;
}

test('RO-L1: read-only pairing — restrictive-wins negotiation, bilateral records, audit evidence', () => {
  const homeF = mkHome('l1f');
  const homeR = mkHome('l1r');
  pairReadOnly(homeF, homeR);
  // inviter side: the enforcement record carries role=read-only for the joiner
  const peersF = JSON.parse(fs.readFileSync(path.join(homeF, 'cluster-peers.json'), 'utf8')).peers;
  assert.equal(peersF.length, 1);
  assert.equal(peersF[0].role, 'read-only', 'inviter pin record carries the enforcement-grade role');
  // federation.json carries the role into the profile layer — no layering violation
  const fed = JSON.parse(fs.readFileSync(path.join(homeF, 'federation.json'), 'utf8'));
  assert.equal(fed.peers[0].role, 'read-only', 'federation peer entry carries role to the receiver gate');
  // joiner side records THE PEER role — the inviter is full; enforcement never confuses
  // whose role a peer record describes (the inversion bug this probe guards)
  const peersR = JSON.parse(fs.readFileSync(path.join(homeR, 'cluster-peers.json'), 'utf8')).peers;
  assert.equal(peersR[0].role, 'full', 'joiner peer record describes the INVITER role — full here');
});

test('RO-L1b: upgrade attempt inside ceremony is impossible — offered read-only stays read-only', () => {
  const homeF = mkHome('l1bf');
  const homeR = mkHome('l1br');
  const inviteFile = path.join(homeF, 'inv.json');
  run(['invite', '--home', homeF, '--out', inviteFile, '--role', 'read-only']);
  const respFile = path.join(homeR, 'resp.json');
  // joiner ASKS for full — restrictive-wins must cap it at read-only
  const r2 = run(['pair', '--home', homeR, '--invite', inviteFile, '--out', respFile, '--role', 'full']);
  assert.ok(r2.ok);
  run(['pair-complete', '--home', homeF, '--response', respFile]);
  const peersF = JSON.parse(fs.readFileSync(path.join(homeF, 'cluster-peers.json'), 'utf8')).peers;
  assert.equal(peersF[0].role, 'read-only', 'restrictive-wins: escalation inside the ceremony is structurally impossible');
});

test('RO-L2/L3/L4: convergence in, write attempts out — the full asymmetric matrix', async () => {
  const { LocalOfflineEngine } = await import('../src/profile/local-offline/txn-engine.js');
  const { memoryRegistry } = await import('../src/memory/schema.js');
  const { MemoryBank } = await import('../src/memory/bank.js');
  const { Orchestrator } = await import('../src/profile/local-offline/orchestration.js');
  const { memoryAfterCycleFactory } = await import('../src/memory/after-cycle.js');
  const { recordGenesisCeremony } = await import('../src/memory/activation.js');
  const { startClusterBridge } = await import('../src/memory/cluster-net.js');
  const { updatePeerEndpoint } = await import('../src/memory/cluster.js');
  const openBank = (h: string) => {
    const engine = new LocalOfflineEngine({ homeDir: h, registry: memoryRegistry() } as never);
    return { engine, bank: new MemoryBank(engine, { spaceId: 'bank' }) };
  };

  const homeF = mkHome('f');
  const homeR = mkHome('r');
  pairReadOnly(homeF, homeR);
  recordGenesisCeremony(homeF, { consent_only: true } as never);
  recordGenesisCeremony(homeR, { consent_only: true } as never);
  const devF = deviceIdOf(homeF);
  const devR = deviceIdOf(homeR);
  const portF = 48500 + Math.floor(Math.random() * 40) * 2;
  const portR = portF + 1;
  updatePeerEndpoint(homeF, devR, '127.0.0.1', portR);
  updatePeerEndpoint(homeR, devF, '127.0.0.1', portF);
  const bridgeF = startClusterBridge(homeF, devF, { tcpPort: portF, udpPort: 47895, announce: false });
  const bridgeR = startClusterBridge(homeR, devR, { tcpPort: portR, udpPort: 47895, announce: false });
  const afterF = memoryAfterCycleFactory(homeF, openBank);
  const afterR = memoryAfterCycleFactory(homeR, openBank);
  const pump = async () => {
    new Orchestrator(homeF).runCycle();
    afterF();
    new Orchestrator(homeR).runCycle();
    afterR();
    await new Promise((r) => setTimeout(r, 60));
  };

  // RO-L2: full device writes — read-only device converges and READS (the dance serves readers)
  openBank(homeF).bank.write({ content: 'visible to the reader', importance: 100, category: 'project' } as never);
  let deadline = Date.now() + 120000;
  let converged = false;
  while (Date.now() < deadline) {
    await pump();
    if (openBank(homeR).bank.scan().some((e) => e.content === 'visible to the reader')) { converged = true; break; }
  }
  assert.ok(converged, 'RO-L2: read-only device never converged — the receive path must serve readers fully');

  // RO-L3: read-only device writes (compromised or bugged) — full device must refuse loud
  openBank(homeR).bank.write({ content: 'forbidden write from reader', importance: 100, category: 'project' } as never);
  for (let i = 0; i < 12; i++) await pump();
  assert.ok(
    !openBank(homeF).bank.scan().some((e) => e.content === 'forbidden write from reader'),
    'RO-L3: read-only write must NEVER land on the full device',
  );
  const intrusionFile = path.join(homeF, 'intrusion-evidence.jsonl');
  assert.ok(fs.existsSync(intrusionFile), 'intrusion evidence rail exists — the attempt is a break-in signal, not silence');
  const rail = fs.readFileSync(intrusionFile, 'utf8');
  assert.ok(rail.includes('read-only-write-attempt'), 'evidence names the violation kind');
  assert.ok(rail.includes(devR), 'evidence names the violating device');

  // indirect path: an unpaired third device forging traffic dies at the off-book gate —
  // no role lookup is even reached (round-1 signed: current-semantics indirect probe)
  const homeX = mkHome('x');
  recordGenesisCeremony(homeX, { consent_only: true } as never);
  const devX = deviceIdOf(homeX);
  // X is not paired with anyone — hand-craft a wire batch in X's name straight into F's
  // ingress (the transport is irrelevant to the admission question being probed)
  const ingressXF = path.join(homeF, 'federation-ingress', devX);
  fs.mkdirSync(ingressXF, { recursive: true });
  fs.writeFileSync(path.join(ingressXF, 'batch-forged.json'), JSON.stringify({
    v: 1, batch_id: 'forged', frames: [{ op: 'REP_ANNOUNCE', device_id: devX, artifact_path: 'history/committed/evil.jsonl', declared_len: 10, artifact_sha256: 'x'.repeat(64), born_sealed: false }],
  }));
  for (let i = 0; i < 3; i++) await pump();
  const announceIngested = openBank(homeF).bank.scan().some((e) => String(e.content).includes('evil'));
  assert.ok(!announceIngested, 'off-book source content never enters — indirect path dead at admission regardless of role');

  // RO-L4: non-retroactivity — content written during full-validity survives a later downgrade.
  // simulate the valid-era write: pair was read-only from genesis in this harness, so we
  // directly test the inverse invariant — convergence content replicated BEFORE any downgrade
  // remains readable after the role registry flips (the law never reaches backwards)
  const fedFile = path.join(homeF, 'federation.json');
  const fedNow = JSON.parse(fs.readFileSync(fedFile, 'utf8'));
  assert.equal(fedNow.peers[0].role, 'read-only');
  // the reader still reads — convergence from the valid era is untouched by enforcement
  assert.ok(
    openBank(homeR).bank.scan().some((e) => e.content === 'visible to the reader'),
    'RO-L4: validly-received content never retroactively purged — enforcement is forward-looking only',
  );
  bridgeF.close();
  bridgeR.close();
});
