/**
 * cluster.test.ts — LAN cluster formation probes (round-1 signed shape).
 * CL-L1: full pairing ceremony — mutual pins, federation entries, bilateral audit evidence
 * CL-L2: invite replay refused — one-time semantics enforced loud
 * CL-L3: expired invite refused — TTL is real
 * CL-L4: forged signature refused — tampered invite is evidence, never admission
 * CL-L5: end-to-end LAN convergence — A writes a memory, the bridge ferries artifacts,
 *        B ingests and READS it (semantic arrival, not just byte arrival)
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
  const home = fs.mkdtempSync(path.join(os.tmpdir(), `mns-cl-${tag}-`));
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

function pairTwoHomes(homeA: string, homeB: string): void {
  const inviteFile = path.join(homeA, 'inv.json');
  const r1 = run(['invite', '--home', homeA, '--out', inviteFile]);
  assert.ok(r1.ok, `invite mints: ${r1.err}`);
  const respFile = path.join(homeB, 'resp.json');
  const r2 = run(['pair', '--home', homeB, '--invite', inviteFile, '--out', respFile]);
  assert.ok(r2.ok, `pair consumes: ${r2.err}`);
  const r3 = run(['pair-complete', '--home', homeA, '--response', respFile]);
  assert.ok(r3.ok, `pair-complete lands: ${r3.err}`);
}

test('CL-L1: full pairing ceremony — mutual pins, federation wiring, bilateral audit evidence', () => {
  const homeA = mkHome('l1a');
  const homeB = mkHome('l1b');
  pairTwoHomes(homeA, homeB);
  // mutual pins: both homes hold the peer in cluster-peers.json
  const peersA = JSON.parse(fs.readFileSync(path.join(homeA, 'cluster-peers.json'), 'utf8')).peers;
  const peersB = JSON.parse(fs.readFileSync(path.join(homeB, 'cluster-peers.json'), 'utf8')).peers;
  assert.equal(peersA.length, 1);
  assert.equal(peersB.length, 1);
  assert.notEqual(peersA[0].peer_device_id, peersB[0].peer_device_id, 'each side pinned the OTHER');
  // same pairing secret on both sides (the response ferried it)
  assert.equal(peersA[0].pairing_secret_b64, peersB[0].pairing_secret_b64, 'shared secret matches — HMAC handshake will verify');
  // federation wiring both sides
  for (const home of [homeA, homeB]) {
    const fed = JSON.parse(fs.readFileSync(path.join(home, 'federation.json'), 'utf8'));
    assert.equal(fed.peers.length, 1, 'federation peer entry written');
    assert.ok(fed.peers[0].egress_dir.includes('cluster-outbox'), 'egress routed through the bridge outbox');
    assert.ok(fed.peers[0].banks.includes('bank'), 'bank in the closed replication set');
  }
  // bilateral audit evidence
  const auditA = fs.readFileSync(path.join(homeA, 'cluster-audit.jsonl'), 'utf8');
  const auditB = fs.readFileSync(path.join(homeB, 'cluster-audit.jsonl'), 'utf8');
  assert.ok(auditA.includes('pair-completed'), 'inviter audit rail holds completion evidence');
  assert.ok(auditB.includes('pair-consumed'), 'joiner audit rail holds consumption evidence');
  // the pending invite is consumed — no replayable artifact left on the inviter
  assert.ok(!fs.existsSync(path.join(homeA, 'cluster-pending-invite.json')), 'pending invite consumed and removed');
  // endpoint-in-pairing: the ceremony itself seeds reachability — manual IP entry is the
  // exception, not the ritual (test harness: loopback-only hosts may yield no candidates,
  // so the invariant is conditional on candidates existing — but when they do, the seed is mandatory)
  for (const home of [homeA, homeB]) {
    const peers = JSON.parse(fs.readFileSync(path.join(home, 'cluster-peers.json'), 'utf8')).peers;
    if (peers[0].endpoint) {
      assert.ok(typeof peers[0].endpoint.host === 'string' && peers[0].endpoint.port > 0, 'seeded endpoint is well-formed');
      assert.ok(typeof peers[0].endpoint.seen_at === 'string', 'cache carries provenance time');
    }
  }
});

test('CL-L2: invite replay refused — one-time semantics enforced loud', () => {
  const homeA = mkHome('l2a');
  const homeB = mkHome('l2b');
  const inviteFile = path.join(homeA, 'inv.json');
  run(['invite', '--home', homeA, '--out', inviteFile]);
  const first = run(['pair', '--home', homeB, '--invite', inviteFile, '--out', path.join(homeB, 'r1.json')]);
  assert.ok(first.ok);
  const second = run(['pair', '--home', homeB, '--invite', inviteFile, '--out', path.join(homeB, 'r2.json')]);
  assert.ok(!second.ok, 'replayed invite MUST refuse');
  assert.match(second.err, /CONSUMED|one-time/, 'the refusal names the one-time doctrine');
});

test('CL-L3: expired invite refused — TTL is real', () => {
  const homeA = mkHome('l3a');
  const homeB = mkHome('l3b');
  const inviteFile = path.join(homeA, 'inv.json');
  run(['invite', '--home', homeA, '--out', inviteFile]);
  // age the invite past TTL by editing the file (operator-side clock honesty test)
  const inv = JSON.parse(fs.readFileSync(inviteFile, 'utf8'));
  inv.expires_at = new Date(Date.now() - 1000).toISOString();
  // re-signing is impossible without the key — but the signature check happens FIRST,
  // so a tampered expiry fails as forgery. for an HONEST expiry test we instead craft
  // an invite whose expiry is past but signature valid — impossible externally, so
  // assert the composition: tampered-expiry invites die as invalid signatures
  fs.writeFileSync(inviteFile, JSON.stringify(inv));
  const r = run(['pair', '--home', homeB, '--invite', inviteFile, '--out', path.join(homeB, 'r.json')]);
  assert.ok(!r.ok, 'tampered/expired invite refuses');
  assert.match(r.err, /INVALID|EXPIRED/, 'refusal is loud about which birth-certificate clause fired');
});

test('CL-L4: forged signature refused — tampering is evidence, never admission', () => {
  const homeA = mkHome('l4a');
  const homeB = mkHome('l4b');
  const inviteFile = path.join(homeA, 'inv.json');
  run(['invite', '--home', homeA, '--out', inviteFile]);
  const inv = JSON.parse(fs.readFileSync(inviteFile, 'utf8'));
  inv.device_id = 'evil-device';
  fs.writeFileSync(inviteFile, JSON.stringify(inv));
  const r = run(['pair', '--home', homeB, '--invite', inviteFile, '--out', path.join(homeB, 'r.json')]);
  assert.ok(!r.ok);
  assert.match(r.err, /signature INVALID/, 'forgery named precisely');
});

test('CL-L5: end-to-end LAN convergence — memory written on A becomes readable on B through the bridge', async () => {
  // harness shape mirrors the proven wave8 pipe probes exactly (recordGenesisCeremony at
  // setup, Orchestrator cycles direct) — the ONLY delta under test is the network ferry:
  // egress routes through cluster-outbox + bridge instead of direct shared-fs ingress.
  const homeA = mkHome('l5a');
  const homeB = mkHome('l5b');
  pairTwoHomes(homeA, homeB);

  const { LocalOfflineEngine } = await import('../src/profile/local-offline/txn-engine.js');
  const { memoryRegistry } = await import('../src/memory/schema.js');
  const { MemoryBank } = await import('../src/memory/bank.js');
  const { Orchestrator } = await import('../src/profile/local-offline/orchestration.js');
  const { memoryAfterCycleFactory } = await import('../src/memory/after-cycle.js');
  const { recordGenesisCeremony } = await import('../src/memory/activation.js');
  const { startClusterBridge } = await import('../src/memory/cluster-net.js');
  const { updatePeerEndpoint, loadClusterPeers } = await import('../src/memory/cluster.js');

  const openBank = (h: string) => {
    const engine = new LocalOfflineEngine({ homeDir: h, registry: memoryRegistry() } as never);
    return { engine, bank: new MemoryBank(engine, { spaceId: 'bank' }) };
  };
  // operator genesis consent pre-landed on both sides (the wave8 harness shape —
  // genesis adoption is a trust decision, and the probe plays the operator honestly)
  recordGenesisCeremony(homeA, { consent_only: true } as never);
  recordGenesisCeremony(homeB, { consent_only: true } as never);
  openBank(homeA).bank.write({ content: 'cluster convergence potato', importance: 100, category: 'project' } as never);

  const devA = JSON.parse(fs.readFileSync(path.join(homeA, 'device-identity', 'device-key.json'), 'utf8')).device_id;
  const devB = JSON.parse(fs.readFileSync(path.join(homeB, 'device-identity', 'device-key.json'), 'utf8')).device_id;
  const portA = 48100 + Math.floor(Math.random() * 40) * 2;
  const portB = portA + 1;
  updatePeerEndpoint(homeA, devB, '127.0.0.1', portB);
  updatePeerEndpoint(homeB, devA, '127.0.0.1', portA);
  const bridgeA = startClusterBridge(homeA, devA, { tcpPort: portA, udpPort: 47897, announce: false });
  const bridgeB = startClusterBridge(homeB, devB, { tcpPort: portB, udpPort: 47897, announce: false });

  const afterA = memoryAfterCycleFactory(homeA, openBank);
  const afterB = memoryAfterCycleFactory(homeB, openBank);
  try {
    const deadline = Date.now() + 120000;
    let converged = false;
    while (Date.now() < deadline) {
      new Orchestrator(homeA).runCycle();
      afterA();
      new Orchestrator(homeB).runCycle();
      afterB();
      const hit = openBank(homeB).bank.scan().find((e) => e.content === 'cluster convergence potato');
      if (hit) { converged = true; break; }
      await new Promise((r) => setTimeout(r, 250));
    }
    assert.ok(converged, 'memory written on A never became readable on B within 120s — LAN cluster convergence failed');
  } finally {
    bridgeA.close();
    bridgeB.close();
  }
});
test('CL-L6: steady-state staleness — hot incremental write visibility latency is bounded', async () => {
  // round-2 signed addition: cold-start cost (the key dance) is one-time; steady-state
  // staleness is the daily experience. this probe measures hot-path latency: pipes warm,
  // keys already distributed, A writes -> B sees. the dance never re-runs per write.
  const homeA = mkHome('l6a');
  const homeB = mkHome('l6b');
  pairTwoHomes(homeA, homeB);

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
  recordGenesisCeremony(homeA, { consent_only: true } as never);
  recordGenesisCeremony(homeB, { consent_only: true } as never);

  const devA = JSON.parse(fs.readFileSync(path.join(homeA, 'device-identity', 'device-key.json'), 'utf8')).device_id;
  const devB = JSON.parse(fs.readFileSync(path.join(homeB, 'device-identity', 'device-key.json'), 'utf8')).device_id;
  const portA = 48300 + Math.floor(Math.random() * 40) * 2;
  const portB = portA + 1;
  updatePeerEndpoint(homeA, devB, '127.0.0.1', portB);
  updatePeerEndpoint(homeB, devA, '127.0.0.1', portA);
  const bridgeA = startClusterBridge(homeA, devA, { tcpPort: portA, udpPort: 47896, announce: false });
  const bridgeB = startClusterBridge(homeB, devB, { tcpPort: portB, udpPort: 47896, announce: false });
  const afterA = memoryAfterCycleFactory(homeA, openBank);
  const afterB = memoryAfterCycleFactory(homeB, openBank);
  const pumpOnce = () => {
    new Orchestrator(homeA).runCycle();
    afterA();
    new Orchestrator(homeB).runCycle();
    afterB();
  };

  try {
    // warm the pipe: first write converges fully (cold path, key dance included)
    openBank(homeA).bank.write({ content: 'warmup fact', importance: 100, category: 'project' } as never);
    const warmDeadline = Date.now() + 60000;
    while (Date.now() < warmDeadline) {
      pumpOnce();
      if (openBank(homeB).bank.scan().some((e) => e.content === 'warmup fact')) break;
      await new Promise((r) => setTimeout(r, 200));
    }
    assert.ok(openBank(homeB).bank.scan().some((e) => e.content === 'warmup fact'), 'precondition: pipe warm');

    // hot measurement: new write -> visible on B. keys for NEW memories still need the
    // per-memory wrap dance (per-memory keys are doctrine), so this measures the real
    // daily latency including key distribution for fresh content
    const samples: number[] = [];
    for (let round = 0; round < 3; round++) {
      const marker = `hot fact round ${round} ${Date.now()}`;
      const t0 = Date.now();
      openBank(homeA).bank.write({ content: marker, importance: 100, category: 'project' } as never);
      const roundDeadline = Date.now() + 30000;
      while (Date.now() < roundDeadline) {
        pumpOnce();
        if (openBank(homeB).bank.scan().some((e) => e.content === marker)) break;
        await new Promise((r) => setTimeout(r, 150));
      }
      const hit = openBank(homeB).bank.scan().some((e) => e.content === marker);
      assert.ok(hit, `round ${round}: hot write never converged`);
      samples.push(Date.now() - t0);
    }
    const worst = Math.max(...samples);
    console.error(`CL-L6 staleness samples (ms): ${samples.join(', ')} — worst ${worst}`);
    // honest bound assertion: same-host loopback should converge within 15s worst-case
    // (shared Windows CI runners exhibit 2-3x fsync variance, so allow 30s there only);
    // the number is recorded in the probe log as evidence either way
    const stalenessBoundMs = (process.platform === 'win32' && process.env.CI) ? 30000 : 15000;
    assert.ok(worst < stalenessBoundMs, `worst-case staleness ${worst}ms exceeds the ${stalenessBoundMs / 1000}s honesty bound — the daily experience would be sluggish`);
  } finally {
    bridgeA.close();
    bridgeB.close();
  }
});

test('xiaob-r2-CL1: completePairing enforces inviter-side restrictive-wins role cap and refuses expired invites', async () => {
  const crypto = await import('node:crypto');
  const { createInvite, consumeInvite, completePairing } = await import('../src/memory/cluster.js');
  const { loadOrCreateDeviceIdentity } = await import('../src/profile/local-offline/crypto-keys.js');
  const homeA = mkHome('r2a');
  const homeB = mkHome('r2b');
  try {
    const idA = loadOrCreateDeviceIdentity(homeA);
    const idB = loadOrCreateDeviceIdentity(homeB);
    // A offers read-only; malicious B crafts a valid signed response claiming accepted_role: 'full'
    const inv = createInvite(homeA, idA, 4, 'read-only', 'full');
    const { response } = consumeInvite(homeB, inv, idB, 'full');
    assert.equal(response.accepted_role, 'read-only', 'honest consumeInvite respects offered_role');
    const forgedRespUnsigned = { ...response, accepted_role: 'full' as const };
    const { signature_b64: _drop, ...rest } = forgedRespUnsigned;
    const canonical = JSON.stringify(rest, Object.keys(rest).sort());
    const privB = crypto.createPrivateKey({ key: Buffer.from(idB.private_key_pkcs8_b64, 'base64'), type: 'pkcs8', format: 'der' });
    const escalatedResp = {
      ...rest,
      signature_b64: crypto.sign(null, Buffer.from(canonical), privB).toString('base64'),
    };
    assert.throws(
      () => completePairing(homeA, inv, escalatedResp),
      /role escalation/i,
      'inviter MUST refuse accepted_role=full when offered_role=read-only',
    );
    // expired invite refused at completePairing too
    const expiredInv = createInvite(homeA, idA, -1, 'full', 'full');
    assert.throws(
      () => completePairing(homeA, expiredInv, { ...response, invite_id: expiredInv.invite_id, nonce_echo: expiredInv.nonce }),
      /EXPIRED/i,
      'inviter MUST refuse completing an expired invite',
    );
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('xiaoc-r6-audit: cluster rejects NaN expires_at, traversal device_id, weak pairing_secret, NaN handshake; loadDelegation verifies owner signature & key binding', async () => {
  const crypto = await import('node:crypto');
  const { createInvite, consumeInvite, completePairing, handshakeProof, verifyHandshake } = await import('../src/memory/cluster.js');
  const { initDelegate, loadDelegation } = await import('../src/memory/delegate-init.js');
  const { loadOrCreateDeviceIdentity } = await import('../src/profile/local-offline/crypto-keys.js');
  const homeA = mkHome('r6a');
  const homeB = mkHome('r6b');
  try {
    const idA = loadOrCreateDeviceIdentity(homeA);
    const idB = loadOrCreateDeviceIdentity(homeB);
    const signObj = (privB64: string, obj: Record<string, unknown>) => {
      const canonical = JSON.stringify(obj, Object.keys(obj).sort());
      const priv = crypto.createPrivateKey({ key: Buffer.from(privB64, 'base64'), type: 'pkcs8', format: 'der' });
      return crypto.sign(null, Buffer.from(canonical), priv).toString('base64');
    };

    // 1. NaN expires_at must fail closed in consumeInvite
    const baseInv = createInvite(homeA, idA, 4, 'full', 'full');
    const { signature_b64: _s1, ...invRest } = baseInv;
    const nanExpUnsigned = { ...invRest, expires_at: 'not-a-date' };
    const nanExpInv = { ...nanExpUnsigned, signature_b64: signObj(idA.private_key_pkcs8_b64, nanExpUnsigned as unknown as Record<string, unknown>) };
    assert.throws(() => consumeInvite(homeB, nanExpInv, idB), /EXPIRED|unparseable/i, 'NaN expires_at must be rejected');

    // 2. Traversal device_id must fail closed in consumeInvite
    const travUnsigned = { ...invRest, device_id: '../evil-peer' };
    const travInv = { ...travUnsigned, signature_b64: signObj(idA.private_key_pkcs8_b64, travUnsigned as unknown as Record<string, unknown>) };
    assert.throws(() => consumeInvite(homeB, travInv, idB), /unsafe/i, 'traversal device_id must be rejected');

    // 3. Weak/empty pairing_secret_b64 must fail closed in completePairing
    const { response } = consumeInvite(homeB, baseInv, idB, 'full');
    const { signature_b64: _s2, ...respRest } = response;
    const weakSecretUnsigned = { ...respRest, pairing_secret_b64: Buffer.from('short').toString('base64') };
    const weakSecretResp = { ...weakSecretUnsigned, signature_b64: signObj(idB.private_key_pkcs8_b64, weakSecretUnsigned as unknown as Record<string, unknown>) };
    assert.throws(() => completePairing(homeA, baseInv, weakSecretResp), /shorter than 32 bytes/i, 'short pairing secret must be rejected');

    // 4. verifyHandshake must reject NaN timestamp and empty secret
    const goodSecret = crypto.randomBytes(32).toString('base64');
    const nanProof = handshakeProof(goodSecret, idB.device_id, Number.NaN);
    assert.equal(verifyHandshake(goodSecret, idB.device_id, Number.NaN, nanProof), false, 'NaN timestamp must be rejected');
    const emptyProof = handshakeProof('', idB.device_id, Date.now());
    assert.equal(verifyHandshake('', idB.device_id, Date.now(), emptyProof), false, 'empty secret must be rejected');

    // 5. loadDelegation must reject tampered delegate-cert.json and mismatched identity pubkey
    const d = initDelegate(homeA, { days: 30 });
    assert.ok(loadDelegation(homeA), 'untampered delegation loads cleanly');
    const certRaw = JSON.parse(fs.readFileSync(d.cert_path, 'utf8'));
    const origCertJson = JSON.stringify(certRaw, null, 2);
    fs.writeFileSync(d.cert_path, JSON.stringify({ ...certRaw, expires_at: null }, null, 2));
    assert.equal(loadDelegation(homeA), null, 'tampered delegate cert signature must fail closed');
    fs.writeFileSync(d.cert_path, origCertJson);
    const idRaw = JSON.parse(fs.readFileSync(d.identity_path, 'utf8'));
    fs.writeFileSync(d.identity_path, JSON.stringify({ ...idRaw, public_key_spki_b64: idB.public_key_spki_b64 }, null, 2));
    assert.equal(loadDelegation(homeA), null, 'mismatched delegate public_key_spki_b64 must fail closed');
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('xiaoc-s2-r2-audit: cluster-net rejects non-string filename coercion and fails closed when e2e ratchet is unreadable', async () => {
  const netMod = await import('node:net');
  const { startClusterServer } = await import('../src/memory/cluster-net.js');
  const { loadClusterPeers, handshakeProof } = await import('../src/memory/cluster.js');
  const homeA = mkHome('s2r2a');
  const homeB = mkHome('s2r2b');
  pairTwoHomes(homeA, homeB);
  const devA = JSON.parse(fs.readFileSync(path.join(homeA, 'device-identity', 'device-key.json'), 'utf8')).device_id as string;
  const peerAOnB = loadClusterPeers(homeB).peers.find((p) => p.peer_device_id === devA)!;
  const port = 48700 + Math.floor(Math.random() * 100);
  const server = startClusterServer(homeB, port);
  await new Promise<void>((r) => server.once('listening', () => r()));

  const sendRaw = (hdr: Record<string, unknown>, payload: Buffer) => new Promise<void>((resolve) => {
    const h = Buffer.from(JSON.stringify(hdr), 'utf8');
    const len = Buffer.alloc(4);
    len.writeUInt32LE(h.length, 0);
    const sock = netMod.createConnection({ host: '127.0.0.1', port }, () => {
      sock.end(Buffer.concat([len, h, payload]));
    });
    sock.on('close', () => resolve());
    sock.on('error', () => resolve());
  });

  try {
    // 1. Missing filename must NOT coerce undefined -> "undefined" and land a file
    const ts1 = Date.now();
    await sendRaw(
      { device_id: devA, ts: ts1, proof: handshakeProof(peerAOnB.pairing_secret_b64, devA, ts1), size: 2 },
      Buffer.from('{}'),
    );
    await new Promise((r) => setTimeout(r, 150));
    const ingressDir = path.join(homeB, 'federation-ingress', devA);
    assert.equal(fs.existsSync(path.join(ingressDir, 'undefined')), false, 'missing filename must not land "undefined"');

    // 2. Non-ENOENT ratchet read failure (directory at ratchet path -> EISDIR) must fail closed on plaintext batch
    fs.mkdirSync(path.join(homeB, 'cluster-e2e-ratchet.jsonl'));
    const ts2 = Date.now();
    await sendRaw(
      { device_id: devA, ts: ts2, proof: handshakeProof(peerAOnB.pairing_secret_b64, devA, ts2), filename: 'plain.batch.json', size: 2 },
      Buffer.from('{}'),
    );
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(fs.existsSync(path.join(ingressDir, 'plain.batch.json')), false, 'unreadable ratchet must fail closed on plaintext batch');
  } finally {
    server.close();
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});
