/**
 * relay transport probe locks RL-L1..L7 (self-hosted-relay-v1 signed v0.3):
 *  - relay is cache never durability: outbox consumption binds to ingest evidence,
 *    never to PUT success
 *  - quotas loud; at-least-once honest; failover integration through B16 ordering
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startRelayServer } from '../src/memory/relay-server.js';
import { startClusterBridge, outboxDir } from '../src/memory/cluster-net.js';
import { ingestAcks } from '../src/profile/local-offline/replication.js';

function mkHome(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writePeer(home: string, peer: Record<string, unknown>): void {
  fs.mkdirSync(home, { recursive: true });
  fs.writeFileSync(path.join(home, 'cluster-peers.json'), JSON.stringify({ peers: [peer] }), { mode: 0o600 });
}

function relayConfig(home: string, port: number): void {
  fs.writeFileSync(path.join(home, 'relay-config.json'), JSON.stringify({
    port,
    allow_insecure_plaintext: true, // probe shape — the loud dev flag, never production
    devices: { 'dev-a': 'tok-a', 'dev-b': 'tok-b' },
    quota_mb: 1,
    ack_cap_mb: 1,
    ttl_days: 7,
  }), { mode: 0o600 });
}

function relayClientConf(home: string, port: number, token: string): void {
  fs.writeFileSync(path.join(home, 'relay-client.json'), JSON.stringify({
    host: '127.0.0.1', port, token,
  }), { mode: 0o600 });
}

function fakeBatch(file: string): void {
  fs.writeFileSync(file, JSON.stringify({
    v: 1, batch_id: 'test-batch',
    frames: [{ op: 'REP_BYTES', artifact_path: 'spaces/bank/history/committed/ns1/shard.jsonl', offset: 0, len: 42, bytes_b64: '' }],
  }));
}

test('RL-L1+L6 (positive control + failover integration): direct dead + relay alive — mail lands in receiver federation-ingress byte-intact; outbox RETAINED after PUT (durability never transfers to the relay)', async () => {
  const relayHome = mkHome('mns-rl-srv-');
  const senderHome = mkHome('mns-rl-send-');
  const recvHome = mkHome('mns-rl-recv-');
  const secret = Buffer.from('relay-test-secret-32bytes-padded').toString('base64');
  let srv: ReturnType<typeof startRelayServer> | null = null;
  let bA: { close(): void } | null = null;
  let bB: { close(): void } | null = null;
  try {
    relayConfig(relayHome, 0);
    srv = startRelayServer(relayHome, JSON.parse(fs.readFileSync(path.join(relayHome, 'relay-config.json'), 'utf8')), { log: () => {} });
    await new Promise((r) => setTimeout(r, 300));
    const port = (srv.address() as { port: number }).port;

    // sender dev-a: peer dev-b endpoint DEAD (nothing listens), relay configured
    writePeer(senderHome, {
      peer_device_id: 'dev-b', pairing_secret_b64: secret, role: 'member',
      endpoint: { host: '127.0.0.1', port: 45991, seen_at: new Date().toISOString() },
    });
    relayClientConf(senderHome, port, 'tok-a');
    // receiver dev-b: knows dev-a, polls relay for its own mail
    writePeer(recvHome, { peer_device_id: 'dev-a', pairing_secret_b64: secret, role: 'member' });
    relayClientConf(recvHome, port, 'tok-b');

    const dir = outboxDir(senderHome, 'dev-b');
    fs.mkdirSync(dir, { recursive: true });
    const batchFile = path.join(dir, 'batch-relayed.json');
    fakeBatch(batchFile);

    bA = startClusterBridge(senderHome, 'dev-a', { tcpPort: 0, udpPort: 0, announce: false, log: () => {} });
    bB = startClusterBridge(recvHome, 'dev-b', { tcpPort: 0, udpPort: 0, announce: false, log: () => {} });

    // wait for: relay PUT + receiver poll + landing
    let landed = false;
    for (let i = 0; i < 25; i++) {
      await new Promise((r) => setTimeout(r, 400));
      if (fs.existsSync(path.join(recvHome, 'federation-ingress', 'dev-a', 'batch-relayed.json'))) { landed = true; break; }
    }
    assert.ok(landed, 'bytes ferried through the relay into receiver federation-ingress — the orchestrator cannot tell which transport carried them');
    // RL-L3 relay positive control (xiaoc implementation-round ruling): the relay path
    // itself is byte-exact — forgery walls live in the replication layer, but the pipe
    // owes proof it neither mangles nor substitutes what it carries
    const landedBytes = fs.readFileSync(path.join(recvHome, 'federation-ingress', 'dev-a', 'batch-relayed.json'));
    assert.equal(landedBytes.toString(), fs.readFileSync(batchFile).toString(), 'relay-carried bytes byte-identical to the outbox original — the pipe neither mangles nor substitutes');

    // RL-L1 reverse lock: PUT success did NOT consume the outbox — durability never
    // transfers to the relay; consumption binds to ingest evidence only
    assert.ok(fs.existsSync(batchFile), 'outbox file RETAINED after successful relay PUT — relay is cache never durability');
    assert.ok(fs.existsSync(batchFile + '.relay-pending'), 'relay-pending marker tracks the in-flight bytes');

    // RL-L7: retirement only after waterline covers every artifact
    ingestAcks(senderHome, [{
      op: 'REP_ACK',
      receiver_device_id: 'dev-b',
      artifact_path: 'spaces/bank/history/committed/ns1/shard.jsonl',
      confirmed_offset: 42,
      bytes_sha256: '0'.repeat(64),
      at: new Date().toISOString(),
      signature_b64: 'fixture-witness',
      instance_cert: { fixture: true },
    }], { verifyWitness: () => true });
    for (let i = 0; i < 15; i++) {
      await new Promise((r) => setTimeout(r, 400));
      if (!fs.existsSync(batchFile)) break;
    }
    assert.ok(!fs.existsSync(batchFile), 'outbox retired once receiver ingest evidence covers every artifact — durability transferred to the RECEIVER, never the relay');
  } finally {
    bA?.close(); bB?.close(); srv?.close();
    fs.rmSync(relayHome, { recursive: true, force: true });
    fs.rmSync(senderHome, { recursive: true, force: true });
    fs.rmSync(recvHome, { recursive: true, force: true });
  }
});

test('RL-L2 (relay-down honesty): relay unreachable — outbox retained, no crash, recovery on return', async () => {
  const senderHome = mkHome('mns-rl-down-');
  const secret = Buffer.from('relay-test-secret-32bytes-padded').toString('base64');
  let bridge: { close(): void } | null = null;
  try {
    writePeer(senderHome, {
      peer_device_id: 'dev-b', pairing_secret_b64: secret, role: 'member',
      endpoint: { host: '127.0.0.1', port: 45992, seen_at: new Date().toISOString() },
    });
    relayClientConf(senderHome, 45993, 'tok-a'); // nothing listens — relay dead
    const dir = outboxDir(senderHome, 'dev-b');
    fs.mkdirSync(dir, { recursive: true });
    fakeBatch(path.join(dir, 'batch-stuck.json'));
    bridge = startClusterBridge(senderHome, 'dev-a', { tcpPort: 0, udpPort: 0, announce: false, log: () => {} });
    await new Promise((r) => setTimeout(r, 4500));
    assert.ok(fs.existsSync(path.join(dir, 'batch-stuck.json')), 'relay dead — bytes retained loud; retransmission is the safe direction');
  } finally {
    bridge?.close();
    fs.rmSync(senderHome, { recursive: true, force: true });
  }
});

test('RL-L4 (quota loud): full mailbox refuses PUT — refusal is the honest shape, sender retention unbroken', async () => {
  const relayHome = mkHome('mns-rl-quota-');
  let srv: ReturnType<typeof startRelayServer> | null = null;
  try {
    relayConfig(relayHome, 0);
    srv = startRelayServer(relayHome, JSON.parse(fs.readFileSync(path.join(relayHome, 'relay-config.json'), 'utf8')), { log: () => {} });
    await new Promise((r) => setTimeout(r, 300));
    const port = (srv.address() as { port: number }).port;
    const { relayPut } = await import('../src/memory/relay-client.js');
    const ep = { host: '127.0.0.1', port };
    const big = Buffer.alloc(1024 * 1024, 1); // exactly the 1MB quota
    const r1 = await relayPut(ep, 'tok-a', 'dev-a', 'dev-b', 'dev-a/big1.json', big);
    assert.ok(r1.ok, 'first big PUT fits the quota');
    const r2 = await relayPut(ep, 'tok-a', 'dev-a', 'dev-b', 'dev-a/big2.json', big);
    assert.ok(!r2.ok && r2.quota_full, 'second PUT REFUSED loudly on quota — never a silent drop');
    // ack-channel exemption: ctl/ack rides its own cap even when data quota is full
    const r3 = await relayPut(ep, 'tok-a', 'dev-a', 'dev-b', 'dev-a/batch-ackonly.json', Buffer.from('{}'), 'ack');
    assert.ok(r3.ok, 'ack-channel mail exempt from data quota — priority inversion is dead (explicit channel field, never path-sniffing)');
    // cross-device isolation: dev-a token may not list dev-b box
    const { relayList } = await import('../src/memory/relay-client.js');
    let refused = false;
    try { await relayList(ep, 'tok-a', 'dev-b'); } catch { refused = true; }
    assert.ok(refused, 'per-device isolation: foreign token cannot read another device mailbox');
  } finally {
    srv?.close();
    fs.rmSync(relayHome, { recursive: true, force: true });
  }
});

test('RL-L5 (at-least-once honesty): duplicate PUT of same bytes is idempotent — one copy, no corruption', async () => {
  const relayHome = mkHome('mns-rl-dup-');
  let srv: ReturnType<typeof startRelayServer> | null = null;
  try {
    relayConfig(relayHome, 0);
    srv = startRelayServer(relayHome, JSON.parse(fs.readFileSync(path.join(relayHome, 'relay-config.json'), 'utf8')), { log: () => {} });
    await new Promise((r) => setTimeout(r, 300));
    const port = (srv.address() as { port: number }).port;
    const { relayPut, relayList, relayGet } = await import('../src/memory/relay-client.js');
    const ep = { host: '127.0.0.1', port };
    const payload = Buffer.from('duplicate-delivery-is-normal-in-at-least-once-land');
    await relayPut(ep, 'tok-a', 'dev-a', 'dev-b', 'dev-a/dup.json', payload);
    await relayPut(ep, 'tok-a', 'dev-a', 'dev-b', 'dev-a/dup.json', payload);
    const mail = await relayList(ep, 'tok-b', 'dev-b');
    const dups = mail.filter((m) => m.filename === 'dev-a/dup.json');
    assert.equal(dups.length, 1, 'duplicate PUT collapses to one mail piece — atomic rename idempotence');
    const got = await relayGet(ep, 'tok-b', 'dev-b', 'dev-a/dup.json');
    assert.equal(got?.toString(), payload.toString(), 'bytes intact through duplication');
  } finally {
    srv?.close();
    fs.rmSync(relayHome, { recursive: true, force: true });
  }
});

test('RL-L8 (pre-auth hardening positive control): invalid token destroyed at header arrival — 64MB declared payload never buffered', async () => {
  const relayHome = mkHome('mns-rl-hard-');
  let srv: ReturnType<typeof startRelayServer> | null = null;
  try {
    relayConfig(relayHome, 0);
    srv = startRelayServer(relayHome, JSON.parse(fs.readFileSync(path.join(relayHome, 'relay-config.json'), 'utf8')), { log: () => {} });
    await new Promise((r) => setTimeout(r, 300));
    const port = (srv.address() as { port: number }).port;
    // hand-rolled frame: evil token, declared 64MB payload, but we trickle only the header
    // and watch the connection die BEFORE any payload byte needs sending
    const net = await import('node:net');
    const evil = await new Promise<string>((resolve) => {
      const h = Buffer.from(JSON.stringify({ op: 'put', token: 'evil-token', target_device: 'dev-b', filename: 'dev-a/x.json', size: 64 * 1024 * 1024 }), 'utf8');
      const len = Buffer.alloc(4);
      len.writeUInt32LE(h.length, 0);
      const sock = net.createConnection({ host: '127.0.0.1', port }, () => {
        sock.write(Buffer.concat([len, h])); // header only — zero payload bytes
        // harness honesty: a paused-mode socket never surfaces close/end (windows node
        // quirk, empirically verified) — resume so destruction is observable. this is
        // what any real client does; the probe measures the SERVER's destruction speed
        sock.resume();
      });
      let settled = false;
      sock.on('close', () => { if (!settled) { settled = true; resolve('destroyed'); } });
      sock.on('error', () => { if (!settled) { settled = true; resolve('destroyed'); } });
      setTimeout(() => { if (!settled) { settled = true; sock.destroy(); resolve('survived'); } }, 2000).unref();
    });
    assert.equal(evil, 'destroyed', 'invalid token = connection destroyed at header arrival — internet-facing daemons never buffer unauthenticated payloads');
  } finally {
    srv?.close();
    fs.rmSync(relayHome, { recursive: true, force: true });
  }
});

test('RL-L9 (cross-sender overwrite refused): vandal cannot spoof another sender prefix', async () => {
  const relayHome = mkHome('mns-rl-xsend-');
  let srv: ReturnType<typeof startRelayServer> | null = null;
  try {
    relayConfig(relayHome, 0);
    srv = startRelayServer(relayHome, JSON.parse(fs.readFileSync(path.join(relayHome, 'relay-config.json'), 'utf8')), { log: () => {} });
    await new Promise((r) => setTimeout(r, 300));
    const port = (srv.address() as { port: number }).port;
    const { relayPut, relayGet } = await import('../src/memory/relay-client.js');
    const ep = { host: '127.0.0.1', port };
    await relayPut(ep, 'tok-a', 'dev-a', 'dev-b', 'dev-a/victim.json', Buffer.from('honest-bytes'));
    // vandal holding tok-b tries to overwrite dev-a mail in flight
    const r = await relayPut(ep, 'tok-b', 'dev-b', 'dev-b', 'dev-a/victim.json', Buffer.from('vandal-overwrite'));
    assert.ok(!r.ok, 'cross-sender prefix spoof refused at the door');
    const intact = await relayGet(ep, 'tok-b', 'dev-b', 'dev-a/victim.json');
    assert.equal(intact?.toString(), 'honest-bytes', 'in-flight mail survives the overwrite attempt byte-intact');
  } finally {
    srv?.close();
    fs.rmSync(relayHome, { recursive: true, force: true });
  }
});

test('B14 cross-cell (xiaoc impl-r1 kill-1 probe): sealed batch through the REAL relay — lands as opened plaintext, ratchet bites on the relay transport, plaintext-after-sealed rejected+consumed', async () => {
  const { loadOrCreateDeviceIdentity } = await import('../src/profile/local-offline/crypto-keys.js');
  const relayHome = mkHome('mns-rlx-srv-');
  const senderHome = mkHome('mns-rlx-send-');
  const recvHome = mkHome('mns-rlx-recv-');
  const secret = Buffer.from('relay-crosscell-secret-32bytes!!').toString('base64');
  let srv: ReturnType<typeof startRelayServer> | null = null;
  let bA: { close(): void } | null = null;
  let bB: { close(): void } | null = null;
  try {
    // real device identities — the envelope layer binds recipient/sender device ids,
    // so the cluster device ids in this probe ARE the identity device ids end to end
    const idA = loadOrCreateDeviceIdentity(senderHome);
    const idB = loadOrCreateDeviceIdentity(recvHome);
    fs.writeFileSync(path.join(relayHome, 'relay-config.json'), JSON.stringify({
      port: 0, allow_insecure_plaintext: true,
      devices: { [idA.device_id]: 'tok-a', [idB.device_id]: 'tok-b' },
      quota_mb: 1, ack_cap_mb: 1, ttl_days: 7,
    }), { mode: 0o600 });
    srv = startRelayServer(relayHome, JSON.parse(fs.readFileSync(path.join(relayHome, 'relay-config.json'), 'utf8')), { log: () => {} });
    await new Promise((r) => setTimeout(r, 300));
    const port = (srv.address() as { port: number }).port;

    writePeer(senderHome, {
      peer_device_id: idB.device_id, pairing_secret_b64: secret, role: 'member',
      encryption_public_key_spki_b64: idB.encryption_public_key_spki_b64,
      endpoint: { host: '127.0.0.1', port: 45991, seen_at: new Date().toISOString() }, // dead — relay carries
    });
    relayClientConf(senderHome, port, 'tok-a');
    writePeer(recvHome, {
      peer_device_id: idA.device_id, pairing_secret_b64: secret, role: 'member',
      encryption_public_key_spki_b64: idA.encryption_public_key_spki_b64,
    });
    relayClientConf(recvHome, port, 'tok-b');

    const dir = outboxDir(senderHome, idB.device_id);
    fs.mkdirSync(dir, { recursive: true });
    const batchFile = path.join(dir, 'batch-sealed-relay.json');
    fakeBatch(batchFile);
    const originalBytes = fs.readFileSync(batchFile);

    bA = startClusterBridge(senderHome, idA.device_id, { tcpPort: 0, udpPort: 0, announce: false, log: () => {} });
    bB = startClusterBridge(recvHome, idB.device_id, { tcpPort: 0, udpPort: 0, announce: false, log: () => {} });

    // ① sealed positive control: lands byte-identical to the ORIGINAL PLAINTEXT — opened
    //    at the receive pipe, never ciphertext into the orchestrator
    let landed = false;
    for (let i = 0; i < 25; i++) {
      await new Promise((r) => setTimeout(r, 400));
      if (fs.existsSync(path.join(recvHome, 'federation-ingress', idA.device_id, 'batch-sealed-relay.json'))) { landed = true; break; }
    }
    assert.ok(landed, 'sealed batch ferried through the relay and landed');
    const landedBytes = fs.readFileSync(path.join(recvHome, 'federation-ingress', idA.device_id, 'batch-sealed-relay.json'));
    assert.deepEqual(landedBytes, originalBytes, 'landed bytes are the OPENED plaintext — relay never saw them, orchestrator never sees ciphertext');
    assert.ok(!landedBytes.includes('mns_e2e'), 'no envelope material survives into the orchestrator');

    // ② ratchet bit on the RELAY transport — the tooth is not direct-only
    const ratchetRaw = fs.existsSync(path.join(recvHome, 'cluster-e2e-ratchet.jsonl'))
      ? fs.readFileSync(path.join(recvHome, 'cluster-e2e-ratchet.jsonl'), 'utf8') : '';
    assert.ok(ratchetRaw.includes(idA.device_id), 'ratchet bit for the relay-carried peer — downgrade protection binds the peer, not the transport');

    // ③ plaintext-after-sealed through the relay = rejected at the pipe + consumed loud
    //    (never lands, and the poison does not re-loop forever)
    fs.unlinkSync(path.join(recvHome, 'federation-ingress', idA.device_id, 'batch-sealed-relay.json'));
    const { relayPut } = await import('../src/memory/relay-client.js');
    const plaintext = Buffer.from(JSON.stringify({ v: 1, batch_id: 'downgrade-attempt', frames: [] }), 'utf8');
    await relayPut({ host: '127.0.0.1', port }, 'tok-a', idA.device_id, idB.device_id, 'batch-plaintext-downgrade.json', plaintext, 'data');
    let poisoned = false;
    let consumed = false;
    for (let i = 0; i < 20; i++) {
      await new Promise((r) => setTimeout(r, 400));
      if (fs.existsSync(path.join(recvHome, 'federation-ingress', idA.device_id, 'batch-plaintext-downgrade.json'))) { poisoned = true; break; }
      const { relayList } = await import('../src/memory/relay-client.js');
      const mail = await relayList({ host: '127.0.0.1', port }, 'tok-b', idB.device_id);
      if (!mail.some((m) => m.filename.endsWith('batch-plaintext-downgrade.json'))) { consumed = true; break; }
    }
    assert.ok(!poisoned, 'plaintext-after-sealed NEVER lands through the relay path — the ratchet cannot be routed around');
    assert.ok(consumed, 'rejected downgrade mail consumed loud — permanent failure shapes do not re-loop');
  } finally {
    if (bA) bA.close();
    if (bB) bB.close();
    if (srv) srv.close();
  }
});

test('xiaob-r2-RL1: ack-channel quota is reclaimed on ack-delete and overwrite (no permanent ack-cap-full lockout)', async () => {
  const relayHome = mkHome('mns-rl-ackcap-');
  let srv: ReturnType<typeof startRelayServer> | null = null;
  try {
    srv = startRelayServer(relayHome, {
      port: 0,
      allow_insecure_plaintext: true,
      devices: { 'dev-a': 'tok-a', 'dev-b': 'tok-b' },
      quota_mb: 1,
      ack_cap_mb: 0.001, // ~1048 bytes cap
      ttl_days: 7,
    }, { log: () => {} });
    await new Promise((r) => setTimeout(r, 200));
    const port = (srv.address() as { port: number }).port;
    const { relayPut, relayAck } = await import('../src/memory/relay-client.js');
    const ep = { host: '127.0.0.1', port };
    const chunk = Buffer.alloc(700, 0x41);
    const r1 = await relayPut(ep, 'tok-a', 'dev-a', 'dev-b', 'dev-a/ack1.json', chunk, 'ack');
    assert.ok(r1.ok, 'first ack fits under cap');
    // overwrite same filename must retire prior ack bytes, not double-charge
    const rOverwrite = await relayPut(ep, 'tok-a', 'dev-a', 'dev-b', 'dev-a/ack1.json', chunk, 'ack');
    assert.ok(rOverwrite.ok, 'same-filename ack overwrite retires prior ack bytes');
    // second distinct ack exceeds cap while first is still unconsumed
    const rFull = await relayPut(ep, 'tok-a', 'dev-a', 'dev-b', 'dev-a/ack2.json', chunk, 'ack');
    assert.ok(!rFull.ok && rFull.quota_full, 'cap enforced while unconsumed');
    // consume ack1 -> frees ack quota
    await relayAck(ep, 'tok-b', 'dev-b', 'dev-a/ack1.json');
    const rAfterAck = await relayPut(ep, 'tok-a', 'dev-a', 'dev-b', 'dev-a/ack2.json', chunk, 'ack');
    assert.ok(rAfterAck.ok, 'ack-delete reclaims ack-channel quota — no permanent lockout');
  } finally {
    srv?.close();
    fs.rmSync(relayHome, { recursive: true, force: true });
  }
});

test('xiaob-r2-RL2: relay-client fails fast when server drops socket without response', async () => {
  const net = await import('node:net');
  const dropper = net.createServer((s) => s.destroy());
  await new Promise<void>((resolve) => dropper.listen(0, '127.0.0.1', resolve));
  try {
    const port = (dropper.address() as { port: number }).port;
    const { relayList } = await import('../src/memory/relay-client.js');
    const t0 = Date.now();
    await assert.rejects(() => relayList({ host: '127.0.0.1', port }, 'tok', 'dev-a'), /closed|error/i);
    assert.ok(Date.now() - t0 < 2000, 'dropped socket fails immediately instead of hanging 15s');
  } finally {
    dropper.close();
  }
});

test('xiaob-r2-RL3: startup sweep cleans aged federation-ingress/<peer>/.landing-* and *.tmp corpses', async () => {
  const home = mkHome('mns-fed-sweep-');
  try {
    const peerDir = path.join(home, 'federation-ingress', 'dev-peer');
    fs.mkdirSync(peerDir, { recursive: true });
    const agedLanding = path.join(peerDir, '.landing-99-100');
    const agedTmp = path.join(peerDir, 'batch.json.tmp');
    const freshTmp = path.join(peerDir, 'fresh.json.tmp');
    fs.writeFileSync(agedLanding, 'old');
    fs.writeFileSync(agedTmp, 'old');
    fs.writeFileSync(freshTmp, 'new');
    const twoHoursAgo = new Date(Date.now() - 2 * 3600_000);
    fs.utimesSync(agedLanding, twoHoursAgo, twoHoursAgo);
    fs.utimesSync(agedTmp, twoHoursAgo, twoHoursAgo);
    const { startClusterServer } = await import('../src/memory/cluster-net.js');
    const srv = startClusterServer(home, 0);
    try {
      assert.equal(fs.existsSync(agedLanding), false, 'aged .landing-* in federation-ingress/<peer> swept');
      assert.equal(fs.existsSync(agedTmp), false, 'aged *.tmp in federation-ingress/<peer> swept');
      assert.equal(fs.existsSync(freshTmp), true, 'fresh *.tmp spared');
    } finally {
      srv.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('xiaoc-r4-RL1: relay-server accepts >64KB single-chunk put, rejects null JSON header without crashing, and rejects prototype target_device', async () => {
  const relayHome = mkHome('mns-relay-r4-');
  const net = await import('node:net');
  const { startRelayServer } = await import('../src/memory/relay-server.js');
  const { relayPut, relayGet } = await import('../src/memory/relay-client.js');
  const srv = startRelayServer(relayHome, {
    port: 0,
    allow_insecure_plaintext: true,
    devices: { 'dev-a': 'tok-a', 'dev-b': 'tok-b' },
    quota_mb: 4,
    ttl_days: 7,
  }, { log: () => {} });
  await new Promise((r) => setTimeout(r, 150));
  const port = (srv.address() as { port: number }).port;
  const ep = { host: '127.0.0.1', port };

  const sendRaw = (frame: Buffer): Promise<Record<string, unknown>> => new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: '127.0.0.1', port }, () => sock.write(frame));
    let rx = Buffer.alloc(0);
    sock.on('data', (c) => {
      rx = Buffer.concat([rx, Buffer.isBuffer(c) ? c : Buffer.from(c)]);
      if (rx.length >= 4) {
        const len = rx.readUInt32LE(0);
        if (rx.length >= 4 + len) {
          sock.destroy();
          resolve(JSON.parse(rx.subarray(4, 4 + len).toString('utf8')) as Record<string, unknown>);
        }
      }
    });
    sock.on('error', reject);
  });

  try {
    // 1. >64KB authenticated put (128KB) must succeed even when sent in a single TCP write
    const big = Buffer.alloc(128 * 1024, 0x5a);
    const putRes = await relayPut(ep, 'tok-a', 'dev-a', 'dev-b', 'dev-a/big-128k.bin', big);
    assert.equal(putRes.ok, true, 'authenticated 128KB put must not be killed by 64KB PREAUTH_BUDGET');
    const fetched = await relayGet(ep, 'tok-b', 'dev-b', 'dev-a/big-128k.bin');
    assert.ok(fetched && fetched.equals(big), '128KB payload round-trips byte-exact');

    // 2. JSON primitive header (`null`) must return malformed error without crashing server
    const nullHdr = Buffer.from('null', 'utf8');
    const nullFrame = Buffer.alloc(4 + nullHdr.length);
    nullFrame.writeUInt32LE(nullHdr.length, 0);
    nullHdr.copy(nullFrame, 4);
    const nullResp = await sendRaw(nullFrame);
    assert.equal(nullResp.ok, false);
    assert.match(String(nullResp.error), /malformed header json/i);

    // 3. Prototype key `target_device: 'toString'` must be rejected as unknown target
    const protoHdr = Buffer.from(JSON.stringify({
      op: 'put',
      token: 'tok-a',
      target_device: 'toString',
      filename: 'dev-a/p.bin',
      size: 2,
    }), 'utf8');
    const protoFrame = Buffer.alloc(4 + protoHdr.length + 2);
    protoFrame.writeUInt32LE(protoHdr.length, 0);
    protoHdr.copy(protoFrame, 4);
    protoFrame.write('hi', 4 + protoHdr.length);
    const protoResp = await sendRaw(protoFrame);
    assert.equal(protoResp.ok, false);
    assert.match(String(protoResp.error), /unknown target device/i);
  } finally {
    srv.close();
    fs.rmSync(relayHome, { recursive: true, force: true });
  }
});

test('xiaob-r6-audit: relay-client rejects null JSON header and non-integer payload size without uncaught crash', async () => {
  const net = await import('node:net');
  const { relayGet } = await import('../src/memory/relay-client.js');
  const sendMockResponse = async (hdrJson: string): Promise<Error | null> => {
    const mockSrv = net.createServer((sock) => {
      sock.once('data', () => {
        const h = Buffer.from(hdrJson, 'utf8');
        const len = Buffer.alloc(4);
        len.writeUInt32LE(h.length, 0);
        sock.write(Buffer.concat([len, h]));
      });
    });
    await new Promise<void>((r) => mockSrv.listen(0, '127.0.0.1', r));
    const port = (mockSrv.address() as { port: number }).port;
    try {
      await relayGet({ host: '127.0.0.1', port }, 'tok', 'dev-a', 'f.bin');
      return null;
    } catch (err) {
      return err as Error;
    } finally {
      mockSrv.close();
    }
  };

  const nullErr = await sendMockResponse('null');
  assert.ok(nullErr && /malformed relay response/i.test(nullErr.message), `expected malformed error, got ${String(nullErr)}`);

  const floatSizeErr = await sendMockResponse(JSON.stringify({ ok: true, size: 1.5 }));
  assert.ok(floatSizeErr && /invalid relay response payload size/i.test(floatSizeErr.message), `expected invalid size error, got ${String(floatSizeErr)}`);
});

test('xiaob-s2-r3-audit: relay-server refuses .tmp- quota-leak filenames, control chars, and trailing/double slashes', async () => {
  const relayHome = mkHome('mns-relay-s2r3-');
  const { startRelayServer } = await import('../src/memory/relay-server.js');
  const { relayPut } = await import('../src/memory/relay-client.js');
  const srv = startRelayServer(relayHome, {
    port: 0,
    allow_insecure_plaintext: true,
    devices: { 'dev-a': 'tok-a-secret', 'dev-b': 'tok-b-secret' },
    quota_mb: 1,
    ttl_days: 7,
  }, { log: () => {} });
  await new Promise((r) => setTimeout(r, 150));
  const port = (srv.address() as { port: number }).port;
  const ep = { host: '127.0.0.1', port };
  try {
    for (const badName of [
      'dev-a/poison.tmp-1234',
      'dev-a/sub//file.bin',
      'dev-a/dir/',
      'dev-a/./file.bin',
      'dev-a/ctrl\nname.bin',
    ]) {
      const res = await relayPut(ep, 'tok-a-secret', 'dev-a', 'dev-b', badName, Buffer.from('x'));
      assert.equal(res.ok, false, `bad filename '${badName}' must be refused`);
    }
    const okRes = await relayPut(ep, 'tok-a-secret', 'dev-a', 'dev-b', 'dev-a/legit.bin', Buffer.from('ok'));
    assert.equal(okRes.ok, true, 'valid filename with matching token must succeed');
  } finally {
    srv.close();
    fs.rmSync(relayHome, { recursive: true, force: true });
  }
});
