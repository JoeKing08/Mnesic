/**
 * B16 multi-candidate failover ordering probes: the ferry tries the preferred endpoint
 * first, then every other known candidate; first success at a non-preferred candidate
 * promotes it to preferred (persisted, loud). Candidates are cache — worst case is
 * wasted connection attempts, never wrong trust.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startClusterServer, startClusterBridge, outboxDir } from '../src/memory/cluster-net.js';
import { loadClusterPeers } from '../src/memory/cluster.js';

function writePeer(home: string, peer: Record<string, unknown>): void {
  fs.mkdirSync(home, { recursive: true });
  fs.writeFileSync(path.join(home, 'cluster-peers.json'), JSON.stringify({ peers: [peer] }), { mode: 0o600 });
}

test('EP-L1 (failover ordering): dead preferred falls through to live candidate; success promotes it to preferred persisted', async () => {
  const receiverHome = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-ep-recv-'));
  const senderHome = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-ep-send-'));
  const secret = Buffer.from('failover-test-secret-32bytes-pad!').toString('base64');
  let bridge: { close(): void } | null = null;
  let receiver: ReturnType<typeof startClusterServer> | null = null;
  try {
    // receiver: live server on an ephemeral port
    receiver = startClusterServer(receiverHome, 0);
    await new Promise((r) => setTimeout(r, 250));
    const livePort = (receiver.address() as { port: number }).port;
    // dead endpoint: a port nothing listens on (high port, loopback)
    const deadPort = 45999;
    writePeer(senderHome, {
      peer_device_id: 'dev-receiver',
      pairing_secret_b64: secret,
      role: 'member',
      endpoint: { host: '127.0.0.1', port: deadPort, seen_at: new Date().toISOString() },
      endpoint_candidates: [
        { host: '127.0.0.1', port: deadPort },
        { host: '127.0.0.1', port: livePort },
      ],
    });
    // receiver admits the sender's frames: the receiver's peer registry must know the sender
    writePeer(receiverHome, { peer_device_id: 'dev-sender', pairing_secret_b64: secret, role: 'member' });
    // outbox payload
    const dir = outboxDir(senderHome, 'dev-receiver');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'batch-failover.json'), 'failover-payload');
    bridge = startClusterBridge(senderHome, 'dev-sender', { tcpPort: 0, udpPort: 0, announce: false, log: () => {} });
    // ferry scans every 2s — wait for the fallthrough+promotion under parallel load
    let landed = false;
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 400));
      if (fs.existsSync(path.join(receiverHome, 'federation-ingress', 'dev-sender', 'batch-failover.json'))) { landed = true; break; }
    }
    assert.ok(landed, 'payload ferried through the LIVE candidate despite the dead preferred — failover ordering works');
    // promotion: receiver writes the file before sending TCP ACK; wait briefly for the
    // sender to receive the ACK and persist the promoted preferred endpoint to disk.
    let peer = loadClusterPeers(senderHome).peers.find((p) => p.peer_device_id === 'dev-receiver');
    for (let i = 0; i < 25 && peer?.endpoint?.port !== livePort; i++) {
      await new Promise((r) => setTimeout(r, 100));
      peer = loadClusterPeers(senderHome).peers.find((p) => p.peer_device_id === 'dev-receiver');
    }
    assert.equal(peer?.endpoint?.port, livePort, 'successful candidate promoted to preferred endpoint (persisted)');
  } finally {
    receiver?.close();
    bridge?.close();
    fs.rmSync(receiverHome, { recursive: true, force: true });
    fs.rmSync(senderHome, { recursive: true, force: true });
  }
});

test('EP-L2 (all-dead honesty): every candidate dead — file retained loud for next cycle, never dropped', async () => {
  const senderHome = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-ep-dead-'));
  const secret = Buffer.from('failover-test-secret-32bytes-pad!').toString('base64');
  let bridge: { close(): void } | null = null;
  try {
    writePeer(senderHome, {
      peer_device_id: 'dev-unreachable',
      pairing_secret_b64: secret,
      role: 'member',
      endpoint: { host: '127.0.0.1', port: 45998, seen_at: new Date().toISOString() },
      endpoint_candidates: [{ host: '127.0.0.1', port: 45998 }, { host: '127.0.0.1', port: 45997 }],
    });
    const dir = outboxDir(senderHome, 'dev-unreachable');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'batch-stuck.json'), 'stuck-payload');
    bridge = startClusterBridge(senderHome, 'dev-sender', { tcpPort: 0, udpPort: 0, announce: false, log: () => {} });
    await new Promise((r) => setTimeout(r, 4500));
    assert.ok(fs.existsSync(path.join(dir, 'batch-stuck.json')), 'all-candidates-dead retains the file — retransmission is the safe direction, never silent loss');
  } finally {
    bridge?.close();
    fs.rmSync(senderHome, { recursive: true, force: true });
  }
});
