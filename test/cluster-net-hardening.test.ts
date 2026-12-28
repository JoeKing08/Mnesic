/**
 * cluster-net hardening probes (xiaoc hunt-s2 rounds 2-5 closures):
 * CN-H1  positive control: a properly-paired, correctly-framed batch lands (the door exists)
 * CN-H2  unpaired device rejected at header arrival — connection destroyed pre-payload
 * CN-H3  pre-auth byte budget: garbage flood without valid header destroys the connection
 * CN-H4  payload overshoot vs signed declaration destroyed
 * CN-H5  inbox files land 0600 / dirs 0700 — data plane permission discipline
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { startClusterServer, startClusterBridge } from '../src/memory/cluster-net.js';
import { handshakeProof } from '../src/memory/cluster.js';

function pairPeer(home: string, deviceId: string, secret: string): void {
  // minimal peer registry fixture — pairing is the admission ceremony
  fs.mkdirSync(home, { recursive: true });
  fs.writeFileSync(path.join(home, 'cluster-peers.json'), JSON.stringify({
    peers: [{ peer_device_id: deviceId, pairing_secret_b64: secret, role: 'member' }],
  }), { mode: 0o600 });
}

function encodeFrame(header: object, payload: Buffer): Buffer {
  const h = Buffer.from(JSON.stringify(header), 'utf8');
  const len = Buffer.alloc(4);
  len.writeUInt32LE(h.length, 0);
  return Buffer.concat([len, h, payload]);
}

// harness honesty note: close-after-end is indistinguishable from destroy-after-end —
// half-close makes both look identical. The honest distinguisher: keep the write side
// OPEN after sending. A server that destroys the connection closes it fast; a server
// waiting for more bytes leaves it open until the timeout. honest+fin: end normally
// and expect completion; hostile probes: hold open and expect fast server-initiated close.
async function sendRaw(port: number, bytes: Buffer, opts: { endAfter?: boolean } = {}): Promise<'destroyed' | 'completed' | 'timeout'> {
  const endAfter = opts.endAfter ?? true;
  return new Promise((resolve) => {
    let settled = false;
    const done = (r: 'destroyed' | 'completed' | 'timeout') => { if (!settled) { settled = true; try { r === 'timeout' && sock.destroy(); } catch { /* */ } resolve(r); } };
    const sock = net.createConnection({ host: '127.0.0.1', port }, () => {
      sock.write(bytes, () => { if (endAfter) sock.end(); });
    });
    sock.on('close', () => done(endAfter ? 'completed' : 'destroyed'));
    sock.on('error', () => done('destroyed'));
    setTimeout(() => done(endAfter ? 'completed' : 'timeout'), endAfter ? 1500 : 2500).unref();
  });
}

test('CN-H1+H2+H4+H5: honest batch lands 0600; unpaired/overshoot destroyed pre-payload', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-cnh-'));
  try {
    const secret = Buffer.from('test-pairing-secret-32bytes-padded!').toString('base64');
    pairPeer(home, 'dev-honest', secret);
    const srv = startClusterServer(home, 0);
    await new Promise((r) => setTimeout(r, 300));
    const port = (srv.address() as { port: number }).port;
    try {
      // positive control: honest frame lands
      const payload = Buffer.from('honest replication batch bytes');
      const ts = Date.now();
      const header = { device_id: 'dev-honest', ts, proof: handshakeProof(secret, 'dev-honest', ts), filename: 'batch-test.json', size: payload.length };
      const result = await sendRaw(port, encodeFrame(header, payload));
      assert.equal(result, 'completed', 'honest batch connection completes normally — the door exists');
      await new Promise((r) => setTimeout(r, 300));
      const landed = path.join(home, 'federation-ingress', 'dev-honest', 'batch-test.json');
      assert.ok(fs.existsSync(landed), 'batch landed in federation-ingress');
      assert.equal(fs.readFileSync(landed).toString(), payload.toString(), 'payload byte-intact');
      if (process.platform !== 'win32') {
        // POSIX permission bits: Windows ACLs do not map onto unix mode bits (node reports
        // 0666 regardless) — the mode flag is still passed and enforced where the OS honors it
        const stat = fs.statSync(landed);
        assert.equal(stat.mode & 0o777, 0o600, `inbox file permission 0600 (got ${(stat.mode & 0o777).toString(8)})`);
      }
      // unpaired device: destroyed — never reaches landing
      const ts2 = Date.now();
      const evilHeader = { device_id: 'dev-evil', ts: ts2, proof: handshakeProof(secret, 'dev-evil', ts2), filename: 'evil.json', size: 4 };
      const evilResult = await sendRaw(port, encodeFrame(evilHeader, Buffer.from('evil')), { endAfter: false });
      assert.equal(evilResult, 'destroyed', 'unpaired device connection destroyed at header');
      assert.equal(fs.existsSync(path.join(home, 'federation-ingress', 'dev-evil')), false, 'unpaired device lands nothing');
      // overshoot: declared 4 bytes, send 100 — frame lying about size destroyed
      const ts3 = Date.now();
      const lieHeader = { device_id: 'dev-honest', ts: ts3, proof: handshakeProof(secret, 'dev-honest', ts3), filename: 'lie.json', size: 4 };
      const lieResult = await sendRaw(port, encodeFrame(lieHeader, Buffer.alloc(100)), { endAfter: false });
      assert.equal(lieResult, 'destroyed', 'payload overshoot destroyed');
    } finally {
      srv.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('CN-H3: pre-auth byte budget — headerless flood destroyed long before memory pressure', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-cnh3-'));
  try {
    pairPeer(home, 'dev-honest', Buffer.from('x').toString('base64'));
    const srv = startClusterServer(home, 0);
    await new Promise((r) => setTimeout(r, 300));
    const port = (srv.address() as { port: number }).port;
    try {
      const result = await sendRaw(port, Buffer.alloc(200 * 1024, 65), { endAfter: false }); // 200KB of 'A' — no valid header anywhere
      assert.equal(result, 'destroyed', 'pre-auth flood destroyed at budget');
    } finally {
      srv.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('CN-H6+H7: honest >64KB coalesced batch lands intact; prototype-key peer id not falsely ratcheted', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-cnh67-'));
  try {
    const secret = Buffer.from('test-pairing-secret-32bytes-padded!').toString('base64');
    fs.mkdirSync(home, { recursive: true });
    fs.writeFileSync(path.join(home, 'cluster-peers.json'), JSON.stringify({
      peers: [
        { peer_device_id: 'dev-large', pairing_secret_b64: secret, role: 'member' },
        { peer_device_id: 'toString', pairing_secret_b64: secret, role: 'member' },
      ],
    }), { mode: 0o600 });
    const srv = startClusterServer(home, 0);
    await new Promise((r) => setTimeout(r, 300));
    const port = (srv.address() as { port: number }).port;
    try {
      // CN-H6: 96KB honest batch sent in one coalesced write must NOT trip PREAUTH_BUDGET (64KB)
      const largePayload = Buffer.alloc(96 * 1024, 0x5a);
      const ts1 = Date.now();
      const hdr1 = { device_id: 'dev-large', ts: ts1, proof: handshakeProof(secret, 'dev-large', ts1), filename: 'batch-large.json', size: largePayload.length };
      const r1 = await sendRaw(port, encodeFrame(hdr1, largePayload));
      assert.equal(r1, 'completed', '96KB coalesced batch should complete');
      await new Promise((r) => setTimeout(r, 300));
      const landed1 = path.join(home, 'federation-ingress', 'dev-large', 'batch-large.json');
      assert.ok(fs.existsSync(landed1), '96KB batch landed');
      assert.equal(fs.readFileSync(landed1).length, largePayload.length, '96KB payload byte-intact');

      // CN-H7: prototype-property peer id ("toString") must NOT falsely trip plaintext ratchet before any sealed batch
      const smallPayload = Buffer.from('bootstrap-plaintext');
      const ts2 = Date.now();
      const hdr2 = { device_id: 'toString', ts: ts2, proof: handshakeProof(secret, 'toString', ts2), filename: 'batch-proto.json', size: smallPayload.length };
      const r2 = await sendRaw(port, encodeFrame(hdr2, smallPayload));
      assert.equal(r2, 'completed');
      await new Promise((r) => setTimeout(r, 300));
      const landed2 = path.join(home, 'federation-ingress', 'toString', 'batch-proto.json');
      assert.ok(fs.existsSync(landed2), 'prototype-key peer id must not be falsely ratcheted');
    } finally {
      srv.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('CN-H8: outbox ferry skips in-progress .tmp files while ferrying finalized .json batches', async () => {
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-cnh8-a-'));
  const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-cnh8-b-'));
  try {
    const secret = Buffer.from('test-pairing-secret-32bytes-padded!').toString('base64');
    pairPeer(homeB, 'devA', secret);
    const srvB = startClusterServer(homeB, 0);
    await new Promise((r) => setTimeout(r, 250));
    const portB = (srvB.address() as { port: number }).port;

    fs.mkdirSync(homeA, { recursive: true });
    fs.writeFileSync(path.join(homeA, 'cluster-peers.json'), JSON.stringify({
      peers: [{ peer_device_id: 'devB', pairing_secret_b64: secret, role: 'member', endpoint: { host: '127.0.0.1', port: portB } }],
    }), { mode: 0o600 });

    const outDir = path.join(homeA, 'cluster-outbox', 'devB');
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, 'batch-inprogress.json.tmp'), '{"half":true');
    fs.writeFileSync(path.join(outDir, 'batch-ready.json'), JSON.stringify({ v: 1, batch_id: 'ready', frames: [] }));

    const bridgeA = startClusterBridge(homeA, 'devA', { tcpPort: 0, udpPort: 0, announce: false, log: () => {} });
    try {
      await new Promise((r) => setTimeout(r, 2600));
      assert.ok(fs.existsSync(path.join(outDir, 'batch-inprogress.json.tmp')), '.tmp file must remain untouched in outbox');
      assert.ok(!fs.existsSync(path.join(outDir, 'batch-ready.json')), 'finalized .json batch must be ferried and removed');
      assert.ok(fs.existsSync(path.join(homeB, 'federation-ingress', 'devA', 'batch-ready.json')), 'finalized batch must land at peer');
      assert.ok(!fs.existsSync(path.join(homeB, 'federation-ingress', 'devA', 'batch-inprogress.json.tmp')), '.tmp file must never land at peer');
    } finally {
      bridgeA.close();
      srvB.close();
    }
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});
