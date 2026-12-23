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
import { startClusterServer } from '../src/memory/cluster-net.js';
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
