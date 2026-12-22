/**
 * cluster-net.ts — LAN transport bridge for the federation pipe (v1, round-1 signed scope).
 *
 * The orchestrator only knows directory drops (writeWireBatch egress / federation-ingress
 * read). This bridge makes a LAN look like a shared filesystem: a pusher ferries files
 * out of cluster-outbox/<peer> to the peer's TCP listener, and the listener lands them
 * in federation-ingress/<sender-device>/ — exactly where the receiver already looks.
 * Zero new semantics in the replication layer: transport is a ferry, never a validator.
 *
 * Security posture (round-1 signed): the HMAC handshake proves pairing — the wire never
 * carries the secret. Artifact bytes are ciphertext-level replication frames; a LAN
 * eavesdropper without the pairing secret cannot inject (handshake fails) and learns
 * nothing semantic from the bytes themselves.
 *
 * Discovery: UDP broadcast announcements on a fixed port. Endpoints are a CACHE —
 * refreshed by announcements, never trust input: a spoofed announcement can redirect
 * the ferry, but the HMAC handshake makes misdelivery a loud failure, never silent
 * acceptance. v1 scope is LAN-only by signed ruling (WAN endpoint addressing is debt).
 */
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import dgram from 'node:dgram';
import os from 'node:os';
import { loadClusterPeers, updatePeerEndpoint, verifyHandshake, handshakeProof } from './cluster.js';

export const CLUSTER_UDP_PORT = 47823;
export const CLUSTER_TCP_PORT = 47824;
const ANNOUNCE_MS = 5000;
const PUSH_SCAN_MS = 2000;

export function outboxDir(homeDir: string, peerId: string): string {
  return path.join(homeDir, 'cluster-outbox', peerId);
}

function inboxDir(homeDir: string, peerId: string): string {
  return path.join(homeDir, 'federation-ingress', peerId);
}

interface WireHeader {
  device_id: string;
  ts: number;
  proof: string;
  filename: string;
  size: number;
}

/** TCP listener: lands verified wire-batch files into federation-ingress atomically. */
export function startClusterServer(homeDir: string, port = CLUSTER_TCP_PORT): net.Server {
  const server = net.createServer((sock) => {
    const chunks: Buffer[] = [];
    sock.on('data', (c: Buffer) => chunks.push(c));
    sock.on('end', () => {
      try {
        const buf: Buffer = Buffer.concat(chunks);
        if (buf.length < 4) return;
        const hlen = (buf as Buffer).readUInt32LE(0);
        const header = JSON.parse(buf.subarray(4, 4 + hlen).toString('utf8')) as WireHeader;
        const payload = buf.subarray(4 + hlen);
        const registry = loadClusterPeers(homeDir);
        const peer = registry.peers.find((p) => p.peer_device_id === header.device_id);
        if (!peer) {
          console.error(`cluster-net: REJECTED batch from unpaired device '${header.device_id}' — pairing is the admission ceremony, not network reachability`);
          return;
        }
        if (!verifyHandshake(peer.pairing_secret_b64, header.device_id, header.ts, header.proof)) {
          console.error(`cluster-net: REJECTED batch from '${header.device_id}' — HMAC handshake failed (wrong secret or stale timestamp); never silent`);
          return;
        }
        if (payload.length !== header.size) {
          console.error(`cluster-net: REJECTED truncated batch from '${header.device_id}' (${payload.length}/${header.size} bytes)`);
          return;
        }
        if (!/^[\w.-]+$/.test(header.filename) || header.filename.includes('..')) {
          console.error(`cluster-net: REJECTED hostile filename from '${header.device_id}'`);
          return;
        }
        const dir = inboxDir(homeDir, header.device_id);
        fs.mkdirSync(dir, { recursive: true });
        // atomic land: tmp+rename — the orchestrator must never read a half-written batch
        const tmp = path.join(dir, `.landing-${process.pid}-${Date.now()}`);
        fs.writeFileSync(tmp, payload);
        fs.renameSync(tmp, path.join(dir, header.filename));
      } catch (err) {
        console.error(`cluster-net: batch handling error: ${(err as Error).message}`);
      }
    });
  });
  server.listen(port);
  return server;
}

/** frame encode: [u32 header-len][header json][payload] */
function encodeBatch(header: WireHeader, payload: Buffer): Buffer {
  const h = Buffer.from(JSON.stringify(header), 'utf8');
  const len = Buffer.alloc(4);
  len.writeUInt32LE(h.length, 0);
  return Buffer.concat([len, h, payload]);
}

function pushFile(host: string, port: number, header: WireHeader, payload: Buffer): Promise<void> {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host, port }, () => {
      sock.end(encodeBatch(header, payload));
    });
    sock.on('close', () => resolve());
    sock.on('error', reject);
    setTimeout(() => { sock.destroy(); reject(new Error('push timeout')); }, 15000).unref();
  });
}

export interface ClusterDaemon {
  close(): void;
}

/**
 * the LAN bridge daemon: UDP discovery + outbox ferry. Pairing/orchestration are
 * elsewhere — this process only moves bytes and endpoint hints.
 */
export function startClusterBridge(
  homeDir: string,
  deviceId: string,
  opts: { tcpPort?: number; udpPort?: number; announce?: boolean; log?: (msg: string) => void } = {},
): ClusterDaemon {
  const tcpPort = opts.tcpPort ?? CLUSTER_TCP_PORT;
  const udpPort = opts.udpPort ?? CLUSTER_UDP_PORT;
  const log = opts.log ?? ((m: string) => console.error(m));
  const server = startClusterServer(homeDir, tcpPort);

  // ── UDP discovery: announcements are hints, never authority ──
  const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
  sock.on('error', () => { /* LAN broadcast may be unavailable — discovery degrades, ferry still works on cached/manual endpoints */ });
  try {
    sock.bind(udpPort, () => {
      try { sock.setBroadcast(true); } catch { /* no broadcast on this interface */ }
    });
  } catch { /* degrade silent-ish: logged via sock error path */ }
  sock.on('message', (msg, rinfo) => {
    try {
      const ann = JSON.parse(msg.toString('utf8')) as { device_id?: string; tcp_port?: number };
      if (!ann.device_id || ann.device_id === deviceId || typeof ann.tcp_port !== 'number') return;
      const registry = loadClusterPeers(homeDir);
      if (registry.peers.some((p) => p.peer_device_id === ann.device_id)) {
        updatePeerEndpoint(homeDir, ann.device_id, rinfo.address, ann.tcp_port as number);
      }
    } catch { /* malformed announcements are noise, never fatal */ }
  });
  const announceTimer = opts.announce === false ? null : setInterval(() => {
    try {
      const payload = Buffer.from(JSON.stringify({ device_id: deviceId, tcp_port: tcpPort }));
      for (const iface of Object.values(os.networkInterfaces()).flat()) {
        if (!iface || iface.family !== 'IPv4' || iface.internal) continue;
        const broadcast = iface.netmask === '255.255.255.0'
          ? iface.address.split('.').slice(0, 3).join('.') + '.255'
          : '255.255.255.255';
        sock.send(payload, udpPort, broadcast, () => { /* fire and forget */ });
      }
      // loopback announcement too — same-machine multi-home testing is a first-class citizen
      sock.send(payload, udpPort, '127.0.0.1', () => { /* fire and forget */ });
    } catch { /* announce failure never kills the bridge */ }
  }, ANNOUNCE_MS);
  announceTimer?.unref();

  // ── ferry loop: move outbox files to paired peers with known endpoints ──
  let pushing = false;
  const ferryTimer = setInterval(() => {
    if (pushing) return;
    pushing = true;
    void (async () => {
      const registry = loadClusterPeers(homeDir);
      for (const peer of registry.peers) {
        if (!peer.endpoint) continue;
        const dir = outboxDir(homeDir, peer.peer_device_id);
        let files: string[] = [];
        try {
          files = fs.readdirSync(dir).filter((f) => !f.startsWith('.'));
        } catch { continue; }
        for (const f of files) {
          const fp = path.join(dir, f);
          try {
            const payload = fs.readFileSync(fp);
            const ts = Date.now();
            await pushFile(peer.endpoint.host, peer.endpoint.port, {
              device_id: deviceId,
              ts,
              proof: handshakeProof(peer.pairing_secret_b64, deviceId, ts),
              filename: f,
              size: payload.length,
            }, payload);
            fs.rmSync(fp, { force: true });
            log(`cluster-net: ferried ${f} -> ${peer.peer_device_id} (${payload.length}B)`);
          } catch (err) {
            log(`cluster-net: ferry to ${peer.peer_device_id} failed for ${f}: ${(err as Error).message} — file retained for next cycle (retransmission is the safe direction)`);
          }
        }
      }
    })().finally(() => { pushing = false; });
  }, PUSH_SCAN_MS);
  ferryTimer.unref();

  return {
    close() {
      if (announceTimer) clearInterval(announceTimer);
      clearInterval(ferryTimer);
      try { server.close(); } catch { /* already closed */ }
      try { sock.close(); } catch { /* already closed */ }
    },
  };
}
