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
import crypto from 'node:crypto';
import { loadClusterPeers, updatePeerEndpoint, verifyHandshake, handshakeProof } from './cluster.js';
import { relayPut, relayList, relayGet, relayAck, type RelayEndpoint } from './relay-client.js';
import { sealEnvelope, openEnvelope, isEnvelope, EnvelopeOpenError } from './envelope.js';
import { loadOrCreateDeviceIdentity } from '../profile/local-offline/crypto-keys.js';
import { loadAckLedger } from '../profile/local-offline/replication.js';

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

/** TCP listener: lands verified wire-batch files into federation-ingress atomically.
 * xiaoc hunt-s2 round-2 hardening: authentication happens AT HEADER ARRIVAL, never at
 * connection end — pre-auth byte budget is capped (an unverified sender gets 64KB total,
 * the header itself caps at 16KB), the socket dies after 30s regardless of drip rate,
 * the payload caps at 64MB (sync batches are KB-MB scale by replication-cycle
 * construction), and concurrent connections cap at 32. Pre-auth OOM/slowloris were
 * free before this; cross-domain-must-die is doctrine, same-domain-volume-caps are insurance.
 */
const HEADER_CAP = 16 * 1024;
const PREAUTH_BUDGET = 64 * 1024;
const PAYLOAD_CAP = 64 * 1024 * 1024;
const SOCKET_TIMEOUT_MS = 30_000;
const MAX_CONNECTIONS = 32;
const MAX_SEEN_PROOFS = 4096;

/** per-peer e2e ratchet (signed v0.6): once a peer's first SEALED batch arrives, plaintext
 *  batches from that peer are loud downgrade rejects. pairing bootstrap is naturally
 *  exempt (no ratchet entry = either shape accepted, first sealed sets the tooth).
 *  the ratchet only moves forward — there is no unseal operation, ever.
 *  xiaoc implementation-round-1 kill-2: the downgrade defense must never fail OPEN —
 *  a single-JSON ratchet losing power mid-write reads back as an empty table = total
 *  amnesia = every peer's plaintext window reopens. JSONL append-only instead (the
 *  rep-ack-ledger torn-tail pattern): corrosion localizes to the torn tail line, every
 *  intact line still bites. */
function ratchetPath(homeDir: string): string { return path.join(homeDir, 'cluster-e2e-ratchet.jsonl'); }
function loadRatchet(homeDir: string): Set<string> {
  const out = new Set<string>();
  let raw: string;
  try {
    raw = fs.readFileSync(ratchetPath(homeDir), 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
      return out; // no ratchet file yet = bootstrap state
    }
    throw err; // non-ENOENT read error MUST fail closed — never reopen plaintext window
  }
  for (const line of raw.split('\n')) {
    if (!line) continue;
    try {
      const rec = JSON.parse(line) as { peer?: string };
      if (typeof rec.peer === 'string') out.add(rec.peer);
    } catch { /* torn tail line — corrosion localized, intact lines still bite */ }
  }
  return out;
}
function setRatchet(homeDir: string, peerId: string): void {
  if (loadRatchet(homeDir).has(peerId)) return;
  fs.appendFileSync(ratchetPath(homeDir), JSON.stringify({ peer: peerId, at: new Date().toISOString() }) + '\n', { mode: 0o600 });
}

/**
 * THE shared envelope-processing pipe (xiaoc implementation-round-1 kill-1: direct and
 * relay receive paths must run ONE implementation — two hand-written copies inevitably
 * drift). every inbound batch — however it arrived — passes through here before landing:
 *  - sealed → open + sender-binding to the transport claimant + ratchet bite
 *  - plaintext from a bitten peer → loud downgrade reject, NEVER lands
 *  - plaintext pre-ratchet → passes (pairing bootstrap is naturally exempt)
 * returns the bytes to land, or null when rejected (reason already loud-logged).
 */
function processInboundPayload(homeDir: string, senderClaim: string, payload: Buffer, transportTag: string): Buffer | null {
  if (isEnvelope(payload)) {
    try {
      const identity = loadOrCreateDeviceIdentity(homeDir);
      if (!identity.encryption_private_key_pkcs8_b64) throw new EnvelopeOpenError('this device has no encryption key — cannot open envelopes');
      const opened = openEnvelope(payload, identity.encryption_private_key_pkcs8_b64, identity.device_id) as Buffer;
      // envelope sender must bind the transport-authenticated claimant — otherwise
      // a peer could relay-wrap foreign envelopes under its own handshake
      const envSender = (JSON.parse(payload.toString('utf8')) as { sender_device_id?: string }).sender_device_id;
      if (envSender !== senderClaim) {
        console.error(`cluster-net: REJECTED envelope sender '${envSender}' != ${transportTag} claimant '${senderClaim}' — wrapper substitution attempt, loud`);
        return null;
      }
      setRatchet(homeDir, senderClaim);
      return opened;
    } catch (err) {
      console.error(`cluster-net: REJECTED sealed batch from '${senderClaim}' via ${transportTag}: ${(err as Error).message} — loud, never landed`);
      return null;
    }
  }
  let ratchet: Set<string>;
  try {
    ratchet = loadRatchet(homeDir);
  } catch (err) {
    console.error(`cluster-net: REJECTED plaintext batch from '${senderClaim}' via ${transportTag} — ratchet unreadable (${(err as Error).message}); failing closed to prevent downgrade`);
    return null;
  }
  if (ratchet.has(senderClaim)) {
    console.error(`cluster-net: REJECTED plaintext batch from '${senderClaim}' via ${transportTag} — this peer's ratchet has bitten (sealed batches accepted before); plaintext-after-sealed is a downgrade attempt, never silent`);
    return null;
  }
  return payload;
}

export function startClusterServer(homeDir: string, port = CLUSTER_TCP_PORT): net.Server {
  // xiaoc hunt-s2 round-7: orphan sweep — a process killed between writeFileSync and
  // renameSync (OOM, crash, the round-2 destroy paths) leaves .landing-* debris forever;
  // nothing else ever scans for it. Sweep once at server start: files older than one
  // hour are unambiguous corpses (a healthy rename completes in milliseconds).
  try {
    const now = Date.now();
    let swept = 0;
    const sweepOrphansIn = (dir: string, match: (name: string) => boolean): void => {
      if (!fs.existsSync(dir)) return;
      for (const entry of fs.readdirSync(dir)) {
        if (!match(entry)) continue;
        try {
          const fp = path.join(dir, entry);
          if (now - fs.statSync(fp).mtimeMs > 3600_000) { fs.unlinkSync(fp); swept++; }
        } catch { /* racing another sweeper is harmless */ }
      }
    };
    // sweep real landing directories (federation-ingress/<peer>/) for direct .landing-* and relay *.tmp corpses
    const fedIngressRoot = path.join(homeDir, 'federation-ingress');
    if (fs.existsSync(fedIngressRoot)) {
      for (const peerEntry of fs.readdirSync(fedIngressRoot, { withFileTypes: true })) {
        if (!peerEntry.isDirectory()) continue;
        sweepOrphansIn(path.join(fedIngressRoot, peerEntry.name), (n) => n.startsWith('.landing-') || n.endsWith('.tmp'));
      }
    }
    // legacy cluster-inbox/ directory sweep kept for backward compatibility
    sweepOrphansIn(path.join(homeDir, 'cluster-inbox'), (n) => n.startsWith('.landing-'));
    if (swept > 0) console.error('cluster-net: swept ' + swept + ' orphaned .landing-*/.tmp fragment(s) at startup — corpse cleanup is loud');
  } catch { /* sweep failure never blocks the server */ }
  let activeConnections = 0;
  const server = net.createServer((sock) => {
    if (activeConnections >= MAX_CONNECTIONS) {
      console.error('cluster-net: REJECTED connection — concurrent connection cap reached (flood insurance)');
      sock.destroy();
      return;
    }
    activeConnections++;
    sock.on('close', () => { activeConnections--; });
    sock.setTimeout(SOCKET_TIMEOUT_MS);
    sock.on('timeout', () => {
      console.error('cluster-net: connection destroyed — 30s without completion (slow-drip insurance, never silent)');
      sock.destroy();
    });
    let preBuf = Buffer.alloc(0);
    let preAuthBytes = 0;
    const payloadChunks: Buffer[] = [];
    let payloadBytes = 0;
    let authed: { header: WireHeader } | null = null;
    let rejected = false;
    const fail = (why: string): void => {
      if (rejected) return;
      rejected = true;
      console.error(`cluster-net: REJECTED — ${why}; never silent`);
      sock.destroy();
    };
    const pushPayload = (chunk: Buffer): void => {
      if (chunk.length === 0 || !authed) return;
      if (payloadBytes + chunk.length > authed.header.size) {
        fail(`payload overshoot: more bytes arrived than the declared ${authed.header.size}`);
        return;
      }
      payloadChunks.push(chunk);
      payloadBytes += chunk.length;
    };
    sock.on('data', (c: Buffer) => {
      if (rejected) return;
      if (!authed) {
        let remainder = c;
        if (preBuf.length < 4) {
          const take = Math.min(remainder.length, 4 - preBuf.length);
          preBuf = Buffer.concat([preBuf, remainder.subarray(0, take)]);
          preAuthBytes += take;
          remainder = remainder.subarray(take);
          if (preBuf.length < 4) return;
        }
        const hlen = preBuf.readUInt32LE(0);
        if (hlen === 0 || hlen > HEADER_CAP) {
          fail(`header length ${hlen} exceeds cap ${HEADER_CAP} — malformed or hostile framing`);
          return;
        }
        const headerTotal = 4 + hlen;
        if (preBuf.length < headerTotal) {
          const need = headerTotal - preBuf.length;
          const take = Math.min(remainder.length, need);
          if (preAuthBytes + take > PREAUTH_BUDGET) {
            fail(`pre-auth byte budget ${PREAUTH_BUDGET} exceeded — no verified header inside the allowance`);
            return;
          }
          preBuf = Buffer.concat([preBuf, remainder.subarray(0, take)]);
          preAuthBytes += take;
          remainder = remainder.subarray(take);
          if (preBuf.length < headerTotal) return;
        }
        try {
          const parsedHeader = JSON.parse(preBuf.subarray(4, headerTotal).toString('utf8')) as unknown;
          if (!parsedHeader || typeof parsedHeader !== 'object' || Array.isArray(parsedHeader)) {
            fail('header must be a JSON object');
            return;
          }
          const header = parsedHeader as WireHeader;
          if (typeof header.device_id !== 'string' || header.device_id.length === 0) {
            fail('missing or non-string device_id');
            return;
          }
          const registry = loadClusterPeers(homeDir);
          const peer = registry.peers.find((p) => p.peer_device_id === header.device_id);
          if (!peer) { fail(`batch from unpaired device '${header.device_id}' — pairing is the admission ceremony, not network reachability`); return; }
          if (!verifyHandshake(peer.pairing_secret_b64, header.device_id, header.ts, header.proof)) { fail(`HMAC handshake failed from '${header.device_id}' (wrong secret or stale timestamp)`); return; }
          if (typeof header.size !== 'number' || !Number.isInteger(header.size) || header.size < 0 || header.size > PAYLOAD_CAP) { fail(`declared payload size ${header.size} outside cap ${PAYLOAD_CAP}`); return; }
          if (typeof header.filename !== 'string' || !/^[\w\.-]+$/.test(header.filename) || header.filename.includes('..')) { fail(`hostile filename from '${header.device_id}'`); return; }
          authed = { header };
          preBuf = Buffer.alloc(0);
        } catch (err) {
          fail(`header parse error: ${(err as Error).message}`);
          return;
        }
        pushPayload(remainder);
        return;
      }
      pushPayload(c);
    });
    sock.on('end', () => {
      if (rejected || !authed) return;
      try {
        const { header } = authed;
        if (payloadBytes !== header.size) {
          console.error(`cluster-net: REJECTED truncated batch from '${header.device_id}' (${payloadBytes}/${header.size} bytes)`);
          return;
        }
        const payload = payloadChunks.length === 1 ? payloadChunks[0] : Buffer.concat(payloadChunks, payloadBytes);
        // B14 e2e (signed v0.6): every inbound batch passes the shared envelope pipe —
        // direct and relay transports run ONE implementation (never two copies that drift)
        const landed = processInboundPayload(homeDir, header.device_id, payload, 'direct');
        if (!landed) return;
        const dir = inboxDir(homeDir, header.device_id);
        // xiaoc hunt-s2 round-4: replication batches carry memory content + trust evidence —
        // the data plane rides the same permission discipline as keys/streams (0o700/0o600),
        // never the umask default. The egress side got the same treatment in orchestration.ts.
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        // atomic land: tmp+rename — the orchestrator must never read a half-written batch
        const tmp = path.join(dir, `.landing-${process.pid}-${Date.now()}-${crypto.randomBytes(6).toString('hex')}`);
        try {
          fs.writeFileSync(tmp, landed, { mode: 0o600 });
          fs.renameSync(tmp, path.join(dir, header.filename));
        } catch (writeErr) {
          try { fs.rmSync(tmp, { force: true }); } catch { /* best-effort cleanup */ }
          throw writeErr;
        }
      } catch (err) {
        console.error(`cluster-net: batch handling error: ${(err as Error).message}`);
      }
    });
  });
  server.on('error', (err) => {
    console.error(`cluster-net: TCP listener error on port ${port}: ${(err as Error).message}`);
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
    let connected = false;
    let finishedWrite = false;
    const connectTimer = setTimeout(() => {
      if (!connected) {
        sock.destroy();
        reject(new Error('connect timeout'));
      }
    }, 2500);
    connectTimer.unref();
    const totalTimer = setTimeout(() => {
      sock.destroy();
      reject(new Error('push timeout'));
    }, 15000);
    totalTimer.unref();
    const sock = net.createConnection({ host, port }, () => {
      connected = true;
      clearTimeout(connectTimer);
      sock.end(encodeBatch(header, payload), () => {
        finishedWrite = true;
      });
    });
    sock.on('close', (hadError) => {
      clearTimeout(connectTimer);
      clearTimeout(totalTimer);
      if (hadError || !connected || !finishedWrite) {
        reject(new Error('connection closed before write completed'));
      } else {
        resolve();
      }
    });
    sock.on('error', (err) => {
      clearTimeout(connectTimer);
      clearTimeout(totalTimer);
      reject(err);
    });
  });
}


/** relay client config at home/relay-client.json (self-hosted-relay-v1 signed v0.3):
 *  {host, port, token, tls_ca?, tls_insecure?, allow_insecure_plaintext?} OR
 *  {url: "https://...", token} for Cloudflare Workers HTTP `/mailbox/` relay.
 *  The token authenticates THIS device's mailbox access. */
interface RelayClientConfig extends RelayEndpoint { token: string }

function loadRelayConfig(homeDir: string): RelayClientConfig | null {
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(homeDir, 'relay-client.json'), 'utf8')) as RelayClientConfig;
    if (!raw || typeof raw !== 'object' || typeof raw.token !== 'string' || !raw.token) return null;
    if (typeof raw.url === 'string' && raw.url.length > 0) return raw;
    return raw.host && raw.port ? raw : null;
  } catch { return null; }
}

/**
 * Single-source relay mailbox pull + E2EE envelope unsealing + downgrade-ratchet
 * verification + atomic landing into `federation-ingress/<sender>/`.
 * Shared by both `startClusterBridge` and `mns tunnel` two-phase `SYNCING -> READY`
 * resume so sealed batches never bypass `processInboundPayload`.
 */
export async function pollRelayMailboxOnce(
  homeDir: string,
  deviceId: string,
  log: (msg: string) => void = (m) => console.error(m),
): Promise<number> {
  const relay = loadRelayConfig(homeDir);
  if (!relay) return 0;
  let landed = 0;
  try {
    const mail = await relayList(relay, relay.token, deviceId);
    for (const m of mail) {
      const slash = m.filename.indexOf('/');
      if (slash <= 0) continue; // foreign-shape name — never ours to ingest
      const sender = m.filename.slice(0, slash);
      const base = m.filename.slice(slash + 1);
      // untrusted-relay defense: enforce the same single-segment filename grammar as
      // direct TCP so a compromised relay or nested path cannot escape federation-ingress
      // or trigger an infinite ENOENT poison loop
      if (!/^[\w.-]+$/.test(sender) || sender.includes('..') || !/^[\w.-]+$/.test(base) || base.includes('..')) {
        log(`cluster-net: REJECTED hostile relay filename '${m.filename}' — traversal/nested shape refused loud`);
        try { await relayAck(relay, relay.token, deviceId, m.filename); } catch { /* best-effort */ }
        continue;
      }
      try {
        const data = await relayGet(relay, relay.token, deviceId, m.filename);
        if (!data) continue;
        // xiaoc implementation-round-1 kill-1: the relay receive path runs the SAME
        // envelope pipe as direct — sealed mail is opened here (never ciphertext into
        // the orchestrator), the ratchet bites on this transport too (downgrade
        // cannot route around it), and the claimant is the server-enforced sender
        // prefix (the relay path's handshake-equivalent).
        const processed = processInboundPayload(homeDir, sender, data, 'relay');
        if (!processed) {
          await relayAck(relay, relay.token, deviceId, m.filename);
          log(`cluster-net: relay mail ${m.filename} REJECTED at the envelope pipe — consumed loud, sender retention carries the bytes`);
          continue;
        }
        const destDir = path.join(homeDir, 'federation-ingress', sender);
        fs.mkdirSync(destDir, { recursive: true, mode: 0o700 });
        const tmp = path.join(destDir, `${base}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`);
        const fin = path.join(destDir, base);
        try {
          fs.writeFileSync(tmp, processed, { mode: 0o600 });
          fs.renameSync(tmp, fin);
        } catch (writeErr) {
          try { fs.rmSync(tmp, { force: true }); } catch { /* best-effort cleanup */ }
          throw writeErr;
        }
        await relayAck(relay, relay.token, deviceId, m.filename);
        landed += 1;
        log(`cluster-net: relay mail landed ${m.filename} -> federation-ingress (${processed.length}B) — bytes durable, ack-delete consumed the mail`);
      } catch (err) {
        log(`cluster-net: relay mail fetch ${m.filename} failed: ${(err as Error).message} — mail retained on relay for next cycle`);
      }
    }
  } catch (err) {
    log(`cluster-net: relay mailbox poll failed: ${(err as Error).message} — relay is cache; direct transport unaffected`);
  }
  return landed;
}

/** sender-side waterline mirror for relay retirement (signed v0.3 semantics):
 *  an outbox file ferried ONLY through the relay is consumed not on PUT success —
 *  the relay is cache never durability — but when the receiver's ingest evidence
 *  (rep-ack-ledger confirmed offsets) covers every artifact the batch carries. */
function batchRequirements(filePath: string): Map<string, number> | null {
  try {
    const batch = JSON.parse(fs.readFileSync(filePath, 'utf8')) as { frames?: Array<Record<string, unknown>> };
    const req = new Map<string, number>();
    for (const f of batch.frames ?? []) {
      const ap = typeof f.artifact_path === 'string' ? f.artifact_path : null;
      if (!ap) continue;
      let need = 0;
      if (f.op === 'REP_BYTES') need = Number(f.offset ?? 0) + Number(f.len ?? 0);
      else if (f.op === 'REP_SEAL') need = Number(f.byte_len ?? 0);
      else if (f.op === 'REP_ANNOUNCE') need = Number(f.declared_len ?? 0);
      if (need > (req.get(ap) ?? 0)) req.set(ap, need);
    }
    return req;
  } catch { return null; } // unreadable/foreign-shape batch — never retire what we cannot account
}

/** channel classification for the relay protocol's explicit channel field:
 *  a batch whose frames are ALL ctl/ack artifacts rides the ack channel (exempt from
 *  the data quota — the priority-inversion fix); any mixture is data-honest. */
function batchChannel(filePath: string): 'ack' | 'data' {
  try {
    const batch = JSON.parse(fs.readFileSync(filePath, 'utf8')) as { frames?: Array<Record<string, unknown>> };
    const frames = batch.frames ?? [];
    if (frames.length === 0) return 'data';
    return frames.every((f) => typeof f.artifact_path === 'string' && f.artifact_path.startsWith('ctl/ack/')) ? 'ack' : 'data';
  } catch { return 'data'; } // unparseable = data-honest (the safe direction for quota honesty)
}

function waterlineCovers(homeDir: string, peerId: string, req: Map<string, number>): boolean {
  if (req.size === 0) return false;
  const { latest, corrupt } = loadAckLedger(homeDir);
  if (corrupt) return false;
  for (const [ap, need] of req) {
    if ((latest.get(`${peerId}|${ap}`) ?? 0) < need) return false;
  }
  return true;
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
  // xiaoc hunt-s2 round-3: plaintext announcements let any LAN host rewrite peer
  // endpoints (the 'hints never authority' comment was a lie — endpoint overwrite IS
  // routing authority). Announcements now carry an HMAC proof over the announcement
  // content keyed by the pairing secret; unproven updates are noise. Honest residual:
  // a captured announcement replayed within the skew window from an attacker IP still
  // redirects (the proof is content-bound, not source-bound) — the seen-proof cache
  // blocks naive instant replay, and every endpoint CHANGE is loud so a redirect war
  // is visible; full replay immunity would need challenge-response, debt recorded.
  const seenProofs = new Map<string, number>();
  const sweepProofs = (): void => {
    const now = Date.now();
    for (const [k, t] of seenProofs) if (now - t > 120_000) seenProofs.delete(k);
  };
  sock.on('message', (msg, rinfo) => {
    try {
      const ann = JSON.parse(msg.toString('utf8')) as { device_id?: string; tcp_port?: number; ts?: number; proof?: string };
      if (!ann.device_id || ann.device_id === deviceId || typeof ann.tcp_port !== 'number') return;
      const registry = loadClusterPeers(homeDir);
      const peer = registry.peers.find((p) => p.peer_device_id === ann.device_id);
      if (!peer) return;
      if (typeof ann.ts !== 'number' || typeof ann.proof !== 'string') return; // unsigned announcements are pre-fix legacy or hostile — either way not authority
      const expectProof = handshakeProof(peer.pairing_secret_b64, `announce:${ann.device_id}:${ann.tcp_port}`, ann.ts);
      const a = Buffer.from(expectProof); const b = Buffer.from(ann.proof);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        log(`cluster-net: REJECTED announcement for '${ann.device_id}' — HMAC proof invalid (endpoint hijack attempt or legacy peer); never silent`);
        return;
      }
      if (Math.abs(Date.now() - ann.ts) > 120_000) return; // stale — replay window guard
      sweepProofs();
      if (seenProofs.has(ann.proof)) return; // replayed verbatim — zero new information, zero effect
      if (seenProofs.size >= MAX_SEEN_PROOFS) {
        const oldest = seenProofs.keys().next().value;
        if (oldest !== undefined) seenProofs.delete(oldest);
      }
      seenProofs.set(ann.proof, Date.now());
      const prior = peer.endpoint;
      updatePeerEndpoint(homeDir, ann.device_id, rinfo.address, ann.tcp_port as number);
      if (!prior || prior.host !== rinfo.address || prior.port !== ann.tcp_port) {
        // durable ledger — the loud log above evaporates with the process; alerts consumes
        // consumption-order lines, never event timestamps (xiaoc hunt-s2 round-3 condition)
        try {
          fs.mkdirSync(homeDir, { recursive: true });
          // birth-cert: replication=never-local-audit-evidence-only; closure=append-only-bounded-by-endpoint-change-frequency; ignition=verified-endpoint-change
          fs.appendFileSync(path.join(homeDir, 'endpoint-changes.jsonl'), JSON.stringify({ at: new Date().toISOString(), device: ann.device_id, from: prior ? prior.host + ':' + prior.port : null, to: rinfo.address + ':' + ann.tcp_port }) + '\n', { mode: 0o600 });
        } catch { /* ledger is best-effort; the loud log already fired */ }
        log(`cluster-net: endpoint for '${ann.device_id}' changed ${prior ? `${prior.host}:${prior.port}` : '(none)'} -> ${rinfo.address}:${ann.tcp_port} — routing authority events are loud (hijack visibility)`);
      }
    } catch { /* malformed announcements are noise, never fatal */ }
  });
  const announceTimer = opts.announce === false ? null : setInterval(() => {
    try {
      // sign the announcement per-peer: each paired peer verifies against its own
      // pairing secret — one broadcast per peer (small LAN volumes, correctness first)
      const registryNow = loadClusterPeers(homeDir);
      const annTs = Date.now();
      const signedFor = (secretB64: string) => Buffer.from(JSON.stringify({
        device_id: deviceId,
        tcp_port: tcpPort,
        ts: annTs,
        proof: handshakeProof(secretB64, `announce:${deviceId}:${tcpPort}`, annTs),
      }));
      const targets: string[] = [];
      for (const iface of Object.values(os.networkInterfaces()).flat()) {
        if (!iface || iface.family !== 'IPv4' || iface.internal) continue;
        const broadcast = iface.netmask === '255.255.255.0'
          ? iface.address.split('.').slice(0, 3).join('.') + '.255'
          : '255.255.255.255';
        targets.push(broadcast);
      }
      // loopback announcement too — same-machine multi-home testing is a first-class citizen
      targets.push('127.0.0.1');
      // per-peer signed payloads: every peer verifies against its OWN pairing secret —
      // one announcement per peer per target (LAN volumes are tiny; correctness first).
      // an unpaired listener can replay nothing useful: the proof is secret-keyed.
      for (const peer of registryNow.peers) {
        const payloadPeer = signedFor(peer.pairing_secret_b64);
        for (const target of targets) {
          sock.send(payloadPeer, udpPort, target, () => { /* fire and forget */ });
        }
      }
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
      const relay = loadRelayConfig(homeDir);
      // relay mailbox poll (signed v0.3): download our own mail, land it into the SAME
      // federation-ingress the direct transport uses — the orchestrator cannot tell which
      // transport carried the bytes (the shared-filesystem disguise holds). ack-delete after
      // the bytes are durable on OUR disk: the durability boundary is the receiver's disk,
      // identical semantics to a direct push completing.
      await pollRelayMailboxOnce(homeDir, deviceId, log);
      for (const peer of registry.peers) {
        if (!peer.endpoint && !relay) continue;
        const dir = outboxDir(homeDir, peer.peer_device_id);
        let files: string[] = [];
        try {
          files = fs.readdirSync(dir).filter((f) => !f.startsWith('.') && !f.endsWith('.relay-pending') && !f.endsWith('.tmp'));
        } catch { continue; }
        // B16 multi-candidate failover ordering: preferred endpoint first, then every
        // other known candidate (dedup). first success at a NON-preferred candidate
        // promotes it to preferred via updatePeerEndpoint (loud + persisted — the same
        // routing-authority ledger discipline as discovery updates). candidates are
        // cache: worst case is wasted connection attempts, never wrong trust.
        const ordered: Array<{ host: string; port: number }> = peer.endpoint ? [peer.endpoint] : [];
        // endpointless peers are relay-only shapes (signed v0.3) — the relay is their
        // entire reachability; direct candidates simply don't exist
        for (const c of peer.endpoint_candidates ?? []) {
          if (!ordered.some((o) => o.host === c.host && o.port === c.port)) ordered.push(c);
        }
        for (const f of files) {
          const fp = path.join(dir, f);
          let payload: Buffer;
          try {
            payload = fs.readFileSync(fp);
          } catch {
            continue; // file vanished between readdir and read
          }
          // B14 e2e (signed v0.6): seal at egress — direct and relay transports carry the
          // SAME ciphertext (single-shape audit surface; the relay then physically cannot
          // see manifests/filenames/structure, shrinking its metadata residual to the
          // irreducible set: sizes, timing, sender-receiver pairs). peers paired before
          // encryption keys existed receive plaintext honestly — their ratchet never bites.
          if (peer.encryption_public_key_spki_b64) {
            payload = sealEnvelope(payload, peer.encryption_public_key_spki_b64, peer.peer_device_id, deviceId) as Buffer;
            // xiaoc implementation-round-1 wound-2: sealing inflates ~1.5-2x (JSON+base64) —
            // a near-cap plaintext batch crosses PAYLOAD_CAP post-seal and dies at the
            // receiver. fail FAST here with a local loud error instead (diagnosable at
            // the device that can actually do something about it).
            if (payload.length > PAYLOAD_CAP) {
              console.error(`cluster-net: sealed batch '${f}' for ${peer.peer_device_id} is ${payload.length}B > cap ${PAYLOAD_CAP} — post-seal inflation overflow, batch retained local-loud (split the batch or raise the cap; never silently truncated)`);
              continue;
            }
          }
          const ts = Date.now();
          let ferried = false;
          let lastErr = '';
          for (const cand of ordered) {
            try {
              await pushFile(cand.host, cand.port, {
                device_id: deviceId,
                ts,
                proof: handshakeProof(peer.pairing_secret_b64, deviceId, ts),
                filename: f,
                size: payload.length,
              }, payload);
              ferried = true;
              if (!peer.endpoint || cand.host !== peer.endpoint.host || cand.port !== peer.endpoint.port) {
                updatePeerEndpoint(homeDir, peer.peer_device_id, cand.host, cand.port);
                log(`cluster-net: failover promoted endpoint for '${peer.peer_device_id}' -> ${cand.host}:${cand.port} (preferred was dead; candidate memory reordered loud)`);
              }
              fs.rmSync(fp, { force: true });
              fs.rmSync(fp + '.relay-pending', { force: true });
              log(`cluster-net: ferried ${f} -> ${peer.peer_device_id} (${payload.length}B)`);
              break;
            } catch (err) {
              lastErr = (err as Error).message;
            }
          }
          if (!ferried && relay) {
            // relay fallthrough (signed v0.3): PUT rides the mailbox — but the outbox file
            // is NOT consumed on PUT success. relay is cache never durability: consumption
            // binds to the receiver's ingest evidence returning through the ack waterline.
            const markerPath = fp + '.relay-pending';
            let pendingAge = Infinity;
            try { pendingAge = Date.now() - fs.statSync(markerPath).mtimeMs; } catch { /* no marker */ }
            if (pendingAge < 3600_000) {
              // already relayed recently — retransmission throttle; duplicates are harmless
              // but mailbox-filling spam is not free
              ferried = true;
            } else {
              try {
                const r = await relayPut(relay, relay.token, deviceId, peer.peer_device_id, `${deviceId}/${f}`, payload, batchChannel(fp));
                if (r.ok) {
                  fs.writeFileSync(markerPath, JSON.stringify({ at: new Date().toISOString(), target: peer.peer_device_id }), { mode: 0o600 });
                  log(`cluster-net: relayed ${f} -> ${peer.peer_device_id} mailbox (${payload.length}B) — outbox RETAINED pending ingest evidence (relay is cache, never durability)`);
                  ferried = true; // relayed — but retention continues below via the marker path
                } else {
                  log(`cluster-net: relay PUT refused for ${f} (${r.error ?? 'unknown'})${r.quota_full ? ' — peer mailbox full, loud by design; retention keeps the bytes' : ''}`);
                }
              } catch (err) {
                log(`cluster-net: relay PUT failed for ${f}: ${(err as Error).message} — file retained (retransmission is the safe direction)`);
              }
            }
            // retirement sweep: ingest evidence covering every artifact retires the bytes
            const req = batchRequirements(fp);
            if (req && waterlineCovers(homeDir, peer.peer_device_id, req)) {
              fs.rmSync(fp, { force: true });
              fs.rmSync(markerPath, { force: true });
              log(`cluster-net: outbox ${f} RETIRED on ingest evidence — receiver waterline covers every artifact (durability transferred to the receiver, never to the relay)`);
              ferried = true;
            }
          }
          if (!ferried) {
            log(`cluster-net: ferry to ${peer.peer_device_id} failed for ${f} on ALL ${ordered.length} candidate(s): ${lastErr} — file retained for next cycle (retransmission is the safe direction)`);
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
