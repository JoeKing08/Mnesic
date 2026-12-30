#!/usr/bin/env node
/**
 * mns-relay — self-hosted relay daemon (self-hosted-relay-v1 signed v0.3):
 * a dumb mailbox server the operator runs on their own VPS. tier-2 rendezvous body.
 *
 * Doctrine baked in:
 *  - RELAY IS CACHE, NEVER DURABILITY: the relay holds mailboxes; senders keep their
 *    outbox bytes until receiver ingest evidence returns. The relay losing mail costs
 *    delay, never data. It holds NO cluster secrets — compromise buys availability
 *    attacks and metadata, never forgery (artifact signatures) never readability
 *    (born-sealed + e2e envelope layers).
 *  - per-device tokens: LIST/GET/ACK require the device's OWN token (isolation
 *    accounting unit, not a trust root). PUT accepts any valid device token —
 *    write-side openness within token holders is the signed irreducible residual
 *    (the relay physically cannot authenticate pairing legitimacy: it holds no secrets).
 *  - quotas loud: a full mailbox REFUSES the put — the sender's outbox retention keeps
 *    the bytes alive; silent drop would break the retention chain's honesty.
 *    ack-channel artifacts (ctl/ack/ prefix) ride a separate small cap, exempt from
 *    the data quota (priority inversion fix — otherwise acks jam behind data and
 *    retransmission storms forever).
 *  - TTL sweep loud: unconsumed mail expires; expiry of undelivered mail is safe
 *    exactly because the sender still holds the bytes.
 *  - TLS required in production (hygiene, never a trust root); plaintext exists only
 *    for dev probes behind an explicit loud flag.
 *
 * Protocol: framed TCP — [4-byte LE header length][json header][payload bytes].
 * ops: put {token, as_device, target_device, filename, size} + payload
 *      list {token, device} -> {files: [{filename, size, at}]}
 *      get {token, device, filename} -> payload
 *      ack {token, device, filename} -> {} (deletes after receiver ingest — at-least-once:
 *      deletion is the receiver's post-ingest decision, duplicates are normal downstream)
 */
import net from 'node:net';
import tls from 'node:tls';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { startRelayTunnelServer, type TunnelServerHandle } from './relay-tunnel.js';

export interface RelayConfig {
  port: number;
  tls_key?: string;
  tls_cert?: string;
  allow_insecure_plaintext?: boolean;
  devices: Record<string, string>;
  /** Optional Ed25519 SPKI base64 public keys per device_id for reverse MCP tunnel handshake */
  device_pubkeys?: Record<string, string>;
  /** Optional HTTPS reverse MCP tunnel port */
  mcp_tunnel_port?: number;
  /** Optional high-entropy 128-bit+ tunnel_route_id -> device_id map */
  tunnel_routes?: Record<string, string>;
  tunnel_max_inflight?: number;
  tunnel_request_timeout_ms?: number;
  tunnel_max_frame_bytes?: number;
  tunnel_ip_rate_limit_per_min?: number;
  quota_mb?: number;
  ack_cap_mb?: number;
  ttl_days?: number;
}

const HEADER_CAP = 16 * 1024;
const PAYLOAD_CAP = 64 * 1024 * 1024;
const SOCKET_TIMEOUT_MS = 30_000;

function mailboxDir(home: string, device: string): string {
  return path.join(home, 'mailbox', device);
}

function safeName(name: string): boolean {
  // filenames are replication-relative paths (may contain '/') — traversal, control chars,
  // empty/dot segments, and '.tmp-' (reserved for in-flight atomic staging & skipped by list/sweep)
  // are refused loudly so a sender cannot leak mailbox quota with invisible '.tmp-' objects.
  if (
    typeof name !== 'string' ||
    name.length === 0 ||
    name.length > 512 ||
    /[\x00-\x1f\x7f]/.test(name) ||
    name.includes('..') ||
    name.includes('//') ||
    name.startsWith('/') ||
    name.endsWith('/') ||
    /^[a-zA-Z]:/.test(name) ||
    name.includes('\\') ||
    name.includes('.tmp-')
  ) {
    return false;
  }
  const segs = name.split('/');
  return segs.every((s) => s.length > 0 && s !== '.');
}

function dirBytes(dir: string): number {
  let total = 0;
  const walk = (d: string): void => {
    let entries: fs.Dirent[];
    try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) { try { total += fs.statSync(p).size; } catch { /* vanished */ } }
    }
  };
  walk(dir);
  return total;
}

export function startRelayServer(
  homeDir: string,
  config: RelayConfig,
  opts: { log?: (m: string) => void } = {},
): net.Server {
  const log = opts.log ?? ((m: string) => console.error(m));
  const quotaBytes = (config.quota_mb ?? 64) * 1024 * 1024;
  const ackCapBytes = (config.ack_cap_mb ?? 1) * 1024 * 1024;
  const ttlMs = (config.ttl_days ?? 7) * 24 * 3600 * 1000;
  const tokenEntries: Array<{ device: string; buf: Buffer }> = [];
  for (const [dev, tok] of Object.entries(config.devices ?? {})) {
    if (typeof tok === 'string' && tok.length > 0) {
      tokenEntries.push({ device: dev, buf: Buffer.from(tok, 'utf8') });
    }
  }
  const matchTokenDevice = (tok: string): string | undefined => {
    if (!tok) return undefined;
    const candidate = Buffer.from(tok, 'utf8');
    let matched: string | undefined;
    for (const entry of tokenEntries) {
      if (entry.buf.length === candidate.length && crypto.timingSafeEqual(entry.buf, candidate)) {
        matched = entry.device;
      }
    }
    return matched;
  };

  // xiaoc implementation-round wound① fix: exact in-memory byte accounting — the relay
  // is the ONLY writer, so every delta is known exactly (put +n, ack -n, sweep -n);
  // per-PUT full-tree walks were a DoS amplifier (vandal small-file floods made each
  // quota check pricier). initialized once by scan, exact thereafter (event-loop race-free).
  const byteLedger = new Map<string, { data: number; ack: number }>();
  const fileChannel = new Map<string, 'ack' | 'data'>();
  const channelKey = (dev: string, relName: string): string => `${dev}/${relName.split(path.sep).join('/')}`;
  const ledgerOf = (dev: string): { data: number; ack: number } => {
    let l = byteLedger.get(dev);
    if (!l) { l = { data: 0, ack: 0 }; byteLedger.set(dev, l); }
    return l;
  };
  const channelOf = (filename: string, declared?: unknown): 'ack' | 'data' => {
    // xiaoc implementation-round kill② fix: the ack exemption was a VACUUM MECHANISM —
    // ctl/ack/ rides INSIDE wire-batch frames, never in mailbox filenames, so path-sniffing
    // never fired (a signed design sitting in the code as decoration — the mechanism-
    // exists-but-never-ignites family). the transport layer now carries an explicit
    // channel field; a lying sender can mislabel at vandalism-grade bounded by the ack
    // cap (write-side openness is the signed residual either way).
    void filename;
    return declared === 'ack' ? 'ack' : 'data';
  };
  {
    const root = path.join(homeDir, 'mailbox');
    let devs: string[] = [];
    try { devs = fs.readdirSync(root); } catch { /* empty start */ }
    for (const dev of devs) {
      const base = mailboxDir(homeDir, dev);
      const walk = (d: string): void => {
        let entries: fs.Dirent[];
        try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
        for (const e of entries) {
          const p = path.join(d, e.name);
          if (e.isDirectory()) { walk(p); continue; }
          if (!e.isFile() || e.name.includes('.tmp-')) continue;
          try { ledgerOf(dev).data += fs.statSync(p).size; } catch { /* vanished */ }
        }
      };
      walk(base);
    }
  }

  // TTL sweep — expiry is loud and safe exactly because the sender retains the bytes
  const sweep = (): void => {
    const root = path.join(homeDir, 'mailbox');
    let devices: string[] = [];
    try { devices = fs.readdirSync(root); } catch { return; }
    const now = Date.now();
    for (const dev of devices) {
      const walk = (d: string): void => {
        let entries: fs.Dirent[];
        try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
        for (const e of entries) {
          const p = path.join(d, e.name);
          if (e.isDirectory()) { walk(p); continue; }
          if (!e.isFile()) continue;
          try {
            const st = fs.statSync(p);
            // tmp orphans (interrupted puts): invisible to list/ack but real bytes — short-TTL reaped
            if (e.name.includes('.tmp-') && now - st.mtimeMs > 3600_000) {
              fs.unlinkSync(p);
              log(`mns-relay: tmp orphan reaped ${dev}/${e.name} — interrupted-put debris, never deliverable mail`);
              continue;
            }
            if (!e.name.includes('.tmp-') && now - st.mtimeMs > ttlMs) {
              const rel = path.relative(mailboxDir(homeDir, dev), p);
              const k = channelKey(dev, rel);
              const ch = fileChannel.get(k) ?? 'data';
              const l = ledgerOf(dev);
              l[ch] = Math.max(0, l[ch] - st.size);
              fileChannel.delete(k);
              fs.unlinkSync(p);
              log(`mns-relay: TTL expired ${dev}/${rel} — undelivered mail reaped (sender retention holds the bytes; losslessness is not ours to break)`);
            }
          } catch { /* next sweep */ }
        }
      };
      walk(mailboxDir(homeDir, dev));
    }
  };
  const sweepTimer = setInterval(sweep, 3600_000);
  sweepTimer.unref();

  const respond = (sock: net.Socket, obj: Record<string, unknown>, payload?: Buffer): void => {
    const h = Buffer.from(JSON.stringify(obj), 'utf8');
    const len = Buffer.alloc(4);
    len.writeUInt32LE(h.length, 0);
    sock.write(Buffer.concat([len, h, payload ?? Buffer.alloc(0)]));
  };

  // xiaoc implementation-round kill(1) fix: pre-auth hardening actually ported this time —
  // the docstring claimed "ports wholesale" while shipping ZERO of the five-piece family
  // (a false account worse than a plain bug — this daemon is internet-facing, its threat
  // weight is a grade ABOVE the LAN cluster-net, not below). the five pieces for real:
  // (1) token verified AT HEADER ARRIVAL never after payload buffering (2) pre-auth byte
  // budget 64KB total (3) concurrent connection cap 32 (4) socket timeout (already present)
  // (5) payload cap (already present).
  const PREAUTH_BUDGET = 64 * 1024;
  const MAX_CONNECTIONS = 32;
  let activeConnections = 0;

  const handler = (sock: net.Socket): void => {
    if (activeConnections >= MAX_CONNECTIONS) {
      sock.destroy();
      log('mns-relay: connection refused — concurrent cap 32 reached (hardening: internet-facing daemons do not get unbounded connection state)');
      return;
    }
    activeConnections += 1;
    let connClosed = false;
    sock.on('close', () => {
      if (connClosed) return;
      connClosed = true;
      activeConnections -= 1;
    });
    sock.setTimeout(SOCKET_TIMEOUT_MS);
    let headerBuf = Buffer.alloc(0);
    let payloadChunks: Buffer[] = [];
    let payloadLen = 0;
    let failed = false;
    let state: { header: Record<string, unknown>; asDevice: string; need: number } | null = null;
    const fail = (msg: string): void => {
      if (failed) return;
      failed = true;
      // flush-then-FIN, never write+destroy: an immediate destroy() can discard the
      // refusal frame and leave the peer hanging without even a close event (observed
      // on Windows — the honest failure must REACH the caller, not just happen locally)
      try {
        const h = Buffer.from(JSON.stringify({ ok: false, error: msg }), 'utf8');
        const len = Buffer.alloc(4);
        len.writeUInt32LE(h.length, 0);
        sock.end(Buffer.concat([len, h]));
      } catch { /* dying anyway */ }
      log(`mns-relay: connection refused/destroyed — ${msg}`);
    };
    const processFrame = (h: Record<string, unknown>, asDevice: string, payload: Buffer): void => {
      const op = String(h.op ?? '');

      if (op === 'put') {
        const target = typeof h.target_device === 'string' ? h.target_device : '';
        const filename = typeof h.filename === 'string' ? h.filename : '';
        if (!target || !Object.hasOwn(config.devices ?? {}, target)) return fail('unknown target device');
        if (!safeName(filename)) return fail('filename refuses traversal shapes — loudly');
        // xiaoc implementation-round kill(3) fix: sender-prefix enforcement — the tmp+rename
        // replacement semantics otherwise let a vandal overwrite ANOTHER sender's in-flight
        // mail by spoofing its prefix. zero-cost containment inside the signed write-side residual.
        if (!filename.startsWith(asDevice + '/')) return fail(`filename must carry the sender's own prefix (${asDevice}/…) — cross-sender overwrite is refused at the door`);
        const channel = channelOf(filename, h.channel);
        const l = ledgerOf(target);
        const dest = path.join(mailboxDir(homeDir, target), filename);
        const k = channelKey(target, filename);
        // compute prior size/channel BEFORE quota check so idempotent same-filename
        // overwrites (at-least-once retries) are charged only their net delta
        let prior = 0;
        let priorCh: 'ack' | 'data' = 'data';
        try {
          prior = fs.statSync(dest).size;
          priorCh = fileChannel.get(k) ?? 'data';
        } catch { /* no prior */ }
        const projectedData = l.data - (priorCh === 'data' ? prior : 0) + (channel === 'data' ? payload.length : 0);
        const projectedAck = l.ack - (priorCh === 'ack' ? prior : 0) + (channel === 'ack' ? payload.length : 0);
        if (channel === 'data' && projectedData > quotaBytes) {
          respond(sock, { ok: false, error: 'mailbox-quota-full', quota_full: true });
          log(`mns-relay: PUT refused for ${target} — data quota full (${(l.data / 1048576).toFixed(1)}MB/${(quotaBytes / 1048576).toFixed(0)}MB); sender retention keeps the bytes, refusal is the honest shape`);
          return;
        }
        if (channel === 'ack' && projectedAck > ackCapBytes) {
          respond(sock, { ok: false, error: 'ack-cap-full', quota_full: true });
          log(`mns-relay: ACK-channel PUT refused for ${target} — ack cap full; vandalism-grade not loss-grade (sender retention stands)`);
          return;
        }
        const tmp = dest + '.tmp-' + crypto.randomBytes(4).toString('hex');
        try {
          fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o700 });
          fs.writeFileSync(tmp, payload, { mode: 0o600 });
          fs.renameSync(tmp, dest); // atomic publication — listers never see half a write
          if (prior > 0) l[priorCh] = Math.max(0, l[priorCh] - prior);
          l[channel] += payload.length;
          fileChannel.set(k, channel);
          respond(sock, { ok: true });
          log(`mns-relay: put ${asDevice} -> ${target}/${filename} (${payload.length}B, channel=${channel})`);
        } catch (e) {
          try { fs.rmSync(tmp, { force: true }); } catch { /* ignore */ }
          respond(sock, { ok: false, error: `relay-write-failed: ${(e as Error).message}` });
        }
        return;
      }

      // list/get/ack: token must match the device whose box is touched — per-device isolation
      const device = String(h.device ?? '');
      if (device !== asDevice) return fail(`token of '${asDevice}' may not touch mailbox of '${device}' — per-device isolation is the accounting unit`);

      if (op === 'list') {
        const dir = mailboxDir(homeDir, device);
        const files: Array<{ filename: string; size: number; at: string }> = [];
        const walk = (d: string): void => {
          let entries: fs.Dirent[];
          try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
          for (const e of entries) {
            const p = path.join(d, e.name);
            if (e.isDirectory()) { walk(p); continue; }
            if (!e.isFile() || e.name.includes('.tmp-')) continue;
            try {
              const st = fs.statSync(p);
              files.push({ filename: path.relative(dir, p).split(path.sep).join('/'), size: st.size, at: st.mtime.toISOString() });
            } catch { /* vanished mid-list */ }
          }
        };
        walk(dir);
        respond(sock, { ok: true, files });
        return;
      }
      if (op === 'get') {
        const filename = String(h.filename ?? '');
        if (!safeName(filename)) return fail('filename refuses traversal shapes');
        const fp = path.join(mailboxDir(homeDir, device), filename);
        try {
          const data = fs.readFileSync(fp);
          respond(sock, { ok: true, size: data.length }, data);
        } catch {
          respond(sock, { ok: false, error: 'not-found-or-vanished' });
        }
        return;
      }
      if (op === 'ack') {
        const filename = String(h.filename ?? '');
        if (!safeName(filename)) return fail('filename refuses traversal shapes');
        const fp = path.join(mailboxDir(homeDir, device), filename);
        const k = channelKey(device, filename);
        try {
          const st = fs.statSync(fp);
          const ch = fileChannel.get(k) ?? 'data';
          const l = ledgerOf(device);
          l[ch] = Math.max(0, l[ch] - st.size);
          fileChannel.delete(k);
          fs.unlinkSync(fp);
          log(`mns-relay: ack-delete ${device}/${filename} — receiver ingest evidence consumed the mail`);
        } catch { /* already gone — ack is idempotent */ }
        respond(sock, { ok: true });
        return;
      }
      return fail(`unknown op '${op}'`);
    };

    sock.on('data', (chunk) => {
      if (failed) return;
      let piece: Buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      while (!failed && piece.length > 0) {
        if (!state) {
          // Only buffer up to 4 + HEADER_CAP while parsing the header, never copying a large
          // authenticated payload bundled in the same TCP segment into headerBuf.
          if (headerBuf.length < 4) {
            const take = Math.min(4 - headerBuf.length, piece.length);
            headerBuf = Buffer.concat([headerBuf, piece.subarray(0, take)]);
            piece = piece.subarray(take);
            if (headerBuf.length < 4) return;
          }
          const hlen = headerBuf.readUInt32LE(0);
          if (hlen > HEADER_CAP || 4 + hlen > PREAUTH_BUDGET) {
            return fail(`header overshoot ${hlen}>${HEADER_CAP} — pre-auth budgets are doctrine`);
          }
          const needHdr = 4 + hlen - headerBuf.length;
          if (needHdr > 0) {
            const take = Math.min(needHdr, piece.length);
            headerBuf = Buffer.concat([headerBuf, piece.subarray(0, take)]);
            piece = piece.subarray(take);
            if (headerBuf.length < 4 + hlen) return;
          }
          let parsed: unknown;
          try {
            parsed = JSON.parse(headerBuf.subarray(4, 4 + hlen).toString('utf8'));
          } catch {
            return fail('malformed header json');
          }
          headerBuf = Buffer.alloc(0);
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            return fail('malformed header json');
          }
          const hdr = parsed as Record<string, unknown>;
          // (1) token verification AT HEADER ARRIVAL — before one payload byte is buffered
          const tok = typeof hdr.token === 'string' ? hdr.token : '';
          const asDevice = matchTokenDevice(tok);
          if (!asDevice) return fail('unknown token — destroyed at header arrival, never after payload buffering');
          const need = hdr.op === 'put' ? Number(hdr.size ?? -1) : 0;
          if (hdr.op === 'put' && (!Number.isSafeInteger(need) || need < 0 || need > PAYLOAD_CAP)) {
            return fail(`payload size invalid/capped ${need}`);
          }
          state = { header: hdr, asDevice, need };
          payloadChunks = [];
          payloadLen = 0;
          if (need === 0) {
            const s = state;
            state = null;
            processFrame(s.header, s.asDevice, Buffer.alloc(0));
          }
          continue;
        }
        const rem = state.need - payloadLen;
        if (piece.length >= rem) {
          payloadChunks.push(piece.subarray(0, rem));
          payloadLen += rem;
          piece = piece.subarray(rem);
          const payload = payloadChunks.length === 1 ? Buffer.from(payloadChunks[0]!) : Buffer.concat(payloadChunks, state.need);
          const s = state;
          state = null;
          payloadChunks = [];
          payloadLen = 0;
          processFrame(s.header, s.asDevice, payload);
        } else {
          payloadChunks.push(piece);
          payloadLen += piece.length;
          piece = Buffer.alloc(0);
        }
      }
    });
    sock.on('error', () => { /* destroyed */ });
    sock.on('timeout', () => sock.destroy());
  };

  let server: net.Server;
  if (config.tls_key && config.tls_cert) {
    server = tls.createServer({
      key: fs.readFileSync(config.tls_key),
      cert: fs.readFileSync(config.tls_cert),
    }, handler) as unknown as net.Server;
    log('mns-relay: TLS up — hygiene layer active (never a trust root: artifacts self-authenticate)');
  } else if (config.allow_insecure_plaintext) {
    server = net.createServer(handler);
    log('mns-relay: PLAINTEXT dev mode — loud warning: tokens ride the wire in the clear, this shape is for probes never production');
  } else {
    throw new Error('mns-relay refuses to start: TLS required (hygiene so the anti-abuse token survives the wire); pass tls_key/tls_cert or the loud dev flag');
  }
  server.on('error', (err) => {
    log(`mns-relay: server error — ${err.message}`);
  });
  server.on('close', () => {
    clearInterval(sweepTimer);
  });
  server.listen(config.port);
  let tunnelHandle: TunnelServerHandle | null = null;
  if (config.mcp_tunnel_port !== undefined) {
    if (!Number.isInteger(config.mcp_tunnel_port) || config.mcp_tunnel_port < 0 || config.mcp_tunnel_port > 65535) {
      server.close();
      throw new Error(`mns-relay invalid mcp_tunnel_port: ${String(config.mcp_tunnel_port)}`);
    }
    if (config.mcp_tunnel_port > 0) {
      try {
        tunnelHandle = startRelayTunnelServer(
          {
            port: config.mcp_tunnel_port,
            tls_key: config.tls_key,
            tls_cert: config.tls_cert,
            allow_insecure_plaintext: config.allow_insecure_plaintext,
            devices: config.devices,
            device_pubkeys: config.device_pubkeys,
            tunnel_routes: config.tunnel_routes ?? {},
            max_inflight: config.tunnel_max_inflight,
            request_timeout_ms: config.tunnel_request_timeout_ms,
            max_frame_bytes: config.tunnel_max_frame_bytes,
            ip_rate_limit_per_min: config.tunnel_ip_rate_limit_per_min,
          },
          { log },
        );
      } catch (err) {
        server.close();
        throw err;
      }
      server.on('close', () => {
        void tunnelHandle?.close();
      });
    }
  }
  return server;
}

/** CLI entry: node relay-server.js <homeDir> — config at <homeDir>/relay-config.json */
if (process.argv[1] && process.argv[1].endsWith('relay-server.js')) {
  const home = process.argv[2];
  if (!home) {
    console.error('usage: mns-relay <homeDir>');
    process.exit(1);
  }
  const config = JSON.parse(fs.readFileSync(path.join(home, 'relay-config.json'), 'utf8')) as RelayConfig;
  startRelayServer(home, config);
  console.error(`mns-relay listening on :${config.port} home=${home}`);
}
