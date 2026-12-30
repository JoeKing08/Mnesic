import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net, { type AddressInfo } from 'node:net';
import { createMcpHttpDispatcher, MCP_HTTP_BODY_CAP } from '../src/memory/mcp-http.js';
import { RelayTunnelClient, startRelayTunnelServer } from '../src/memory/relay-tunnel.js';
import { initRemoteChannel } from '../src/memory/delegate-init.js';
import { loadOrCreateDeviceIdentity } from '../src/profile/local-offline/crypto-keys.js';

function tmpHome(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'mns-tunnel-'));
}

describe('mns-relay reverse MCP tunnel (#5)', () => {
  it('enforces high-entropy routes, 503 offline without last_seen_at, SYNCING->READY gate, Ed25519 challenge auth, in-process Bearer dispatch, and conn_epoch takeover', async () => {
    const home = tmpHome();
    const identity = loadOrCreateDeviceIdentity(home);
    initRemoteChannel(home, 'mobile-edge', { egress: 'standard' });
    const mcpBearer = 'mns_tok_' + crypto.randomBytes(18).toString('base64url');
    const dispatcher = createMcpHttpDispatcher(home, { 'mobile-edge': mcpBearer });

    const routeId = crypto.randomBytes(20).toString('base64url');
    const relayToken = 'rly_' + crypto.randomBytes(16).toString('hex');

    const tunnelSrv = startRelayTunnelServer(
      {
        port: 0,
        host: '127.0.0.1',
        allow_insecure_plaintext: true,
        devices: { [identity.device_id]: relayToken },
        device_pubkeys: { [identity.device_id]: identity.public_key_spki_b64 },
        tunnel_routes: { [routeId]: identity.device_id },
        max_inflight: 2,
        request_timeout_ms: 5000,
      },
      { log: () => {} },
    );

    await new Promise<void>((resolve) => {
      if (tunnelSrv.server.listening) resolve();
      else tunnelSrv.server.once('listening', () => resolve());
    });
    const port = (tunnelSrv.server.address() as AddressInfo).port;
    const baseHttp = `http://127.0.0.1:${port}`;
    const wsUrl = `ws://127.0.0.1:${port}/tunnel/connect`;

    try {
      // 1. Unknown route_id returns 404 immediately
      const unknownRes = await fetch(`${baseHttp}/mcp/nonexistent_route_id_1234567890`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
      });
      assert.equal(unknownRes.status, 404);

      // 2. Valid route_id while node is offline returns 503 node_offline without last_seen_at
      const offlineRes = await fetch(`${baseHttp}/mcp/${routeId}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${mcpBearer}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      assert.equal(offlineRes.status, 503);
      const offlineBody = await offlineRes.text();
      assert.ok(offlineBody.includes('node_offline'));
      assert.ok(!offlineBody.includes('last_seen_at'));

      // 3. Invalid Ed25519 signature is rejected during handshake
      const badClient = new RelayTunnelClient({
        relayTunnelUrl: wsUrl,
        deviceId: identity.device_id,
        relayToken,
        dispatcher,
      });
      await assert.rejects(() => badClient.connect(1), /signature_required|closed/);

      // 4. Two-phase resume: SYNCING returns 503 node_syncing + Retry-After: 2 until onSyncBeforeReady finishes
      let releaseSync!: () => void;
      const syncGate = new Promise<void>((resolve) => { releaseSync = resolve; });
      let enteredSync!: () => void;
      const syncEntered = new Promise<void>((resolve) => { enteredSync = resolve; });

      const client1 = new RelayTunnelClient({
        relayTunnelUrl: wsUrl,
        deviceId: identity.device_id,
        relayToken,
        privateKeyPkcs8B64: identity.private_key_pkcs8_b64,
        dispatcher,
        initialEpoch: 1,
        onSyncBeforeReady: async () => {
          enteredSync();
          await syncGate;
        },
      });
      const connect1Promise = client1.connect(1);
      await syncEntered;
      assert.equal(tunnelSrv.getNodeState(identity.device_id), 'SYNCING');

      const syncingRes = await fetch(`${baseHttp}/mcp/${routeId}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${mcpBearer}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      assert.equal(syncingRes.status, 503);
      assert.equal(syncingRes.headers.get('retry-after'), '2');
      assert.ok((await syncingRes.text()).includes('node_syncing'));

      // Complete sync -> transitions to READY
      releaseSync();
      await connect1Promise;
      assert.equal(tunnelSrv.getNodeState(identity.device_id), 'READY');

      // 5. Wrong Bearer token rejected (401) by in-process dispatcher
      const unauthRes = await fetch(`${baseHttp}/mcp/${routeId}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer wrong-token' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
      });
      assert.equal(unauthRes.status, 401);

      // 6. Valid Bearer token succeeds end-to-end through reverse tunnel -> in-process dispatchRpc
      const okRes = await fetch(`${baseHttp}/mcp/${routeId}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${mcpBearer}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list' }),
      });
      assert.equal(okRes.status, 200);
      const okJson = await okRes.json() as { result: { tools: Array<{ name: string }> } };
      const toolNames = okJson.result.tools.map((t) => t.name);
      assert.ok(toolNames.includes('playbook_list'));
      assert.ok(toolNames.includes('memory_provenance'));

      // 7. Atomic conn_epoch takeover: stale epoch rejected, higher epoch takes over cleanly
      const staleClient = new RelayTunnelClient({
        relayTunnelUrl: wsUrl,
        deviceId: identity.device_id,
        relayToken,
        privateKeyPkcs8B64: identity.private_key_pkcs8_b64,
        dispatcher,
      });
      await assert.rejects(() => staleClient.connect(1), /epoch_stale/);

      const client2 = new RelayTunnelClient({
        relayTunnelUrl: wsUrl,
        deviceId: identity.device_id,
        relayToken,
        privateKeyPkcs8B64: identity.private_key_pkcs8_b64,
        dispatcher,
      });
      await client2.connect(2);
      assert.equal(tunnelSrv.getNodeState(identity.device_id), 'READY');

      const afterTakeover = await fetch(`${baseHttp}/mcp/${routeId}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${mcpBearer}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'initialize', params: {} }),
      });
      assert.equal(afterTakeover.status, 200);
      assert.ok(afterTakeover.headers.get('mcp-session-id')?.startsWith('mns-ts-'));

      // Clean pre-suspend flush closes tunnel
      let flushed = false;
      await client2.preSuspendFlush(async () => { flushed = true; });
      assert.equal(flushed, true);
      client1.close();
    } finally {
      await tunnelSrv.close();
    }
  });

  it('sanitizes mcp:response headers/status, enforces RFC 6455 masking, rejects prototype device_id, fails fast on oversized response, and rate-limits /tunnel/connect', async () => {
    const home = tmpHome();
    const identity = loadOrCreateDeviceIdentity(home);
    const routeId = crypto.randomBytes(20).toString('base64url');
    const relayToken = 'rly_' + crypto.randomBytes(16).toString('hex');

    let mode: 'unsafe_headers' | 'bad_status' | 'oversized' = 'unsafe_headers';
    const customDispatcher = {
      labels: ['test'],
      async dispatch(): Promise<{ status: number; headers: Record<string, string>; body: string }> {
        if (mode === 'unsafe_headers') {
          return {
            status: 200,
            headers: {
              'content-type': 'application/json',
              'set-cookie': 'sid=evil',
              'x-evil-header': 'nope',
              'cache-control': 'no-store\r\nX-Injected: 1',
            },
            body: '{"ok":true}',
          };
        }
        if (mode === 'bad_status') {
          return {
            status: 101,
            headers: { 'content-type': 'application/json' },
            body: '{"ok":false}',
          };
        }
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: 'x'.repeat(MCP_HTTP_BODY_CAP + 128 * 1024),
        };
      },
    };

    const tunnelSrv = startRelayTunnelServer(
      {
        port: 0,
        host: '127.0.0.1',
        allow_insecure_plaintext: true,
        devices: { [identity.device_id]: relayToken },
        device_pubkeys: { [identity.device_id]: identity.public_key_spki_b64 },
        tunnel_routes: { [routeId]: identity.device_id },
        request_timeout_ms: 4000,
        ip_rate_limit_per_min: 10,
      },
      { log: () => {} },
    );

    await new Promise<void>((resolve) => {
      if (tunnelSrv.server.listening) resolve();
      else tunnelSrv.server.once('listening', () => resolve());
    });
    const port = (tunnelSrv.server.address() as AddressInfo).port;
    const baseHttp = `http://127.0.0.1:${port}`;
    const wsUrl = `ws://127.0.0.1:${port}/tunnel/connect`;

    try {
      // 1. Prototype key device_id ('toString') must reject with unauthorized without crashing
      const protoClient = new RelayTunnelClient({
        relayTunnelUrl: wsUrl,
        deviceId: 'toString',
        relayToken,
        dispatcher: customDispatcher,
      });
      await assert.rejects(() => protoClient.connect(1), /unauthorized|closed/);

      // 2. Connect valid client and test header allowlist + CRLF strip + status clamping + oversized fail-fast
      const client = new RelayTunnelClient({
        relayTunnelUrl: wsUrl,
        deviceId: identity.device_id,
        relayToken,
        privateKeyPkcs8B64: identity.private_key_pkcs8_b64,
        dispatcher: customDispatcher,
      });
      await client.connect(1);

      mode = 'unsafe_headers';
      const hdrRes = await fetch(`${baseHttp}/mcp/${routeId}`, { method: 'POST', body: '{}' });
      assert.equal(hdrRes.status, 200);
      assert.equal(hdrRes.headers.get('set-cookie'), null);
      assert.equal(hdrRes.headers.get('x-evil-header'), null);
      assert.equal(hdrRes.headers.get('x-injected'), null);
      assert.equal(hdrRes.headers.get('cache-control'), 'no-store X-Injected: 1');

      mode = 'bad_status';
      const stRes = await fetch(`${baseHttp}/mcp/${routeId}`, { method: 'POST', body: '{}' });
      assert.equal(stRes.status, 502);

      mode = 'oversized';
      const t0 = Date.now();
      const bigRes = await fetch(`${baseHttp}/mcp/${routeId}`, { method: 'POST', body: '{}' });
      const elapsed = Date.now() - t0;
      assert.equal(bigRes.status, 502);
      assert.ok((await bigRes.text()).includes('response_too_large'));
      assert.ok(elapsed < 2500, `expected fail-fast 502, took ${elapsed}ms`);

      client.close();

      // 3. Unmasked client WS frame must be rejected with RFC 6455 close code 1002
      const closeCode = await new Promise<number>((resolve, reject) => {
        const sock = net.createConnection({ host: '127.0.0.1', port }, () => {
          const wsKey = crypto.randomBytes(16).toString('base64');
          sock.write(
            `GET /tunnel/connect HTTP/1.1\r\n` +
            `Host: 127.0.0.1:${port}\r\n` +
            `Connection: Upgrade\r\n` +
            `Upgrade: websocket\r\n` +
            `Sec-WebSocket-Version: 13\r\n` +
            `Sec-WebSocket-Key: ${wsKey}\r\n\r\n`,
          );
        });
        let upgraded = false;
        let rx = Buffer.alloc(0);
        let settled = false;
        const timer = setTimeout(() => {
          if (settled) return;
          settled = true;
          sock.destroy();
          reject(new Error('timeout waiting for 1002 close frame'));
        }, 2000);
        const done = (code: number) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          sock.destroy();
          resolve(code);
        };
        sock.on('data', (chunk) => {
          rx = Buffer.concat([rx, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
          if (!upgraded) {
            const idx = rx.indexOf('\r\n\r\n');
            if (idx !== -1) {
              upgraded = true;
              rx = rx.subarray(idx + 4);
              // Send unmasked text frame (FIN=1, opcode=1, MASK=0, len=2, "hi")
              sock.write(Buffer.from([0x81, 0x02, 0x68, 0x69]));
            }
          }
          if (upgraded) {
            // Scan server frames for close frame (opcode 0x8)
            let off = 0;
            while (rx.length - off >= 2) {
              const op = rx[off]! & 0x0f;
              const len = rx[off + 1]! & 0x7f;
              if (len >= 126) break;
              if (rx.length - off < 2 + len) break;
              if (op === 0x8 && len >= 2) {
                done(rx.readUInt16BE(off + 2));
                return;
              }
              off += 2 + len;
            }
          }
        });
        sock.on('error', (err) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          reject(err);
        });
        sock.on('close', () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          reject(new Error('socket closed before 1002 close frame'));
        });
      });
      assert.equal(closeCode, 1002);

      // 4. Exhaust IP rate limit on /tunnel/connect and verify 429 response
      let got429 = false;
      for (let i = 0; i < 15; i += 1) {
        const statusLine = await new Promise<string>((resolve, reject) => {
          let settled = false;
          const sock = net.createConnection({ host: '127.0.0.1', port }, () => {
            const wsKey = crypto.randomBytes(16).toString('base64');
            sock.write(
              `GET /tunnel/connect HTTP/1.1\r\n` +
              `Host: 127.0.0.1:${port}\r\n` +
              `Connection: Upgrade\r\n` +
              `Upgrade: websocket\r\n` +
              `Sec-WebSocket-Version: 13\r\n` +
              `Sec-WebSocket-Key: ${wsKey}\r\n\r\n`,
            );
          });
          let head = '';
          const finish = (val: string) => {
            if (settled) return;
            settled = true;
            sock.destroy();
            resolve(val);
          };
          sock.on('data', (c) => {
            head += c.toString('utf8');
            if (head.includes('\r\n')) {
              finish(head.split('\r\n')[0]!);
            }
          });
          sock.on('close', () => finish(head.split('\r\n')[0] ?? ''));
          sock.on('error', (err) => {
            if (settled) return;
            settled = true;
            reject(err);
          });
        });
        if (statusLine.includes('429')) {
          got429 = true;
          break;
        }
      }
      assert.equal(got429, true, 'expected /tunnel/connect to enforce IP rate limit with 429');
    } finally {
      await tunnelSrv.close();
    }
  });

  it('sanitizes prototype keys in createMcpHttpDispatcher tokens and rejects /mcp/constructor/... with 401', async () => {
    const home = tmpHome();
    initRemoteChannel(home, 'safe-edge', { egress: 'standard' });
    const rawTokens = JSON.parse('{"__proto__":"evil","constructor":"evil","safe-edge":"tok_safe_edge_1234567890"}') as Record<string, string>;
    const dispatcher = createMcpHttpDispatcher(home, rawTokens);
    assert.deepEqual(dispatcher.labels, ['safe-edge']);

    const protoResp = await dispatcher.dispatch({
      method: 'POST',
      url: '/mcp/constructor/aaaaaaaaaaaaaaaaaaaaaaaa',
      bodyText: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(protoResp.status, 401);
  });

  it('xiaob-r2: supports tunnel:ping/pong keepalive, syncs epoch on epoch_stale, and round-trips provenance sync tuples', async () => {
    const homeA = tmpHome();
    const homeB = tmpHome();
    initRemoteChannel(homeA, 'ka-edge', { egress: 'standard' });
    const dispatcher = createMcpHttpDispatcher(homeA, { 'ka-edge': 'tok_ka_edge_1234567890' });
    const routeId = crypto.randomBytes(18).toString('hex');
    const tunnelSrv = startRelayTunnelServer({
      port: 0,
      host: '127.0.0.1',
      allow_insecure_plaintext: true,
      devices: { 'dev-ka': 'relay-tok-ka' },
      tunnel_routes: { [routeId]: 'dev-ka' },
      heartbeat_interval_ms: 60_000,
    }, { log: () => {} });

    if (!tunnelSrv.server.listening) {
      await new Promise<void>((r) => tunnelSrv.server.once('listening', () => r()));
    }
    const addr = tunnelSrv.server.address() as net.AddressInfo;
    const client1 = new RelayTunnelClient({
      relayTunnelUrl: `ws://127.0.0.1:${addr.port}/tunnel/connect`,
      deviceId: 'dev-ka',
      relayToken: 'relay-tok-ka',
      dispatcher,
      initialEpoch: 5,
      keepaliveIntervalMs: 30,
    });
    const client2 = new RelayTunnelClient({
      relayTunnelUrl: `ws://127.0.0.1:${addr.port}/tunnel/connect`,
      deviceId: 'dev-ka',
      relayToken: 'relay-tok-ka',
      dispatcher,
      initialEpoch: 2,
    });

    try {
      await client1.connect();
      assert.equal(client1.currentState, 'READY');
      // Let at least 2 tunnel:ping -> tunnel:pong cycles fire cleanly
      await new Promise((r) => setTimeout(r, 90));
      assert.equal(client1.currentState, 'READY');

      // Stale client2 (epoch 2 <= 5) is refused with epoch_stale and learns currentEpoch=5
      await assert.rejects(() => client2.connect(), /epoch_stale/);
      assert.equal(client2.currentEpoch, 5, 'epoch_stale must sync client epoch to server current_epoch');

      // Reconnecting with synced epoch + 1 takes over cleanly
      await client2.connect(client2.currentEpoch + 1);
      assert.equal(client2.currentState, 'READY');
      assert.equal(client2.currentEpoch, 6);

      // Provenance sync tuples round-trip idempotently without leaking local paths
      const { appendProvenanceRecord, exportProvenanceSyncTuples, importProvenanceSyncTuples } = await import('../src/memory/provenance-index.js');
      appendProvenanceRecord(homeA, {
        at: new Date().toISOString(),
        origin: 'distill',
        beacon: 'mns-sid-0123456789abcdef0123456789abcdef',
        space: 'bank',
        born_ids: ['mem_prov_001'],
        updated_ids: [],
        source_entry_ids: ['se_001'],
      });
      const tuples = exportProvenanceSyncTuples(homeA, ['bank']);
      assert.equal(tuples.length, 1);
      assert.equal(JSON.stringify(tuples).includes(homeA), false, 'sync tuples must carry zero local paths');
      const imp1 = importProvenanceSyncTuples(homeB, tuples);
      assert.deepEqual(imp1, { imported: 1, skipped: 0 });
      const imp2 = importProvenanceSyncTuples(homeB, tuples);
      assert.deepEqual(imp2, { imported: 0, skipped: 1 });

      // Malformed / oversized provenance tuples are skipped cleanly
      const badImp = importProvenanceSyncTuples(homeB, [
        { space: '   ', memory_id: 'm1', beacon: 'b1', entry_id: 'e1', origin: 'distill', at: '2026-01-01T00:00:00Z', kind: 'born' },
        { space: 'bank', memory_id: 'm2', beacon: 'b1', entry_id: 'e1', origin: 'distill', at: '2026-01-01T00:00:00Z', kind: 'bogus' as 'born' },
        { space: 'bank', memory_id: 'x'.repeat(200), beacon: 'b1', entry_id: 'e1', origin: 'distill', at: '2026-01-01T00:00:00Z', kind: 'born' },
      ]);
      assert.deepEqual(badImp, { imported: 0, skipped: 3 });

      // MobileNodeController auto-recovers from epoch_stale on restart (initial epoch=1 vs active epoch=6)
      const { MobileNodeController } = await import('../src/memory/mobile-runtime.js');
      const mobile = new MobileNodeController({
        homeDir: homeA,
        deviceId: 'dev-ka',
        mcpTokens: { 'ka-edge': 'tok_ka_edge_1234567890' },
        relayTunnelUrl: `ws://127.0.0.1:${addr.port}/tunnel/connect`,
        relayToken: 'relay-tok-ka',
        keepaliveIntervalMs: 30,
        log: () => {},
      });
      try {
        const st = await mobile.start({ enableTunnel: true });
        assert.equal(st.tunnelState, 'READY');
        assert.equal(st.tunnelEpoch, 7, 'MobileNodeController must auto-bump past active server epoch 6 to 7');
      } finally {
        await mobile.stop();
      }
    } finally {
      client1.close();
      client2.close();
      await tunnelSrv.close();
    }
  });
});
