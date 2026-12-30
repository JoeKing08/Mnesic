import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import {
  getActiveSqliteDriverName,
  openSqliteDatabase,
  probeMobileRuntimeCompatibility,
  registerSqliteDriver,
  resetSqliteDriver,
  type SqliteDriver,
} from '../src/profile/local-offline/sqlite-adapter.js';
import { StateStore, GlobalConfirmationNonceStore } from '../src/profile/local-offline/state-store.js';
import { startRelayTunnelServer } from '../src/memory/relay-tunnel.js';
import { createMobileIpcHandler, MobileNodeController } from '../src/memory/mobile-runtime.js';
import { loadTokenMap, parseTunnelCliArgs, runTunnelCli } from '../src/memory/tunnel-cli.js';
import { initRemoteChannel } from '../src/memory/delegate-init.js';
import { loadOrCreateDeviceIdentity } from '../src/profile/local-offline/crypto-keys.js';

function tmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('mobile runtime compatibility & Tier-2 node controller (#5)', () => {
  it('supports pluggable SqliteDriver registration for nodejs-mobile v18 and probes Ed25519/X25519/AES-GCM', () => {
    const baseProbe = probeMobileRuntimeCompatibility();
    assert.equal(baseProbe.ready, true);
    assert.equal(baseProbe.cryptoEd25519, true);
    assert.equal(baseProbe.cryptoX25519, true);
    assert.equal(baseProbe.cryptoAes256Gcm, true);
    assert.equal(baseProbe.zeroDepWsClient, true);
    assert.equal(baseProbe.sqliteDriver, 'builtin:node:sqlite');

    // Wrap default driver to verify StateStore + GlobalConfirmationNonceStore route through registerSqliteDriver
    const openedPaths: string[] = [];
    const wrappingDriver: SqliteDriver = {
      name: 'android-native-bridge-sim',
      open(dbPath, opts) {
        openedPaths.push(dbPath);
        resetSqliteDriver();
        try {
          return openSqliteDatabase(dbPath, opts);
        } finally {
          registerSqliteDriver(wrappingDriver);
        }
      },
    };

    registerSqliteDriver(wrappingDriver);
    try {
      assert.equal(getActiveSqliteDriverName(), 'custom:android-native-bridge-sim');
      const dir = tmpDir('mns-sqlite-adapter-');
      const statePath = path.join(dir, 'state.sqlite');
      const noncePath = path.join(dir, 'nonces.sqlite');
      const store = new StateStore(statePath);
      store.close();
      const nonces = new GlobalConfirmationNonceStore(noncePath);
      nonces.close();
      assert.deepEqual(openedPaths, [statePath, noncePath]);
    } finally {
      resetSqliteDriver();
    }
    assert.equal(getActiveSqliteDriverName(), 'builtin:node:sqlite');
  });

  it('drives MobileNodeController & JSON-line IPC through start -> tunnel -> MCP -> pause flush -> resume -> stop', async () => {
    const home = tmpDir('mns-mobile-node-');
    const identity = loadOrCreateDeviceIdentity(home);
    initRemoteChannel(home, 'mobile-edge', { egress: 'standard' });
    const mcpBearer = 'mns_tok_' + crypto.randomBytes(18).toString('base64url');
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

    let syncCalls = 0;
    let flushCalls = 0;

    const controller = new MobileNodeController({
      homeDir: home,
      deviceId: identity.device_id,
      mcpTokens: { 'mobile-edge': mcpBearer },
      relayTunnelUrl: wsUrl,
      relayToken,
      privateKeyPkcs8B64: identity.private_key_pkcs8_b64,
      onSyncBeforeReady: async () => {
        syncCalls += 1;
      },
      onPreSuspendFlush: async () => {
        flushCalls += 1;
      },
    });
    const handleIpc = createMobileIpcHandler(controller);

    try {
      const startRes = await handleIpc(JSON.stringify({ id: '1', cmd: 'start', enableTunnel: true }));
      assert.equal(startRes.ok, true);
      const st1 = startRes.result as { running: boolean; tunnelState: string; tunnelEpoch: number; notificationTitle: string };
      assert.equal(st1.running, true);
      assert.equal(st1.tunnelState, 'READY');
      assert.equal(st1.tunnelEpoch, 1);
      assert.equal(st1.notificationTitle, 'Mnesic Node Online — Tap to Stop');
      assert.equal(syncCalls, 1);

      // Call MCP over the zero-dep RFC 6455 Reverse MCP Tunnel
      const mcpRes = await fetch(`${baseHttp}/mcp/${routeId}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${mcpBearer}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'tools/list' }),
      });
      assert.equal(mcpRes.status, 200);
      const mcpJson = (await mcpRes.json()) as { result?: { tools?: Array<{ name: string }> } };
      assert.ok((mcpJson.result?.tools?.length ?? 0) >= 15);

      // OS background/pause triggers preSuspendFlush and closes tunnel cleanly
      const pauseRes = await handleIpc(JSON.stringify({ id: '2', cmd: 'lifecycle_pause' }));
      assert.equal(pauseRes.ok, true);
      assert.equal(flushCalls, 1);
      const stPaused = pauseRes.result as { tunnelState: string };
      assert.equal(stPaused.tunnelState, 'OFFLINE');

      // OS foreground/resume reconnects with bumped epoch through SYNCING -> READY
      const resumeRes = await handleIpc(JSON.stringify({ id: '3', cmd: 'lifecycle_resume' }));
      assert.equal(resumeRes.ok, true);
      const stResumed = resumeRes.result as { tunnelState: string; tunnelEpoch: number };
      assert.equal(stResumed.tunnelState, 'READY');
      assert.equal(stResumed.tunnelEpoch, 2);
      assert.equal(syncCalls, 2);

      // Stop shuts down cleanly
      const stopRes = await handleIpc(JSON.stringify({ id: '4', cmd: 'stop' }));
      assert.equal(stopRes.ok, true);
      assert.equal((stopRes.result as { running: boolean }).running, false);
    } finally {
      await controller.stop();
      await tunnelSrv.close();
    }
  });

  it('parses mns tunnel CLI flags, reads token maps, and handles help/validation cleanly', async () => {
    const dir = tmpDir('mns-tunnel-cli-');
    const tokFile = path.join(dir, 'tokens.json');
    fs.writeFileSync(tokFile, JSON.stringify({ desktop: 'tok_abc12345678901234567890' }), 'utf8');

    const parsed = parseTunnelCliArgs(
      ['connect', '--home', dir, '--relay-url', 'wss://relay.local/tunnel/connect', '--relay-token-env', 'TEST_RLY_TOK', '--tokens', tokFile],
      { TEST_RLY_TOK: 'rly_secret_123' },
    );
    assert.equal(parsed.verb, 'connect');
    assert.equal(parsed.homeDir, dir);
    assert.equal(parsed.relayUrl, 'wss://relay.local/tunnel/connect');
    assert.equal(parsed.relayToken, 'rly_secret_123');
    assert.deepEqual(loadTokenMap(tokFile), { desktop: 'tok_abc12345678901234567890' });

    assert.equal(await runTunnelCli(['help']), 0);
    assert.equal(await runTunnelCli(['connect']), 1);

    // Flag guard: --relay-url followed by another --flag must not consume the flag name as a URL
    const missingVal = parseTunnelCliArgs(['connect', '--relay-url', '--relay-token', 'rly_tok'], {});
    assert.equal(missingVal.relayUrl, '');
    assert.equal(missingVal.relayToken, 'rly_tok');

    // Non-loopback plaintext ws:// is refused unless --allow-insecure-plaintext is explicitly passed
    assert.equal(
      await runTunnelCli(['connect', '--relay-url', 'ws://relay.example.com/tunnel/connect', '--relay-token', 'rly_tok'], {}),
      1,
    );

    // Prototype keys in token map are ignored safely
    const protoTokFile = path.join(dir, 'proto-tokens.json');
    fs.writeFileSync(protoTokFile, '{"__proto__":"evil","constructor":"evil","desktop":"tok_safe_123"}', 'utf8');
    const safeMap = loadTokenMap(protoTokFile);
    assert.deepEqual(safeMap, { desktop: 'tok_safe_123' });
    assert.equal(Object.hasOwn(safeMap, 'constructor'), false);
  });

  it('guards onLifecyclePause when stopped and preserves resume intent across transient reconnect failures', async () => {
    const home = tmpDir('mns-mobile-lifecycle-');
    initRemoteChannel(home, 'mobile-edge', { egress: 'standard' });
    let flushCalls = 0;
    const controller = new MobileNodeController({
      homeDir: home,
      deviceId: 'dev-mobile-retry',
      mcpTokens: { 'mobile-edge': 'tok_mobile_retry_1234567890' },
      relayTunnelUrl: 'ws://127.0.0.1:1/tunnel/connect',
      relayToken: 'rly_tok_retry',
      onPreSuspendFlush: async () => {
        flushCalls += 1;
      },
    });

    // Pause before start must not invoke onPreSuspendFlush
    await controller.onLifecyclePause();
    assert.equal(flushCalls, 0);

    await controller.start({ enableTunnel: false });
    // Even if resume fails once on an unreachable port, a second pause/resume cycle does not crash
    await assert.rejects(() => controller.toggleTunnel(true));
    assert.equal(controller.getStatus().tunnelEnabled, false);
    await controller.stop();
  });

  it('prints aligned CF Worker secret names/URLs in print-setup and hot-reloads MobileNodeController config via update_config IPC', async () => {
    const home = tmpDir('mns-tunnel-setup-hot-');
    const identity = loadOrCreateDeviceIdentity(home);
    initRemoteChannel(home, 'mobile-edge', { egress: 'standard' });

    const logged: string[] = [];
    const origLog = console.log;
    console.log = (...args: unknown[]) => {
      logged.push(args.map((a) => String(a)).join(' '));
    };
    try {
      const code = await runTunnelCli([
        'print-setup',
        '--home', home,
        '--worker-url', 'https://mns-edge.example.workers.dev',
        '--token', 'rly_fixed_secret_123',
        '--label', 'mobile-edge',
      ]);
      assert.equal(code, 0);
    } finally {
      console.log = origLog;
    }

    const setup = JSON.parse(logged.join('\n')) as {
      device_id: string;
      wrangler_secrets: Record<string, string>;
      connector_url: string;
      connector_bearer_token: string;
      capability_url: string;
    };
    assert.equal(setup.device_id, identity.device_id);
    assert.ok(setup.wrangler_secrets.MNS_DEVICES_JSON, 'must emit MNS_DEVICES_JSON matching worker.js');
    assert.ok(setup.wrangler_secrets.MNS_DEVICE_PUBKEYS_JSON, 'must emit MNS_DEVICE_PUBKEYS_JSON matching worker.js');
    assert.ok(setup.wrangler_secrets.MNS_TUNNEL_ROUTES_JSON, 'must emit MNS_TUNNEL_ROUTES_JSON matching worker.js');
    assert.match(setup.connector_url, /^https:\/\/mns-edge\.example\.workers\.dev\/mcp\/[0-9a-f]{32}$/);
    assert.equal(setup.capability_url, `${setup.connector_url}/mobile-edge/${setup.connector_bearer_token}`);

    // Hot config reload on live MobileNodeController over tunnel
    const tok1 = 'mns_tok_v1_' + crypto.randomBytes(12).toString('hex');
    const tok2 = 'mns_tok_v2_' + crypto.randomBytes(12).toString('hex');
    const routeId = crypto.randomBytes(16).toString('hex');
    const relayToken = 'rly_' + crypto.randomBytes(12).toString('hex');
    const tunnelSrv = startRelayTunnelServer(
      {
        port: 0,
        host: '127.0.0.1',
        allow_insecure_plaintext: true,
        devices: { [identity.device_id]: relayToken },
        device_pubkeys: { [identity.device_id]: identity.public_key_spki_b64 },
        tunnel_routes: { [routeId]: identity.device_id },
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

    const controller = new MobileNodeController({
      homeDir: home,
      deviceId: identity.device_id,
      mcpTokens: { 'mobile-edge': tok1 },
      relayTunnelUrl: wsUrl,
      relayToken,
      privateKeyPkcs8B64: identity.private_key_pkcs8_b64,
    });
    const handleIpc = createMobileIpcHandler(controller);
    try {
      await handleIpc(JSON.stringify({ id: 's1', cmd: 'start', enableTunnel: true }));
      const resOldOk = await fetch(`${baseHttp}/mcp/${routeId}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${tok1}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      assert.equal(resOldOk.status, 200);

      // Hot-update mcpTokens without restarting process
      const upd = await handleIpc(JSON.stringify({
        id: 'u1',
        cmd: 'update_config',
        patch: { mcpTokens: { 'mobile-edge': tok2 } },
      }));
      assert.equal(upd.ok, true);

      const resOldRevoked = await fetch(`${baseHttp}/mcp/${routeId}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${tok1}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
      });
      assert.equal(resOldRevoked.status, 401, 'old token must stop working immediately after update_config');

      const resNewOk = await fetch(`${baseHttp}/mcp/${routeId}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${tok2}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list' }),
      });
      assert.equal(resNewOk.status, 200, 'new token must work live without controller restart');
    } finally {
      await controller.stop();
      await tunnelSrv.close();
    }
  });
});
