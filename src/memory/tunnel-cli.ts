#!/usr/bin/env node
/**
 * mns tunnel — CLI wrapper for connecting a desktop, NAS, or headless server
 * node to `mns-relay` Reverse MCP Tunnel without `cloudflared` or public ports.
 *
 * Usage:
 *   mns tunnel connect \
 *     --home ~/.mns \
 *     --relay-url wss://relay.example.com/tunnel/connect \
 *     --relay-token-env MNS_RELAY_TOKEN \
 *     --tokens ~/.mns/remote-tokens.json
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createMcpHttpDispatcher } from './mcp-http.js';
import { RelayTunnelClient } from './relay-tunnel.js';
import { loadOrCreateDeviceIdentity } from '../profile/local-offline/crypto-keys.js';
import { pollRelayMailboxOnce } from './cluster-net.js';
import { Orchestrator } from '../profile/local-offline/orchestration.js';
import { LocalOfflineEngine } from '../profile/local-offline/txn-engine.js';
import { memoryAfterCycleFactory } from './after-cycle.js';
import { MemoryBank } from './bank.js';
import { memoryRegistry } from './schema.js';

export interface TunnelCliArgs {
  readonly verb: string;
  readonly homeDir: string;
  readonly relayUrl: string;
  readonly relayToken: string;
  readonly tokensPath: string;
  readonly deviceId?: string;
  readonly keepaliveMs: number;
  readonly allowInsecurePlaintext: boolean;
}

function getFlag(argv: readonly string[], name: string): string | undefined {
  const idx = argv.indexOf(`--${name}`);
  if (idx === -1 || idx + 1 >= argv.length) return undefined;
  const val = argv[idx + 1];
  if (!val || val.startsWith('--')) return undefined;
  return val;
}

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '127.0.0.1' || h === '::1';
}

export function parseTunnelCliArgs(argv: readonly string[], env: NodeJS.ProcessEnv = process.env): TunnelCliArgs {
  const verb = argv[0] ?? 'help';
  const homeDir = getFlag(argv, 'home') ?? env.MNESIC_HOME ?? path.join(os.homedir(), '.mns');
  const relayUrl =
    getFlag(argv, 'relay-url') ??
    getFlag(argv, 'worker-url') ??
    getFlag(argv, 'url') ??
    env.MNS_RELAY_TUNNEL_URL ??
    '';
  const relayTokenEnv = getFlag(argv, 'relay-token-env');
  const relayToken =
    getFlag(argv, 'relay-token') ??
    getFlag(argv, 'token') ??
    (relayTokenEnv ? env[relayTokenEnv] : undefined) ??
    env.MNS_RELAY_TOKEN ??
    '';
  const tokensPath = getFlag(argv, 'tokens') ?? path.join(homeDir, 'remote-tokens.json');
  const deviceId = getFlag(argv, 'device-id');
  const rawKeepalive = getFlag(argv, 'keepalive-ms');
  const parsedKeepalive = rawKeepalive !== undefined ? Number(rawKeepalive) : 25_000;
  const keepaliveMs = Number.isSafeInteger(parsedKeepalive) && parsedKeepalive >= 0 && parsedKeepalive <= 300_000
    ? parsedKeepalive
    : 25_000;
  const allowInsecurePlaintext = argv.includes('--allow-insecure-plaintext');
  return { verb, homeDir, relayUrl, relayToken, tokensPath, deviceId, keepaliveMs, allowInsecurePlaintext };
}

const FORBIDDEN_TOKEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function loadTokenMap(tokensPath: string): Record<string, string> {
  const raw = JSON.parse(fs.readFileSync(tokensPath, 'utf8')) as unknown;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`tokens file ${tokensPath} must be a JSON object mapping label -> bearer token`);
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (FORBIDDEN_TOKEN_KEYS.has(k)) continue;
    if (typeof v === 'string' && v.length > 0) out[k] = v;
  }
  if (Object.keys(out).length === 0) {
    throw new Error(`tokens file ${tokensPath} contains no valid label -> token entries`);
  }
  return out;
}

async function syncRelayMailboxBeforeReady(homeDir: string, deviceId: string, log: (m: string) => void): Promise<void> {
  try {
    const landed = await pollRelayMailboxOnce(homeDir, deviceId, log);
    const hasFed = fs.existsSync(path.join(homeDir, 'federation.json'));
    if (landed > 0 || hasFed) {
      if (hasFed) {
        new Orchestrator(homeDir).runCycle();
      }
      const after = memoryAfterCycleFactory(homeDir, (h) => {
        const engine = new LocalOfflineEngine({ homeDir: h, registry: memoryRegistry() });
        return { engine, bank: new MemoryBank(engine) };
      });
      after();
      if (landed > 0) {
        log(`pre-ready sync pulled & activated ${landed} mailbox item(s)`);
      }
    }
  } catch (err) {
    log(`pre-ready mailbox sync skipped (will retry in cluster loop): ${err instanceof Error ? err.message : String(err)}`);
  }
}

export async function runTunnelCli(argv: readonly string[], env: NodeJS.ProcessEnv = process.env): Promise<number> {
  const args = parseTunnelCliArgs(argv, env);
  if (args.verb === 'help' || args.verb === '--help' || args.verb === '-h') {
    console.log(
      'mns tunnel connect --home <dir> --relay-url <wss://.../tunnel/connect> ' +
        '[--relay-token <tok> | --relay-token-env <VAR>] [--tokens <path>] [--device-id <id>] [--allow-insecure-plaintext]\n' +
      'mns tunnel print-setup --home <dir> [--relay-url <https://...workers.dev>] [--label <name>]',
    );
    return 0;
  }
  if (args.verb === 'print-setup') {
    const identity = loadOrCreateDeviceIdentity(args.homeDir);
    const deviceId = args.deviceId ?? identity.device_id;
    const relayToken = args.relayToken || crypto.randomBytes(24).toString('hex');
    const routeId = crypto.randomBytes(16).toString('hex');
    const label = getFlag(argv, 'label') ?? 'default';
    let mcpToken = '';
    try {
      const existing = loadTokenMap(args.tokensPath);
      mcpToken = existing[label] ?? Object.values(existing)[0] ?? '';
    } catch { /* tokens file not created yet */ }
    if (!mcpToken) mcpToken = crypto.randomBytes(24).toString('hex');
    const baseHttp = (args.relayUrl || 'https://<your-worker>.workers.dev')
      .replace(/^wss:\/\//i, 'https://')
      .replace(/^ws:\/\//i, 'http://')
      .replace(/\/tunnel\/connect\/?$/i, '')
      .replace(/\/+$/, '');
    const wsUrl = baseHttp.replace(/^https:\/\//i, 'wss://').replace(/^http:\/\//i, 'ws://') + '/tunnel/connect';
    console.log(JSON.stringify({
      device_id: deviceId,
      wrangler_secrets: {
        MNS_DEVICES_JSON: JSON.stringify({ [deviceId]: relayToken }),
        MNS_DEVICE_PUBKEYS_JSON: JSON.stringify({ [deviceId]: identity.public_key_spki_b64 }),
        MNS_TUNNEL_ROUTES_JSON: JSON.stringify({ [routeId]: deviceId }),
      },
      connector_url: `${baseHttp}/mcp/${routeId}`,
      connector_bearer_token: mcpToken,
      capability_url: `${baseHttp}/mcp/${routeId}/${label}/${mcpToken}`,
      remote_tokens_json_entry: { [label]: mcpToken },
      relay_client_json: { url: baseHttp, token: relayToken },
      connect_command: `mns tunnel connect --home "${args.homeDir}" --relay-url "${wsUrl}" --relay-token "${relayToken}" --tokens "${args.tokensPath}"`,
    }, null, 2));
    return 0;
  }
  if (args.verb !== 'connect') {
    console.error(`mns tunnel: unknown subcommand '${args.verb}' (expected 'connect' or 'print-setup')`);
    return 1;
  }
  if (!args.relayUrl) {
    console.error('mns tunnel connect: --relay-url (or MNS_RELAY_TUNNEL_URL) is required');
    return 1;
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(args.relayUrl);
  } catch {
    console.error(`mns tunnel connect: invalid --relay-url '${args.relayUrl}'`);
    return 1;
  }
  if (parsedUrl.protocol !== 'wss:' && parsedUrl.protocol !== 'ws:') {
    console.error(`mns tunnel connect: --relay-url must use wss:// or ws:// (got ${parsedUrl.protocol})`);
    return 1;
  }
  if (parsedUrl.protocol === 'ws:' && !isLoopbackHost(parsedUrl.hostname) && !args.allowInsecurePlaintext) {
    console.error('mns tunnel connect: plaintext ws:// to a non-loopback host requires --allow-insecure-plaintext');
    return 1;
  }
  if (!args.relayToken) {
    console.error('mns tunnel connect: --relay-token / --relay-token-env (or MNS_RELAY_TOKEN) is required');
    return 1;
  }

  const identity = loadOrCreateDeviceIdentity(args.homeDir);
  const deviceId = args.deviceId ?? identity.device_id;
  const tokens = loadTokenMap(args.tokensPath);
  const dispatcher = createMcpHttpDispatcher(args.homeDir, tokens);

  let stopping = false;
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  let backoffMs = 1000;

  const scheduleReconnect = (fastEpochStale = false): void => {
    if (stopping || reconnectTimer !== null) return;
    const delay = fastEpochStale ? 50 : backoffMs;
    if (!fastEpochStale) {
      backoffMs = Math.min(30_000, backoffMs * 2);
    }
    console.error(`[mns-tunnel] disconnected; reconnecting in ${delay}ms (epoch ${client.currentEpoch + 1})`);
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (stopping) return;
      client.connect(client.currentEpoch + 1)
        .then(() => {
          backoffMs = 1000;
          console.error(`[mns-tunnel] reconnected READY (epoch=${client.currentEpoch})`);
        })
        .catch((err) => {
          const msg = err instanceof Error ? err.message : String(err);
          console.error(`[mns-tunnel] reconnect failed: ${msg}`);
          scheduleReconnect(msg.includes('epoch_stale'));
        });
    }, delay);
  };

  const client = new RelayTunnelClient({
    relayTunnelUrl: args.relayUrl,
    deviceId,
    relayToken: args.relayToken,
    privateKeyPkcs8B64: identity.private_key_pkcs8_b64,
    dispatcher,
    keepaliveIntervalMs: args.keepaliveMs,
    onSyncBeforeReady: () => syncRelayMailboxBeforeReady(args.homeDir, deviceId, (m) => console.error(`[mns-tunnel] ${m}`)),
    onDisconnect: () => {
      scheduleReconnect();
    },
    log: (m) => console.error(`[mns-tunnel] ${m}`),
  });

  try {
    await client.connect();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes('epoch_stale')) {
      console.error(`[mns-tunnel] initial epoch stale; retrying takeover at epoch ${client.currentEpoch + 1}`);
      await client.connect(client.currentEpoch + 1);
    } else {
      throw err;
    }
  }
  console.log(`mns tunnel: READY (device=${deviceId}, relay=${args.relayUrl}, labels=${dispatcher.labels.join(',')})`);

  await new Promise<void>((resolve) => {
    const shutdown = (): void => {
      stopping = true;
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      void client.preSuspendFlush().finally(() => resolve());
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
  return 0;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  runTunnelCli(process.argv.slice(2))
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error(`mns tunnel: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    });
}
