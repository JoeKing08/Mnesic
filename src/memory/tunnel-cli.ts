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

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createMcpHttpDispatcher } from './mcp-http.js';
import { RelayTunnelClient } from './relay-tunnel.js';
import { loadOrCreateDeviceIdentity } from '../profile/local-offline/crypto-keys.js';

export interface TunnelCliArgs {
  readonly verb: string;
  readonly homeDir: string;
  readonly relayUrl: string;
  readonly relayToken: string;
  readonly tokensPath: string;
  readonly deviceId?: string;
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
  const relayUrl = getFlag(argv, 'relay-url') ?? env.MNS_RELAY_TUNNEL_URL ?? '';
  const relayTokenEnv = getFlag(argv, 'relay-token-env');
  const relayToken =
    getFlag(argv, 'relay-token') ??
    (relayTokenEnv ? env[relayTokenEnv] : undefined) ??
    env.MNS_RELAY_TOKEN ??
    '';
  const tokensPath = getFlag(argv, 'tokens') ?? path.join(homeDir, 'remote-tokens.json');
  const deviceId = getFlag(argv, 'device-id');
  const allowInsecurePlaintext = argv.includes('--allow-insecure-plaintext');
  return { verb, homeDir, relayUrl, relayToken, tokensPath, deviceId, allowInsecurePlaintext };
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

export async function runTunnelCli(argv: readonly string[], env: NodeJS.ProcessEnv = process.env): Promise<number> {
  const args = parseTunnelCliArgs(argv, env);
  if (args.verb === 'help' || args.verb === '--help' || args.verb === '-h') {
    console.log(
      'mns tunnel connect --home <dir> --relay-url <wss://.../tunnel/connect> ' +
        '[--relay-token <tok> | --relay-token-env <VAR>] [--tokens <path>] [--device-id <id>] [--allow-insecure-plaintext]',
    );
    return 0;
  }
  if (args.verb !== 'connect') {
    console.error(`mns tunnel: unknown subcommand '${args.verb}' (expected 'connect')`);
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

  const scheduleReconnect = (): void => {
    if (stopping || reconnectTimer !== null) return;
    const delay = backoffMs;
    backoffMs = Math.min(30_000, backoffMs * 2);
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
          console.error(`[mns-tunnel] reconnect failed: ${err instanceof Error ? err.message : String(err)}`);
          scheduleReconnect();
        });
    }, delay);
  };

  const client = new RelayTunnelClient({
    relayTunnelUrl: args.relayUrl,
    deviceId,
    relayToken: args.relayToken,
    privateKeyPkcs8B64: identity.private_key_pkcs8_b64,
    dispatcher,
    onDisconnect: () => {
      scheduleReconnect();
    },
    log: (m) => console.error(`[mns-tunnel] ${m}`),
  });

  await client.connect();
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
