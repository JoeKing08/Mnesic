/**
 * Tier-2 Mobile Equal-Citizen Node Runtime & IPC Bridge
 * (docs/specs/relay-reverse-mcp-and-mobile-node.md).
 *
 * Host-agnostic lifecycle controller for Android (Foreground Service +
 * nodejs-mobile), iOS (foreground shell), and HarmonyOS thin shells:
 *  - Accepts an optional native/WASM `SqliteDriver` for Node 18 runtimes
 *    lacking built-in `node:sqlite`.
 *  - Reuses `createMcpHttpDispatcher` in-process (zero local port binding,
 *    single per-label auth/visibility/egress path).
 *  - Drives `RelayTunnelClient` through two-phase `SYNCING -> READY` resume
 *    and `preSuspendFlush` on OS background/pause callbacks.
 */

import { createMcpHttpDispatcher, type McpHttpDispatcher } from './mcp-http.js';
import { RelayTunnelClient } from './relay-tunnel.js';
import {
  getActiveSqliteDriverName,
  probeMobileRuntimeCompatibility,
  registerSqliteDriver,
  type MobileRuntimeProbeResult,
  type SqliteDriver,
} from '../profile/local-offline/sqlite-adapter.js';

export interface MobileNodeConfig {
  readonly homeDir: string;
  readonly deviceId: string;
  /** Optional per-label MCP Bearer tokens (label -> token). Required to enable the Reverse MCP Tunnel. */
  readonly mcpTokens?: Readonly<Record<string, string>>;
  /** Optional mns-relay tunnel WebSocket URL (e.g., wss://relay.example.com/tunnel/connect) */
  readonly relayTunnelUrl?: string;
  /** Per-device relay authentication token */
  readonly relayToken?: string;
  /** Optional Ed25519 PKCS8 base64 private key for relay challenge signing */
  readonly privateKeyPkcs8B64?: string;
  /** Optional custom synchronous SQLite driver (required on nodejs-mobile v18) */
  readonly sqliteDriver?: SqliteDriver;
  /** Optional mailbox delta pull/activation hook run during SYNCING before tunnel:ready */
  readonly onSyncBeforeReady?: () => Promise<void>;
  /** Optional flush hook run on OS pause/background before closing the tunnel socket */
  readonly onPreSuspendFlush?: () => Promise<void>;
  readonly log?: (msg: string) => void;
}

export interface MobileNodeStatus {
  readonly running: boolean;
  readonly homeDir: string;
  readonly deviceId: string;
  readonly tunnelEnabled: boolean;
  readonly tunnelState: 'OFFLINE' | 'SYNCING' | 'READY';
  readonly tunnelEpoch: number;
  readonly sqliteDriver: string;
  readonly runtimeReady: boolean;
  readonly notificationTitle: string;
}

export class MobileNodeController {
  private running = false;
  private dispatcher: McpHttpDispatcher | null = null;
  private tunnelClient: RelayTunnelClient | null = null;
  private tunnelEnabled = false;
  private tunnelEpoch = 0;
  private resumeTunnelAfterPause = false;
  private cachedProbe: MobileRuntimeProbeResult | null = null;

  constructor(private readonly config: MobileNodeConfig) {}

  probe(): MobileRuntimeProbeResult {
    if (this.config.sqliteDriver) {
      registerSqliteDriver(this.config.sqliteDriver);
    }
    this.cachedProbe = probeMobileRuntimeCompatibility();
    return this.cachedProbe;
  }

  private getProbeSnapshot(): MobileRuntimeProbeResult {
    const activeDriver = getActiveSqliteDriverName();
    if (!this.cachedProbe || this.cachedProbe.sqliteDriver !== activeDriver) {
      this.cachedProbe = probeMobileRuntimeCompatibility();
    }
    return this.cachedProbe;
  }

  async start(opts?: { enableTunnel?: boolean }): Promise<MobileNodeStatus> {
    if (this.config.sqliteDriver) {
      registerSqliteDriver(this.config.sqliteDriver);
    }
    const probe = this.probe();
    if (!probe.ready) {
      throw new Error(
        `mobile runtime probe failed (node=${probe.nodeVersion}, sqlite=${probe.sqliteDriver}, ` +
          `ed25519=${probe.cryptoEd25519}, x25519=${probe.cryptoX25519}, gcm=${probe.cryptoAes256Gcm})`,
      );
    }

    if (this.config.mcpTokens && Object.keys(this.config.mcpTokens).length > 0) {
      this.dispatcher = createMcpHttpDispatcher(this.config.homeDir, { ...this.config.mcpTokens });
    }
    this.running = true;

    if (opts?.enableTunnel) {
      await this.toggleTunnel(true);
    }
    return this.getStatus();
  }

  async toggleTunnel(enabled: boolean): Promise<MobileNodeStatus> {
    if (!this.running) {
      throw new Error('mobile node is not running — call start() first');
    }
    if (!enabled) {
      this.tunnelEnabled = false;
      this.resumeTunnelAfterPause = false;
      if (this.tunnelClient) {
        await this.tunnelClient.preSuspendFlush(this.config.onPreSuspendFlush);
        this.tunnelClient = null;
      }
      return this.getStatus();
    }

    if (!this.dispatcher) {
      throw new Error('cannot enable Reverse MCP Tunnel without mcpTokens configured');
    }
    if (!this.config.relayTunnelUrl || !this.config.relayToken) {
      throw new Error('cannot enable Reverse MCP Tunnel without relayTunnelUrl and relayToken');
    }

    if (this.tunnelClient) {
      this.tunnelClient.close();
      this.tunnelClient = null;
    }

    this.tunnelEpoch += 1;
    const client = new RelayTunnelClient({
      relayTunnelUrl: this.config.relayTunnelUrl,
      deviceId: this.config.deviceId,
      relayToken: this.config.relayToken,
      privateKeyPkcs8B64: this.config.privateKeyPkcs8B64,
      dispatcher: this.dispatcher,
      initialEpoch: this.tunnelEpoch,
      onSyncBeforeReady: this.config.onSyncBeforeReady,
      log: this.config.log,
    });
    this.tunnelClient = client;
    this.tunnelEnabled = true;
    try {
      await client.connect(this.tunnelEpoch);
    } catch (err) {
      this.tunnelEnabled = false;
      if (this.tunnelClient === client) {
        this.tunnelClient = null;
      }
      throw err;
    }
    return this.getStatus();
  }

  /**
   * Called by the mobile OS shell on background/pause callbacks.
   * Flushes pending stream/outbox state and closes the tunnel cleanly so the
   * relay does not wait 45 seconds for a dead socket timeout.
   */
  async onLifecyclePause(): Promise<MobileNodeStatus> {
    if (!this.running) return this.getStatus();
    if (this.tunnelEnabled) {
      this.resumeTunnelAfterPause = true;
    }
    if (this.tunnelClient) {
      await this.tunnelClient.preSuspendFlush(this.config.onPreSuspendFlush);
      this.tunnelClient = null;
    } else if (this.config.onPreSuspendFlush) {
      await this.config.onPreSuspendFlush();
    }
    return this.getStatus();
  }

  /**
   * Called by the mobile OS shell when returning to foreground or switching networks.
   * Re-enters the relay via `SYNCING -> READY` with a bumped `conn_epoch`.
   */
  async onLifecycleResume(): Promise<MobileNodeStatus> {
    if (!this.running) return this.getStatus();
    if (this.resumeTunnelAfterPause || this.tunnelEnabled) {
      try {
        const status = await this.toggleTunnel(true);
        this.resumeTunnelAfterPause = false;
        return status;
      } catch (err) {
        // Keep resume intent alive so a subsequent resume/network-ready callback retries.
        this.resumeTunnelAfterPause = true;
        throw err;
      }
    }
    return this.getStatus();
  }

  async stop(): Promise<MobileNodeStatus> {
    this.tunnelEnabled = false;
    this.resumeTunnelAfterPause = false;
    if (this.tunnelClient) {
      await this.tunnelClient.preSuspendFlush(this.config.onPreSuspendFlush);
      this.tunnelClient = null;
    } else if (this.config.onPreSuspendFlush) {
      await this.config.onPreSuspendFlush();
    }
    this.dispatcher = null;
    this.running = false;
    return this.getStatus();
  }

  getStatus(): MobileNodeStatus {
    const probe = this.getProbeSnapshot();
    const tunnelState = this.tunnelClient?.currentState ?? 'OFFLINE';
    const notificationTitle =
      this.running && tunnelState === 'READY'
        ? 'Mnesic Node Online — Tap to Stop'
        : this.running && tunnelState === 'SYNCING'
          ? 'Mnesic Node Syncing…'
          : this.running
            ? 'Mnesic Local Bank Active (Offline)'
            : 'Mnesic Node Stopped';

    return {
      running: this.running,
      homeDir: this.config.homeDir,
      deviceId: this.config.deviceId,
      tunnelEnabled: this.tunnelEnabled,
      tunnelState,
      tunnelEpoch: this.tunnelEpoch,
      sqliteDriver: probe.sqliteDriver,
      runtimeReady: probe.ready,
      notificationTitle,
    };
  }
}

export type MobileIpcCommand =
  | { readonly id: string; readonly cmd: 'probe' }
  | { readonly id: string; readonly cmd: 'start'; readonly enableTunnel?: boolean }
  | { readonly id: string; readonly cmd: 'stop' }
  | { readonly id: string; readonly cmd: 'toggle_tunnel'; readonly enabled: boolean }
  | { readonly id: string; readonly cmd: 'lifecycle_pause' }
  | { readonly id: string; readonly cmd: 'lifecycle_resume' }
  | { readonly id: string; readonly cmd: 'status' };

export interface MobileIpcResponse {
  readonly id: string;
  readonly ok: boolean;
  readonly result?: unknown;
  readonly error?: string;
}

/**
 * JSON-line IPC command handler for `nodejs-mobile` channel bridges
 * (Android Kotlin Foreground Service, iOS Swift shell, HarmonyOS ArkTS).
 */
export function createMobileIpcHandler(
  controller: MobileNodeController,
): (rawLine: string) => Promise<MobileIpcResponse> {
  return async (rawLine: string): Promise<MobileIpcResponse> => {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(rawLine) as Record<string, unknown>;
    } catch {
      return { id: '', ok: false, error: 'invalid JSON command' };
    }
    const id = typeof parsed.id === 'string' ? parsed.id : '';
    const cmd = typeof parsed.cmd === 'string' ? parsed.cmd : '';
    try {
      switch (cmd) {
        case 'probe':
          return { id, ok: true, result: controller.probe() };
        case 'start':
          return { id, ok: true, result: await controller.start({ enableTunnel: Boolean(parsed.enableTunnel) }) };
        case 'stop':
          return { id, ok: true, result: await controller.stop() };
        case 'toggle_tunnel':
          return { id, ok: true, result: await controller.toggleTunnel(Boolean(parsed.enabled)) };
        case 'lifecycle_pause':
          return { id, ok: true, result: await controller.onLifecyclePause() };
        case 'lifecycle_resume':
          return { id, ok: true, result: await controller.onLifecycleResume() };
        case 'status':
          return { id, ok: true, result: controller.getStatus() };
        default:
          return { id, ok: false, error: `unknown mobile IPC command: ${cmd}` };
      }
    } catch (err) {
      return {
        id,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  };
}
