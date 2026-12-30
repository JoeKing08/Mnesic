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
  /** Optional client-side keepalive ping interval in ms (defaults to 25000ms for hibernated CF Workers DO) */
  readonly keepaliveIntervalMs?: number;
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
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectAttempt = 0;
  private suspending = false;
  private config: MobileNodeConfig;

  constructor(initialConfig: MobileNodeConfig) {
    this.config = { ...initialConfig };
  }

  /**
   * Hot-updates runtime configuration (e.g. after `save_config` on mobile) without
   * requiring a native process restart. Refreshes the in-process MCP HTTP dispatcher
   * when `mcpTokens` changes.
   */
  updateConfig(
    patch: Partial<
      Pick<
        MobileNodeConfig,
        'deviceId' | 'mcpTokens' | 'relayTunnelUrl' | 'relayToken' | 'privateKeyPkcs8B64' | 'keepaliveIntervalMs'
      >
    >,
  ): MobileNodeStatus {
    const prev = this.config;
    this.config = {
      ...this.config,
      ...(typeof patch.deviceId === 'string' && patch.deviceId.trim() ? { deviceId: patch.deviceId.trim() } : {}),
      ...(patch.mcpTokens && typeof patch.mcpTokens === 'object' ? { mcpTokens: { ...patch.mcpTokens } } : {}),
      ...(typeof patch.relayTunnelUrl === 'string' ? { relayTunnelUrl: patch.relayTunnelUrl.trim() } : {}),
      ...(typeof patch.relayToken === 'string' ? { relayToken: patch.relayToken } : {}),
      ...(typeof patch.privateKeyPkcs8B64 === 'string' && patch.privateKeyPkcs8B64.trim()
        ? { privateKeyPkcs8B64: patch.privateKeyPkcs8B64.trim() }
        : {}),
      ...(typeof patch.keepaliveIntervalMs === 'number' && Number.isFinite(patch.keepaliveIntervalMs)
        ? { keepaliveIntervalMs: patch.keepaliveIntervalMs }
        : {}),
    };
    if (this.running) {
      if (this.config.mcpTokens && Object.keys(this.config.mcpTokens).length > 0) {
        this.dispatcher = createMcpHttpDispatcher(this.config.homeDir, { ...this.config.mcpTokens });
      } else {
        this.dispatcher = null;
      }
      const tunnelConnChanged =
        prev.deviceId !== this.config.deviceId ||
        prev.relayTunnelUrl !== this.config.relayTunnelUrl ||
        prev.relayToken !== this.config.relayToken ||
        prev.privateKeyPkcs8B64 !== this.config.privateKeyPkcs8B64 ||
        prev.keepaliveIntervalMs !== this.config.keepaliveIntervalMs;
      if (tunnelConnChanged && this.tunnelEnabled && !this.suspending && this.dispatcher && this.config.relayTunnelUrl && this.config.relayToken) {
        void this.toggleTunnel(true).catch((err) => {
          const msg = err instanceof Error ? err.message : String(err);
          if (this.running && !this.suspending) {
            this.tunnelEnabled = true;
            this.scheduleTunnelReconnect(msg);
          }
        });
      }
    }
    return this.getStatus();
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private scheduleTunnelReconnect(reason: string): void {
    if (!this.running || !this.tunnelEnabled || this.suspending) return;
    if (this.reconnectTimer) return;
    const isEpochStale = reason.includes('epoch_stale');
    const delayMs = isEpochStale
      ? 50
      : Math.min(30_000, 1_000 * Math.pow(2, Math.min(this.reconnectAttempt, 5)));
    if (!isEpochStale) this.reconnectAttempt += 1;
    this.config.log?.(`mobile tunnel disconnected (${reason}); reconnecting in ${delayMs}ms`);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (!this.running || !this.tunnelEnabled || this.suspending) return;
      void this.toggleTunnel(true).then(() => {
        this.reconnectAttempt = 0;
      }).catch((err) => {
        const msg = err instanceof Error ? err.message : String(err);
        // Keep tunnelEnabled true so reconnect continues until stopped or paused.
        if (this.running && !this.suspending) {
          this.tunnelEnabled = true;
          this.scheduleTunnelReconnect(msg);
        }
      });
    }, delayMs);
    this.reconnectTimer.unref?.();
  }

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
      this.clearReconnectTimer();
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

    this.clearReconnectTimer();
    if (this.tunnelClient) {
      this.tunnelClient.close();
      this.tunnelClient = null;
    }

    const liveDispatcher: McpHttpDispatcher = {
      get labels() {
        return selfDispatcher()?.labels ?? [];
      },
      dispatch: (req) => {
        const current = selfDispatcher();
        if (!current) {
          return Promise.resolve({
            status: 503,
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ error: 'dispatcher_unavailable' }),
          });
        }
        return current.dispatch(req);
      },
    };
    const selfDispatcher = (): McpHttpDispatcher | null => this.dispatcher;

    this.tunnelEpoch += 1;
    const client = new RelayTunnelClient({
      relayTunnelUrl: this.config.relayTunnelUrl,
      deviceId: this.config.deviceId,
      relayToken: this.config.relayToken,
      privateKeyPkcs8B64: this.config.privateKeyPkcs8B64,
      dispatcher: liveDispatcher,
      initialEpoch: this.tunnelEpoch,
      keepaliveIntervalMs: this.config.keepaliveIntervalMs ?? 25_000,
      onSyncBeforeReady: this.config.onSyncBeforeReady,
      onDisconnect: () => {
        if (this.tunnelClient === client) {
          this.tunnelClient = null;
          this.tunnelEpoch = Math.max(this.tunnelEpoch, client.currentEpoch);
          this.scheduleTunnelReconnect('socket_closed');
        }
      },
      log: this.config.log,
    });
    this.tunnelClient = client;
    this.tunnelEnabled = true;
    try {
      try {
        await client.connect(this.tunnelEpoch);
      } catch (firstErr) {
        const msg = firstErr instanceof Error ? firstErr.message : String(firstErr);
        if (msg.includes('epoch_stale') && client.currentEpoch >= this.tunnelEpoch) {
          this.tunnelEpoch = client.currentEpoch + 1;
          await client.connect(this.tunnelEpoch);
        } else {
          throw firstErr;
        }
      }
      this.reconnectAttempt = 0;
    } catch (err) {
      this.tunnelEpoch = Math.max(this.tunnelEpoch, client.currentEpoch);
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
    this.suspending = true;
    this.clearReconnectTimer();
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
    this.suspending = false;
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
    this.suspending = true;
    this.clearReconnectTimer();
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
  | { readonly id: string; readonly cmd: 'update_config'; readonly config: Record<string, unknown> }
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
        case 'update_config': {
          const rawCfg = parsed.config ?? parsed.patch;
          const cfg = rawCfg && typeof rawCfg === 'object' && !Array.isArray(rawCfg)
            ? (rawCfg as Record<string, unknown>)
            : {};
          return {
            id,
            ok: true,
            result: controller.updateConfig({
              ...(typeof cfg.deviceId === 'string' ? { deviceId: cfg.deviceId } : {}),
              ...(cfg.mcpTokens && typeof cfg.mcpTokens === 'object' && !Array.isArray(cfg.mcpTokens)
                ? { mcpTokens: cfg.mcpTokens as Record<string, string> }
                : {}),
              ...(typeof cfg.relayTunnelUrl === 'string' ? { relayTunnelUrl: cfg.relayTunnelUrl } : {}),
              ...(typeof cfg.relayToken === 'string' ? { relayToken: cfg.relayToken } : {}),
              ...(typeof cfg.privateKeyPkcs8B64 === 'string' ? { privateKeyPkcs8B64: cfg.privateKeyPkcs8B64 } : {}),
              ...(typeof cfg.keepaliveIntervalMs === 'number' ? { keepaliveIntervalMs: cfg.keepaliveIntervalMs } : {}),
            }),
          };
        }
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
