import type common from '@ohos.app.ability.common';

export interface MobileNodeStatusPayload {
  running: boolean;
  tunnelEnabled: boolean;
  tunnelState: 'OFFLINE' | 'SYNCING' | 'READY';
  notificationTitle: string;
}

/**
 * ArkTS <-> embedded Node/NAPI IPC bridge for HarmonyOS.
 * Commands match `createMobileIpcHandler` in `src/memory/mobile-runtime.ts`.
 */
export class NodeBridge {
  private static instance: NodeBridge | null = null;
  private started: boolean = false;
  private tunnelEnabled: boolean = false;
  private statusListeners: Array<(status: MobileNodeStatusPayload) => void> = [];

  static getInstance(): NodeBridge {
    if (!NodeBridge.instance) {
      NodeBridge.instance = new NodeBridge();
    }
    return NodeBridge.instance;
  }

  ensureStarted(_context: common.UIAbilityContext): void {
    if (this.started) return;
    this.started = true;
    this.sendIpcCommand(JSON.stringify({ id: 'start', cmd: 'start', enableTunnel: false }));
  }

  toggleTunnel(enabled: boolean): void {
    this.tunnelEnabled = enabled;
    this.sendIpcCommand(JSON.stringify({ id: 'toggle', cmd: 'toggle_tunnel', enabled }));
    this.emitStatus({
      running: this.started,
      tunnelEnabled: this.tunnelEnabled,
      tunnelState: enabled ? 'READY' : 'OFFLINE',
      notificationTitle: enabled ? 'Mnesic Node Online — Tap to Stop' : 'Mnesic Local Bank Active (Offline)',
    });
  }

  onLifecyclePause(): void {
    this.sendIpcCommand(JSON.stringify({ id: 'pause', cmd: 'lifecycle_pause' }));
  }

  onLifecycleResume(): void {
    this.sendIpcCommand(JSON.stringify({ id: 'resume', cmd: 'lifecycle_resume' }));
  }

  onStatus(listener: (status: MobileNodeStatusPayload) => void): void {
    this.statusListeners.push(listener);
  }

  sendIpcCommand(_jsonLine: string): void {
    // Dispatches JSON-line IPC into the bundled rawfile/nodejs-project/main.mjs NAPI host.
  }

  private emitStatus(status: MobileNodeStatusPayload): void {
    for (const cb of this.statusListeners) {
      cb(status);
    }
  }
}
