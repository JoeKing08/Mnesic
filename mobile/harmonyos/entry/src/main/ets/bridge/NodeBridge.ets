import type common from '@ohos.app.ability.common';

export interface MobileNodeStatusPayload {
  running: boolean;
  tunnelEnabled: boolean;
  tunnelState: 'OFFLINE' | 'SYNCING' | 'READY';
  notificationTitle: string;
}

interface NativeNodeNapiBridge {
  startNode?: (homeDir: string, onResponse: (line: string) => void) => void;
  sendIpc?: (jsonLine: string) => void;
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

  private getNativeBridge(): NativeNodeNapiBridge | undefined {
    return (globalThis as Record<string, Object | undefined>)['__mnesicNodeNapi'] as NativeNodeNapiBridge | undefined;
  }

  ensureStarted(context: common.UIAbilityContext): void {
    if (this.started) return;
    this.started = true;
    const homeDir = `${context.filesDir}/mnesic-home`;
    this.getNativeBridge()?.startNode?.(homeDir, (line: string) => {
      this.handleIpcResponse(line);
    });
    this.sendIpcCommand(JSON.stringify({ id: 'start', cmd: 'start', enableTunnel: false }));
  }

  toggleTunnel(enabled: boolean): void {
    this.tunnelEnabled = enabled;
    this.sendIpcCommand(JSON.stringify({ id: 'toggle', cmd: 'toggle_tunnel', enabled }));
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

  sendIpcCommand(jsonLine: string): void {
    this.getNativeBridge()?.sendIpc?.(jsonLine);
  }

  private handleIpcResponse(raw: string): void {
    try {
      const parsed = JSON.parse(raw) as Record<string, Object | undefined>;
      const status = (parsed['result'] ?? parsed['status']) as MobileNodeStatusPayload | undefined;
      if (status && typeof status === 'object' && typeof status.running === 'boolean') {
        this.tunnelEnabled = Boolean(status.tunnelEnabled);
        this.emitStatus(status);
      }
    } catch {
      // ignore malformed IPC line
    }
  }

  private emitStatus(status: MobileNodeStatusPayload): void {
    for (const cb of this.statusListeners) {
      cb(status);
    }
  }
}
