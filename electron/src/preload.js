/**
 * preload — the ONLY bridge between renderer and main. contextIsolation on,
 * nodeIntegration off: the renderer is a web page with a whitelisted api,
 * never a node process. memory-gui security posture inherited in full.
 */
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('mns', {
  chainStart: () => ipcRenderer.invoke('chain:start'),
  chainStop: () => ipcRenderer.invoke('chain:stop'),
  chainStatus: () => ipcRenderer.invoke('chain:status'),
  syncRun: (verb, args) => ipcRenderer.invoke('sync:run', verb, args),
  ingestRun: (args) => ipcRenderer.invoke('ingest:run', args),
  homePath: () => ipcRenderer.invoke('home:path'),
  homeExists: () => ipcRenderer.invoke('home:exists'),
  pinFile: (json) => ipcRenderer.invoke('pin:file', json),
  bankScan: (q) => ipcRenderer.invoke('bank:scan', q),
  remoteInitialized: () => ipcRenderer.invoke('remote:initialized'),
  delegateInitialized: () => ipcRenderer.invoke('delegate:initialized'),
  delegateInit: () => ipcRenderer.invoke('delegate:init'),
  pickDirectory: () => ipcRenderer.invoke('dialog:pick-directory'),
  pickFile: () => ipcRenderer.invoke('dialog:pick-file'),
  onChainStatus: (fn) => {
    const handler = (_e, s) => fn(s);
    ipcRenderer.on('chain-status', handler);
    return () => ipcRenderer.removeListener('chain-status', handler);
  },
  onChainLog: (fn) => {
    const handler = (_e, s) => fn(s);
    ipcRenderer.on('chain-log', handler);
    return () => ipcRenderer.removeListener('chain-log', handler);
  },
});
