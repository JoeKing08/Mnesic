/**
 * mns-console main process — Electron shell orchestration layer.
 *
 * Design rulings (v0.1, xiaoc adversarial review pending — see relay):
 *  - GUI never re-implements logic: every operation spawns the existing CLI
 *    (mns sync / mns mcp). The GUI is an orchestration layer, never a
 *    second implementation — same-effect-path family defense.
 *  - single-instance lock: a second instance activates the first window —
 *    two instances writing the same bank is a corruption surface.
 *  - close-to-tray, never quit: a memory bank is resident-service software;
 *    real quit lives in the tray menu.
 *  - Electron does not change mns kernel by one line — pure packaging layer.
 */
const { app, BrowserWindow, Tray, Menu, ipcMain, dialog } = require('electron');
const { spawn, execFile } = require('node:child_process');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');

// dev mode: resolve against the repo checkout. packaged mode: resolve against the
// bundled resources — the msi ships dist/scripts/node-runtime inside itself because
// end users have neither a repo clone nor a node install (zero-prerequisite doctrine)
const packaged = app.isPackaged;
const REPO_ROOT = packaged ? path.join(process.resourcesPath, 'mns-runtime') : path.resolve(__dirname, '..', '..');
const DIST = path.join(REPO_ROOT, 'dist', 'src', 'memory');
const NODE = process.execPath.includes('electron') ? 'node' : process.execPath; // electron binary is not node — resolve real node at runtime

function resolveNode() {
  if (process.env.MNS_NODE) return process.env.MNS_NODE;
  if (app.isPackaged) {
    const bundled = path.join(process.resourcesPath, 'mns-runtime', 'node-runtime', 'node.exe');
    if (fs.existsSync(bundled)) return bundled;
  }
  return 'node';
}

function homeDir() {
  return process.env.MNS_MEMORY_HOME || process.env.MNS_HOME || path.join(os.homedir(), '.mns');
}

const cli = {
  mcpServer() { return path.join(DIST, 'mcp-server.js'); },
  memorySync() { return path.join(DIST, 'memory-sync.js'); },
  mnsIngest() { return path.join(DIST, 'mns-ingest.js'); },
  delegateInit() { return path.join(DIST, 'delegate-init.js'); },
};

let mainWindow = null;
let tray = null;
let quitting = false;

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });

  app.whenReady().then(() => {
    createWindow();
    createTray();
  });

  app.on('before-quit', () => {
    quitting = true;
    stopChain();
  });
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1100,
    height: 760,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });
  mainWindow.loadFile(path.join(__dirname, 'ui', 'index.html'));
  mainWindow.on('close', (e) => {
    if (!quitting) {
      e.preventDefault();
      mainWindow.hide();
    }
  });
  mainWindow.on('closed', () => { mainWindow = null; });
}

function updateTrayMenu() {
  if (!tray) return;
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: '打开控制台', click: () => { if (mainWindow) mainWindow.show(); } },
    { label: chainRunning() ? '停止记忆服务' : '启动记忆服务', click: () => (chainRunning() ? stopChain() : startChain()) },
    { type: 'separator' },
    { label: '退出', click: () => { quitting = true; app.quit(); } },
  ]));
}

function createTray() {
  // tray icon — placeholder asset path; real icon ships with the installer
  const iconPath = path.join(__dirname, 'ui', 'tray.png');
  if (!fs.existsSync(iconPath)) return; // tray optional until assets land
  tray = new Tray(iconPath);
  tray.setToolTip('mns-console');
  updateTrayMenu();
  tray.on('click', () => { if (mainWindow) mainWindow.show(); });
}

// ── service management (xiaoc-corrected shape) ──────────────────────────────
// the managed object is NOT a stdio mns mcp child — stdio is a per-client spawn
// model and no host could ever reach a child whose pipes electron holds. The real
// channel is the mns mcp-http + tunnel chain. The console orchestrates the CLI —
// `mns chain` — never a bare script (bite-9: GUI编排CLI而非脚本, the orchestration
// discipline written in this file's own header).
const MNS_CLI = path.join(REPO_ROOT, 'dist', 'src', 'memory', 'mns-cli.js');
const chainState = {
  child: null,
  restarts: [],
  intentionalStop: false,
  lastError: null,
};
const RESTART_WINDOW_MS = 5 * 60 * 1000;
const RESTART_CAP = 4;

function chainRunning() { return chainState.child !== null; }

function broadcastChain() {
  updateTrayMenu();
  if (!mainWindow) return;
  mainWindow.webContents.send('chain-status', chainStatusPayload());
}

function chainStatusPayload() {
  return {
    running: chainRunning(),
    restarts: chainState.restarts.length,
    restartCap: RESTART_CAP,
    lastError: chainState.lastError,
    crashLoop: chainState.restarts.length >= RESTART_CAP,
    capabilityUrl: readCapabilityUrl(),
    urlDrift: readUrlDrift(),
  };
}

// bite-G: quick-tunnel URLs re-randomize at every chain start — every pasted host
// wiring silently dies when that happens, and zero-commandline users cannot bridge
// the symptom ('memory bank is dead') to the cause ('the URL changed'). the drift
// evidence is mechanically derivable from the history ledger — surface it loudly.
function readUrlDrift() {
  try {
    const lines = fs.readFileSync(path.join(homeDir(), 'capability-url-history.jsonl'), 'utf8').trim().split('\n').filter(Boolean);
    if (lines.length < 2) return null;
    const entries = lines.map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
    if (entries.length < 2) return null;
    const latest = entries[entries.length - 1];
    const prev = entries[entries.length - 2];
    if (latest.url === prev.url) return null;
    return { previous: prev.url, since: latest.at };
  } catch {
    return null;
  }
}

function readCapabilityUrl() {
  try {
    // label default v1 — multi-label management is v2 scope
    const raw = fs.readFileSync(path.join(homeDir(), 'capability-url-default.txt'), 'utf8').trim();
    return raw || null;
  } catch {
    return null;
  }
}

function startChain(manual = true) {
  if (chainState.child) return { ok: false, error: 'already running' };
  const now = Date.now();
  chainState.restarts = chainState.restarts.filter((t) => now - t < RESTART_WINDOW_MS);
  if (manual) {
    chainState.restarts = [];
  } else if (chainState.restarts.length >= RESTART_CAP) {
    return { ok: false, error: 'crash-loop cap reached — service kept DOWN loudly; inspect the error before retrying (retry resets the counter)' };
  }
  if (!fs.existsSync(MNS_CLI)) return { ok: false, error: `missing ${MNS_CLI}` };
  chainState.intentionalStop = false;
  // detached:false + the child is killed with the parent — zombie-hosted daemons are a
  // double corruption surface (lock held, no supervisor). windows: tree-kill on stop.
  const child = spawn(resolveNode(), [MNS_CLI, 'chain', '--home', homeDir(), '--label', 'default'], {
    stdio: ['ignore', 'pipe', 'pipe'],
    detached: false,
    env: { ...process.env },
  });
  chainState.child = child;
  chainState.lastError = null;
  child.stderr.on('data', (d) => {
    const line = String(d).trim();
    if (line && mainWindow) mainWindow.webContents.send('chain-log', line.slice(0, 500));
  });
  child.stdout.on('data', () => { /* banner output — capability url rides the 0600 file instead */ broadcastChain(); });
  // spawn-level failure (ENOENT when node is missing, EPERM, etc.) never fires 'exit' —
  // without this handler the start button dies silently, which is the exact despair the
  // console exists to eliminate (GUI honesty contract: every failure reaches the surface)
  child.on('error', (err) => {
    if (chainState.child !== child) return;
    chainState.child = null;
    chainState.lastError = 'spawn failed: ' + err.message + ' — check node runtime availability (MNS_NODE env or bundled runtime)';
    broadcastChain();
  });
  child.on('exit', (code) => {
    if (chainState.child !== child) return;
    chainState.child = null;
    chainState.lastError = `chain exited code ${code}`;
    broadcastChain();
    if (!chainState.intentionalStop) {
      const now = Date.now();
      chainState.restarts = chainState.restarts.filter((t) => now - t < RESTART_WINDOW_MS);
      if (chainState.restarts.length < RESTART_CAP) {
        chainState.restarts.push(now);
        // backoff: 2s * count — never a tight respawn loop
        setTimeout(() => {
          if (!chainState.intentionalStop && !chainState.child) startChain(false);
        }, 2000 * chainState.restarts.length);
      } else {
        // crash-loop loud surface: the service stays DOWN and the overview page says WHY —
        // a forever-"starting" spinner would be the GUI lying from day one
        chainState.lastError = `crash-loop: ${RESTART_CAP} restarts within ${RESTART_WINDOW_MS / 60000}min — halted loudly, manual retry required`;
        broadcastChain();
      }
    }
  });
  broadcastChain();
  return { ok: true };
}

function stopChain() {
  if (!chainState.child) return { ok: false, error: 'not running' };
  chainState.intentionalStop = true;
  chainState.restarts = []; // manual stop resets the crash-loop counter honestly
  const child = chainState.child;
  chainState.child = null;
  if (process.platform === 'win32') {
    // tree-kill: the chain spawns mcp-http and ngrok grandchildren
    spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
  } else {
    child.kill('SIGTERM');
  }
  broadcastChain();
  return { ok: true };
}

// IPC surface — preload whitelists these channels; the renderer never touches node directly
ipcMain.handle('chain:start', () => startChain());
ipcMain.handle('chain:stop', () => stopChain());
ipcMain.handle('chain:status', () => chainStatusPayload());
// runSync: spawn the mns sync CLI as a one-shot child — the orchestration
// contract. GUI passes verbs+args through untouched; zero re-implemented logic.
function runSync(verb, extraArgs) {
  return new Promise((resolve) => {
    const args = [cli.memorySync(), String(verb), '--home', homeDir(), ...extraArgs.map(String)];
    execFile(resolveNode(), args, { timeout: 60000 }, (err, stdout, stderr) => {
      resolve({ ok: !err, stdout: String(stdout ?? ''), stderr: String(stderr ?? ''), code: err ? (typeof err.code === 'number' ? err.code : 1) : 0 });
    });
  });
}

ipcMain.handle('dialog:pick-directory', async () => {
  const r = await dialog.showOpenDialog({ properties: ['openDirectory'] });
  return r.canceled ? null : r.filePaths[0];
});
ipcMain.handle('dialog:pick-file', async () => {
  const r = await dialog.showOpenDialog({
    properties: ['openFile'],
    filters: [{ name: 'Chat Exports & DBs', extensions: ['jsonl', 'ndjson', 'json', 'html', 'htm', 'txt', 'md', 'sqlite', 'sqlite3', 'db', 'vscdb'] }],
  });
  return r.canceled ? null : r.filePaths[0];
});
ipcMain.handle('sync:run', (_e, verb, extraArgs) => runSync(verb, Array.isArray(extraArgs) ? extraArgs : []));
ipcMain.handle('ingest:run', (_e, extraArgs) => new Promise((resolve) => {
  const args = [cli.mnsIngest(), ...(Array.isArray(extraArgs) ? extraArgs.map(String) : []), '--home', homeDir()];
  execFile(resolveNode(), args, { timeout: 180000 }, (err, stdout, stderr) => {
    resolve({ ok: !err, stdout: String(stdout ?? ''), stderr: String(stderr ?? ''), code: err ? (typeof err.code === 'number' ? err.code : 1) : 0 });
  });
}));
ipcMain.handle('home:path', () => homeDir());
ipcMain.handle('home:exists', () => fs.existsSync(path.join(homeDir(), 'device-identity', 'device-key.json')));
ipcMain.handle('remote:initialized', () => fs.existsSync(path.join(homeDir(), 'delegate', 'remote-mcp-default-cert.json')));
ipcMain.handle('delegate:initialized', () => fs.existsSync(path.join(homeDir(), 'delegate', 'delegate-cert.json')));
ipcMain.handle('delegate:init', () => new Promise((resolve) => {
  const args = [cli.delegateInit(), '--home', homeDir()];
  execFile(resolveNode(), args, { timeout: 60000 }, (err, stdout, stderr) => {
    resolve({ ok: !err, stdout: String(stdout ?? ''), stderr: String(stderr ?? ''), code: err ? (typeof err.code === 'number' ? err.code : 1) : 0 });
  });
}));

// pin-file orchestration: the renderer pastes peer identity JSON; main writes it to a
// temp file and runs the CLI contract — the GUI never parses or re-implements pinning
ipcMain.handle('pin:file', async (_e, json) => {
  const tmp = path.join(os.tmpdir(), `mns-pin-${Date.now()}.json`);
  try {
    fs.writeFileSync(tmp, String(json), { mode: 0o600 });
    return await runSync('init', ['--pin-file', tmp]);
  } finally {
    try { fs.unlinkSync(tmp); } catch { /* temp hygiene failure is cost never correctness */ }
  }
});

// read-only bank scan for the browse page — rides the same scanAcrossBanks read face
// the rest of the system uses; the GUI adds nothing but presentation
ipcMain.handle('bank:scan', async (_e, query) => {
  try {
    const { pathToFileURL } = require('node:url');
    const mod = await import(pathToFileURL(path.join(DIST, 'mcp-server.js')).href);
    const bankMod = await import(pathToFileURL(path.join(DIST, 'bank.js')).href);
    const ctx = mod.openMemoryContext(homeDir());
    const entries = bankMod.scanAcrossBanks(ctx.engine, ctx.scanSpaces, { view: 'projected' }).filter((e) => !e.forgotten && !e.superseded);
    const q = String(query ?? '').toLowerCase();
    const filtered = q ? entries.filter((e) => (e.content ?? '').toLowerCase().includes(q) || (e.tags ?? []).join(' ').toLowerCase().includes(q)) : entries;
    filtered.sort((a, b) => (b.importance ?? 0) - (a.importance ?? 0));
    return { ok: true, entries: filtered.slice(0, 200).map((e) => ({ memory_id: e.memory_id, content: e.content ?? '', category: e.category, importance: e.importance, tags: e.tags ?? [], trust_tier: e.trust_tier ?? '' })) };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
});
