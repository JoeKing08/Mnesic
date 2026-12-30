/**
 * Embedded Node entrypoint for Android (`nodejs-mobile` v18.20.4).
 *
 * Bridges synchronous SQLite operations over anonymous OS pipes to
 * `AndroidSqliteBridge.kt` and dispatches JSON-line control commands from
 * `MnesicNodeService.kt` into `MobileNodeController`.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { createMobileIpcHandler, MobileNodeController } from './dist/src/memory/mobile-runtime.js';
import { registerSqliteDriver } from './dist/src/profile/local-offline/sqlite-adapter.js';
import { loadOrCreateDeviceIdentity } from './dist/src/profile/local-offline/crypto-keys.js';

function flag(name, fallback) {
  const idx = process.argv.indexOf(`--${name}`);
  return idx !== -1 && idx + 1 < process.argv.length ? process.argv[idx + 1] : fallback;
}

function readLineSync(fd) {
  const chunks = [];
  const byte = Buffer.alloc(1);
  while (true) {
    let n;
    try {
      n = fs.readSync(fd, byte, 0, 1, null);
    } catch (err) {
      if (err && (err.code === 'EAGAIN' || err.code === 'EINTR')) continue;
      throw err;
    }
    if (n === 0) {
      if (chunks.length === 0) throw new Error('native sqlite bridge pipe closed (EOF)');
      break;
    }
    if (byte[0] === 0x0a) break;
    chunks.push(byte[0]);
  }
  return Buffer.from(chunks).toString('utf8');
}

function createPipeSqliteDriver(outFd, inFd) {
  const call = (payload) => {
    fs.writeSync(outFd, JSON.stringify(payload) + '\n', null, 'utf8');
    const line = readLineSync(inFd);
    const resp = JSON.parse(line);
    if (!resp.ok) throw new Error(resp.error || 'native sqlite bridge error');
    return resp;
  };

  return {
    name: 'android-pipe-sqlite',
    open(dbPath, opts) {
      const { handle } = call({ op: 'open', dbPath, readOnly: Boolean(opts?.readOnly) });
      return {
        exec(sql) {
          call({ op: 'exec', handle, sql });
        },
        prepare(sql) {
          return {
            run(...params) {
              const r = call({ op: 'run', handle, sql, params });
              return { changes: r.changes ?? 0 };
            },
            get(...params) {
              const r = call({ op: 'get', handle, sql, params });
              return r.row === null ? undefined : r.row;
            },
            all(...params) {
              const r = call({ op: 'all', handle, sql, params });
              return r.rows ?? [];
            },
          };
        },
        close() {
          call({ op: 'close', handle });
        },
      };
    },
  };
}

const homeDir = flag('home', path.join(process.cwd(), 'mnesic-home'));
const deviceId = flag('device-id', 'android-device');
const ipcInFd = Number(flag('ipc-in-fd', '0'));
const ipcOutFd = Number(flag('ipc-out-fd', '1'));
const sqlOutFd = flag('sqlite-out-fd', '');
const sqlInFd = flag('sqlite-in-fd', '');

if (sqlOutFd !== '' && sqlInFd !== '') {
  registerSqliteDriver(createPipeSqliteDriver(Number(sqlOutFd), Number(sqlInFd)));
}

fs.mkdirSync(homeDir, { recursive: true });
const identity = loadOrCreateDeviceIdentity(homeDir);
const configPath = path.join(homeDir, 'mobile-config.json');
let saved = fs.existsSync(configPath) ? JSON.parse(fs.readFileSync(configPath, 'utf8')) : {};

function writeConfigAtomic(filePath, obj) {
  const tmp = `${filePath}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* ignore */ }
    throw err;
  }
}

const controller = new MobileNodeController({
  homeDir,
  deviceId: saved.deviceId || identity.device_id || deviceId,
  mcpTokens: saved.mcpTokens,
  relayTunnelUrl: saved.relayTunnelUrl,
  relayToken: saved.relayToken,
  privateKeyPkcs8B64: saved.privateKeyPkcs8B64 || identity.private_key_pkcs8_b64,
});

const handleIpc = createMobileIpcHandler(controller);
const input = fs.createReadStream('', { fd: ipcInFd, encoding: 'utf8' });
const output = fs.createWriteStream('', { fd: ipcOutFd, encoding: 'utf8' });

const rl = readline.createInterface({ input, crlfDelay: Infinity });
rl.on('line', async (line) => {
  if (!line.trim()) return;
  try {
    const parsed = JSON.parse(line);
    if (parsed && parsed.cmd === 'save_config' && parsed.config && typeof parsed.config === 'object' && !Array.isArray(parsed.config)) {
      saved = { ...saved, ...parsed.config };
      writeConfigAtomic(configPath, saved);
      const st = controller.updateConfig({
        deviceId: saved.deviceId || identity.device_id || deviceId,
        mcpTokens: saved.mcpTokens,
        relayTunnelUrl: saved.relayTunnelUrl,
        relayToken: saved.relayToken,
        privateKeyPkcs8B64: saved.privateKeyPkcs8B64 || identity.private_key_pkcs8_b64,
      });
      output.write(JSON.stringify({ id: parsed.id ?? '', ok: true, saved: true, result: st }) + '\n');
      return;
    }
  } catch (err) {
    output.write(JSON.stringify({ id: '', ok: false, error: err instanceof Error ? err.message : String(err) }) + '\n');
    return;
  }
  const res = await handleIpc(line);
  output.write(JSON.stringify(res) + '\n');
});
