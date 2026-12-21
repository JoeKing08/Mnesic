import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { Orchestrator } from '../dist/src/profile/local-offline/orchestration.js';
import { LocalOfflineEngine } from '../dist/src/profile/local-offline/txn-engine.js';
import { memoryRegistry } from '../dist/src/memory/schema.js';

const h = fs.mkdtempSync(path.join(os.tmpdir(), 'swp-'));
const eng = new LocalOfflineEngine({ homeDir: h, registry: memoryRegistry() });
fs.writeFileSync(path.join(h, 'federation.json'), JSON.stringify({ peers: [{ peer_device_id: 'peer-x', egress_dir: path.join(h, 'federation-ingress', 'peer-x'), banks: ['bank'] }] }));
const dir = path.join(h, 'rewrap');
fs.mkdirSync(dir, { recursive: true });
const stale = path.join(dir, `${eng.identity.device_id}.seq000001.json`);
fs.writeFileSync(stale, '{}');
const old = new Date(Date.now() - 25 * 3600 * 1000);
fs.utimesSync(stale, old, old);
const report = new Orchestrator(h).runCycle();
console.log('retention_deleted:', report.retention_deleted, 'errors:', report.errors?.slice(0, 2), 'stale exists:', fs.existsSync(stale));
fs.rmSync(h, { recursive: true, force: true });
