/**
 * B12 federation editing CLI probes (fed-edit contract — the GUI orchestrates this,
 * never re-implements). Mutations validated loudly: unknown peers refuse, empty banks
 * refuse, sub-second cycles refuse. Writes atomic (tmp+rename).
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const CLI = path.resolve('dist/src/memory/memory-sync.js');
const NODE = process.execPath;

function mkHome(): string {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-fededit-'));
  fs.writeFileSync(path.join(home, 'federation.json'), JSON.stringify({
    cycle_ms: 30000,
    peers: [
      { peer_device_id: 'peer-alpha', egress_dir: '/tmp/x', banks: ['bank'] },
      { peer_device_id: 'peer-beta', egress_dir: '/tmp/y', banks: ['bank', 'vault'], role: 'backup' },
    ],
  }, null, 2), { mode: 0o600 });
  return home;
}

function run(home: string, extra: string[]): { ok: boolean; out: string } {
  try {
    const stdout = execFileSync(NODE, [CLI, 'fed-edit', '--home', home, ...extra], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return { ok: true, out: String(stdout) };
  } catch (err) {
    const e = err as { stdout?: string; stderr?: string };
    return { ok: false, out: String(e.stdout ?? '') + String(e.stderr ?? '') };
  }
}

const readFed = (home: string) => JSON.parse(fs.readFileSync(path.join(home, 'federation.json'), 'utf8')) as { cycle_ms?: number; peers: Array<Record<string, unknown>> };

test('FED-L1: --show prints current wiring; peer banks update lands atomically', () => {
  const home = mkHome();
  try {
    const show = run(home, ['--show']);
    assert.ok(show.ok && show.out.includes('peer-alpha'), 'show enumerates peers');
    const r = run(home, ['--peer', 'peer-alpha', '--banks', 'bank,vault,blackboard']);
    assert.ok(r.ok, `banks edit succeeds: ${r.out.slice(0, 200)}`);
    const fed = readFed(home);
    assert.deepEqual((fed.peers.find((x) => x.peer_device_id === 'peer-alpha') as { banks: string[] }).banks, ['bank', 'vault', 'blackboard']);
    assert.ok(!fs.existsSync(path.join(home, 'federation.json.tmp')), 'atomic write leaves no tmp residue');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('FED-L2: unknown peer refuses loudly — never fabricates wiring', () => {
  const home = mkHome();
  try {
    const r = run(home, ['--peer', 'peer-ghost', '--banks', 'bank']);
    assert.ok(!r.ok, 'editing a nonexistent peer must fail');
    assert.match(r.out, /no such peer/, 'loud refusal names the cause');
    const r2 = run(home, ['--remove-peer', 'peer-ghost']);
    assert.ok(!r2.ok && /no such peer/.test(r2.out), 'removing a nonexistent peer never silently pretends');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('FED-L3: empty banks list refuses — a peer replicating nothing is dead wiring', () => {
  const home = mkHome();
  try {
    const r = run(home, ['--peer', 'peer-alpha', '--banks', '']);
    assert.ok(!r.ok, 'empty banks must refuse');
    assert.match(r.out, /empty list/, 'refusal is honest about why');
    assert.deepEqual((readFed(home).peers.find((x) => x.peer_device_id === 'peer-alpha') as { banks: string[] }).banks, ['bank'], 'failed edit never mutates');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('FED-L4: remove-peer lands; cycle-ms validates floor', () => {
  const home = mkHome();
  try {
    const r = run(home, ['--remove-peer', 'peer-beta']);
    assert.ok(r.ok, `removal succeeds: ${r.out.slice(0, 160)}`);
    assert.equal(readFed(home).peers.length, 1, 'peer count drops');
    const bad = run(home, ['--cycle-ms', '500']);
    assert.ok(!bad.ok && /1000/.test(bad.out), 'sub-second cycle refuses — tighter loops are churn not sync');
    const good = run(home, ['--cycle-ms', '60000']);
    assert.ok(good.ok, 'legitimate cycle accepted');
    assert.equal(readFed(home).cycle_ms, 60000);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});
