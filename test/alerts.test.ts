/**
 * alerts verb probes (signed design round-3):
 * A1  relocation failure/stuck intents surface as alerts; clean done intents do not
 * A2  --ack advances the consumption-order waterline — already-reported alerts go silent
 * A3  --since time override reports regardless of waterline
 * A4  empty home reports honestly, never crashes (read-only pull surface)
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const cli = path.resolve(import.meta.dirname ?? __dirname, '../src/memory/memory-sync.js');

function run(home: string, extra: string[] = []): string {
  return execFileSync(process.execPath, [cli, 'alerts', '--home', home, ...extra], { encoding: 'utf-8' });
}

test('A1+A2: relocation failure surfaces; ack waterline silences; done intents silent', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-alrt-'));
  try {
    fs.writeFileSync(path.join(home, 'relocate-ledger.jsonl'), [
      JSON.stringify({ op_id: 'op-clean', memory_id: 'mem_a', phase: 'done', started_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:01:00Z' }),
      JSON.stringify({ op_id: 'op-fail', memory_id: 'mem_b', phase: 'copying', error: 'disk full', started_at: '2026-01-02T00:00:00Z', updated_at: '2026-01-02T00:01:00Z' }),
      JSON.stringify({ op_id: 'op-stuck', memory_id: 'mem_c', phase: 'tombstoning', started_at: '2026-01-03T00:00:00Z', updated_at: '2026-01-03T00:01:00Z' }),
    ].join('\n') + '\n');
    const out = run(home);
    assert.match(out, /2 alert/, 'exactly the failure and the stuck intent surface');
    assert.match(out, /op-fail FAILED/, 'failure kind reported');
    assert.match(out, /op-stuck STUCK/, 'stuck kind reported');
    assert.equal(out.includes('op-clean'), false, 'done intent silent');
    const acked = run(home, ['--ack']);
    assert.match(acked, /waterline acknowledged/);
    assert.match(run(home), /no new alerts/, 'post-ack silence — consumption-order cursor holds');
    // new event after ack: only the new one surfaces
    fs.appendFileSync(path.join(home, 'relocate-ledger.jsonl'), JSON.stringify({ op_id: 'op-new', memory_id: 'mem_d', phase: 'copying', error: 'late failure', updated_at: '2026-01-04T00:00:00Z' }) + '\n');
    const out2 = run(home);
    assert.match(out2, /1 alert/, 'only the post-ack event surfaces');
    assert.match(out2, /op-new/, 'new failure reported');
    assert.equal(out2.includes('op-fail'), false, 'acked alerts stay silent');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('A3: --since time override reports regardless of waterline', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-alrt-since-'));
  try {
    fs.writeFileSync(path.join(home, 'relocate-ledger.jsonl'), JSON.stringify({ op_id: 'op-x', memory_id: 'mem_a', phase: 'copying', error: 'err', updated_at: '2026-01-02T00:00:00Z' }) + '\n');
    run(home, ['--ack']);
    const out = run(home, ['--since', '2026-01-01T00:00:00Z']);
    assert.match(out, /op-x/, '--since bypasses the waterline');
    const outOld = run(home, ['--since', '2027-01-01T00:00:00Z']);
    assert.match(outOld, /no new alerts/, 'future since-line yields nothing');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('A4: empty home reports honestly, never crashes', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-alrt-empty-'));
  try {
    assert.match(run(home), /no new alerts/);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

// A5-A7: the signed positive list is SEVEN types — visibility ceremonies, session
// fractures, zombie activity, coordination bursts must all surface. xiaoc round-3:
// a designed type absent from the surface is signed-and-not-built, worse than a hole.
test('A5: visibility ceremony events surface from the audit rail', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-alrt-vis-'));
  try {
    execFileSync(process.execPath, [cli, 'bank-visibility', '--space', 'shared', '--to', 'edge', '--home', home, '--reason', 'test', '--yes'], { encoding: 'utf-8' });
    const out = run(home);
    assert.match(out, /visibility-ceremony/, 'ceremony event surfaces');
    assert.match(out, /bank-visibility flip/, 'ceremony summary carries the flip record');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('A6: coordination bursts reconstruct from bank state — decision writes >=2/hr trip; acked windows stay silent', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-alrt-burst-'));
  try {
    const { LocalOfflineEngine } = await import('../src/profile/local-offline/txn-engine.js');
    const { memoryRegistry } = await import('../src/memory/schema.js');
    const { MemoryBank } = await import('../src/memory/bank.js');
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
    const bank = new MemoryBank(engine);
    for (let i = 0; i < 3; i++) {
      bank.write({ content: `decision burst item ${i} unique content padding here`, category: 'decision', importance: 300 });
    }
    const out = run(home);
    assert.match(out, /coordination-burst/, 'burst reconstruction surfaces');
    assert.match(out, /decision/, 'burst names the category');
    run(home, ['--ack']);
    const out2 = run(home);
    assert.equal(out2.includes('coordination-burst'), false, 'acked burst window stays silent — state-reconstruction dedupes by window id');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('A7: zombie-bucket writes and fracture lineage events surface', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-alrt-zomb-'));
  try {
    const { StreamStore } = await import('../src/memory/stream-store.js');
    const { beaconForSession } = await import('../src/memory/beacons.js');
    // simulate zombie segregation: a session_base ending -zombie with one write
    const zb = beaconForSession(home, 'edge-testch-zombie', 1);
    const store = new StreamStore(home);
    store.append({ beacon: zb.beacon, turn_seq: 1, user_msg: 'zombie content here', verbatim: true });
    // simulate fracture lineage event
    const fb = beaconForSession(home, 'session-fracture-audit', 1);
    store.append({ beacon: fb.beacon, turn_seq: 0, user_msg: 'session fracture: abc -> def channel=test', verbatim: true });
    const out = run(home);
    assert.match(out, /zombie-activity/, 'zombie bucket write surfaces');
    assert.match(out, /session-fracture/, 'fracture lineage surfaces');
    run(home, ['--ack']);
    assert.match(run(home), /no new alerts/, 'acked zombie+fracture stay silent');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});
