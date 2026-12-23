/**
 * hunt-s2 round-7/8 implementation probes (xiaoc arrows implemented on the spot):
 * R7A  cluster server startup sweeps aged .landing-* orphans, spares fresh ones
 * R7B  quarantine ledger: a .bad rename appends a durable line; cap compaction collapses excess
 * R8A  rehome REFUSES while write activity is fresh (quieting preflight) — torn-copy machine stopped at the door
 * R8B  rehome output never claims "verified" on byte counts alone; sqlite copies get content-level integrity_check
 * AL8/9/10  frame-decode-failure / endpoint-change / quarantine alerts surface + ack waterline silences
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const cli = path.resolve(import.meta.dirname ?? __dirname, '../src/memory/memory-sync.js');
const run = (home: string, extra: string[] = []): string =>
  execFileSync(process.execPath, [cli, 'alerts', '--home', home, ...extra], { encoding: 'utf-8' });

test('R7A: startup sweep removes aged .landing-* orphans, spares fresh debris', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-sweep-'));
  try {
    const inbox = path.join(home, 'cluster-inbox');
    fs.mkdirSync(inbox, { recursive: true });
    const aged = path.join(inbox, '.landing-111-222');
    const fresh = path.join(inbox, '.landing-333-444');
    fs.writeFileSync(aged, 'corpse');
    fs.writeFileSync(fresh, 'in-flight');
    const twoHoursAgo = new Date(Date.now() - 2 * 3600_000);
    fs.utimesSync(aged, twoHoursAgo, twoHoursAgo);
    const { startClusterServer } = await import('../src/memory/cluster-net.js');
    const server = startClusterServer(home, 0);
    try {
      assert.equal(fs.existsSync(aged), false, 'aged orphan swept at startup');
      assert.equal(fs.existsSync(fresh), true, 'fresh in-flight landing file spared — a race is worse than a corpse');
    } finally {
      server.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R8A: rehome refuses when source shows write activity within the last 5s', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-reh-'));
  try {
    const src = path.join(home, 'bank-live');
    const dst = path.join(home, 'bank-target');
    fs.mkdirSync(src, { recursive: true });
    fs.writeFileSync(path.join(src, 'hot-file.jsonl'), 'recently written — mtime is now');
    fs.writeFileSync(path.join(home, 'space-locations.json'), JSON.stringify({ banktest: src }));
    let refused = false;
    try {
      execFileSync(process.execPath, [cli, 'rehome', '--home', home, '--space', 'banktest', '--to', dst], { encoding: 'utf-8', stdio: 'pipe' });
    } catch (err) {
      refused = true;
      const stderr = String((err as { stderr?: Buffer }).stderr ?? '');
      assert.match(stderr, /refused — write activity detected/, 'refusal names the quieting violation');
      assert.match(stderr, /torn-copy machine/, 'refusal teaches the mechanism, not just the rule');
    }
    assert.equal(refused, true, 'rehome must refuse on fresh write activity');
    assert.equal(fs.existsSync(dst), false, 'no partial copy left behind on refusal');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R8B: quiet source rehome succeeds and runs content-level verification wording', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-rehq-'));
  try {
    const src = path.join(home, 'bank-quiet');
    const dst = path.join(home, 'bank-target');
    fs.mkdirSync(src, { recursive: true });
    fs.writeFileSync(path.join(src, 'segment-a.jsonl'), 'quiet content');
    const ancient = new Date(Date.now() - 60_000);
    fs.utimesSync(path.join(src, 'segment-a.jsonl'), ancient, ancient);
    fs.utimesSync(src, ancient, ancient);
    fs.writeFileSync(path.join(home, 'space-locations.json'), JSON.stringify({ banktest: src }));
    const out = execFileSync(process.execPath, [cli, 'rehome', '--home', home, '--space', 'banktest', '--to', dst], { encoding: 'utf-8' });
    assert.equal(fs.existsSync(path.join(dst, 'segment-a.jsonl')), true, 'content copied');
    assert.equal(out.includes('copied+verified'), false, 'the word verified never rides on byte counts alone (xiaoc round-8 floor)');
    assert.match(out, /byte counts matched/, 'honest wording names what was actually checked');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('AL8+AL9+AL10: frame-decode / endpoint-change / quarantine alerts surface and ack silences', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-al8-'));
  try {
    fs.writeFileSync(path.join(home, 'frame-decode-failures.jsonl'), JSON.stringify({ at: '2026-01-05T00:00:00Z', batch: 'batch-evil', frame: 3, errors: 2 }) + '\n');
    fs.writeFileSync(path.join(home, 'endpoint-changes.jsonl'), JSON.stringify({ at: '2026-01-05T01:00:00Z', device: 'dev-x', from: '10.0.0.1:7700', to: '10.0.0.99:7700' }) + '\n');
    fs.writeFileSync(path.join(home, 'quarantine.jsonl'), JSON.stringify({ at: '2026-01-05T02:00:00Z', batch: 'poison.wire', kind: 'quarantine' }) + '\n');
    const out = run(home);
    assert.match(out, /3 alert/, 'all three new types surface');
    assert.match(out, /frame-decode-failure/, 'frame decode type present');
    assert.match(out, /batch-evil/, 'frame decode evidence named');
    assert.match(out, /endpoint-change/, 'endpoint type present');
    assert.match(out, /10\.0\.0\.99/, 'hijack-relevant detail visible');
    assert.match(out, /quarantine-event/, 'quarantine type present');
    run(home, ['--ack']);
    assert.match(run(home), /no new alerts/, 'ack waterline silences all three');
    fs.appendFileSync(path.join(home, 'endpoint-changes.jsonl'), JSON.stringify({ at: '2026-01-06T00:00:00Z', device: 'dev-x', from: '10.0.0.99:7700', to: '10.0.0.7:7700' }) + '\n');
    const out2 = run(home);
    assert.match(out2, /1 alert/, 'only the post-ack endpoint change surfaces');
    assert.match(out2, /10\.0\.0\.7/, 'new endpoint visible');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});
