import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';

function homeOf(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mns-attest-${label}-`));
}

const CLI = path.join(process.cwd(), 'dist', 'src', 'memory', 'memory-sync.js');

test('memory-attest CLI: typed YES mints human_authority — the only channel that can', () => {
  const home = homeOf('yes');
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  const w = bank.write({ content: 'attestation target fact', importance: 500, category: 'fact' });
  void 0;

  // baseline: a plain owner write derives owner_self, never human_authority
  {
    const e2 = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
    const tierBefore = (new MemoryBank(e2).read(w.memory_id) as { trust_tier?: string }).trust_tier;
    assert.notEqual(tierBefore, 'human_authority', 'no ceremony no human_authority');
    void 0;
  }

  // ceremony: pipe YES into the attest CLI
  const out = execFileSync('node', [CLI, 'attest', '--home', home, w.memory_id], {
    input: 'YES\n',
    encoding: 'utf8',
  });
  const report = JSON.parse(out.slice(out.indexOf('{')));
  assert.equal(report.attested, 1, `ceremony attested one memory: ${out.slice(-300)}`);

  const e3 = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const after = new MemoryBank(e3).read(w.memory_id) as { trust_tier?: string; revision?: number };
  assert.equal(after.trust_tier, 'human_authority', `tier must derive human_authority, got ${after.trust_tier}`);
  void 0;
});

test('memory-attest CLI: non-YES input mints nothing — fail-closed', () => {
  const home = homeOf('no');
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  const w = bank.write({ content: 'never attested fact', importance: 500, category: 'fact' });
  void 0;

  const out = execFileSync('node', [CLI, 'attest', '--home', home, w.memory_id], {
    input: 'yes\n',
    encoding: 'utf8',
  });
  const report = JSON.parse(out.slice(out.indexOf('{')));
  assert.equal(report.attested, 0, 'lowercase yes means NO — exactly uppercase or nothing');

  const e3 = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const after = new MemoryBank(e3).read(w.memory_id) as { trust_tier?: string };
  assert.notEqual(after.trust_tier, 'human_authority');
  void 0;
});

test('memory-attest CLI: batch >10 samples proof-of-reading — mismatch skips, match attests', async () => {
  const home = homeOf('batch');
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  const ids: string[] = [];
  const contents = new Map<string, string>();
  for (let i = 0; i < 12; i++) {
    const content = `batch memory number ${i} zzz${i}`;
    const id = bank.write({ content, importance: 500, category: 'fact' }).memory_id;
    ids.push(id);
    contents.set(id, content);
  }

  // expect-style driver (random sample positions make prewritten stdin impossible —
  // xiaoc closing review randomized them against operator fatigue learning). Answer
  // proof-of-reading correctly for exactly one targeted victim and wrong for all
  // other samples, so the test stays deterministic in outcome regardless of positions.
  const { spawn } = await import('node:child_process');
  const child = spawn('node', [CLI, 'attest', '--home', home, ...ids], { stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  let out = '';
  let currentId: string | null = null;
  let victimUsed = false;
  const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
  const finished = new Promise<string>((resolve) => {
    child.stdout.on('data', (d) => {
      const text = String(d);
      out += text;
      buf += text;
      // detect which memory is being presented
      const idMatch = buf.match(/--- \[\d+\/12\] (mem_[a-f0-9]+)/g);
      if (idMatch) {
        const last = idMatch[idMatch.length - 1];
        const m = /(mem_[a-f0-9]+)/.exec(last);
        if (m) currentId = m[1];
      }
      while (true) {
        if (buf.includes('proof-of-reading: type the LAST 5 characters')) {
          buf = buf.slice(buf.indexOf('proof-of-reading: type the LAST 5 characters') + 10);
          const content = currentId ? contents.get(currentId) ?? '' : '';
          // the first sampled item answers correctly, any later samples answer wrong
          const answer = !victimUsed ? content.slice(-5) : 'xxxxx';
          if (!victimUsed) victimUsed = true;
          child.stdin.write(answer + '\n');
          continue;
        }
        if (buf.includes('type YES to attest')) {
          buf = buf.slice(buf.indexOf('type YES to attest') + 10);
          child.stdin.write('YES\n');
          continue;
        }
        break;
      }
    });
    child.on('close', () => resolve(out));
  });
  // watchdog
  const timeout = new Promise<string>((_, rej) => setTimeout(() => rej(new Error('ceremony driver timeout — output tail: ' + out.slice(-300))), 25000));
  const finalOut = await Promise.race([finished, timeout]);
  const jsonStart = finalOut.search(/\{\s*"attested"/);
  const report = JSON.parse(finalOut.slice(jsonStart)) as {
    attested: number;
    results: Array<{ memory_id: string; outcome: string }>;
  };
  const correctSamples = report.results.filter((r) => r.outcome.startsWith('attested')).length;
  const porSkips = report.results.filter((r) => r.outcome.includes('proof-of-reading mismatch')).length;
  assert.equal(report.attested + porSkips, 12, `every item accounted for: ${JSON.stringify(report.results.map((r) => r.outcome))}`);
  assert.ok(porSkips >= 1, `wrong answers skip proof-of-reading items, got ${porSkips} skips`);
  assert.ok(correctSamples >= 10, `non-sampled YES items attest, got ${correctSamples}`);
  assert.ok(victimUsed, 'at least one item was sampled for proof-of-reading');
  void wait;
});
