// wave-6 P0 orchestration probes (signed pipe-orchestration v1.0)
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { Orchestrator, registryFor } from '../src/profile/local-offline/orchestration.js';
import { quorumAcked } from '../src/profile/local-offline/replication.js';

function home(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `orch-${label}-`));
}

function writeFed(h: string, peers: Array<{ peer_device_id: string; egress_dir: string; banks: string[] }>): void {
  fs.writeFileSync(path.join(h, 'federation.json'), JSON.stringify({ peers }, null, 2));
}

test('P0-1: per-bank registry derivation — closed set, absent means nowhere', () => {
  const cfg = { peers: [
    { peer_device_id: 'devY', egress_dir: '/tmp/x', banks: ['bankA'] },
    { peer_device_id: 'devZ', egress_dir: '/tmp/y', banks: ['bankB'] },
  ] };
  assert.deepEqual(registryFor(cfg, 'bankA'), ['devY']);
  assert.deepEqual(registryFor(cfg, 'bankB'), ['devZ']);
  assert.deepEqual(registryFor(cfg, 'bankC'), [], 'unscoped bank replicates nowhere — default closed');
});

test('P0-2: signed amendment — empty-registry quorum is FALSE', () => {
  const h = home('emptyq');
  try {
    assert.equal(quorumAcked(h, 'presence/x.seg1.jsonl', 100, []), false,
      'empty registry never authorizes — peer shrinkage mid-flight cannot delete unreplicated bytes');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('P0-3: orchestration cycle end-to-end — scoped bank replicates, unscoped leaks nothing', () => {
  const hA = home('A');
  const hB = home('B');
  try {
    for (const [h, banks] of [[hA, ['bankA', 'bankSecret']], [hB, ['bankA']]] as Array<[string, string[]]>) {
      for (const b of banks) {
        const root = path.join(h, 'namespaces', 'memory', 'spaces', b, 'history', 'committed', 'mem_main');
        fs.mkdirSync(root, { recursive: true });
        fs.writeFileSync(path.join(root, 'shard1.jsonl'), JSON.stringify({ hello: b }) + '\n');
      }
    }
    const ingressA = path.join(hA, 'federation-ingress', 'devB');
    const ingressB = path.join(hB, 'federation-ingress', 'devA');
    writeFed(hA, [{ peer_device_id: 'devB', egress_dir: ingressB, banks: ['bankA'] }]);
    writeFed(hB, [{ peer_device_id: 'devA', egress_dir: ingressA, banks: ['bankA'] }]);
    const orchA = new Orchestrator(hA);
    const rptA = orchA.runCycle();
    assert.ok(rptA.errors.length === 0, `A cycle clean — got ${rptA.errors.join(';')}`);
    assert.ok(rptA.emitted_frames > 0, 'A emitted frames for scoped bankA');
    const batchFile = fs.readdirSync(ingressB).filter((f) => f.endsWith('.json'))[0];
    assert.ok(batchFile, 'batch materialized in B ingress');
    const batchText = fs.readFileSync(path.join(ingressB, batchFile), 'utf8');
    assert.ok(!batchText.includes('bankSecret'), 'unscoped bank bytes never leave the device — per-bank scoping is physical');
    assert.ok(batchText.includes('bankA'), 'scoped bank bytes flow');
  } finally {
    fs.rmSync(hA, { recursive: true, force: true });
    fs.rmSync(hB, { recursive: true, force: true });
  }
});
