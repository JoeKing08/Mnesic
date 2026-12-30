import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { Orchestrator } from '../src/profile/local-offline/orchestration.js';
import { pinTrustedDeviceKey } from '../src/profile/local-offline/crypto-keys.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { MemoryBank } from '../src/memory/bank.js';
import { createMemoryMcpHandler } from '../src/memory/mcp-server.js';
import { StreamStore } from '../src/memory/stream-store.js';
import { relocateLedgerPath, relocateMemory, resumeRelocations } from '../src/memory/relocate.js';
import { initRemoteChannel, loadRemoteChannel } from '../src/memory/delegate-init.js';
import { recordGenesisCeremony } from '../src/memory/activation.js';
import { memoryAfterCycleFactory } from '../src/memory/after-cycle.js';
import {
  appendProvenanceRecord,
  exportProvenanceSyncTuples,
  importProvenanceSyncTuples,
  lookupByMemory,
  lookupByStream,
  provenanceLedgerPath,
} from '../src/memory/provenance-index.js';

function tmpHome(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'mns-prov-'));
}

async function checkIn(handler: ReturnType<typeof createMemoryMcpHandler>, turnSeq: number, msg: string): Promise<string> {
  const res = await handler('memory_turn', {
    turn_seq: turnSeq,
    user_msg: msg,
    user_msg_digest: msg,
  });
  const text = res.content[0]!.text;
  const m = text.match(/mns-sid-[0-9a-f]{32}/);
  assert.ok(m, `expected beacon in memory_turn response: ${text}`);
  return m[0];
}

describe('bidirectional stream-memory provenance (#4)', () => {
  it('captures born_from and updated_from on memory_write/memory_update, tracks shredded status, and queries both directions', async () => {
    const home = tmpHome();
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
    const bank = new MemoryBank(engine);
    const handler = createMemoryMcpHandler(bank, home, engine, ['bank']);

    const beacon = await checkIn(handler, 1, 'Remember that our deployment region is ap-northeast-1.');
    const writeRes = await handler('memory_write', {
      content: 'Primary deployment region is ap-northeast-1 (Tokyo).',
      category: 'project',
      importance: 600,
      tags: ['deploy'],
      beacon,
    });
    assert.ok(!writeRes.isError, writeRes.content[0]!.text);
    const memMatch = writeRes.content[0]!.text.match(/stored ([A-Za-z0-9_-]+)/);
    assert.ok(memMatch);
    const memoryId = memMatch[1]!;

    // Update in a second turn
    await checkIn(handler, 2, 'Actually add backup region us-west-2.');
    const updRes = await handler('memory_update', {
      memory_id: memoryId,
      content: 'Primary deployment region is ap-northeast-1 (Tokyo), backup is us-west-2.',
      beacon,
    });
    assert.ok(!updRes.isError, updRes.content[0]!.text);

    // Reverse query via MCP tool
    const revRes = await handler('memory_provenance', { memory_id: memoryId });
    assert.ok(!revRes.isError);
    const revJson = JSON.parse(revRes.content[0]!.text) as {
      born_from: { origin: string; beacon: string; source_entries: Array<{ entry_id: string; status: string }> } | null;
      updated_from: Array<{ origin: string }>;
    };
    assert.ok(revJson.born_from);
    assert.equal(revJson.born_from.origin, 'direct_write');
    assert.equal(revJson.born_from.beacon, beacon);
    assert.equal(revJson.born_from.source_entries.length, 1);
    assert.equal(revJson.born_from.source_entries[0]!.status, 'available');
    assert.equal(revJson.updated_from.length, 1);
    assert.equal(revJson.updated_from[0]!.origin, 'direct_update');

    // Crypto-shred the stream entry and verify live status flips to 'shredded'
    const entryId = revJson.born_from.source_entries[0]!.entry_id;
    new StreamStore(home).shredKey(entryId);
    const revAfterShred = lookupByMemory(home, ['bank'], memoryId);
    assert.equal(revAfterShred.born_from!.source_entries[0]!.status, 'shredded');

    // Forward query by beacon and by entry_id
    const fwdRes = await handler('memory_provenance', { beacon });
    assert.ok(!fwdRes.isError);
    const fwdJson = JSON.parse(fwdRes.content[0]!.text) as {
      born: Array<{ memory_id: string; status: string }>;
      updated: Array<{ memory_id: string }>;
    };
    assert.equal(fwdJson.born.length, 1);
    assert.equal(fwdJson.born[0]!.memory_id, memoryId);
    assert.equal(fwdJson.born[0]!.status, 'active');
    assert.equal(fwdJson.updated.length, 1);
  });

  it('enforces visibleSpaces isolation, tolerates truncated tail lines, compacts atomically, and syncs opaque tuples', () => {
    const home = tmpHome();
    appendProvenanceRecord(home, {
      origin: 'direct_write',
      beacon: 'mns-sid-' + 'a'.repeat(32),
      space: 'secret-vault',
      born_ids: ['mem_hidden_1'],
      updated_ids: [],
      source_entry_ids: ['se-hidden-1'],
    });
    appendProvenanceRecord(home, {
      origin: 'direct_write',
      beacon: 'mns-sid-' + 'b'.repeat(32),
      space: 'bank',
      born_ids: ['mem_public_1'],
      updated_ids: [],
      source_entry_ids: ['se-public-1'],
    });

    // Hidden space must be completely invisible when visibleSpaces = ['bank']
    const hiddenLookup = lookupByMemory(home, ['bank'], 'mem_hidden_1');
    assert.equal(hiddenLookup.born_from, null);
    assert.equal(hiddenLookup.updated_from.length, 0);

    const hiddenStream = lookupByStream(home, ['bank'], { beacon: 'mns-sid-' + 'a'.repeat(32) });
    assert.equal(hiddenStream.born.length, 0);

    // Append a truncated partial JSON line (simulating concurrent writer crash)
    fs.appendFileSync(provenanceLedgerPath(home), '{"at":"2026-12-28T00:00:00Z","origin":"direct_w\n', 'utf8');
    const pubLookup = lookupByMemory(home, ['bank'], 'mem_public_1');
    assert.ok(pubLookup.born_from);
    assert.equal(pubLookup.born_from.space, 'bank');
    assert.equal(pubLookup.born_from.source_entries[0]!.status, 'not_local');

    // Trigger atomic compaction exactly on the 3rd duplicate append (3 existing + 3 = 6 > 5 -> compacts to 2)
    for (let i = 0; i < 3; i++) {
      appendProvenanceRecord(
        home,
        {
          origin: 'direct_write',
          beacon: 'mns-sid-' + 'b'.repeat(32),
          space: 'bank',
          born_ids: ['mem_public_1'],
          updated_ids: [],
          source_entry_ids: ['se-public-1'],
        },
        { compactThreshold: 5 },
      );
    }
    const linesAfter = fs.readFileSync(provenanceLedgerPath(home), 'utf8').trim().split('\n');
    assert.equal(linesAfter.length, 2, 'compaction should fold duplicate edges while preserving distinct records');
    const leftoverTmp = fs.readdirSync(home).filter((f) => f.includes('.tmp.'));
    assert.equal(leftoverTmp.length, 0, 'no temporary compaction files left behind');

    // Opaque cross-device sync tuples carry zero local paths and import idempotently
    const tuples = exportProvenanceSyncTuples(home, ['bank']);
    assert.equal(tuples.length, 1);
    assert.equal(JSON.stringify(tuples).includes(home), false);

    const peerHome = tmpHome();
    const imp1 = importProvenanceSyncTuples(peerHome, tuples);
    assert.equal(imp1.imported, 1);
    const imp2 = importProvenanceSyncTuples(peerHome, tuples);
    assert.equal(imp2.imported, 0);
    assert.equal(imp2.skipped, 1);
  });

  it('advances compaction trigger past unique record count to avoid O(N^2) re-compaction on every append', () => {
    const home = tmpHome();
    const ledger = provenanceLedgerPath(home);
    let lastIno: bigint | null = null;
    let rewrites = 0;
    for (let i = 0; i < 30; i += 1) {
      appendProvenanceRecord(
        home,
        {
          origin: 'direct_write',
          beacon: 'mns-sid-' + String(i).padStart(32, '0'),
          space: 'bank',
          born_ids: [`mem_unique_${i}`],
          updated_ids: [],
          source_entry_ids: [`se_unique_${i}`],
        },
        { compactThreshold: 5 },
      );
      const ino = fs.statSync(ledger, { bigint: true }).ino;
      if (lastIno !== null && ino !== lastIno) rewrites += 1;
      lastIno = ino;
    }
    // Without advancing the next compaction threshold, 25+ appends past threshold=5 would rewrite 25 times.
    assert.ok(rewrites <= 3, `expected bounded compactions, got ${rewrites}`);
    for (let i = 0; i < 30; i += 1) {
      const hit = lookupByMemory(home, ['bank'], `mem_unique_${i}`);
      assert.ok(hit.born_from, `missing record mem_unique_${i}`);
    }
  });

  it('enforces egress-level filtering (standard/strict) on memory_provenance by_memory and by_stream', async () => {
    const home = tmpHome();
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
    const bank = new MemoryBank(engine);
    fs.writeFileSync(
      path.join(home, 'bank-spaces.json'),
      JSON.stringify({ bank: { classification: 'standard', visibility: 'edge' } }),
      'utf8',
    );
    const localHandler = createMemoryMcpHandler(bank, home, engine, ['bank']);
    const beacon = await checkIn(localHandler, 1, 'store secret and normal notes');

    const wNormal = await localHandler('memory_write', {
      content: 'Public deployment cadence is weekly',
      category: 'general',
      importance: 500,
      beacon,
    });
    const normalId = wNormal.content[0]!.text.match(/mem_[a-f0-9]+/)![0]!;

    const wSecret = await localHandler('memory_write', {
      content: 'Vault recovery hint',
      category: 'secret',
      importance: 600,
      beacon,
    });
    const secretId = wSecret.content[0]!.text.match(/mem_[a-f0-9]+/)![0]!;

    initRemoteChannel(home, 'std-prov', { egress: 'standard' });
    const stdRemote = loadRemoteChannel(home, 'std-prov');
    const stdHandler = createMemoryMcpHandler(bank, home, engine, ['bank'], {
      identity: stdRemote.identity,
      cert: stdRemote.cert,
    });

    // Standard egress must hide secret-category memory provenance in both by_memory and by_stream
    const secretByMem = JSON.parse((await stdHandler('memory_provenance', { memory_id: secretId })).content[0]!.text) as {
      born_from: unknown;
      updated_from: unknown[];
    };
    assert.equal(secretByMem.born_from, null);
    assert.equal(secretByMem.updated_from.length, 0);

    const byBeacon = JSON.parse((await stdHandler('memory_provenance', { beacon })).content[0]!.text) as {
      born: Array<{ memory_id: string }>;
    };
    assert.ok(byBeacon.born.some((b) => b.memory_id === normalId), 'normal memory remains visible on standard egress');
    assert.ok(!byBeacon.born.some((b) => b.memory_id === secretId), 'secret memory must not leak via by_stream provenance');

    // Strict egress must hide owner_self normal memory too
    initRemoteChannel(home, 'strict-prov', { egress: 'strict' });
    const strictRemote = loadRemoteChannel(home, 'strict-prov');
    const strictHandler = createMemoryMcpHandler(bank, home, engine, ['bank'], {
      identity: strictRemote.identity,
      cert: strictRemote.cert,
    });
    const strictByBeacon = JSON.parse((await strictHandler('memory_provenance', { beacon })).content[0]!.text) as {
      born: Array<{ memory_id: string }>;
    };
    assert.equal(strictByBeacon.born.length, 0, 'strict egress must not leak owner_self memories via provenance');
  });

  it('rebinds provenance on relocateMemory, preserves multi-space sync tuples, and resumes evidencing intents past truncated ledger tail', () => {
    const home = tmpHome();
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
    const bank = new MemoryBank(engine, { spaceId: 'bank' });
    const beacon = 'mns-sid-' + 'c'.repeat(32);

    const moved = bank.write({ content: 'Memory that will relocate to work', category: 'project', importance: 600 });
    const stayed = bank.write({ content: 'Memory that stays in bank', category: 'project', importance: 500 });
    appendProvenanceRecord(home, {
      origin: 'distill',
      beacon,
      space: 'bank',
      born_ids: [moved.memory_id, stayed.memory_id],
      updated_ids: [],
      source_entry_ids: ['se-batch-1'],
    });

    // Fresh relocateMemory returns status 'completed' and rebinds only moved.memory_id to 'work'
    const reloc = relocateMemory(engine, moved.memory_id, 'bank', 'work', 'move to work space');
    assert.equal(reloc.status, 'completed');

    const movedInWork = lookupByMemory(home, ['work'], moved.memory_id);
    assert.ok(movedInWork.born_from, 'relocated memory provenance must be visible in target space');
    assert.equal(movedInWork.born_from.space, 'work');

    const movedInBank = lookupByMemory(home, ['bank'], moved.memory_id);
    assert.equal(movedInBank.born_from, null, 'relocated memory must no longer appear under source space provenance');

    const stayedInBank = lookupByMemory(home, ['bank'], stayed.memory_id);
    assert.ok(stayedInBank.born_from, 'sibling batch memory must retain provenance in source space');

    // Multi-space sync tuples with identical memory_id must not collide across spaces
    appendProvenanceRecord(home, {
      origin: 'direct_write',
      beacon,
      space: 'bank',
      born_ids: ['mem_mirrored_1'],
      updated_ids: [],
      source_entry_ids: ['se-mirror-1'],
    });
    appendProvenanceRecord(home, {
      origin: 'direct_write',
      beacon,
      space: 'work',
      born_ids: ['mem_mirrored_1'],
      updated_ids: [],
      source_entry_ids: ['se-mirror-1'],
    });
    const exported = exportProvenanceSyncTuples(home, ['bank', 'work']).filter((t) => t.memory_id === 'mem_mirrored_1');
    assert.equal(exported.length, 2, 'export must keep both bank and work tuples for mirrored memory_id');
    const peer = tmpHome();
    const imp = importProvenanceSyncTuples(peer, exported);
    assert.equal(imp.imported, 2, 'import must keep both spaces without cross-space dedup collision');

    // Simulate crash in phase='evidencing' after source key shredding + truncated ledger tail line
    const crashMem = bank.write({ content: 'Crash-resume evidencing test', category: 'project', importance: 550 });
    const exp = bank.relocationExport(crashMem.memory_id)!;
    const workBank = new MemoryBank(engine, { spaceId: 'work' });
    workBank.relocationImport(crashMem.memory_id, exp.revisions.map((r) => r.payload));
    bank.relocationKeyCopyTo(crashMem.memory_id, 'work');
    const ts = bank.relocateTombstone(crashMem.memory_id, 1, 'work', 'crash test');
    const stuckIntent = {
      op_id: 'rop-crash-evidencing-1',
      memory_id: crashMem.memory_id,
      from_space: 'bank',
      to_space: 'work',
      reason: 'crash test',
      phase: 'evidencing',
      revisions_total: 1,
      relocated_up_to_revision: 1,
      started_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      exported: exp,
      tombstone_txn: ts.txn_id,
    };
    fs.appendFileSync(relocateLedgerPath(home), JSON.stringify(stuckIntent) + '\n{"op_id":"truncated_tail\n', 'utf8');

    const resumed = resumeRelocations(engine);
    assert.equal(resumed.failed.length, 0, `expected zero failed resumes, got ${JSON.stringify(resumed.failed)}`);
    assert.equal(resumed.resumed, 1);
  });

  it('replicates per-space provenance-mirror snapshots cleanly over Orchestrator without ENOENT or private-space leakage', () => {
    const hA = tmpHome();
    const hB = tmpHome();
    try {
      const engA = new LocalOfflineEngine({ homeDir: hA, registry: memoryRegistry() });
      const engB = new LocalOfflineEngine({ homeDir: hB, registry: memoryRegistry() });
      const bankSharedA = new MemoryBank(engA, { spaceId: 'bank' });
      const bankPrivateA = new MemoryBank(engA, { spaceId: 'private-vault' });
      const bankSharedB = new MemoryBank(engB, { spaceId: 'bank' });

      const sharedMem = bankSharedA.write({ content: 'shared provenance memory', category: 'project', importance: 600 });
      const privateMem = bankPrivateA.write({ content: 'private unshared provenance memory', category: 'project', importance: 600 });

      const beacon = 'mns-sid-' + 'd'.repeat(32);
      appendProvenanceRecord(
        hA,
        {
          origin: 'direct_write',
          beacon,
          space: 'bank',
          born_ids: [sharedMem.memory_id],
          updated_ids: [],
          source_entry_ids: ['se-shared-1'],
        },
        { compactThreshold: 1 },
      );
      appendProvenanceRecord(
        hA,
        {
          origin: 'direct_write',
          beacon,
          space: 'private-vault',
          born_ids: [privateMem.memory_id],
          updated_ids: [],
          source_entry_ids: ['se-private-1'],
        },
        { compactThreshold: 1 },
      );

      const idA = engA.identity.device_id;
      const idB = engB.identity.device_id;
      fs.writeFileSync(
        path.join(hA, 'federation.json'),
        JSON.stringify({ peers: [{ peer_device_id: idB, egress_dir: path.join(hB, 'federation-ingress', idA), banks: ['bank'] }] }, null, 2),
      );
      fs.writeFileSync(
        path.join(hB, 'federation.json'),
        JSON.stringify({ peers: [{ peer_device_id: idA, egress_dir: path.join(hA, 'federation-ingress', idB), banks: ['bank'] }] }, null, 2),
      );
      pinTrustedDeviceKey(hB, {
        device_id: idA,
        namespace_id: 'memory',
        space_id: 'bank',
        public_key_spki_b64: engA.identity.public_key_spki_b64,
        status: 'active',
      } as never);
      pinTrustedDeviceKey(hA, {
        device_id: idB,
        namespace_id: 'memory',
        space_id: 'bank',
        public_key_spki_b64: engB.identity.public_key_spki_b64,
        status: 'active',
      } as never);
      recordGenesisCeremony(hA, { consent_only: true } as never);
      recordGenesisCeremony(hB, { consent_only: true } as never);

      for (let i = 0; i < 6; i += 1) {
        const resA = new Orchestrator(hA).runCycle();
        assert.deepEqual(resA.errors, [], 'Orchestrator cycle on A must not hit ENOENT on stream-provenance.jsonl');
        const resB = new Orchestrator(hB).runCycle();
        assert.deepEqual(resB.errors, [], 'Orchestrator cycle on B must have zero errors');
      }

      const afterB = memoryAfterCycleFactory(hB, () => ({ engine: engB, bank: bankSharedB }));
      afterB();

      const sharedOnB = lookupByMemory(hB, ['bank'], sharedMem.memory_id);
      assert.ok(sharedOnB.born_from, 'shared bank provenance must replicate and import onto peer B');
      assert.equal(sharedOnB.born_from.beacon, beacon);

      const privateOnB = lookupByMemory(hB, ['bank', 'private-vault'], privateMem.memory_id);
      assert.equal(privateOnB.born_from, null, 'unrouted private-vault provenance must never replicate or leak to peer B');
    } finally {
      fs.rmSync(hA, { recursive: true, force: true });
      fs.rmSync(hB, { recursive: true, force: true });
    }
  });
});
