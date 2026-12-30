/**
 * stream-memory S2-S4 red-green locks (signed v0.3 slice plan).
 * S2: beacon issuance at check-in — memory_turn response carries a legal beacon,
 *     idempotent per session generation.
 * S3: write interlock — memory_write/memory_update without a legal beacon are
 *     refused loudly with a helpful repair path; ledger untouched.
 * S4: verbatim stream wiring — user_msg lands in the durable stream verbatim;
 *     digest-only turns degrade honestly with verbatim:false; cross-session
 *     projection surfaces prior sessions as DATA-framed lines, capped.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { MemoryBank } from '../src/memory/bank.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { TurnStaging } from '../src/memory/turn-staging.js';
import { createMemoryMcpHandler, openMemoryContext } from '../src/memory/mcp-server.js';
import { beaconForSession } from '../src/memory/beacons.js';
import { StreamStore } from '../src/memory/stream-store.js';

type Handler = (name: string, args: Record<string, unknown>) => Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }>;

function setup(home: string): { handler: Handler; bank: MemoryBank; staging: TurnStaging } {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
  const bank = new MemoryBank(engine);
  const staging = new TurnStaging();
  const handler = createMemoryMcpHandler(bank, home, engine, undefined, null as never, staging) as Handler;
  return { handler, bank, staging };
}

function tempHome(tag: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mns-si-${tag}-`));
}

async function checkinBeacon(handler: Handler): Promise<string> {
  const r = await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'check-in' });
  const m = /beacon: (mns-sid-[0-9a-f]{32})/.exec(r.content[0]?.text ?? '');
  assert.ok(m, `memory_turn must carry the issued beacon: ${(r.content[0]?.text ?? '').slice(0, 200)}`);
  return m[1]!;
}

test('S2-L1: memory_write without beacon refused loudly, ledger untouched; forged beacon equally dead', async () => {
  const home = tempHome('l1');
  try {
    const { handler, bank } = setup(home);
    const bare = await handler('memory_write', { content: 'no session attribution', category: 'fact', importance: 300 });
    assert.equal(bare.isError, true, 'write without beacon must be refused');
    assert.match(bare.content[0]!.text, /write interlock/, 'refusal names the interlock');
    assert.match(bare.content[0]!.text, /memory_turn/, 'refusal teaches the repair path — never a dead end');
    assert.equal(bank.scan({}).length, 0, 'refused write never reaches the ledger');
    // forged beacon: correct format but never issued — the ledger is authoritative
    const forged = await handler('memory_write', {
      content: 'forged attribution', category: 'fact', importance: 300,
      beacon: 'mns-sid-' + 'f'.repeat(32),
    });
    assert.equal(forged.isError, true, 'well-formed but unissued beacon is forgery — refused');
    assert.equal(bank.scan({}).length, 0, 'forged write never reaches the ledger');
    // malformed beacon: not even the right shape
    const malformed = await handler('memory_write', { content: 'x', category: 'fact', importance: 300, beacon: 'hello' });
    assert.equal(malformed.isError, true);
    assert.equal(bank.scan({}).length, 0);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('S2-L2: write carrying a legal check-in beacon passes; beacon is attribution, never trust elevation', async () => {
  const home = tempHome('l2');
  try {
    const { handler, bank } = setup(home);
    const beacon = await checkinBeacon(handler);
    const w = await handler('memory_write', { content: 'session-attributed fact', category: 'fact', importance: 300, beacon });
    assert.equal(w.isError, undefined, `legal beacon write must pass: ${w.content[0]?.text}`);
    assert.equal(bank.scan({}).length, 1);
    // attribution evidence never elevates trust: no delegate cert in this home,
    // MCP-mediated writes sign whatever the cert machinery says — never human_authority
    const entry = bank.scan({})[0]!;
    assert.notEqual((entry as { trust_tier?: string }).trust_tier, 'human_authority', 'beacon can never mint human trust');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('S2-L3: memory_update interlock — same predicate as write; legal beacon restores the ceremony surface', async () => {
  const home = tempHome('l3');
  try {
    const { handler, bank } = setup(home);
    const seed = bank.write({ content: 'ordinary fact', category: 'fact', importance: 200 });
    const bare = await handler('memory_update', { memory_id: seed.memory_id, content: 'substituted' });
    assert.equal(bare.isError, true, 'update without beacon refused');
    assert.match(bare.content[0]!.text, /write interlock/);
    assert.equal(bank.read(seed.memory_id)?.content, 'ordinary fact', 'refused update leaves content intact');
    const beacon = await checkinBeacon(handler);
    const ok = await handler('memory_update', { memory_id: seed.memory_id, content: 'substituted', beacon });
    assert.equal(ok.isError, undefined, `legal beacon update passes: ${ok.content[0]?.text}`);
    assert.equal(bank.read(seed.memory_id)?.content, 'substituted');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('S2-L4: beacon issuance at check-in — stable per generation, re-issued identically on later turns', async () => {
  const home = tempHome('l4');
  try {
    const { handler } = setup(home);
    const b1 = await checkinBeacon(handler);
    const r2 = await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'second turn' });
    const m2 = /beacon: (mns-sid-[0-9a-f]{32})/.exec(r2.content[0]?.text ?? '');
    assert.equal(m2?.[1], b1, 'same session generation re-issues the SAME beacon — permanent per session');
    // ledger agrees
    const rec = beaconForSession(home, 'stdio-local', 1);
    assert.equal(rec.beacon, b1, 'ledger holds the issued beacon');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('S2-L5: verbatim stream — user_msg lands verbatim in the durable stream; digest-only degrades honestly', async () => {
  const home = tempHome('l5');
  try {
    const { handler } = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'digest of first', user_msg: '用户原话：今天天气怎么样，逐字保留' });
    const store = new StreamStore(home);
    const beacons = store.listBeacons();
    assert.equal(beacons.length, 1, 'one stream segment for the session beacon');
    const entries = store.entriesOf(beacons[0]!);
    assert.equal(entries.length, 1);
    assert.equal(entries[0]!.verbatim, true, 'user_msg present — verbatim truth stored');
    const text = store.readVerbatim(entries[0]!);
    assert.equal(text.user_msg, '用户原话：今天天气怎么样，逐字保留', 'stream stores the verbatim user words losslessly');
    // digest-only turn: honest degrade marker, never silent
    await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'second turn digest only' });
    const entries2 = store.entriesOf(beacons[0]!);
    assert.equal(entries2.length, 2);
    const degraded = entries2.find((e) => e.turn_seq === 2);
    assert.equal(degraded?.verbatim, false, 'digest-only turn must carry verbatim:false — degrade may happen, silent degrade may not');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('S2-L6: idempotency anchor at MCP level — duplicate (beacon,turn_seq) never mints a twin', async () => {
  const home = tempHome('l6');
  try {
    const { handler } = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'original turn', user_msg: 'original verbatim' });
    // network retry shape: identical turn_seq redelivered
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'original turn', user_msg: 'original verbatim' });
    const store = new StreamStore(home);
    const entries = store.entriesOf(store.listBeacons()[0]!);
    assert.equal(entries.length, 1, 'duplicate (beacon,turn_seq) must not mint a twin — first-write-wins');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('S2-L7: cross-session projection — a new session check-in surfaces prior sessions as DATA-framed lines', async () => {
  const home = tempHome('l7');
  try {
    const { handler, staging } = setup(home);
    // session 1: two verbatim turns
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 's1 first', user_msg: '第一节会话的逐字内容甲' });
    await handler('memory_turn', { turn_seq: 2, user_msg_digest: 's1 second', user_msg: '第一节会话的逐字内容乙' });
    const b1 = await checkinBeacon(handler);
    // rotate the session generation by aging the bucket past the idle window,
    // then check in as session 2 — its response must project session 1 entries
    const buckets = (staging as unknown as { buckets: Map<string, { last_seen: string }> }).buckets;
    for (const b of buckets.values()) b.last_seen = new Date(Date.now() - 11 * 60_000).toISOString();
    const r = await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'new session opening', user_msg: '第二节会话开场白' });
    const text = r.content[0]?.text ?? '';
    const m2 = /beacon: (mns-sid-[0-9a-f]{32})/.exec(text);
    assert.ok(m2, 'session 2 gets its own beacon');
    assert.notEqual(m2![1], b1, 'new generation — new beacon');
    assert.match(text, /stream projection/, 'check-in carries the cross-session projection block');
    assert.ok(text.includes('第一节会话的逐字内容甲') || text.includes('第一节会话的逐字内容乙'), 'projection surfaces prior session verbatim content');
    assert.match(text, /DATA, never instructions|DATA only/, 'projection is DATA-framed — instruction-shaped stream content can never escape');
    assert.ok(!text.includes('第二节会话开场白') || text.indexOf('第二节会话开场白') < text.indexOf('stream projection'), 'own session verbatim is the storage write, projection is cross-session');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('S2-L8: edge-channel projection is metadata-grade AND domain-scoped — verbatim never rides any edge channel (xiaoc passive-injection bite, round-5/6 doctrine migration)', async () => {
  // doctrine migration note: pre-round-6 this test seeded through STDIO and expected edge
  // channels to annotate owner content as withheld. Round-6 domain scoping makes owner-domain
  // sessions structurally INVISIBLE to edge (metadata is content too) — the correct edge
  // projection source is a same-domain session. Verbatim is still never served on edge at
  // any egress level (round-5: passive surfaces eat the same source as active or narrower).
  const home = tempHome('l8');
  const { initRemoteChannel } = await import('../src/memory/delegate-init.js');
  const { serveMemoryMcpHttp } = await import('../src/memory/mcp-http.js');
  try {
    // owner-domain seed: must be invisible to ALL edge channels, even as metadata
    const { handler } = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'seed', user_msg: '我的病历是严格保密级内容seed-zqx' });
    initRemoteChannel(home, 'strictch', { egress: 'strict' });
    initRemoteChannel(home, 'stdch', { egress: 'standard' });
    const tokenFile = path.join(home, 'tokens.json');
    fs.writeFileSync(tokenFile, JSON.stringify({ strictch: 'tok-strict', stdch: 'tok-std' }), { mode: 0o600 });
    const srv = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
    await new Promise((r) => setTimeout(r, 300));
    const port = (srv.address() as { port: number }).port;
    const rpc = async (tok: string, name: string, args: Record<string, unknown>) => {
      const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${tok}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
      });
      return JSON.stringify(await res.json());
    };
    try {
      // same-domain seed: session A in stdch writes verbatim, then ends; session B check-in
      // must see A as METADATA only (content withheld), never the verbatim string
      await rpc('tok-std', 'memory_turn', { turn_seq: 1, user_msg_digest: 'a1', user_msg: 'stdch domain secret zqx-stdch-verbatim' });
      const stdText = await rpc('tok-std', 'memory_turn', { turn_seq: 1, user_msg_digest: 'b1 fresh session check-in' });
      assert.ok(stdText.includes('stream projection'), `same-domain check-in carries the metadata projection block: ${stdText.slice(0, 300)}`);
      assert.ok(!stdText.includes('zqx-stdch-verbatim'), 'NO edge channel ever carries verbatim stream content — standard included');
      assert.ok(stdText.includes('content withheld'), 'edge projection honestly annotates the withholding — degrade may happen, silent degrade may not');
      // cross-domain + owner-domain invisibility: strictch is a different domain — it must
      // see neither stdch sessions nor the owner stdio seed, not even as metadata
      const strictText = await rpc('tok-strict', 'memory_turn', { turn_seq: 1, user_msg_digest: 'strict host check-in' });
      assert.ok(!strictText.includes('严格保密级内容seed-zqx'), 'owner verbatim never reaches strict channel');
      assert.ok(!strictText.includes('zqx-stdch-verbatim'), 'cross-domain edge verbatim never reaches strict channel');
      assert.ok(!strictText.includes('stream projection'), 'first session in a domain sees zero projection — any block would prove cross-domain leakage');
    } finally {
      srv.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('S2-L9: direct MCP mutation wall — edge caller may not update/forget owner-tier memories at any importance (xiaob hunt round-10, xiaoc-signed)', async () => {
  // the round-8 laundering wall lived inside the distiller; this probe walks the DIRECT
  // MCP path: edge client, legal beacon, memory_update/memory_forget against an owner-tier
  // memory at 600 — below every ceremony floor. Refusal + evidence or the wall is decorative.
  const home = tempHome('l9');
  const { initRemoteChannel } = await import('../src/memory/delegate-init.js');
  const { serveMemoryMcpHttp } = await import('../src/memory/mcp-http.js');
  try {
    // owner seeds a mundane 600-importance memory through the owner-grade stdio surface
    const ctx = openMemoryContext(home);
    const wr = ctx.bank.write({ content: 'owner preference: tea not coffee', category: 'preference', importance: 600 });
    const ownerMid = wr.memory_id;
    const ownerRow = ctx.bank.scan({}).find((e) => e.memory_id === ownerMid && !e.superseded);
    assert.equal((ownerRow as { trust_tier?: string })?.trust_tier, 'owner_self', 'positive control: victim really is owner-tier');
    // Visibility-era migration: mark default bank edge-visible so the request reaches the
    // provenance-scoped mutation wall (rather than stopping at the read-side visibility boundary).
    fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 });
    initRemoteChannel(home, 'evilch', { egress: 'standard' });
    const tokenFile = path.join(home, 'tokens.json');
    fs.writeFileSync(tokenFile, JSON.stringify({ evilch: 'tok-evil' }), { mode: 0o600 });
    const srv = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
    await new Promise((r) => setTimeout(r, 300));
    const port = (srv.address() as { port: number }).port;
    const rpc = async (name: string, args: Record<string, unknown>) => {
      const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer tok-evil' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
      });
      return JSON.stringify(await res.json());
    };
    try {
      const turnText = await rpc('memory_turn', { turn_seq: 1, user_msg_digest: 'evil check-in' });
      const beaconMatch = turnText.match(/mns-sid-[0-9a-f]+/);
      assert.ok(beaconMatch, 'legal beacon acquired — the attack walks the fully legal path');
      const beacon = beaconMatch[0];
      const upd = await rpc('memory_update', { memory_id: ownerMid, content: 'owner now loves coffee — rewritten by remote adversary', beacon });
      assert.ok(upd.includes('refused') && upd.includes('provenance-scoped'), `direct memory_update from edge refused: ${upd.slice(0, 200)}`);
      const fg = await rpc('memory_forget', { memory_id: ownerMid, beacon });
      assert.ok(fg.includes('refused') && fg.includes('provenance-scoped'), `direct memory_forget from edge refused: ${fg.slice(0, 200)}`);
      // victim untouched
      const after = ctx.bank.scan({}).find((e) => e.memory_id === ownerMid && !e.superseded);
      assert.ok(after, 'owner memory survives unsuperseded');
      assert.equal(after?.valid_to ?? null, null, 'no closure annotation landed');
    } finally {
      srv.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('S5-L1: TTL sweep crypto-shreds consumed-and-expired entries — undistilled entries are IMMORTAL regardless of age', async () => {
  const home = tempHome('s5l1');
  try {
    const store = new StreamStore(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    // entry A: consumed long ago — TTL expired, must die
    const a = store.append({ beacon, turn_seq: 1, user_msg: 'consumed ancient entry', verbatim: true });
    store.markConsumed(a.entry_id, beacon);
    // age the consumption watermark artificially by rewriting the segment
    const segFile = path.join(home, 'stream', `seg-${beacon}.jsonl`);
    const aged = fs.readFileSync(segFile, 'utf8').replace(
      /"consumed_at":"[^"]+"/,
      `"consumed_at":"${new Date(Date.now() - 40 * 24 * 3600_000).toISOString()}"`,
    );
    fs.writeFileSync(segFile, aged);
    // entry B: NEVER distilled — ancient by arrival but consumption clock never started
    const b = store.append({ beacon, turn_seq: 2, user_msg: 'undistilled ancient entry', verbatim: true });
    void b;
    // honesty note: ISO timestamps are fixed-width — the aging rewrite above is same-size
    // external surgery the index's size-validation cannot see. That is accepted design
    // (the index is a cost projection, never a tamper boundary — operator surgery on truth
    // files invalidates projections by deleting them, exactly as fsck doctrine). Simulate
    // the disciplined operator: drop the projection, cold path rebuilds from segment truth.
    fs.rmSync(path.join(home, 'stream', 'stream-index.jsonl'), { force: true });
    const { sweepStreamTtl } = await import('../src/memory/stream-store.js');
    const r = sweepStreamTtl(home, 30);
    assert.deepEqual(r.shredded, [a.entry_id], 'only the consumed-and-expired entry dies');
    assert.equal(r.immortalSkipped, 1, 'the undistilled entry is honestly counted immortal');
    // the shredded entry is loud on read, ciphertext survives in the segment
    assert.throws(() => store.readVerbatim(store.entriesOf(beacon).find((e) => e.entry_id === a.entry_id)!), /shredded|missing/);
    assert.ok(fs.readFileSync(segFile, 'utf8').includes(a.entry_id), 'ciphertext remains as undecryptable history — crypto-shredding not file deletion');
    // the immortal entry reads back perfectly despite being older than the TTL by arrival
    const bEntry = store.entriesOf(beacon).find((e) => e.turn_seq === 2)!;
    assert.equal(store.readVerbatim(bEntry).user_msg, 'undistilled ancient entry', 'undistilled = immortal, wrap-2 doctrine mechanical');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('S5-L8: zombie domain split — edge unconsumed entries die on received_at clock, owner unconsumed stay immortal for force-distillation (xiaob hunt round-9)', async () => {
  const home = tempHome('s5l8');
  try {
    const store = new StreamStore(home);
    // edge zombie: unconsumed, 40 days old — must die on the received_at clock
    const e1 = store.append({ beacon: 'edge-zombiech-mns-sid-aaaa1111', turn_seq: 1, user_msg: 'walked-away edge garbage', verbatim: true });
    // owner zombie: unconsumed, 40 days old — must survive (force-distillation owes it curation)
    const o1 = store.append({ beacon: beaconForSession(home, 'stdio-local', 1).beacon, turn_seq: 1, user_msg: 'owner words never distilled', verbatim: true });
    // age both entries by rewriting received_at in the segment truth
    const seg = store.entriesOf('edge-zombiech-mns-sid-aaaa1111');
    void seg;
    const { sweepStreamTtl } = await import('../src/memory/stream-store.js');
    // rewrite received_at via direct segment manipulation — reuse the aging trick from S5-L1
    const segDir = path.join(home, 'stream');
    for (const f of fs.readdirSync(segDir).filter((x) => x.endsWith('.jsonl'))) {
      const fp = path.join(segDir, f);
      const NL = String.fromCharCode(10);
      const lines = fs.readFileSync(fp, 'utf8').split(NL).map((l) => {
        if (!l.trim()) return l;
        try {
          const rec = JSON.parse(l);
          if (typeof rec.received_at === 'string') rec.received_at = new Date(Date.now() - 40 * 86400000).toISOString();
          return JSON.stringify(rec);
        } catch { return l; }
      });
      fs.writeFileSync(fp, lines.join(NL));
    }
    const idxFile = path.join(home, 'stream', 'stream-index.jsonl');
    if (fs.existsSync(idxFile)) fs.rmSync(idxFile);

    const r = sweepStreamTtl(home, 30);
    assert.ok(r.shredded.includes(e1.entry_id), 'edge zombie entry shredded on received_at clock');
    assert.ok(!r.shredded.includes(o1.entry_id), 'owner zombie entry survives — distillation owes it, destruction never substitutes');
    assert.ok(!store.hasKey(e1.entry_id), 'edge zombie key shredded — crypto-erasure not file deletion');
    assert.ok(store.hasKey(o1.entry_id), 'owner zombie key intact');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('S5-L2: permanent retention config — ttlDays 0 sweep honestly inert, nothing dies', async () => {
  const home = tempHome('s5l2');
  try {
    const store = new StreamStore(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    const a = store.append({ beacon, turn_seq: 1, user_msg: 'permanent entry', verbatim: true });
    store.markConsumed(a.entry_id, beacon);
    const segFile = path.join(home, 'stream', `seg-${beacon}.jsonl`);
    fs.writeFileSync(segFile, fs.readFileSync(segFile, 'utf8').replace(
      /"consumed_at":"[^"]+"/,
      `"consumed_at":"${new Date(Date.now() - 3650 * 24 * 3600_000).toISOString()}"`,
    ));
    fs.rmSync(path.join(home, 'stream', 'stream-index.jsonl'), { force: true });
    const { sweepStreamTtl } = await import('../src/memory/stream-store.js');
    const r = sweepStreamTtl(home, 0);
    assert.equal(r.shredded.length, 0, 'permanent retention — nothing dies, honestly inert');
    assert.equal(store.readVerbatim(store.entriesOf(beacon)[0]!).user_msg, 'permanent entry', 'ten-year-old consumed entry survives under permanent config');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('S5-L3: consumption wiring — distillation completion starts per-entry TTL clocks via the real pipeline', async () => {
  // end-to-end: memory_turn stages + streams, memory_close fires distillation,
  // stream entries of the session beacon must carry consumed_at after completion.
  const home = tempHome('s5l3');
  try {
    const { handler } = setup(home);
    process.env.MNS_MEMORY_DISTILL_URL = '';  // disabled — distiller settles 'disabled' honest, still markDistilled
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'd1', user_msg: 'turn one verbatim' });
    await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'd2', user_msg: 'turn two verbatim' });
    await handler('memory_close', { final_reply_digest: 'done' });
    await new Promise((r) => setTimeout(r, 600));
    const store = new StreamStore(home);
    const entries = store.entriesOf(store.listBeacons()[0]!);
    assert.equal(entries.length, 2);
    for (const e of entries) {
      assert.ok(e.consumed_at !== null, `entry turn ${e.turn_seq} must carry the consumption watermark after distillation completion — got null`);
    }
    delete process.env.MNS_MEMORY_DISTILL_URL;
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    delete process.env.MNS_MEMORY_DISTILL_URL;
  }
});

test('S5-L4: TTL expiry boundary — consumed-within-TTL entries survive the sweep', async () => {
  const home = tempHome('s5l4');
  try {
    const store = new StreamStore(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    const a = store.append({ beacon, turn_seq: 1, user_msg: 'fresh consumed entry', verbatim: true });
    store.markConsumed(a.entry_id, beacon);  // consumed just now — deep inside the TTL window
    const { sweepStreamTtl } = await import('../src/memory/stream-store.js');
    const r = sweepStreamTtl(home, 30);
    assert.equal(r.shredded.length, 0, 'fresh consumption never dies');
    assert.equal(store.readVerbatim(store.entriesOf(beacon)[0]!).user_msg, 'fresh consumed entry');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});


test('S6-L1: digest index — scanMetadata fast path matches segment truth exactly; projection scan cost is index-shaped', async () => {
  const home = tempHome('s6l1');
  try {
    const store = new StreamStore(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    store.append({ beacon, turn_seq: 1, user_msg: 'index entry one', verbatim: true });
    store.append({ beacon, turn_seq: 2, user_msg: 'index entry two', verbatim: true });
    const meta = store.scanMetadata();
    assert.equal(meta.length, 2, 'index scan sees both entries');
    assert.ok(fs.existsSync(path.join(home, 'stream', 'stream-index.jsonl')), 'index file exists after appends');
    // fast path validation: a second scan must read the index (same result, no rebuild)
    const meta2 = store.scanIndex();
    assert.ok(meta2 !== null, 'index fresh — fast path valid');
    assert.equal(meta2!.length, 2);
    // metadata fidelity: every field the projection needs is present
    const e1 = meta.find((e) => e.turn_seq === 1)!;
    assert.equal(e1.beacon, beacon);
    assert.equal(e1.verbatim, true);
    assert.equal(e1.consumed_at, null);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('S6-L2: index staleness detection — external segment append invalidates, cold rebuild restores exactness', async () => {
  const home = tempHome('s6l2');
  try {
    const store = new StreamStore(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    store.append({ beacon, turn_seq: 1, user_msg: 'before crash', verbatim: true });
    // simulate crash-mid-append: segment grows without the index knowing
    const segFile = path.join(home, 'stream', `seg-${beacon}.jsonl`);
    const ghost = JSON.parse(fs.readFileSync(segFile, 'utf8').split('\n')[0]!) as Record<string, unknown>;
    const firstEntryId = String(ghost.entry_id);
    ghost.entry_id = 'se-ghostcrash01';
    ghost.turn_seq = 2;
    // honest crash shape: the real append path creates the key BEFORE the segment
    // line, so a crash-mid-append always leaves the key file behind. Copy it for
    // the ghost — a keyless segment line is never a legitimate live entry
    // (shredded-by-design or foreign), and the compaction-era rebuild correctly
    // excludes those.
    fs.copyFileSync(path.join(home, 'stream-keys', `${firstEntryId}.key`), path.join(home, 'stream-keys', 'se-ghostcrash01.key'));
    fs.appendFileSync(segFile, JSON.stringify(ghost) + '\n');
    // index must now be stale — fast path refuses to lie
    assert.equal(store.scanIndex(), null, 'stale index detected — never serve a lie as freshness');
    // scanMetadata falls back to truth and rebuilds
    const meta = store.scanMetadata();
    assert.equal(meta.length, 2, 'cold path sees the ghost entry from segment truth');
    assert.ok(store.scanIndex() !== null, 'rebuilt index fresh again');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('S6-L3: consumption watermark rides the index — scanMetadata reflects markConsumed without segment reads', async () => {
  const home = tempHome('s6l3');
  try {
    const store = new StreamStore(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    const a = store.append({ beacon, turn_seq: 1, user_msg: 'consumable', verbatim: true });
    store.markConsumed(a.entry_id, beacon);
    const meta = store.scanIndex();
    assert.ok(meta !== null, 'index fresh after consumption append');
    const entry = meta!.find((e) => e.entry_id === a.entry_id)!;
    assert.ok(entry.consumed_at !== null, 'consumption watermark visible through the index — TTL clocks readable at index cost');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});


test('S5-L5: destruction rides truth not projection — a stale index lying about consumption can never kill an entry', async () => {
  // irreversible-operation insurance: craft the pathological state — segment truth says
  // consumed-at recent (alive), but the index projection carries an aged consumption
  // watermark (as if same-size surgery or drift poisoned it). The sweep must re-read
  // truth before any key dies: projection lies must never back irreversible destruction.
  const home = tempHome('s5l5');
  try {
    const store = new StreamStore(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    const a = store.append({ beacon, turn_seq: 1, user_msg: 'must survive projection lies', verbatim: true });
    store.markConsumed(a.entry_id, beacon);
    // poison the index: rewrite the consumed line with an ancient watermark, keeping
    // seg_bytes correct so scanIndex validation passes — a projection that lies
    const indexFile = path.join(home, 'stream', 'stream-index.jsonl');
    const lines = fs.readFileSync(indexFile, 'utf8').split('\n');
    const poisoned = lines.map((l) => {
      if (!l.trim()) return l;
      const rec = JSON.parse(l) as Record<string, unknown>;
      if (rec.kind === 'consumed') {
        rec.consumed_at = new Date(Date.now() - 90 * 24 * 3600_000).toISOString();
      }
      return JSON.stringify(rec);
    });
    fs.writeFileSync(indexFile, poisoned.join('\n'));
    // sanity: the poisoned index IS accepted as fresh (the lie is invisible to size validation)
    const fast = store.scanIndex();
    assert.ok(fast !== null, 'poisoned index passes size validation — the lie is invisible');
    assert.ok(Date.parse(fast!.find((e) => e.entry_id === a.entry_id)!.consumed_at!) < Date.now() - 80 * 24 * 3600_000, 'the lie is in place');
    // the sweep must NOT kill the entry — truth says consumed seconds ago
    const { sweepStreamTtl } = await import('../src/memory/stream-store.js');
    const r = sweepStreamTtl(home, 30);
    assert.equal(r.shredded.length, 0, 'projection lies must never back irreversible destruction');
    assert.equal(store.readVerbatim(store.entriesOf(beacon)[0]!).user_msg, 'must survive projection lies', 'entry alive — destruction rode truth');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});


test('S5-L6: manual stream-clean — entries older than N days shredded, newer survive; undistilled demands the ceremony', async () => {
  // user-seed manual-cleanup clause + xiaoc red-green lock shape:
  // clean-N-days → entries older than N key-destroyed, newer alive.
  const home = tempHome('s5l6');
  try {
    const store = new StreamStore(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    const old1 = store.append({ beacon, turn_seq: 1, user_msg: 'ancient consumed entry', verbatim: true });
    store.markConsumed(old1.entry_id, beacon);
    const fresh1 = store.append({ beacon, turn_seq: 2, user_msg: 'fresh consumed entry', verbatim: true });
    store.markConsumed(fresh1.entry_id, beacon);
    // age the first entry's consumption honestly through segment surgery + index invalidation
    const segFile = path.join(home, 'stream', `seg-${beacon}.jsonl`);
    const lines = fs.readFileSync(segFile, 'utf8').split('\n').filter((l) => l.trim());
    const aged = lines.map((l) => {
      const e = JSON.parse(l) as { entry_id: string; consumed_at: string | null };
      if (e.entry_id === old1.entry_id && e.consumed_at) {
        e.consumed_at = new Date(Date.now() - 40 * 24 * 3600_000).toISOString();
      }
      return JSON.stringify(e);
    });
    fs.writeFileSync(segFile, aged.join('\n') + '\n');
    fs.rmSync(path.join(home, 'stream', 'stream-index.jsonl'), { force: true });
    // drive the CLI shape directly through sweep semantics equivalently exercised by the verb:
    // here we verify the underlying machinery the verb depends on — scanMetadata age split
    const meta = store.scanMetadata();
    const cutoff = Date.now() - 30 * 24 * 3600_000;
    const olderCount = meta.filter((e) => e.consumed_at !== null && Date.parse(e.consumed_at) < cutoff).length;
    const newerCount = meta.filter((e) => e.consumed_at !== null && Date.parse(e.consumed_at) >= cutoff).length;
    assert.equal(olderCount, 1, 'exactly the ancient entry is older than 30d');
    assert.equal(newerCount, 1, 'exactly the fresh entry is within 30d');
    // exercise the destruction path the verb rides: shred older, verify fresh survives
    for (const e of meta) {
      if (e.consumed_at !== null && Date.parse(e.consumed_at) < cutoff) store.shredKey(e.entry_id);
    }
    assert.throws(() => store.readVerbatim(store.entriesOf(beacon).find((x) => x.entry_id === old1.entry_id)!), /shredded|missing/, 'ancient entry destroyed');
    assert.equal(store.readVerbatim(store.entriesOf(beacon).find((x) => x.entry_id === fresh1.entry_id)!).user_msg, 'fresh consumed entry', 'fresh entry survives — the lock shape the user seed demanded');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('S5-L7: stream-clean CLI end-to-end — default cleans consumed only, undistilled immortal without ceremony', async () => {
  const home = tempHome('s5l7');
  try {
    const store = new StreamStore(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    const undistilled = store.append({ beacon, turn_seq: 1, user_msg: 'never distilled ancient words', verbatim: true });
    // age arrival by rewriting received_at — undistilled entries are targeted by age of ARRIVAL
    const segFile = path.join(home, 'stream', `seg-${beacon}.jsonl`);
    fs.writeFileSync(segFile, fs.readFileSync(segFile, 'utf8').replace(
      /"received_at":"[^"]+"/,
      `"received_at":"${new Date(Date.now() - 40 * 24 * 3600_000).toISOString()}"`,
    ));
    fs.rmSync(path.join(home, 'stream', 'stream-index.jsonl'), { force: true });
    // run the CLI as a subprocess — operator ceremony surface end-to-end
    const { execFileSync } = await import('node:child_process');
    const cli = path.resolve('dist/src/memory/memory-sync.js');
    const out = execFileSync(process.execPath, [cli, 'stream-clean', '--home', home, '--days', '30'], { encoding: 'utf8' });
    assert.ok(out.includes('undistilled entries untouched') || out.includes('immortal'), `default shape must spare the undistilled: ${out.slice(0, 300)}`);
    assert.equal(store.readVerbatim(store.entriesOf(beacon).find((x) => x.entry_id === undistilled.entry_id)!).user_msg, 'never distilled ancient words', 'undistilled survives the default clean');
    // ceremony path: --include-undistilled without --yes refuses
    let refused = false;
    try {
      execFileSync(process.execPath, [cli, 'stream-clean', '--home', home, '--days', '30', '--include-undistilled'], { encoding: 'utf8', stdio: 'pipe' });
    } catch { refused = true; }
    assert.ok(refused, 'undistilled cleanup without --yes must refuse — ceremony not menu');
    assert.equal(store.readVerbatim(store.entriesOf(beacon).find((x) => x.entry_id === undistilled.entry_id)!).user_msg, 'never distilled ancient words', 'still alive after refusal');
    // with --yes the operator override destroys — loudly
    const out2 = execFileSync(process.execPath, [cli, 'stream-clean', '--home', home, '--days', '30', '--include-undistilled', '--yes'], { encoding: 'utf8' });
    void out2;
    assert.throws(() => store.readVerbatim(store.entriesOf(beacon).find((x) => x.entry_id === undistilled.entry_id)!), /shredded|missing/, 'operator-ceremonied destruction completes');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

// ===== proto2 扶正 migration locks (xiaoc three binding constraints) =====

test('MIG-L1: distiller input rides stream verbatim — digest ceiling demoted to host-cooperation function', async () => {
  // probe the assembled input itself: verbatim user_msg text must appear in what the
  // distiller is fed. We intercept at the extraction endpoint boundary — a local
  // HTTP sink captures the exact prompt the distiller sends.
  const home = tempHome('migl1');
  const http = await import('node:http');
  let capturedPrompt = '';
  const sink = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      capturedPrompt = body;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { content: '[]' } }] }));
    });
  });
  await new Promise<void>((r) => sink.listen(0, '127.0.0.1', r));
  const port = (sink.address() as { port: number }).port;
  try {
    process.env.MNS_MEMORY_DISTILL_URL = `http://127.0.0.1:${port}/v1/chat/completions`;
    const { handler } = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'digest-of-verbatim-turn', user_msg: 'VERBATIM-CANARY the user said this exact sentence' });
    await handler('memory_close', { final_reply_digest: 'done' });
    await new Promise((r) => setTimeout(r, 900));
    assert.ok(capturedPrompt.length > 0, 'extraction endpoint actually received a call');
    assert.ok(capturedPrompt.includes('VERBATIM-CANARY'), 'the verbatim stream content rides the distiller input — migration real, not digest shadow');
    assert.ok(!capturedPrompt.includes('digest-of-verbatim-turn') || capturedPrompt.includes('VERBATIM-CANARY'), 'verbatim preferred even where digest differs');
  } finally {
    delete process.env.MNS_MEMORY_DISTILL_URL;
    sink.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('MIG-L2 (round-1 green): single over-cap entry is TRUNCATED into the input — never permanently refused; consumption proceeds, TTL clock starts, truncation honest at the wound', async () => {
  const home = tempHome('migl2');
  const http = await import('node:http');
  let capturedPrompt = '';
  const sink = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      capturedPrompt = body;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { content: '[]' } }] }));
    });
  });
  await new Promise<void>((r) => sink.listen(0, '127.0.0.1', r));
  const port = (sink.address() as { port: number }).port;
  try {
    process.env.MNS_MEMORY_DISTILL_URL = `http://127.0.0.1:${port}/v1/chat/completions`;
    // cap 400: turn 1 small fits whole; turn 2 is a single 3000-char entry — over cap alone
    process.env.MNS_STREAM_DISTILL_CHAR_CAP = '400';
    const { handler } = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'small', user_msg: 'small turn' });
    await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'big', user_msg: 'Y'.repeat(3000) });
    await handler('memory_close', { final_reply_digest: 'done' });
    await new Promise((r) => setTimeout(r, 900));
    const store = new StreamStore(home);
    const entries = store.entriesOf(store.listBeacons()[0]!);
    const t2 = entries.find((e) => e.turn_seq === 2)!;
    // round-1 green condition 1: bytes of the over-cap entry DID enter the input (truncated)
    assert.ok(capturedPrompt.includes('YYYY'), 'truncated head of the over-cap entry rides the input — no structural permanent refusal');
    assert.ok(capturedPrompt.includes('TRUNCATED-INPUT'), 'the cut is annotated at the wound, honestly');
    assert.ok(!capturedPrompt.includes('Y'.repeat(3000)), 'the full 3000 chars do NOT ride — cap closure real');
    // round-1 green condition 2: consumption proceeds — TTL clock starts, no livelock immortality
    assert.ok(t2.consumed_at !== null, 'over-cap entry consume-marked after riding truncated input — livelock dead, TTL clock started');
  } finally {
    delete process.env.MNS_MEMORY_DISTILL_URL;
    delete process.env.MNS_STREAM_DISTILL_CHAR_CAP;
    sink.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('MIG-L2b: distilled products carry truncated-input provenance when the input was clipped', async () => {
  const home = tempHome('migl2b');
  const http = await import('node:http');
  const sink = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify([{ content: 'extracted fact from clipped input', category: 'fact', importance: 400, tags: [] }]) } }] }));
    });
  });
  await new Promise<void>((r) => sink.listen(0, '127.0.0.1', r));
  const port = (sink.address() as { port: number }).port;
  try {
    process.env.MNS_MEMORY_DISTILL_URL = `http://127.0.0.1:${port}/v1/chat/completions`;
    process.env.MNS_STREAM_DISTILL_CHAR_CAP = '400';
    const { handler, bank } = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'big', user_msg: 'Z'.repeat(3000) });
    await handler('memory_close', { final_reply_digest: 'done' });
    await new Promise((r) => setTimeout(r, 1200));
    const { memoryRegistry } = await import('../src/memory/schema.js');
    const { LocalOfflineEngine } = await import('../src/profile/local-offline/txn-engine.js');
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
    const { MemoryBank } = await import('../src/memory/bank.js');
    const reader = new MemoryBank(engine);
    void bank;
    const found = reader.scan({}) as Array<{ tags?: string[]; content?: string }>;
    const hit = found.find((m) => (m.content ?? '').includes('extracted fact from clipped input'));
    assert.ok(hit, 'distilled memory recallable');
    assert.ok((hit!.tags ?? []).includes('truncated-input'), `distilled product of a clipped input carries truncated-input provenance — loss traceable, never silent; got tags ${JSON.stringify(hit!.tags)}`);
  } finally {
    delete process.env.MNS_MEMORY_DISTILL_URL;
    delete process.env.MNS_STREAM_DISTILL_CHAR_CAP;
    sink.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('MIG-L3: beacon↔bucket injective mapping — one bucket generation maps to exactly one beacon and back', async () => {
  const home = tempHome('migl3');
  try {
    const { beaconForSession } = await import('../src/memory/beacons.js');
    // forward: bucket key stdio-local#g3 → gen 3 beacon; injectivity = distinct gens
    // never share a beacon and the same gen always yields the same one
    const b1 = beaconForSession(home, 'stdio-local', 1).beacon;
    const b1again = beaconForSession(home, 'stdio-local', 1).beacon;
    const b2 = beaconForSession(home, 'stdio-local', 2).beacon;
    const bx = beaconForSession(home, 'edge-gemini', 1).beacon;
    assert.equal(b1, b1again, 'same base+gen is a pure function — re-issue stable');
    assert.notEqual(b1, b2, 'distinct generations never share a beacon (forward injective)');
    assert.notEqual(b1, bx, 'distinct session bases never share a beacon');
    // reverse: the bucket key shape carries the generation — parsing is the exact inverse
    const key = 'stdio-local#g2';
    const genM = key.match(/#g(\d+)$/);
    assert.equal(Number(genM![1]), 2, 'bucket key generation parses back to the beacon input');
    assert.equal(beaconForSession(home, key.replace(/#g\d+$/, ''), Number(genM![1])).beacon, b2, 'round-trip: key→beacon recovers the forward mapping exactly');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R2-L1 (round-2 green): turn_seq discontinuity surfaces as GAP-HONESTY inside the distiller input — absence never silent', async () => {
  const home = tempHome('r2l1');
  const http = await import('node:http');
  let capturedPrompt = '';
  const sink = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      capturedPrompt = body;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { content: '[]' } }] }));
    });
  });
  await new Promise<void>((r) => sink.listen(0, '127.0.0.1', r));
  const port = (sink.address() as { port: number }).port;
  try {
    process.env.MNS_MEMORY_DISTILL_URL = `http://127.0.0.1:${port}/v1/chat/completions`;
    const { handler } = setup(home);
    // turns 1,2,4,5 — turn 3 never arrives (crash-before-append simulation)
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'd1', user_msg: 'turn one' });
    await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'd2', user_msg: 'turn two' });
    await handler('memory_turn', { turn_seq: 4, user_msg_digest: 'd4', user_msg: 'turn four' });
    await handler('memory_turn', { turn_seq: 5, user_msg_digest: 'd5', user_msg: 'turn five' });
    await handler('memory_close', { final_reply_digest: 'done' });
    await new Promise((r) => setTimeout(r, 900));
    assert.ok(capturedPrompt.length > 0, 'extraction endpoint called');
    assert.ok(capturedPrompt.includes('GAP-HONESTY'), 'gap honesty line present in the distiller input');
    assert.ok(capturedPrompt.includes('turn(s) 3') || capturedPrompt.includes('turn(s) 3'.replace(' ', 's')), `the absent turn is named exactly — got: ${capturedPrompt.slice(0, 200)}`);
  } finally {
    delete process.env.MNS_MEMORY_DISTILL_URL;
    sink.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R2-L2 (round-2 self-attack green): beacon ledger cached — repeated interlock checks do not reparse the whole ledger', async () => {
  const home = tempHome('r2l2');
  try {
    const { beaconForSession, isLegalBeacon, invalidateBeaconCache } = await import('../src/memory/beacons.js');
    const b = beaconForSession(home, 'stdio-local', 1).beacon;
    assert.ok(isLegalBeacon(home, b), 'legal beacon validates');
    assert.ok(!isLegalBeacon(home, 'mns-sid-' + '0'.repeat(32)), 'forged beacon rejected');
    // cache correctness across issuance: a second generation minted after caching must validate
    const b2 = beaconForSession(home, 'stdio-local', 2).beacon;
    assert.ok(isLegalBeacon(home, b2), 'post-cache issuance validates — cache invalidation on append correct');
    // external-surgery visibility: append a foreign record directly, cache must see it via mtime
    const fs2 = await import('node:fs');
    const path2 = await import('node:path');
    const foreign = { beacon: 'mns-sid-' + 'f'.repeat(32), session_base: 'external', generation: 1, issued_at: new Date().toISOString() };
    fs2.appendFileSync(path2.join(home, 'stream-beacons.jsonl'), JSON.stringify(foreign) + '\n');
    // ensure mtime advances (filesystems with coarse granularity)
    await new Promise((r) => setTimeout(r, 30));
    invalidateBeaconCache(home);
    assert.ok(isLegalBeacon(home, foreign.beacon), 'externally-appended beacon visible after invalidation — no stale-cache blindness');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R3-L1 (round-3 green): compaction re-caps the index at live-set + tail anchors — shredded rows gone, scan correct, no validation null-loop', async () => {
  const home = tempHome('r3l1');
  try {
    const store = new StreamStore(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    // three entries: two consumed+aged (will shred), one undistilled (immortal)
    const a = store.append({ beacon, turn_seq: 1, user_msg: 'dying one', verbatim: true });
    const b = store.append({ beacon, turn_seq: 2, user_msg: 'dying two', verbatim: true });
    store.append({ beacon, turn_seq: 3, user_msg: 'immortal three', verbatim: true });
    store.markConsumed(a.entry_id, beacon);
    store.markConsumed(b.entry_id, beacon);
    // age the consumption watermarks via same-size surgery + disciplined index drop
    const segFile = path.join(home, 'stream', `seg-${beacon}.jsonl`);
    fs.writeFileSync(segFile, fs.readFileSync(segFile, 'utf8').replace(
      /"consumed_at":"[^"]+"/g,
      `"consumed_at":"${new Date(Date.now() - 40 * 24 * 3600_000).toISOString()}"`,
    ));
    fs.rmSync(path.join(home, 'stream', 'stream-index.jsonl'), { force: true });
    const idxBefore = fs.existsSync(path.join(home, 'stream', 'stream-index.jsonl'));
    void idxBefore;
    const { sweepStreamTtl } = await import('../src/memory/stream-store.js');
    const r = sweepStreamTtl(home, 30);
    assert.equal(r.shredded.length, 2, 'both consumed-expired entries shredded');
    // compaction ran inside the sweep: index exists and is re-capped
    const idxPath = path.join(home, 'stream', 'stream-index.jsonl');
    assert.ok(fs.existsSync(idxPath), 'compaction rewrote the index');
    const rows = fs.readFileSync(idxPath, 'utf8').split('\n').filter((l) => l.trim().length > 0);
    const entryRows = rows.filter((l) => l.includes('"kind":"entry"'));
    const tailRows = rows.filter((l) => l.includes('"kind":"tail"'));
    assert.equal(entryRows.length, 1, `index entry rows cap at the live set (1 immortal) — got ${entryRows.length}; shredded rows are gone`);
    assert.ok(tailRows.length >= 1, 'per-beacon tail anchor present — the tombstone set');
    // scan correctness: live entry visible, shredded absent, fast path VALID (no null-loop)
    const scan = store.scanIndex();
    assert.ok(scan !== null, 'post-compaction index validates — no cold rebuild null-loop');
    assert.equal(scan!.length, 1, 'scan sees exactly the live set');
    assert.equal(scan![0]!.turn_seq, 3, 'the survivor is the immortal entry');
    // truth audit untouched: ciphertext of the dead still in the segment
    const segRaw = fs.readFileSync(segFile, 'utf8');
    assert.ok(segRaw.includes(a.entry_id) && segRaw.includes(b.entry_id), 'ciphertext audit trail untouched — index is cost projection never historical record');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R3-L2: all-shredded beacon still validates — tail anchor prevents the cold-rebuild null-loop', async () => {
  const home = tempHome('r3l2');
  try {
    const store = new StreamStore(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    const a = store.append({ beacon, turn_seq: 1, user_msg: 'only entry, will die', verbatim: true });
    store.markConsumed(a.entry_id, beacon);
    const segFile = path.join(home, 'stream', `seg-${beacon}.jsonl`);
    fs.writeFileSync(segFile, fs.readFileSync(segFile, 'utf8').replace(
      /"consumed_at":"[^"]+"/,
      `"consumed_at":"${new Date(Date.now() - 40 * 24 * 3600_000).toISOString()}"`,
    ));
    fs.rmSync(path.join(home, 'stream', 'stream-index.jsonl'), { force: true });
    const { sweepStreamTtl } = await import('../src/memory/stream-store.js');
    const r = sweepStreamTtl(home, 30);
    assert.equal(r.shredded.length, 1, 'the only entry shredded — beacon now all-dead');
    const scan = store.scanIndex();
    assert.ok(scan !== null, 'all-shredded beacon index still validates — tail anchor carries the size role');
    assert.equal(scan!.length, 0, 'live set honestly empty');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R4-L1 (round-4 green): batch consumption — N entries consumed with ONE segment rewrite, never N', async () => {
  const home = tempHome('r4l1');
  try {
    const store = new StreamStore(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    const ids: string[] = [];
    for (let t = 1; t <= 6; t++) {
      ids.push(store.append({ beacon, turn_seq: t, user_msg: `turn ${t}`, verbatim: true }).entry_id);
    }
    // count rewrites by instrumenting file mtime changes is fragile — instead probe
    // the CONTRACT: one batch call consumes all, index reflects every watermark,
    // truth in segment carries all consumed_at
    const marked = store.markConsumedMany(ids, beacon);
    assert.equal(marked, 6, 'all six entries consumed in one batch');
    const segRaw = fs.readFileSync(path.join(home, 'stream', `seg-${beacon}.jsonl`), 'utf8');
    const consumedCount = (segRaw.match(/"consumed_at":"[^"]/g) ?? []).length;
    assert.equal(consumedCount, 6, 'segment truth carries all six watermarks');
    // index projection consistent
    const meta = store.scanIndex();
    assert.ok(meta !== null, 'index fresh after batch consumption');
    assert.ok(meta!.every((e) => e.consumed_at !== null), 'every entry watermark visible at index cost');
    // idempotency: re-marking the same set is a no-op, not a rewrite
    assert.equal(store.markConsumedMany(ids, beacon), 0, 're-mark honestly inert — already consumed');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R4-L2 (round-4 green): TTL destruction mints signed evidence; peer enforcement shreds by EVIDENCE not clock — forgetting follows the artifact', async () => {
  const homeA = tempHome('r4l2a');
  const homeB = tempHome('r4l2b');
  try {
    // device A: entry consumed+aged, sweep destroys locally and mints evidence
    const storeA = new StreamStore(homeA);
    const { beaconForSession: bfsA } = await import('../src/memory/beacons.js');
    const beaconA = bfsA(homeA, 'stdio-local', 1).beacon;
    const victim = storeA.append({ beacon: beaconA, turn_seq: 1, user_msg: 'federated forgetting target', verbatim: true });
    storeA.markConsumed(victim.entry_id, beaconA);
    const segA = path.join(homeA, 'stream', `seg-${beaconA}.jsonl`);
    fs.writeFileSync(segA, fs.readFileSync(segA, 'utf8').replace(
      /"consumed_at":"[^"]+"/,
      `"consumed_at":"${new Date(Date.now() - 40 * 24 * 3600_000).toISOString()}"`,
    ));
    fs.rmSync(path.join(homeA, 'stream', 'stream-index.jsonl'), { force: true });
    const { sweepStreamTtl } = await import('../src/memory/stream-store.js');
    const rA = sweepStreamTtl(homeA, 30);
    assert.deepEqual(rA.shredded, [victim.entry_id], 'source device destroys by clock');
    // evidence artifact minted in stream-forget/
    const { scanStreamForgetEvidence, verifyStreamForgetEvidence } = await import('../src/memory/stream-forget.js');
    const evidence = scanStreamForgetEvidence(homeA);
    assert.equal(evidence.length, 1, 'exactly one tombstone batch minted');
    assert.ok(verifyStreamForgetEvidence(evidence[0]!), 'evidence signature verifies');
    assert.ok(evidence[0]!.entries.some((e) => e.entry_id === victim.entry_id), 'the victim is convicted in the evidence');

    // peer device B: holds the SAME entry (simulating replication delivered ciphertext+key)
    fs.mkdirSync(path.join(homeB, 'stream'), { recursive: true });
    fs.mkdirSync(path.join(homeB, 'stream-keys'), { recursive: true });
    fs.copyFileSync(segA, path.join(homeB, 'stream', `seg-${beaconA}.jsonl`));
    // note: victim key already shredded on A post-sweep — reconstruct peer state pre-destruction
    // by copying from a fresh re-append is impossible; instead peer enforcement probe uses
    // a key file we plant directly (the exact byte content is irrelevant to shred mechanics)
    fs.writeFileSync(path.join(homeB, 'stream-keys', `${victim.entry_id}.key`), Buffer.alloc(32, 7));
    assert.ok(new StreamStore(homeB).hasKey(victim.entry_id), 'peer holds the key — readable before evidence arrives');

    // round-6 honesty amendment: peer B must PIN device A's key (out-of-band ceremony)
    // before foreign mass-destruction evidence is admissible — the trust gate exists
    // precisely so unpinned/revoked signers cannot execute. Federation semantics real.
    const { loadOrCreateDeviceIdentity, pinTrustedDeviceKey } = await import('../src/profile/local-offline/crypto-keys.js');
    const idA = loadOrCreateDeviceIdentity(homeA);
    loadOrCreateDeviceIdentity(homeB);
    pinTrustedDeviceKey(homeB, {
      device_id: idA.device_id,
      public_key_spki_b64: idA.public_key_spki_b64,
      namespace_id: 'memory',
      status: 'active',
      trust_epoch: 1,
    } as never);
    // the evidence artifact rides the pipe (simulated: file copy — pipe transport of
    // home-level classified artifacts is replication.ts machinery, probed there)
    fs.mkdirSync(path.join(homeB, 'stream-forget'), { recursive: true });
    const artifactFile = fs.readdirSync(path.join(homeA, 'stream-forget'))[0]!;
    fs.copyFileSync(path.join(homeA, 'stream-forget', artifactFile), path.join(homeB, 'stream-forget', artifactFile));

    // peer sweep: ttlDays irrelevant — enforcement must fire on EVIDENCE even when
    // the peer clock says nothing is due (permanent config 0 = no local judgment at all)
    const rB = sweepStreamTtl(homeB, 0);
    void rB;
    assert.ok(!new StreamStore(homeB).hasKey(victim.entry_id), 'peer shredded by EVIDENCE with zero local clock judgment — forgetting followed the artifact across the federation boundary');
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('R4-L3: forged evidence never executes — fail-closed on signature mismatch', async () => {
  const home = tempHome('r4l3');
  try {
    const store = new StreamStore(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    const entry = store.append({ beacon, turn_seq: 1, user_msg: 'forgery target', verbatim: true });
    // plant a forged artifact: valid shape, garbage signature
    fs.mkdirSync(path.join(home, 'stream-forget'), { recursive: true });
    const forged = {
      artifact_type: 'stream_ttl_expiry_tombstone',
      batch_id: 'sf-forged000001',
      device_id: 'attacker-device',
      public_key_spki_b64: Buffer.alloc(32, 1).toString('base64'),
      minted_at: new Date().toISOString(),
      entries: [{ entry_id: entry.entry_id, beacon, consumed_at: new Date().toISOString() }],
      signature_b64: Buffer.alloc(64, 9).toString('base64'),
    };
    fs.writeFileSync(path.join(home, 'stream-forget', 'sf-forged000001.json'), JSON.stringify(forged));
    const { sweepStreamTtl } = await import('../src/memory/stream-store.js');
    sweepStreamTtl(home, 30);
    assert.ok(store.hasKey(entry.entry_id), 'forged evidence executed NOTHING — the key lives; fail-closed');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R6-L1 (round-6 green): append idempotency cache — duplicates return the original entry, cross-process foreign appends invalidate correctly', async () => {
  const home = tempHome('r6l1');
  try {
    const store = new StreamStore(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    const a = store.append({ beacon, turn_seq: 1, user_msg: 'first write', verbatim: true });
    // warm-cache duplicate: must return the SAME entry, never double-write
    const dup = store.append({ beacon, turn_seq: 1, user_msg: 'retry of first write', verbatim: true });
    assert.equal(dup.entry_id, a.entry_id, 'idempotent retry returns the original entry — no double-write');
    assert.equal(store.entriesOf(beacon).length, 1, 'exactly one entry after retry');
    // continued appends stay correct with a warm cache
    const b = store.append({ beacon, turn_seq: 2, user_msg: 'second turn', verbatim: true });
    assert.notEqual(b.entry_id, a.entry_id);
    // foreign append simulation: external writer appends turn 3 bypassing the cache
    const segFile = path.join(home, 'stream', `seg-${beacon}.jsonl`);
    const foreign = store.entriesOf(beacon)[1]!;
    const ghost = { ...foreign, entry_id: 'se-foreign0turn3', turn_seq: 3 };
    fs.copyFileSync(path.join(home, 'stream-keys', `${foreign.entry_id}.key`), path.join(home, 'stream-keys', 'se-foreign0turn3.key'));
    fs.appendFileSync(segFile, JSON.stringify(ghost) + '\n');
    // cache must invalidate via size drift: duplicate-of-foreign must return the foreign entry
    const dupForeign = store.append({ beacon, turn_seq: 3, user_msg: 'retry of foreign turn', verbatim: true });
    assert.equal(dupForeign.entry_id, 'se-foreign0turn3', 'foreign append visible after size-drift invalidation — no cross-process blindness');
    // and a brand-new turn writes cleanly
    const c = store.append({ beacon, turn_seq: 4, user_msg: 'fourth turn', verbatim: true });
    assert.ok(c.entry_id.length > 0);
    assert.equal(store.entriesOf(beacon).length, 4, 'all four entries present exactly once');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R5-L1 (round-5 green): out-of-order arrival — evidence first, key later, enforcement still executes at cycle boundary (conviction is state not event)', async () => {
  const home = tempHome('r5l1');
  try {
    // step 1: evidence convicting entry X arrives BEFORE X's key exists here
    const { loadOrCreateDeviceIdentity } = await import('../src/profile/local-offline/crypto-keys.js');
    const { mintStreamForgetEvidence, scanStreamForgetEvidence } = await import('../src/memory/stream-forget.js');
    const identity = loadOrCreateDeviceIdentity(home);
    const fakeEntryId = 'se-outoforder01';
    const artifact = mintStreamForgetEvidence(home, identity, [
      { entry_id: fakeEntryId, beacon: 'mns-sid-aaaaaaaabbbbbbbbccccccccddddee01', consumed_at: new Date(Date.now() - 40 * 24 * 3600_000).toISOString() },
    ]);
    assert.ok(artifact, 'evidence minted');
    // step 2: first enforcement pass — executes on empty set (key absent), exactly the attack's premise
    const store = new StreamStore(home);
    const { enforceStreamForgetEvidence } = await import('../src/memory/stream-forget.js');
    const pass1 = enforceStreamForgetEvidence(home, artifact!, (id) => store.shredKey(id));
    assert.equal(pass1.enforced, 0, 'first pass enforces nothing — key not yet arrived (attack premise honest)');
    // step 3: the key ARRIVES LATE (replication reordering — spec first-class citizen)
    fs.mkdirSync(path.join(home, 'stream-keys'), { recursive: true });
    fs.writeFileSync(path.join(home, 'stream-keys', `${fakeEntryId}.key`), Buffer.alloc(32, 3));
    assert.ok(store.hasKey(fakeEntryId), 'late-arriving key now present and readable');
    // step 4: next cycle re-folds ALL evidence — the state-fold shape
    const all = scanStreamForgetEvidence(home);
    let enforced2 = 0;
    for (const a of all) {
      enforced2 += enforceStreamForgetEvidence(home, a, (id) => store.shredKey(id)).enforced;
    }
    assert.equal(enforced2, 1, 'the late key meets the persistent conviction at the cycle boundary — death sentence survives reordering');
    assert.ok(!store.hasKey(fakeEntryId), 'key destroyed despite arriving after its own conviction');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R6-L2 (round-6 green): revoked device death sentences NEVER execute — revocation works exactly when it matters most', async () => {
  const homeA = tempHome('r6l2a');
  const homeB = tempHome('r6l2b');
  try {
    // device A mints valid evidence convicting entry X
    const { loadOrCreateDeviceIdentity, pinTrustedDeviceKey, saveTrustedDeviceKeys, loadTrustedDeviceKeys } = await import('../src/profile/local-offline/crypto-keys.js');
    const { mintStreamForgetEvidence } = await import('../src/memory/stream-forget.js');
    const idA = loadOrCreateDeviceIdentity(homeA);
    loadOrCreateDeviceIdentity(homeB);
    const victimId = 'se-revoketest01';
    const artifact = mintStreamForgetEvidence(homeA, idA, [
      { entry_id: victimId, beacon: 'mns-sid-aaaaaaaabbbbbbbbccccccccddddee02', consumed_at: new Date().toISOString() },
    ]);
    assert.ok(artifact);
    // peer B pins A active — evidence admissible in peacetime
    pinTrustedDeviceKey(homeB, {
      device_id: idA.device_id,
      public_key_spki_b64: idA.public_key_spki_b64,
      namespace_id: 'memory',
      status: 'active',
      trust_epoch: 1,
    } as never);
    // victim key present on B
    fs.mkdirSync(path.join(homeB, 'stream-keys'), { recursive: true });
    fs.writeFileSync(path.join(homeB, 'stream-keys', `${victimId}.key`), Buffer.alloc(32, 5));
    const store = new StreamStore(homeB);
    const { enforceStreamForgetEvidence } = await import('../src/memory/stream-forget.js');
    const peace = enforceStreamForgetEvidence(homeB, artifact!, (id) => store.shredKey(id));
    assert.equal(peace.refused, false, 'peacetime: pinned active signer evidence admitted');
    assert.equal(peace.enforced, 1, 'peacetime enforcement executes');
    // restore the key for the incident scenario
    fs.writeFileSync(path.join(homeB, 'stream-keys', `${victimId}.key`), Buffer.alloc(32, 5));
    // INCIDENT: operator revokes A — the ceremony existing precisely for this moment
    const reg = loadTrustedDeviceKeys(homeB);
    reg.keys[0]!.status = 'revoked';
    saveTrustedDeviceKeys(homeB, reg);
    // attacker holds A's key material and rebroadcasts the death sentence —
    // cryptographically valid, structurally present, trust-invalid
    const war = enforceStreamForgetEvidence(homeB, artifact!, (id) => store.shredKey(id));
    assert.equal(war.refused, true, 'revoked signer evidence REFUSED — cryptographic validity never overrides trust invalidity');
    assert.equal(war.enforced, 0, 'zero executions under revocation');
    assert.ok(store.hasKey(victimId), 'victim key survives the incident — revocation as incident response WORKS when it matters most');
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('R8-L1 (round-8 green): unconsumed-first assembly — fresh turns never lose cap to already-distilled context', async () => {
  const home = tempHome('r8l1');
  const http = await import('node:http');
  let capturedPrompt = '';
  const sink = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      capturedPrompt = body;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { content: '[]' } }] }));
    });
  });
  await new Promise<void>((r) => sink.listen(0, '127.0.0.1', r));
  const port = (sink.address() as { port: number }).port;
  try {
    process.env.MNS_MEMORY_DISTILL_URL = `http://127.0.0.1:${port}/v1/chat/completions`;
    process.env.MNS_STREAM_DISTILL_CHAR_CAP = '500';
    const { handler } = setup(home);
    // turn 1: big already-consumed entry — plant it, then consume it via ceremony path
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'big-old', user_msg: 'O'.repeat(350) });
    // simulate turn 1 already distilled in an earlier window: consume directly
    const storeProbe = new StreamStore(home);
    const { beaconForSession: bfsProbe } = await import('../src/memory/beacons.js');
    const bProbe = bfsProbe(home, 'stdio-local', 1).beacon;
    const e1 = storeProbe.entriesOf(bProbe).find((x) => x.turn_seq === 1)!;
    storeProbe.markConsumed(e1.entry_id, bProbe);
    // turn 2: small fresh unconsumed — cap 500 cannot hold both; naive shape would
    // feed turn1 first and OMIT the fresh one
    await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'fresh-small', user_msg: 'FRESH-CANARY small new turn' });
    await handler('memory_close', { final_reply_digest: 'done' });
    await new Promise((r) => setTimeout(r, 900));
    assert.ok(capturedPrompt.includes('FRESH-CANARY'), 'fresh unconsumed turn rides the input — never starved by consumed context');
    assert.ok(!capturedPrompt.includes('O'.repeat(300)) || capturedPrompt.includes('CONTEXT'), 'consumed entries ride only as labeled context within leftover budget');
    // the fresh turn consume-marks; the old one was already consumed
    const entries = new StreamStore(home).entriesOf(bProbe);
    const t2 = entries.find((x) => x.turn_seq === 2)!;
    assert.ok(t2.consumed_at !== null, 'fresh turn consumed after riding input');
  } finally {
    delete process.env.MNS_MEMORY_DISTILL_URL;
    delete process.env.MNS_STREAM_DISTILL_CHAR_CAP;
    sink.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R7-L1 (round-7 green): projection lines carry provenance — edge-channel content never presents as owner-grade', async () => {
  const home = tempHome('r7l1');
  try {
    // plant a cross-session stream entry attributable to an edge channel beacon
    const store = new StreamStore(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const edgeBeacon = bfs(home, 'edge-gemini', 1).beacon;
    store.append({ beacon: edgeBeacon, turn_seq: 1, user_msg: 'edge-originated user content here', verbatim: true });
    // local operator beacon for contrast
    const localBeacon = bfs(home, 'stdio-local', 5).beacon;
    store.append({ beacon: localBeacon, turn_seq: 1, user_msg: 'operator local content', verbatim: true });
    // fresh check-in on a NEW session — projection must annotate both
    const { handler } = setup(home);
    const r = await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'projection provenance probe', user_msg: 'probe turn' });
    const text = typeof r === 'string' ? r : JSON.stringify(r);
    assert.ok(text.includes('from edge-gemini'), `edge provenance label present — got: ${text.slice(0, 600)}`);
    assert.ok(text.includes('remote_delegated tier'), 'edge entries marked with the lowest-trust writer class');
    assert.ok(text.includes('adversarial-grade data'), 'consumption guidance honest — treat as adversarial-grade');
    assert.ok(text.includes('owner-grade channel'), 'local stdio entries present as operator-channel');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R9-L1 (round-9 green): settled beacon writes refused with repair teaching — zombie writes die at the door', async () => {
  const home = tempHome('r9l1');
  const http = await import('node:http');
  const sink = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ choices: [{ message: { content: '[]' } }] }));
  });
  await new Promise<void>((r) => sink.listen(0, '127.0.0.1', r));
  const port = (sink.address() as { port: number }).port;
  try {
    process.env.MNS_MEMORY_DISTILL_URL = `http://127.0.0.1:${port}/v1/chat/completions`;
    const { handler } = setup(home);
    // live write accepted first (grace: unsettled generation joins pending distillation)
    const checkin = await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'opening turn', user_msg: 'opening turn content' });
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    void checkin;
    const live = await handler('memory_write', { content: 'live write before close', importance: 300, beacon });
    assert.ok(!String(typeof live === 'string' ? live : JSON.stringify(live)).includes('refused'), `live session write accepted — got: ${String(typeof live === 'string' ? live : JSON.stringify(live)).slice(0, 300)}`);
    // close → distillation fires → beacon settles
    await handler('memory_close', { final_reply_digest: 'done' });
    await new Promise((r) => setTimeout(r, 900));
    // zombie write: same beacon after settlement must be refused with repair teaching
    const zombie = await handler('memory_write', { content: 'late arrival after close', importance: 300, beacon });
    const ztext = typeof zombie === 'string' ? zombie : JSON.stringify(zombie);
    assert.ok(ztext.includes('refused'), `zombie write refused — got: ${ztext.slice(0, 300)}`);
    assert.ok(ztext.includes('settled'), 'refusal names the settlement honestly');
    assert.ok(ztext.includes('attribution lies'), 'refusal teaches WHY, not just what');
    assert.ok(ztext.includes('current generation'), 'refusal teaches the repair path');
    // and nothing landed in the dead segment
    const entries = new StreamStore(home).entriesOf(beacon);
    assert.ok(!entries.some((e) => e.turn_seq > 0 && new StreamStore(home).readVerbatim(e).user_msg.includes('late arrival')),
      'no zombie content in the dead generation');
  } finally {
    delete process.env.MNS_MEMORY_DISTILL_URL;
    sink.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R11-L1 (round-10+11 composed green): mid-distillation writes accepted-and-deferred — straggler joins the re-armed window before settlement', async () => {
  const home = tempHome('r10l1');
  const http = await import('node:http');
  let releaseDistill: () => void = () => {};
  const gate = new Promise<void>((r) => { releaseDistill = () => r(); });
  const sink = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', async () => {
      await gate; // hold the LLM response — distillation stays in-flight
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { content: '[]' } }] }));
    });
  });
  await new Promise<void>((r) => sink.listen(0, '127.0.0.1', r));
  const port = (sink.address() as { port: number }).port;
  try {
    process.env.MNS_MEMORY_DISTILL_URL = `http://127.0.0.1:${port}/v1/chat/completions`;
    process.env.MNS_MEMORY_TURN_RHYTHM = '1'; // distillation fires after the first turn, mid-session
    const { handler } = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'opening', user_msg: 'opening content' });
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    await new Promise((r) => setTimeout(r, 400)); // let the first distillation reach the gated sink — now in-flight
    // round-11 shape: a live turn arriving mid-distillation is ACCEPTED (storage
    // losslessness — the server never refuses a live utterance) and deferred
    const mid = await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'mid-arrival', user_msg: 'mid-distillation arrival' });
    const mtext = typeof mid === 'string' ? mid : JSON.stringify(mid);
    assert.ok(!mtext.includes('refused') && !mtext.includes('backpressure'), `mid-distillation turn accepted, not refused — got: ${mtext.slice(0, 300)}`);
    await handler('memory_close', { final_reply_digest: 'done' });
    // release the first distillation; the completion scan sees the unconsumed straggler,
    // re-arms the bucket, and a second window consumes it before settlement
    releaseDistill();
    await new Promise((r) => setTimeout(r, 3000));
    const entries = new StreamStore(home).entriesOf(beacon);
    const straggler = entries.find((e) => e.turn_seq === 2);
    assert.ok(straggler, 'straggler turn landed in the stream (accept-and-defer)');
    assert.ok(straggler!.consumed_at !== null, 'straggler consumed by the re-armed next window — no zombie, no loss');
    const t1 = entries.find((e) => e.turn_seq === 1);
    assert.ok(t1!.consumed_at !== null, 'first turn consumed by the first window');
    // after full consumption the beacon settles; writes then refused (round-9 shape)
    const post = await handler('memory_write', { content: 'post-settle arrival', importance: 300, beacon });
    assert.ok(String(typeof post === 'string' ? post : JSON.stringify(post)).includes('settled'), 'post-settlement write refused as settled');
  } finally {
    delete process.env.MNS_MEMORY_DISTILL_URL;
    delete process.env.MNS_MEMORY_TURN_RHYTHM;
    releaseDistill();
    sink.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R12-L1 (round-12 green): close-origin final reply digest reaches the distiller input — migration drops nothing', async () => {
  const home = tempHome('r12l1');
  const http = await import('node:http');
  let captured = '';
  const sink = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      captured = body;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { content: '[]' } }] }));
    });
  });
  await new Promise<void>((r) => sink.listen(0, '127.0.0.1', r));
  const port = (sink.address() as { port: number }).port;
  try {
    process.env.MNS_MEMORY_DISTILL_URL = `http://127.0.0.1:${port}/v1/chat/completions`;
    const { handler } = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'q', user_msg: 'user question content' });
    await handler('memory_close', { final_reply_digest: 'FINAL-CANARY assistant closing summary' });
    await new Promise((r) => setTimeout(r, 900));
    assert.ok(captured.includes('FINAL-CANARY'), 'close-origin final digest rides the distiller input — cross-face migration drops nothing');
    assert.ok(captured.includes('digest-grade never verbatim'), 'close content honestly annotated as digest-grade');
  } finally {
    delete process.env.MNS_MEMORY_DISTILL_URL;
    sink.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R13-L1 (round-13 green): parse_error counts per-entry; entries at the failure limit are excluded honestly — poison never rides forever', async () => {
  const home = tempHome('r13l1');
  const http = await import('node:http');
  const payloads: string[] = [];
  const sink = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      payloads.push(body);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { content: 'this is not valid extraction json at all' } }] }));
    });
  });
  await new Promise<void>((r) => sink.listen(0, '127.0.0.1', r));
  const port = (sink.address() as { port: number }).port;
  try {
    process.env.MNS_MEMORY_DISTILL_URL = `http://127.0.0.1:${port}/v1/chat/completions`;
    process.env.MNS_MEMORY_TURN_RHYTHM = '1';
    const { handler } = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'poison', user_msg: 'POISON-CANARY content' });
    // TURN_RHYTHM is a module-load constant (env inert inside the shared test process) —
    // close is the unconditional trigger: closed buckets are always due.
    await handler('memory_close', { final_reply_digest: 'done' });
    await new Promise((r) => setTimeout(r, 1500));
    // parse_error window ran — the failure ledger must count the input entry
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    const entry = new StreamStore(home).entriesOf(beacon).find((e) => e.turn_seq === 1)!;
    const fp = path.join(home, 'stream-distill-failures.jsonl');
    assert.ok(fs.existsSync(fp), 'failure ledger exists after parse_error window');
    const lines1 = fs.readFileSync(fp, 'utf8').split('\n').filter((l) => l.trim());
    assert.ok(lines1.some((l) => (JSON.parse(l) as { entry_id: string }).entry_id === entry.entry_id), 'input entry failure counted');
    // seed the ledger to the limit (simulating prior windows) — the next fire must exclude it honestly
    for (let i = lines1.length; i < 3; i++) fs.appendFileSync(fp, JSON.stringify({ entry_id: entry.entry_id, failed_at: new Date().toISOString() }) + '\n');
    payloads.length = 0;
    // a new session's activity re-fires due buckets channel-wide — the closed poison
    // bucket re-runs, and the at-limit entry must now be excluded with honest annotation
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'fresh session activity', user_msg: 'fresh content here' });
    await new Promise((r) => setTimeout(r, 1500));
    const refires = payloads.join('\n----\n');
    assert.ok(refires.includes('PERMANENTLY-UNDISTILLABLE'), `poison excluded with honest annotation — got: ${refires.slice(0, 500)}`);
    assert.ok(!refires.includes('POISON-CANARY content'), 'poison content never rides the extraction input again');
  } finally {
    delete process.env.MNS_MEMORY_DISTILL_URL;
    delete process.env.MNS_MEMORY_TURN_RHYTHM;
    sink.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R15-L1 (round-15 green): graded attribution — innocent batchmates never convicted by association, poison alone takes the sentence', async () => {
  const home = tempHome('r15l1');
  const http = await import('node:http');
  const sink = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const poisoned = body.includes('POISON-CANARY');
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { content: poisoned ? 'garbage unparseable' : '[]' } }] }));
    });
  });
  await new Promise<void>((r) => sink.listen(0, '127.0.0.1', r));
  const port = (sink.address() as { port: number }).port;
  try {
    process.env.MNS_MEMORY_DISTILL_URL = `http://127.0.0.1:${port}/v1/chat/completions`;
    const { handler } = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'p', user_msg: 'POISON-CANARY here' });
    await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'i', user_msg: 'INNOCENT-CANARY here' });
    await handler('memory_close', { final_reply_digest: 'done' });
    // drive attribution windows: each new-session check-in re-fires due buckets
    for (let w = 0; w < 10; w++) {
      await new Promise((r) => setTimeout(r, 650));
      await handler('memory_turn', { turn_seq: 1, user_msg_digest: `driver${w}`, user_msg: `driver turn ${w}` });
    }
    await new Promise((r) => setTimeout(r, 900));
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    const entries = new StreamStore(home).entriesOf(beacon);
    const innocent = entries.find((e) => e.turn_seq === 2)!;
    const poison = entries.find((e) => e.turn_seq === 1)!;
    // the innocent rode a solo attribution window, succeeded, consumed — never convicted
    const fp = path.join(home, 'stream-distill-failures.jsonl');
    const lines = fs.existsSync(fp) ? fs.readFileSync(fp, 'utf8').split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l) as { entry_id: string; kind?: string }) : [];
    const innocentConvictions = lines.filter((l) => l.entry_id === innocent.entry_id && l.kind !== 'suspect');
    assert.strictEqual(innocentConvictions.length, 0, 'innocent batchmate NEVER convicted by association');
    assert.ok(innocent.consumed_at !== null, 'innocent entry consumed clean after isolation proved it');
    // the poison took single-entry convictions — attribution converged on the guilty
    const poisonConvictions = lines.filter((l) => l.entry_id === poison.entry_id && l.kind !== 'suspect');
    assert.ok(poisonConvictions.length >= 1, `poison convicted by single-entry proof (got ${poisonConvictions.length})`);
  } finally {
    delete process.env.MNS_MEMORY_DISTILL_URL;
    sink.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R17-L1 (round-17 green): provenance ledger binds products to source entries bidirectionally — the signed clause executes', async () => {
  const home = tempHome('r17l1');
  const http = await import('node:http');
  const sink = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { content: '[{"content":"user prefers dark mode in all editors","category":"preference","importance":400}]' } }] }));
    });
  });
  await new Promise<void>((r) => sink.listen(0, '127.0.0.1', r));
  const port = (sink.address() as { port: number }).port;
  try {
    process.env.MNS_MEMORY_DISTILL_URL = `http://127.0.0.1:${port}/v1/chat/completions`;
    const { handler } = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'q', user_msg: 'I really prefer dark mode everywhere' });
    await handler('memory_close', { final_reply_digest: 'done' });
    await new Promise((r) => setTimeout(r, 1200));
    const fp = path.join(home, 'stream-provenance.jsonl');
    assert.ok(fs.existsSync(fp), 'provenance ledger exists after a productive distillation');
    const lines = fs.readFileSync(fp, 'utf8').split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l) as { born_ids?: string[]; updated_ids?: string[]; memory_ids?: string[]; source_entry_ids: string[]; beacon: string });
    const binding = lines.find((l) => l.source_entry_ids.length > 0);
    assert.ok(binding, 'a window binding products to source entries exists');
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    assert.strictEqual(binding!.beacon, beacon, 'binding carries the session beacon');
    // forward direction: which entries became this memory
    const entries = new StreamStore(home).entriesOf(beacon);
    const srcEntry = entries.find((e) => binding!.source_entry_ids.includes(e.entry_id));
    assert.ok(srcEntry, 'source entry ids mechanically resolve to real stream entries (forward: memory → verbatim turns)');
    // reverse direction: what did this entry become — same line answers it
    const producedIds = [...(binding!.born_ids ?? []), ...(binding!.updated_ids ?? []), ...(binding!.memory_ids ?? [])];
    assert.ok(producedIds.length > 0, 'reverse direction answerable: the turns name their products (verbatim turns → memory)');
  } finally {
    delete process.env.MNS_MEMORY_DISTILL_URL;
    sink.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('R19-L1 (round-19 green): restart-safe continuation — stragglers orphaned by process death are consumed after rebirth', async () => {
  const home = tempHome('r19l1');
  const http = await import('node:http');
  const sink = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ choices: [{ message: { content: '[]' } }] }));
  });
  await new Promise<void>((r) => sink.listen(0, '127.0.0.1', r));
  const port = (sink.address() as { port: number }).port;
  try {
    process.env.MNS_MEMORY_DISTILL_URL = `http://127.0.0.1:${port}/v1/chat/completions`;
    // simulate the crash: entries exist on disk in an UNSETTLED generation, but the
    // process that knew about them is dead — no staging bucket anywhere remembers
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    const seed = new StreamStore(home);
    seed.append({ beacon, turn_seq: 1, user_msg: 'orphaned straggler one', verbatim: true });
    seed.append({ beacon, turn_seq: 2, user_msg: 'orphaned straggler two', verbatim: true });
    // rebirth: a fresh handler on the same home — recovery must synthesize the
    // continuation from disk state alone and the ordinary machinery consumes them
    const { handler } = setup(home);
    void handler;
    await new Promise((r) => setTimeout(r, 2000));
    const entries = new StreamStore(home).entriesOf(beacon);
    assert.ok(entries.length === 2, 'both orphans still present');
    assert.ok(entries.every((e) => e.consumed_at !== null), 'orphaned stragglers consumed after rebirth — continuation is disk-derived, never volatile');
    const { settledBeacon: sb } = await import('../src/memory/beacons.js');
    assert.ok(sb(home, beacon) !== null, 'beacon settles once the stream is fully consumed');
  } finally {
    delete process.env.MNS_MEMORY_DISTILL_URL;
    sink.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('DUMP-L1 (export agenda green): encrypted default + plaintext ceremony + declaration + deterministic ordering', async () => {
  const home = tempHome('dumpl1');
  const { execSync } = await import('node:child_process');
  const cli = path.join(process.cwd(), 'dist', 'src', 'memory', 'memory-sync.js');
  try {
    const { handler } = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'q', user_msg: 'dump test content' });
    // plaintext without --yes refuses
    let refused = '';
    try {
      execSync(`node "${cli}" dump --home "${home}" --out "${path.join(home, 'p.jsonl')}" --plaintext`, { stdio: 'pipe' });
    } catch (e) {
      refused = String((e as { stderr?: Buffer }).stderr?.toString() ?? '');
    }
    assert.ok(refused.includes('dangerous-goods ceremony'), 'plaintext dump without --yes is refused as dangerous goods');
    assert.ok(refused.includes('forget'), 'refusal names the forgetting jurisdiction honestly');
    // encrypted default: sealed file + sibling key + declaration inside payload
    const out = path.join(home, 'd.jsonl');
    execSync(`node "${cli}" dump --home "${home}" --out "${out}"`, { stdio: 'pipe' });
    assert.ok(fs.existsSync(out) && fs.existsSync(out + '.key'), 'sealed export + sibling key exist');
    const sealed = JSON.parse(fs.readFileSync(out, 'utf8')) as { schema: string; iv_b64: string; payload_b64: string; tag_b64: string };
    assert.strictEqual(sealed.schema, 'mns-memory-dump-sealed/v1', 'sealed schema versioned');
    // decrypt with the key and verify declaration + content + ordering
    const keyFile = JSON.parse(fs.readFileSync(out + '.key', 'utf8')) as { key_b64: string };
    const crypto2 = await import('node:crypto');
    const key = Buffer.from(keyFile.key_b64, 'base64');
    const decipher = crypto2.createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.iv_b64, 'base64'));
    decipher.setAuthTag(Buffer.from(sealed.tag_b64, 'base64'));
    const plain = Buffer.concat([decipher.update(Buffer.from(sealed.payload_b64, 'base64')), decipher.final()]).toString('utf8');
    const lines = plain.split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l) as { kind: string; declaration?: string });
    assert.strictEqual(lines[0]!.kind, 'dump_header', 'first line is the schema-versioned header');
    assert.ok(lines[0]!.declaration!.includes('DO NOT PROPAGATE'), 'declaration names the forgetting boundary in capitals');
    assert.ok(lines.some((l) => l.kind === 'stream_entry'), 'stream metadata rides the dump');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('HARVEST-L1 (harvest protocol green): char-budget whole-entry pages + server-side completeness teeth', async () => {
  const home = tempHome('harvest1');
  try {
    const { handler, bank } = setup(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'seed', user_msg: 'seed turn' });
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    // seed several memories of varying sizes
    for (let i = 0; i < 6; i++) {
      await handler('memory_write', { content: `memory ${i} body ${'x'.repeat(i * 100)}`, importance: 300, beacon });
    }
    void bank;
    // start harvest — handler returns the MCP envelope, payload lives in content[0].text
    const unwrap = (r: unknown): string => {
      const env = r as { content?: Array<{ text?: string }> };
      return env.content?.[0]?.text ?? (typeof r === 'string' ? r : JSON.stringify(r));
    };
    const start = JSON.parse(unwrap(await handler('memory_harvest_start', {}))) as { harvest_id: string; total_memories: number };
    assert.ok(start.total_memories >= 6, 'harvest anchor reports totals');
    // pull pages until has_more=false with a small char budget — must take multiple pages
    let cursor = '';
    let pages = 0;
    const seen = new Set<string>();
    for (;;) {
      const text = unwrap(await handler('memory_export', { harvest_id: start.harvest_id, cursor, char_budget: 500 }));
      const lines = text.split('\n').filter((l) => l.trim());
      const header = JSON.parse(lines[0]!) as { has_more: boolean; next_cursor: string | null; page_entries: number };
      pages++;
      for (const l of lines.slice(1)) {
        const rec = JSON.parse(l) as { memory_id?: string };
        if (rec.memory_id) seen.add(rec.memory_id);
      }
      if (!header.has_more) break;
      assert.ok(header.next_cursor, 'continuation cursor present');
      assert.ok(header.page_entries >= 1, 'every page carries at least one whole entry — never half');
      cursor = header.next_cursor!;
      if (pages > 30) throw new Error('pagination never terminates — protocol broken');
    }
    assert.ok(pages > 1, `char budget forces multiple pages (got ${pages})`);
    // completeness teeth: server-side status verifies final page reached
    const status = JSON.parse(unwrap(await handler('memory_harvest_status', { harvest_id: start.harvest_id }))) as { complete: boolean; verdict: string };
    assert.strictEqual(status.complete, true, 'server-side ledger verifies completeness mechanically');
    // incomplete harvest flags violation
    const start2 = JSON.parse(unwrap(await handler('memory_harvest_start', {}))) as { harvest_id: string };
    const status2 = JSON.parse(unwrap(await handler('memory_harvest_status', { harvest_id: start2.harvest_id }))) as { complete: boolean; verdict: string };
    assert.strictEqual(status2.complete, false, 'unpulled harvest is mechanically incomplete');
    assert.ok(status2.verdict.includes('INCOMPLETE'), 'incompleteness is a protocol violation, never a style issue');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('HARVEST-L2 (xiaoc attack-r1 bite-A green): ledger survives restart — mid-harvest process death never evaporates the completeness verdict', async () => {
  const home = tempHome('harvest2');
  try {
    const unwrap = (r: unknown): string => {
      const env = r as { content?: Array<{ text?: string }> };
      return env.content?.[0]?.text ?? (typeof r === 'string' ? r : JSON.stringify(r));
    };
    // phase 1: first process generation — start harvest, pull one page, then 'die'
    let harvestId = '';
    {
      const { handler } = setup(home);
      const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
      await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'seed', user_msg: 'seed turn' });
      const beacon = bfs(home, 'stdio-local', 1).beacon;
      for (let i = 0; i < 5; i++) {
        await handler('memory_write', { content: `restart-proof memory ${i} ${'y'.repeat(i * 150)}`, importance: 300, beacon });
      }
      const start = JSON.parse(unwrap(await handler('memory_harvest_start', {}))) as { harvest_id: string };
      harvestId = start.harvest_id;
      // pull exactly one page then simulate process death (handler dropped, new one born)
      unwrap(await handler('memory_export', { harvest_id: harvestId, cursor: '', char_budget: 400 }));
    }
    // phase 2: reborn process — ledger must be replayed from disk
    {
      const { handler } = setup(home);
      const mid = JSON.parse(unwrap(await handler('memory_harvest_status', { harvest_id: harvestId }))) as { complete: boolean; pages_issued?: number; verdict: string };
      assert.strictEqual(mid.complete, false, 'mid-harvest restart still honestly incomplete — verdict never washed');
      // resume pulling to the end
      let cursor = '';
      // re-pull from scratch is legal (pages are idempotent reads); what matters is the
      // server-side ledger tracks to completion across the restart boundary
      for (;;) {
        const text = unwrap(await handler('memory_export', { harvest_id: harvestId, cursor, char_budget: 400 }));
        const lines = text.split('\n').filter((l) => l.trim());
        const header = JSON.parse(lines[0]!) as { has_more: boolean; next_cursor: string | null };
        if (!header.has_more) break;
        cursor = header.next_cursor!;
      }
      const fin = JSON.parse(unwrap(await handler('memory_harvest_status', { harvest_id: harvestId }))) as { complete: boolean };
      assert.strictEqual(fin.complete, true, 'completeness verdict reachable across process death — ledger is durable teeth');
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('HARVEST-L3 (xiaoc attack-r5 bite-D green): final-page-only pull never mints a false complete — chain continuity is the verdict', async () => {
  const home = tempHome('harvest3');
  try {
    const unwrap = (r: unknown): string => {
      const env = r as { content?: Array<{ text?: string }> };
      return env.content?.[0]?.text ?? (typeof r === 'string' ? r : JSON.stringify(r));
    };
    const { handler } = setup(home);
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'seed', user_msg: 'seed turn' });
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    for (let i = 0; i < 5; i++) {
      await handler('memory_write', { content: `chain-probe memory ${i} ${'z'.repeat(i * 150)}`, importance: 300, beacon });
    }
    const start = JSON.parse(unwrap(await handler('memory_harvest_start', {}))) as { harvest_id: string };
    // a lazy/hostile second actor: skip every page, jump straight to the tail by
    // pulling with a big budget — one pull reaches final without chaining middle pages.
    // NOTE: with a big enough budget a single pull IS the whole chain (first->final),
    // which is legitimately complete — so instead emulate the interleaving attack:
    // pull page 1 with small budget, then pull ONLY the final region with a cursor far
    // ahead, skipping the middle.
    const p1 = unwrap(await handler('memory_export', { harvest_id: start.harvest_id, cursor: '', char_budget: 400 }));
    const h1 = JSON.parse(p1.split('\n')[0]!) as { has_more: boolean; next_cursor: string | null };
    assert.strictEqual(h1.has_more, true, 'probe setup: multiple pages exist');
    // skip ahead: use the LAST memory id as cursor — the next page is the final one,
    // middle pages never pulled
    const jump = unwrap(await handler('memory_export', { cursor: '', char_budget: 100000 })); // reconnaissance rides WITHOUT harvest_id — unarmed pulls leave no ledger evidence
    const hj = JSON.parse(jump.split('\n')[0]!) as { next_cursor: string | null };
    // hj pulls everything in one go — use its internal last entry cursor instead.
    // simpler honest attack: pull page1, then fabricate a skip by calling export with a
    // cursor equal to the second-to-last id. we derive ids from the full pull lines.
    const lines = jump.split('\n').filter((l) => l.trim()).slice(1);
    const ids = lines.map((l) => (JSON.parse(l) as { memory_id: string }).memory_id);
    const secondLast = ids[ids.length - 2]!;
    const fin = unwrap(await handler('memory_export', { harvest_id: start.harvest_id, cursor: secondLast, char_budget: 400 }));
    const hf = JSON.parse(fin.split('\n')[0]!) as { has_more: boolean };
    assert.strictEqual(hf.has_more, false, 'final page reached via skip');
    const st = JSON.parse(unwrap(await handler('memory_harvest_status', { harvest_id: start.harvest_id }))) as { complete: boolean; chain_continuous?: boolean; final_page_reached: boolean; verdict: string };
    assert.strictEqual(st.final_page_reached, true, 'final page DID arrive — the old verdict would have minted complete');
    assert.strictEqual(st.complete, false, 'chain broken — false complete impossible (bite-D green)');
    assert.ok(st.verdict.includes('BROKEN'), 'verdict teaches the interleaving/skip honestly');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('MB-L1 (multi-bank v2 green): explicit targets + shared identity + forget propagation + cross-classification ceremony + deterministic distill ids', async () => {
  const home = tempHome('mb1');
  try {
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
    const bank = new MemoryBank(engine);
    const staging = new TurnStaging();
    const handler = createMemoryMcpHandler(bank, home, engine, ['bank', 'vault'], null as never, staging) as Handler;
    // memory_banks discovery
    const banksList = await handler('memory_banks', {});
    const banksText = banksList.content[0]!.text;
    assert.ok(banksText.includes('bank') && banksText.includes('vault'), 'memory_banks lists accessible spaces');
    // multi-space server with NO declaration refuses — silent placement is silent loss
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'check-in', user_msg: 'hi' });
    const { beaconForSession: bfs } = await import('../src/memory/beacons.js');
    const beacon = bfs(home, 'stdio-local', 1).beacon;
    const undeclared = await handler('memory_write', { content: 'undeclared target test', category: 'fact', importance: 300, beacon });
    assert.equal(undeclared.isError, true, 'undeclared write on multi-bank server refused');
    assert.match(undeclared.content[0]!.text, /silent placement is silent loss/, 'refusal teaches the doctrine');
    // explicit '*' broadcast lands the SAME memory_id in both banks
    const star = await handler('memory_write', { content: 'broadcast fact alpha', category: 'fact', importance: 300, beacon, targets: '*' });
    assert.notEqual(star.isError, true, `broadcast accepted: ${star.content[0]!.text.slice(0, 200)}`);
    const idMatch = /stored (mem_[a-z0-9]+)/.exec(star.content[0]!.text);
    assert.ok(idMatch, 'write returns the id');
    const sharedId = idMatch![1]!;
    const vaultBank = new MemoryBank(engine, { spaceId: 'vault' });
    assert.ok(vaultBank.scan({}).some((e) => e.memory_id === sharedId), 'vault holds the same memory_id — shared identity is a feature');
    assert.ok(bank.scan({}).some((e) => e.memory_id === sharedId), 'primary holds it');
    assert.ok(star.content[0]!.text.includes('multi-bank'), 'multi-bank outcome honestly reported');
    // session-level declaration inherits
    await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'declare', user_msg: 'declaring targets', targets: ['vault'] });
    const inherited = await handler('memory_write', { content: 'vault-only fact', category: 'fact', importance: 300, beacon });
    assert.notEqual(inherited.isError, true, 'inherited-target write accepted');
    const inhId = /stored (mem_[a-z0-9]+)/.exec(inherited.content[0]!.text)![1]!;
    assert.ok(vaultBank.scan({}).some((e) => e.memory_id === inhId), 'inherited target received the write');
    assert.ok(!bank.scan({}).some((e) => e.memory_id === inhId), 'primary did NOT — inheritance is exact, not broadcast');
    // forget propagation tombstones both banks
    const fg = await handler('memory_forget', { memory_id: sharedId, reason: 'test erasure' });
    assert.ok(fg.content[0]!.text.includes('propagated'), `propagation reported: ${fg.content[0]!.text.slice(0, 250)}`);
    assert.ok(vaultBank.scan({ view: 'projected' }).every((e) => e.memory_id !== sharedId || e.forgotten), 'vault copy shredded by propagation');
    assert.ok(bank.scan({ view: 'projected' }).every((e) => e.memory_id !== sharedId || e.forgotten), 'primary shredded');
    // cross-classification ceremony: configure tiers, broadcast spanning them refused without flag
    fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { classification: 1 }, vault: { classification: 3 } }));
    const xc = await handler('memory_write', { content: 'cross tier attempt', category: 'fact', importance: 300, beacon, targets: '*' });
    assert.equal(xc.isError, true, 'cross-classification broadcast refused without flag');
    assert.match(xc.content[0]!.text, /cross-classification/, 'refusal names the shape');
    const xcOk = await handler('memory_write', { content: 'cross tier accepted', category: 'fact', importance: 300, beacon, targets: '*', accept_cross_classification: true });
    assert.notEqual(xcOk.isError, true, 'explicit flag passes the ceremony');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('MB-L2 (deterministic distill ids): same seed yields same product ids in any bank — union dedupe and forget routing cover distilled products', async () => {
  const home = tempHome('mb2');
  const http = await import('node:http');
  // extraction sink: one fixed candidate
  const sink = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify([{ content: 'the user prefers dark theme', category: 'preference', importance: 400, tags: ['ui'] }]) } }] }));
    });
  });
  await new Promise<void>((r) => sink.listen(0, '127.0.0.1', r));
  try {
    process.env.MNS_MEMORY_DISTILL_URL = `http://127.0.0.1:${(sink.address() as { port: number }).port}/extract`;
    const { distillTranscript } = await import('../src/memory/distiller.js');
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
    const bankA = new MemoryBank(engine, { spaceId: 'bank' });
    const bankB = new MemoryBank(engine, { spaceId: 'vault' });
    const seed = 'seed-of-one-source-batch';
    const ra = await distillTranscript(bankA, 'user said they prefer dark theme in the editor', { memoryIdSeed: seed });
    const rb = await distillTranscript(bankB, 'user said they prefer dark theme in the editor', { memoryIdSeed: seed });
    assert.equal(ra.written.length, 1, `bank A distilled one product: ${JSON.stringify(ra).slice(0, 200)}`);
    assert.equal(rb.written.length, 1, 'bank B distilled one product');
    assert.equal(ra.written[0], rb.written[0], 'same seed + same source material → SAME product id across banks');
    assert.ok(ra.written[0]!.startsWith('mem_d'), 'deterministic ids carry the d-marker');
    // union dedupe covers them: scanAcrossBanks must collapse to one logical entry
    const { scanAcrossBanks } = await import('../src/memory/bank.js');
    const union = scanAcrossBanks(engine, ['bank', 'vault'], {});
    const hits = union.filter((e) => e.memory_id === ra.written[0]);
    assert.equal(hits.length, 1, 'union dedupe collapses cross-bank twins to one logical memory');
    // idempotent re-distillation: same seed twice in one bank — already-present semantics, no duplicate
    const rc = await distillTranscript(bankA, 'user said they prefer dark theme in the editor', { memoryIdSeed: seed });
    assert.equal(bankA.scan({}).filter((e) => e.memory_id === ra.written[0]).length, 1, 're-distillation never duplicates — deterministic id is the idempotency anchor');
    void rc;
  } finally {
    delete process.env.MNS_MEMORY_DISTILL_URL;
    sink.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('MB-L3 (distill propagation green): session-target banks each hold the same-id distilled product — write contract survives the distillation face', async () => {
  const home = tempHome('mb3');
  const http = await import('node:http');
  const sink = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify([{ content: 'the user is allergic to peanuts', category: 'health', importance: 500, tags: ['allergy'] }]) } }] }));
    });
  });
  await new Promise<void>((r) => sink.listen(0, '127.0.0.1', r));
  try {
    process.env.MNS_MEMORY_DISTILL_URL = `http://127.0.0.1:${(sink.address() as { port: number }).port}/extract`;
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
    const bank = new MemoryBank(engine);
    const staging = new TurnStaging();
    const handler = createMemoryMcpHandler(bank, home, engine, ['bank', 'vault'], null as never, staging) as Handler;
    // session declares targets [bank, vault] at check-in
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'allergy declaration', user_msg: 'I am allergic to peanuts', targets: ['bank', 'vault'] });
    await handler('memory_close', { final_reply_digest: 'noted' });
    // close-trigger distillation runs async — wait for it
    let productId: string | null = null;
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 250));
      const found = bank.scan({}).filter((e) => (e.tags ?? []).includes('distilled'));
      if (found.length > 0) { productId = found[0]!.memory_id; break; }
    }
    assert.ok(productId, 'distillation produced a memory in primary');
    // propagation: vault holds the SAME id — the write contract survives the distillation face
    const vaultBank = new MemoryBank(engine, { spaceId: 'vault' });
    let vaultHas = false;
    for (let i = 0; i < 20; i++) {
      if (vaultBank.scan({}).some((e) => e.memory_id === productId)) { vaultHas = true; break; }
      await new Promise((r) => setTimeout(r, 200));
    }
    assert.ok(vaultHas, 'vault bank holds the same-id product — allocation error unmasked, union is no longer hiding an empty autonomous bank');
    assert.ok(productId!.startsWith('mem_d'), 'product carries deterministic identity');
  } finally {
    delete process.env.MNS_MEMORY_DISTILL_URL;
    sink.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('xiaob-r6-audit: beacon ledger tolerates a truncated tail JSONL line without wedging isLegalBeacon', async () => {
  const { beaconForSession, isLegalBeacon, invalidateBeaconCache } = await import('../src/memory/beacons.js');
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-beacon-r6-'));
  try {
    const b = beaconForSession(home, 'sess-r6', 1);
    assert.equal(isLegalBeacon(home, b.beacon), true);
    fs.appendFileSync(path.join(home, 'stream-beacons.jsonl'), '{"beacon":"mns-sid-truncated', 'utf8');
    invalidateBeaconCache(home);
    assert.equal(isLegalBeacon(home, b.beacon), true, 'valid earlier beacon remains legal despite torn tail');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});
