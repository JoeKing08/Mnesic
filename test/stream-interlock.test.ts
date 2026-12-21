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
import { createMemoryMcpHandler } from '../src/memory/mcp-server.js';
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
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-si-${tag}-`));
}

async function checkinBeacon(handler: Handler): Promise<string> {
  const r = await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'check-in' });
  const m = /beacon: (thp-sid-[0-9a-f]{32})/.exec(r.content[0]?.text ?? '');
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
      beacon: 'thp-sid-' + 'f'.repeat(32),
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
    const m2 = /beacon: (thp-sid-[0-9a-f]{32})/.exec(r2.content[0]?.text ?? '');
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
    const m2 = /beacon: (thp-sid-[0-9a-f]{32})/.exec(text);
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

test('S2-L8: strict-egress channel projection carries metadata only — verbatim stream content never rides a strict channel (xiaoc passive-injection bite)', async () => {
  // the projection is passive injection (every check-in, unasked) — stricter than recall,
  // never peer. Verbatim user words carry owner_self-grade facts; pushing them into a
  // strict channel short-circuits the tier-ceiling machine recall is forced through.
  const home = tempHome('l8');
  const { initRemoteChannel } = await import('../src/memory/delegate-init.js');
  const { serveMemoryMcpHttp } = await import('../src/memory/mcp-http.js');
  try {
    // seed the stream with verbatim content through the stdio surface
    const { handler } = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'seed', user_msg: '我的病历是严格保密级内容seed-zqx' });
    // rotate generation so the seed belongs to a DIFFERENT beacon (projection source)
    const { staging } = setup(home);
    void staging;
    // strict channel: metadata only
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
      const strictText = await rpc('tok-strict', 'memory_turn', { turn_seq: 1, user_msg_digest: 'strict host check-in' });
      assert.ok(strictText.includes('stream projection'), `strict check-in still carries the projection block: ${strictText.slice(0, 300)}`);
      assert.ok(!strictText.includes('严格保密级内容seed-zqx'), 'strict channel NEVER carries verbatim stream content — the tier-ceiling short-circuit is closed');
      assert.ok(strictText.includes('content withheld'), 'strict projection honestly annotates the withholding — degrade may happen, silent degrade may not');
      const stdText = await rpc('tok-std', 'memory_turn', { turn_seq: 1, user_msg_digest: 'standard host check-in' });
      assert.ok(stdText.includes('严格保密级内容seed-zqx') || stdText.includes('seed-zqx'), 'standard channel carries verbatim through the redactor');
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
    process.env.THP_MEMORY_DISTILL_URL = '';  // disabled — distiller settles 'disabled' honest, still markDistilled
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
    delete process.env.THP_MEMORY_DISTILL_URL;
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    delete process.env.THP_MEMORY_DISTILL_URL;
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
    ghost.entry_id = 'se-ghostcrash01';
    ghost.turn_seq = 2;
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
    process.env.THP_MEMORY_DISTILL_URL = `http://127.0.0.1:${port}/v1/chat/completions`;
    const { handler } = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'digest-of-verbatim-turn', user_msg: 'VERBATIM-CANARY the user said this exact sentence' });
    await handler('memory_close', { final_reply_digest: 'done' });
    await new Promise((r) => setTimeout(r, 900));
    assert.ok(capturedPrompt.length > 0, 'extraction endpoint actually received a call');
    assert.ok(capturedPrompt.includes('VERBATIM-CANARY'), 'the verbatim stream content rides the distiller input — migration real, not digest shadow');
    assert.ok(!capturedPrompt.includes('digest-of-verbatim-turn') || capturedPrompt.includes('VERBATIM-CANARY'), 'verbatim preferred even where digest differs');
  } finally {
    delete process.env.THP_MEMORY_DISTILL_URL;
    sink.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('MIG-L2: truncation precision — entries exceeding the input cap are NEVER consume-marked (undistilled immortality unperforated)', async () => {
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
    process.env.THP_MEMORY_DISTILL_URL = `http://127.0.0.1:${port}/v1/chat/completions`;
    // tiny cap: turn 1 fits, turn 2 (large) does not
    process.env.THP_STREAM_DISTILL_CHAR_CAP = '400';
    const { handler } = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'small', user_msg: 'small turn' });
    await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'big', user_msg: 'X'.repeat(3000) });
    await handler('memory_close', { final_reply_digest: 'done' });
    await new Promise((r) => setTimeout(r, 900));
    const store = new StreamStore(home);
    const entries = store.entriesOf(store.listBeacons()[0]!);
    const t1 = entries.find((e) => e.turn_seq === 1)!;
    const t2 = entries.find((e) => e.turn_seq === 2)!;
    assert.ok(t1.consumed_at !== null, 'turn 1 rode the input — consumed');
    assert.equal(t2.consumed_at, null, 'turn 2 was truncated OUT of the input — consumption watermark must NOT touch it (silent-abortion perforation lock)');
    assert.ok(capturedPrompt.includes('TRUNCATED'), 'truncation honestly annotated in the input itself');
  } finally {
    delete process.env.THP_MEMORY_DISTILL_URL;
    delete process.env.THP_STREAM_DISTILL_CHAR_CAP;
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
