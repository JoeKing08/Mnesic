/**
 * stdio tokenization v0.6 probe locks ST-T1..T7 (six adversarial rounds, final sign-off).
 * Design doc: docs/specs/stdio-tokenization-v1.md
 *  - buckets are born only on presentment (lazy ignition) — never-carrying models mint nothing
 *  - rotating per-turn offers; registry durable per-process JSONL; one TTL unifies everything
 *  - zombie per-token-prefix segregation with compaction cap; birthFp amputated on stdio
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { createMemoryMcpHandler } from '../src/memory/mcp-server.js';
import { TurnStaging } from '../src/memory/turn-staging.js';
import { SessionRegistry } from '../src/memory/session-registry.js';
import { scanArtifacts } from '../src/profile/local-offline/replication.js';

type Handler = (name: string, args: Record<string, unknown>) => Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }>;

function stdioHarness(home: string): { handler: Handler; bank: MemoryBank } {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  const handler = createMemoryMcpHandler(bank, home, engine, undefined, undefined, new TurnStaging()) as unknown as Handler;
  return { handler, bank };
}

function mkHome(): string {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-stio-'));
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: {} }, null, 2), { mode: 0o600 });
  return home;
}

const turn = (handler: Handler, seq: number, digest: string, token?: string) =>
  handler('memory_turn', { turn_seq: seq, user_msg_digest: digest, ...(token ? { session_token: token } : {}) })
    .then((r) => r.content[0]?.text ?? '');

const offerOf = (text: string): string | null => /\[session_token_offer: (mns-st-[0-9a-f]{32})/.exec(text)?.[1] ?? null;
const tokenEchoOf = (text: string): string | null => /\[session_token: (mns-st-[0-9a-f]{32})/.exec(text)?.[1] ?? null;
const bucketOf = (text: string): string | null => /\[staging: bucket=(\S+)/.exec(text)?.[1] ?? null;

test('ST-T1 (rotating offers): consecutive tokenless turns mint DISTINCT offers — the directed-collapse machine is dead', async () => {
  const home = mkHome();
  try {
    const { handler } = stdioHarness(home);
    const r1 = await turn(handler, 1, 'opening digest alpha');
    const r2 = await turn(handler, 2, 'second digest alpha');
    const o1 = offerOf(r1);
    const o2 = offerOf(r2);
    assert.ok(o1, 'first tokenless turn carries an offer');
    assert.ok(o2, 'second tokenless turn carries an offer');
    assert.notEqual(o1, o2, 'offers must rotate — a stable offer is a directed collapse machine on multiplexed hosts');
    assert.equal(bucketOf(r1)?.split('#')[0], 'stdio-local');
    assert.equal(bucketOf(r2)?.split('#')[0], 'stdio-local');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('ST-T2 (lazy ignition): first presentment ignites the private bucket; never-carrying mints nothing; intermittent carry stays two-bucket bounded', async () => {
  const home = mkHome();
  try {
    const { handler } = stdioHarness(home);
    const r1 = await turn(handler, 1, 'conv A opening');
    const offer = offerOf(r1);
    assert.ok(offer);
    const r2 = await turn(handler, 2, 'conv A second', offer!);
    assert.equal(tokenEchoOf(r2), offer, 'presented offer echoes back as the active session token');
    const bucketA = bucketOf(r2)!;
    assert.match(bucketA, /^stdio-local-[0-9a-f]{8}#g1$/, `ignited bucket is private — got ${bucketA}`);
    const r3 = await turn(handler, 3, 'conv A third', offer!);
    assert.equal(bucketOf(r3)!.split('#')[0], bucketA.split('#')[0], 'continued carry stays in the same bucket — no per-turn shatter');
    const { handler: h2 } = stdioHarness(home);
    for (let i = 10; i < 16; i++) {
      const rx = await turn(h2, i, `never-carry turn ${i}`);
      assert.equal(bucketOf(rx)?.split('#')[0], 'stdio-local', 'never-carrying turns never leave the process-default bucket');
    }
    const rDrop = await turn(handler, 4, 'conv A dropped-token turn');
    assert.equal(bucketOf(rDrop)?.split('#')[0], 'stdio-local', 'dropped turn honestly lands in process-default');
    const rBack = await turn(handler, 5, 'conv A resumed carry', offer!);
    assert.equal(bucketOf(rBack)!.split('#')[0], bucketA.split('#')[0], 're-presentment returns to the ORIGINAL bucket — fracture bounded at two');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('ST-T3 (durable registry): cross-process resume rejoins the original bucket; youngest-line-expiry reaps whole files; torn tail tolerated', async () => {
  const home = mkHome();
  try {
    const { handler: handlerA } = stdioHarness(home);
    const r1 = await turn(handlerA, 1, 'resume-me opening');
    const offer = offerOf(r1)!;
    const r2 = await turn(handlerA, 2, 'resume-me second', offer);
    const bucketA = bucketOf(r2)!.split('#')[0];
    assert.match(bucketA, /^stdio-local-[0-9a-f]{8}$/);
    // process A dies. process B boots (fresh handler = fresh registry object, SAME home)
    // and the model presents the old token — claude --resume shape
    const { handler: handlerB } = stdioHarness(home);
    const r3 = await turn(handlerB, 3, 'resume-me third after process death', offer);
    assert.equal(bucketOf(r3)!.split('#')[0], bucketA, 'cross-process resume rejoins the ORIGINAL bucket — the registry is the lifeline');
    // registry unit-level: youngest-line-expiry whole-file reap
    const dir = path.join(home, 'session-registry');
    fs.mkdirSync(dir, { recursive: true });
    const deadFile = path.join(dir, 'proc-dead-deaddead.jsonl');
    const old = Date.now() - 5000;
    fs.writeFileSync(deadFile, JSON.stringify({ op: 'offer', token: 'mns-st-x', at: old }) + '\n' + JSON.stringify({ op: 'use', token: 'mns-st-x', at: old + 100 }) + '\n');
    const liveFile = path.join(dir, 'proc-live-livelive.jsonl');
    fs.writeFileSync(liveFile, JSON.stringify({ op: 'offer', token: 'mns-st-y', at: old }) + '\n' + JSON.stringify({ op: 'use', token: 'mns-st-y', at: Date.now() }) + '\n');
    const foreign = new SessionRegistry(home, 'testproc-other', 1000);
    foreign.reapDeadFiles();
    assert.ok(!fs.existsSync(deadFile), 'youngest-line-expired file is whole-file unlinked');
    assert.ok(fs.existsSync(liveFile), 'file with a fresh youngest line survives — misreap impossible by construction');
    // torn-tail tolerance: half-line at the end never crashes the fold
    fs.appendFileSync(liveFile, '{"op":"use","token":"mns-st-y","at":');
    const folded = foreign.fold();
    assert.ok(folded.has('mns-st-y'), 'fold tolerates the torn tail and still reads the valid lines');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('ST-T4 (zombie segregation): foreign tokens segregate per-prefix, never cross-contaminate; overflow compacts to the cold bucket', async () => {
  const home = mkHome();
  try {
    const { handler } = stdioHarness(home);
    const z1 = await turn(handler, 1, 'foreign one', 'mns-st-aaaaaaaa11111111aaaaaaaa11111111');
    const z2 = await turn(handler, 2, 'foreign two', 'mns-st-bbbbbbbb22222222bbbbbbbb22222222');
    const b1 = bucketOf(z1)!;
    const b2 = bucketOf(z2)!;
    assert.match(b1, /^stdio-local-zombie-aaaaaaaa#g1$/, `zombie segregated per prefix — got ${b1}`);
    assert.notEqual(b1.split('#')[0], b2.split('#')[0], 'two foreign tokens never share a zombie bucket — debris never cross-contaminates');
    assert.match(z1, /ZOMBIE ATTRIBUTION/, 'zombie attribution is LOUD');
    const cap = Number(process.env.MNS_STDIO_ZOMBIE_CAP ?? 8) || 8;
    const seen = new Set<string>();
    for (let i = 0; i < cap + 3; i++) {
      const hex = i.toString(16).padStart(8, '0');
      const rz = await turn(handler, 100 + i, `spray ${i}`, `mns-st-${hex}${hex}${hex}${hex}`);
      seen.add(bucketOf(rz)!.split('#')[0]);
    }
    assert.ok([...seen].some((b) => b.endsWith('-zombie-cold')), `beyond-cap spray compacts into the cold bucket — saw ${[...seen].join(',')}`);
    assert.ok(seen.size <= cap + 1, `distinct zombie buckets bounded at cap+1 (${cap + 1}) — got ${seen.size}`);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('ST-T5 (collaboration behavior): two ignited conversations — A writes coordination memory, B reads it through the blackboard BEFORE any close/distillation', async () => {
  const home = mkHome();
  try {
    const { handler } = stdioHarness(home);
    const a1 = await turn(handler, 1, 'A opening: starting work on the replication module');
    const offerA = offerOf(a1)!;
    const a2 = await turn(handler, 2, 'A second turn', offerA);
    const beaconA = /\[beacon: (mns-sid-[0-9a-f]{32})/.exec(a2)?.[1];
    assert.ok(beaconA, 'A carries a session beacon');
    const wr = await handler('memory_write', {
      content: 'claim-lease: conversation-A is working the replication module — other conversations avoid touching it until released',
      importance: 400, category: 'coordination', targets: ['bank'], beacon: beaconA as string,
    });
    assert.ok(!wr.isError, `A coordination write lands: ${wr.content[0]?.text?.slice(0, 160)}`);
    const b1 = await turn(handler, 1, 'B opening: what should I work on?');
    const offerB = offerOf(b1)!;
    assert.notEqual(offerA, offerB, 'the two conversations are seeded by distinct rotating offers');
    const b2 = await turn(handler, 2, 'B checking coordination state before picking work', offerB);
    const bucketB = bucketOf(b2)!;
    assert.match(bucketB, /^stdio-local-[0-9a-f]{8}#g1$/, 'B ignited its own private bucket');
    const rc = await handler('memory_recall', { query: 'who is working on the replication module' });
    const rcText = rc.content[0]?.text ?? '';
    assert.ok(rcText.includes('claim-lease') || rcText.includes('replication module'),
      `B reads A coordination memory through the blackboard before any close — collaboration survives tokenization. recall: ${rcText.slice(0, 240)}`);
    assert.ok(rcText.includes('replication module'), 'the lease content is actually served, not just metadata');
    const bucketA2 = bucketOf(await turn(handler, 3, 'A third turn', offerA))!;
    assert.notEqual(bucketA2.split('#')[0], bucketB.split('#')[0], 'tokenized conversations never fuse');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('ST-T6 (birthFp amputated): byte-identical opening digests across two ignited conversations never merge', async () => {
  const home = mkHome();
  try {
    const { handler } = stdioHarness(home);
    const x1 = await turn(handler, 1, 'continue');
    const y1 = await turn(handler, 1, 'continue');
    const ox = offerOf(x1)!;
    const oy = offerOf(y1)!;
    assert.notEqual(ox, oy, 'identical openings still seed distinct rotating offers — no fingerprint joining exists on stdio');
    const x2 = await turn(handler, 2, 'continue', ox);
    const y2 = await turn(handler, 2, 'continue', oy);
    assert.notEqual(bucketOf(x2)!.split('#')[0], bucketOf(y2)!.split('#')[0],
      'byte-identical openings inside 60s ignite SEPARATE buckets — merging them would be the collapse sin');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('ST-T7 (non-replication + late-offer zombie): registry paths classify as nothing replicable; expired offers zombie honestly with re-offer self-heal', async () => {
  const home = mkHome();
  try {
    // non-replication MECHANISM lock (xiaoc implementation-review bite ① rewrite): the
    // probe invokes the REAL replication enumeration — scanArtifacts — against a fixture
    // home that carries live registry state, and asserts the enumeration output. A probe
    // that hand-copies the classifier taxonomy locks the test's own imagination, never
    // the mechanism: tomorrow someone widens the scan domain home-ward and the hand-copy
    // stays green while registry state leaks cluster-wide. Positive control included so
    // the lock can never go vacuum-green either way.
    const spaceRoot = path.join(home, 'spaces', 'bank');
    fs.mkdirSync(path.join(spaceRoot, 'history', 'committed', 'ns1', '00000000'), { recursive: true });
    fs.writeFileSync(path.join(spaceRoot, 'history', 'committed', 'ns1', '00000000', 'shard-test.jsonl'), '{}\n');
    const regDir = path.join(home, 'session-registry');
    fs.mkdirSync(regDir, { recursive: true });
    fs.writeFileSync(path.join(regDir, 'proc-p1-abcdef12.jsonl'), JSON.stringify({ op: 'activate', token: 'mns-st-' + 'a'.repeat(32), at: Date.now(), base: 'stdio-local-abcdef12' }) + '\n');
    const discovered = scanArtifacts(spaceRoot, home);
    assert.ok(discovered.some((a) => a.artifact_path.includes('shard-test.jsonl')),
      'positive control: a real space artifact IS discovered — the enumeration ran for real');
    assert.ok(!discovered.some((a) => a.artifact_path.includes('session-registry') || a.artifact_path.includes('proc-p1')),
      'registry lifelines never enter the replication enumeration — attribution state is as local as the machine');
    // late-offer TTL zombie: presenting an expired offer lands zombie, never activates
    process.env.MNS_SESSION_RECORD_TTL_MS = '50';
    try {
      const { handler } = stdioHarness(home);
      const r1 = await turn(handler, 1, 'ttl-test opening');
      const offer = offerOf(r1)!;
      await new Promise((r) => setTimeout(r, 90));
      const r2 = await turn(handler, 2, 'ttl-test late presentment', offer);
      assert.match(r2, /ZOMBIE ATTRIBUTION/, 'late-presented expired offer lands zombie — never silently activates');
      assert.match(bucketOf(r2)!, /zombie/, 'zombie bucket confirmed');
      assert.ok(offerOf(r2), 'zombie landing re-offers — compression/loss self-heal path stays open');
    } finally {
      delete process.env.MNS_SESSION_RECORD_TTL_MS;
    }
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('ST-T8 (stream projection face): B ignition turn surfaces A stream entries cross-bucket — the blackboard projection survives tokenization', async () => {
  const home = mkHome();
  try {
    // xiaoc implementation-review bite ②: tokenization ACTIVATED the stdio projection face
    // (fresh bucket first turns now fire constantly, where the old monolith bucket fired
    // once in a lifetime) — and that newborn face had zero probe coverage while the spec
    // promise 'A writes, B reads through stream+recall' leans half its weight on it.
    const { handler } = stdioHarness(home);
    const a1 = await turn(handler, 1, 'A opening: investigating the ferry retransmission logic');
    const offerA = offerOf(a1)!;
    const a2 = await turn(handler, 2, 'A digging deeper into ferry logic', offerA);
    assert.match(bucketOf(a2)!, /^stdio-local-[0-9a-f]{8}#g1$/, 'A ignited its private bucket');
    // B ignites fresh — the ignition turn is the first turn of a FRESH bucket: projection fires
    const b1 = await turn(handler, 1, 'B opening: picking up work');
    const offerB = offerOf(b1)!;
    const b2 = await turn(handler, 2, 'B first real turn in its own bucket', offerB);
    assert.match(b2, /stream projection \(cross-session/, 'B ignition-turn response carries the cross-session projection block');
    assert.ok(b2.includes('ferry'), `A stream content is visible inside B projection — cross-bucket blackboard alive. block: ${b2.slice(0, 400)}`);
    // and the projection must never leak B own entries back at it
    assert.ok(!b2.includes('B first real turn'), 'projection never echoes the caller own turns back');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('xiaob-r6-audit: SessionRegistry rejects path-traversal processKey values', async () => {
  const { SessionRegistry } = await import('../src/memory/session-registry.js');
  const home = mkHome();
  try {
    for (const bad of ['../escape', 'a/b', 'a\\b', '..']) {
      assert.throws(() => new SessionRegistry(home, bad, 60_000), /invalid processKey/);
    }
    const ok = new SessionRegistry(home, 'pid-1234_ok.1', 60_000);
    assert.equal(ok.processKey, 'pid-1234_ok.1');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});
