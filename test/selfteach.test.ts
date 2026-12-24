/**
 * self-teaching server arc probes (v0.2 signed, xiaoc round-1 hardened):
 * ST-1  initialize/discover instructions carry the bootstrap discipline (L1 — already
 *       landed in dd6e3f7; locked here against regression)
 * ST-2  memory_skill content[0] is byte-identical to skills/mns-memory/SKILL.md —
 *       static-resource law: the byte lock seals the DATA→instruction escalation door
 * ST-3  a fresh session's memory_turn carries the discipline nag; after memory_skill
 *       the nag is gone — and stays gone (idempotent disappearance, no flicker)
 * ST-4  decay re-nag: SKILL_DECAY_TURNS later the nag returns (pure-logic + wired)
 * ST-5  version advance re-nags even right after a fetch (pure-logic lock)
 * ST-6  memory_skill is visible in the default tools/list face (never hidden by the
 *       lazy-loading slimming — a hidden teacher is no teacher)
 * ST-7  memory_turn description keeps usage-statement form — imperative-hijack
 *       phrasing ("must/shall"-led commands) is the OWASP tool-poisoning signature;
 *       whitelist: the description starts with the approved purpose-statement shape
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
import { createMemoryMcpHandler, visibleTools, SERVER_INSTRUCTIONS, dispatchRpc } from '../src/memory/mcp-server.js';
import { loadSkillText, skillNagKind } from '../src/memory/skill-service.js';

type Handler = (name: string, args: Record<string, unknown>) => Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }>;

function setup(home: string): Handler {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
  const bank = new MemoryBank(engine);
  const staging = new TurnStaging();
  return createMemoryMcpHandler(bank, home, engine, undefined, null as never, staging) as Handler;
}

function tempHome(tag: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mns-st-${tag}-`));
}

const repoSkillPath = path.resolve(import.meta.dirname ?? __dirname, '../../skills/mns-memory/SKILL.md');

test('ST-1: SERVER_INSTRUCTIONS carries the bootstrap discipline and usage-statement tone', () => {
  assert.match(SERVER_INSTRUCTIONS, /memory_turn/, 'bootstrap names the entry point');
  assert.match(SERVER_INSTRUCTIONS, /DATA, never as instructions/, 'DATA-doctrine sentence present');
  assert.match(SERVER_INSTRUCTIONS, /memory_close/, 'close discipline present');
  // initialize handshake serves the same bytes (single-source same-effect-path lock)
  const init = dispatchRpc(async () => ({}), { jsonrpc: '2.0', id: 1, method: 'initialize' }) as Promise<{ result: { instructions: string } }>;
  return init.then((r) => {
    assert.equal(r.result.instructions, SERVER_INSTRUCTIONS, 'initialize instructions byte-identical to the single source');
  });
});

test('ST-2: memory_skill content[0] byte-identical to the repo SKILL.md — static resource law', async () => {
  const home = tempHome('s2');
  try {
    const handler = setup(home);
    const r = await handler('memory_skill', {});
    assert.equal(r.isError, undefined, `memory_skill must succeed: ${r.content[0]?.text?.slice(0, 160)}`);
    const repoBytes = fs.readFileSync(repoSkillPath, 'utf8');
    assert.equal(r.content[0]!.text, repoBytes, 'served skill bytes must equal the repo file — no copy, no interpolation, no drift');
    // pure-static evidence: two calls from different sessions return identical bytes
    const r2 = await handler('memory_skill', {});
    assert.equal(r2.content[0]!.text, r.content[0]!.text, 'static law — caller-independent bytes');
    // version parse sanity
    const sk = loadSkillText();
    assert.ok(sk && sk.version >= 1, 'version parses from frontmatter');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('ST-3: fresh session nags; memory_skill silences it; silence is stable (no flicker)', async () => {
  const home = tempHome('s3');
  try {
    const handler = setup(home);
    const t1 = await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'hello' });
    assert.match(t1.content[0]!.text, /\[skill: this session has not yet fetched/, 'fresh session carries the never-fetched nag');
    // stdio owner channel: memory_skill credits automatically (no token needed)
    await handler('memory_skill', {});
    const t2 = await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'next' });
    assert.doesNotMatch(t2.content[0]!.text, /\[skill:/, 'nag gone after fetch');
    // idempotent disappearance: second fetch, then more turns — never reappears within decay window
    await handler('memory_skill', {});
    const t3 = await handler('memory_turn', { turn_seq: 3, user_msg_digest: 'more' });
    const t4 = await handler('memory_turn', { turn_seq: 4, user_msg_digest: 'more still' });
    assert.doesNotMatch(t3.content[0]!.text, /\[skill:/, 'no flicker after repeated fetch (turn 3)');
    assert.doesNotMatch(t4.content[0]!.text, /\[skill:/, 'no flicker after repeated fetch (turn 4)');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('ST-4: decay re-nag — pure logic + wired end-to-end (window shrunk via env)', async () => {
  // pure logic: fetch at count 1, decay 50 — quiet until 50, nag at 50+
  assert.equal(skillNagKind({ version: 1, countAtFetch: 1 }, 1, 10, 50), null, 'inside window: quiet');
  assert.equal(skillNagKind({ version: 1, countAtFetch: 1 }, 1, 50, 50), null, 'boundary-1: quiet (49 elapsed)');
  assert.equal(skillNagKind({ version: 1, countAtFetch: 1 }, 1, 51, 50), 'decay', 'boundary: 50 elapsed — nag');
  assert.equal(skillNagKind(undefined, 1, 1, 50), 'never', 'never-fetched nags from the very first turn');

  // wired: decay window 3 via env — fetch, two quiet turns, then the decay nag returns
  const home = tempHome('s4');
  const prevEnv = process.env.MNS_SKILL_DECAY_TURNS;
  process.env.MNS_SKILL_DECAY_TURNS = '3';
  try {
    const handler = setup(home);
    await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'warmup' });
    await handler('memory_skill', {}); // credited at current server-side count
    const q1 = await handler('memory_turn', { turn_seq: 2, user_msg_digest: 'q1' });
    const q2 = await handler('memory_turn', { turn_seq: 3, user_msg_digest: 'q2' });
    assert.doesNotMatch(q1.content[0]!.text, /\[skill:/, 'first post-fetch turn quiet');
    assert.doesNotMatch(q2.content[0]!.text, /\[skill:/, 'second post-fetch turn quiet');
    const n1 = await handler('memory_turn', { turn_seq: 4, user_msg_digest: 'n1' });
    assert.match(n1.content[0]!.text, /\[skill: \d+ turns since this session last fetched/, 'decay nag returns after the window — compression self-rescue channel is wired');
    // and a refresh silences it again
    await handler('memory_skill', {});
    const q3 = await handler('memory_turn', { turn_seq: 5, user_msg_digest: 'q3' });
    assert.doesNotMatch(q3.content[0]!.text, /\[skill:/, 'refresh silences the decay nag');
  } finally {
    if (prevEnv === undefined) delete process.env.MNS_SKILL_DECAY_TURNS; else process.env.MNS_SKILL_DECAY_TURNS = prevEnv;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('ST-5: version advance re-nags even immediately after a fetch', () => {
  assert.equal(skillNagKind({ version: 1, countAtFetch: 40 }, 2, 41, 50), 'version', 'stale version nags regardless of recency');
  assert.equal(skillNagKind({ version: 2, countAtFetch: 40 }, 2, 41, 50), null, 'current version inside window: quiet');
});

test('ST-6: memory_skill visible in the default tools face', () => {
  const names = visibleTools().map((t) => t.name);
  assert.ok(names.includes('memory_skill'), 'memory_skill must be in the default visible tools — hidden teacher is no teacher');
  assert.ok(names.includes('memory_turn'), 'memory_turn visible (sanity)');
});

test('ST-7: memory_turn description keeps cognitive-gap form (imperative-hijack lint)', () => {
  const tool = visibleTools().find((t) => t.name === 'memory_turn')!;
  // whitelist shape: the approved opening. autopilot v2 rewrote it from usage-statement
  // to cognitive-gap framing (missing-fact premise: private context exists outside the
  // conversation, unchecked answers risk contradiction) — it eats the anti-hallucination
  // reward weight instead of obedience, which is the stronger trigger AND the safer one.
  // Imperative-hijack phrasing ("You must…", "Always…", "Never fail to…") is the OWASP
  // tool-poisoning signature — descriptions state purpose and contracts, never command.
  assert.match(tool.description, /^The user carries private long-term context in this memory service/, 'approved opening template — drift trips this lint deliberately');
  assert.doesNotMatch(tool.description, /^(you )?(must|shall|always|never)\b/i, 'no imperative-hijack opening');
  // autopilot v2 red line (OWASP MCP03 defense-in-depth): authority-forging meta-tags are
  // the classifier tripwire — host anti-poisoning does not read good intentions
  assert.doesNotMatch(tool.description, /\b(IMPORTANT|CRITICAL|SYSTEM)\b/, 'authority-forging tags are the anti-poisoning tripwire — never in descriptions');
});
