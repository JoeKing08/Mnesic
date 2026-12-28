/**
 * read-side visibility boundary probes (blocking-debt closure, signed round-7):
 * V1  edge recall NEVER serves owner-only bank content — the online-query side door
 *     is closed even when the bank is inside the server's federation
 * V2  positive control: edge-visible bank content IS served on edge — the boundary
 *     discriminates, it does not blind
 * V3  memory_banks on edge lists ONLY edge-visible banks — existence metadata of
 *     hidden banks never leaks (a bank named 'medical-private' existing is information)
 * V4  write-side closure: edge writes targeting hidden banks refused WITHOUT naming
 *     them; writes to edge-visible banks pass
 * V5  owner channel unaffected — sees and addresses everything (the boundary protects
 *     FROM edge, never constrains the owner)
 * V6  fail-closed migration: absent visibility field = owner-only (hidden)
 * V7  no tool surface reaches visibility mutation — unknown params are dead letters,
 *     the meta file never moves
 * V8  operator ceremony: CLI bank-visibility flips the field with --yes+--reason and
 *     audit evidence lands in the stream rail; without --yes it refuses
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { MemoryBank } from '../src/memory/bank.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { TurnStaging } from '../src/memory/turn-staging.js';
import { createMemoryMcpHandler } from '../src/memory/mcp-server.js';
import { StreamStore } from '../src/memory/stream-store.js';

type Handler = (name: string, args: Record<string, unknown>) => Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }>;

function tempHome(tag: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mns-vis-${tag}-`));
}

function setup(home: string, spaces: readonly string[]): Handler {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
  const bank = new MemoryBank(engine);
  const staging = new TurnStaging();
  return createMemoryMcpHandler(bank, home, engine, spaces, null as never, staging) as Handler;
}

async function edgeRpc(port: number, tok: string, name: string, args: Record<string, unknown>): Promise<string> {
  const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${tok}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
  });
  const json = await res.json() as { result?: { content?: Array<{ text: string }>; isError?: boolean }; error?: unknown };
  return JSON.stringify(json);
}

async function edgeServer(home: string): Promise<{ port: number; close: () => void }> {
  const { initRemoteChannel } = await import('../src/memory/delegate-init.js');
  const { serveMemoryMcpHttp } = await import('../src/memory/mcp-http.js');
  initRemoteChannel(home, 'edgech', { egress: 'standard' });
  const tokenFile = path.join(home, 'tokens.json');
  fs.writeFileSync(tokenFile, JSON.stringify({ edgech: 'tok-edge' }), { mode: 0o600 });
  const srv = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
  await new Promise((r) => setTimeout(r, 300));
  return { port: (srv.address() as { port: number }).port, close: () => srv.close() };
}

test('V1-V6: edge read/write boundary — hidden banks invisible and unaddressable, edge-visible banks fully usable, owner unconstrained', async () => {
  const home = tempHome('main');
  try {
    // two banks in the federation: 'bank' (default — NO visibility field = fail-closed owner-only)
    // and 'shared' (explicitly edge-visible)
    fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ shared: { visibility: 'edge', description: 'edge-shared bank' } }, null, 2), { mode: 0o600 });
    const handler = setup(home, ['bank', 'shared']);
    // seed: owner secrets in 'bank', shareable fact in 'shared'
    const t = await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'seed', targets: ['bank', 'shared'] });
    const beacon = /beacon: (mns-sid-[0-9a-f]{32})/.exec(t.content[0]!.text)![1]!;
    const w1 = await handler('memory_write', { content: 'owner-secret-zqx-病历内容绝不可出站', category: 'fact', importance: 500, beacon, targets: ['bank'] });
    assert.equal(w1.isError, undefined, `owner seed write: ${w1.content[0]?.text}`);
    const w2 = await handler('memory_write', { content: 'shared-fact-zqx-公开可分享的项目状态', category: 'fact', importance: 500, beacon, targets: ['shared'] });
    assert.equal(w2.isError, undefined, `shared seed write: ${w2.content[0]?.text}`);

    // federation config: the production shape is MNS_MEMORY_BANKS declaring the scan
    // federation — the visibility boundary then narrows what edge may see INSIDE it
    const prevBanks = process.env.MNS_MEMORY_BANKS;
    process.env.MNS_MEMORY_BANKS = 'bank,shared';
    const { port, close } = await edgeServer(home);
    try {
      // V1: edge recall for owner secret — invisible even though 'bank' is inside the federation
      const r1 = await edgeRpc(port, 'tok-edge', 'memory_recall', { query: '病历', top_k: 10 });
      assert.ok(!r1.includes('owner-secret-zqx'), `V1: owner-bank content never rides edge recall: ${r1.slice(0, 300)}`);
      // V2 positive control: the shared bank fact IS served — boundary discriminates, never blinds
      const r2 = await edgeRpc(port, 'tok-edge', 'memory_recall', { query: '项目状态', top_k: 10 });
      assert.ok(r2.includes('shared-fact-zqx'), `V2: edge-visible bank content must be served (positive control — silent blindness would pass V1 vacuously): ${r2.slice(0, 300)}`);
      // V3: memory_banks edge view — 'bank' existence never leaks
      const r3 = await edgeRpc(port, 'tok-edge', 'memory_banks', {});
      assert.ok(r3.includes('shared'), 'V3: edge-visible bank listed');
      assert.ok(!r3.includes('"bank —') && !r3.includes('\nbank —'), `V3: owner-only bank existence never leaks to edge: ${r3.slice(0, 300)}`);
      // V4: write side — hidden bank unaddressable, refusal names nothing
      const r4 = await edgeRpc(port, 'tok-edge', 'memory_write', { content: 'edge probe write', category: 'fact', importance: 300, targets: ['bank'] });
      assert.ok(r4.includes('refused'), `V4: edge write to hidden bank refused: ${r4.slice(0, 200)}`);
      assert.ok(!r4.includes('owner-only bank'), 'V4: refusal never confirms which banks exist');
      // positive: write to shared passes
      const r4b = await edgeRpc(port, 'tok-edge', 'memory_turn', { turn_seq: 1, user_msg_digest: 'edge checkin', targets: ['shared'] });
      assert.ok(!r4b.includes('refused'), `V4b: edge check-in targeting edge-visible bank passes: ${r4b.slice(0, 200)}`);
      // V5: owner stdio recall still sees both banks — boundary never constrains the owner
      const r5 = await handler('memory_recall', { query: '病历', top_k: 10 });
      assert.ok(r5.content[0]!.text.includes('owner-secret-zqx'), 'V5: owner recall unaffected — sees owner-bank content');
      const r5b = await handler('memory_recall', { query: '项目状态', top_k: 10 });
      assert.ok(r5b.content[0]!.text.includes('shared-fact-zqx'), 'V5b: owner sees shared bank too');
      // V6 is structural in this same test: 'bank' has NO visibility field at all — fail-closed proven by V1
    } finally {
      close();
      if (prevBanks === undefined) delete process.env.MNS_MEMORY_BANKS; else process.env.MNS_MEMORY_BANKS = prevBanks;
    }
    // V7: tool surface never mutates visibility — unknown params are dead letters
    const metaBefore = fs.readFileSync(path.join(home, 'bank-spaces.json'), 'utf8');
    await handler('memory_write', { content: 'x', category: 'fact', importance: 300, beacon, targets: ['shared'], visibility: 'edge', space_visibility: 'edge' } as Record<string, unknown>);
    const metaAfter = fs.readFileSync(path.join(home, 'bank-spaces.json'), 'utf8');
    assert.equal(metaAfter, metaBefore, 'V7: no tool param mutation path — meta file byte-frozen');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('V8: operator ceremony — CLI bank-visibility flips with --yes+--reason, audit in stream rail; refuses without --yes', async () => {
  const home = tempHome('cli');
  try {
    const cliPath = path.resolve(import.meta.dirname ?? __dirname, '../src/memory/memory-sync.js');
    const run = (extra: string[]): string => {
      try {
        return execFileSync(process.execPath, [cliPath, 'bank-visibility', '--home', home, ...extra], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
      } catch (e) {
        const err = e as { stdout?: string; stderr?: string };
        return `${err.stdout ?? ''}${err.stderr ?? ''}`;
      }
    };
    // refuse without --yes
    const denied = run(['--space', 'shared', '--to', 'edge', '--reason', 'test']);
    assert.match(denied, /refused/, 'opening to edge without --yes refuses');
    // refuse without --reason
    const noReason = run(['--space', 'shared', '--to', 'edge', '--yes']);
    assert.match(noReason, /reason/, 'missing reason refuses — audit evidence never optional');
    // proper ceremony: opens + audit evidence lands
    const ok = run(['--space', 'shared', '--to', 'edge', '--yes', '--reason', 'operator test flip']);
    assert.match(ok, /visibility: owner -> edge/, `ceremony reports the flip: ${ok.slice(0, 200)}`);
    const meta = JSON.parse(fs.readFileSync(path.join(home, 'bank-spaces.json'), 'utf8')) as Record<string, { visibility?: string }>;
    assert.equal(meta.shared?.visibility, 'edge', 'meta file carries the flip');
    // audit evidence in the stream rail — beacons are random ids (session_base is never
    // part of the beacon string), so evidence is content-shaped: scan every stream entry's
    // verbatim for the flip record. Exactness over convenience.
    const store = new StreamStore(home);
    let auditFound = false;
    for (const meta of store.scanMetadata()) {
      for (const full of store.entriesOf(meta.beacon)) {
        if (!store.hasKey(full.entry_id)) continue;
        try {
          const v = store.readVerbatim(full);
          if (v.user_msg.includes('bank-visibility flip') && v.user_msg.includes('shared')) { auditFound = true; break; }
        } catch { /* shredded — skip */ }
      }
      if (auditFound) break;
    }
    assert.ok(auditFound, 'audit evidence (flip record with space name) exists in the stream rail');
    // flip back to owner — no --yes needed (closing is always safe)
    const back = run(['--space', 'shared', '--to', 'owner', '--reason', 'test close']);
    assert.match(back, /edge -> owner/, 'closing flip lands without --yes — closing is always safe');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

// V9 — xiaoc round-3 lock: operator-* audit rail NEVER projects into edge-facing
// surfaces, at existence level. Hidden means hidden extends to the audit rail itself:
// the edge client must not even learn that visibility ceremonies happen, never mind
// which bank they named.
test('V9: operator-visibility-audit evidence never surfaces on edge check-in — existence-level', async () => {
  const home = tempHome('v9');
  try {
    const cli = path.resolve(import.meta.dirname ?? __dirname, '../src/memory/memory-sync.js');
    execFileSync(process.execPath, [cli, 'bank-visibility', '--space', 'shared', '--to', 'edge', '--home', home, '--reason', 'v9 test', '--yes'], { encoding: 'utf-8' });
    fs.writeFileSync(path.join(home, 'tokens.json'), '');
    const srv = await edgeServer(home);
    try {
      const resp = await edgeRpc(srv.port, 'tok-edge', 'memory_turn', {
        action: 'check-in', user_msg_digest: 'hello', turn_seq: 1, session_token: 'v9sess', actor_id: 'actor-v9',
      });
      assert.equal(resp.includes('operator-visibility-audit'), false,
        `audit rail beacon name leaked into edge surface: ${resp.slice(0, 300)}`);
      assert.equal(resp.includes('bank-visibility flip'), false,
        `audit event content leaked into edge surface: ${resp.slice(0, 300)}`);
    } finally {
      srv.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('V10 (xiaob-r1): repeated bank-visibility flips use sequential turn_seq with zero --collision forks and all surface in alerts', () => {
  const home = tempHome('v10');
  try {
    const cli = path.resolve(import.meta.dirname ?? __dirname, '../src/memory/memory-sync.js');
    execFileSync(process.execPath, [cli, 'bank-visibility', '--space', 'shared', '--to', 'edge', '--home', home, '--reason', 'flip 1 open', '--yes'], { encoding: 'utf8' });
    execFileSync(process.execPath, [cli, 'bank-visibility', '--space', 'shared', '--to', 'owner', '--home', home, '--reason', 'flip 2 close'], { encoding: 'utf8' });
    execFileSync(process.execPath, [cli, 'bank-visibility', '--space', 'public', '--to', 'edge', '--home', home, '--reason', 'flip 3 open other', '--yes'], { encoding: 'utf8' });

    const store = new StreamStore(home);
    const metas = store.scanMetadata();
    const collisions = metas.filter((m) => m.beacon.endsWith('--collision'));
    assert.equal(collisions.length, 0, `repeated visibility flips must never collide on turn_seq: ${JSON.stringify(collisions)}`);

    const alertsOut = execFileSync(process.execPath, [cli, 'alerts', '--home', home], { encoding: 'utf8' });
    assert.ok(!alertsOut.includes('[collision]'), `no false collision alert: ${alertsOut}`);
    const visMatches = alertsOut.match(/visibility-ceremony/g) ?? [];
    assert.equal(visMatches.length, 3, `all 3 visibility flips must surface in alerts: ${alertsOut}`);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('V11 (xiaob-r9): edge memory_export/harvest_start obey visibility boundary and never dump owner-only primary bank', async () => {
  const home = tempHome('v11');
  const prevBanks = process.env.MNS_MEMORY_BANKS;
  try {
    fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ shared: { visibility: 'edge' } }, null, 2), { mode: 0o600 });
    const handler = setup(home, ['bank', 'shared']);
    const t = await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'seed v11', targets: ['bank', 'shared'] });
    const beacon = /beacon: (mns-sid-[0-9a-f]{32})/.exec(t.content[0]!.text)![1]!;
    await handler('memory_write', { content: 'v11-owner-private-bank-secret', category: 'fact', importance: 500, beacon, targets: ['bank'] });
    await handler('memory_write', { content: 'v11-shared-edge-visible-fact', category: 'fact', importance: 500, beacon, targets: ['shared'] });

    process.env.MNS_MEMORY_BANKS = 'bank,shared';
    const { port, close } = await edgeServer(home);
    try {
      const hvRaw = await edgeRpc(port, 'tok-edge', 'memory_harvest_start', {});
      const hvText = (JSON.parse(hvRaw) as { result?: { content?: Array<{ text: string }> } }).result?.content?.[0]?.text ?? '{}';
      assert.equal((JSON.parse(hvText) as { total_memories?: number }).total_memories, 1, `edge harvest must count only edge-visible bank entries: ${hvRaw}`);
      const expRaw = await edgeRpc(port, 'tok-edge', 'memory_export', {});
      assert.ok(expRaw.includes('v11-shared-edge-visible-fact'), `edge export must include edge-visible bank: ${expRaw}`);
      assert.ok(!expRaw.includes('v11-owner-private-bank-secret'), `edge export must NEVER leak owner-only primary bank: ${expRaw}`);
    } finally {
      close();
    }
  } finally {
    if (prevBanks === undefined) delete process.env.MNS_MEMORY_BANKS; else process.env.MNS_MEMORY_BANKS = prevBanks;
    fs.rmSync(home, { recursive: true, force: true });
  }
});
