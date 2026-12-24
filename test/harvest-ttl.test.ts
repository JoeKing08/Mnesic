/**
 * harvest-session TTL probes (debt #25 closure): cursor state is protocol-verdict
 * evidence with a shelf life, never forever-resident — long-running home servers
 * must not leak one live entry per harvest ever started. The durable ledger file
 * is NEVER trimmed; only the in-memory index reaps, and reaped ids answer exactly
 * like unknown ids.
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

type Handler = (name: string, args: Record<string, unknown>) => Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }>;

function setup(home: string): Handler {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
  const bank = new MemoryBank(engine);
  const staging = new TurnStaging();
  return createMemoryMcpHandler(bank, home, engine, undefined, null as never, staging) as Handler;
}

function tempHome(tag: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mns-hvttl-${tag}-`));
}

test('HTTL-L1: live reap — a harvest older than the TTL is reaped on the next harvest verb; fresh sessions untouched', async () => {
  const home = tempHome('live');
  try {
    const handler = setup(home);
    const start = await handler('memory_harvest_start', {});
    const id = (JSON.parse(start.content[0]!.text) as { harvest_id: string }).harvest_id;
    // still alive: within the default TTL the status verb answers the session
    const alive = await handler('memory_harvest_status', { harvest_id: id });
    assert.equal(alive.isError, undefined, 'fresh harvest answers status');
    // shrink the TTL into the past and reap — operator-tunable without restart is the design
    process.env.MNS_HARVEST_TTL_MS = '1';
    await new Promise((r) => setTimeout(r, 10));
    await handler('memory_harvest_start', {}); // any harvest verb carries the reap
    const gone = await handler('memory_harvest_status', { harvest_id: id });
    assert.ok(gone.isError, 'reaped session answers unknown — never a false-verdict resurrection');
    assert.match(gone.content[0]!.text, /TTL/, 'the refusal honestly names the expiry path');
  } finally {
    delete process.env.MNS_HARVEST_TTL_MS;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('HTTL-L2: replay skip — a ledger-recorded harvest whose started_at predates the TTL is never rehydrated', async () => {
  const home = tempHome('replay');
  try {
    const ledger = path.join(home, 'harvest-ledger.jsonl');
    fs.mkdirSync(home, { recursive: true });
    const ancient = new Date(Date.now() - 30 * 24 * 3600_000).toISOString();
    fs.writeFileSync(ledger, [
      JSON.stringify({ op: 'start', id: 'harvest-ancient', started_at: ancient, total: 3 }),
      JSON.stringify({ op: 'page', id: 'harvest-ancient', cursor: '(first)', next: 'mem-x' }),
      JSON.stringify({ op: 'final', id: 'harvest-ancient' }),
    ].join('\n') + '\n', { mode: 0o600 });
    const handler = setup(home);
    const res = await handler('memory_harvest_status', { harvest_id: 'harvest-ancient' });
    assert.ok(res.isError, 'expired recorded harvest does not resurrect at startup');
    // positive control: a RECENT recorded harvest rehydrates fine — the skip is the TTL, not the replay
    const fresh = new Date().toISOString();
    fs.appendFileSync(ledger, JSON.stringify({ op: 'start', id: 'harvest-fresh', started_at: fresh, total: 3 }) + '\n', { mode: 0o600 });
    const handler2 = setup(home);
    const res2 = await handler2('memory_harvest_status', { harvest_id: 'harvest-fresh' });
    assert.equal(res2.isError, undefined, `positive control: fresh recorded harvest rehydrates — got: ${res2.content[0]!.text.slice(0, 120)}`);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('HTTL-L3: durable ledger is never trimmed by the reap — audit trail outlives the live index', async () => {
  const home = tempHome('durable');
  try {
    const handler = setup(home);
    const start = await handler('memory_harvest_start', {});
    const id = (JSON.parse(start.content[0]!.text) as { harvest_id: string }).harvest_id;
    process.env.MNS_HARVEST_TTL_MS = '1';
    await new Promise((r) => setTimeout(r, 10));
    await handler('memory_harvest_start', {});
    const ledgerRaw = fs.readFileSync(path.join(home, 'harvest-ledger.jsonl'), 'utf8');
    assert.ok(ledgerRaw.includes(id), 'the start record survives in the durable ledger — only the live index reaps');
  } finally {
    delete process.env.MNS_HARVEST_TTL_MS;
    fs.rmSync(home, { recursive: true, force: true });
  }
});
