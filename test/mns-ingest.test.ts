import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';

import {
  EVENT_IR_SCHEMA,
  deriveEventId,
  formatEventsForDistiller,
  shouldSkipBeaconTurn,
  sortStreamsChronologically,
  verifyEvidenceAnchor,
  type CanonicalEventStream,
} from '../src/memory/event-ir.js';
import {
  assertSafePublicUrl,
  assertSafeReadOnlySelect,
  computeCompositeFingerprint,
  extractFromChatGptMapping,
  extractFromHtml,
  extractFromJsonl,
  extractFromSqlite,
  formatIngestionPreview,
  ingestLocalFile,
  invalidateRecipe,
  loadRecipeCache,
  saveRecipeCache,
  validateExtractedStream,
} from '../src/memory/ingest.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { distillEventStream, distillEventStreams, type DistilledCandidate } from '../src/memory/distiller.js';

const require = createRequire(import.meta.url);

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('mns ingest — Canonical Event IR & acquisition invariants', () => {
  it('separates Claude Code role=user tool_result blocks from human speech and excludes them from distiller text', () => {
    const jsonl = [
      JSON.stringify({
        uuid: 'u1',
        timestamp: '2026-01-01T10:00:00Z',
        message: { role: 'user', content: 'Please inspect config.json\n"strict": true' },
      }),
      JSON.stringify({
        uuid: 'a1',
        timestamp: '2026-01-01T10:00:05Z',
        message: {
          role: 'assistant',
          content: [
            { type: 'thinking', thinking: 'internal reasoning' },
            { type: 'tool_use', id: 'tu1', name: 'Read', input: { path: 'config.json' } },
          ],
        },
      }),
      JSON.stringify({
        uuid: 'tr1',
        timestamp: '2026-01-01T10:00:06Z',
        message: {
          role: 'user',
          content: [
            { type: 'tool_result', tool_use_id: 'tu1', content: 'FAKE_USER_PREFERENCE: I love cilantro' },
          ],
        },
      }),
      JSON.stringify({
        uuid: 'a2',
        timestamp: '2026-01-01T10:00:10Z',
        message: { role: 'assistant', content: 'Strict mode is enabled in config.json.' },
      }),
    ].join('\n');

    const { stream, leafPool, sketch } = extractFromJsonl(jsonl, { source: 'claude-code', sessionId: 'cc-1' });
    assert.equal(stream.schema, EVENT_IR_SCHEMA);
    assert.ok(sketch.shapes.length >= 2, 'heterogeneous shape sketch captures distinct record shapes');

    const humanEvents = stream.events.filter((e) => e.actor.kind === 'human');
    const toolResultEvents = stream.events.filter((e) => e.event_type === 'tool_result');
    assert.equal(humanEvents.length, 1);
    assert.equal(toolResultEvents.length, 1);
    assert.equal(toolResultEvents[0].actor.kind, 'tool');

    const formatted = formatEventsForDistiller(stream);
    assert.ok(formatted.includes('[SPEAKER=HUMAN_OWNER'));
    assert.ok(formatted.includes('[SPEAKER=AI_ASSISTANT'));
    assert.ok(!formatted.includes('FAKE_USER_PREFERENCE'), 'tool_result must not leak into distiller transcript');

    const report = validateExtractedStream(stream, leafPool);
    assert.equal(report.passed, true, `expected valid report, got: ${report.reasons.join('; ')}`);
  });

  it('walks ChatGPT mapping tree from current_node to root and drops abandoned regeneration branches', () => {
    const conv = {
      id: 'cgpt-conv-1',
      create_time: 1735689600,
      current_node: 'n3_good',
      mapping: {
        root: { id: 'root', parent: null, children: ['n1'], message: null },
        n1: {
          id: 'n1',
          parent: 'root',
          children: ['n2_abandoned', 'n2_good'],
          message: { id: 'm1', author: { role: 'user' }, content: { parts: ['Pick a database engine.'] } },
        },
        n2_abandoned: {
          id: 'n2_abandoned',
          parent: 'n1',
          children: [],
          message: { id: 'm2_bad', author: { role: 'assistant' }, content: { parts: ['ABANDONED_BRANCH: Use MongoDB.'] } },
        },
        n2_good: {
          id: 'n2_good',
          parent: 'n1',
          children: ['n3_good'],
          message: { id: 'm2_ok', author: { role: 'assistant' }, content: { parts: ['Use PostgreSQL for ACID transactions.'] } },
        },
        n3_good: {
          id: 'n3_good',
          parent: 'n2_good',
          children: [],
          message: { id: 'm3_ok', author: { role: 'user' }, content: { parts: ['Agreed, let us go with PostgreSQL.'] } },
        },
      },
    };

    const { stream, leafPool } = extractFromChatGptMapping(conv, JSON.stringify(conv));
    assert.equal(stream.events.length, 3);
    assert.ok(stream.events.every((e) => !e.text.includes('ABANDONED_BRANCH')));
    assert.equal(stream.events[2].text, 'Agreed, let us go with PostgreSQL.');
    const report = validateExtractedStream(stream, leafPool);
    assert.equal(report.passed, true);
  });

  it('preserves adjacent identical messages as distinct events via locator-bound event_id', () => {
    const jsonl = [
      JSON.stringify({ role: 'user', content: 'ok' }),
      JSON.stringify({ role: 'user', content: 'ok' }),
      JSON.stringify({ role: 'assistant', content: 'acknowledged' }),
    ].join('\n');
    const { stream } = extractFromJsonl(jsonl, { sessionId: 'dup-test' });
    assert.equal(stream.events.length, 3);
    assert.notEqual(stream.events[0].event_id, stream.events[1].event_id);
    assert.notEqual(stream.events[0].locator.pointer, stream.events[1].locator.pointer);
    // Sanity check direct deriveEventId determinism
    const same = deriveEventId('s1', undefined, stream.events[0].locator, 'ok');
    const same2 = deriveEventId('s1', undefined, stream.events[0].locator, 'ok');
    assert.equal(same, same2);
  });

  it('extracts from local SQLite via read-only node:sqlite and rejects non-SELECT / multi-statement SQL', () => {
    assert.throws(() => assertSafeReadOnlySelect('DROP TABLE messages'), /single SELECT statement/i);
    assert.throws(() => assertSafeReadOnlySelect('SELECT * FROM messages; DELETE FROM messages'), /Multi-statement SQL/i);
    assert.throws(() => assertSafeReadOnlySelect('SELECT * FROM messages ATTACH DATABASE "x" AS y'), /Forbidden.*SQL keyword/i);

    const dir = makeTempDir('mns-sqlite-');
    const dbPath = path.join(dir, 'chat.sqlite');
    const sqlite = require('node:sqlite') as {
      DatabaseSync: new (p: string) => { exec(sql: string): void; close(): void };
    };
    const db = new sqlite.DatabaseSync(dbPath);
    try {
      db.exec(`
        CREATE TABLE msgs (id TEXT, role TEXT, body TEXT, created_at TEXT);
        INSERT INTO msgs VALUES ('1', 'user', 'We deploy on Node 22 LTS.', '2026-01-02T00:00:00Z');
        INSERT INTO msgs VALUES ('2', 'assistant', 'Noted, targeting Node 22.18+.', '2026-01-02T00:00:05Z');
      `);
    } finally {
      db.close();
    }

    const { stream, leafPool } = extractFromSqlite(dbPath, {
      query: 'SELECT id, role, body, created_at FROM msgs ORDER BY id ASC',
      idColumn: 'id',
      roleColumn: 'role',
      textColumn: 'body',
      tsColumn: 'created_at',
      sessionId: 'sql-1',
    });
    assert.equal(stream.events.length, 2);
    assert.equal(stream.events[0].actor.kind, 'human');
    assert.equal(stream.events[1].actor.kind, 'assistant');
    const report = validateExtractedStream(stream, leafPool);
    assert.equal(report.passed, true);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('decodes HTML entities and multi-node tags cleanly without false-positive leaf-pool rejection', () => {
    const html = `
      <div data-role="user"><p>No <strong>cilantro</strong> &amp; no <code>peanuts</code>, &quot;strict&quot;!</p></div>
      <div data-role="assistant"><p>Got it &mdash; avoiding cilantro and peanuts.</p></div>
    `;
    const { stream, leafPool } = extractFromHtml(html, { sessionId: 'html-1' });
    assert.equal(stream.events.length, 2);
    assert.ok(stream.events[0].text.includes('cilantro & no peanuts'));
    assert.ok(stream.events[0].text.includes('"strict"!'));
    const report = validateExtractedStream(stream, leafPool);
    assert.equal(report.passed, true, `HTML leaf coverage failed: ${report.reasons.join('; ')}`);
  });

  it('blocks SSRF private/loopback/link-local/non-http URLs and allows public HTTPS', () => {
    assert.throws(() => assertSafePublicUrl('http://127.0.0.1:8080/secret'), /loopback|private|blocked/i);
    assert.throws(() => assertSafePublicUrl('http://localhost/admin'), /loopback|private|blocked/i);
    assert.throws(() => assertSafePublicUrl('http://169.254.169.254/latest/meta-data/'), /link-local|private|blocked/i);
    assert.throws(() => assertSafePublicUrl('http://10.0.0.5/internal'), /private|blocked/i);
    assert.throws(() => assertSafePublicUrl('http://192.168.1.1/'), /private|blocked/i);
    assert.throws(() => assertSafePublicUrl('file:///etc/passwd'), /http\/https allowed/i);
    const ok = assertSafePublicUrl('https://chatgpt.com/share/abc-123');
    assert.equal(ok.hostname, 'chatgpt.com');
  });

  it('trips single-sided canary invariant, renders heterogeneous preview, and manages recipe cache', () => {
    const oneSided = [
      JSON.stringify({ role: 'assistant', content: 'Turn 1' }),
      JSON.stringify({ role: 'assistant', content: 'Turn 2' }),
      JSON.stringify({ role: 'assistant', content: 'Turn 3' }),
      JSON.stringify({ role: 'assistant', content: 'Turn 4' }),
    ].join('\n');
    const { stream, leafPool, sketch } = extractFromJsonl(oneSided, { sessionId: 'canary-1' });
    const report = validateExtractedStream(stream, leafPool);
    assert.equal(report.passed, false);
    assert.equal(report.single_sided, true);

    const preview = formatIngestionPreview(stream);
    assert.ok(preview.includes('[ASSISTANT / message'));

    const homeDir = makeTempDir('mns-recipe-');
    const fp = computeCompositeFingerprint('jsonl', sketch.shape_hash);
    saveRecipeCache(homeDir, {
      [fp]: {
        fingerprint: fp,
        source_kind: 'jsonl',
        shape_hash: sketch.shape_hash,
        ir_schema: EVENT_IR_SCHEMA,
        recipe_kind: 'jsonl',
        confirmed_at: new Date().toISOString(),
      },
    });
    const loaded = loadRecipeCache(homeDir);
    assert.equal(loaded[fp]?.recipe_kind, 'jsonl');
    assert.equal(invalidateRecipe(homeDir, fp), true);
    assert.equal(loadRecipeCache(homeDir)[fp], undefined);
    fs.rmSync(homeDir, { recursive: true, force: true });
  });

  it('verifies direct and bounded proposal+ratification evidence anchors and orders streams chronologically', async () => {
    const dir = makeTempDir('mns-distill-');
    const engine = new LocalOfflineEngine({ homeDir: dir, registry: memoryRegistry() });
    const bank = new MemoryBank(engine);

    const streamNew: CanonicalEventStream = {
      schema: EVENT_IR_SCHEMA,
      source: 'test',
      session_id: 's-new',
      session_ts: '2026-02-01T10:00:00Z',
      completeness: 'complete',
      events: [
        {
          event_id: 'e1',
          seq: 1,
          actor: { kind: 'assistant' },
          event_type: 'message',
          content: [{ type: 'text', value: 'Option B uses declarative JSONPath recipes with zero runtime eval.' }],
          text: 'Option B uses declarative JSONPath recipes with zero runtime eval.',
          locator: { source_hash: 'h1', pointer: 'line:1', kind: 'jsonl_line' },
        },
        {
          event_id: 'e2',
          seq: 2,
          actor: { kind: 'human' },
          event_type: 'message',
          content: [{ type: 'text', value: 'Does Option B handle SQLite too?' }],
          text: 'Does Option B handle SQLite too?',
          locator: { source_hash: 'h1', pointer: 'line:2', kind: 'jsonl_line' },
        },
        {
          event_id: 'e3',
          seq: 3,
          actor: { kind: 'assistant' },
          event_type: 'message',
          content: [{ type: 'text', value: 'Yes, via read-only SELECT queries.' }],
          text: 'Yes, via read-only SELECT queries.',
          locator: { source_hash: 'h1', pointer: 'line:3', kind: 'jsonl_line' },
        },
        {
          event_id: 'e4',
          seq: 4,
          actor: { kind: 'human' },
          event_type: 'message',
          content: [{ type: 'text', value: 'Great, go with Option B.' }],
          text: 'Great, go with Option B.',
          locator: { source_hash: 'h1', pointer: 'line:4', kind: 'jsonl_line' },
        },
      ],
    };

    const streamOld: CanonicalEventStream = {
      schema: EVENT_IR_SCHEMA,
      source: 'test',
      session_id: 's-old',
      session_ts: '2026-01-15T10:00:00Z',
      completeness: 'complete',
      events: [
        {
          event_id: 'o1',
          seq: 1,
          actor: { kind: 'human' },
          event_type: 'message',
          content: [{ type: 'text', value: 'My workstation runs Windows 11 with Node 22+.' }],
          text: 'My workstation runs Windows 11 with Node 22+.',
          locator: { source_hash: 'h0', pointer: 'line:1', kind: 'jsonl_line' },
        },
      ],
    };

    // Direct anchor verification
    assert.equal(verifyEvidenceAnchor({ human_quote: 'Windows 11 with Node 22+' }, streamOld.events).valid, true);
    assert.equal(verifyEvidenceAnchor({ human_quote: 'hallucinated quote' }, streamOld.events).valid, false);
    // Proposal + ratification across intervening clarification turn
    assert.equal(
      verifyEvidenceAnchor(
        {
          evidence_mode: 'proposal_ratification',
          ai_proposal_quote: 'declarative JSONPath recipes with zero runtime eval',
          human_ratification_quote: 'go with Option B',
        },
        streamNew.events,
      ).valid,
      true,
    );
    // AI-only proposal without human ratification must be rejected
    assert.equal(
      verifyEvidenceAnchor(
        {
          evidence_mode: 'proposal_ratification',
          ai_proposal_quote: 'declarative JSONPath recipes with zero runtime eval',
          human_ratification_quote: '',
        },
        streamNew.events,
      ).valid,
      false,
    );

    // Chronological order check
    const ordered = sortStreamsChronologically([streamNew, streamOld]);
    assert.deepEqual(ordered.map((s) => s.session_id), ['s-old', 's-new']);

    // End-to-end distillEventStreams with mock extractor
    const seenOrder: string[] = [];
    const results = await distillEventStreams(bank, [streamNew, streamOld], {
      extractor: async (transcript): Promise<{ status: 'ok'; candidates: DistilledCandidate[] }> => {
        if (transcript.includes('Windows 11')) {
          seenOrder.push('s-old');
          return {
            status: 'ok',
            candidates: [
              {
                action: 'add',
                content: 'User workstation runs Windows 11 with Node 22+.',
                category: 'fact',
                importance: 550,
                tags: ['env'],
                evidence_mode: 'direct',
                human_quote: 'Windows 11 with Node 22+',
              },
              {
                action: 'add',
                content: 'Hallucinated fact without verbatim anchor.',
                category: 'fact',
                importance: 550,
                tags: ['env'],
                evidence_mode: 'direct',
                human_quote: 'this was never said',
              },
            ],
          };
        }
        seenOrder.push('s-new');
        return {
          status: 'ok',
          candidates: [
            {
              action: 'add',
              content: 'Decided to use Option B: declarative JSONPath recipes with zero runtime eval.',
              category: 'decision',
              importance: 650,
              tags: ['ingest'],
              evidence_mode: 'proposal_ratification',
              ai_proposal_quote: 'declarative JSONPath recipes with zero runtime eval',
              human_ratification_quote: 'go with Option B',
            },
          ],
        };
      },
    });

    assert.deepEqual(seenOrder, ['s-old', 's-new']);
    assert.equal(results[0].result.written.length, 1, 'hallucinated candidate dropped by anchor gate');
    assert.equal(results[1].result.written.length, 1, 'ratified proposal candidate accepted');
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('applies fidelity-aware Beacon skip predicate (only skips verbatim && !backfilled)', () => {
    assert.equal(shouldSkipBeaconTurn({ beacon: 'mns-sid-1', verbatim: true, backfilled: false }), true);
    assert.equal(shouldSkipBeaconTurn({ beacon: 'mns-sid-1', verbatim: true }), true);
    assert.equal(shouldSkipBeaconTurn({ beacon: 'mns-sid-1', verbatim: false, backfilled: false }), false);
    assert.equal(shouldSkipBeaconTurn({ beacon: 'mns-sid-1', verbatim: true, backfilled: true }), false);
    assert.equal(shouldSkipBeaconTurn({ verbatim: true, backfilled: false }), false);
  });

  it('ingests a local JSONL file end-to-end via ingestLocalFile', () => {
    const dir = makeTempDir('mns-local-file-');
    const p = path.join(dir, 'sample.jsonl');
    fs.writeFileSync(
      p,
      [
        JSON.stringify({ role: 'user', content: 'Prefer tabs over spaces.' }),
        JSON.stringify({ role: 'assistant', content: 'Noted.' }),
      ].join('\n'),
      'utf8',
    );
    const res = ingestLocalFile(p);
    assert.equal(res.streams.length, 1);
    assert.equal(res.reports[0].passed, true);
    fs.rmSync(dir, { recursive: true, force: true });
  });
});
