import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { promisify } from 'node:util';
import vm from 'node:vm';

const execFileAsync = promisify(execFile);

import {
  EVENT_IR_SCHEMA,
  deriveEventId,
  filterBeaconCommittedEvents,
  formatEventsForDistiller,
  shouldSkipBeaconTurn,
  sortStreamsChronologically,
  verifyEvidenceAnchor,
  type CanonicalEventStream,
} from '../src/memory/event-ir.js';
import {
  assertSafePublicUrl,
  assertSafePublicUrlResolved,
  assertSafeReadOnlySelect,
  computeCompositeFingerprint,
  computeHtmlDomSkeletonHash,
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
import { StreamStore } from '../src/memory/stream-store.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { buildExtractionPrompt, distillEventStream, distillEventStreams, type DistilledCandidate } from '../src/memory/distiller.js';
import { createMemoryMcpHandler, visibleTools } from '../src/memory/mcp-server.js';
import { initRemoteChannel, loadRemoteChannel } from '../src/memory/delegate-init.js';
import { loadIngestBatches, loadStagedIngest, undoIngestBatch } from '../src/memory/ingest-stage.js';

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

  it('requests evidence-anchor fields in buildExtractionPrompt when requireEvidenceAnchor is enabled', () => {
    const anchorPrompt = buildExtractionPrompt('[SPEAKER=HUMAN_OWNER | seq=1 | event_id=e1] Prefer dark mode.', [], { requireEvidenceAnchor: true });
    assert.match(anchorPrompt, /evidence_mode/);
    assert.match(anchorPrompt, /human_quote/);
    assert.match(anchorPrompt, /ai_proposal_quote/);
    assert.match(anchorPrompt, /human_ratification_quote/);
    assert.match(anchorPrompt, /SPEAKER=HUMAN_OWNER/);

    const legacyPrompt = buildExtractionPrompt('user: Prefer dark mode.');
    assert.doesNotMatch(legacyPrompt, /human_ratification_quote/);
  });

  it('distills plain-text fallback with unverified_import tag and <=300 importance cap without 100% rejection', async () => {
    const dir = makeTempDir('mns-plaintext-');
    const txtPath = path.join(dir, 'notes.txt');
    fs.writeFileSync(txtPath, 'Raw notes: user prefers 4-space indentation for Python projects.', 'utf8');
    const ingested = ingestLocalFile(txtPath);
    assert.equal(ingested.reports[0].passed, true);

    const engine = new LocalOfflineEngine({ homeDir: dir, registry: memoryRegistry() });
    const bank = new MemoryBank(engine);
    const res = await distillEventStream(bank, ingested.streams[0], {
      extractor: async () => ({
        status: 'ok',
        candidates: [
          {
            action: 'add',
            content: 'User prefers 4-space indentation for Python projects.',
            category: 'preference',
            importance: 750,
            tags: ['style'],
            evidence_mode: 'direct',
            human_quote: '4-space indentation for Python projects',
          },
          {
            action: 'add',
            content: 'Fabricated preference not in raw text.',
            category: 'preference',
            importance: 600,
            tags: ['style'],
            evidence_mode: 'direct',
            human_quote: 'completely fabricated quote',
          },
        ],
      }),
    });
    assert.equal(res.written.length, 1);
    assert.equal(res.rejected.length, 1);
    const stored = bank.scan({}).find((e) => e.memory_id === res.written[0]);
    assert.ok(stored);
    assert.ok(stored.importance <= 300, `expected importance <= 300, got ${stored.importance}`);
    assert.ok(stored.tags.includes('unverified_import'));
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('extracts nested same-tag HTML blocks without truncation and shares DOM-skeleton fingerprints across file paths', () => {
    const dir = makeTempDir('mns-html-nest-');
    const htmlA = `
      <main>
        <div data-role="user" class="turn">
          <div class="prose">First paragraph with <span>inline</span> text.</div>
          <div class="prose">Second nested div that must not be truncated!</div>
        </div>
        <div data-role="assistant" class="turn">
          <div class="reply"><div>Confirmed nested reply.</div></div>
        </div>
      </main>
    `;
    const htmlB = `
      <main>
        <div data-role="user" class="turn">
          <div class="prose">Different conversation text on another day.</div>
          <div class="prose">Another second paragraph.</div>
        </div>
        <div data-role="assistant" class="turn">
          <div class="reply"><div>Different assistant answer.</div></div>
        </div>
      </main>
    `;
    const fileA = path.join(dir, 'export-a.html');
    const fileB = path.join(dir, 'export-b.html');
    fs.writeFileSync(fileA, htmlA, 'utf8');
    fs.writeFileSync(fileB, htmlB, 'utf8');

    const resA = ingestLocalFile(fileA);
    const resB = ingestLocalFile(fileB);
    assert.equal(resA.reports[0].passed, true);
    assert.equal(resA.streams[0].events.length, 2);
    assert.match(resA.streams[0].events[0].text, /Second nested div that must not be truncated!/);
    assert.match(resA.streams[0].events[1].text, /Confirmed nested reply\./);
    assert.equal(resA.fingerprint, resB.fingerprint, 'same HTML template at different paths must share one recipe fingerprint');
    assert.notEqual(computeHtmlDomSkeletonHash(htmlA), computeHtmlDomSkeletonHash('<section><p>other</p></section>'));
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('enforces monotonic token order in validateExtractedStream fallback (rejects reordered words)', () => {
    const stream: CanonicalEventStream = {
      schema: EVENT_IR_SCHEMA,
      source: 'test',
      session_id: 's-order',
      completeness: 'complete',
      events: [
        {
          event_id: 'e1',
          seq: 1,
          actor: { kind: 'human' },
          event_type: 'message',
          content: [{ type: 'text', value: 'gamma beta alpha' }],
          text: 'gamma beta alpha',
          locator: { source_hash: 'h1', pointer: 'line:1', kind: 'jsonl_line' },
        },
        {
          event_id: 'e2',
          seq: 2,
          actor: { kind: 'assistant' },
          event_type: 'message',
          content: [{ type: 'text', value: 'ok' }],
          text: 'ok',
          locator: { source_hash: 'h1', pointer: 'line:2', kind: 'jsonl_line' },
        },
      ],
    };
    const report = validateExtractedStream(stream, ['alpha beta gamma', 'ok']);
    assert.equal(report.passed, false);
    assert.ok(report.reasons.some((r) => r.includes('ordered decoded leaf-pool')));
  });

  it('skips high-fidelity committed Beacon turns while keeping backfilled/non-verbatim turns for upgrade', async () => {
    const dir = makeTempDir('mns-beacon-wire-');
    const engine = new LocalOfflineEngine({ homeDir: dir, registry: memoryRegistry() });
    const bank = new MemoryBank(engine);
    const stream: CanonicalEventStream = {
      schema: EVENT_IR_SCHEMA,
      source: 'jsonl-file',
      session_id: 'mns-sid-demo1',
      completeness: 'complete',
      events: [
        {
          event_id: 'b1',
          seq: 1,
          actor: { kind: 'human' },
          event_type: 'message',
          content: [{ type: 'text', value: 'Turn 1 already committed verbatim.' }],
          text: 'Turn 1 already committed verbatim.',
          locator: { source_hash: 'hb', pointer: 'line:1', kind: 'jsonl_line' },
        },
        {
          event_id: 'b2',
          seq: 2,
          actor: { kind: 'human' },
          event_type: 'message',
          content: [{ type: 'text', value: 'Turn 2 was backfilled and needs lossless upgrade.' }],
          text: 'Turn 2 was backfilled and needs lossless upgrade.',
          locator: { source_hash: 'hb', pointer: 'line:2', kind: 'jsonl_line' },
        },
      ],
    };
    const committed = new Map([
      ['mns-sid-demo1#1', { beacon: 'mns-sid-demo1', verbatim: true, backfilled: false }],
      ['mns-sid-demo1#2', { beacon: 'mns-sid-demo1', verbatim: true, backfilled: true }],
    ]);
    const filtered = filterBeaconCommittedEvents(stream, committed);
    assert.equal(filtered.events.length, 1);
    assert.equal(filtered.events[0].event_id, 'b2');

    let seenTranscript = '';
    const res = await distillEventStream(bank, stream, {
      committedBeacons: committed,
      extractor: async (t) => {
        seenTranscript = t;
        return { status: 'empty', candidates: [] };
      },
    });
    assert.equal(res.extraction_status, 'empty');
    assert.doesNotMatch(seenTranscript, /Turn 1 already committed verbatim/);
    assert.match(seenTranscript, /Turn 2 was backfilled/);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('supports mns ingest config --test, distill via saved config, incremental cursor skip, and batch undo end-to-end', async () => {
    const dir = makeTempDir('mns-ingest-e2e-');
    const homeDir = path.join(dir, 'home');
    const samplePath = path.join(dir, 'chat.jsonl');
    fs.writeFileSync(
      samplePath,
      [
        JSON.stringify({ role: 'user', content: 'I always use Beijing time UTC+8 for schedules.' }),
        JSON.stringify({ role: 'assistant', content: 'Got it, noted UTC+8.' }),
      ].join('\n'),
      'utf8',
    );

    // Local stub OpenAI-compatible Distiller endpoint
    let receivedPrompt = '';
    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        const payload = JSON.parse(body) as { messages?: Array<{ content?: string }> };
        const prompt = payload.messages?.[0]?.content ?? '';
        if (prompt.includes('Reply with [] only.')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ choices: [{ message: { content: '[]' } }] }));
          return;
        }
        receivedPrompt = prompt;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          choices: [{
            message: {
              content: JSON.stringify([{
                action: 'add',
                content: 'User uses Beijing time UTC+8 for schedules.',
                category: 'preference',
                importance: 550,
                tags: ['timezone'],
                evidence_mode: 'direct',
                human_quote: 'Beijing time UTC+8 for schedules',
              }]),
            },
          }],
        }));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const endpointUrl = `http://127.0.0.1:${addr.port}/v1/chat/completions`;
    const cliPath = path.resolve(process.cwd(), 'dist', 'src', 'memory', 'mns-ingest.js');
    const cleanEnv = { ...process.env };
    delete cleanEnv.MNS_MEMORY_DISTILL_URL;
    delete cleanEnv.MNS_MEMORY_DISTILL_KEY;

    try {
      // 1. Save config & verify key is not echoed
      const { stdout: saveOut } = await execFileAsync(process.execPath, [cliPath, 'config', '--home', homeDir, '--url', endpointUrl, '--model', 'stub-model', '--key', 'sk-secret-do-not-echo'], { env: cleanEnv, encoding: 'utf8' });
      assert.doesNotMatch(saveOut, /sk-secret-do-not-echo/);
      assert.equal(JSON.parse(saveOut.trim()).key_present, true);

      // 2. Connectivity test
      const { stdout: testOut } = await execFileAsync(process.execPath, [cliPath, 'config', '--home', homeDir, '--test'], { env: cleanEnv, encoding: 'utf8' });
      assert.equal(JSON.parse(testOut.trim()).ok, true);

      // 3. Distill via saved config (zero env vars)
      const { stdout: ingestOut } = await execFileAsync(process.execPath, [cliPath, samplePath, '--home', homeDir, '--confirm', '--distill'], { env: cleanEnv, encoding: 'utf8' });
      assert.match(ingestOut, /1 written/);
      assert.match(receivedPrompt, /evidence_mode/);

      // 4. Re-run skips unchanged file
      const { stdout: skipOut } = await execFileAsync(process.execPath, [cliPath, samplePath, '--home', homeDir, '--confirm', '--distill'], { env: cleanEnv, encoding: 'utf8' });
      assert.match(skipOut, /\[SKIP unchanged\]/);

      // 5. Batches list + undo forgets the written memory
      const { stdout: batchesOut } = await execFileAsync(process.execPath, [cliPath, 'batches', '--home', homeDir, '--json'], { env: cleanEnv, encoding: 'utf8' });
      const batches = JSON.parse(batchesOut) as Array<{ batch_id: string; written_ids: string[]; undone_at: string | null }>;
      assert.equal(batches.length, 1);
      assert.equal(batches[0].written_ids.length, 1);
      assert.equal(batches[0].undone_at, null);

      const { stdout: undoOut } = await execFileAsync(process.execPath, [cliPath, 'undo', batches[0].batch_id, '--home', homeDir], { env: cleanEnv, encoding: 'utf8' });
      assert.match(undoOut, /1\/1 memories forgotten/);

      const engine = new LocalOfflineEngine({ homeDir, registry: memoryRegistry() });
      const bank = new MemoryBank(engine);
      const active = bank.scan({}).filter((e) => !e.forgotten && !e.superseded);
      assert.equal(active.length, 0);

      // 6. Batch undo resets the incremental cursor so re-ingesting re-distills without --force
      const { stdout: reIngestOut } = await execFileAsync(process.execPath, [cliPath, samplePath, '--home', homeDir, '--confirm', '--distill'], { env: cleanEnv, encoding: 'utf8' });
      assert.doesNotMatch(reIngestOut, /\[SKIP unchanged\]/);
      assert.match(reIngestOut, /1 written/);

      // 7. StreamStore Beacon wiring skips live verbatim turns while upgrading backfilled turns
      const store = new StreamStore(homeDir);
      store.append({ beacon: 'mns-sid-livecli', turn_seq: 1, user_msg: 'Already captured live in turn 1.', verbatim: true, backfilled: false });
      store.append({ beacon: 'mns-sid-livecli', turn_seq: 2, user_msg: 'Backfilled turn 2.', verbatim: true, backfilled: true });
      const beaconChat = path.join(dir, 'beacon-chat.jsonl');
      fs.writeFileSync(
        beaconChat,
        [
          JSON.stringify({ role: 'user', content: 'Turn 1: Already captured live [mns-sid-livecli].' }),
          JSON.stringify({ role: 'assistant', content: 'Turn 1 ack.' }),
          JSON.stringify({ role: 'user', content: 'Turn 2: Backfilled needs upgrade, Beijing time UTC+8 for schedules.' }),
          JSON.stringify({ role: 'assistant', content: 'Turn 2 ack.' }),
        ].join('\n'),
        'utf8',
      );
      receivedPrompt = '';
      const { stdout: beaconOut } = await execFileAsync(process.execPath, [cliPath, beaconChat, '--home', homeDir, '--confirm', '--distill'], { env: cleanEnv, encoding: 'utf8' });
      assert.match(beaconOut, /1 written/);
      assert.doesNotMatch(receivedPrompt, /Already captured live/);
      assert.match(receivedPrompt, /Backfilled needs upgrade/);
    } finally {
      server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('recognizes Antigravity JSONL roles, unwraps <USER_REQUEST>, filters tool/system noise, and trips all-unknown canary', () => {
    const agJsonl = [
      JSON.stringify({
        step_index: 0,
        source: 'USER_EXPLICIT',
        type: 'USER_INPUT',
        created_at: '2026-11-27T13:42:55+08:00',
        content: '<CONTEXT_SUMMARY>\nPrevious AI summary: user prefers Ruby.\n</CONTEXT_SUMMARY><USER_REQUEST>\nPrefer concise TypeScript answers.\n</USER_REQUEST>\n<SYSTEM_MESSAGE>hidden notice</SYSTEM_MESSAGE>',
      }),
      JSON.stringify({
        step_index: 1,
        source: 'MODEL',
        type: 'PLANNER_RESPONSE',
        created_at: '2026-11-27T13:42:58+08:00',
        thinking: 'checking config',
        tool_calls: [{ name: 'read_file', args: {} }],
      }),
      JSON.stringify({
        step_index: 2,
        source: 'MODEL',
        type: 'GENERIC',
        created_at: '2026-11-27T13:43:00+08:00',
        content: 'HUGE_TOOL_STDOUT_NOISE',
      }),
      JSON.stringify({
        step_index: 3,
        source: 'MODEL',
        type: 'PLANNER_RESPONSE',
        created_at: '2026-11-27T13:43:02+08:00',
        content: 'Understood, keeping answers concise in TypeScript.',
      }),
      JSON.stringify({
        step_index: 4,
        source: 'SYSTEM',
        type: 'SYSTEM_MESSAGE',
        created_at: '2026-11-27T13:43:05+08:00',
        content: 'SYSTEM_COMPACTION_NOTICE',
      }),
      JSON.stringify({
        step_index: 5,
        source: 'SYSTEM',
        type: 'CHECKPOINT',
        created_at: '2026-11-27T13:43:06+08:00',
        content: '# Resuming from a compaction',
      }),
    ].join('\n');
    const extracted = extractFromJsonl(agJsonl, { source: 'jsonl-file', sessionId: 'ag-demo' });
    const report = validateExtractedStream(extracted.stream, extracted.leafPool);
    assert.equal(report.passed, true, `expected valid Antigravity report: ${report.reasons.join('; ')}`);
    assert.equal(report.human_count, 1);
    assert.equal(report.assistant_count, 1);
    assert.equal(extracted.stream.events[0].text, 'Prefer concise TypeScript answers.');
    assert.equal(extracted.stream.events[1].event_type, 'tool_call');
    assert.equal(extracted.stream.events[2].actor.kind, 'tool');
    assert.equal(extracted.stream.events[2].event_type, 'tool_result');
    assert.equal(extracted.stream.events[4].actor.kind, 'system');
    assert.equal(extracted.stream.events[5].actor.kind, 'system');

    // AI compaction summary inside wrapped USER_INPUT must NOT verify as human quote
    assert.equal(verifyEvidenceAnchor({ human_quote: 'user prefers Ruby' }, extracted.stream.events).valid, false);
    assert.equal(verifyEvidenceAnchor({ human_quote: 'Prefer concise TypeScript answers.' }, extracted.stream.events).valid, true);

    const formatted = formatEventsForDistiller(extracted.stream);
    assert.doesNotMatch(formatted, /HUGE_TOOL_STDOUT_NOISE/);
    assert.doesNotMatch(formatted, /SYSTEM_COMPACTION_NOTICE/);
    assert.doesNotMatch(formatted, /Resuming from a compaction/);
    assert.match(formatted, /Prefer concise TypeScript answers\./);

    const unknownJsonl = [
      JSON.stringify({ type: 'MYSTERY_EVENT', content: 'hello world' }),
      JSON.stringify({ type: 'ANOTHER_MYSTERY', content: 'second line' }),
    ].join('\n');
    const bad = extractFromJsonl(unknownJsonl, { source: 'jsonl-file', sessionId: 'bad-demo' });
    const badReport = validateExtractedStream(bad.stream, bad.leafPool);
    assert.equal(badReport.passed, false);
    assert.ok(badReport.reasons.some((r) => r.includes('all-unknown actor collapse')));
  });

  it('rejects negated substring quotes in verifyEvidenceAnchor while allowing genuine negations and ratifications', () => {
    const events: CanonicalEventStream['events'] = [
      {
        event_id: 'a1',
        seq: 1,
        actor: { kind: 'assistant' },
        event_type: 'message',
        content: [{ type: 'text', value: 'We can use Option A (SQLite) or Option B (Postgres).' }],
        text: 'We can use Option A (SQLite) or Option B (Postgres).',
        locator: { source_hash: 'h', pointer: 'line:1', kind: 'jsonl_line' },
      },
      {
        event_id: 'h1',
        seq: 2,
        actor: { kind: 'human' },
        event_type: 'message',
        content: [{ type: 'text', value: '不行，算了，别按方案A来。我不要香菜。' }],
        text: '不行，算了，别按方案A来。我不要香菜。',
        locator: { source_hash: 'h', pointer: 'line:2', kind: 'jsonl_line' },
      },
      {
        event_id: 'a2',
        seq: 3,
        actor: { kind: 'assistant' },
        event_type: 'message',
        content: [{ type: 'text', value: 'Proposal B: use declarative JSONPath recipes only.' }],
        text: 'Proposal B: use declarative JSONPath recipes only.',
        locator: { source_hash: 'h', pointer: 'line:3', kind: 'jsonl_line' },
      },
      {
        event_id: 'h2',
        seq: 4,
        actor: { kind: 'human' },
        event_type: 'message',
        content: [{ type: 'text', value: '好，就按方案B来。' }],
        text: '好，就按方案B来。',
        locator: { source_hash: 'h', pointer: 'line:4', kind: 'jsonl_line' },
      },
    ];

    assert.equal(
      verifyEvidenceAnchor({
        evidence_mode: 'proposal_ratification',
        ai_proposal_quote: 'use Option A (SQLite)',
        human_ratification_quote: '行',
      }, events).valid,
      false,
      'must reject single-char "行" sliced out of "不行"',
    );
    assert.equal(
      verifyEvidenceAnchor({
        evidence_mode: 'proposal_ratification',
        ai_proposal_quote: 'use Option A (SQLite)',
        human_ratification_quote: '按方案A来',
      }, events).valid,
      false,
      'must reject "按方案A来" preceded by "别"',
    );
    assert.equal(
      verifyEvidenceAnchor({
        evidence_mode: 'direct',
        human_quote: '不要香菜',
      }, events).valid,
      true,
      'must still accept quote that carries its own negation ("不要香菜")',
    );
    assert.equal(
      verifyEvidenceAnchor({
        evidence_mode: 'proposal_ratification',
        ai_proposal_quote: 'use declarative JSONPath recipes only',
        human_ratification_quote: '就按方案B来',
      }, events).valid,
      true,
    );
  });

  it('discovers session Beacon inside tool_result and maps Turn 1..N reliably across multi-event turns', () => {
    const stream: CanonicalEventStream = {
      schema: EVENT_IR_SCHEMA,
      source: 'claude-code',
      session_id: 'cc-multi-event-session',
      completeness: 'complete',
      events: [
        { event_id: 'h1', seq: 1, actor: { kind: 'human' }, event_type: 'message', content: [{ type: 'text', value: 'Turn 1 human' }], text: 'Turn 1 human', locator: { source_hash: 'x', pointer: 'line:1', kind: 'jsonl_line' } },
        { event_id: 'tc1', seq: 2, actor: { kind: 'assistant' }, event_type: 'tool_call', content: [{ type: 'structured', value: { name: 'memory_turn' } }], text: '', locator: { source_hash: 'x', pointer: 'line:2', kind: 'jsonl_line' } },
        { event_id: 'tr1', seq: 3, actor: { kind: 'tool' }, event_type: 'tool_result', content: [{ type: 'structured', value: { content: '[beacon: mns-sid-realbeacon99]' } }], text: '[beacon: mns-sid-realbeacon99]', locator: { source_hash: 'x', pointer: 'line:3', kind: 'jsonl_line' } },
        { event_id: 'a1', seq: 4, actor: { kind: 'assistant' }, event_type: 'message', content: [{ type: 'text', value: 'Turn 1 assistant' }], text: 'Turn 1 assistant', locator: { source_hash: 'x', pointer: 'line:4', kind: 'jsonl_line' } },
        { event_id: 'h2', seq: 5, actor: { kind: 'human' }, event_type: 'message', content: [{ type: 'text', value: 'Turn 2 uncommitted human' }], text: 'Turn 2 uncommitted human', locator: { source_hash: 'x', pointer: 'line:5', kind: 'jsonl_line' } },
        { event_id: 'a2', seq: 6, actor: { kind: 'assistant' }, event_type: 'message', content: [{ type: 'text', value: 'Turn 2 uncommitted assistant' }], text: 'Turn 2 uncommitted assistant', locator: { source_hash: 'x', pointer: 'line:6', kind: 'jsonl_line' } },
      ],
    };
    const committed = new Map([
      ['mns-sid-realbeacon99#1', { beacon: 'mns-sid-realbeacon99', verbatim: true, backfilled: false }],
    ]);
    const filtered = filterBeaconCommittedEvents(stream, committed);
    assert.deepEqual(filtered.events.map((e) => e.event_id), ['h2', 'a2']);
  });

  it('auto-ingests SQLite relational/KV databases, HTML hydration JSON, empty redacted turns, and resolves DNS SSRF', async () => {
    const dir = makeTempDir('mns-auto-ingest-');
    const sqlite = require('node:sqlite') as {
      DatabaseSync: new (p: string) => { exec(sql: string): void; close(): void };
    };

    // 1. Auto-discovered VS Code / Cursor KV `.vscdb`
    const vscdbPath = path.join(dir, 'state.vscdb');
    const db = new sqlite.DatabaseSync(vscdbPath);
    try {
      db.exec(`
        CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT);
        INSERT INTO cursorDiskKV VALUES ('bubbleId:comp1:b1', '{"bubbleId":"b1","type":1,"text":"Prefer SQLite read-only mode."}');
        INSERT INTO cursorDiskKV VALUES ('bubbleId:comp1:b2', '{"bubbleId":"b2","type":2,"text":"Noted, opening readOnly: true."}');
      `);
    } finally {
      db.close();
    }
    const sqlRes = ingestLocalFile(vscdbPath);
    assert.equal(sqlRes.recipe_kind, 'sqlite_select');
    assert.equal(sqlRes.reports[0].passed, true);
    assert.equal(sqlRes.streams[0].events.length, 2);

    // 2. HTML hydration <script> fallback + empty <model-response> redacted canary
    const hydrationHtml = `
      <html><body><div id="root">Failed to load message</div>
      <script id="__NEXT_DATA__" type="application/json">${JSON.stringify({
        props: {
          pageProps: {
            id: 'share-1',
            current_node: 'n2',
            mapping: {
              n1: { id: 'n1', parent: null, children: ['n2'], message: { id: 'm1', author: { role: 'user' }, content: { parts: ['Use strict TypeScript.'] } } },
              n2: { id: 'n2', parent: 'n1', children: [], message: { id: 'm2', author: { role: 'assistant' }, content: { parts: ['Strict TypeScript enabled.'] } } },
            },
          },
        },
      })}</script></body></html>
    `;
    const htmlPath = path.join(dir, 'share.html');
    fs.writeFileSync(htmlPath, hydrationHtml, 'utf8');
    const hydRes = ingestLocalFile(htmlPath);
    assert.equal(hydRes.reports[0].passed, true);
    assert.equal(hydRes.streams[0].events[0].text, 'Use strict TypeScript.');

    const geminiRedacted = extractFromHtml('<user-query>Run test</user-query><model-response></model-response>');
    assert.equal(geminiRedacted.stream.completeness, 'incomplete');

    // 3. Resolved SSRF check blocks localhost DNS resolution and accepts public IP literal
    await assert.rejects(() => assertSafePublicUrlResolved('http://localhost/admin'), /blocked/i);
    await assertSafePublicUrlResolved('https://93.184.216.34/share/1');

    // 4. Electron pages.js cleanly exports all 7 page modules including ingestPage
    const pagesSrc = fs.readFileSync(path.resolve(process.cwd(), 'electron/src/ui/pages.js'), 'utf8');
    const sandbox: Record<string, unknown> = { window: {}, console };
    vm.runInNewContext(pagesSrc, sandbox);
    const pageModules = (sandbox.window as { pageModules?: Record<string, unknown> }).pageModules ?? {};
    for (const name of ['initWizardPage', 'clusterPage', 'connectPage', 'ingestPage', 'harvestPage', 'browsePage', 'adoptPage']) {
      assert.equal(typeof pageModules[name], 'function', `electron pages.js missing ${name}`);
    }

    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('Zero-Key MCP ingest loop (memory_ingest_stage + memory_ingest_commit) verifies evidence, updates cursor/batches, and blocks remote local-file reads', async () => {
    // 1. Both tools are visible by default in tools/list
    const toolNames = visibleTools().map((t) => t.name);
    assert.ok(toolNames.includes('memory_ingest_stage'));
    assert.ok(toolNames.includes('memory_ingest_commit'));

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-mcp-ingest-'));
    const homeDir = path.join(dir, '.mns');
    fs.mkdirSync(homeDir, { recursive: true });
    const engine = new LocalOfflineEngine({ homeDir, registry: memoryRegistry() });
    const bank = new MemoryBank(engine);
    const handleTool = createMemoryMcpHandler(bank, homeDir, engine);

    const logPath = path.join(dir, 'chat.jsonl');
    fs.writeFileSync(logPath, [
      JSON.stringify({ role: 'user', content: 'I always prefer dark mode and Vim keybindings in my editor.', ts: 1700000001000 }),
      JSON.stringify({ role: 'assistant', content: 'Got it, dark mode and Vim keybindings noted.', ts: 1700000002000 }),
    ].join('\n'), 'utf8');

    // Strip any session_status header line when parsing JSON body
    const stripHeader = (txt: string) => txt.startsWith('[session_status:') ? txt.slice(txt.indexOf('\n') + 1) : txt;

    // 2. First call on unseen fingerprint returns needs_confirmation preview
    const r1 = await handleTool('memory_ingest_stage', { source: logPath });
    assert.notEqual(r1.isError, true);
    const p1 = JSON.parse(stripHeader(r1.content[0].text)) as { needs_confirmation: boolean; previews: unknown[] };
    assert.equal(p1.needs_confirmation, true);
    assert.equal(p1.previews.length, 1);

    // 3. Re-call with confirm=true stages chunk 0 with speaker-isolated DATA & ev:... tag
    const r2 = await handleTool('memory_ingest_stage', { source: logPath, confirm: true });
    assert.notEqual(r2.isError, true);
    const raw2 = stripHeader(r2.content[0].text);
    const splitIdx = raw2.indexOf('\n\n=== TRANSCRIPT CHUNK');
    assert.ok(splitIdx > 0);
    const meta2 = JSON.parse(raw2.slice(0, splitIdx)) as { stage_id: string; batch_id: string; total_chunks: number; has_more: boolean };
    const transcript2 = raw2.slice(splitIdx);
    const evMatch = transcript2.match(/\[SPEAKER=HUMAN[^\]]*\| event_id=([^\s|\]]+)/);
    assert.ok(evMatch, 'expected human event_id tag in staged transcript');
    const humanEvId = evMatch[1];

    // 4a. Missing beacon is refused by write-interlock
    const rNoBeacon = await handleTool('memory_ingest_commit', {
      stage_id: meta2.stage_id,
      chunk_index: 0,
      candidates: [],
    });
    assert.equal(rNoBeacon.isError, true);
    assert.match(rNoBeacon.content[0].text, /beacon/i);

    // 4b. Obtain legal beacon via memory_turn, then commit 1 valid anchored candidate + 1 hallucinated candidate (no external API key!)
    const turn0 = await handleTool('memory_turn', { turn_seq: 1, user_msg_digest: 'stage ingest commit', user_msg: 'stage ingest commit' });
    assert.notEqual(turn0.isError, true);
    const beaconMatch = turn0.content[0].text.match(/beacon:\s*([a-zA-Z0-9_-]+)/);
    assert.ok(beaconMatch, `expected beacon from memory_turn, got: ${turn0.content[0].text.slice(0, 300)}`);
    const legalBeacon = beaconMatch[1];

    const r3 = await handleTool('memory_ingest_commit', {
      stage_id: meta2.stage_id,
      chunk_index: 0,
      beacon: legalBeacon,
      candidates: [
        {
          content: 'User prefers dark mode and Vim keybindings in editor',
          category: 'preference',
          importance: 600,
          tags: ['editor'],
          evidence_event_id: humanEvId,
          human_quote: 'I always prefer dark mode and Vim keybindings',
        },
        {
          content: 'User lives on Mars',
          category: 'fact',
          importance: 500,
          tags: ['bogus'],
          evidence_event_id: humanEvId,
          human_quote: 'I live on Mars',
        },
      ],
    });
    assert.notEqual(r3.isError, true);
    const res3 = JSON.parse(stripHeader(r3.content[0].text)) as {
      batch_id: string;
      written: string[];
      rejected: Array<{ reason: string }>;
      cursor_updated: boolean;
      stage_cleaned: boolean;
    };
    assert.equal(res3.written.length, 1);
    assert.equal(res3.rejected.length, 1);
    assert.match(res3.rejected[0].reason, /evidence-anchor/i);
    assert.equal(res3.cursor_updated, true);
    assert.equal(res3.stage_cleaned, true);
    // Completed stage file is auto-deleted after all chunks commit
    assert.equal(loadStagedIngest(homeDir, meta2.stage_id), null);

    // 5. Batch is recorded in ingest-batches.json for `mns ingest undo <batch_id>`
    const batches = loadIngestBatches(homeDir);
    assert.equal(batches.length, 1);
    assert.equal(batches[0].batch_id, res3.batch_id);
    assert.deepEqual(batches[0].written_ids, res3.written);

    // 6. Re-staging unchanged file skips automatically via incremental cursor
    const r4 = await handleTool('memory_ingest_stage', { source: logPath });
    assert.notEqual(r4.isError, true);
    const p4 = JSON.parse(stripHeader(r4.content[0].text)) as { skipped_unchanged: boolean };
    assert.equal(p4.skipped_unchanged, true);

    // 7. Remote edge channel is refused from reading local filesystem paths
    const edgeHandler = createMemoryMcpHandler(bank, homeDir, engine, undefined, {
      cert: { scope: { channel_class: 'remote-mcp', channel_label: 'web', egress_level: 'standard' } },
    } as never);
    const r5 = await edgeHandler('memory_ingest_stage', { source: logPath });
    assert.equal(r5.isError, true);
    assert.match(r5.content[0].text, /remote MCP channels cannot read local filesystem paths/i);

    // 8. Pure mechanical stream archival (archive_only=true): encrypts to StreamStore with zero LLM calls,
    //    is idempotent on force replay, and never crowds live memory_turn stream projection.
    const logPath2 = path.join(dir, 'archive-only.jsonl');
    fs.writeFileSync(logPath2, [
      JSON.stringify({ role: 'user', content: 'Archive this raw turn mechanically without LLM.', ts: 1700000010000 }),
      JSON.stringify({ role: 'assistant', content: 'Acknowledged, pure mechanical encryption.', ts: 1700000011000 }),
    ].join('\n'), 'utf8');
    const rArch = await handleTool('memory_ingest_stage', { source: logPath2, confirm: true, archive_only: true });
    assert.notEqual(rArch.isError, true);
    const archRes = JSON.parse(stripHeader(rArch.content[0].text)) as {
      archived_only: boolean;
      archive: { archived_streams: number; archived_turns: number; skipped_replays: number; beacons: string[] };
      cursor_updated: boolean;
    };
    assert.equal(archRes.archived_only, true);
    assert.equal(archRes.archive.archived_streams, 1);
    assert.equal(archRes.archive.archived_turns, 1);
    assert.equal(archRes.cursor_updated, true);
    assert.ok(archRes.archive.beacons[0].startsWith('ingest-'));

    // Verify encrypted payload is decryptable from StreamStore
    const store = new StreamStore(homeDir);
    const entries = store.entriesOf(archRes.archive.beacons[0]);
    assert.equal(entries.length, 1);
    assert.equal(entries[0].backfilled, true);
    const dec = store.readVerbatim(entries[0]);
    assert.equal(dec.user_msg, 'Archive this raw turn mechanically without LLM.');
    assert.equal(dec.ai_reply, 'Acknowledged, pure mechanical encryption.');

    // Force replay is idempotent (0 new turns minted, 1 replay skipped)
    const rArch2 = await handleTool('memory_ingest_stage', { source: logPath2, confirm: true, archive_only: true, force: true });
    const archRes2 = JSON.parse(stripHeader(rArch2.content[0].text)) as { archive: { archived_turns: number; skipped_replays: number } };
    assert.equal(archRes2.archive.archived_turns, 0);
    assert.equal(archRes2.archive.skipped_replays, 1);

    // Live memory_turn stream projection does NOT project ingest-* archived beacons
    const turnRes = await handleTool('memory_turn', { turn_seq: 2, user_msg_digest: 'hello live turn', user_msg: 'hello live turn' });
    assert.notEqual(turnRes.isError, true);
    assert.doesNotMatch(turnRes.content[0].text, /Archive this raw turn mechanically without LLM/);

    // 9. Undo archive_only batch cryptographically shreds archived_beacons and resets cursor
    const archBatches = loadIngestBatches(homeDir);
    const archBatch = archBatches.find((b) => b.archived_beacons?.includes(archRes.archive.beacons[0]));
    assert.ok(archBatch, 'expected archive_only batch recorded in ingest-batches.json');
    const undoArch = undoIngestBatch(homeDir, archBatch.batch_id);
    assert.equal(undoArch.ok, true);
    assert.ok(undoArch.shredded_stream_entries >= 1);
    const entriesAfterShred = store.entriesOf(archRes.archive.beacons[0]);
    assert.throws(() => store.readVerbatim(entriesAfterShred[0]), /key|shred|missing|ENOENT/i);

    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('Enforces edge visibility boundary, importance cap, strict egress, cross-channel stage isolation, cross-chunk proposal anchoring, and multi-bank undo', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-ingest-audit-'));
    const homeDir = path.join(dir, '.mns');
    fs.mkdirSync(homeDir, { recursive: true });

    // Multi-bank setup: owner-only "private" + edge-visible "shared" via spaces-meta.json
    const sharedEngine = new LocalOfflineEngine({ homeDir, registry: memoryRegistry() });
    const privBank = new MemoryBank(sharedEngine, { spaceId: 'private' });
    const sharedBank = new MemoryBank(sharedEngine, { spaceId: 'shared' });
    fs.writeFileSync(path.join(homeDir, 'bank-spaces.json'), JSON.stringify({
      private: { visibility: 'owner' },
      shared: { visibility: 'edge' },
    }, null, 2), 'utf8');
    const scanSpaces = ['private', 'shared'] as const;

    const stripHeader = (txt: string) => txt.startsWith('[session_status:') ? txt.slice(txt.indexOf('\n') + 1) : txt;

    // 1. Local stdio handler stages a file with heavy tool noise + multi-chunk cross-boundary proposal/ratification
    const logPath = path.join(dir, 'noisy-cross-chunk.jsonl');
    const pad = 'Background architecture notes for project Aurora migration planning. '.repeat(12);
    const rows = [
      JSON.stringify({ role: 'tool', content: 'HUGE_TOOL_NOISE_'.repeat(300), ts: 1700000000000 }),
      JSON.stringify({ role: 'user', content: `Please propose a database migration plan for project Aurora. ${pad}`, ts: 1700000001000 }),
      JSON.stringify({ role: 'assistant', content: `Proposal: migrate project Aurora from SQLite to PostgreSQL 17 with zero-downtime dual-write. ${pad}`, ts: 1700000002000 }),
      JSON.stringify({ role: 'tool', content: 'MORE_TOOL_NOISE_'.repeat(300), ts: 1700000003000 }),
      JSON.stringify({ role: 'user', content: `Yes, approved! Go ahead with that exact plan. ${pad}`, ts: 1700000004000 }),
      JSON.stringify({ role: 'assistant', content: 'Locked in PostgreSQL 17 dual-write migration.', ts: 1700000005000 }),
    ];
    fs.writeFileSync(logPath, rows.join('\n'), 'utf8');

    const localHandler = createMemoryMcpHandler(privBank, homeDir, sharedEngine, scanSpaces);
    // Use chunk_max_chars=2000 so proposal lands in chunk 0 and human ratification lands in chunk 1
    const st0 = await localHandler('memory_ingest_stage', { source: logPath, confirm: true, chunk_max_chars: 2000 });
    assert.notEqual(st0.isError, true);
    const raw0 = stripHeader(st0.content[0].text);
    const split0 = raw0.indexOf('\n\n=== TRANSCRIPT CHUNK');
    const meta0 = JSON.parse(raw0.slice(0, split0)) as { stage_id: string; total_chunks: number; has_more: boolean };
    assert.ok(meta0.total_chunks >= 2, `expected >=2 chunks, got ${meta0.total_chunks}`);
    // Verify no tool noise leaked into chunk 0 transcript
    assert.doesNotMatch(raw0.slice(split0), /HUGE_TOOL_NOISE_/);

    // 2. Cross-channel stage_id isolation: remote edge handler cannot read or commit a stdio-local stage
    initRemoteChannel(homeDir, 'webstrict', { egress: 'strict' });
    const edgeStrictDel = loadRemoteChannel(homeDir, 'webstrict');
    const edgeStrictHandler = createMemoryMcpHandler(privBank, homeDir, sharedEngine, scanSpaces, edgeStrictDel);
    const strictRes = await edgeStrictHandler('memory_ingest_stage', { stage_id: meta0.stage_id, chunk_index: 0 });
    assert.equal(strictRes.isError, true);
    assert.match(strictRes.content[0].text, /strict egress/i);

    initRemoteChannel(homeDir, 'web', { egress: 'standard' });
    const edgeStdDel = loadRemoteChannel(homeDir, 'web');
    const edgeStdHandler = createMemoryMcpHandler(privBank, homeDir, sharedEngine, scanSpaces, edgeStdDel);
    const crossStageRes = await edgeStdHandler('memory_ingest_stage', { stage_id: meta0.stage_id, chunk_index: 0 });
    assert.equal(crossStageRes.isError, true);
    assert.match(crossStageRes.content[0].text, /belongs to a different channel/i);

    // 3. Local handler pulls chunk 1 and verifies PRIOR_CHUNK_CONTEXT carries the AI proposal for cross-chunk ratification
    const st1 = await localHandler('memory_ingest_stage', { stage_id: meta0.stage_id, chunk_index: 1 });
    assert.notEqual(st1.isError, true);
    const raw1 = stripHeader(st1.content[0].text);
    const split1 = raw1.indexOf('\n\n=== TRANSCRIPT CHUNK');
    const transcript1 = raw1.slice(split1);
    assert.match(transcript1, /PRIOR_CHUNK_CONTEXT/);
    const aiPropMatch = transcript1.match(/\[SPEAKER=AI_ASSISTANT[^\]]*\| event_id=([^\s|\]]+)[^\]]*\]\s*Proposal: migrate project Aurora/);
    const humanRatMatch = transcript1.match(/\[SPEAKER=HUMAN[^\]]*\| event_id=([^\s|\]]+)[^\]]*\]\s*Yes, approved!/);
    assert.ok(aiPropMatch, `expected prior-chunk AI proposal in chunk 1 context, got: ${transcript1.slice(0, 400)}`);
    assert.ok(humanRatMatch, 'expected human ratification in chunk 1');

    // Commit cross-chunk ratified proposal into BOTH banks via targets: ['private', 'shared']
    const localTurn = await localHandler('memory_turn', { turn_seq: 1, user_msg_digest: 'commit multi bank', user_msg: 'commit multi bank' });
    const localBeacon = localTurn.content[0].text.match(/beacon:\s*([a-zA-Z0-9_-]+)/)![1];
    const commitRes = await localHandler('memory_ingest_commit', {
      stage_id: meta0.stage_id,
      chunk_index: 1,
      beacon: localBeacon,
      targets: ['private', 'shared'],
      candidates: [
        {
          content: 'Project Aurora will migrate from SQLite to PostgreSQL 17 with zero-downtime dual-write',
          category: 'decision',
          importance: 750,
          tags: ['aurora'],
          evidence_kind: 'proposal_ratification',
          proposal_event_id: aiPropMatch[1],
          ai_proposal_quote: 'migrate project Aurora from SQLite to PostgreSQL 17',
          evidence_event_id: humanRatMatch[1],
          human_ratification_quote: 'Yes, approved!',
        },
      ],
    });
    assert.notEqual(commitRes.isError, true);
    const parsedCommit = JSON.parse(stripHeader(commitRes.content[0].text)) as { batch_id: string; written: string[]; targets: string[] };
    assert.equal(parsedCommit.written.length, 2, 'expected 1 memory written to each of the 2 target banks');
    assert.deepEqual(parsedCommit.targets, ['private', 'shared']);
    assert.equal(privBank.scan().filter((e) => !e.forgotten).length, 1);
    assert.equal(sharedBank.scan().filter((e) => !e.forgotten).length, 1);

    // 4. Multi-bank undo forgets from BOTH private and shared banks
    const undoRes = undoIngestBatch(homeDir, parsedCommit.batch_id);
    assert.equal(undoRes.ok, true);
    assert.equal(undoRes.forgotten_memories, 2);
    assert.equal(privBank.scan().filter((e) => !e.forgotten).length, 0);
    assert.equal(sharedBank.scan().filter((e) => !e.forgotten).length, 0);

    // 5. Edge channel write-side visibility wall + importanceCap=500 + edge-ingest tag
    const postUndoEngine = new LocalOfflineEngine({ homeDir, registry: memoryRegistry() });
    const postUndoPrivBank = new MemoryBank(postUndoEngine, { spaceId: 'private' });
    const postUndoSharedBank = new MemoryBank(postUndoEngine, { spaceId: 'shared' });
    const edgeStdHandler2 = createMemoryMcpHandler(postUndoPrivBank, homeDir, postUndoEngine, scanSpaces, edgeStdDel);

    const edgeStage = loadStagedIngest(homeDir, meta0.stage_id);
    assert.ok(edgeStage);
    edgeStage.owner_channel = 'edge-web';
    edgeStage.is_edge = true;
    edgeStage.batch_id = 'batch_edge_retest';
    fs.writeFileSync(path.join(homeDir, 'ingest-stages', `${meta0.stage_id}.json`), JSON.stringify(edgeStage, null, 2), 'utf8');

    const edgeTurn = await edgeStdHandler2('memory_turn', { turn_seq: 1, user_msg_digest: 'edge commit', user_msg: 'edge commit' });
    const edgeBeacon = edgeTurn.content[0].text.match(/beacon:\s*([a-zA-Z0-9_-]+)/)![1];

    // 5a. Edge trying to write owner-only 'private' bank MUST fail-closed
    const edgePrivRes = await edgeStdHandler2('memory_ingest_commit', {
      stage_id: meta0.stage_id,
      chunk_index: 1,
      beacon: edgeBeacon,
      targets: ['private'],
      candidates: [],
    });
    assert.equal(edgePrivRes.isError, true);
    assert.match(edgePrivRes.content[0].text, /unknown target bank|not addressable|private/i);

    // 5b. Edge writing to edge-visible 'shared' bank caps importance at 500 and adds edge-ingest tag
    const edgeSharedRes = await edgeStdHandler2('memory_ingest_commit', {
      stage_id: meta0.stage_id,
      chunk_index: 1,
      beacon: edgeBeacon,
      targets: ['shared'],
      candidates: [
        {
          content: 'Project Aurora uses PostgreSQL 17',
          category: 'decision',
          importance: 900,
          tags: ['aurora'],
          evidence_kind: 'proposal_ratification',
          proposal_event_id: aiPropMatch[1],
          ai_proposal_quote: 'migrate project Aurora from SQLite to PostgreSQL 17',
          evidence_event_id: humanRatMatch[1],
          human_ratification_quote: 'Yes, approved!',
        },
      ],
    });
    assert.notEqual(edgeSharedRes.isError, true, `edgeSharedRes error: ${edgeSharedRes.content[0].text}`);
    const parsedEdgeShared = JSON.parse(stripHeader(edgeSharedRes.content[0].text)) as { written: string[] };
    assert.equal(parsedEdgeShared.written.length, 1);
    const sharedActive = postUndoSharedBank.scan().filter((e) => !e.forgotten);
    assert.equal(sharedActive.length, 1, `expected 1 active in sharedBank, got ${sharedActive.length}; read=${JSON.stringify(postUndoSharedBank.read(parsedEdgeShared.written[0]))}; all=${JSON.stringify(postUndoSharedBank.scan())}`);
    assert.ok(sharedActive[0].importance <= 500, `expected edge importance <= 500, got ${sharedActive[0].importance}`);
    assert.ok(sharedActive[0].tags.includes('edge-ingest'), `expected edge-ingest tag, got ${sharedActive[0].tags.join(',')}`);

    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('xiaoc-r1: multi-chunk MCP archival uses contiguous turn_seq_offset (zero --collision), enforces read-only prior_context_events, and propagates entities', async () => {
    const dir = makeTempDir('mns-xiaoc-r1-');
    const homeDir = path.join(dir, 'home');
    fs.mkdirSync(homeDir, { recursive: true });

    // Create a multi-chunk JSONL session (u1+a1 in chunk 0, u2+a2 in chunk 1 under chunk_max_chars=2000)
    const padA = 'alpha-detail '.repeat(60);
    const padB = 'beta-detail '.repeat(60);
    const jsonlPath = path.join(dir, 'long-session.jsonl');
    fs.writeFileSync(
      jsonlPath,
      [
        JSON.stringify({ uuid: 'u1', role: 'user', content: `Chunk0 user fact: I build WaveVM on Rust. ${padA}` }),
        JSON.stringify({ uuid: 'a1', role: 'assistant', content: `Proposal: switch Mnesic default chunk cap to 8000 chars. ${padA}` }),
        JSON.stringify({ uuid: 'u2', role: 'user', content: `Agreed, lock that in! Also I prefer strict TypeScript. ${padB}` }),
        JSON.stringify({ uuid: 'a2', role: 'assistant', content: `Noted, strict TypeScript enabled. ${padB}` }),
      ].join('\n'),
      'utf8',
    );

    const engine = new LocalOfflineEngine({ homeDir, registry: memoryRegistry() });
    const bank = new MemoryBank(engine);
    const handler = createMemoryMcpHandler(bank, homeDir, engine);

    const turnRes = await handler('memory_turn', { turn_seq: 1, user_msg_digest: 'r1 ingest', user_msg: 'r1 ingest' });
    const beacon = turnRes.content[0].text.match(/beacon:\s*([a-zA-Z0-9_-]+)/)![1];

    // Stage with confirm=true and chunk_max_chars=2000 -> must produce >= 2 chunks
    const stage0 = await handler('memory_ingest_stage', {
      source: jsonlPath,
      confirm: true,
      chunk_max_chars: 2000,
    });
    assert.notEqual(stage0.isError, true, stage0.content[0].text);
    const meta0 = JSON.parse(stage0.content[0].text.split('\n\n=== TRANSCRIPT CHUNK')[0]) as {
      stage_id: string;
      batch_id: string;
      total_chunks: number;
    };
    assert.ok(meta0.total_chunks >= 2, `expected >= 2 chunks, got ${meta0.total_chunks}`);

    // Commit chunk 0 with entities propagation
    const commit0 = await handler('memory_ingest_commit', {
      stage_id: meta0.stage_id,
      chunk_index: 0,
      beacon,
      candidates: [
        {
          content: 'User builds WaveVM on Rust',
          category: 'fact',
          importance: 600,
          tags: ['project'],
          entities: ['WaveVM', 'Rust'],
          evidence_mode: 'direct',
          evidence_event_id: 'u1',
          human_quote: 'I build WaveVM on Rust',
        },
      ],
    });
    assert.notEqual(commit0.isError, true, commit0.content[0].text);
    const parsed0 = JSON.parse(commit0.content[0].text) as { written: string[]; archived_beacons: string[] };
    assert.equal(parsed0.written.length, 1);
    assert.equal(parsed0.archived_beacons.length, 1);
    const written0 = bank.read(parsed0.written[0]);
    assert.deepEqual(written0?.entities, ['wavevm', 'rust'], 'entities must be lowercased and persisted');

    // Commit chunk 1:
    //  (a) direct re-extraction of prior_context event 'u1' MUST be rejected
    //  (b) cross-chunk proposal_ratification (proposal 'a1' in prior_context + ratification 'u2' in chunk 1) MUST pass
    const commit1 = await handler('memory_ingest_commit', {
      stage_id: meta0.stage_id,
      chunk_index: 1,
      beacon,
      candidates: [
        {
          content: 'Duplicate re-extraction from prior context',
          category: 'fact',
          importance: 500,
          tags: ['dup'],
          evidence_mode: 'direct',
          evidence_event_id: 'u1',
          human_quote: 'I build WaveVM on Rust',
        },
        {
          content: 'Mnesic default chunk cap locked to 8000 chars',
          category: 'decision',
          importance: 650,
          tags: ['ingest'],
          entities: ['Mnesic'],
          evidence_mode: 'proposal_ratification',
          proposal_event_id: 'a1',
          ai_proposal_quote: 'switch Mnesic default chunk cap to 8000 chars',
          evidence_event_id: 'u2',
          human_ratification_quote: 'Agreed, lock that in!',
        },
      ],
    });
    assert.notEqual(commit1.isError, true, commit1.content[0].text);
    const parsed1 = JSON.parse(commit1.content[0].text) as {
      written: string[];
      rejected: Array<{ content: string; reason: string }>;
      archived_beacons: string[];
    };
    assert.equal(parsed1.written.length, 1, 'cross-chunk proposal+ratification must pass');
    assert.equal(parsed1.rejected.length, 1, 'direct re-extraction of prior_context event must be rejected');
    assert.match(parsed1.rejected[0].reason, /prior context/i);

    // Verify StreamStore archival: ALL turns from chunk 0 + chunk 1 live on the primary beacon with ZERO --collision fork
    const archBeacon = parsed0.archived_beacons[0];
    assert.equal(parsed1.archived_beacons[0], archBeacon);
    const store = new StreamStore(homeDir);
    const entries = store.entriesOf(archBeacon);
    const collisions = store.entriesOf(`${archBeacon}--collision`);
    assert.equal(collisions.length, 0, 'multi-chunk archival must never collide into --collision segment');
    assert.equal(entries.length, 2, 'both chunk 0 and chunk 1 turns must be archived contiguously');
    assert.deepEqual(entries.map((e) => e.turn_seq), [1, 2]);

    // Verify undoIngestBatch shreds ALL archived turns from both chunks
    const undoRes = undoIngestBatch(homeDir, meta0.batch_id);
    assert.equal(undoRes.ok, true);
    assert.equal(undoRes.forgotten_memories, 2);
    assert.equal(undoRes.shredded_stream_entries, 2);

    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('xiaoc-r6-I1: blocks IPv4-mapped/expanded IPv6 SSRF, survives out-of-range HTML entities, and caps SQLite LIMIT bypass', async () => {
    const { assertSafePublicUrl, decodeHtmlEntities, extractFromSqlite } = await import('../src/memory/ingest.js');
    const { createRequire } = await import('node:module');
    const req = createRequire(import.meta.url);

    // 1. WHATWG URL normalizes [::ffff:127.0.0.1] -> [::ffff:7f00:1]; must be blocked!
    for (const badUrl of [
      'http://[::ffff:127.0.0.1]/secret',
      'http://[::ffff:169.254.169.254]/latest/meta-data/',
      'http://[0:0:0:0:0:0:0:1]/',
      'http://[0:0:0:0:0:ffff:7f00:1]/',
      'http://[64:ff9b::127.0.0.1]/',
    ]) {
      assert.throws(() => assertSafePublicUrl(badUrl), /Blocked/, `SSRF guard must block ${badUrl}`);
    }
    // Public IPv6 must still pass
    assert.equal(assertSafePublicUrl('https://[2606:4700:4700::1111]/').hostname, '[2606:4700:4700::1111]');

    // 2. Out-of-range numeric HTML entities must NOT throw RangeError
    assert.equal(decodeHtmlEntities('a&#x110000;b&#999999999;c&#65;'), 'a&#x110000;b&#999999999;cA');

    // 3. SQLite LIMIT 999999 cannot bypass maxRows cap
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xiaoc-r6-sql-'));
    const dbPath = path.join(dir, 'chat.sqlite');
    try {
      const sqlite = req('node:sqlite') as { DatabaseSync: new (p: string) => { exec(s: string): void; close(): void } };
      const db = new sqlite.DatabaseSync(dbPath);
      db.exec('CREATE TABLE msgs (id INT, role TEXT, text TEXT);');
      for (let i = 1; i <= 10; i += 1) {
        db.exec(`INSERT INTO msgs VALUES (${i}, '${i % 2 ? 'user' : 'assistant'}', 'msg ${i}');`);
      }
      db.close();
      const res = extractFromSqlite(dbPath, {
        query: 'SELECT id, role, text FROM msgs ORDER BY id ASC LIMIT 999999',
        roleColumn: 'role',
        textColumn: 'text',
        maxRows: 3,
      });
      assert.equal(res.stream.events.length, 3, 'outer LIMIT must enforce maxRows even when query specifies larger LIMIT');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('xiaoc-r10-D1: enforces ADD_VOLUME_CAP on dup-coexist, clamps NaN/negative importance, blocks prototype-key trust_tier, and fails closed on unknown channel_class', async () => {
    const { applyTrustCeiling, entityTrustFactor } = await import('../src/memory/retrieval.js');
    const { mutationAllowedByChannel } = await import('../src/memory/mutation-acl.js');
    const { distillTranscript } = await import('../src/memory/distiller.js');

    // 1. Object.prototype property names as trust_tier must fail closed (never bypass exclusion or return Function)
    const protoEntry = {
      memory_id: 'm_proto',
      content: 'forged tier',
      category: 'fact',
      importance: 1000,
      tags: [],
      recorded_at: new Date().toISOString(),
      trust_tier: 'toString',
    } as never;
    assert.equal(entityTrustFactor(protoEntry), 0);
    assert.equal(applyTrustCeiling([protoEntry]).length, 0);

    // 2. mutationAllowedByChannel fails closed on unknown non-local channel classes
    assert.equal(mutationAllowedByChannel('owner_self', undefined), true);
    assert.equal(mutationAllowedByChannel('owner_self', 'stdio-local'), true);
    assert.equal(mutationAllowedByChannel('owner_self', 'remote-mcp'), false);
    assert.equal(mutationAllowedByChannel('owner_self', 'unknown-remote-edge'), false);
    assert.equal(mutationAllowedByChannel('remote_delegated', 'unknown-remote-edge'), true);

    // 3. distillTranscript enforces ADD_VOLUME_CAP (20) on dup-coexist path and clamps NaN/negative importance
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xiaoc-r10-dist-'));
    try {
      const engine = new LocalOfflineEngine({ homeDir: dir, registry: memoryRegistry() });
      const bank = new MemoryBank(engine);
      bank.write({
        content: 'User strongly prefers ergonomic split mechanical keyboards for daily coding work',
        category: 'preference',
        importance: 700,
        tags: ['hardware'],
      });
      // 25 near-duplicates of the importance=700 entry (all hit dup-coexist because importance > 500)
      const candidates = Array.from({ length: 25 }, (_, i) => ({
        content: `User strongly prefers ergonomic split mechanical keyboards for daily coding work variant alpha${i} beta${i} gamma${i}`,
        category: 'preference',
        importance: i === 0 ? Number.NaN : (i === 1 ? -50 : 600),
        tags: ['hardware'],
      }));
      const res = await distillTranscript(bank, 'human: ergonomic split mechanical keyboards', {
        extractor: async () => ({ status: 'ok', candidates }),
      });
      assert.equal(res.written.length, 20, 'dup-coexist must respect ADD_VOLUME_CAP=20');
      const live = bank.scan({});
      for (const e of live) {
        assert.ok(Number.isFinite(e.importance) && e.importance >= 0 && e.importance <= 1000, `invalid importance: ${e.importance}`);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('xiaob-r4-audit: blocks multicast/broadcast/benchmarking IPv4 SSRF and guards invalidateRecipe against prototype keys', async () => {
    const { assertSafePublicUrl, invalidateRecipe, saveRecipeCache, loadRecipeCache } = await import('../src/memory/ingest.js');

    // 1. SSRF blocks multicast, reserved/broadcast, and RFC 2544 benchmarking IPv4
    for (const badUrl of ['http://224.0.0.1/feed', 'http://255.255.255.255/x', 'http://198.18.0.1/bench']) {
      assert.throws(() => assertSafePublicUrl(badUrl), /Blocked private\/loopback IPv4/i, `must block ${badUrl}`);
    }

    // 2. invalidateRecipe must not treat Object.prototype keys as cached fingerprints
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xiaob-r4-recipe-'));
    try {
      assert.equal(invalidateRecipe(dir, 'toString'), false);
      assert.equal(invalidateRecipe(dir, 'constructor'), false);
      assert.equal(fs.existsSync(path.join(dir, 'ingest-recipes.json')), false, 'prototype key must not trigger cache file write');

      saveRecipeCache(dir, {
        fp_real: {
          fingerprint: 'fp_real',
          source_kind: 'jsonl',
          shape_hash: 'abc',
          ir_schema: 'mnesic.event-ir.1',
          recipe_kind: 'jsonl',
          confirmed_at: new Date().toISOString(),
        },
      });
      assert.equal(invalidateRecipe(dir, 'toString'), false);
      assert.equal(invalidateRecipe(dir, 'fp_real'), true);
      assert.deepEqual(loadRecipeCache(dir), {});
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('xiaoc-r7-audit: ingest-stage hardens loadIngestCursor against non-object/prototype keys and validates chunkIndex', async () => {
    const {
      loadIngestCursor,
      recordIngestBatchCommit,
      undoIngestBatch,
      formatStagedChunkPrompt,
    } = await import('../src/memory/ingest-stage.js');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xiaoc-r7-stage-'));
    try {
      // 1. Non-object JSON cursor (`null` / array) returns clean null-proto dict without throwing
      fs.writeFileSync(path.join(dir, 'ingest-cursor.json'), 'null', 'utf8');
      const cNull = loadIngestCursor(dir);
      assert.equal(Object.getPrototypeOf(cNull), null);
      assert.equal(Object.keys(cNull).length, 0);

      fs.writeFileSync(path.join(dir, 'ingest-cursor.json'), '{"__proto__":"evil","valid":"sha256"}', 'utf8');
      const cProto = loadIngestCursor(dir);
      assert.equal(cProto.valid, 'sha256');
      assert.equal(Object.hasOwn(cProto, '__proto__'), false);

      // 2. undoIngestBatch with prototype target key must not crash or falsely reset cursor
      recordIngestBatchCommit(dir, {
        batch_id: 'batch_r7_proto',
        target: 'toString',
        source_files: ['toString'],
        written_ids: [],
        rejected_count: 0,
      });
      const undone = undoIngestBatch(dir, 'batch_r7_proto');
      assert.equal(undone.ok, true);
      assert.equal(undone.cursor_reset_keys, 0);

      // 3. formatStagedChunkPrompt rejects non-integer / negative chunkIndex cleanly
      const fakeSession = {
        stage_id: 'stg_0123456789abcdef',
        batch_id: 'batch_r7_proto',
        created_at: new Date().toISOString(),
        owner_channel: 'stdio-local',
        is_edge: false,
        archive_stream: false,
        source_input: 'x',
        source_files: [],
        chunks: [],
        committed_chunks: [],
      };
      assert.equal(formatStagedChunkPrompt(fakeSession, Number.NaN).ok, false);
      assert.equal(formatStagedChunkPrompt(fakeSession, -1).ok, false);
      assert.equal(formatStagedChunkPrompt(fakeSession, 0.5).ok, false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('audit-p0-p1: CLI distill uses loadDelegation(homeDir) (owner_delegated, not forged owner_self) and memory_ingest_commit preserves playbook slug/when_to_use', async () => {
    const { initDelegate, loadDelegation } = await import('../src/memory/delegate-init.js');
    const { createMemoryMcpHandler } = await import('../src/memory/mcp-server.js');
    const { PLAYBOOK_CATEGORY, decodePlaybookEnvelope } = await import('../src/memory/playbooks.js');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-audit-p0-'));
    try {
      // P0-4: With a delegation certificate installed in homeDir, loadDelegation(homeDir) yields
      // owner_delegated trust tier instead of signing imported content with root key as owner_self
      initDelegate(dir, { days: 30 });
      const delegation = loadDelegation(dir);
      assert.ok(delegation, 'delegation cert must load');

      const engine = new LocalOfflineEngine({ homeDir: dir, registry: memoryRegistry() });
      const bank = new MemoryBank(engine);

      const noteFile = path.join(dir, 'external-note.jsonl');
      fs.writeFileSync(
        noteFile,
        [
          JSON.stringify({ type: 'user', message: { role: 'user', content: 'We deploy the gateway using Blue-Green rollouts on port 8443.' } }),
          JSON.stringify({ type: 'assistant', message: { role: 'assistant', content: 'Noted: Blue-Green rollouts on port 8443.' } }),
        ].join('\n') + '\n',
        'utf8',
      );
      const ingested = ingestLocalFile(noteFile);
      assert.equal(ingested.streams.length, 1);
      const stream = ingested.streams[0]!;
      const ev1 = stream.events[0]!;
      const distRes = await distillEventStreams(bank, [stream], {
        delegation,
        extractor: async () => ({
          status: 'ok' as const,
          candidates: [
            {
              content: 'Gateway uses Blue-Green rollouts on port 8443.',
              category: 'fact',
              importance: 500,
              tags: ['deploy'],
              evidence_mode: 'direct' as const,
              human_quote: 'Blue-Green rollouts on port 8443',
            },
          ],
        }),
      });
      assert.equal(distRes[0]!.result.written.length, 1, JSON.stringify(distRes[0]!.result));
      const live = bank.scan({});
      assert.equal(live.length, 1);
      assert.equal(live[0]!.trust_tier, 'owner_delegated', 'delegated ingest must sign as owner_delegated, not owner_self');

      // P1: memory_ingest_commit preserves slug & when_to_use on playbook candidates
      const sampleFile = path.join(dir, 'runbook.jsonl');
      fs.writeFileSync(
        sampleFile,
        [
          JSON.stringify({ type: 'user', message: { role: 'user', content: 'To restart the worker safely, drain connections first and verify healthz returns 200.' } }),
          JSON.stringify({ type: 'assistant', message: { role: 'assistant', content: 'Got it, I will drain connections first and check healthz.' } }),
        ].join('\n') + '\n',
        'utf8',
      );
      const handler = createMemoryMcpHandler(bank, dir, engine, ['bank']);
      const turnRes = await handler('memory_turn', {
        turn_seq: 1,
        user_msg: 'staging runbook for ingest commit test',
        user_msg_digest: 'staging runbook',
      });
      const beaconMatch = turnRes.content[0]!.text.match(/mns-sid-[0-9a-f]{32}/);
      assert.ok(beaconMatch, `expected beacon in: ${turnRes.content[0]!.text}`);
      const beacon = beaconMatch[0];

      const stageRes = await handler('memory_ingest_stage', { source: sampleFile, confirm: true });
      assert.ok(!stageRes.isError, stageRes.content[0]!.text);
      const stageMatch = stageRes.content[0]!.text.match(/stg_[0-9a-f]{16}/);
      assert.ok(stageMatch, `expected stage_id in: ${stageRes.content[0]!.text}`);
      const stageId = stageMatch[0];

      const commitRes = await handler('memory_ingest_commit', {
        stage_id: stageId,
        chunk_index: 0,
        beacon,
        candidates: [
          {
            content: '# Safe Worker Restart\n1. Drain connections.\n2. Verify /healthz returns 200.',
            category: PLAYBOOK_CATEGORY,
            importance: 500,
            tags: ['ops'],
            slug: 'safe-worker-restart',
            when_to_use: 'Restarting the relay worker without dropping traffic.',
            evidence_mode: 'direct',
            human_quote: 'drain connections first and verify healthz returns 200',
          },
        ],
      });
      assert.ok(!commitRes.isError, commitRes.content[0]!.text);
      const playbooks = bank.scan({}).filter((e) => e.category === PLAYBOOK_CATEGORY && !e.superseded && !e.forgotten);
      assert.equal(playbooks.length, 1, 'playbook candidate with slug/when_to_use must commit cleanly via memory_ingest_commit');
      const decoded = decodePlaybookEnvelope(playbooks[0]!.content!);
      assert.equal(decoded.slug, 'safe-worker-restart');
      assert.equal(decoded.when_to_use, 'Restarting the relay worker without dropping traffic.');

      // xiaoc R1: volume_cap_hit retry on the same chunk_index must not collide with
      // deterministicMemoryId from the initial 20-item batch.
      const overflowFile = path.join(dir, 'overflow.jsonl');
      const overflowLines: string[] = [];
      for (let i = 1; i <= 22; i += 1) {
        overflowLines.push(JSON.stringify({
          type: 'user',
          message: { role: 'user', content: `Project milestone alpha-${i} requires dedicated canary bucket bk-${i}.` },
        }));
      }
      overflowLines.push(JSON.stringify({
        type: 'assistant',
        message: { role: 'assistant', content: 'Recorded all 22 milestone buckets.' },
      }));
      fs.writeFileSync(overflowFile, overflowLines.join('\n') + '\n', 'utf8');

      const ovStageRes = await handler('memory_ingest_stage', { source: overflowFile, confirm: true });
      assert.ok(!ovStageRes.isError, ovStageRes.content[0]!.text);
      const ovStageId = ovStageRes.content[0]!.text.match(/stg_[0-9a-f]{16}/)![0];
      const all22 = Array.from({ length: 22 }, (_, idx) => ({
        content: `Milestone alpha-${idx + 1} uses canary bucket bk-${idx + 1} for rollout verification.`,
        category: 'fact',
        importance: 450,
        tags: ['rollout'],
        evidence_mode: 'direct',
        human_quote: `Project milestone alpha-${idx + 1} requires dedicated canary bucket bk-${idx + 1}.`,
      }));
      const firstBatch = await handler('memory_ingest_commit', {
        stage_id: ovStageId,
        chunk_index: 0,
        beacon,
        candidates: all22,
      });
      assert.ok(!firstBatch.isError, firstBatch.content[0]!.text);
      const firstJson = JSON.parse(firstBatch.content[0]!.text);
      assert.equal(firstJson.volume_cap_hit, true);
      assert.equal(firstJson.written.length, 20);
      assert.equal(firstJson.next_chunk_index, 0);

      const retryBatch = await handler('memory_ingest_commit', {
        stage_id: ovStageId,
        chunk_index: 0,
        beacon,
        candidates: all22.slice(20),
      });
      assert.ok(!retryBatch.isError, retryBatch.content[0]!.text);
      const retryJson = JSON.parse(retryBatch.content[0]!.text);
      assert.equal(retryJson.volume_cap_hit, false);
      assert.equal(retryJson.written.length, 2, `overflow retry must write both remaining items without ID collision: ${retryBatch.content[0]!.text}`);
      assert.equal(retryJson.rejected.length, 0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
