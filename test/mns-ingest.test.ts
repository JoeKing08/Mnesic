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
});
