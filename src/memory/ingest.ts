/**
 * ingest — unified declarative-first batch ingestion engine (`mns ingest`).
 *
 * Implements the five-stage pipeline in docs/specs/mns-ingest.md:
 *   1. Source Acquisition (local files/dirs, HTML/DOM, read-only SQLite via node:sqlite, SSRF-guarded URLs)
 *   2. Structural Shape Sketching (full-file heterogeneous node shape sampling + composite fingerprint)
 *   3. Declarative Recipe Execution (zero arbitrary code execution in the built-in automatic path)
 *   4. Validation Gate & Cache Governance (per-event locator verification, decoded leaf-text pool coverage,
 *      mandatory heterogeneous preview on new fingerprints, and runtime canary circuit-breaker)
 *   5. Canonical Event IR output ready for chronological offline distillation
 */

import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { createRequire } from 'node:module';
import { sha256Hex } from '../core/canonical.js';
import {
  CanonicalEvent,
  CanonicalEventStream,
  EVENT_IR_SCHEMA,
  EventActor,
  EventActorKind,
  EventContentPart,
  EventLocator,
  EventType,
  deriveEventId,
} from './event-ir.js';

const require = createRequire(import.meta.url);

// ---------------------------------------------------------------------------
// 1. SSRF-guarded URL validator
// ---------------------------------------------------------------------------

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  return false;
}

function isPrivateIpv6(ip: string): boolean {
  const lower = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (lower === '::1' || lower === '::') return true;
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // ULA fc00::/7
  if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) return true; // link-local
  if (lower.startsWith('::ffff:')) {
    const v4 = lower.slice('::ffff:'.length);
    if (net.isIPv4(v4)) return isPrivateIpv4(v4);
  }
  return false;
}

/** Validate that a target URL is a public http(s) endpoint (blocks SSRF to loopback/private networks). */
export function assertSafePublicUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL: ${rawUrl}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported URL protocol ${parsed.protocol} — only http/https allowed`);
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error(`Blocked non-public hostname: ${host}`);
  }
  const ipKind = net.isIP(host);
  if (ipKind === 4 && isPrivateIpv4(host)) {
    throw new Error(`Blocked private/loopback IPv4 address: ${host}`);
  }
  if (ipKind === 6 && isPrivateIpv6(host)) {
    throw new Error(`Blocked private/loopback IPv6 address: ${host}`);
  }
  return parsed;
}

// ---------------------------------------------------------------------------
// 2. Structural Shape Sketching (full-file heterogeneous node sampling)
// ---------------------------------------------------------------------------

export interface ShapeSample {
  readonly signature: string;
  readonly count: number;
  readonly sample: Record<string, unknown>;
}

export interface StructuralSketch {
  readonly shape_hash: string;
  readonly top_level_keys: readonly string[];
  readonly shapes: readonly ShapeSample[];
}

function shapeSignatureOf(obj: Record<string, unknown>): string {
  const keys = Object.keys(obj).sort();
  const parts = keys.map((k) => {
    const v = obj[k];
    if (v === null) return `${k}:null`;
    if (Array.isArray(v)) {
      const elemTypes = new Set(v.slice(0, 5).map((el) => {
        if (el && typeof el === 'object' && !Array.isArray(el) && typeof (el as { type?: unknown }).type === 'string') {
          return `obj:${(el as { type: string }).type}`;
        }
        return typeof el;
      }));
      return `${k}:[${[...elemTypes].sort().join('|')}]`;
    }
    if (typeof v === 'object') {
      const inner = v as Record<string, unknown>;
      const roleHint = typeof inner.role === 'string' ? `:${inner.role}` : '';
      const contentArr = Array.isArray(inner.content)
        ? `:${[...new Set((inner.content as unknown[]).slice(0, 5).map((b) => (b && typeof b === 'object' && typeof (b as { type?: unknown }).type === 'string' ? (b as { type: string }).type : typeof b)))].sort().join('|')}`
        : '';
      return `${k}:obj(${Object.keys(inner).sort().slice(0, 6).join(',')}${roleHint}${contentArr})`;
    }
    if (k === 'role' || k === 'type' || k === 'sender' || k === 'author') {
      return `${k}=${String(v).slice(0, 32)}`;
    }
    return `${k}:${typeof v}`;
  });
  return parts.join(';');
}

function truncateSample(obj: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v === 'string') {
      out[k] = v.length > 120 ? `${v.slice(0, 120)}...` : v;
    } else if (Array.isArray(v)) {
      out[k] = v.slice(0, 2).map((el) => (typeof el === 'string' && el.length > 80 ? `${el.slice(0, 80)}...` : el));
    } else if (v && typeof v === 'object') {
      const inner: Record<string, unknown> = {};
      for (const [ik, iv] of Object.entries(v as Record<string, unknown>).slice(0, 8)) {
        inner[ik] = typeof iv === 'string' && iv.length > 80 ? `${iv.slice(0, 80)}...` : iv;
      }
      out[k] = inner;
    } else {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Scan all records in a JSON/JSONL payload to expose every distinct heterogeneous node shape
 * (e.g. Anthropic `role:"user"` wrapping `tool_result` blocks, thinking blocks, or tree nodes).
 */
export function sketchJsonShapes(records: readonly unknown[], topLevelKeys: readonly string[] = []): StructuralSketch {
  const map = new Map<string, { count: number; sample: Record<string, unknown> }>();
  for (const rec of records) {
    if (!rec || typeof rec !== 'object' || Array.isArray(rec)) continue;
    const obj = rec as Record<string, unknown>;
    const sig = shapeSignatureOf(obj);
    const prev = map.get(sig);
    if (prev) {
      prev.count += 1;
    } else {
      map.set(sig, { count: 1, sample: truncateSample(obj) });
    }
  }
  const shapes: ShapeSample[] = [...map.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([signature, v]) => ({ signature, count: v.count, sample: v.sample }));
  const shapeHash = sha256Hex(JSON.stringify({ top: [...topLevelKeys].sort(), sigs: shapes.map((s) => s.signature) })).slice(0, 24);
  return { shape_hash: shapeHash, top_level_keys: [...topLevelKeys].sort(), shapes };
}

// ---------------------------------------------------------------------------
// 3. HTML entity decoding & leaf-text pool helpers
// ---------------------------------------------------------------------------

const NAMED_ENTITIES: Readonly<Record<string, string>> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
};

export function decodeHtmlEntities(input: string): string {
  return input.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (full, ent: string) => {
    if (ent.startsWith('#x') || ent.startsWith('#X')) {
      const code = Number.parseInt(ent.slice(2), 16);
      return Number.isFinite(code) ? String.fromCodePoint(code) : full;
    }
    if (ent.startsWith('#')) {
      const code = Number.parseInt(ent.slice(1), 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : full;
    }
    return NAMED_ENTITIES[ent.toLowerCase()] ?? full;
  });
}

/** Collect all decoded leaf string values from an arbitrary JSON value in traversal order. */
export function collectJsonLeafStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed.length > 0) out.push(trimmed);
    return out;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectJsonLeafStrings(item, out);
    return out;
  }
  if (value && typeof value === 'object') {
    for (const v of Object.values(value as Record<string, unknown>)) {
      collectJsonLeafStrings(v, out);
    }
  }
  return out;
}

/** Strip scripts/styles/tags and decode entities into a flat decoded text-node pool. */
export function extractHtmlLeafTextPool(html: string): string[] {
  const stripped = html.replace(/<(script|style|svg|noscript)[^>]*>[\s\S]*?<\/\1>/gi, '\n');
  const rawParts = stripped.split(/<[^>]+>/g);
  const pool: string[] = [];
  for (const part of rawParts) {
    const decoded = decodeHtmlEntities(part).replace(/\s+/g, ' ').trim();
    if (decoded.length > 0) pool.push(decoded);
  }
  return pool;
}

// ---------------------------------------------------------------------------
// 4. Declarative Extractors (JSONL / ChatGPT mapping tree / Messages / SQLite / HTML / Text)
// ---------------------------------------------------------------------------

function normalizeRole(raw: unknown): EventActorKind {
  if (typeof raw !== 'string') return 'unknown';
  const r = raw.trim().toLowerCase();
  if (r === 'user' || r === 'human' || r === 'human_owner' || r === 'owner') return 'human';
  if (r === 'assistant' || r === 'model' || r === 'ai' || r === 'ai_assistant' || r === 'bot') return 'assistant';
  if (r === 'tool' || r === 'tool_result' || r === 'function') return 'tool';
  if (r === 'system' || r === 'developer') return 'system';
  return 'unknown';
}

function normalizeTimestamp(raw: unknown): string | undefined {
  if (typeof raw === 'string' && Number.isFinite(Date.parse(raw))) return new Date(raw).toISOString();
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    const ms = raw > 1e12 ? raw : raw * 1000;
    return new Date(ms).toISOString();
  }
  return undefined;
}

function extractPartsFromContent(content: unknown): { parts: EventContentPart[]; text: string; dominantType?: EventType } {
  if (typeof content === 'string') {
    return { parts: [{ type: 'text', value: content }], text: content };
  }
  if (Array.isArray(content)) {
    const parts: EventContentPart[] = [];
    const textChunks: string[] = [];
    let hasToolResult = false;
    let hasToolUse = false;
    let hasThinking = false;
    let hasText = false;
    for (const item of content) {
      if (typeof item === 'string') {
        hasText = true;
        parts.push({ type: 'text', value: item });
        textChunks.push(item);
        continue;
      }
      if (!item || typeof item !== 'object') continue;
      const b = item as Record<string, unknown>;
      const t = typeof b.type === 'string' ? b.type.toLowerCase() : '';
      if (t === 'tool_result') {
        hasToolResult = true;
        const inner = typeof b.content === 'string' ? b.content : JSON.stringify(b.content ?? b);
        parts.push({ type: 'structured', value: b });
        textChunks.push(inner);
      } else if (t === 'tool_use' || t === 'tool_call') {
        hasToolUse = true;
        parts.push({ type: 'structured', value: b });
      } else if (t === 'thinking') {
        hasThinking = true;
        const th = typeof b.thinking === 'string' ? b.thinking : (typeof b.text === 'string' ? b.text : '');
        parts.push({ type: 'structured', value: b });
        if (th) textChunks.push(th);
      } else if (typeof b.text === 'string') {
        hasText = true;
        parts.push({ type: 'text', value: b.text });
        textChunks.push(b.text);
      } else if (t === 'image' || t === 'image_url') {
        parts.push({ type: 'image', value: b });
      } else if (t === 'audio') {
        parts.push({ type: 'audio', value: b });
      } else if (t === 'file' || t === 'document') {
        parts.push({ type: 'file', value: b });
      } else {
        parts.push({ type: 'structured', value: b });
      }
    }
    let dominantType: EventType | undefined;
    if (hasToolResult && !hasText) dominantType = 'tool_result';
    else if (hasToolUse && !hasText) dominantType = 'tool_call';
    else if (hasThinking && !hasText) dominantType = 'thinking';
    return { parts, text: textChunks.join('\n').trim(), dominantType };
  }
  if (content && typeof content === 'object') {
    const obj = content as Record<string, unknown>;
    if (Array.isArray(obj.parts)) return extractPartsFromContent(obj.parts);
    if (typeof obj.text === 'string') return { parts: [{ type: 'text', value: obj.text }], text: obj.text };
    return { parts: [{ type: 'structured', value: obj }], text: '' };
  }
  return { parts: [], text: '' };
}

/**
 * Extract a CanonicalEventStream from JSONL (e.g. Claude Code / Codex CLI logs).
 * Properly reclassifies Anthropic `role: "user"` records carrying `tool_result` blocks as
 * `actor: { kind: 'tool' }`, `event_type: 'tool_result'` so tool output never masquerades as human speech.
 */
export function extractFromJsonl(
  rawText: string,
  options: { readonly source?: string; readonly sessionId?: string } = {},
): { stream: CanonicalEventStream; sketch: StructuralSketch; leafPool: string[] } {
  const sourceHash = sha256Hex(rawText);
  const source = options.source ?? 'jsonl';
  const sessionId = options.sessionId ?? `sess_${sourceHash.slice(0, 16)}`;
  const lines = rawText.split(/\r?\n/);
  const parsedRecords: unknown[] = [];
  const leafPool: string[] = [];
  const events: CanonicalEvent[] = [];
  let seq = 0;
  let firstTs: string | undefined;

  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    let rec: Record<string, unknown>;
    try {
      const v = JSON.parse(trimmed);
      if (!v || typeof v !== 'object' || Array.isArray(v)) continue;
      rec = v as Record<string, unknown>;
    } catch {
      continue;
    }
    parsedRecords.push(rec);
    collectJsonLeafStrings(rec, leafPool);

    const msg = (rec.message && typeof rec.message === 'object' && !Array.isArray(rec.message))
      ? (rec.message as Record<string, unknown>)
      : rec;
    const rawRole = msg.role ?? rec.role ?? rec.type ?? rec.sender;
    const rawContent = msg.content ?? rec.content ?? rec.text;
    const { parts, text, dominantType } = extractPartsFromContent(rawContent);
    if (parts.length === 0 && !text) continue;

    let actorKind = normalizeRole(rawRole);
    let eventType: EventType = dominantType ?? (actorKind === 'tool' ? 'tool_result' : actorKind === 'system' ? 'system' : 'message');
    // Critical Claude Code / Anthropic guard: `role: "user"` wrapping only `tool_result` is tool output, never human speech
    if (dominantType === 'tool_result') {
      actorKind = 'tool';
      eventType = 'tool_result';
    } else if (dominantType === 'tool_call') {
      eventType = 'tool_call';
    } else if (dominantType === 'thinking') {
      eventType = 'thinking';
    }

    const ts = normalizeTimestamp(rec.timestamp ?? rec.ts ?? rec.created_at ?? msg.timestamp);
    if (!firstTs && ts) firstTs = ts;
    seq += 1;
    const locator: EventLocator = { source_hash: sourceHash, pointer: `line:${i + 1}`, kind: 'jsonl_line' };
    const nativeId = typeof rec.uuid === 'string' ? rec.uuid : (typeof rec.id === 'string' ? rec.id : (typeof msg.id === 'string' ? msg.id : undefined));
    const parentId = typeof rec.parentUuid === 'string' ? rec.parentUuid : (typeof rec.parent_id === 'string' ? rec.parent_id : null);
    const actor: EventActor = {
      kind: actorKind,
      ...(typeof rec.agent_id === 'string' ? { id: rec.agent_id } : {}),
    };
    events.push({
      event_id: deriveEventId(sessionId, nativeId, locator, text),
      parent_event_id: parentId,
      seq,
      actor,
      event_type: eventType,
      ...(ts ? { ts } : {}),
      content: parts,
      text,
      locator,
    });
  }

  return {
    stream: {
      schema: EVENT_IR_SCHEMA,
      source,
      session_id: sessionId,
      ...(firstTs ? { session_ts: firstTs } : {}),
      completeness: 'complete',
      events,
    },
    sketch: sketchJsonShapes(parsedRecords),
    leafPool,
  };
}

/**
 * Extract a CanonicalEventStream from a ChatGPT-shaped `mapping` tree by walking backwards
 * from `current_node` along `parent` links so abandoned regeneration branches are excluded.
 */
export function extractFromChatGptMapping(
  conv: Record<string, unknown>,
  rawText: string,
  options: { readonly source?: string } = {},
): { stream: CanonicalEventStream; sketch: StructuralSketch; leafPool: string[] } {
  const sourceHash = sha256Hex(rawText);
  const source = options.source ?? 'chatgpt-export';
  const sessionId = typeof conv.id === 'string' && conv.id ? conv.id : `sess_${sourceHash.slice(0, 16)}`;
  const mapping = (conv.mapping ?? {}) as Record<string, Record<string, unknown>>;
  const leafPool: string[] = [];
  collectJsonLeafStrings(conv, leafPool);

  const allNodes = Object.values(mapping);
  const sketch = sketchJsonShapes(allNodes, Object.keys(conv));

  // Walk active backbone from current_node -> parent
  const chain: Array<{ nodeId: string; node: Record<string, unknown> }> = [];
  const visited = new Set<string>();
  let cursor = typeof conv.current_node === 'string' ? conv.current_node : undefined;
  if (!cursor) {
    // Fallback to last leaf node if current_node is absent
    const leaf = allNodes.find((n) => !Array.isArray(n.children) || n.children.length === 0);
    cursor = leaf && typeof leaf.id === 'string' ? leaf.id : undefined;
  }
  while (cursor && !visited.has(cursor)) {
    visited.add(cursor);
    const node = mapping[cursor];
    if (!node) break;
    chain.push({ nodeId: cursor, node });
    cursor = typeof node.parent === 'string' ? node.parent : undefined;
  }
  chain.reverse();

  const events: CanonicalEvent[] = [];
  let seq = 0;
  let firstTs = normalizeTimestamp(conv.create_time);
  for (const { nodeId, node } of chain) {
    const msg = node.message as Record<string, unknown> | null | undefined;
    if (!msg || typeof msg !== 'object') continue;
    const author = msg.author as Record<string, unknown> | undefined;
    const actorKind = normalizeRole(author?.role);
    const { parts, text, dominantType } = extractPartsFromContent(msg.content);
    if (parts.length === 0 && !text) continue;
    const ts = normalizeTimestamp(msg.create_time);
    if (!firstTs && ts) firstTs = ts;
    seq += 1;
    const locator: EventLocator = { source_hash: sourceHash, pointer: `$.mapping.${nodeId}.message`, kind: 'json_path' };
    const nativeId = typeof msg.id === 'string' ? msg.id : nodeId;
    events.push({
      event_id: deriveEventId(sessionId, nativeId, locator, text),
      parent_event_id: typeof node.parent === 'string' ? node.parent : null,
      branch_id: typeof conv.current_node === 'string' ? conv.current_node : undefined,
      seq,
      actor: { kind: actorKind, ...(typeof author?.name === 'string' ? { id: author.name } : {}) },
      event_type: dominantType ?? (actorKind === 'tool' ? 'tool_result' : actorKind === 'system' ? 'system' : 'message'),
      ...(ts ? { ts } : {}),
      content: parts,
      text,
      locator,
    });
  }

  return {
    stream: {
      schema: EVENT_IR_SCHEMA,
      source,
      session_id: sessionId,
      ...(firstTs ? { session_ts: firstTs } : {}),
      completeness: 'complete',
      events,
    },
    sketch,
    leafPool,
  };
}

/** Extract a CanonicalEventStream from a generic JSON object/array of messages. */
export function extractFromMessagesJson(
  parsed: unknown,
  rawText: string,
  options: { readonly source?: string; readonly sessionId?: string } = {},
): { streams: CanonicalEventStream[]; sketch: StructuralSketch; leafPool: string[] } {
  const sourceHash = sha256Hex(rawText);
  // ChatGPT export array of conversations with `mapping`
  if (Array.isArray(parsed) && parsed.length > 0 && parsed[0] && typeof parsed[0] === 'object' && 'mapping' in (parsed[0] as Record<string, unknown>)) {
    const streams: CanonicalEventStream[] = [];
    const leafPool: string[] = [];
    let lastSketch: StructuralSketch = { shape_hash: '', top_level_keys: [], shapes: [] };
    for (const item of parsed) {
      if (!item || typeof item !== 'object') continue;
      const r = extractFromChatGptMapping(item as Record<string, unknown>, rawText, options);
      streams.push(r.stream);
      leafPool.push(...r.leafPool);
      lastSketch = r.sketch;
    }
    return { streams, sketch: lastSketch, leafPool };
  }
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && 'mapping' in (parsed as Record<string, unknown>)) {
    const r = extractFromChatGptMapping(parsed as Record<string, unknown>, rawText, options);
    return { streams: [r.stream], sketch: r.sketch, leafPool: r.leafPool };
  }

  const rootObj = (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) ? (parsed as Record<string, unknown>) : null;
  const arr: unknown[] = Array.isArray(parsed)
    ? parsed
    : Array.isArray(rootObj?.messages) ? rootObj.messages
    : Array.isArray(rootObj?.turns) ? rootObj.turns
    : Array.isArray(rootObj?.chat_messages) ? rootObj.chat_messages
    : [];

  const leafPool = collectJsonLeafStrings(parsed);
  const sketch = sketchJsonShapes(arr, rootObj ? Object.keys(rootObj) : []);
  const sessionId = options.sessionId
    ?? (typeof rootObj?.session_id === 'string' ? rootObj.session_id : typeof rootObj?.id === 'string' ? rootObj.id : `sess_${sourceHash.slice(0, 16)}`);
  const source = options.source ?? 'json';

  const events: CanonicalEvent[] = [];
  let seq = 0;
  let firstTs = normalizeTimestamp(rootObj?.created_at ?? rootObj?.session_ts);
  for (let i = 0; i < arr.length; i += 1) {
    const item = arr[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    const rawRole = obj.role ?? obj.sender ?? (obj.author && typeof obj.author === 'object' ? (obj.author as Record<string, unknown>).role : obj.author);
    const { parts, text, dominantType } = extractPartsFromContent(obj.content ?? obj.text ?? obj.parts);
    if (parts.length === 0 && !text) continue;
    let actorKind = normalizeRole(rawRole);
    let eventType: EventType = dominantType ?? (actorKind === 'tool' ? 'tool_result' : actorKind === 'system' ? 'system' : 'message');
    if (dominantType === 'tool_result') {
      actorKind = 'tool';
      eventType = 'tool_result';
    }
    const ts = normalizeTimestamp(obj.ts ?? obj.timestamp ?? obj.created_at);
    if (!firstTs && ts) firstTs = ts;
    seq += 1;
    const locator: EventLocator = { source_hash: sourceHash, pointer: `$[${i}]`, kind: 'json_path' };
    const nativeId = typeof obj.id === 'string' ? obj.id : (typeof obj.event_id === 'string' ? obj.event_id : undefined);
    events.push({
      event_id: deriveEventId(sessionId, nativeId, locator, text),
      seq,
      actor: { kind: actorKind },
      event_type: eventType,
      ...(ts ? { ts } : {}),
      content: parts,
      text,
      locator,
    });
  }

  return {
    streams: [{
      schema: EVENT_IR_SCHEMA,
      source,
      session_id: sessionId,
      ...(firstTs ? { session_ts: firstTs } : {}),
      completeness: 'complete',
      events,
    }],
    sketch,
    leafPool,
  };
}

// ---------------------------------------------------------------------------
// 5. Read-only SQLite declarative SELECT extractor (via native node:sqlite)
// ---------------------------------------------------------------------------

const FORBIDDEN_SQL_RE = /\b(insert|update|delete|drop|alter|create|attach|detach|pragma|vacuum|replace|reindex|trigger)\b/i;

/** Strictly validate a declarative read-only SQLite SELECT query. */
export function assertSafeReadOnlySelect(sql: string): string {
  const trimmed = sql.trim().replace(/;+\s*$/, '');
  if (trimmed.includes(';')) {
    throw new Error('Multi-statement SQL is not permitted in declarative read-only SQLite recipes');
  }
  if (!/^select\s+/i.test(trimmed)) {
    throw new Error('Declarative SQLite recipe must be a single SELECT statement');
  }
  if (FORBIDDEN_SQL_RE.test(trimmed)) {
    throw new Error('Forbidden mutating or administrative SQL keyword in declarative SQLite recipe');
  }
  return trimmed;
}

export interface SqliteExtractOptions {
  readonly query: string;
  readonly roleColumn: string;
  readonly textColumn: string;
  readonly idColumn?: string;
  readonly tsColumn?: string;
  readonly sessionId?: string;
  readonly source?: string;
  readonly maxRows?: number;
}

/**
 * Execute a validated read-only SELECT against a local SQLite database using Node's built-in
 * `node:sqlite` (`readOnly: true`) with an enforced row cap.
 */
export function extractFromSqlite(
  dbPath: string,
  options: SqliteExtractOptions,
): { stream: CanonicalEventStream; leafPool: string[] } {
  const safeSql = assertSafeReadOnlySelect(options.query);
  const maxRows = Math.max(1, Math.min(options.maxRows ?? 5000, 50000));
  const boundedSql = /\blimit\s+\d+/i.test(safeSql) ? safeSql : `${safeSql} LIMIT ${maxRows}`;
  const stat = fs.statSync(dbPath);
  const sourceHash = sha256Hex(`${path.resolve(dbPath)}:${stat.size}:${stat.mtimeMs}`);
  const sessionId = options.sessionId ?? `sqlite_${sourceHash.slice(0, 16)}`;

  const sqlite = require('node:sqlite') as {
    DatabaseSync: new (p: string, opts?: { readOnly?: boolean }) => {
      prepare(sql: string): { all(): Array<Record<string, unknown>> };
      close(): void;
    };
  };
  const db = new sqlite.DatabaseSync(dbPath, { readOnly: true });
  try {
    const rows = db.prepare(boundedSql).all();
    const leafPool: string[] = [];
    const events: CanonicalEvent[] = [];
    let seq = 0;
    let firstTs: string | undefined;
    for (let i = 0; i < rows.length; i += 1) {
      const row = rows[i];
      for (const v of Object.values(row)) {
        if (typeof v === 'string' && v.trim()) leafPool.push(v.trim());
      }
      const rawText = row[options.textColumn];
      const text = typeof rawText === 'string' ? rawText : (rawText != null ? String(rawText) : '');
      if (!text.trim()) continue;
      const actorKind = normalizeRole(row[options.roleColumn]);
      const ts = options.tsColumn ? normalizeTimestamp(row[options.tsColumn]) : undefined;
      if (!firstTs && ts) firstTs = ts;
      seq += 1;
      const nativeId = options.idColumn && row[options.idColumn] != null ? String(row[options.idColumn]) : undefined;
      const locator: EventLocator = { source_hash: sourceHash, pointer: `row:${i + 1}`, kind: 'sqlite_row' };
      events.push({
        event_id: deriveEventId(sessionId, nativeId, locator, text),
        seq,
        actor: { kind: actorKind },
        event_type: actorKind === 'tool' ? 'tool_result' : actorKind === 'system' ? 'system' : 'message',
        ...(ts ? { ts } : {}),
        content: [{ type: 'text', value: text }],
        text,
        locator,
      });
    }
    return {
      stream: {
        schema: EVENT_IR_SCHEMA,
        source: options.source ?? 'sqlite',
        session_id: sessionId,
        ...(firstTs ? { session_ts: firstTs } : {}),
        completeness: rows.length >= maxRows ? 'incomplete' : 'complete',
        events,
      },
      leafPool,
    };
  } finally {
    db.close();
  }
}

// ---------------------------------------------------------------------------
// 6. Declarative HTML extractor (decoded entity & tag-tagged role blocks)
// ---------------------------------------------------------------------------

/**
 * Extract events from rendered HTML using declarative attribute/class markers
 * (`data-role="user|assistant"`, `<user-query>` / `<model-response>`, etc.) with full
 * HTML entity decoding and leaf-text pool capture.
 */
export function extractFromHtml(
  html: string,
  options: { readonly source?: string; readonly sessionId?: string; readonly completeness?: 'complete' | 'incomplete' } = {},
): { stream: CanonicalEventStream; leafPool: string[] } {
  const sourceHash = sha256Hex(html);
  const sessionId = options.sessionId ?? `html_${sourceHash.slice(0, 16)}`;
  const leafPool = extractHtmlLeafTextPool(html);
  const events: CanonicalEvent[] = [];

  // Match declarative role-bearing blocks: data-role="..." or <user-query>/<model-response>
  const blockRe = /<(user-query|model-response|[a-z0-9-]+)([^>]*)>([\s\S]*?)<\/\1>/gi;
  let match: RegExpExecArray | null;
  let seq = 0;
  let idx = 0;
  while ((match = blockRe.exec(html)) !== null) {
    idx += 1;
    const tag = match[1].toLowerCase();
    const attrs = match[2] ?? '';
    const inner = match[3] ?? '';
    let actorKind: EventActorKind | null = null;
    if (tag === 'user-query') actorKind = 'human';
    else if (tag === 'model-response') actorKind = 'assistant';
    else {
      const roleAttr = attrs.match(/\bdata-(?:message-author-)?role\s*=\s*["']([^"']+)["']/i);
      if (roleAttr) actorKind = normalizeRole(roleAttr[1]);
    }
    if (!actorKind) continue;
    const text = decodeHtmlEntities(inner.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
    if (!text) continue;
    seq += 1;
    const locator: EventLocator = { source_hash: sourceHash, pointer: `dom:${tag}[${idx}]`, kind: 'dom_selector' };
    events.push({
      event_id: deriveEventId(sessionId, undefined, locator, text),
      seq,
      actor: { kind: actorKind },
      event_type: 'message',
      content: [{ type: 'text', value: text }],
      text,
      locator,
    });
  }

  return {
    stream: {
      schema: EVENT_IR_SCHEMA,
      source: options.source ?? 'html',
      session_id: sessionId,
      completeness: options.completeness ?? 'complete',
      events,
    },
    leafPool,
  };
}

// ---------------------------------------------------------------------------
// 7. Validation Gate, Decoded Leaf-Text Coverage & Canary Invariants
// ---------------------------------------------------------------------------

export interface ValidationReport {
  readonly passed: boolean;
  readonly leaf_coverage: number;
  readonly locator_verified: number;
  readonly total_events: number;
  readonly human_count: number;
  readonly assistant_count: number;
  readonly single_sided: boolean;
  readonly reasons: readonly string[];
}

function normCompact(s: string): string {
  return s.replace(/\s+/g, ' ').trim().toLowerCase();
}

/**
 * Validate an extracted CanonicalEventStream against its decoded leaf-text pool and
 * structural canary invariants (monotonic seq, locator presence, decoded pool coverage,
 * and single-sided role collapse).
 */
export function validateExtractedStream(
  stream: CanonicalEventStream,
  decodedLeafPool: readonly string[],
  options: { readonly minLeafCoverage?: number; readonly allowSingleSided?: boolean } = {},
): ValidationReport {
  const minCov = options.minLeafCoverage ?? 0.9;
  const reasons: string[] = [];
  const joinedPool = normCompact(decodedLeafPool.join(' '));

  let locatorVerified = 0;
  let matchedChars = 0;
  let totalChars = 0;
  let humanCount = 0;
  let assistantCount = 0;
  let prevSeq = 0;

  for (const ev of stream.events) {
    if (ev.seq <= prevSeq) {
      reasons.push(`non-monotonic seq ${ev.seq} after ${prevSeq}`);
    }
    prevSeq = ev.seq;
    if (ev.event_type === 'message') {
      if (ev.actor.kind === 'human') humanCount += 1;
      if (ev.actor.kind === 'assistant') assistantCount += 1;
    }
    const normText = normCompact(ev.text);
    if (!normText) continue;
    totalChars += normText.length;

    const hasLocator = Boolean(ev.locator && ev.locator.source_hash && ev.locator.pointer);
    // Check decoded leaf-text pool containment (handles JSON unescaping & HTML tag/entity merging)
    if (hasLocator && joinedPool.includes(normText)) {
      locatorVerified += 1;
      matchedChars += normText.length;
    } else if (hasLocator) {
      // Fallback: check token-level overlap for multi-part concatenated text
      const tokens = normText.split(' ').filter((t) => t.length > 0);
      const hitTokens = tokens.filter((t) => joinedPool.includes(t));
      const ratio = tokens.length > 0 ? hitTokens.length / tokens.length : 0;
      if (ratio >= 0.95) {
        locatorVerified += 1;
        matchedChars += Math.round(normText.length * ratio);
      } else {
        reasons.push(`event ${ev.event_id} (${ev.locator.pointer}) failed decoded leaf-pool check (ratio=${ratio.toFixed(2)})`);
      }
    } else {
      reasons.push(`event ${ev.event_id} missing locator`);
    }
  }

  const leafCoverage = totalChars > 0 ? matchedChars / totalChars : 0;
  if (stream.events.length === 0) {
    reasons.push('extracted stream has zero events');
  } else if (leafCoverage < minCov) {
    reasons.push(`decoded leaf-pool coverage ${leafCoverage.toFixed(2)} below floor ${minCov}`);
  }

  const singleSided = (humanCount > 0 && assistantCount === 0) || (assistantCount > 0 && humanCount === 0);
  if (singleSided && stream.completeness === 'complete' && !options.allowSingleSided) {
    reasons.push(`canary tripped: single-sided role collapse (human=${humanCount}, assistant=${assistantCount})`);
  }

  return {
    passed: reasons.length === 0,
    leaf_coverage: leafCoverage,
    locator_verified: locatorVerified,
    total_events: stream.events.length,
    human_count: humanCount,
    assistant_count: assistantCount,
    single_sided: singleSided,
    reasons,
  };
}

/**
 * Format a heterogeneous human-review preview showing 1 representative event per distinct
 * `(event_type, actor.kind)` shape so operators can confirm role attribution before caching a new fingerprint.
 */
export function formatIngestionPreview(stream: CanonicalEventStream): string {
  const seen = new Set<string>();
  const lines: string[] = [
    `Source: ${stream.source} | Session: ${stream.session_id} | Events: ${stream.events.length} | Completeness: ${stream.completeness}`,
  ];
  for (const ev of stream.events) {
    const key = `${ev.event_type}:${ev.actor.kind}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const snippet = ev.text.replace(/\s+/g, ' ').trim().slice(0, 140);
    lines.push(`  [${ev.actor.kind.toUpperCase()} / ${ev.event_type} | seq=${ev.seq} | ${ev.locator.pointer}] ${snippet}`);
  }
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// 8. Composite-Fingerprint Recipe Cache
// ---------------------------------------------------------------------------

export interface CachedRecipeEntry {
  readonly fingerprint: string;
  readonly source_kind: string;
  readonly shape_hash: string;
  readonly ir_schema: typeof EVENT_IR_SCHEMA;
  readonly recipe_kind: 'jsonl' | 'chatgpt_mapping' | 'messages_json' | 'sqlite_select' | 'html';
  readonly confirmed_at: string;
}

const RECIPE_CACHE_FILE = 'ingest-recipes.json';

export function computeCompositeFingerprint(sourceKind: string, shapeHash: string): string {
  return sha256Hex(`${sourceKind}|${shapeHash}|${EVENT_IR_SCHEMA}`).slice(0, 24);
}

export function loadRecipeCache(homeDir: string): Record<string, CachedRecipeEntry> {
  const p = path.join(homeDir, RECIPE_CACHE_FILE);
  if (!fs.existsSync(p)) return {};
  try {
    return JSON.parse(fs.readFileSync(p, 'utf8')) as Record<string, CachedRecipeEntry>;
  } catch {
    return {};
  }
}

export function saveRecipeCache(homeDir: string, cache: Record<string, CachedRecipeEntry>): void {
  fs.mkdirSync(homeDir, { recursive: true, mode: 0o700 });
  const p = path.join(homeDir, RECIPE_CACHE_FILE);
  // birth-cert: replication=local-volatile-cache; closure=bounded-by-distinct-format-fingerprints; ignition=operator-confirmed-ingest-recipe
  fs.writeFileSync(p, JSON.stringify(cache, null, 2) + '\n', { mode: 0o600 });
}

export function invalidateRecipe(homeDir: string, fingerprint: string): boolean {
  const cache = loadRecipeCache(homeDir);
  if (!(fingerprint in cache)) return false;
  delete cache[fingerprint];
  saveRecipeCache(homeDir, cache);
  return true;
}

// ---------------------------------------------------------------------------
// 9. High-Level File / Directory Acquisition Entry
// ---------------------------------------------------------------------------

export interface IngestFileResult {
  readonly file_path: string;
  readonly streams: readonly CanonicalEventStream[];
  readonly reports: readonly ValidationReport[];
  readonly fingerprint: string;
}

export function ingestLocalFile(
  filePath: string,
  options: { readonly allowSingleSided?: boolean } = {},
): IngestFileResult {
  const ext = path.extname(filePath).toLowerCase();
  const raw = fs.readFileSync(filePath, 'utf8');
  if (ext === '.jsonl' || ext === '.ndjson') {
    const r = extractFromJsonl(raw, { source: 'jsonl-file', sessionId: path.basename(filePath, ext) });
    const report = validateExtractedStream(r.stream, r.leafPool, options);
    return {
      file_path: filePath,
      streams: [r.stream],
      reports: [report],
      fingerprint: computeCompositeFingerprint('jsonl', r.sketch.shape_hash),
    };
  }
  if (ext === '.json') {
    const parsed = JSON.parse(raw) as unknown;
    const r = extractFromMessagesJson(parsed, raw, { source: 'json-file', sessionId: path.basename(filePath, ext) });
    const reports = r.streams.map((st) => validateExtractedStream(st, r.leafPool, options));
    return {
      file_path: filePath,
      streams: r.streams,
      reports,
      fingerprint: computeCompositeFingerprint('json', r.sketch.shape_hash),
    };
  }
  if (ext === '.html' || ext === '.htm') {
    const r = extractFromHtml(raw, { source: 'html-file', sessionId: path.basename(filePath, ext) });
    const report = validateExtractedStream(r.stream, r.leafPool, options);
    return {
      file_path: filePath,
      streams: [r.stream],
      reports: [report],
      fingerprint: computeCompositeFingerprint('html', sha256Hex(filePath).slice(0, 16)),
    };
  }
  // Plain text fallback — honest unknown actor
  const sourceHash = sha256Hex(raw);
  const locator: EventLocator = { source_hash: sourceHash, pointer: `offset:0-${raw.length}`, kind: 'text_offset' };
  const stream: CanonicalEventStream = {
    schema: EVENT_IR_SCHEMA,
    source: 'plain-text',
    session_id: path.basename(filePath, ext),
    completeness: 'complete',
    events: raw.trim()
      ? [{
        event_id: deriveEventId(path.basename(filePath), undefined, locator, raw),
        seq: 1,
        actor: { kind: 'unknown' },
        event_type: 'message',
        content: [{ type: 'text', value: raw.trim() }],
        text: raw.trim(),
        locator,
      }]
      : [],
  };
  const report = validateExtractedStream(stream, [raw.trim()], { ...options, allowSingleSided: true });
  return {
    file_path: filePath,
    streams: [stream],
    reports: [report],
    fingerprint: computeCompositeFingerprint('text', sourceHash.slice(0, 16)),
  };
}
