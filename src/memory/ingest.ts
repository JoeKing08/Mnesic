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

import dns from 'node:dns';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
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
  if (a === 198 && (b === 18 || b === 19)) return true; // RFC 2544 benchmarking
  if (a >= 224) return true; // multicast (224.0.0.0/4), reserved (240.0.0.0/4), broadcast (255.255.255.255)
  return false;
}

function parseIpv6Hextets(ip: string): number[] | null {
  const cleaned = ip.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0] ?? '';
  if (!cleaned) return null;
  const dblIdx = cleaned.indexOf('::');
  if (dblIdx !== -1 && cleaned.indexOf('::', dblIdx + 2) !== -1) return null;

  const parseSide = (side: string, allowIpv4Tail: boolean): number[] | null => {
    if (!side) return [];
    const tokens = side.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i]!;
      if (allowIpv4Tail && i === tokens.length - 1 && tok.includes('.')) {
        const octets = tok.split('.').map((p) => Number(p));
        if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
        out.push((octets[0]! << 8) | octets[1]!, (octets[2]! << 8) | octets[3]!);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(Number.parseInt(tok, 16));
      }
    }
    return out;
  };

  if (dblIdx === -1) {
    const all = parseSide(cleaned, true);
    return all && all.length === 8 ? all : null;
  }
  const left = parseSide(cleaned.slice(0, dblIdx), false);
  const right = parseSide(cleaned.slice(dblIdx + 2), true);
  if (!left || !right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isPrivateIpv6(ip: string): boolean {
  const h = parseIpv6Hextets(ip);
  if (!h) return true; // fail-closed on unparseable IPv6
  const allZero = h.every((v) => v === 0);
  if (allZero) return true; // ::
  // ::1 loopback
  if (h.slice(0, 7).every((v) => v === 0) && h[7] === 1) return true;
  // IPv4-mapped (::ffff:0:0/96) — covers both ::ffff:127.0.0.1 and WHATWG-normalized ::ffff:7f00:1
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {
    const v4 = `${h[6]! >> 8}.${h[6]! & 0xff}.${h[7]! >> 8}.${h[7]! & 0xff}`;
    return isPrivateIpv4(v4);
  }
  // Deprecated IPv4-compatible (::/96)
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
    const v4 = `${h[6]! >> 8}.${h[6]! & 0xff}.${h[7]! >> 8}.${h[7]! & 0xff}`;
    return isPrivateIpv4(v4);
  }
  // NAT64 well-known prefix (64:ff9b::/96) & local-use (64:ff9b:1::/48)
  if (h[0] === 0x0064 && h[1] === 0xff9b) {
    if (h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
      const v4 = `${h[6]! >> 8}.${h[6]! & 0xff}.${h[7]! >> 8}.${h[7]! & 0xff}`;
      return isPrivateIpv4(v4);
    }
    if (h[2] === 1) return true;
  }
  if ((h[0]! & 0xfe00) === 0xfc00) return true; // ULA fc00::/7
  if ((h[0]! & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
  if ((h[0]! & 0xffc0) === 0xfec0) return true; // deprecated site-local fec0::/10
  if ((h[0]! & 0xff00) === 0xff00) return true; // multicast ff00::/8
  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true; // discard-only 100::/64
  if (h[0] === 0x2001 && h[1] === 0x0db8) return true; // documentation 2001:db8::/32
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

interface ResolvedPublicTarget {
  readonly url: URL;
  readonly address: string;
  readonly family: 4 | 6;
}

async function resolveSafePublicUrl(rawUrl: string): Promise<ResolvedPublicTarget> {
  const parsed = assertSafePublicUrl(rawUrl);
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const ipKind = net.isIP(host);
  if (ipKind === 4 || ipKind === 6) {
    return { url: parsed, address: host, family: ipKind };
  }
  const records = await dns.promises.lookup(host, { all: true });
  if (records.length === 0) {
    throw new Error(`DNS lookup returned no addresses for ${host}`);
  }
  for (const rec of records) {
    if (rec.family === 4 && isPrivateIpv4(rec.address)) {
      throw new Error(`Blocked DNS resolution of ${host} to private/loopback IPv4 ${rec.address}`);
    }
    if (rec.family === 6 && isPrivateIpv6(rec.address)) {
      throw new Error(`Blocked DNS resolution of ${host} to private/loopback IPv6 ${rec.address}`);
    }
  }
  const first = records[0]!;
  return {
    url: parsed,
    address: first.address,
    family: first.family === 6 ? 6 : 4,
  };
}

/**
 * Resolve DNS before connecting and verify no resolved IP belongs to private/loopback/CGNAT space,
 * blocking DNS rebinding and internal host aliases.
 */
export async function assertSafePublicUrlResolved(rawUrl: string): Promise<URL> {
  return (await resolveSafePublicUrl(rawUrl)).url;
}

function pinnedHttpGet(
  target: ResolvedPublicTarget,
  timeoutMs: number,
  maxBytes: number,
): Promise<{ status: number; location: string | null; contentType: string; body: Buffer }> {
  return new Promise((resolve, reject) => {
    const isHttps = target.url.protocol === 'https:';
    const mod = isHttps ? https : http;
    const hostname = target.url.hostname.replace(/^\[|\]$/g, '');
    const pinnedLookup: http.RequestOptions['lookup'] = (_host, opts, cb) => {
      const callback = typeof opts === 'function' ? opts : cb;
      if (typeof opts === 'object' && opts !== null && (opts as { all?: boolean }).all) {
        (callback as unknown as (err: null, addrs: Array<{ address: string; family: number }>) => void)(
          null,
          [{ address: target.address, family: target.family }],
        );
      } else {
        (callback as (err: null, address: string, family: number) => void)(null, target.address, target.family);
      }
    };
    const reqOpts: https.RequestOptions = {
      protocol: target.url.protocol,
      hostname,
      port: target.url.port ? Number(target.url.port) : (isHttps ? 443 : 80),
      path: `${target.url.pathname}${target.url.search}`,
      method: 'GET',
      headers: {
        host: target.url.host,
        accept: 'text/html,application/json;q=0.9,*/*;q=0.8',
      },
      lookup: pinnedLookup,
      ...(isHttps && net.isIP(hostname) === 0 ? { servername: hostname } : {}),
    };

    let settled = false;
    const finish = (err: Error | null, res?: { status: number; location: string | null; contentType: string; body: Buffer }): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else if (res) resolve(res);
    };

    const req = mod.request(reqOpts, (res) => {
      const status = res.statusCode ?? 0;
      const rawLoc = res.headers.location;
      const location = Array.isArray(rawLoc) ? (rawLoc[0] ?? null) : (rawLoc ?? null);
      const rawCt = res.headers['content-type'];
      const contentType = Array.isArray(rawCt) ? (rawCt[0] ?? '') : (rawCt ?? '');

      if (status >= 300 && status < 400) {
        res.resume();
        finish(null, { status, location, contentType, body: Buffer.alloc(0) });
        return;
      }

      const chunks: Buffer[] = [];
      let totalBytes = 0;
      res.on('data', (chunk: Buffer | string) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        totalBytes += buf.length;
        if (totalBytes > maxBytes) {
          res.destroy();
          req.destroy();
          finish(new Error(`Response body exceeded max byte limit (${maxBytes})`));
          return;
        }
        chunks.push(buf);
      });
      res.on('end', () => {
        finish(null, { status, location, contentType, body: Buffer.concat(chunks, totalBytes) });
      });
      res.on('error', (err) => finish(err));
    });

    const timer = setTimeout(() => {
      req.destroy();
      finish(new Error(`Request timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    timer.unref();

    req.on('error', (err) => finish(err));
    req.end();
  });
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
    if (k === 'role' || k === 'type' || k === 'sender' || k === 'author' || k === 'source') {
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
      return Number.isInteger(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : full;
    }
    if (ent.startsWith('#')) {
      const code = Number.parseInt(ent.slice(1), 10);
      return Number.isInteger(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : full;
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
  if (r === 'user' || r === 'human' || r === 'human_owner' || r === 'owner' || r === 'user_input' || r === 'user_explicit' || r === 'human_input') return 'human';
  if (r === 'assistant' || r === 'model' || r === 'ai' || r === 'ai_assistant' || r === 'bot' || r === 'planner_response' || r === 'agent_response' || r === 'assistant_response') return 'assistant';
  if (r === 'tool' || r === 'tool_result' || r === 'tool_output' || r === 'tool_response' || r === 'function' || r === 'generic') return 'tool';
  if (r === 'system' || r === 'developer' || r === 'system_message' || r === 'checkpoint' || r === 'error_message' || r === 'system_event') return 'system';
  return 'unknown';
}

function unwrapUserRequestEnvelope(rawText: string): { text: string; unwrapped: boolean } {
  const matches = [...rawText.matchAll(/<USER_REQUEST>\s*([\s\S]*?)\s*<\/USER_REQUEST>/gi)];
  if (matches.length === 0) return { text: rawText, unwrapped: false };
  const inner = matches.map((m) => m[1].trim()).filter((s) => s.length > 0).join('\n');
  return inner.length > 0 ? { text: inner, unwrapped: true } : { text: rawText, unwrapped: false };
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
    const explicitRole = msg.role ?? rec.role ?? rec.sender;
    const roleFromExplicit = normalizeRole(explicitRole);
    const rawRole = (explicitRole !== undefined && roleFromExplicit !== 'unknown')
      ? explicitRole
      : (rec.type !== undefined && normalizeRole(rec.type) !== 'unknown' ? rec.type : (explicitRole ?? rec.type ?? rec.source));
    const rawContent = msg.content ?? rec.content ?? rec.text;
    const extracted = extractPartsFromContent(rawContent);
    const parts = [...extracted.parts];
    let text = extracted.text;
    let dominantType = extracted.dominantType;
    if (Array.isArray(rec.tool_calls) && rec.tool_calls.length > 0) {
      parts.push({ type: 'structured', value: { tool_calls: rec.tool_calls } });
      if (!dominantType && !text) dominantType = 'tool_call';
    }
    if (typeof rec.thinking === 'string' && rec.thinking.trim()) {
      parts.push({ type: 'structured', value: { type: 'thinking', thinking: rec.thinking } });
      if (!dominantType && !text) dominantType = 'thinking';
    }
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

    if (actorKind === 'human' && eventType === 'message' && text) {
      const unwrapped = unwrapUserRequestEnvelope(text);
      if (unwrapped.unwrapped) {
        parts.push({ type: 'structured', value: { type: 'raw_envelope', value: text } });
        text = unwrapped.text;
      }
    }

    const ts = normalizeTimestamp(rec.timestamp ?? rec.ts ?? rec.created_at ?? msg.timestamp);
    if (!firstTs && ts) firstTs = ts;
    seq += 1;
    const locator: EventLocator = { source_hash: sourceHash, pointer: `line:${i + 1}`, kind: 'jsonl_line' };
    const nativeId = typeof rec.uuid === 'string'
      ? rec.uuid
      : (typeof rec.id === 'string'
        ? rec.id
        : (typeof msg.id === 'string'
          ? msg.id
          : (typeof rec.step_index === 'number' ? `step_${rec.step_index}` : undefined)));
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
  const boundedSql = `SELECT * FROM (${safeSql}) LIMIT ${maxRows}`;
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

const HTML_VOID_TAGS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr',
]);

const HTML_INLINE_PROSE_TAGS = new Set([
  'a', 'abbr', 'b', 'blockquote', 'br', 'cite', 'code', 'del', 'em', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
  'hr', 'i', 'img', 'ins', 'kbd', 'li', 'mark', 'ol', 'p', 'path', 'pre', 'q', 's', 'small', 'span',
  'strong', 'sub', 'sup', 'svg', 'table', 'tbody', 'td', 'th', 'thead', 'tr', 'u', 'ul',
]);

/**
 * Compute a structural DOM skeleton hash for an HTML document by stripping text content,
 * scripts/styles, inline prose/markdown tags, and turn multiplicity while preserving unique
 * structural container & role/class signatures.
 * Two exports from the same chat platform (even with different turn counts or inline markdown)
 * share one recipe cache entry.
 */
export function computeHtmlDomSkeletonHash(html: string): string {
  const cleaned = html
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi, '');
  const signatures = new Set<string>();
  const tagRe = /<([a-z][a-z0-9-]*)(?=[\s/>])([^>]*)>/gi;
  let m: RegExpExecArray | null;
  while ((m = tagRe.exec(cleaned)) !== null && signatures.size < 200) {
    const tag = m[1].toLowerCase();
    const attrs = m[2] ?? '';
    const roleAttr = attrs.match(/\b(data-(?:message-author-)?role)\s*=\s*["']([^"']+)["']/i);
    if (HTML_INLINE_PROSE_TAGS.has(tag) && !roleAttr) continue;
    const markers: string[] = [];
    if (roleAttr) markers.push(`${roleAttr[1].toLowerCase()}=${roleAttr[2].toLowerCase()}`);
    const classAttr = attrs.match(/\bclass\s*=\s*["']([^"']+)["']/i);
    if (classAttr) {
      const classes = classAttr[1]
        .trim()
        .split(/\s+/)
        .filter((c) => c.length > 0 && !/^\d+$/.test(c))
        .slice(0, 4)
        .sort();
      if (classes.length > 0) markers.push(`class=${classes.join('.')}`);
    }
    signatures.add(markers.length > 0 ? `<${tag} ${markers.join(' ')}>` : `<${tag}>`);
  }
  return sha256Hex([...signatures].sort().join('|')).slice(0, 16);
}

/**
 * Find matching closing tag index for an opening `<tag ...>` starting at `afterOpenIdx`,
 * counting nested same-name tags so `<div data-role="user"><div>...</div></div>` is never truncated.
 */
function findMatchingClosingTag(html: string, tagName: string, afterOpenIdx: number): { innerEnd: number; closeEnd: number } | null {
  const scanRe = new RegExp(`<(\\/?)${tagName}(?=[\\s/>])([^>]*)>`, 'gi');
  scanRe.lastIndex = afterOpenIdx;
  let depth = 1;
  let m: RegExpExecArray | null;
  while ((m = scanRe.exec(html)) !== null) {
    const isClose = m[1] === '/';
    const attrs = m[2] ?? '';
    const isSelfClosing = !isClose && (attrs.trimEnd().endsWith('/') || HTML_VOID_TAGS.has(tagName));
    if (isSelfClosing) continue;
    if (isClose) {
      depth -= 1;
      if (depth === 0) {
        return { innerEnd: m.index, closeEnd: scanRe.lastIndex };
      }
    } else {
      depth += 1;
    }
  }
  return null;
}

/**
 * Extract events from rendered HTML using declarative attribute/class markers
 * (`data-role="user|assistant"`, `<user-query>` / `<model-response>`, etc.) with full
 * HTML entity decoding, depth-counted nested tag matching, and leaf-text pool capture.
 */
export function extractFromHtml(
  html: string,
  options: { readonly source?: string; readonly sessionId?: string; readonly completeness?: 'complete' | 'incomplete' } = {},
): { stream: CanonicalEventStream; leafPool: string[] } {
  const sourceHash = sha256Hex(html);
  const sessionId = options.sessionId ?? `html_${sourceHash.slice(0, 16)}`;
  const leafPool = extractHtmlLeafTextPool(html);
  const events: CanonicalEvent[] = [];

  const openTagRe = /<([a-z][a-z0-9-]*)(?=[\s/>])([^>]*)>/gi;
  let match: RegExpExecArray | null;
  let seq = 0;
  let idx = 0;
  let sawRedactedTurn = false;
  while ((match = openTagRe.exec(html)) !== null) {
    const tag = match[1].toLowerCase();
    const attrs = match[2] ?? '';
    if (attrs.trimEnd().endsWith('/') || HTML_VOID_TAGS.has(tag)) continue;

    let actorKind: EventActorKind | null = null;
    if (tag === 'user-query') actorKind = 'human';
    else if (tag === 'model-response') actorKind = 'assistant';
    else {
      const roleAttr = attrs.match(/\bdata-(?:message-author-)?role\s*=\s*["']([^"']+)["']/i);
      if (roleAttr) actorKind = normalizeRole(roleAttr[1]);
    }
    if (!actorKind && tag === 'response-container') {
      const rcSpan = findMatchingClosingTag(html, tag, openTagRe.lastIndex);
      if (rcSpan) {
        const rcText = decodeHtmlEntities(html.slice(openTagRe.lastIndex, rcSpan.innerEnd).replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
        if (!rcText) sawRedactedTurn = true;
      }
      continue;
    }
    if (!actorKind) continue;

    const span = findMatchingClosingTag(html, tag, openTagRe.lastIndex);
    if (!span) continue;
    const inner = html.slice(openTagRe.lastIndex, span.innerEnd);
    openTagRe.lastIndex = span.closeEnd;

    idx += 1;
    const text = decodeHtmlEntities(inner.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
    if (!text) {
      if (actorKind === 'assistant') sawRedactedTurn = true;
      continue;
    }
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

  // Hydration fallback (e.g. share pages storing conversation JSON inside <script> tags while
  // visible DOM fails to render in headless fetch).
  if (events.length === 0) {
    const scriptRe = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
    let sm: RegExpExecArray | null;
    while ((sm = scriptRe.exec(html)) !== null) {
      const body = sm[1].trim();
      if (!body || body.length > 5_000_000) continue;
      const candidates = [body];
      const eqIdx = body.indexOf('=');
      if (!body.startsWith('{') && !body.startsWith('[') && eqIdx > 0 && eqIdx < 80) {
        const rhs = body.slice(eqIdx + 1).trim().replace(/;\s*$/, '');
        if (rhs.startsWith('{') || rhs.startsWith('[')) candidates.push(rhs);
      }
      for (const cand of candidates) {
        if (!cand.startsWith('{') && !cand.startsWith('[')) continue;
        let parsed: unknown;
        try { parsed = JSON.parse(cand); } catch { continue; }
        const root = (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && (parsed as Record<string, unknown>).props && typeof (parsed as Record<string, unknown>).props === 'object')
          ? ((parsed as Record<string, unknown>).props as Record<string, unknown>).pageProps ?? parsed
          : parsed;
        const extracted = extractFromMessagesJson(root, html, { source: options.source ?? 'html-hydration', sessionId });
        const nonEmpty = extracted.streams.find((s) => s.events.length > 0);
        if (nonEmpty) {
          return {
            stream: {
              ...nonEmpty,
              completeness: options.completeness ?? (sawRedactedTurn ? 'incomplete' : 'complete'),
            },
            leafPool: extracted.leafPool,
          };
        }
      }
    }
  }

  return {
    stream: {
      schema: EVENT_IR_SCHEMA,
      source: options.source ?? 'html',
      session_id: sessionId,
      completeness: options.completeness ?? (sawRedactedTurn ? 'incomplete' : 'complete'),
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
      // Fallback: monotonic ordered token scan for multi-part concatenated text
      // (preserves document order so reordered/cherry-picked tokens across unrelated turns fail)
      const tokens = normText.split(' ').filter((t) => t.length > 0);
      let cursor = 0;
      let orderedHits = 0;
      for (const token of tokens) {
        const pos = joinedPool.indexOf(token, cursor);
        if (pos !== -1) {
          orderedHits += 1;
          cursor = pos + token.length;
        }
      }
      const ratio = tokens.length > 0 ? orderedHits / tokens.length : 0;
      if (ratio >= 0.95) {
        locatorVerified += 1;
        matchedChars += Math.round(normText.length * ratio);
      } else {
        reasons.push(`event ${ev.event_id} (${ev.locator.pointer}) failed ordered decoded leaf-pool check (ratio=${ratio.toFixed(2)})`);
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
  if (
    stream.events.length > 0
    && humanCount === 0
    && assistantCount === 0
    && stream.source !== 'plain-text'
    && !options.allowSingleSided
  ) {
    reasons.push(`canary tripped: all-unknown actor collapse (human=0, assistant=0 across ${stream.events.length} events)`);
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
  const tmp = `${p}.tmp-${process.pid}-${Math.random().toString(16).slice(2)}`;
  // birth-cert: replication=local-volatile-cache; closure=bounded-by-distinct-format-fingerprints; ignition=operator-confirmed-ingest-recipe
  try {
    fs.writeFileSync(tmp, JSON.stringify(cache, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, p);
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* best-effort cleanup */ }
    throw err;
  }
}

export function invalidateRecipe(homeDir: string, fingerprint: string): boolean {
  const cache = loadRecipeCache(homeDir);
  if (!Object.hasOwn(cache, fingerprint)) return false;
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
  readonly recipe_kind?: CachedRecipeEntry['recipe_kind'];
  readonly shape_hash?: string;
}

function isSqliteFile(filePath: string, ext: string): boolean {
  if (['.sqlite', '.sqlite3', '.db', '.vscdb'].includes(ext)) return true;
  let fd: number | undefined;
  try {
    fd = fs.openSync(filePath, 'r');
    const buf = Buffer.alloc(16);
    const n = fs.readSync(fd, buf, 0, 16, 0);
    return n === 16 && buf.toString('utf8', 0, 16) === 'SQLite format 3\0';
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
  }
}

function quoteSqlIdent(ident: string): string {
  return `"${ident.replace(/"/g, '""')}"`;
}

function normalizeCursorChatJson(parsed: unknown): unknown {
  if (!parsed || typeof parsed !== 'object') return parsed;
  if (Array.isArray(parsed)) return parsed;
  const obj = parsed as Record<string, unknown>;
  const mapBubble = (b: unknown): Record<string, unknown> | null => {
    if (!b || typeof b !== 'object') return null;
    const rec = b as Record<string, unknown>;
    const text = typeof rec.text === 'string' && rec.text.trim()
      ? rec.text
      : (typeof rec.rawText === 'string' && rec.rawText.trim()
        ? rec.rawText
        : (typeof rec.richText === 'string' ? rec.richText : ''));
    if (!text.trim()) return null;
    const role = typeof rec.role === 'string'
      ? rec.role
      : (rec.type === 1 || rec.type === 'user' ? 'user' : rec.type === 2 || rec.type === 'ai' || rec.type === 'assistant' ? 'assistant' : rec.type);
    return {
      ...(typeof rec.bubbleId === 'string' ? { id: rec.bubbleId } : typeof rec.id === 'string' ? { id: rec.id } : {}),
      role,
      content: text,
      ...(rec.createdAt ?? rec.timestamp ?? rec.ts ? { ts: rec.createdAt ?? rec.timestamp ?? rec.ts } : {}),
    };
  };
  if (Array.isArray(obj.conversation)) {
    return { ...obj, messages: obj.conversation.map(mapBubble).filter(Boolean) };
  }
  if (Array.isArray(obj.bubbles)) {
    return { ...obj, messages: obj.bubbles.map(mapBubble).filter(Boolean) };
  }
  if (Array.isArray(obj.tabs)) {
    const firstMsgs: unknown[] = [];
    for (const t of obj.tabs) {
      if (t && typeof t === 'object' && Array.isArray((t as Record<string, unknown>).bubbles)) {
        for (const b of (t as { bubbles: unknown[] }).bubbles) {
          const m = mapBubble(b);
          if (m) firstMsgs.push(m);
        }
      }
    }
    if (firstMsgs.length > 0) return { ...obj, messages: firstMsgs };
  }
  return obj;
}

/**
 * Ingest a SQLite database (relational chat tables or VS Code / Cursor `ItemTable` / `cursorDiskKV`)
 * via read-only `node:sqlite`.
 */
export function ingestSqliteDatabase(
  dbPath: string,
  options: { readonly allowSingleSided?: boolean; readonly sqlite?: Omit<SqliteExtractOptions, 'sessionId' | 'source'> } = {},
): IngestFileResult {
  const sessionId = path.basename(dbPath, path.extname(dbPath));
  if (options.sqlite) {
    const r = extractFromSqlite(dbPath, {
      ...options.sqlite,
      source: 'sqlite-db',
      sessionId,
    });
    const report = validateExtractedStream(r.stream, r.leafPool, options);
    const shapeHash = sha256Hex(options.sqlite.query).slice(0, 16);
    return {
      file_path: dbPath,
      streams: [r.stream],
      reports: [report],
      fingerprint: computeCompositeFingerprint('sqlite', shapeHash),
      recipe_kind: 'sqlite_select',
      shape_hash: shapeHash,
    };
  }

  const sqlite = require('node:sqlite') as {
    DatabaseSync: new (p: string, opts?: { readOnly?: boolean }) => {
      prepare(sql: string): { all(...params: unknown[]): Array<Record<string, unknown>> };
      close(): void;
    };
  };
  const db = new sqlite.DatabaseSync(dbPath, { readOnly: true });
  const schemaPairs: string[] = [];
  const tableNames: string[] = [];
  let matchRelational: { table: string; roleCol: string; textCol: string; idCol?: string; tsCol?: string } | null = null;
  const kvTables: string[] = [];

  try {
    const tblRows = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC").all();
    for (const row of tblRows) {
      const tbl = String(row.name ?? '');
      if (!tbl) continue;
      tableNames.push(tbl);
      const colRows = db.prepare('SELECT name FROM pragma_table_info(?)').all(tbl);
      const cols = colRows.map((c) => String(c.name ?? ''));
      schemaPairs.push(`${tbl}(${cols.join(',')})`);
      const lowerMap = new Map(cols.map((c) => [c.toLowerCase(), c]));
      if (lowerMap.has('key') && lowerMap.has('value') && cols.length <= 4) {
        kvTables.push(tbl);
      }
      if (!matchRelational && !(lowerMap.has('key') && lowerMap.has('value') && cols.length === 2)) {
        const roleCol = ['role', 'sender', 'author', 'actor', 'source', 'speaker'].map((k) => lowerMap.get(k)).find(Boolean);
        const textCol = ['content', 'text', 'message', 'body'].map((k) => lowerMap.get(k)).find(Boolean);
        if (roleCol && textCol) {
          const idCol = ['id', 'uuid', 'message_id', 'event_id'].map((k) => lowerMap.get(k)).find(Boolean);
          const tsCol = ['ts', 'created_at', 'timestamp'].map((k) => lowerMap.get(k)).find(Boolean);
          matchRelational = { table: tbl, roleCol, textCol, idCol, tsCol };
        }
      }
    }

    const schemaShapeHash = sha256Hex(schemaPairs.join('|')).slice(0, 16);

    if (matchRelational) {
      db.close();
      const query = `SELECT * FROM ${quoteSqlIdent(matchRelational.table)} ORDER BY rowid ASC`;
      const r = extractFromSqlite(dbPath, {
        query,
        roleColumn: matchRelational.roleCol,
        textColumn: matchRelational.textCol,
        idColumn: matchRelational.idCol,
        tsColumn: matchRelational.tsCol,
        source: `sqlite:${matchRelational.table}`,
        sessionId,
      });
      const report = validateExtractedStream(r.stream, r.leafPool, options);
      return {
        file_path: dbPath,
        streams: [r.stream],
        reports: [report],
        fingerprint: computeCompositeFingerprint('sqlite', schemaShapeHash),
        recipe_kind: 'sqlite_select',
        shape_hash: schemaShapeHash,
      };
    }

    // VS Code / Cursor KV stores (`ItemTable` / `cursorDiskKV`)
    const streams: CanonicalEventStream[] = [];
    const reports: ValidationReport[] = [];
    for (const kvTbl of kvTables) {
      const sql = `SELECT key, value FROM ${quoteSqlIdent(kvTbl)} WHERE key LIKE '%chat%' OR key LIKE '%composer%' OR key LIKE '%aichat%' OR key LIKE 'bubbleId:%' OR key LIKE '%conversation%' ORDER BY rowid ASC LIMIT 5000`;
      const rows = db.prepare(sql).all();
      const bubbleGroups = new Map<string, unknown[]>();
      for (const row of rows) {
        const keyStr = String(row.key ?? '');
        const rawVal = typeof row.value === 'string'
          ? row.value
          : (row.value instanceof Uint8Array ? Buffer.from(row.value).toString('utf8') : '');
        if (!rawVal || !rawVal.trim().startsWith('{') && !rawVal.trim().startsWith('[')) continue;
        let parsed: unknown;
        try { parsed = JSON.parse(rawVal); } catch { continue; }
        if (keyStr.startsWith('bubbleId:')) {
          const parts = keyStr.split(':');
          const composerId = parts[1] || 'cursor';
          const list = bubbleGroups.get(composerId) ?? [];
          list.push(parsed);
          bubbleGroups.set(composerId, list);
          continue;
        }
        const normalized = normalizeCursorChatJson(parsed);
        const extracted = extractFromMessagesJson(normalized, rawVal, { source: `sqlite:${kvTbl}`, sessionId: `${sessionId}:${keyStr.slice(0, 32)}` });
        for (const st of extracted.streams) {
          if (st.events.length === 0) continue;
          streams.push(st);
          reports.push(validateExtractedStream(st, extracted.leafPool, options));
        }
      }
      for (const [composerId, bubbles] of bubbleGroups.entries()) {
        const synthetic = normalizeCursorChatJson({ id: composerId, bubbles });
        const rawJson = JSON.stringify(synthetic);
        const extracted = extractFromMessagesJson(synthetic, rawJson, { source: `sqlite:${kvTbl}`, sessionId: composerId });
        for (const st of extracted.streams) {
          if (st.events.length === 0) continue;
          streams.push(st);
          reports.push(validateExtractedStream(st, extracted.leafPool, options));
        }
      }
    }
    db.close();

    if (streams.length > 0) {
      return {
        file_path: dbPath,
        streams,
        reports,
        fingerprint: computeCompositeFingerprint('sqlite-kv', schemaShapeHash),
        recipe_kind: 'sqlite_select',
        shape_hash: schemaShapeHash,
      };
    }

    const emptyStream: CanonicalEventStream = {
      schema: EVENT_IR_SCHEMA,
      source: 'sqlite-db',
      session_id: sessionId,
      completeness: 'incomplete',
      events: [],
    };
    const tableDesc = tableNames.length > 0 ? tableNames.slice(0, 20).join(', ') : '(none)';
    return {
      file_path: dbPath,
      streams: [emptyStream],
      reports: [{
        passed: false,
        leaf_coverage: 0,
        locator_verified: 0,
        total_events: 0,
        human_count: 0,
        assistant_count: 0,
        single_sided: false,
        reasons: [`No compatible chat table or KV rows found in SQLite database (tables: ${tableDesc}); pass --sql <SELECT ...> --role-col <col> --text-col <col>`],
      }],
      fingerprint: computeCompositeFingerprint('sqlite', schemaShapeHash),
      recipe_kind: 'sqlite_select',
      shape_hash: schemaShapeHash,
    };
  } catch (err) {
    try { db.close(); } catch {}
    throw err;
  }
}

/**
 * Fetch and ingest a public http(s) URL with DNS-rebinding & manual-redirect SSRF checks,
 * bounded body size, and timeout protection.
 */
export async function ingestPublicUrl(
  rawUrl: string,
  options: { readonly allowSingleSided?: boolean; readonly maxBytes?: number; readonly timeoutMs?: number } = {},
): Promise<IngestFileResult> {
  const maxBytes = options.maxBytes ?? 10 * 1024 * 1024;
  const timeoutMs = options.timeoutMs ?? 15000;
  let currentUrl = rawUrl;
  let finalResp: { status: number; location: string | null; contentType: string; body: Buffer } | null = null;
  for (let hop = 0; hop <= 3; hop += 1) {
    const target = await resolveSafePublicUrl(currentUrl);
    const resp = await pinnedHttpGet(target, timeoutMs, maxBytes);
    if (resp.status >= 300 && resp.status < 400) {
      if (!resp.location) throw new Error(`HTTP ${resp.status} redirect without Location header`);
      currentUrl = new URL(resp.location, target.url.href).href;
      if (hop === 3) throw new Error('Too many HTTP redirects (> 3)');
      continue;
    }
    finalResp = resp;
    break;
  }
  if (!finalResp) throw new Error('Failed to fetch URL');
  if (finalResp.status < 200 || finalResp.status >= 300) {
    throw new Error(`HTTP ${finalResp.status} fetching ${currentUrl}`);
  }

  const raw = finalResp.body.toString('utf8');
  const contentType = finalResp.contentType.toLowerCase();
  const trimmed = raw.trimStart();
  const sessionSeed = sha256Hex(currentUrl).slice(0, 12);

  if (contentType.includes('application/json') || trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const parsed = JSON.parse(raw) as unknown;
    const r = extractFromMessagesJson(parsed, raw, { source: 'public-url', sessionId: `url_${sessionSeed}` });
    const reports = r.streams.map((st) => validateExtractedStream(st, r.leafPool, options));
    return {
      file_path: currentUrl,
      streams: r.streams,
      reports,
      fingerprint: computeCompositeFingerprint('url-json', r.sketch.shape_hash),
      recipe_kind: 'messages_json',
      shape_hash: r.sketch.shape_hash,
    };
  }

  const r = extractFromHtml(raw, { source: 'public-url', sessionId: `url_${sessionSeed}` });
  const finalStream: CanonicalEventStream = r.stream.events.length === 0 && r.stream.completeness !== 'incomplete'
    ? { ...r.stream, completeness: 'incomplete' }
    : r.stream;
  const report = validateExtractedStream(finalStream, r.leafPool, options);
  const domHash = computeHtmlDomSkeletonHash(raw);
  return {
    file_path: currentUrl,
    streams: [finalStream],
    reports: [report],
    fingerprint: computeCompositeFingerprint('url-html', domHash),
    recipe_kind: 'html',
    shape_hash: domHash,
  };
}

export function ingestLocalFile(
  filePath: string,
  options: { readonly allowSingleSided?: boolean; readonly sqlite?: Omit<SqliteExtractOptions, 'sessionId' | 'source'> } = {},
): IngestFileResult {
  const ext = path.extname(filePath).toLowerCase();
  if (isSqliteFile(filePath, ext)) {
    return ingestSqliteDatabase(filePath, options);
  }
  const raw = fs.readFileSync(filePath, 'utf8');
  if (ext === '.jsonl' || ext === '.ndjson') {
    const r = extractFromJsonl(raw, { source: 'jsonl-file', sessionId: path.basename(filePath, ext) });
    const report = validateExtractedStream(r.stream, r.leafPool, options);
    return {
      file_path: filePath,
      streams: [r.stream],
      reports: [report],
      fingerprint: computeCompositeFingerprint('jsonl', r.sketch.shape_hash),
      recipe_kind: 'jsonl',
      shape_hash: r.sketch.shape_hash,
    };
  }
  if (ext === '.json') {
    const parsed = JSON.parse(raw) as unknown;
    const r = extractFromMessagesJson(parsed, raw, { source: 'json-file', sessionId: path.basename(filePath, ext) });
    const reports = r.streams.map((st) => validateExtractedStream(st, r.leafPool, options));
    const hasMapping = Boolean(
      (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && 'mapping' in (parsed as Record<string, unknown>))
      || (Array.isArray(parsed) && parsed[0] && typeof parsed[0] === 'object' && 'mapping' in (parsed[0] as Record<string, unknown>)),
    );
    return {
      file_path: filePath,
      streams: r.streams,
      reports,
      fingerprint: computeCompositeFingerprint('json', r.sketch.shape_hash),
      recipe_kind: hasMapping ? 'chatgpt_mapping' : 'messages_json',
      shape_hash: r.sketch.shape_hash,
    };
  }
  if (ext === '.html' || ext === '.htm') {
    const r = extractFromHtml(raw, { source: 'html-file', sessionId: path.basename(filePath, ext) });
    const report = validateExtractedStream(r.stream, r.leafPool, options);
    const domHash = computeHtmlDomSkeletonHash(raw);
    return {
      file_path: filePath,
      streams: [r.stream],
      reports: [report],
      fingerprint: computeCompositeFingerprint('html', domHash),
      recipe_kind: 'html',
      shape_hash: domHash,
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
