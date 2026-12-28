/**
 * stream-store — stream-memory v0.3 S1: durable verbatim stream substrate.
 *
 * Signed design (docs/specs/stream-memory-v03.md + xiaoc slice rulings):
 *  - verbatim is the storage truth; digest indexes are projections, distilled
 *    memories are upstream projections. One store, many projections.
 *  - per-entry content keys (MemoryKeyStore discipline): TTL expiry is key
 *    destruction, not file deletion — crypto-shredding, the bank's founding
 *    doctrine. Undestroyed keys mean the entry is alive regardless of policy.
 *  - logical segmentation by beacon session; physical rotation (when a segment
 *    file grows past threshold) is storage economics with NO semantics — the
 *    continuation carries no meaning of its own (presence-rotation precedent,
 *    benign borrowing).
 *  - consumption is PER-ENTRY, never per-session (xiaoc ruling): TTL clocks
 *    start per entry at its own distillation completion. Undistilled entries
 *    are immortal — wrap-2 doctrine: destruction authority binds semantic
 *    consumption, never time.
 *  - entries carry verbatim:false honestly when a legacy host sends digests
 *    only — degraded is allowed, silently degraded is not.
 *
 * Physical shape:
 *  <home>/stream/seg-<beacon>.jsonl           append-only, one line per entry
 *  <home>/stream-keys/<entry_id>.key          per-entry content key (0600)
 *  <home>/stream/index.json                   small mutable index: entry_id ->
 *    {beacon, consumed_at|null} — rebuilt from segments by scan when missing.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { encryptMemoryContent, decryptMemoryContent } from './keys.js';
import { mintStreamForgetEvidence, scanStreamForgetEvidence, enforceStreamForgetEvidence } from './stream-forget.js';
import { loadOrCreateDeviceIdentity } from '../profile/local-offline/crypto-keys.js';

const KEY_LEN = 32;
const STREAM_DIR = 'stream';
const STREAM_KEYS_DIR = 'stream-keys';
/** physical rotation threshold — storage economics only, zero semantics */
export const STREAM_SEGMENT_ROTATE_BYTES = 4 * 1024 * 1024;

export interface StreamEntryInput {
  beacon: string;
  turn_seq: number;
  user_msg: string;
  ai_reply?: string;
  event_hint?: 'task_state_change' | 'decision' | 'bugfix_green' | 'none';
  /** false when a legacy/digest-only host sent compressed input — honest degrade marker */
  verbatim: boolean;
  /** true when the turn is a post-hoc reconstruction carried in memory_turn's backfill param —
   *  written AFTER the fact from the model's working memory, not contemporaneously. Weaker
   *  evidence grade by construction: distillation treats it as honest reconstruction, never
   *  as if it had been witnessed live. */
  backfilled?: boolean;
  /** multi-subject attribution (B8): credential-grade speaker identity — for edge channels
   *  the channel label resolved through speakers.json (operator-curated label→person map);
   *  absent means unattributed, NEVER guessed. The person behind a credential is
   *  unverifiable — credential-as-speaker is the honest proxy, written into the metadata
   *  so distillation can attribute facts to subjects instead of fusing one "user". */
  speaker?: string;
}

export interface StreamEntry {
  entry_id: string;
  beacon: string;
  turn_seq: number;
  received_at: string;
  verbatim: boolean;
  event_hint?: string;
  backfilled?: boolean;
  speaker?: string;
  consumed_at: string | null;
  nonce_b64: string;
  ciphertext_b64: string;
  aad_sha256: string;
}

function assertSafeComponent(value: string, field: string): void {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error(`${field} ${JSON.stringify(value)} is not a safe stream path component`);
  }
}

function atomicAppendLine(file: string, line: string): void {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.appendFileSync(file, line + '\n', { mode: 0o600 });
}

function writeFileAtomic(file: string, data: string): void {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  try {
    fs.writeFileSync(tmp, data, { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* ignore cleanup failure */ }
    throw err;
  }
}

export class StreamKeyMissingError extends Error {
  constructor(entryId: string) {
    super(`stream key for ${entryId} is missing — entry is shredded (TTL expired) or the key tree is damaged`);
    this.name = 'StreamKeyMissingError';
  }
}

const INDEX_FILE = 'stream-index.jsonl';

/**
 * digest index (stream-memory v0.3 §6 xiaoc rigid obligation): the projection scan
 * is the check-in HOT PATH — scanAll over ciphertext segments grows unbounded with
 * bank age (ever-growing family, CPU dimension). The index is a REBUILDABLE
 * projection: append-only metadata lines (~200B/entry vs kilobytes of ciphertext),
 * each carrying the segment's byte size after the write (seg_bytes). Freshness
 * validation is one stat per segment — a size mismatch means crash mid-append or
 * external touch, and the index is rebuilt from segments (truth) on the cold path.
 *
 * Line shapes:
 *  { kind:'entry', entry_id, beacon, turn_seq, received_at, verbatim, event_hint?, seg_bytes }
 *  { kind:'consumed', entry_id, beacon, consumed_at, seg_bytes }
 */
export interface StreamIndexEntry {
  entry_id: string;
  beacon: string;
  turn_seq: number;
  received_at: string;
  verbatim: boolean;
  event_hint?: string;
  backfilled?: boolean;
  speaker?: string;
  consumed_at: string | null;
}

interface ScanIndexParse {
  mtimeMs: number;
  size: number;
  entries: Map<string, StreamIndexEntry>;
  lastSize: Map<string, number>;
}
const scanIndexParseCache = new Map<string, ScanIndexParse>();

/** round-6 write-hot-path cache: segment turn_seq sets keyed by file+size —
 *  a same-size segment is byte-identical in content-set terms for idempotency
 *  purposes (appends are the only mutation and they always change size), so
 *  one stat replaces the O(N) read+parse per append. Own appends update the
 *  cache inline keeping it warm; foreign appends invalidate via size drift. */
const segmentTurnCache = new Map<string, { size: number; turnSeqs: Set<number> }>();

export class StreamStore {
  constructor(private readonly homeDir: string) {}

  private indexPath(): string {
    return path.join(this.homeDir, STREAM_DIR, INDEX_FILE);
  }

  private appendIndexLine(line: Record<string, unknown>): void {
    atomicAppendLine(this.indexPath(), JSON.stringify(line));
    scanIndexParseCache.delete(this.indexPath());
  }

  /**
   * fast metadata scan — the check-in hot path. Returns null when the index is
   * missing/stale/corrupt so callers fall back to segment truth and rebuild.
   * Validation: every segment file's byte size must equal the last seg_bytes
   * recorded for its beacon; anything else means the index lies about NOW.
   */
  scanIndex(): StreamIndexEntry[] | null {
    const ip = this.indexPath();
    if (!fs.existsSync(ip)) return null;
    // round-4-pre self-attack repair: the naive shape re-read+re-parsed the whole
    // index on EVERY scan — and scanMetadata rides the check-in hot path, so cost
    // per check-in grew with total stream history (the eternal-growth family in
    // the IO dimension). The parse is a pure function of the index file: cache it
    // keyed by mtime. Freshness validation against segment sizes is NOT cached —
    // it is O(beacon-count) stats, which is the correct floor for correctness:
    // segments change without the index changing (append before index line lands).
    let mtimeMs = 0;
    let indexSize = 0;
    try {
      const st = fs.statSync(ip);
      mtimeMs = st.mtimeMs;
      indexSize = st.size;
    } catch { return null; }
    let parsed = scanIndexParseCache.get(ip);
    if (!parsed || parsed.mtimeMs !== mtimeMs || parsed.size !== indexSize) {
      let lines: string[];
      try {
        lines = fs.readFileSync(ip, 'utf8').split('\n').filter((l) => l.trim().length > 0);
      } catch { return null; }
      const entries = new Map<string, StreamIndexEntry>();
      const lastSize = new Map<string, number>();
      try {
        for (const l of lines) {
          const rec = JSON.parse(l) as Record<string, unknown>;
          if (rec.kind === 'entry') {
            entries.set(String(rec.entry_id), {
              entry_id: String(rec.entry_id),
              beacon: String(rec.beacon),
              turn_seq: Number(rec.turn_seq),
              received_at: String(rec.received_at),
              verbatim: Boolean(rec.verbatim),
              ...(typeof rec.event_hint === 'string' ? { event_hint: rec.event_hint } : {}),
              ...(rec.backfilled ? { backfilled: true } : {}),
              ...(typeof rec.speaker === 'string' ? { speaker: rec.speaker } : {}),
              consumed_at: null,
            });
            lastSize.set(String(rec.beacon), Number(rec.seg_bytes));
          } else if (rec.kind === 'consumed') {
            const e = entries.get(String(rec.entry_id));
            if (e) e.consumed_at = String(rec.consumed_at);
            lastSize.set(String(rec.beacon), Number(rec.seg_bytes));
          } else if (rec.kind === 'tail') {
            // compaction-era per-beacon anchor — carries only the size validation role
            lastSize.set(String(rec.beacon), Number(rec.seg_bytes));
          }
        }
      } catch { return null; }
      parsed = { mtimeMs, size: indexSize, entries, lastSize };
      scanIndexParseCache.set(ip, parsed);
    }
    const { entries, lastSize } = parsed;
    // freshness: segment sizes must match the index's view exactly
    for (const beacon of this.listBeacons()) {
      const segFile = this.segmentPath(beacon);
      let size = 0;
      try { size = fs.statSync(segFile).size; } catch { return null; }
      if (lastSize.get(beacon) !== size) return null;
    }
    // a beacon present in the index but whose segment was deleted externally: stale too
    for (const beacon of lastSize.keys()) {
      if (!fs.existsSync(this.segmentPath(beacon))) return null;
    }
    return [...entries.values()];
  }

  /** cold path: rebuild the index projection from segment truth. Idempotent, atomic.
   *  round-3 compaction closure (xiaoc attack accepted): shredded entries — keys
   *  destroyed, content permanently dead — are EXCLUDED from the rebuilt index.
   *  The index's row count thereby caps at the live set plus per-beacon tail
   *  anchors instead of growing monotonically with total history: the cost
   *  closure closes instead of merely moving. The ciphertext audit trail is
   *  untouched in the segments — the index is a cost projection, never the
   *  historical record. */
  rebuildIndex(): void {
    const out: string[] = [];
    for (const beacon of this.listBeacons()) {
      const segFile = this.segmentPath(beacon);
      const raw = fs.readFileSync(segFile, 'utf8');
      const segBytes = Buffer.byteLength(raw, 'utf8');
      const all: StreamEntry[] = [];
      for (const l of raw.split('\n')) {
        if (!l.trim()) continue;
        try {
          all.push(JSON.parse(l) as StreamEntry);
        } catch {
          console.error(`stream-store: skipped malformed JSON line in segment '${beacon}' during rebuildIndex`);
        }
      }
      const entries = all.filter((e) => this.hasKey(e.entry_id));
      entries.forEach((e, i) => {
        out.push(JSON.stringify({
          kind: 'entry', entry_id: e.entry_id, beacon, turn_seq: e.turn_seq,
          received_at: e.received_at, verbatim: e.verbatim,
          ...(e.event_hint ? { event_hint: e.event_hint } : {}),
          ...(e.backfilled ? { backfilled: true } : {}),
          ...(e.speaker ? { speaker: e.speaker } : {}),
          // only the final entry carries the authoritative size; intermediate sizes are
          // unknown post-hoc — validation uses the LAST record per beacon, so intermediate
          // lines carry 0 harmlessly
          seg_bytes: 0,
        }));
        if (e.consumed_at !== null) {
          out.push(JSON.stringify({ kind: 'consumed', entry_id: e.entry_id, beacon, consumed_at: e.consumed_at, seg_bytes: 0 }));
        }
        void i;
      });
      // per-beacon tail anchor: validation reads the LAST size record per beacon.
      // Without it, a beacon whose every entry was shredded would vanish from the
      // index while its segment still exists — lastSize would miss it and the
      // freshness check would null-loop forever (cold rebuild → same result →
      // null again). The tail is the tombstone set xiaoc's prescription required.
      out.push(JSON.stringify({ kind: 'tail', beacon, seg_bytes: segBytes }));
    }
    writeFileAtomic(this.indexPath(), out.join('\n') + (out.length > 0 ? '\n' : ''));
    scanIndexParseCache.delete(this.indexPath());
  }

  /** round-3: compaction IS a scheduled rebuild — same mechanism, planned timing. */
  compactIndex(): void {
    this.rebuildIndex();
  }

  /**
   * metadata scan with automatic fallback: index fast path, segment truth cold path.
   * This is THE scan entry point for projections and sweeps.
   */
  scanMetadata(): StreamIndexEntry[] {
    const fast = this.scanIndex();
    if (fast !== null) return fast;
    // cold: derive from truth, rebuild the projection for next time
    const entries = this.scanAll().map((e) => ({
      entry_id: e.entry_id, beacon: e.beacon, turn_seq: e.turn_seq,
      received_at: e.received_at, verbatim: e.verbatim,
      ...(e.event_hint ? { event_hint: e.event_hint } : {}),
      ...(e.backfilled ? { backfilled: true } : {}),
      ...(e.speaker ? { speaker: e.speaker } : {}),
      consumed_at: e.consumed_at,
    }));
    try { this.rebuildIndex(); } catch { /* projection rebuild failure degrades to slow scans, never fatal */ }
    return entries;
  }

  private keyPath(entryId: string): string {
    assertSafeComponent(entryId, 'entry_id');
    return path.join(this.homeDir, STREAM_KEYS_DIR, `${entryId}.key`);
  }

  private segmentPath(beacon: string): string {
    assertSafeComponent(beacon, 'beacon');
    return path.join(this.homeDir, STREAM_DIR, `seg-${beacon}.jsonl`);
  }

  private createKey(entryId: string): Buffer {
    const p = this.keyPath(entryId);
    if (fs.existsSync(p)) {
      const existing = fs.readFileSync(p);
      if (existing.length === KEY_LEN) return existing;
      throw new Error(`stream key debris for ${entryId}: partial-length key file`);
    }
    const key = crypto.randomBytes(KEY_LEN);
    fs.mkdirSync(path.dirname(p), { recursive: true, mode: 0o700 });
    fs.writeFileSync(p, key, { mode: 0o600, flag: 'wx' });
    return key;
  }

  /**
   * append one verbatim turn. entry_id is server-minted — callers never choose it
   * (round-20 precedent: caller-controlled ids squat channels).
   * Idempotency anchor (xiaoc binding constraint): (beacon, turn_seq) is the unique
   * key — a duplicate submission returns the FIRST entry unchanged instead of
   * minting a new one, so network-retry is safe. The scan surface is the beacon's
   * own segment, bounded by the rotation discipline.
   */
  /** xiaob hunt round-1 harvest (xiaoc-signed): the (beacon, turn_seq) idempotency anchor
   * was content-blind — on shared-beacon channels (multi-tab stdio hosts) two DIFFERENT
   * conversations counting from 1 collide on every turn number, and the later turn was
   * silently swallowed as a "replay". Verdict shape: byte-identical truly is a replay;
   * divergent content is COLLISION EVIDENCE — preserved durable in a sibling collision
   * segment (never dropped, never interleaved into the victim transcript). */
  appendWithVerdict(input: StreamEntryInput): { entry: StreamEntry; outcome: 'minted' | 'replay' | 'collision' } {
    // cache-aware lookup (round-6 hot-path discipline): warm cache miss = definitely minted,
    // never scan; only a known-seq hit pays the entriesOf read — collisions/replays are rare
    const segFileV = this.segmentPath(input.beacon);
    let segSizeV = 0;
    try { segSizeV = fs.statSync(segFileV).size; } catch { /* absent */ }
    const warmV = segmentTurnCache.get(segFileV);
    if (warmV && warmV.size === segSizeV && !warmV.turnSeqs.has(input.turn_seq)) {
      return { entry: this.append(input), outcome: 'minted' };
    }
    const existing = this.entriesOf(input.beacon).find((e) => e.turn_seq === input.turn_seq);
    if (existing) {
      let sameBytes = false;
      try {
        // read-only decrypt: NEVER call createKey() here — a shredded entry has no key on disk
        // and calling createKey() would resurrect a random garbage key file for a dead entry!
        const decObj = this.readVerbatim(existing);
        const dec = JSON.stringify({ user_msg: decObj.user_msg, ...(decObj.ai_reply !== undefined ? { ai_reply: decObj.ai_reply } : {}) });
        const want = JSON.stringify({ user_msg: input.user_msg, ...(input.ai_reply !== undefined ? { ai_reply: input.ai_reply } : {}) });
        sameBytes = dec === want;
      } catch { /* shredded or undecryptable — divergent by caution */ }
      if (sameBytes) return { entry: existing, outcome: 'replay' };
      // collision: preserve the loser's bytes whole in the collision segment — durable,
      // auditable, and NEVER in the distillation input of the victim conversation
      const collBeacon = input.beacon + '--collision';
      const entryId = 'se-' + crypto.randomBytes(12).toString('hex');
      const key = this.createKey(entryId);
      const plaintext = JSON.stringify({ user_msg: input.user_msg, ...(input.ai_reply !== undefined ? { ai_reply: input.ai_reply } : {}) });
      const enc = encryptMemoryContent(key, plaintext, ['stream-entry', entryId, collBeacon]);
      const victim = existing.entry_id;
      const entry: StreamEntry = {
        entry_id: entryId,
        beacon: collBeacon,
        turn_seq: input.turn_seq,
        received_at: new Date().toISOString(),
        verbatim: input.verbatim,
        ...(input.event_hint ? { event_hint: input.event_hint } : {}),
        ...(input.backfilled ? { backfilled: true } : {}),
        ...(input.speaker ? { speaker: input.speaker } : {}),
        consumed_at: null,
        ...enc,
      };
      const collSegFile = this.segmentPath(collBeacon);
      atomicAppendLine(collSegFile, JSON.stringify({ ...entry, collision_victim_entry: victim, collision_origin_beacon: input.beacon }));
      try {
        const collSegBytes = fs.statSync(collSegFile).size;
        this.appendIndexLine({
          kind: 'entry', entry_id: entryId, beacon: collBeacon, turn_seq: input.turn_seq,
          received_at: entry.received_at, verbatim: input.verbatim,
          ...(input.event_hint ? { event_hint: input.event_hint } : {}),
          ...(input.backfilled ? { backfilled: true } : {}),
          ...(input.speaker ? { speaker: input.speaker } : {}),
          seg_bytes: collSegBytes,
        });
      } catch { /* index append failure degrades to cold-path rebuild */ }
      return { entry, outcome: 'collision' };
    }
    return { entry: this.append(input), outcome: 'minted' };
  }

  append(input: StreamEntryInput): StreamEntry {
    // round-6 self-attack repair: the naive shape read+parsed the whole segment
    // per append — O(N) per turn write, O(N^2) per session, the eternal-growth
    // family in the write hot path. Size-validated cache: one stat when warm.
    const segFile0 = this.segmentPath(input.beacon);
    let segSize0 = 0;
    try { segSize0 = fs.statSync(segFile0).size; } catch { /* absent — empty */ }
    const cacheKey = `${segFile0}`;
    const warm = segmentTurnCache.get(cacheKey);
    let knownTurns: Set<number>;
    if (warm && warm.size === segSize0) {
      knownTurns = warm.turnSeqs;
    } else {
      const existingEntries = this.entriesOf(input.beacon);
      knownTurns = new Set(existingEntries.map((e) => e.turn_seq));
      segmentTurnCache.set(cacheKey, { size: segSize0, turnSeqs: knownTurns });
      for (const existing of existingEntries) {
        if (existing.turn_seq === input.turn_seq) return existing;
      }
      if (knownTurns.has(input.turn_seq)) {
        // unreachable in practice (covered above) — honest guard, never silent
        throw new Error('stream append idempotency cache incoherent');
      }
    }
    if (warm && warm.size === segSize0 && knownTurns.has(input.turn_seq)) {
      const dup = this.entriesOf(input.beacon).find((e) => e.turn_seq === input.turn_seq);
      if (dup) return dup;
    }
    const entryId = `se-${crypto.randomBytes(12).toString('hex')}`;
    const key = this.createKey(entryId);
    // plaintext payload binds user/assistant text as one object — the aad additionally
    // binds entry identity so ciphertext cannot be transplanted onto another entry.
    const plaintext = JSON.stringify({ user_msg: input.user_msg, ...(input.ai_reply !== undefined ? { ai_reply: input.ai_reply } : {}) });
    const aadParts = ['stream-entry', entryId, input.beacon];
    const enc = encryptMemoryContent(key, plaintext, aadParts);
    const entry: StreamEntry = {
      entry_id: entryId,
      beacon: input.beacon,
      turn_seq: input.turn_seq,
      received_at: new Date().toISOString(),
      verbatim: input.verbatim,
      ...(input.event_hint ? { event_hint: input.event_hint } : {}),
      ...(input.backfilled ? { backfilled: true } : {}),
      ...(input.speaker ? { speaker: input.speaker } : {}),
      consumed_at: null,
      ...enc,
    };
    const segFile = this.segmentPath(input.beacon);
    atomicAppendLine(segFile, JSON.stringify(entry));
    try {
      const segBytes = fs.statSync(segFile).size;
      // keep the idempotency cache warm across our own append — exact by construction
      const ck = `${segFile}`;
      const cur = segmentTurnCache.get(ck);
      if (cur) {
        cur.turnSeqs.add(input.turn_seq);
        cur.size = segBytes;
      } else {
        segmentTurnCache.set(ck, { size: segBytes, turnSeqs: new Set([input.turn_seq]) });
      }
      this.appendIndexLine({
        kind: 'entry', entry_id: entryId, beacon: input.beacon, turn_seq: input.turn_seq,
        received_at: entry.received_at, verbatim: input.verbatim,
        ...(input.event_hint ? { event_hint: input.event_hint } : {}),
        ...(input.backfilled ? { backfilled: true } : {}),
        ...(input.speaker ? { speaker: input.speaker } : {}),
        seg_bytes: segBytes,
      });
    } catch { /* index append failure degrades to cold-path rebuild on next scan — never fatal to the truth write */ }
    return entry;
  }

  /** decrypt one entry's verbatim payload. missing key = shredded, fail-closed honest. */
  readVerbatim(entry: StreamEntry): { user_msg: string; ai_reply?: string } {
    const p = this.keyPath(entry.entry_id);
    if (!fs.existsSync(p)) throw new StreamKeyMissingError(entry.entry_id);
    const key = fs.readFileSync(p);
    if (key.length !== KEY_LEN) throw new StreamKeyMissingError(entry.entry_id);
    const plain = decryptMemoryContent(key, entry.entry_id, entry, ['stream-entry', entry.entry_id, entry.beacon]);
    return JSON.parse(plain) as { user_msg: string; ai_reply?: string };
  }

  /** enumerate segment files present (beacon order is file discovery order — unordered by design). */
  listBeacons(): string[] {
    const dir = path.join(this.homeDir, STREAM_DIR);
    if (!fs.existsSync(dir)) return [];
    return fs.readdirSync(dir)
      .filter((f) => f.startsWith('seg-') && f.endsWith('.jsonl'))
      .map((f) => f.slice('seg-'.length, -'.jsonl'.length))
      .sort();
  }

  /** read all entries of one beacon segment, in append order. */
  entriesOf(beacon: string): StreamEntry[] {
    const file = this.segmentPath(beacon);
    if (!fs.existsSync(file)) return [];
    const out: StreamEntry[] = [];
    for (const l of fs.readFileSync(file, 'utf8').split('\n')) {
      if (!l.trim()) continue;
      try {
        out.push(JSON.parse(l) as StreamEntry);
      } catch {
        console.error(`stream-store: skipped malformed JSON line in segment '${beacon}' during entriesOf`);
      }
    }
    return out;
  }

  /** all entries across beacons — scan projection, unordered across segments. */
  scanAll(): StreamEntry[] {
    const out: StreamEntry[] = [];
    for (const b of this.listBeacons()) out.push(...this.entriesOf(b));
    return out;
  }

  /**
   * crypto-shredding: overwrite+unlink the entry's content key. The ciphertext in
   * the segment is immutable append-only history — after this it is permanently
   * undecryptable. Returns false when the key was already absent (idempotent).
   */
  shredKey(entryId: string): boolean {
    const p = this.keyPath(entryId);
    if (!fs.existsSync(p)) return false;
    try {
      const size = fs.statSync(p).size;
      fs.writeFileSync(p, crypto.randomBytes(size));
    } catch { /* overwrite best-effort — unlink is the authoritative destruction */ }
    fs.rmSync(p, { force: true });
    return true;
  }

  hasKey(entryId: string): boolean {
    return fs.existsSync(this.keyPath(entryId));
  }

  /** mark an entry distilled-consumed — the TTL clock's per-entry start gun (S5 consumes). */
  markConsumed(entryId: string, beacon: string): boolean {
    const file = this.segmentPath(beacon);
    if (!fs.existsSync(file)) return false;
    const lines = fs.readFileSync(file, 'utf8').split('\n');
    let hit = false;
    const now = new Date().toISOString();
    const rewritten = lines.map((l) => {
      if (!l.trim()) return l;
      try {
        const e = JSON.parse(l) as StreamEntry;
        if (e.entry_id === entryId && e.consumed_at === null) {
          hit = true;
          return JSON.stringify({ ...e, consumed_at: now });
        }
      } catch {
        console.error(`stream-store: preserved malformed JSON line in segment '${beacon}' during markConsumed`);
      }
      return l;
    });
    if (hit) {
      // rewrite-in-place: segment files are small by rotation discipline; atomicity via tmp+rename
      writeFileAtomic(file, rewritten.join('\n'));
      try {
        this.appendIndexLine({ kind: 'consumed', entry_id: entryId, beacon, consumed_at: now, seg_bytes: fs.statSync(file).size });
      } catch { /* projection failure — cold rebuild covers it */ }
    }
    return hit;
  }

  /**
   * round-4 self-attack repair: per-entry markConsumed rewrote the WHOLE segment
   * per entry — distillation consuming N turns cost N full-segment rewrites,
   * write amplification quadratic in session length (the eternal-growth family
   * in the write-amplification dimension). Batch shape: one read, one rewrite,
   * one cheap index append per entry. Returns the count actually marked.
   */
  markConsumedMany(entryIds: readonly string[], beacon: string): number {
    if (entryIds.length === 0) return 0;
    const file = this.segmentPath(beacon);
    if (!fs.existsSync(file)) return 0;
    const wanted = new Set(entryIds);
    const lines = fs.readFileSync(file, 'utf8').split('\n');
    const now = new Date().toISOString();
    const markedIds: string[] = [];
    const rewritten = lines.map((l) => {
      if (!l.trim()) return l;
      try {
        const e = JSON.parse(l) as StreamEntry;
        if (wanted.has(e.entry_id) && e.consumed_at === null) {
          markedIds.push(e.entry_id);
          return JSON.stringify({ ...e, consumed_at: now });
        }
      } catch {
        console.error(`stream-store: preserved malformed JSON line in segment '${beacon}' during markConsumedMany`);
      }
      return l;
    });
    if (markedIds.length === 0) return 0;
    writeFileAtomic(file, rewritten.join('\n'));
    const segBytes = fs.statSync(file).size;
    for (const id of markedIds) {
      try {
        this.appendIndexLine({ kind: 'consumed', entry_id: id, beacon, consumed_at: now, seg_bytes: segBytes });
      } catch { /* projection failure — cold rebuild covers it */ }
    }
    return markedIds.length;
  }
}

/**
 * TTL sweep (stream-memory v0.3 §3 signed semantics): entries whose consumption
 * watermark is older than the TTL are crypto-shredded — key destruction, never
 * file deletion. The ciphertext remains in the append-only segment as permanently
 * undecryptable history; that IS the forget doctrine, not a leak.
 *
 * Signed invariants:
 *  - undistilled entries (consumed_at null) are IMMORTAL regardless of age —
 *    destruction authority binds semantic consumption, never time (wrap-2 doctrine)
 *  - ttlDays <= 0 means the operator configured permanent retention — the sweep
 *    is honestly inert, not silently skipped
 *  - every shred is loud: the return list is the operator-facing audit evidence
 */
export function sweepStreamTtl(
  homeDir: string,
  ttlDays: number,
  now: Date = new Date(),
): { shredded: string[]; scanned: number; immortalSkipped: number } {
  const store = new StreamStore(homeDir);
  const shredded: string[] = [];
  // round-4 peer enforcement: any stream-forget evidence present in this home
  // (self-minted or pipe-delivered) is mechanically executed — shredKey per
  // convicted entry. Idempotent and monotone: absent keys are already-forgotten,
  // re-absorption no-ops. Enforcement precedes local TTL judgment so evidence
  // never waits a cycle behind the clock.
  try {
    for (const artifact of scanStreamForgetEvidence(homeDir)) {
      const r = enforceStreamForgetEvidence(homeDir, artifact, (id) => store.shredKey(id));
      if (r.refused) {
        console.error(`mns mcp: stream-forget artifact ${artifact.batch_id} FAILED signature verification — refused, never enforced (fail-closed)`);
      } else if (r.enforced > 0) {
        console.error(`mns mcp: stream-forget evidence ${artifact.batch_id} enforced — ${r.enforced} entries shredded on this device by evidence, not clock`);
      }
    }
  } catch (err) {
    console.error(`mns mcp: stream-forget enforcement scan error (delay-never-death): ${err instanceof Error ? err.message : String(err)}`);
  }
  const convicted: Array<{ entry_id: string; beacon: string; consumed_at: string }> = [];
  let scanned = 0;
  let immortalSkipped = 0;
  if (!(ttlDays > 0)) return { shredded, scanned, immortalSkipped };
  const ttlMs = ttlDays * 24 * 3600_000;
  const candidates: Array<{ entry_id: string; beacon: string }> = [];
  for (const e of store.scanMetadata()) {
    scanned++;
    // collision-ledger entries: forensic artifacts ride a pure received_at clock —
    // consumption never comes BY DESIGN (they must never enter distillation), so the
    // consumed_at clock would strand them immortal and forget-invisible
    if (e.beacon.endsWith('--collision')) {
      if (now.getTime() - Date.parse(e.received_at) > ttlMs) {
        candidates.push({ entry_id: e.entry_id, beacon: e.beacon });
      }
      continue;
    }
    if (e.consumed_at === null) {
      // xiaob hunt round-9 zombie split: EDGE-domain unconsumed entries are not immortal —
      // walked-away remote sessions never distill, so the consumption clock never starts;
      // they ride the received_at clock instead (remote content loss is affordable — it is
      // not owner memory sovereignty, and force-distilling garbage would curate it INTO the
      // bank). Owner-domain unconsumed entries stay immortal until distillation owes them.
      if (e.beacon.startsWith('edge-') && now.getTime() - Date.parse(e.received_at) > ttlMs) {
        candidates.push({ entry_id: e.entry_id, beacon: e.beacon });
      } else {
        immortalSkipped++;
      }
      continue;
    }
    if (now.getTime() - Date.parse(e.consumed_at) > ttlMs) {
      candidates.push({ entry_id: e.entry_id, beacon: e.beacon });
    }
  }
  // destruction decisions must ride TRUTH, never projection (irreversible-operation
  // insurance): the index is a cost projection whose size-validation is blind to
  // fixed-width same-size surgery. Before any key dies, re-read the entry's
  // consumed_at from its segment — candidates are few by TTL design, the cost is
  // negligible, and a stale projection must never back irreversible destruction.
  const truthCache = new Map<string, StreamEntry[]>();
  for (const c of candidates) {
    if (!truthCache.has(c.beacon)) truthCache.set(c.beacon, store.entriesOf(c.beacon));
    const truth = truthCache.get(c.beacon)!.find((x) => x.entry_id === c.entry_id);
    const isCollision = c.beacon.endsWith('--collision');
    const edgeZombieTruth = truth !== undefined && truth.consumed_at === null && truth.beacon.startsWith('edge-');
    if (!truth || (!isCollision && truth.consumed_at === null && !edgeZombieTruth)) continue; // truth says unconsumed owner-domain — projection lied, entry lives
    // xiaob hunt round-9 (xiaoc mixed prescription): the consumption clock alone made zombie
    // sessions immortal — never-closed sessions never distill, never consume, NaN-never-convict.
    // Domain-split closure: EDGE-domain unconsumed entries ride the received_at clock (remote
    // content loss is affordable — it is not owner memory sovereignty; force-distilling walked-
    // away garbage would curate it INTO the bank). Owner-domain unconsumed entries stay immortal
    // here — their closure is force-distillation via hourly zombie recovery, not destruction.
    const isEdgeBeacon = truth.beacon.startsWith('edge-');
    const clockStart = isCollision ? truth.received_at : (truth.consumed_at ?? (isEdgeBeacon ? truth.received_at : null));
    if (clockStart === null) continue; // owner-domain undistilled — immortal until distillation, by doctrine
    if (now.getTime() - Date.parse(clockStart) > ttlMs) {
      if (store.shredKey(c.entry_id)) {
        shredded.push(c.entry_id);
        convicted.push({ entry_id: c.entry_id, beacon: c.beacon, consumed_at: clockStart });
      }
    }
  }
  // round-3 closure: compaction as scheduled rebuild. Trigger when shredding
  // actually happened (dead rows now exist in the index). Rewrite is a rare
  // event by design; the hot path stays O(live-set).
  if (shredded.length > 0) {
    try {
      store.compactIndex();
    } catch (err) {
      console.error(`mns mcp: stream index compaction failed (delay-never-death — cold rebuild remains correct): ${err instanceof Error ? err.message : String(err)}`);
    }
    // round-4 federation closure (xiaoc attack accepted): time-triggered
    // destruction has no natural evidence shape — evidence must be MANUFACTURED.
    // The signed tombstone batch rides the replication pipe; peers mechanically
    // shredKey the same entries. Forgetting becomes a property of the EVIDENCE,
    // never of the device where the clock happened to fire (wave-8 doctrine
    // applied to TTL). Mint failure never blocks local destruction — the key
    // is already dead here; evidence failure is loud and retried next sweep
    // is NOT possible (keys gone), so failure leaves a documented federal gap:
    // better loud-gap than silent-no-evidence.
    try {
      const identity = loadOrCreateDeviceIdentity(homeDir);
      const artifact = mintStreamForgetEvidence(homeDir, identity, convicted);
      if (artifact) {
        console.error(`mns mcp: stream TTL expiry tombstone minted — ${convicted.length} entries convicted in batch ${artifact.batch_id}; evidence rides the pipe, forgetting follows it`);
      }
    } catch (err) {
      console.error(`mns mcp: STREAM FORGET EVIDENCE MINT FAILURE — ${shredded.length} entries destroyed locally but peers will NOT know (federal forgetting gap, documented): ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return { shredded, scanned, immortalSkipped };
}
