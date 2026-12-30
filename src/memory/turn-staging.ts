/**
 * turn-staging — proto2 implementation: per-session staging buckets for memory_turn.
 *
 * Signed shape (memory-autopilot-v1 + impl v0.2):
 *  - in-memory buckets keyed by bucketKey (session id or session+time-slice fallback)
 *  - idempotent ingestion: duplicate turn_seq or prev_reply_hash dropped, not written
 *  - gap detection: turn_seq jumps recorded in bucket metadata — 'this bucket has
 *    gaps' is honesty evidence for the distiller, never silently filled
 *  - time is first-class: every turn carries server-side received_at; client_ts is
 *    self-asserted diagnostic only
 *  - triggers are mechanical ONLY: turn-count rhythm / idle timeout / close signal.
 *    No semantic detection — the spec deleted it as hallucination.
 */

export interface StagedTurn {
  turn_seq: number;
  user_msg_digest: string;
  prev_reply_digest?: string;
  prev_reply_hash?: string;
  event_hint?: 'task_state_change' | 'decision' | 'bugfix_green' | 'none';
  /** xiaoc round-1 B-ruling: memory_close synthesizes a final turn — it MUST carry this
   *  marker so audit can tell real turns from close-completion. Gap accounting semantics
   *  dilute if synthetic turns look identical to real ones. */
  close_origin?: boolean;
  received_at: string; // server-side, authoritative
  client_ts?: string;  // self-asserted, diagnostic only
}

export interface Bucket {
  key: string;
  turns: StagedTurn[];
  gaps: Array<{ after_seq: number; before_seq: number }>;
  seen_seqs: Set<number>;
  seen_hashes: Set<string>;
  first_seen: string;
  last_seen: string;
  closed: boolean;
  distilled: boolean;
  /** xiaoc round-1 A-ruling bounded retry: transient extraction failure must NOT mean
   *  the bucket never reaches the bank, and a poisoned bucket must NOT loop forever.
   *  attempts <= 3 absorbs transient failure; exhaustion is permanent_failure, honest
   *  and loud — both directions fail-safe. */
  attempts: number;
  permanent_failure?: string;
}

export interface IngestResult {
  accepted: boolean;
  dedup: boolean;
  gap_recorded: boolean;
  bucket_turns: number;
}

export class TurnStaging {
  private buckets = new Map<string, Bucket>();

  bucketKey(sessionId: string): string {
    return sessionId;
  }

  private getOrCreate(key: string): Bucket {
    let b = this.buckets.get(key);
    if (!b) {
      const now = new Date().toISOString();
      b = {
        key,
        turns: [],
        gaps: [],
        seen_seqs: new Set(),
        seen_hashes: new Set(),
        first_seen: now,
        last_seen: now,
        closed: false,
        distilled: false,
        attempts: 0,
      };
      this.buckets.set(key, b);
    }
    return b;
  }

  ingest(sessionId: string, turn: Omit<StagedTurn, 'received_at'>): IngestResult {
    const b = this.getOrCreate(this.bucketKey(sessionId));
    if (!Number.isSafeInteger(turn.turn_seq) || turn.turn_seq < 0) {
      return { accepted: false, dedup: false, gap_recorded: false, bucket_turns: b.turns.length };
    }
    const now = new Date().toISOString();
    b.last_seen = now;

    // idempotency: same seq or same prev-reply hash = replay, drop without writing
    if (b.seen_seqs.has(turn.turn_seq) || (turn.prev_reply_hash && b.seen_hashes.has(turn.prev_reply_hash))) {
      return { accepted: false, dedup: true, gap_recorded: false, bucket_turns: b.turns.length };
    }

    // gap detection: jump forward in turn_seq is honesty evidence, never filled
    let gap = false;
    if (b.turns.length > 0) {
      const lastSeq = b.turns[b.turns.length - 1].turn_seq;
      if (turn.turn_seq > lastSeq + 1) {
        b.gaps.push({ after_seq: lastSeq, before_seq: turn.turn_seq });
        gap = true;
      }
    }

    b.seen_seqs.add(turn.turn_seq);
    if (turn.prev_reply_hash) b.seen_hashes.add(turn.prev_reply_hash);
    b.turns.push({ ...turn, received_at: now });
    return { accepted: true, dedup: false, gap_recorded: gap, bucket_turns: b.turns.length };
  }

  close(sessionId: string): boolean {
    const b = this.buckets.get(this.bucketKey(sessionId));
    if (!b || b.closed) return false;
    b.closed = true;
    return true;
  }

  /** mechanical trigger evaluation — the ONLY three triggers the spec allows */
  dueForDistillation(nowMs: number, opts: { turnRhythm: number; idleMs: number }): Bucket[] {
    const due: Bucket[] = [];
    const safeRhythm = Number.isFinite(opts.turnRhythm) && opts.turnRhythm > 0 ? opts.turnRhythm : Number.POSITIVE_INFINITY;
    const safeIdleMs = Number.isFinite(opts.idleMs) && opts.idleMs >= 0 ? opts.idleMs : Number.POSITIVE_INFINITY;
    for (const b of this.buckets.values()) {
      if (b.distilled || b.permanent_failure || b.turns.length === 0) continue;
      const lastSeenMs = Date.parse(b.last_seen);
      const idleFor = Number.isFinite(lastSeenMs) && Number.isFinite(nowMs) ? nowMs - lastSeenMs : 0;
      if (b.closed || b.turns.length >= safeRhythm || idleFor >= safeIdleMs) {
        due.push(b);
      }
    }
    return due;
  }

  markDistilled(key: string): void {
    const b = this.buckets.get(key);
    if (b) b.distilled = true;
  }

  /** xiaoc round-19 restart-safe continuation: staging is volatile process memory, so a
   * restart evaporates every pending bucket — and with it the distillation continuation
   * of every straggler accept-and-defer fought to keep. The disk is the truth: unsettled
   * beacons with unconsumed entries synthesize a recovery bucket (closed, pseudo-turns
   * from entry metadata) — the existing fire/assembly/completion machinery then runs
   * unchanged. State on disk, never in volatile timers. */
  ensureRecoveryBucket(key: string, turns: Array<{ turn_seq: number; user_msg_digest: string; received_at: string }>): void {
    if (this.buckets.has(key)) return;
    const now = new Date().toISOString();
    this.buckets.set(key, {
      key,
      turns: turns.map((t) => ({ ...t })),
      gaps: [],
      seen_seqs: new Set(turns.map((t) => t.turn_seq)),
      seen_hashes: new Set<string>(),
      first_seen: now,
      last_seen: turns.length > 0 ? turns[turns.length - 1]!.received_at : now,
      closed: true,
      distilled: false,
      attempts: 0,
    } as never);
  }

  /** xiaoc round-11 accept-and-defer: entries written mid-distillation land unconsumed;
   * the completion scan re-arms the bucket so the NEXT window picks them up — accept
   * never rejects a live user utterance; deferral is the cycle mechanism's breathing. */
  rearmDistillation(key: string): void {
    const b = this.buckets.get(key);
    if (b) { b.distilled = false; b.attempts = 0; }
  }
  /** reverse-audit S-1 (xiaoc cross-check catch): buckets are volatile process memory — they
   * can never BE the audit copy (daemon restart kills them), so retaining distilled+closed
   * buckets is pure linear growth with zero audit value. The durable audit face is the
   * distilled product's origin annotation in the bank. Eviction is a mechanism: the idle
   * sweep calls this, never operator discipline. Returns the evicted count. */
  evictDistilledClosed(): number {
    let n = 0;
    for (const [key, b] of this.buckets) {
      if ((b.distilled || Boolean(b.permanent_failure)) && b.closed) {
        this.buckets.delete(key);
        n++;
      }
    }
    return n;
  }


  get(key: string): Bucket | undefined {
    return this.buckets.get(key);
  }

  /** transcript material for the distiller: digests concatenated with gap honesty */
  transcriptOf(b: Bucket): string {
    const lines: string[] = [];
    for (const t of b.turns) {
      lines.push(`[turn ${t.turn_seq} @ ${t.received_at}${t.close_origin ? ' CLOSE_ORIGIN synthetic-final' : ''}] user: ${t.user_msg_digest}`);
      if (t.prev_reply_digest) lines.push(`[turn ${t.turn_seq}] assistant(prev): ${t.prev_reply_digest}`);
      const gap = b.gaps.find((g) => g.before_seq === t.turn_seq);
      if (gap) lines.push(`[GAP: turns ${gap.after_seq + 1}..${gap.before_seq - 1} missing — distillation weight reduced honestly]`);
    }
    return lines.join('\n');
  }
}
