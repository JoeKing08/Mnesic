/**
 * event-ir — lossless Canonical Event IR for Mnesic batch ingestion (`mns ingest`).
 *
 * Preserves full multi-modal, multi-agent, branching, and tool-call structure at the
 * acquisition layer so downstream distillation can filter without lossy upfront flattening.
 * Also houses deterministic evidence-anchor verification (direct human quote or bounded
 * AI proposal + human ratification pair), chronological stream ordering, and fidelity-aware
 * Beacon skip rules.
 */

import { sha256Hex } from '../core/canonical.js';

export const EVENT_IR_SCHEMA = 'mnesic.event-ir.1' as const;

export type EventActorKind = 'human' | 'assistant' | 'tool' | 'system' | 'unknown';

export interface EventActor {
  readonly kind: EventActorKind;
  readonly id?: string;
}

export type EventType = 'message' | 'tool_call' | 'tool_result' | 'thinking' | 'system' | 'unknown';

export interface EventContentPart {
  readonly type: 'text' | 'image' | 'audio' | 'file' | 'structured';
  readonly value: unknown;
}

export interface EventLocator {
  readonly source_hash: string;
  readonly pointer: string;
  readonly kind: 'json_path' | 'jsonl_line' | 'dom_selector' | 'sqlite_row' | 'text_offset';
}

export interface CanonicalEvent {
  readonly event_id: string;
  readonly parent_event_id?: string | null;
  readonly branch_id?: string;
  readonly seq: number;
  readonly actor: EventActor;
  readonly event_type: EventType;
  readonly channel?: string;
  readonly ts?: string;
  readonly content: readonly EventContentPart[];
  /** Flattened text view of text parts for indexing/distillation; lossless parts live in `content`. */
  readonly text: string;
  readonly locator: EventLocator;
  readonly raw_payload_ref?: string;
}

export interface CanonicalEventStream {
  readonly schema: typeof EVENT_IR_SCHEMA;
  readonly source: string;
  readonly session_id: string;
  readonly session_ts?: string;
  readonly completeness: 'complete' | 'incomplete';
  readonly events: readonly CanonicalEvent[];
}

export interface EvidenceAnchor {
  readonly evidence_mode?: 'direct' | 'proposal_ratification';
  readonly evidence_event_id?: string;
  readonly proposal_event_id?: string;
  readonly human_quote?: string;
  readonly ai_proposal_quote?: string;
  readonly human_ratification_quote?: string;
}

export interface EvidenceVerificationResult {
  readonly valid: boolean;
  readonly mode: 'direct' | 'proposal_ratification' | null;
  readonly matched_human_event_id?: string;
  readonly matched_proposal_event_id?: string;
  readonly reason?: string;
}

/**
 * Derive a stable event identifier.
 * Prefers source-native event IDs; when absent, hashes `(streamSeed, locator.pointer, sha256(text))`
 * so two adjacent identical messages at different positions stay distinct events.
 */
export function deriveEventId(
  streamSeed: string,
  nativeId: string | undefined | null,
  locator: EventLocator,
  text: string,
): string {
  if (typeof nativeId === 'string' && nativeId.trim().length > 0) {
    return nativeId.trim();
  }
  return `evt_${sha256Hex(`${streamSeed}|${locator.kind}|${locator.pointer}|${sha256Hex(text)}`).slice(0, 24)}`;
}

/** Normalize whitespace and quote variants for deterministic quote containment checks. */
export function normalizeForQuoteMatch(s: string): string {
  return s
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s+/g, ' ')
    .replace(/[“”]/g, '"')
    .replace(/[‘’]/g, "'")
    .trim()
    .toLowerCase();
}

const CLAUSE_SPLIT_RE = /[,.;!?，。；！？:\n]/;
const NEGATION_SUFFIX_RE = /(?:不要|不用|不行|不对|不能|不可|不会|不准|不许|不|没|别|勿|并非|不是|没法|拒绝|否决|反对|算了|(?:^|\s)(?:not|never|no|don't|dont|do\s+not|cannot|can't|won't|refuse|reject))$/i;
const ACCEPT_SINGLE_RATIFICATION_RE = /^(?:好|行|可|对|嗯|中|成|妥|ok|go|a|b|c|1|2|3)$/i;

/**
 * Verify `normQuote` appears in `normEventText` without being directly preceded in the
 * same clause by a negation marker (e.g. quoting "行" from "不行" or "按方案A来" from
 * "算了，别按方案A来"), while still allowing quotes that explicitly include their own
 * negation (e.g. "不要香菜" inside "我不要香菜").
 */
export function matchesNonNegatedQuote(normEventText: string, normQuote: string): boolean {
  if (!normQuote) return false;
  let from = 0;
  while (from <= normEventText.length - normQuote.length) {
    const pos = normEventText.indexOf(normQuote, from);
    if (pos === -1) return false;
    let clauseStart = 0;
    for (let i = pos - 1; i >= 0; i -= 1) {
      if (CLAUSE_SPLIT_RE.test(normEventText[i])) {
        clauseStart = i + 1;
        break;
      }
    }
    const clausePrefix = normEventText.slice(clauseStart, pos).trimEnd();
    if (!NEGATION_SUFFIX_RE.test(clausePrefix)) {
      return true;
    }
    from = pos + 1;
  }
  return false;
}

/**
 * Format a CanonicalEventStream into speaker-isolated lines for distillation.
 * Explicitly labels `SPEAKER=HUMAN_OWNER` and `SPEAKER=AI_ASSISTANT` and excludes non-message
 * tool/thinking/system payloads by default so tool outputs and host notices never bloat or
 * masquerade as user speech.
 */
export function formatEventsForDistiller(
  stream: CanonicalEventStream,
  options: { readonly includeToolResults?: boolean; readonly includeSystemEvents?: boolean; readonly maxCharsPerEvent?: number } = {},
): string {
  const cap = options.maxCharsPerEvent ?? 2000;
  const lines: string[] = [];
  for (const ev of stream.events) {
    if (!ev.text.trim()) continue;
    if ((ev.event_type === 'tool_result' || ev.actor.kind === 'tool') && !options.includeToolResults) continue;
    if ((ev.event_type === 'system' || ev.actor.kind === 'system') && !options.includeSystemEvents) continue;
    if (ev.event_type === 'tool_call' || ev.event_type === 'thinking') continue;
    let label: string;
    if (ev.actor.kind === 'human') {
      label = ev.actor.id ? `HUMAN:${ev.actor.id}` : 'HUMAN_OWNER';
    } else if (ev.actor.kind === 'assistant') {
      label = ev.actor.id ? `AI_ASSISTANT:${ev.actor.id}` : 'AI_ASSISTANT';
    } else if (ev.actor.kind === 'tool') {
      label = 'TOOL_OUTPUT';
    } else {
      label = ev.actor.kind.toUpperCase();
    }
    const cleanText = ev.text.replace(/\s+/g, ' ').trim().slice(0, cap);
    const tsPart = ev.ts ? ` | ts=${ev.ts}` : '';
    lines.push(`[SPEAKER=${label} | seq=${ev.seq} | event_id=${ev.event_id}${tsPart}] ${cleanText}`);
  }
  return lines.join('\n');
}

/**
 * Mechanical evidence-anchor gate for distilled candidates.
 *
 * Accepts two modes:
 *  1. `direct`: `human_quote` (min 2 non-space chars) must match verbatim (after whitespace
 *     normalization) inside a `human` message event (pinned by `evidence_event_id` if given).
 *  2. `proposal_ratification`: `human_ratification_quote` must match a `human` message event
 *     AND `ai_proposal_quote` must match an `assistant` message event within `[humanIdx - maxGap, humanIdx)`
 *     (default 3 preceding assistant turns, or explicitly pinned via `proposal_event_id` within a bounded window).
 *     An AI proposal without a verified human ratification is always rejected.
 */
export function verifyEvidenceAnchor(
  anchor: EvidenceAnchor,
  events: readonly CanonicalEvent[],
  options: {
    readonly maxProposalWindow?: number;
    readonly allowUnknownActor?: boolean;
    /** Read-only preceding events (e.g. prior chunk tail) eligible ONLY for `ai_proposal_quote` anchoring. */
    readonly priorContextEvents?: readonly CanonicalEvent[];
  } = {},
): EvidenceVerificationResult {
  const maxWindow =
    typeof options.maxProposalWindow === 'number' &&
    Number.isFinite(options.maxProposalWindow) &&
    options.maxProposalWindow > 0
      ? Math.floor(options.maxProposalWindow)
      : 3;
  const allowUnknown = options.allowUnknownActor === true;
  const isDirectActorAllowed = (kind: EventActorKind): boolean =>
    kind === 'human' || (allowUnknown && kind === 'unknown');
  const priorMessageEvents = (options.priorContextEvents ?? []).filter((e) => e.event_type === 'message' && e.text.trim().length > 0);
  const currentMessageEvents = events.filter((e) => e.event_type === 'message' && e.text.trim().length > 0);
  const currentStartIdx = priorMessageEvents.length;
  const messageEvents = priorMessageEvents.length > 0
    ? [...priorMessageEvents, ...currentMessageEvents]
    : currentMessageEvents;
  const byId = new Map(messageEvents.map((e, idx) => [e.event_id, { event: e, idx }]));
  const currentById = new Map(currentMessageEvents.map((e, idx) => [e.event_id, { event: e, idx: currentStartIdx + idx }]));

  const normQuote = (q: string | undefined): string => (typeof q === 'string' ? normalizeForQuoteMatch(q) : '');

  const mode = anchor.evidence_mode
    ?? (normQuote(anchor.ai_proposal_quote) || normQuote(anchor.human_ratification_quote)
      ? 'proposal_ratification'
      : 'direct');

  if (mode === 'direct') {
    const hq = normQuote(anchor.human_quote);
    if (hq.length < 2) {
      return { valid: false, mode: null, reason: 'direct mode requires non-empty human_quote' };
    }
    if (anchor.evidence_event_id) {
      const hit = currentById.get(anchor.evidence_event_id);
      if (!hit) {
        if (byId.has(anchor.evidence_event_id)) {
          return { valid: false, mode: null, reason: `evidence_event_id ${anchor.evidence_event_id} is in read-only prior context and cannot be re-extracted` };
        }
        return { valid: false, mode: null, reason: `evidence_event_id ${anchor.evidence_event_id} not found` };
      }
      if (!isDirectActorAllowed(hit.event.actor.kind)) {
        return { valid: false, mode: null, reason: `evidence_event_id ${anchor.evidence_event_id} is ${hit.event.actor.kind}, not human` };
      }
      if (!matchesNonNegatedQuote(normalizeForQuoteMatch(hit.event.text), hq)) {
        return { valid: false, mode: null, reason: `human_quote rejected (missing or negated) in ${anchor.evidence_event_id}` };
      }
      return { valid: true, mode: 'direct', matched_human_event_id: hit.event.event_id };
    }
    for (const ev of currentMessageEvents) {
      if (!isDirectActorAllowed(ev.actor.kind)) continue;
      if (matchesNonNegatedQuote(normalizeForQuoteMatch(ev.text), hq)) {
        return { valid: true, mode: 'direct', matched_human_event_id: ev.event_id };
      }
    }
    return { valid: false, mode: null, reason: 'human_quote not found (non-negated) in any human message event' };
  }

  // proposal_ratification mode
  const rq = normQuote(anchor.human_ratification_quote);
  const pq = normQuote(anchor.ai_proposal_quote);
  if (rq.length < 1 || (rq.length === 1 && !ACCEPT_SINGLE_RATIFICATION_RE.test(rq))) {
    return { valid: false, mode: null, reason: 'proposal_ratification requires explicit human_ratification_quote (AI-only proposals are rejected)' };
  }
  if (pq.length < 4) {
    return { valid: false, mode: null, reason: 'proposal_ratification requires substantive ai_proposal_quote' };
  }

  // Locate candidate human ratification event(s) — strictly within current chunk events
  const humanCandidates: Array<{ event: CanonicalEvent; idx: number }> = [];
  if (anchor.evidence_event_id) {
    const hit = currentById.get(anchor.evidence_event_id);
    if (!hit) {
      if (byId.has(anchor.evidence_event_id)) {
        return { valid: false, mode: null, reason: `ratification event ${anchor.evidence_event_id} is in read-only prior context and cannot be re-extracted` };
      }
      return { valid: false, mode: null, reason: `ratification event ${anchor.evidence_event_id} missing or not human` };
    }
    if (hit.event.actor.kind !== 'human') {
      return { valid: false, mode: null, reason: `ratification event ${anchor.evidence_event_id} missing or not human` };
    }
    if (!matchesNonNegatedQuote(normalizeForQuoteMatch(hit.event.text), rq)) {
      return { valid: false, mode: null, reason: `human_ratification_quote rejected (missing or negated) in ${anchor.evidence_event_id}` };
    }
    humanCandidates.push(hit);
  } else {
    for (let i = currentStartIdx; i < messageEvents.length; i += 1) {
      const ev = messageEvents[i];
      if (ev.actor.kind === 'human' && matchesNonNegatedQuote(normalizeForQuoteMatch(ev.text), rq)) {
        humanCandidates.push({ event: ev, idx: i });
      }
    }
  }
  if (humanCandidates.length === 0) {
    return { valid: false, mode: null, reason: 'human_ratification_quote not found in any human message event' };
  }

  // For each human ratification event, verify an assistant proposal within the preceding window
  for (const hc of humanCandidates) {
    if (anchor.proposal_event_id) {
      const phit = byId.get(anchor.proposal_event_id);
      if (!phit || phit.event.actor.kind !== 'assistant') continue;
      if (phit.idx >= hc.idx) continue; // proposal must precede ratification
      // Count assistant messages between phit and hc (inclusive of phit)
      let assistantTurnsBack = 0;
      for (let j = hc.idx - 1; j >= phit.idx; j -= 1) {
        if (messageEvents[j].actor.kind === 'assistant') assistantTurnsBack += 1;
      }
      if (assistantTurnsBack > maxWindow) continue;
      if (normalizeForQuoteMatch(phit.event.text).includes(pq)) {
        return {
          valid: true,
          mode: 'proposal_ratification',
          matched_human_event_id: hc.event.event_id,
          matched_proposal_event_id: phit.event.event_id,
        };
      }
    } else {
      let assistantSeen = 0;
      for (let j = hc.idx - 1; j >= 0 && assistantSeen < maxWindow; j -= 1) {
        const prev = messageEvents[j];
        if (prev.actor.kind !== 'assistant') continue;
        assistantSeen += 1;
        if (normalizeForQuoteMatch(prev.text).includes(pq)) {
          return {
            valid: true,
            mode: 'proposal_ratification',
            matched_human_event_id: hc.event.event_id,
            matched_proposal_event_id: prev.event_id,
          };
        }
      }
    }
  }

  return {
    valid: false,
    mode: null,
    reason: `ai_proposal_quote not found in any assistant event within ${maxWindow} assistant turn(s) preceding human ratification`,
  };
}

/**
 * Stable chronological ascending sort by `session_ts`.
 * Streams without valid timestamps preserve their original relative order after dated streams.
 */
export function sortStreamsChronologically(streams: readonly CanonicalEventStream[]): CanonicalEventStream[] {
  return streams
    .map((stream, index) => {
      const raw = stream.session_ts ?? stream.events.find((e) => e.ts)?.ts;
      const ms = raw ? Date.parse(raw) : Number.NaN;
      return { stream, index, ms: Number.isFinite(ms) ? ms : Number.POSITIVE_INFINITY };
    })
    .sort((a, b) => (a.ms !== b.ms ? a.ms - b.ms : a.index - b.index))
    .map((x) => x.stream);
}

/**
 * Fidelity-aware Beacon skip predicate:
 * Only skip a turn during offline ingestion when an existing Beacon-tracked turn was already
 * captured contemporaneously and losslessly (`verbatim: true` and not `backfilled`).
 * Digest-only (`verbatim: false`) or `backfilled: true` turns remain eligible for lossless upgrade.
 */
export function shouldSkipBeaconTurn(existing: {
  readonly beacon?: string;
  readonly verbatim?: boolean;
  readonly backfilled?: boolean;
} | null | undefined): boolean {
  if (!existing || !existing.beacon) return false;
  return existing.verbatim === true && existing.backfilled !== true;
}

export interface CommittedBeaconRecord {
  readonly beacon?: string;
  readonly verbatim?: boolean;
  readonly backfilled?: boolean;
}

const BEACON_TOKEN_RE = /\bmns-sid-[A-Za-z0-9_-]+\b/;

export function extractBeaconId(text: string): string | null {
  const m = text.match(BEACON_TOKEN_RE);
  return m ? m[0] : null;
}

/**
 * Filter out events belonging to Beacon-tracked turns that were already captured
 * losslessly (`verbatim: true && !backfilled`), while keeping digest-only or backfilled
 * turns eligible for verbatim upgrade during offline ingestion.
 */
export function filterBeaconCommittedEvents(
  stream: CanonicalEventStream,
  committedBeacons?: ReadonlyMap<string, CommittedBeaconRecord>,
): CanonicalEventStream {
  if (!committedBeacons || committedBeacons.size === 0) return stream;
  let sessionBeacon = extractBeaconId(stream.session_id);
  if (!sessionBeacon) {
    for (const ev of stream.events) {
      const found = extractBeaconId(ev.text) ?? extractBeaconId(JSON.stringify(ev.content));
      if (found) {
        sessionBeacon = found;
        break;
      }
    }
  }
  const beaconsWithTurnKeys = new Set<string>();
  for (const k of committedBeacons.keys()) {
    const hashIdx = k.indexOf('#');
    if (hashIdx > 0) beaconsWithTurnKeys.add(k.slice(0, hashIdx));
  }
  let humanTurnSeq = 0;
  const filtered = stream.events.filter((ev) => {
    if (ev.event_type === 'message' && ev.actor.kind === 'human') {
      humanTurnSeq += 1;
    }
    const effectiveTurn = humanTurnSeq > 0 ? humanTurnSeq : 1;
    const beacon = extractBeaconId(ev.text) ?? sessionBeacon;
    if (!beacon) return true;
    const turnRecord =
      committedBeacons.get(`${beacon}#${effectiveTurn}`)
      ?? committedBeacons.get(`${beacon}#${ev.seq}`)
      ?? committedBeacons.get(`${beacon}#*`);
    const record = turnRecord ?? (beaconsWithTurnKeys.has(beacon) ? undefined : committedBeacons.get(beacon));
    return !shouldSkipBeaconTurn(record);
  });
  return filtered.length === stream.events.length ? stream : { ...stream, events: filtered };
}
