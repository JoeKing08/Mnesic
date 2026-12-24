/**
 * self-teaching server arc (v0.2 signed): the usage discipline ships INSIDE the
 * server — hosts that cannot carry skill files (GPT-free-grade web hosts) still
 * receive the full text through the one channel they do have: tool calls.
 *
 * Single-source doctrine: skills/mns-memory/SKILL.md in the repo/package IS the
 * text — the server reads that file, never a copy. Copies drift; the byte-identity
 * probe locks this. The response is a PURE STATIC resource: no memory or session
 * content is ever interpolated into it — byte-identity is not just drift armor,
 * it seals the DATA-to-instruction escalation door (memory content must never
 * gain a path into an instruction-grade channel).
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export interface SkillText {
  text: string;
  version: number;
}

let cached: SkillText | null = null;
let cachedBytes: Buffer | null | undefined;

function skillPath(): string {
  // dist/src/memory/skill-service.js → package root is three levels up; the
  // repo layout and the npm package layout (files: dist/src, skills) share
  // this relative shape — one resolution rule serves both.
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, '../../../skills/mns-memory/SKILL.md');
}

/** raw file bytes — ext-skills digests cover raw bytes, never re-encoded text. */
export function loadSkillBytes(): Buffer | null {
  if (cachedBytes !== undefined) return cachedBytes;
  try {
    cachedBytes = fs.readFileSync(skillPath());
    return cachedBytes;
  } catch {
    cachedBytes = null;
    return null;
  }
}

export function loadSkillText(): SkillText | null {
  if (cached) return cached;
  try {
    // single-source even at the byte level: text derives from the same bytes the
    // ext-skills digest covers — two independent reads could catch a mid-write file
    const bytes = loadSkillBytes();
    if (!bytes) return null;
    const text = bytes.toString('utf8');
    const m = /^version:\s*(\d+)\s*$/m.exec(text);
    cached = { text, version: m ? Number(m[1]) : 1 };
    return cached;
  } catch {
    return null; // skill file missing — memory_skill reports the absence honestly
  }
}

export type NagKind = 'never' | 'version' | 'decay' | null;

/**
 * Teaching-currency verdict — the server-side teaching ledger is keyed by the
 * resolved session BASE and counts memory_turn responses itself. xiaoc round-1
 * patch: never trust client-reported turn_seq for the decay clock — after context
 * compression some hosts restart seq from 1, which would freeze the decay clock
 * forever; the server's own response count is the only honest clock.
 */
export function skillNagKind(
  fetchRec: { version: number; countAtFetch: number } | undefined,
  currentVersion: number,
  turnCount: number,
  decayTurns: number,
): NagKind {
  if (!fetchRec) return 'never';
  if (fetchRec.version !== currentVersion) return 'version';
  if (turnCount - fetchRec.countAtFetch >= decayTurns) return 'decay';
  return null;
}
