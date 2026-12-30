/**
 * session-registry — stdio tokenization v0.6 (signed after six adversarial rounds):
 * durable per-process session-token registry for the stdio transport profile.
 *
 * Physical shape (round-5 signed corrections baked in):
 *  - ONE FILE PER PROCESS: session-registry/proc-<key>.jsonl — single-writer means
 *    write races are structurally absent. Process death is the NORMAL stdio lifecycle
 *    (every CLI host conversation is a process), never a trauma — token→bucket mappings
 *    must OUTLIVE their minting process or resume-shaped hosts (claude --resume class)
 *    zombie on every resume, the heaviest wound in the host archaeology matrix.
 *  - append-only JSONL lines, one write() per line; torn-tail tolerance on read
 *    (a half-line can only ever be the last one — dropped, fold continues).
 *  - read = cross-file fold, lock-free.
 *  - ONE TTL SEMANTICS UNIFIES EVERYTHING: every line expires; a file whose youngest
 *    line has expired is whole-file unlinked (self-cleaning — dead processes append
 *    no new lines, so their youngest line naturally ages out). Cleanup is triggered
 *    by CONTENT AGE, never by process-death detection — the destroy-trigger of a
 *    lifecycle machine must never bind to the container's death, only to content age.
 *  - non-replicated home-local runtime state: attribution context is as local as the
 *    machine the process runs on; cross-device resume fractures honestly.
 *
 * Line shapes: { op: 'offer'|'activate'|'use'|'settle'|'fracture', token, at, base?, from?, to? }
 */
import fs from 'node:fs';
import path from 'node:path';

export interface RegistryLine {
  op: 'offer' | 'activate' | 'use' | 'settle' | 'fracture';
  token: string;
  at: number;
  base?: string;
  from?: string;
  to?: string;
}

export interface FoldedToken {
  token: string;
  offeredAt?: number;
  activatedAt?: number;
  base?: string;
  lastUsed: number;
  settled: boolean;
  expired: boolean;
}

export class SessionRegistry {
  readonly dir: string | null;
  readonly file: string | null;
  readonly processKey: string;
  readonly ttlMs: number;

  constructor(homeDir: string | null, processKey: string, ttlMs: number) {
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(processKey) || processKey.includes('..')) {
      throw new Error(`SessionRegistry: invalid processKey '${processKey}'`);
    }
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
      throw new Error(`SessionRegistry: ttlMs must be a positive finite number (got ${String(ttlMs)})`);
    }
    this.processKey = processKey;
    this.ttlMs = ttlMs;
    this.dir = homeDir ? path.join(homeDir, 'session-registry') : null;
    this.file = this.dir ? path.join(this.dir, `proc-${processKey}.jsonl`) : null;
    if (this.dir) {
      try { fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 }); } catch { /* append will retry */ }
    }
  }

  /** append one line to THIS process's file — the only write shape that exists.
   *  failure is delay-never-death: the in-memory runtime state is authoritative for
   *  the live process; the file is the cross-process/cross-death lifeline. */
  append(line: RegistryLine): void {
    if (!this.file) return;
    // birth-cert: replication=never-home-local-runtime-attribution-state (as local as the
    // machine the process runs on — cross-device replication would make tokens cluster-global
    // and resume semantics meaningless); closure=append-only-jsonl-per-process, volume bounded
    // by TTL+youngest-line-expiry whole-file reap (self-cleaning by content age, never by
    // container death); ignition=session lifecycle events of this process only (single writer).
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true, mode: 0o700 });
      fs.appendFileSync(this.file, JSON.stringify(line) + '\n', { mode: 0o600 });
    } catch { /* persistence failure degrades to in-memory honesty for this process lifetime */ }
  }

  /** parse one file's lines tolerantly — torn tail dropped, malformed lines skipped. */
  private parseFile(filePath: string): RegistryLine[] {
    try {
      const out: RegistryLine[] = [];
      const lines = fs.readFileSync(filePath, 'utf8').split('\n');
      for (let i = 0; i < lines.length; i++) {
        const raw = lines[i];
        if (!raw.trim()) continue;
        try {
          const parsed: unknown = JSON.parse(raw);
          if (
            parsed &&
            typeof parsed === 'object' &&
            !Array.isArray(parsed) &&
            typeof (parsed as RegistryLine).token === 'string' &&
            typeof (parsed as RegistryLine).at === 'number' &&
            Number.isFinite((parsed as RegistryLine).at) &&
            typeof (parsed as RegistryLine).op === 'string'
          ) {
            out.push(parsed as RegistryLine);
          }
        } catch {
          // torn-tail/malformed — append-only artifacts never edit history, just skip
        }
      }
      return out;
    } catch {
      return [];
    }
  }

  private listFiles(): string[] {
    if (!this.dir) return [];
    try {
      return fs.readdirSync(this.dir)
        .filter((f) => /^proc-.+\.jsonl$/.test(f))
        .map((f) => path.join(this.dir!, f));
    } catch {
      return [];
    }
  }

  /** cross-file fold with TTL lazy-sweep (reading IS the verdict — expired lines
   *  count as absent whether or not they are ever physically reaped). */
  fold(now: number = Date.now()): Map<string, FoldedToken> {
    const out = new Map<string, FoldedToken>();
    for (const file of this.listFiles()) {
      for (const line of this.parseFile(file)) {
        if (now - line.at > this.ttlMs) continue; // TTL lazy-sweep: expired lines are absent
        const cur = out.get(line.token) ?? { token: line.token, lastUsed: 0, settled: false, expired: false };
        switch (line.op) {
          case 'offer':
            cur.offeredAt = Math.max(cur.offeredAt ?? 0, line.at);
            cur.lastUsed = Math.max(cur.lastUsed, line.at);
            break;
          case 'activate':
            cur.activatedAt = Math.max(cur.activatedAt ?? 0, line.at);
            if (line.base) cur.base = line.base;
            cur.lastUsed = Math.max(cur.lastUsed, line.at);
            break;
          case 'use':
            cur.lastUsed = Math.max(cur.lastUsed, line.at);
            // xiaoc implementation-review bite ③: use lines carry base as activation
            // re-assertion — correctness must never ride the coincidence of base-naming
            // determinism. An activate line expiring mid-conversation (sessions live past
            // TTL by definition of active use) must not degrade the fold to offeredOnly:
            // use lines are only ever written for ACTIVATED tokens, so a use-line-with-base
            // within TTL IS live activation evidence, no luck involved.
            if (line.base) {
              cur.base = line.base;
              cur.activatedAt = Math.max(cur.activatedAt ?? 0, line.at);
            }
            break;
          case 'settle':
            cur.settled = true;
            break;
          case 'fracture':
            // fracture lines document lineage token->token; the NEW token carries its own
            // activate line, so the fold only needs the lineage for audit — nothing to merge here
            break;
        }
        out.set(line.token, cur);
      }
    }
    return out;
  }

  /** youngest-line-expiry file reap: a file whose youngest line is older than the TTL
   *  is whole-file unlinked — one atomic unlink, never a rewrite inside a shared file.
   *  ONLY ever touches files whose content is fully dead; live processes always have
   *  fresh lines (use lines ride every turn), so misreap is impossible by construction. */
  reapDeadFiles(now: number = Date.now()): { reaped: number } {
    let reaped = 0;
    for (const file of this.listFiles()) {
      if (file === this.file) continue; // own file is alive by construction — this process just wrote or is about to
      const lines = this.parseFile(file);
      if (lines.length === 0) {
        // xiaoc implementation-review bite ④: appendFileSync create+write is not one
        // atomic operation — a peer process can be BETWEEN open() and the first write
        // right now, and reaping its brand-new empty file silently decapitates its
        // attribution lifeline. Zero-parse must therefore be age-gated: an empty file
        // younger than the grace window is a birth in progress, never dead weight.
        try {
          const st = fs.statSync(file);
          if (now - st.mtimeMs > 30_000) {
            fs.unlinkSync(file);
            reaped += 1;
          }
        } catch { /* next sweep retries */ }
        continue;
      }
      let youngest = -Infinity;
      for (const l of lines) {
        if (l.at > youngest) youngest = l.at;
      }
      if (now - youngest > this.ttlMs) {
        try { fs.unlinkSync(file); reaped += 1; } catch { /* concurrent readers tolerate — unlink is atomic, they either saw it or not */ }
      }
    }
    return { reaped };
  }
}
