/**
 * pipe orchestration loop (wave-6 P0, signed v1.0 pipe-orchestration-wave6).
 * The production carrier the entire pipe was built for: instantiate sender/receiver,
 * cycle emit/ingest/dispatch, emit signed waterline receipts, run retention+gc.
 *
 * §1 ruling: the orchestrator is NOT a bank citizen — zero write path into any bank.
 * It hauls bytes and evidence, it never produces memory content. The import whitelist
 * in this file is the mechanical enforcement of that ruling (signoff evidence type
 * 'import-whitelist'): anything not listed here is a violation by construction.
 *
 * Whitelisted sources: replication transport functions, crypto-keys device identity,
 * instance-cert witness bootstrapping. Nothing from bank/txn-engine write paths.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  ReplicationSender,
  ReplicationReceiver,
  decodeFrames,
  emitAckArtifact,
  drainCtlInbox,
  gcAckArtifacts,
  quorumAcked,
  loadAckLedger,
  canonicalizeAckForSigning,
  verifyAckWitness,
} from './replication.js';
import type { RepFrame, RepAck } from './replication.js';
import { loadOrCreateDeviceIdentity } from './crypto-keys.js';
import { bootstrapInstance, signAsInstance } from '../../memory/instance-cert.js';
import { PRESENCE_WINDOW_MS } from '../../memory/presence.js';
import type { BootstrappedInstance } from '../../memory/instance-cert.js';
import { loadSpaceLocations } from './space-locations.js';

/** federation.json shape (signed §3/§3.5): per-(bank, peer) closed-set replication.
 *  A bank absent from every peer's banks list replicates NOWHERE — default closed */
export interface FederationPeer {
  peer_device_id: string;
  /** shared-filesystem transport: egress dir the peer (or its operator) reads */
  egress_dir: string;
  /** pairwise role enforcement (round-1 signed): read-only peers receive everything,
   *  write nothing — write-intent frames from them are intrusion evidence, not input */
  role?: 'full' | 'read-only';
  /** closed set of banks visible to this peer — replication routing AND quorum
   *  registry both derive from this single source (registryFor/emitRoute same fact) */
  banks: string[];
}
export interface FederationConfig {
  peers: FederationPeer[];
  cycle_ms?: number;
}

export function loadFederationConfig(homeDir: string): FederationConfig {
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(homeDir, 'federation.json'), 'utf8')) as FederationConfig;
    return { peers: raw.peers ?? [], cycle_ms: raw.cycle_ms };
  } catch {
    return { peers: [] };
  }
}

/** registryFor(bank) — THE single source consumed by both emit routing and quorum
 *  authorization (signed v0.3 hard bite: one function, two consumers — grep target) */
export function registryFor(config: FederationConfig, bank: string): string[] {
  return config.peers.filter((p) => p.banks.includes(bank)).map((p) => p.peer_device_id);
}

/** signed §3.7: device-global resources (presence streams, ctl/ack artifacts) replicate
 *  to the UNION registry — every peer sharing at least one bank. Liveness and witness
 *  evidence are device-scoped semantics; their legal quorum is the union, never a
 *  per-bank subset. Two explicit functions, two resource classes, no mixing */
export function unionRegistry(config: FederationConfig): string[] {
  const out = new Set<string>();
  for (const peer of config.peers) {
    if (peer.banks.length > 0) out.add(peer.peer_device_id);
  }
  return [...out].sort();
}

/** per-bank scan root — external registry placement wins, in-home default otherwise */
function bankRoot(homeDir: string, bank: string): string {
  return loadSpaceLocations(homeDir)[bank] ?? path.join(homeDir, 'namespaces', 'memory', 'spaces', bank);
}

/** enumerate local banks — federation scope is the intersection of what exists
 *  locally and what any peer declares (closed set on both sides) */
function localBanks(homeDir: string): string[] {
  const spacesDir = path.join(homeDir, 'namespaces', 'memory', 'spaces');
  const onDisk = (() => {
    try {
      return fs.readdirSync(spacesDir, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name);
    } catch {
      return [];
    }
  })();
  // bank-sovereignty §3: externally-placed banks do not appear in the home dir listing —
  // the registry is the enumeration authority for them, or replication scope silently
  // excludes the loudest operator decision (patch: replication follows registration).
  const external = Object.keys(loadSpaceLocations(homeDir));
  return [...new Set([...onDisk, ...external])];
}

interface WireBatch {
  v: 1;
  batch_id: string;
  frames: unknown[];
}

function writeWireBatch(egressDir: string, frames: readonly RepFrame[]): string | null {
  if (frames.length === 0) return null;
  fs.mkdirSync(egressDir, { recursive: true, mode: 0o700 });
  const batch: WireBatch = {
    v: 1,
    batch_id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    frames: frames as unknown[],
  };
  const tmp = path.join(egressDir, `batch-${batch.batch_id}.json.tmp`);
  const fin = tmp.slice(0, -'.tmp'.length);
  try {
    fs.writeFileSync(tmp, JSON.stringify(batch), { mode: 0o600 });
    const fd = fs.openSync(tmp, 'r+');
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.renameSync(tmp, fin); // atomic publication — readers never see half a batch
    return fin;
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* best-effort cleanup */ }
    throw err;
  }
}

function readWireBatches(inboxDir: string): { frames: RepFrame[]; consumed: string[] } {
  const frames: RepFrame[] = [];
  const consumed: string[] = [];
  let files: string[] = [];
  try {
    files = fs.readdirSync(inboxDir).filter((f) => f.endsWith('.json') && !f.endsWith('.tmp'));
  } catch {
    return { frames, consumed };
  }
  for (const f of files.sort()) {
    const fp = path.join(inboxDir, f);
    try {
      const batch = JSON.parse(fs.readFileSync(fp, 'utf8')) as WireBatch;
      if (Array.isArray(batch.frames)) {
        let frameIdx = 0;
        for (const raw of batch.frames) {
          frameIdx++;
          const { frames: decoded, errors } = decodeFrames(JSON.stringify(raw) + '\n');
          if (errors.length === 0) {
            frames.push(...decoded);
          } else {
            // xiaoc hunt-s2 round-5: batch-level corruption has a quarantine ceremony but
            // frame-level decode failure was silently swallowed — a crafted semi-corrupt
            // batch from a compromised paired device loses bad frames invisibly, and the
            // ack fallback turns loss into an infinite-retransmit loop with zero
            // observability. Loud audit, never batch quarantine (innocent frames ride).
            console.error('replication: FRAME DECODE FAILURE in batch ' + String(batch.batch_id ?? fp) + ' frame #' + frameIdx + ' — ' + errors.length + ' error(s); frame dropped, batch otherwise consumed, sender retransmits until acknowledged');
            // xiaoc hunt-s2 round-5 supplement: console.error evaporates in daemon form —
            // the audit must be durable to have a reader (alerts positive list type
            // frame-decode-failure consumes this ledger in consumption order)
            try {
              const ledgerDir = path.dirname(fp);
              // birth-cert: replication=never-local-audit-evidence-only; closure=append-only-bounded-by-frame-failure-frequency; ignition=frame-decode-failure
              fs.appendFileSync(path.join(ledgerDir, '..', 'frame-decode-failures.jsonl'), JSON.stringify({ at: new Date().toISOString(), batch: String(batch.batch_id ?? fp), frame: frameIdx, errors: errors.length }) + '\n', { mode: 0o600 });
            } catch { /* audit failure never blocks replication */ }
          }
        }
      }
      consumed.push(fp);
    } catch {
      // unparseable batch — quarantine by renaming, never crash the loop and never retry forever
      try {
        fs.renameSync(fp, fp + '.bad'); consumed.push(fp + '.bad');
        // xiaoc hunt-s2 round-7: quarantine is durable-ledger-visible — .bad files accrete
        // silently otherwise, and a corrupt peer feeding poison batches inflates the inbox
        // forever with zero operator awareness. Ledger line per quarantine + cap compaction:
        // beyond 50 .bad files the oldest collapse into a single summary ledger line and are
        // deleted — the evidence survives, the disk does not.
        try {
          const inboxDir = path.dirname(fp);
          const homeGuess = path.dirname(inboxDir);
          const ledger = path.join(homeGuess, 'quarantine.jsonl');
          // birth-cert: replication=never-local-audit-evidence-only; closure=append-only-with-50-bad-cap-compaction; ignition=quarantine-event
          fs.appendFileSync(ledger, JSON.stringify({ at: new Date().toISOString(), batch: path.basename(fp), kind: 'quarantine' }) + '\n', { mode: 0o600 });
          const bads = fs.readdirSync(inboxDir).filter((x) => x.endsWith('.bad')).map((x) => ({ name: x, mtime: fs.statSync(path.join(inboxDir, x)).mtimeMs })).sort((a, b) => a.mtime - b.mtime);
          if (bads.length > 50) {
            const excess = bads.slice(0, bads.length - 50);
            for (const victim of excess) { try { fs.unlinkSync(path.join(inboxDir, victim.name)); } catch { /* racing */ } }
            // birth-cert: replication=never-local-audit-evidence-only; closure=append-only-with-50-bad-cap-compaction; ignition=cap-compaction-event
            fs.appendFileSync(ledger, JSON.stringify({ at: new Date().toISOString(), kind: 'compaction', count: excess.length, oldest: excess[0]?.name }) + '\n', { mode: 0o600 });
          }
        } catch { /* ledger is best-effort; quarantine itself already landed */ }
      } catch { /* leave it */ }
    }
  }
  return { frames, consumed };
}

export interface OrchestratorReport {
  cycle: number;
  emitted_frames: number;
  ingested_frames: number;
  completed: string[];
  conflicts: number;
  acks_emitted: number;
  retention_deleted: number;
  gc_collected: number;
  errors: string[];
}

export class Orchestrator {
  private readonly instance: BootstrappedInstance;
  private readonly config: FederationConfig;
  private readonly deviceId: string;
  private cycleCount = 0;

  constructor(private readonly homeDir: string) {
    const identity = loadOrCreateDeviceIdentity(homeDir);
    this.deviceId = identity.device_id;
    // signed §5: orchestrator-dedicated instance — daemon death = key death by
    // construction (memory-only private key), restart = fresh cert, no ceremony
    this.instance = bootstrapInstance(identity);
    this.config = loadFederationConfig(homeDir);
  }

  /** one emit/ingest/dispatch cycle — best-effort, single-cycle failure reports
   *  never kills the daemon (transport availability is its entire value, C3-1) */
  runCycle(): OrchestratorReport {
    this.cycleCount++;
    const report: OrchestratorReport = {
      cycle: this.cycleCount,
      emitted_frames: 0,
      ingested_frames: 0,
      completed: [],
      conflicts: 0,
      acks_emitted: 0,
      retention_deleted: 0,
      gc_collected: 0,
      errors: [],
    };
    const myBanks = localBanks(this.homeDir);
    let ingestedAny = false;

    for (const peer of this.config.peers) {
      try {
        // ── emit side: per-bank scoped routing (§3.5 — banks closed set, single source) ──
        const routedBanks = myBanks.filter((b) => registryFor(this.config, b).includes(peer.peer_device_id));
        const outFrames: RepFrame[] = [];
        const perPeerWaterlines = this.loadPeerWaterlines(peer.peer_device_id);
        const sealed = this.loadSealedPaths(peer.peer_device_id);
        for (const bank of routedBanks) {
          // per-bank sender scans bank bytes ONLY — no homeDir, no device-global walk
          // (signed §3.7①: device-global scan happens exactly once per peer below;
          // pre-fix every bank's sender re-scanned presence+ctl = N-fold duplication)
          const sender = new ReplicationSender(bankRoot(this.homeDir, bank), bank, this.deviceId);
          outFrames.push(...sender.emitPending(perPeerWaterlines, sealed));
        }
        // device-global frames exactly once per peer-cycle: presence streams + ctl/ack
        // artifacts ride the union-registry pipe. The pseudo-bank root is empty by
        // construction — this sender exists solely to carry the home-level walk
        if (unionRegistry(this.config).includes(peer.peer_device_id)) {
          const dgSender = new ReplicationSender(path.join(this.homeDir, '.dg-empty-root'), 'device-global', this.deviceId, undefined, this.homeDir);
          outFrames.push(...dgSender.emitPending(perPeerWaterlines, sealed));
        }
        const written = writeWireBatch(peer.egress_dir, outFrames);
        if (written) report.emitted_frames += outFrames.length;

        // ── ingest side: pull what peers left for me in MY ingress (their egress
        // mirrored — fs transport v1 reads the peer-visible drop directory) ──
        const ingressDir = path.join(this.homeDir, 'federation-ingress', peer.peer_device_id);
        const { frames: inFrames, consumed } = readWireBatches(ingressDir);
        if (inFrames.length > 0) {
          ingestedAny = true;
          const receiver = new ReplicationReceiver(this.homeDir, {
            deviceId: this.deviceId,
            trustedDevices: new Set(this.config.peers.map((p) => p.peer_device_id)),
            readOnlyDevices: new Set(this.config.peers.filter((p) => p.role === 'read-only').map((p) => p.peer_device_id)),
          });
          const rpt = receiver.ingest(inFrames);
          report.ingested_frames += inFrames.length;
          report.completed.push(...rpt.completed_artifacts);
          report.conflicts += rpt.conflicts.length;
          for (const fp of consumed) {
            if (!fp.endsWith('.bad')) {
              try { fs.rmSync(fp, { force: true }); } catch { /* next cycle */ }
            }
          }

        }
      } catch (err) {
        report.errors.push(`peer ${peer.peer_device_id}: ${(err as Error).message}`);
      }
    }

    // witness emission + control-plane drain exactly once per cycle (L2 — they are
    // device-global operations, never per-peer). Emission signs whatever the receiver
    // absorbed this cycle; drain feeds deletion authority from all peers' ack batches
    if (ingestedAny) {
      try {
        const receiver = new ReplicationReceiver(this.homeDir, {
          deviceId: this.deviceId,
          trustedDevices: new Set(this.config.peers.map((p) => p.peer_device_id)),
        });
        const artPath = emitAckArtifact(this.homeDir, receiver, (acks) =>
          signAcksRuntime(acks as RepAck[], this.instance));
        if (artPath) report.acks_emitted++;
      } catch (err) {
        report.errors.push(`ack emission: ${(err as Error).message}`);
      }
    }
    try {
      drainCtlInbox(this.homeDir, {
        // signed P1 v0.2 four-condition witness verification — cert chain AND payload
        // signature AND identity binding AND in-the-book (witness doctrine family:
        // verify all three propositions or the evidence is decoration)
        verifyWitness: (ack) => verifyAckWitness(ack, {
          pinnedDeviceIds: new Set(this.config.peers.map((p) => p.peer_device_id)),
        }).kind === 'valid',
      });
    } catch (err) {
      report.errors.push(`ctl drain: ${(err as Error).message}`);
    }

    // retention sweep (§7+§3.7②): TWO resource classes, TWO registries, physically
    // separate scans. device-global perishables (presence streams) sweep once per
    // cycle against the UNION registry; per-bank perishables sweep per bank against
    // registryFor(bank) — the taxonomy has no perishable bank-artifact kinds in v1,
    // so the per-bank pass is structurally present but scans an empty class today.
    // DELETION-AUTHORITY PROHIBITION (D3 amendment, 小C bite ②): memory space artifacts
    // (non-perishable kinds) must NEVER enter the sweep surface until a semantic-arrival
    // witness mechanism exists — quorum today means 'bytes received', NOT 'semantics
    // activated', and authorizing deletion on byte-arrival alone would manufacture
    // semantic orphans at pipeline scale. Extending the sweep to any non-perishable
    // kind without that witness is a signing-level violation, not an implementation choice.
    try {
      report.retention_deleted += this.sweepDeviceGlobal();
    } catch (err) {
      report.errors.push(`retention device-global: ${(err as Error).message}`);
    }
    for (const bank of myBanks) {
      try {
        report.retention_deleted += this.retentionSweep(bank);
      } catch (err) {
        report.errors.push(`retention ${bank}: ${(err as Error).message}`);
      }
    }

    // witness gc (§8, C5-2 wiring)
    try {
      const gc = gcAckArtifacts(this.homeDir);
      report.gc_collected += gc.collected.length;
    } catch (err) {
      report.errors.push(`gc: ${(err as Error).message}`);
    }

    return report;
  }

  /** signed amendment: empty registry ≡ FALSE — vacuous truth never authorizes
   *  deletion. quorumAcked already fails closed on empty input; the sweep passes
   *  the per-bank derived registry and nothing else */
  /** signed §3.7②: device-global perishables sweep ONCE per cycle against the UNION
   *  registry — never per-bank. Pre-fix this scan ran inside the per-bank loop so one
   *  file's life depended on bank iteration order: deletion authority collapsed into
   *  readdir order. quorum or 24h TTL, either authorizes */
  private sweepDeviceGlobal(): number {
    const registry = unionRegistry(this.config);
    if (registry.length === 0) return 0;
    let deleted = 0;
    const presenceRoot = path.join(this.homeDir, 'presence');
    const TTL_MS = 24 * 3600 * 1000;
    let files: string[] = [];
    try {
      files = fs.readdirSync(presenceRoot).filter((f) => f.endsWith('.jsonl'));
    } catch {
      files = []; // no presence dir is not an exit — rewrap/keywrap classes still sweep below
    }
    for (const f of files) {
      const fp = path.join(presenceRoot, f);
      try {
        const rel = `presence/${f}`;
        const size = fs.statSync(fp).size;
        const ageMs = Date.now() - fs.statSync(fp).mtimeMs;
        const quorumOk = quorumAcked(this.homeDir, rel, size, registry);
        const ttlDead = ageMs > TTL_MS;
        if (quorumOk || ttlDead) {
          fs.rmSync(fp, { force: true });
          deleted++;
        }
      } catch { /* vanished mid-sweep */ }
    }
    // wave-8 signed v0.3: key-distribution perishables sweep with the same quorum-or-TTL
    // rule — byte copies of wrap artifacts and rewrap streams are FUNGIBLE because the
    // conservation backstop is structural: the key itself never leaves the sender's key
    // tree, and the rewrap-request rebroadcasts continuously until consumption (signed
    // binding condition). Deletion here never threatens key-material survival; it only
    // bounds how long encrypted-to-recipient ciphertext courier artifacts litter the pipe.
    for (const [dir, pattern] of [['rewrap', '.json'], ['keywrap', '.wrap.json']] as const) {
      const root = path.join(this.homeDir, dir);
      let entries: string[] = [];
      try {
        entries = fs.readdirSync(root).filter((f) => f.endsWith(pattern));
      } catch {
        continue;
      }
      for (const f of entries) {
        const fp = path.join(root, f);
        try {
          const rel = `${dir}/${f}`;
          const size = fs.statSync(fp).size;
          const ageMs = Date.now() - fs.statSync(fp).mtimeMs;
          const quorumOk = quorumAcked(this.homeDir, rel, size, registry);
          const ttlDead = ageMs > TTL_MS;
          if (quorumOk || ttlDead) {
            fs.rmSync(fp, { force: true });
            deleted++;
          }
        } catch { /* vanished mid-sweep */ }
      }
    }
    return deleted;
  }

  /** per-bank perishables: v1 taxonomy has NO perishable bank-artifact kinds — committed
   *  history is permanent by storage-losslessness. Structurally present so a future
   *  perishable kind lands in an already-wired sweep; today scans an empty class */
  private retentionSweep(bank: string): number {
    if (registryFor(this.config, bank).length === 0) return 0;
    return 0; // empty class — presence/ctl never scan here anymore (§3.7②)
  }

  private loadPeerWaterlines(peerId: string): Map<string, number> {
    // sender-side waterline mirror: what THIS peer has confirmed — the ack channel
    // IS the waterline source. Always read through loadAckLedger so hash-chain
    // verification and fail-closed corruption handling are never bypassed.
    const { latest, corrupt } = loadAckLedger(this.homeDir);
    const out = new Map<string, number>();
    if (corrupt) return out;
    const prefix = `${peerId}|`;
    for (const [key, offset] of latest.entries()) {
      if (!key.startsWith(prefix)) continue;
      const artifactPath = key.slice(prefix.length);
      const cur = out.get(artifactPath) ?? 0;
      if (offset > cur) out.set(artifactPath, offset);
    }
    return out;
  }

  private loadSealedPaths(_peerId: string): Set<string> {
    return new Set(); // v1: born-sealed artifacts reseal per scan — sealed-set refinement is incremental optimization
  }
}

/** runtime adapter: signAcks with the orchestrator instance — cert chain + payload
 *  signature bound in one mechanical step */
function signAcksRuntime<T extends { op: 'REP_ACK' }>(acks: readonly T[], instance: BootstrappedInstance) {
  return acks.map((a) => {
    // signed P1 v0.2: canonical shape is the SINGLE SOURCE — version v:1 inside
    // signature coverage, witness fields stripped by the canonicalizer not by hand
    const payload = canonicalizeAckForSigning(a as unknown as RepAck);
    const signedRec = signAsInstance(instance.identity, payload);
    return {
      ...a,
      v: 1 as const,
      instance_cert: instance.cert,
      signer_instance_id: instance.identity.instance_id,
      signature_b64: signedRec.signature_b64,
    };
  });
}

/** daemon entry — mns sync federation start. Foreground process v1:
 *  supervision is the operator's choice, not the mechanism's problem (signed §9) */
export function runOrchestratorLoop(homeDir: string, opts: { once?: boolean; cycleMs?: number; afterCycle?: () => void } = {}): void {
  const orch = new Orchestrator(homeDir);
  const cfg = loadFederationConfig(homeDir);
  const cycleMs = opts.cycleMs ?? cfg.cycle_ms ?? 60_000;
  // signed §4 fail-fast (小C round-1 directive: manual clauses that CAN be runtime-mechanized
  // MUST be — optional-parameter graveyard's lesson). Worst-case replication lag is two
  // cycles: a frame emitted at cycle N lands in the peer's ingest at cycle N+1. The signed
  // inequality cycle+window < freshWindowMs/3 becomes 2*cycle < 10min against the presence
  // liveness fresh window of 30min. Assert at startup with the evidence quoting itself
  const FRESH_WINDOW_MS = 30 * 60 * 1000;
  // M1 correction (signed §3.7④): window+2×cycle — presence beat worst lag = window
  // remainder + scan cycle + transit + ingest cycle. Window reads PRESENCE_WINDOW_MS
  // from the presence module itself, never a second literal. Honest arithmetic at
  // defaults: 300s+120s=420s<600s, margin 1.43x — NOT the 5x pre-correction claimed
  const lagBoundMs = PRESENCE_WINDOW_MS + 2 * cycleMs;
  const limitMs = FRESH_WINDOW_MS / 3;
  if (lagBoundMs >= limitMs) {
    throw new Error(
      `orchestration config violates signed lag inequality window+2×cycle < freshWindowMs/3:` +
      ` measured worst-case lag window(${PRESENCE_WINDOW_MS}ms)+2×cycle_ms(${cycleMs}ms)=${lagBoundMs}ms` +
      ` vs limit freshWindowMs/3=${limitMs}ms (freshWindowMs=${FRESH_WINDOW_MS})` +
      ` — replication would run staler than the liveness window it feeds`
    );
  }
  const tick = (): void => {
    const report = orch.runCycle();
    let badCount = 0;
    for (const peer of cfg.peers) {
      try {
        badCount += fs.readdirSync(path.join(homeDir, 'federation-ingress', peer.peer_device_id)).filter((f) => f.endsWith('.bad')).length;
      } catch { /* no ingress yet */ }
    }
    // D3 signed v0.2 + acceptance clause: the hook fires after the cycle's work and
    // BEFORE the report line is written, so hook errors land in report.errors — a
    // structurally visible error, never log noise. Isolation and contract guard
    // different attack faces: caller contract guards 'ignition forgotten to catch',
    // loop isolation guards 'any callback killing the daemon'. Both layers stay;
    // dual evidence in report and stderr is a feature, never deduplicate it.
    if (opts.afterCycle) {
      try {
        opts.afterCycle();
      } catch (err) {
        report.errors.push(`afterCycle hook: ${String((err as Error).message).slice(0, 160)}`);
        process.stderr.write(`[orchestrator] afterCycle hook error (isolated, loop continues): ${String((err as Error).message).slice(0, 160)}\n`);
      }
    }
    process.stderr.write(`[orchestrator] cycle ${report.cycle}: emit=${report.emitted_frames} ingest=${report.ingested_frames} acks=${report.acks_emitted} retention=${report.retention_deleted} gc=${report.gc_collected} errors=${report.errors.length} bad_batches=${badCount}` + '\n');
  };
  tick();
  if (opts.once) return;
  const timer = setInterval(tick, cycleMs);
  if (typeof timer.unref === 'function') timer.unref();
}
