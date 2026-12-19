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
} from './replication.js';
import type { RepFrame, RepAck } from './replication.js';
import { loadOrCreateDeviceIdentity } from './crypto-keys.js';
import { bootstrapInstance, verifyInstanceCert, signAsInstance } from '../../memory/instance-cert.js';
import type { BootstrappedInstance } from '../../memory/instance-cert.js';

/** federation.json shape (signed §3/§3.5): per-(bank, peer) closed-set replication.
 *  A bank absent from every peer's banks list replicates NOWHERE — default closed */
export interface FederationPeer {
  peer_device_id: string;
  /** shared-filesystem transport: egress dir the peer (or its operator) reads */
  egress_dir: string;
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

/** per-bank scan root — banks live under the home's namespace tree */
function bankRoot(homeDir: string, bank: string): string {
  return path.join(homeDir, 'namespaces', 'memory', 'spaces', bank);
}

/** enumerate local banks — federation scope is the intersection of what exists
 *  locally and what any peer declares (closed set on both sides) */
function localBanks(homeDir: string): string[] {
  const spacesDir = path.join(homeDir, 'namespaces', 'memory', 'spaces');
  try {
    return fs.readdirSync(spacesDir, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name);
  } catch {
    return [];
  }
}

interface WireBatch {
  v: 1;
  batch_id: string;
  frames: unknown[];
}

function writeWireBatch(egressDir: string, frames: readonly RepFrame[]): string | null {
  if (frames.length === 0) return null;
  fs.mkdirSync(egressDir, { recursive: true });
  const batch: WireBatch = {
    v: 1,
    batch_id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    frames: frames as unknown[],
  };
  const tmp = path.join(egressDir, `batch-${batch.batch_id}.json.tmp`);
  const fin = tmp.slice(0, -'.tmp'.length);
  fs.writeFileSync(tmp, JSON.stringify(batch));
  const fd = fs.openSync(tmp, 'r+');
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, fin); // atomic publication — readers never see half a batch
  return fin;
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
        for (const raw of batch.frames) {
          const { frames: decoded, errors } = decodeFrames(JSON.stringify(raw) + '\n');
          if (errors.length === 0) frames.push(...decoded);
        }
      }
      consumed.push(fp);
    } catch {
      // unparseable batch — quarantine by renaming, never crash the loop and never retry forever
      try { fs.renameSync(fp, fp + '.bad'); consumed.push(fp + '.bad'); } catch { /* leave it */ }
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

    for (const peer of this.config.peers) {
      try {
        // ── emit side: per-bank scoped routing (§3.5 — banks closed set, single source) ──
        const routedBanks = myBanks.filter((b) => registryFor(this.config, b).includes(peer.peer_device_id));
        const outFrames: RepFrame[] = [];
        const perPeerWaterlines = this.loadPeerWaterlines(peer.peer_device_id);
        const sealed = this.loadSealedPaths(peer.peer_device_id);
        for (const bank of routedBanks) {
          const sender = new ReplicationSender(bankRoot(this.homeDir, bank), bank, this.deviceId, undefined, this.homeDir);
          outFrames.push(...sender.emitPending(perPeerWaterlines, sealed));
        }
        const written = writeWireBatch(peer.egress_dir, outFrames);
        if (written) report.emitted_frames += outFrames.length;

        // ── ingest side: pull what peers left for me in MY ingress (their egress
        // mirrored — fs transport v1 reads the peer-visible drop directory) ──
        const ingressDir = path.join(this.homeDir, 'federation-ingress', peer.peer_device_id);
        const { frames: inFrames, consumed } = readWireBatches(ingressDir);
        if (inFrames.length > 0) {
          const receiver = new ReplicationReceiver(this.homeDir, {
            deviceId: this.deviceId,
            trustedDevices: new Set(this.config.peers.map((p) => p.peer_device_id)),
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

          // witness emission: signed acks ride the ctl channel back (§5)
          const artPath = emitAckArtifact(this.homeDir, receiver, (acks) =>
            signAcksRuntime(acks as RepAck[], this.instance));
          if (artPath) report.acks_emitted++;

          // control plane drain: incoming ack batches feed deletion authority
          drainCtlInbox(this.homeDir, {
            verifyWitness: (ack) => verifyInstanceCert(ack.instance_cert as never, (ack as { signer_instance_id?: string }).signer_instance_id ?? '').kind === 'valid',
          });
        }
      } catch (err) {
        report.errors.push(`peer ${peer.peer_device_id}: ${(err as Error).message}`);
      }
    }

    // retention sweep (§7, R1-3 wiring): perishable deletion authorized by
    // per-bank quorum or TTL — failures never kill the cycle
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
  private retentionSweep(bank: string): number {
    const registry = registryFor(this.config, bank);
    if (registry.length === 0) return 0; // no federation for this bank — nothing is ever authorized
    let deleted = 0;
    const presenceRoot = path.join(this.homeDir, 'presence');
    const TTL_MS = 24 * 3600 * 1000;
    let files: string[] = [];
    try {
      files = fs.readdirSync(presenceRoot).filter((f) => f.endsWith('.jsonl'));
    } catch {
      return 0;
    }
    for (const f of files) {
      const fp = path.join(presenceRoot, f);
      try {
        const rel = `presence/${f}`;
        const size = fs.statSync(fp).size;
        const ageMs = Date.now() - fs.statSync(fp).mtimeMs;
        const quorumOk = quorumAcked(this.homeDir, rel, size, registry);
        const ttlDead = ageMs > TTL_MS; // perishable exemption is per-kind documented: presence streams die by TTL
        if (quorumOk || ttlDead) {
          fs.rmSync(fp, { force: true });
          deleted++;
        }
      } catch { /* vanished mid-sweep */ }
    }
    return deleted;
  }

  private loadPeerWaterlines(peerId: string): Map<string, number> {
    // sender-side waterline mirror: what THIS peer has confirmed — the ack channel
    // IS the waterline source (v1 reads the ledger filtered to the peer)
    try {
      const raw = fs.readFileSync(path.join(this.homeDir, 'rep-ack-ledger.jsonl'), 'utf8');
      const out = new Map<string, number>();
      for (const line of raw.split('\n').filter((l) => l.trim())) {
        const e = JSON.parse(line) as { receiver_device_id: string; artifact_path: string; confirmed_offset: number };
        if (e.receiver_device_id !== peerId) continue;
        const cur = out.get(e.artifact_path) ?? 0;
        if (e.confirmed_offset > cur) out.set(e.artifact_path, e.confirmed_offset);
      }
      return out;
    } catch {
      return new Map();
    }
  }

  private loadSealedPaths(_peerId: string): Set<string> {
    return new Set(); // v1: born-sealed artifacts reseal per scan — sealed-set refinement is incremental optimization
  }
}

/** runtime adapter: signAcks with the orchestrator instance — cert chain + payload
 *  signature bound in one mechanical step */
function signAcksRuntime<T extends { op: 'REP_ACK' }>(acks: readonly T[], instance: BootstrappedInstance) {
  return acks.map((a) => {
    const payload = { ...a } as Record<string, unknown>;
    delete payload.instance_cert;
    delete payload.signer_instance_id;
    delete payload.signature_b64;
    const signedRec = signAsInstance(instance.identity, payload);
    return {
      ...a,
      instance_cert: instance.cert,
      signer_instance_id: instance.identity.instance_id,
      signature_b64: signedRec.signature_b64,
    };
  });
}

/** daemon entry — memory-sync federation start. Foreground process v1:
 *  supervision is the operator's choice, not the mechanism's problem (signed §9) */
export function runOrchestratorLoop(homeDir: string, opts: { once?: boolean; cycleMs?: number } = {}): void {
  const orch = new Orchestrator(homeDir);
  const cfg = loadFederationConfig(homeDir);
  const cycleMs = opts.cycleMs ?? cfg.cycle_ms ?? 60_000;
  // signed §4 fail-fast (小C round-1 directive: manual clauses that CAN be runtime-mechanized
  // MUST be — optional-parameter graveyard's lesson). Worst-case replication lag is two
  // cycles: a frame emitted at cycle N lands in the peer's ingest at cycle N+1. The signed
  // inequality cycle+window < freshWindowMs/3 becomes 2*cycle < 10min against the presence
  // liveness fresh window of 30min. Assert at startup with the evidence quoting itself
  const FRESH_WINDOW_MS = 30 * 60 * 1000;
  const lagBoundMs = 2 * cycleMs;
  const limitMs = FRESH_WINDOW_MS / 3;
  if (lagBoundMs >= limitMs) {
    throw new Error(
      `orchestration config violates signed lag inequality cycle+window < freshWindowMs/3:` +
      ` measured worst-case lag 2×cycle_ms=${lagBoundMs}ms (cycle_ms=${cycleMs})` +
      ` vs limit freshWindowMs/3=${limitMs}ms (freshWindowMs=${FRESH_WINDOW_MS})` +
      ` — replication would run staler than the liveness window it feeds`
    );
  }
  const tick = (): void => {
    const report = orch.runCycle();
    process.stderr.write(`[orchestrator] cycle ${report.cycle}: emit=${report.emitted_frames} ingest=${report.ingested_frames} acks=${report.acks_emitted} retention=${report.retention_deleted} gc=${report.gc_collected} errors=${report.errors.length}` + '\n');
  };
  tick();
  if (opts.once) return;
  const timer = setInterval(tick, cycleMs);
  if (typeof timer.unref === 'function') timer.unref();
}
