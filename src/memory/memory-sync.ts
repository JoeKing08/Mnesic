#!/usr/bin/env node
/**
 * mns sync — thin operator CLI over the sync-package + key-wrap machinery.
 *
 * Blackboard-model prerequisite (charter §12): multi-machine memory sync must have an
 * operator entry point; the library functions in profile/local-offline/sync-package.ts
 * and memory/bank.ts are API-only. This file is application-layer glue — zero new
 * machinery, zero core/profile changes.
 *
 * Usage:
 *   node dist/src/memory/memory-sync.js device --home ~/.mns
 *     Print this device's device_id + encryption public key (exchange out-of-band).
 *   node dist/src/memory/memory-sync.js export --home ~/.mns --out <dir>
 *       [--target-device <id> --recipient-pub <spki-b64>] [--skip-manifest <file>]
 *     Export sync package; optionally write X25519-wrapped memory keys for the target
 *     device into the sibling <out>-wraps/*.wrap.json (raw keys never leave device).
 *     Wraps must not live inside the package — import validation treats unknown pieces
 *     as unexpected and fails the whole package.
 *   node dist/src/memory/memory-sync.js import --home ~/.mns --pkg <dir>
 *     Import sync package (verified, idempotent), then apply any wrapped keys in the
 *     package targeted at this device.
 */
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import { LocalOfflineEngine } from '../profile/local-offline/txn-engine.js';
import { openSqliteDatabase } from '../profile/local-offline/sqlite-adapter.js';
import { exportSyncPackage, importSyncPackage } from '../profile/local-offline/sync-package.js';
import { runActivationScan, genesisAssessment, recordGenesisCeremony, activationIgnition } from './activation.js';
import { memoryRegistry, MEMORY_NAMESPACE } from './schema.js';
import { erasurePetitionBinding, MemoryBank } from './bank.js';
import { loadSpacesMeta } from './mcp-server.js';
import { createInvite, consumeInvite, completePairing, loadClusterPeers , localEndpointCandidates } from './cluster.js';
import { startClusterBridge } from './cluster-net.js';
import { keyDistributionCycle } from './rewrap.js';
import { StreamStore } from './stream-store.js';
import { relocateMemory, resumeRelocations } from './relocate.js';
import { exportPlaybooksToDir } from './playbooks.js';
import { exportProvenanceSyncTuples, importProvenanceSyncTuples, type ProvenanceSyncTuple } from './provenance-index.js';
import { loadSpaceLocations, saveSpaceLocations } from '../profile/local-offline/space-locations.js';

// ─── wave-8 hole-A: export-side wrap destruction obligation registry ──────────
// Shape: one JSON registry per home dir. Entries never auto-expire into destruction —
// timeout WARNS only (signed v0.3: blind destruction trades leak risk for availability
// annihilation, and availability loss is the less reversible direction).
interface DestructionObligation {
  wrap_dir: string;
  wrap_count: number;
  exported_at: string;
  cleared_at: string | null;
}

function obligationRegistryPath(homeDir: string): string {
  return path.join(homeDir, 'wrap-destruction-obligations.json');
}

function destructionObligations(homeDir: string): DestructionObligation[] {
  try {
    return JSON.parse(fs.readFileSync(obligationRegistryPath(homeDir), 'utf8')) as DestructionObligation[];
  } catch {
    return [];
  }
}

function writeFileAtomic(filePath: string, content: string, mode = 0o600): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  try {
    fs.writeFileSync(tmp, content, { mode });
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* best-effort cleanup */ }
    throw err;
  }
}

function writeObligations(homeDir: string, entries: DestructionObligation[]): void {
  writeFileAtomic(obligationRegistryPath(homeDir), JSON.stringify(entries, null, 2));
}

function registerDestructionObligation(homeDir: string, wrapDir: string, wrapCount: number): void {
  const entries = destructionObligations(homeDir);
  entries.push({ wrap_dir: wrapDir, wrap_count: wrapCount, exported_at: new Date().toISOString(), cleared_at: null });
  writeObligations(homeDir, entries);
}

function markObligationCleared(homeDir: string, wrapDir: string): void {
  const entries = destructionObligations(homeDir);
  for (const e of entries) {
    if (e.wrap_dir === wrapDir && !e.cleared_at) e.cleared_at = new Date().toISOString();
  }
  writeObligations(homeDir, entries);
}

/** overwrite+unlink every wrap artifact in the directory — same discipline as shredKey:
 * logical unrecoverability through every read path. Returns the destroyed count. */
function destroyWrapArtifacts(wrapDir: string): number {
  if (!fs.existsSync(wrapDir)) return 0;
  let n = 0;
  for (const f of fs.readdirSync(wrapDir)) {
    if (!f.endsWith('.wrap.json')) continue;
    const fp = path.join(wrapDir, f);
    try {
      const size = fs.statSync(fp).size;
      fs.writeFileSync(fp, crypto.randomBytes(size));
      fs.unlinkSync(fp);
      n++;
    } catch {
      // best-effort-complete: one poisoned artifact never shields the rest
    }
  }
  try {
    if (fs.readdirSync(wrapDir).length === 0) fs.rmdirSync(wrapDir);
  } catch { /* hygiene debris is not fatal */ }
  return n;
}

/** stale-obligation warning sweep: any entry older than 24h prints loud. NEVER destroys. */
function warnStaleObligations(homeDir: string): void {
  const stale = destructionObligations(homeDir).filter(
    (e) => !e.cleared_at && Date.now() - Date.parse(e.exported_at) > 24 * 3600_000,
  );
  for (const e of stale) {
    console.error(`STALE WRAP OBLIGATION: ${e.wrap_dir} exported ${e.exported_at} — ${e.wrap_count} live key copies older than 24h make forget reversible. Confirm the recipient and run export-clean, or the erasure doctrine stays breached. (Warning only — blind destruction is a signed non-option.)`);
  }
}

import { pinTrustedDeviceKey, canonicalObjectHash, verifyCanonicalObjectSignature, loadOrCreateDeviceIdentity, loadTrustedDeviceKeys, saveTrustedDeviceKeys } from '../profile/local-offline/crypto-keys.js';
import { ensurePrekeyPoolPublished } from './prekey-store.js';
import { issueTrustTransition } from '../profile/local-offline/trust-evidence.js';
import { pinTrustedAdminRoot } from '../profile/local-offline/trust-evidence.js';
import type { WrappedMemoryKey } from './keywrap.js';
import { memoryAfterCycleFactory } from './after-cycle.js';

function arg(args: string[], name: string): string | undefined {
  const i = args.indexOf(`--${name}`);
  if (i < 0 || i + 1 >= args.length) return undefined;
  const val = args[i + 1];
  return val.startsWith('--') ? undefined : val;
}

const RESERVED_SPACE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function assertSafeSpaceId(space: string, flagName = '--space'): void {
  if (
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(space) ||
    space === '.' ||
    space === '..' ||
    space.includes('..') ||
    RESERVED_SPACE_KEYS.has(space)
  ) {
    fail(`invalid ${flagName} '${space}' — must be a safe single-segment identifier`);
  }
}

function parsePortArg(raw: string | undefined, defaultPort: number, flagName = '--port'): number {
  if (raw === undefined) return defaultPort;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    fail(`invalid ${flagName} '${raw}' — must be an integer between 1 and 65535`);
  }
  return n;
}

function openBank(homeDir: string, space?: string): { engine: LocalOfflineEngine; bank: MemoryBank } {
  const engine = new LocalOfflineEngine({ homeDir, registry: memoryRegistry() });
  // bank-sovereignty §5-2: crash replay — open relocate intents resume forward at every
  // startup. loud failure surface: a stuck intent must be operator-visible, never silent.
  try {
    const rr = resumeRelocations(engine);
    if (rr.resumed > 0) console.error(`mns: resumed ${rr.resumed} interrupted relocation(s) to completion`);
    for (const f of rr.failed) console.error(`mns: RELOCATION INTENT ${f.op_id} STUCK — ${f.error} (ledger: relocate-ledger.jsonl — inspect before retrying)`);
  } catch { /* replay failure never blocks the CLI itself */ }
  return { engine, bank: new MemoryBank(engine, { spaceId: space ?? "bank" }) };
}

function fail(msg: string): never {
  console.error(`mns sync: ${msg}`);
  process.exit(1);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const verb = args[0];
  const home = arg(args, 'home') ?? path.join(os.homedir(), '.mns');
  if (!verb) {
    console.log('usage: mns sync <init|device|export|export-clean|import|pin|pin-admin-root|activate|attest|presence> [--home <dir>] (default ~/.mns) [--out dir] [--pkg dir] [--target-device id] [--recipient-pub b64] [--skip-manifest file] [--wraps dir] [--auth-file json] [--pin-file json]');
    process.exit(0);
  }
  if (!['init', 'device', 'export', 'export-clean', 'export-playbooks', 'import', 'pin', 'pin-admin-root', 'activate', 'attest', 'presence', 'federation', 'remote-init', 'gui', 'stream-clean', 'stream-consume', 'stream-scan', 'dump', 'relocate', 'rehome', 'adopt', 'split', 'merge', 'verify-split', 'retire', 'unretire', 'invite', 'pair', 'pair-complete', 'cluster-serve', 'cluster-status', 'revoke-key', 'bank-visibility', 'alerts', 'fed-edit'].includes(verb)) fail(`unknown verb: ${verb}`);
  // wave-8: stale wrap-destruction obligations print on every invocation — the warning
  // surface is mechanical, closure remains the operator's ritual (export-clean).
  warnStaleObligations(home);

  if (verb === 'adopt') {
    // bank-sovereignty §4 adoption ceremony: unilateral fencing takeover for a copied/moved home.
    // The zombie-split-brain shape: the same device identity committing on two machines at once.
    // Old machine dead-or-alive is IRRELEVANT by design (round-1 bite-6: the ceremony must not
    // depend on the old machine cooperating — reinstalled OS means the old one is simply gone).
    const idFile = path.join(home, 'device-identity');
    const keysDir = path.join(home, 'memory-keys');
    const spacesRoot = path.join(home, 'namespaces', 'memory', 'spaces');
    const inventory: string[] = [];
    if (!fs.existsSync(idFile) && !fs.existsSync(`${idFile}.json`)) inventory.push('device-identity MISSING — this is not an adoptable home');
    if (!fs.existsSync(keysDir)) inventory.push('memory-keys MISSING — memories present would be undecryptable shells');
    const spacesOnDisk = fs.existsSync(spacesRoot) ? fs.readdirSync(spacesRoot, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name) : [];
    const external = Object.keys(loadSpaceLocations(home));
    const allSpaces = [...new Set([...spacesOnDisk, ...external])];
    if (allSpaces.length === 0) inventory.push('no memory banks found — nothing to adopt');
    if (inventory.length > 0) {
      console.error('adoption preflight FAILED:');
      for (const line of inventory) console.error(`  - ${line}`);
      process.exit(1);
    }
    console.log(`adoption preflight: device identity present, keys present, banks: ${allSpaces.join(', ')}`);
    if (args.includes('--dry-run')) {
      // preflight-only mode for the GUI wizard: report what WOULD be adopted, touch nothing
      console.log('dry-run: no fencing writes performed — rerun without --dry-run to execute the takeover');
      return;
    }
    // fencing takeover: bump every bank's global fencing epoch by a wide margin — any zombie
    // instance still holding the old epoch fails its next commit loudly (stale fencing_epoch),
    // and the takeover is unilateral: no cooperation from the old machine needed.
    const locations = loadSpaceLocations(home);
    let bumped = 0;
    for (const space of allSpaces) {
      const root = Object.hasOwn(locations, space) ? locations[space] : path.join(spacesRoot, space);
      const dbPath = path.join(root, 'state.sqlite');
      if (!fs.existsSync(dbPath)) { console.error(`  - ${space}: state.sqlite absent at ${root} — skipped loudly`); continue; }
      const db = openSqliteDatabase(dbPath);
      try {
        db.prepare("INSERT INTO meta(key, value) VALUES ('global_fencing_epoch', '0') ON CONFLICT(key) DO NOTHING").run();
        const row = db.prepare("SELECT value FROM meta WHERE key = 'global_fencing_epoch'").get() as { value: string };
        // xiaoc hunt-s2 round-10: defensive assert — a pre-corrupted meta value would
        // write NaN as the fencing epoch and amplify the corruption; one line of isFinite
        // turns amplification into a loud stop (corruption containment, never corruption cure)
        if (!Number.isFinite(Number(row.value))) fail(`adopt aborted — global_fencing_epoch meta value is non-numeric ('${row.value}'); the database is pre-corrupted, fix it before any ceremony`);
        const next = Number(row.value) + 1000;
        db.prepare("UPDATE meta SET value = ? WHERE key = 'global_fencing_epoch'").run(String(next));
        bumped += 1;
        console.log(`  - ${space}: fencing epoch ${row.value} -> ${next} (zombie invalidation margin)`);
      } finally { db.close(); }
    }
    console.log(`adoption complete: ${bumped} bank(s) fencing-transferred unilaterally. this machine is now the sole legitimate writer.`);
    console.log('note: if the old machine is still alive and running the daemon, STOP IT — fencing invalidates its future commits but a running zombie is still an operational hazard');
    return;
  }
  if (verb === 'rehome') {
    // bank-sovereignty §3 operator ceremony: re-point a bank at an external location.
    // Conservative shape: copy byte-tree -> verify file count+bytes -> update registry ->
    // retire the source by rename (never delete — operator deletes by hand after inspecting).
    const space = arg(args, 'space');
    const to = arg(args, 'to');
    if (!space) fail('rehome requires --space <spaceId>');
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(space) || space === '.' || space === '..') {
      fail(`invalid --space '${space}' — must be a safe single-segment identifier`);
    }
    if (!to || !path.isAbsolute(to)) fail('rehome requires --to <absolute path> — silent placement is silent loss');
    const locations = loadSpaceLocations(home);
    const currentRoot = path.resolve(locations[space] ?? path.join(home, 'namespaces', 'memory', 'spaces', space));
    const resolvedTo = path.resolve(to);
    const normCmp = (p: string): string => (process.platform === 'win32' ? p.toLowerCase() : p);
    const isSameOrInside = (child: string, parent: string): boolean => {
      const rel = path.relative(normCmp(parent), normCmp(child));
      return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
    };
    if (isSameOrInside(resolvedTo, currentRoot) || isSameOrInside(currentRoot, resolvedTo)) {
      fail(`refused — target ${resolvedTo} overlaps source ${currentRoot} (same path or nested directory would corrupt the bank during copy)`);
    }
    if (!fs.existsSync(currentRoot)) fail(`space '${space}' not found at ${currentRoot} — nothing to move`);
    if (fs.existsSync(resolvedTo) && fs.readdirSync(resolvedTo).length > 0) fail(`target ${resolvedTo} exists and is non-empty — refusing to merge into unknown content`);
    // xiaoc hunt-s2 round-8: rehome of a LIVE bank is a torn-copy machine — sqlite WAL
    // files and jsonl segments copy at different instants mid-write, file+byte counts
    // pass regardless, and the registry then points production at the torn copy while
    // the operator believes the ceremony succeeded. Quieting is mandatory:
    // (a) fresh presence heartbeat or very-recent writes = daemon alive -> REFUSE unless
    //     --yes re-confirms with the risk spelled out;
    // (b) sqlite content-level verification replaces the count-only farce — a checkpoint
    //     plus integrity_check on the COPY proves the bytes are a coherent database,
    //     never just the right number of them.
    const detectActivity = (root: string): string | null => {
      try {
        const thresholdMs = 5000;
        const now = Date.now();
        let recent: string | null = null;
        const walk = (dir: string): void => {
          for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
            const p2 = path.join(dir, e.name);
            if (e.isDirectory()) { walk(p2); continue; }
            try { if (now - fs.statSync(p2).mtimeMs < thresholdMs) recent = recent ?? p2; } catch { /* vanished */ }
          }
        };
        walk(root);
        return recent;
      } catch { return null; }
    };
    const activeFile = detectActivity(currentRoot);
    if (activeFile) {
      if (!args.includes('--yes')) {
        fail(`refused — write activity detected in the source within the last 5s (${activeFile}). A live daemon makes rehome a torn-copy machine: sqlite WAL/jsonl segments copy at different instants and count-verification passes anyway. STOP the daemon first (or re-run with --yes to accept a possibly-torn copy — the copy integrity_check will still run, but a passing check does not prove you lost nothing written mid-copy)`);
      }
      console.error('WARNING: rehome proceeding despite live-write evidence — torn-copy risk accepted by operator; post-copy integrity_check still enforced');
    }
    fs.mkdirSync(to, { recursive: true });
    const countBytes = (root: string): { files: number; bytes: number } => {
      let files = 0, bytes = 0;
      const walk = (dir: string): void => {
        for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
          const p2 = path.join(dir, e.name);
          if (e.isDirectory()) walk(p2);
          else { files += 1; bytes += fs.statSync(p2).size; }
        }
      };
      walk(root);
      return { files, bytes };
    };
    const before = countBytes(currentRoot);
    fs.cpSync(currentRoot, to, { recursive: true });
    const after = countBytes(to);
    if (before.files !== after.files || before.bytes !== after.bytes) {
      fail(`copy verification FAILED — source ${before.files} files/${before.bytes}B vs target ${after.files} files/${after.bytes}B; registry untouched, investigate before retrying`);
    }
    // content-level verification: byte counts pass on torn copies — integrity_check does not
    let sqliteVerified = false;
    const sqliteCopies: string[] = [];
    const findSqlite = (dir: string): void => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const p2 = path.join(dir, e.name);
        if (e.isDirectory()) findSqlite(p2);
        else if (e.name === 'state.sqlite') sqliteCopies.push(p2);
      }
    };
    findSqlite(to);
    for (const dbPath of sqliteCopies) {
      try {
        const db = openSqliteDatabase(dbPath, { readOnly: true });
        try {
          const rows = db.prepare('PRAGMA integrity_check').all() as Array<{ integrity_check?: string }>;
          const verdict = rows[0]?.integrity_check ?? '';
          if (verdict !== 'ok') fail(`copy content verification FAILED — sqlite integrity_check on ${dbPath}: ${verdict}. The copy is torn; registry untouched, investigate before retrying`);
          else sqliteVerified = true;
        } finally {
          db.close();
        }
      } catch (err) {
        if ((err as Error).message.includes('content verification FAILED')) throw err;
        fail(`copy content verification FAILED — cannot open sqlite copy ${dbPath}: ${(err as Error).message}. The copy is suspect; registry untouched`);
      }
    }
    locations[space] = resolvedTo;
    saveSpaceLocations(home, locations);
    // retire source by rename — never delete operator data mechanically
    const retired = `${currentRoot}.retired-${Date.now()}`;
    // only rename when the source is inside home/namespaces (external sources are the operator's own filesystem business)
    const homeNamespacesRoot = path.resolve(home, 'namespaces');
    let sourceRetired = false;
    if (isSameOrInside(currentRoot, homeNamespacesRoot)) {
      try {
        fs.renameSync(currentRoot, retired);
        sourceRetired = true;
      } catch { /* rename failure is cosmetic — registry already points at the copy */ }
    }
    console.log(`rehomed '${space}': ${before.files} files/${before.bytes}B copied to ${resolvedTo} — ${sqliteVerified ? 'content-verified (byte counts + sqlite integrity_check)' : 'byte counts matched; no sqlite present, so no content-level check applied — run fsck-style inspection before trusting if the daemon was mid-write'}`);
    if (sourceRetired) {
      console.log(`registry updated — daemon reads the bank there from now on. source retired at ${retired} (inspect, then delete by hand when confident)`);
    } else {
      console.log(`registry updated — daemon reads the bank there from now on. previous external source left untouched at ${currentRoot} (inspect, then remove by hand when confident)`);
    }
    console.log(`note: memory KEYS stay in home (memory-keys/${space}/) — the external volume carries data, not keys; the volume alone is encrypted dead weight, honestly by design (v1)`);
    return;
  }
  // ---- bank split/merge batch ceremonies (round-1 signed shape) ----
  // shared selector machinery: MECHANICAL criteria only — positional selectors (first-N)
  // slide mid-relocation and are forbidden; semantic retrieval may advise a human but can
  // never execute (retrieval may suggest, only the operator confirms).
  function selectMemories(bank: MemoryBank, args2: string[]): { ids: string[]; describe: string } {
    const entries = bank.scan({}).filter((e) => !e.forgotten && !e.superseded);
    const tag = arg(args2, 'tag');
    const idsFile = arg(args2, 'ids');
    const since = arg(args2, 'since');
    const until = arg(args2, 'until');
    if (idsFile) {
      const ids = fs.readFileSync(idsFile, 'utf8').split(/\r?\n/).map((x) => x.trim()).filter((x) => x.length > 0);
      const live = new Set(entries.map((e) => e.memory_id));
      const missing = ids.filter((x) => !live.has(x));
      if (missing.length > 0) console.error(`note: ${missing.length} id(s) from the file are not live in source — skipped honestly: ${missing.slice(0, 5).join(',')}${missing.length > 5 ? '…' : ''}`);
      return { ids: ids.filter((x) => live.has(x)), describe: `id-list(${idsFile})` };
    }
    let out = entries;
    const parts: string[] = [];
    if (tag) { out = out.filter((e) => Array.isArray(e.tags) && e.tags.includes(tag)); parts.push(`tag=${tag}`); }
    if (since) throw new Error('--since selector not implemented in v1 — use --tag or --ids (loud refusal beats silent mis-selection)');
    if (until) throw new Error('--until selector not implemented in v1 — use --tag or --ids');
    if (!tag && !since && !until) return { ids: entries.map((e) => e.memory_id), describe: 'ALL-live' };
    return { ids: out.map((e) => e.memory_id), describe: parts.join('+') };
  }

  function batchRelocate(engine: LocalOfflineEngine, from: string, to: string, ids: string[], reason: string): { moved: string[]; conflicts: string[]; failed: Array<{ id: string; error: string }> } {
    const moved: string[] = [];
    const conflicts: string[] = [];
    const failed: Array<{ id: string; error: string }> = [];
    for (const id of ids) {
      try {
        relocateMemory(engine, id, from, to, reason);
        moved.push(id);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        // execution-time conflict detection is correctness (round-1 signed); the batch
        // continues past conflicts — 3 divergent memories never hold 497 innocent ones hostage
        if (msg.includes('RELOCATE-CONFLICT')) conflicts.push(id);
        else failed.push({ id, error: msg.slice(0, 200) });
      }
    }
    return { moved, conflicts, failed };
  }

  function classificationGate(homeDir: string, from: string, to: string, args2: string[]): void {
    // direction-asymmetric secrecy ceremony (round-1 face-5): DOWN-classification bulk moves
    // are the bulk spillway of the secrecy system — one batch confirmation + per-item audit
    const meta = loadSpacesMeta(homeDir);
    const srcTier = Object.hasOwn(meta, from) ? (meta[from]?.classification ?? null) : null;
    const dstTier = Object.hasOwn(meta, to) ? (meta[to]?.classification ?? null) : null;
    if (srcTier !== null && dstTier !== null && dstTier < srcTier) {
      if (!args2.includes('--yes')) {
        fail(`refused — DOWN-CLASSIFICATION batch move (tier ${srcTier} -> ${dstTier}): every item lands in a WEAKER confidentiality domain. re-run with --yes to confirm; the audit rail records every item either way`);
      }
      console.error(`WARNING: down-classification batch move tier ${srcTier} -> ${dstTier} — operator-confirmed, per-item audit evidence`);
    }
  }

  // ---- LAN cluster formation (round-1 signed): pairing ceremony + bridge daemon ----
  // membership is derived trust-graph state, never a first-class record; the invite
  // carries the birth-certificate trio (one-time / short-lived / bilateral confirmation)
  // birth certificate — cluster-audit.jsonl (hunt-s2 round-7: lint-fired gap closed on the spot):
  // 复制分类 NEVER replicates — pairing/membership events are local trust-graph evidence;
  // carrying them across the wire would leak cluster topology to exactly the network it distrusts.
  // 封口语义 append-only, one line per ceremony event — volume bounded by pairing/bridge
  // frequency (operator-paced, trivially small forever); no rotation needed.
  // 点火源 written synchronously at each cluster ceremony/daemon event on operator-invoked paths.
  const clusterAudit = (event: Record<string, unknown>) => {
    // birth-cert: replication=never-cluster-topology-is-local-trust-evidence; closure=append-only-bounded-by-ceremony-frequency; ignition=cluster-ceremony-and-daemon-events
    fs.appendFileSync(path.join(home, 'cluster-audit.jsonl'), JSON.stringify({ at: new Date().toISOString(), ...event }) + '\n', { mode: 0o600 });
  };
  const wireFederationEntry = (peerId: string) => {
    // federation wiring: egress to the bridge outbox — the network is made to look like
    // a shared filesystem; the orchestrator never learns the difference (transport-agnostic doctrine)
    const fedFile = path.join(home, 'federation.json');
    const fed = fs.existsSync(fedFile) ? JSON.parse(fs.readFileSync(fedFile, 'utf8')) : { peers: [], cycle_ms: 30000 };
    fed.peers = (fed.peers ?? []).filter((x: { peer_device_id: string }) => x.peer_device_id !== peerId);
    const spacesRootX = path.join(home, 'namespaces', 'memory', 'spaces');
    const diskSpaces = fs.existsSync(spacesRootX)
      ? fs.readdirSync(spacesRootX, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name)
      : [];
    const externalSpaces = Object.keys(loadSpaceLocations(home));
    const discovered = [...new Set([...diskSpaces, ...externalSpaces])];
    const banks = discovered.length > 0 ? discovered : ['bank'];
    const roleOf = loadClusterPeers(home).peers.find((x) => x.peer_device_id === peerId)?.role;
    fed.peers.push({ peer_device_id: peerId, egress_dir: path.join(home, 'cluster-outbox', peerId), banks, ...(roleOf ? { role: roleOf } : {}) });
    writeFileAtomic(fedFile, JSON.stringify(fed, null, 2) + '\n');
  };
  const pinPeerKey = (peer: { device_id: string; public_key_spki_b64: string; encryption_public_key_spki_b64?: string | null }) => {
    pinTrustedDeviceKey(home, {
      device_id: peer.device_id,
      public_key_spki_b64: peer.public_key_spki_b64,
      namespace_id: 'memory',
      status: 'active',
      ...(peer.encryption_public_key_spki_b64 ? { encryption_public_key_spki_b64: peer.encryption_public_key_spki_b64 } : {}),
    } as Parameters<typeof pinTrustedDeviceKey>[1]);
  };

  if (verb === 'invite') {
    const id = loadOrCreateDeviceIdentity(home);
    ensurePrekeyPoolPublished(home, id);
    const roleArg = arg(args, 'role');
    if (roleArg && roleArg !== 'full' && roleArg !== 'read-only') fail('--role must be full|read-only');
    const inv = createInvite(home, {
      device_id: id.device_id,
      public_key_spki_b64: id.public_key_spki_b64,
      encryption_public_key_spki_b64: id.encryption_public_key_spki_b64 ?? null,
      private_key_pkcs8_b64: id.private_key_pkcs8_b64,
    }, 4, (roleArg ?? 'full') as 'full' | 'read-only', 'full', {
      candidates: localEndpointCandidates(),
      tcpPort: parsePortArg(arg(args, 'port'), 47824),
    });
    const out = arg(args, 'out') ?? path.join(home, `invite-${inv.invite_id}.json`);
    fs.writeFileSync(out, JSON.stringify(inv, null, 2));
    // keep the invite for pair-complete verification (one-time semantics bind it)
    fs.writeFileSync(path.join(home, 'cluster-pending-invite.json'), JSON.stringify(inv, null, 2), { mode: 0o600 });
    console.log(`invite minted: ${out}`);
    console.log('carry it to the peer device (TTL 4h, one-time). there run:');
    console.log('  mns sync pair --home <dir> --invite <file> --out response.json');
    console.log('then carry the response back here and run:');
    console.log('  mns sync pair-complete --home <dir> --response <file>');
    return;
  }

  if (verb === 'pair') {
    const inviteFile = arg(args, 'invite') ?? fail('pair requires --invite <file>');
    const inv = JSON.parse(fs.readFileSync(inviteFile, 'utf8'));
    const id = loadOrCreateDeviceIdentity(home);
    ensurePrekeyPoolPublished(home, id);
    const pairRoleArg = arg(args, 'role');
    if (pairRoleArg && pairRoleArg !== 'full' && pairRoleArg !== 'read-only') fail('--role must be full|read-only');
    const { response, peer } = consumeInvite(home, inv, {
      device_id: id.device_id,
      public_key_spki_b64: id.public_key_spki_b64,
      encryption_public_key_spki_b64: id.encryption_public_key_spki_b64 ?? null,
      private_key_pkcs8_b64: id.private_key_pkcs8_b64,
    }, (pairRoleArg ?? 'full') as 'full' | 'read-only', {
      candidates: localEndpointCandidates(),
      tcpPort: parsePortArg(arg(args, 'port'), 47824),
    });
    pinPeerKey({ device_id: peer.peer_device_id, public_key_spki_b64: peer.public_key_spki_b64, encryption_public_key_spki_b64: peer.encryption_public_key_spki_b64 });
    wireFederationEntry(peer.peer_device_id);
    const out = arg(args, 'out') ?? path.join(home, `pair-response-${response.invite_id}.json`);
    fs.writeFileSync(out, JSON.stringify(response, null, 2));
    clusterAudit({ event: 'pair-consumed', peer: peer.peer_device_id, invite_id: response.invite_id });
    console.log(`pairing half-complete with ${peer.peer_device_id} — response written: ${out}`);
    console.log('carry it BACK to the inviter for pair-complete (bilateral confirmation: one-sided pin is not a pair)');
    return;
  }

  if (verb === 'pair-complete') {
    const responseFile = arg(args, 'response') ?? fail('pair-complete requires --response <file>');
    const pendingFile = path.join(home, 'cluster-pending-invite.json');
    if (!fs.existsSync(pendingFile)) fail('no pending invite in this home — pair-complete must run on the INVITING device');
    const pending = JSON.parse(fs.readFileSync(pendingFile, 'utf8'));
    const response = JSON.parse(fs.readFileSync(responseFile, 'utf8'));
    const peer = completePairing(home, pending, response);
    ensurePrekeyPoolPublished(home, loadOrCreateDeviceIdentity(home));
    pinPeerKey({ device_id: peer.peer_device_id, public_key_spki_b64: peer.public_key_spki_b64, encryption_public_key_spki_b64: peer.encryption_public_key_spki_b64 });
    wireFederationEntry(peer.peer_device_id);
    fs.rmSync(pendingFile, { force: true });
    clusterAudit({ event: 'pair-completed', peer: peer.peer_device_id, invite_id: pending.invite_id });
    console.log(`pairing COMPLETE with ${peer.peer_device_id} — mutual pins landed on both sides.`);
    console.log('run mns sync cluster-serve --home <dir> here and on the peer; replication converges over the LAN bridge');
    return;
  }

  if (verb === 'cluster-serve') {
    // ONE supervisor process for the whole cluster face (round-2 signed, no negotiation):
    // bridge + orchestrator in the same process because "bridge alive, orchestrator dead"
    // is a physically possible state in split deployment — and its appearance is outbox
    // piles up, peer sees nothing, everything silent. that is the silent-collapse shape
    // this system exists to hate. failure semantics follow the crash-loop family:
    // any component death reports LOUD + exponential backoff restart + loud halt after
    // repeated death. one command raises the entire cluster face.
    const id = loadOrCreateDeviceIdentity(home);
    ensurePrekeyPoolPublished(home, id);
    const port = parsePortArg(arg(args, 'port'), 47824);
    const registry = loadClusterPeers(home);
    const paired = registry.peers.map((x) => x.peer_device_id);
    console.log(`cluster face live — device ${id.device_id}, paired peers: ${paired.length > 0 ? paired.join(', ') : '(none yet)'} — TCP :${port}, UDP discovery :47823, orchestrator integrated`);
    const bridge = startClusterBridge(home, id.device_id, { tcpPort: port });
    const { runOrchestratorLoop } = await import('../profile/local-offline/orchestration.js');
    const { memoryAfterCycleFactory } = await import('./after-cycle.js');
    const openBankFn = (h: string) => {
      const engine = new LocalOfflineEngine({ homeDir: h, registry: memoryRegistry() });
      return { engine, bank: new MemoryBank(engine, { spaceId: 'bank' }) };
    };
    let deaths = 0;
    const spawnLoop = () => {
      try {
        runOrchestratorLoop(home, { afterCycle: memoryAfterCycleFactory(home, openBankFn) });
      } catch (err) {
        deaths++;
        console.error(`cluster-supervisor: ORCHESTRATOR DIED — ${(err as Error).message} (death #${deaths})`);
        if (deaths >= 5) {
          console.error('cluster-supervisor: LOUD HALT — orchestrator died 5 times, refusing silent resurrection-loop; operator intervention required');
          bridge.close();
          process.exit(1);
        }
        const backoff = Math.min(30000, 1000 * 2 ** deaths);
        console.error(`cluster-supervisor: restart in ${backoff}ms (exponential backoff)`);
        setTimeout(spawnLoop, backoff);
      }
    };
    spawnLoop();
    setInterval(() => undefined, 60000);
    return;
  }

  if (verb === 'cluster-status') {
    const registry = loadClusterPeers(home);
    const id = loadOrCreateDeviceIdentity(home);
    console.log(JSON.stringify({
      device_id: id.device_id,
      peers: registry.peers.map((x) => ({
        peer_device_id: x.peer_device_id,
        paired_at: x.paired_at,
        endpoint: x.endpoint ?? null,
        endpoint_state: x.endpoint ? 'cached (discovery-refreshed, never trust input)' : 'unknown — no announcement seen yet',
      })),
    }, null, 2));
    return;
  }

  if (verb === 'split' || verb === 'merge') {
    const from = arg(args, 'from') ?? 'bank';
    const to = arg(args, 'to');
    const reason = arg(args, 'reason') ?? `operator ${verb}`;
    if (!to) fail(`${verb} requires --to <space> — silent placement is silent loss`);
    assertSafeSpaceId(from, '--from');
    assertSafeSpaceId(to, '--to');
    if (from === to) fail(`${verb} within the same space is meaningless`);
    const { engine, bank } = openBank(home, from);
    classificationGate(home, from, to, args);
    const sel = verb === 'merge'
      ? { ids: bank.scan({}).filter((e) => !e.forgotten && !e.superseded).map((e) => e.memory_id), describe: 'ALL-live(merge)' }
      : selectMemories(bank, args);
    if (sel.ids.length === 0) { console.log(`nothing selected in '${from}' by ${sel.describe} — nothing to do, honest zero`); return; }
    console.log(`${verb}: ${sel.ids.length} memories selected by ${sel.describe} — relocating ${from} -> ${to}…`);
    const res = batchRelocate(engine, from, to, sel.ids, reason);
    console.log(`  moved: ${res.moved.length}`);
    if (res.conflicts.length > 0) console.error(`  CONFLICT-skipped: ${res.conflicts.length} — target holds divergent content for these ids (never auto-merged; reconcile per-item): ${res.conflicts.slice(0, 8).join(',')}${res.conflicts.length > 8 ? '…' : ''}`);
    if (res.failed.length > 0) {
      console.error(`  failed: ${res.failed.length}`);
      for (const f of res.failed.slice(0, 5)) console.error(`    - ${f.id}: ${f.error}`);
    }
    if (verb === 'merge') {
      console.log(`merge complete — source '${from}' is NOT auto-retired: run 'mns sync retire --space ${from} --reason <why>' after verifying (retirement is its own loud ceremony)`);
    } else {
      console.log(`verify with: mns sync verify-split --from ${from}${arg(args, 'tag') ? ` --tag ${arg(args, 'tag')}` : ''}`);
    }
    return;
  }

  if (verb === 'verify-split') {
    // selector-rerun verification (round-1 signed sharpening): batch state needs no ledger —
    // the selector is mechanical and idempotent, so re-running it on the source IS the
    // progress query. storage problem degraded to query problem, zero new machinery.
    const from = arg(args, 'from') ?? 'bank';
    const { bank } = openBank(home, from);
    const sel = selectMemories(bank, args);
    if (sel.ids.length === 0) console.log(`verify-split: selector ${sel.describe} matches ZERO live memories in '${from}' — the split is complete (or never started)`);
    else console.log(`verify-split: ${sel.ids.length} memories still in '${from}' matching ${sel.describe} — split INCOMPLETE, rerun the split to continue`);
    return;
  }

  if (verb === 'alerts') {
    // xiaoc round-3 signed design: pull-type read-only operator alert surface. No push,
    // no email, no GUI — the operator polls. The ack waterline is CONSUMPTION-ORDER, never
    // event timestamps: in a cluster, HLC clock skew means events can be born already
    // behind a timestamp line and never reported. Per-source cursors track append/landing
    // order — jsonl line index for ledgers, received_at+entry_id for stream entries.
    // Positive list v2 (nine types): collision evidence, relocation failures/stuck
    // intents, permanently-undistillable entries, visibility ceremonies, session
    // fractures, zombie recoveries, coordination-write bursts, frame-decode failures,
    // endpoint changes, quarantine events/compactions. New alert types enter only through this list — a type absent
    // from the list does not exist for the operator.
    const since = arg(args, 'since');
    const doAck = args.includes('--ack');
    const ackPath = path.join(home, 'alerts-ack.json');
    interface AckState { collision?: number; relocate?: number; distill?: number; visibility?: number; fracture?: number; zombie?: number; burstWindows?: string[]; frameDecode?: number; endpointChange?: number; quarantine?: number }
    let ack: AckState = {};
    try { ack = JSON.parse(fs.readFileSync(ackPath, 'utf8')) as AckState; } catch { /* absent = nothing acked */ }
    const sinceMs = since ? Date.parse(since) : null;
    const alerts: Array<{ source: string; kind: string; summary: string; at: string }> = [];
    const nextAck: AckState = { ...ack };
    // 1. collision segments — stream beacons ending --collision carry durable loser bytes
    try {
      const { StreamStore } = await import('./stream-store.js');
      const store = new StreamStore(home);
      let collCount = 0;
      const collAlertIdx: number[] = [];
      const seenCollBeacons = new Set<string>();
      for (const meta of store.scanMetadata()) {
        if (!meta.beacon.endsWith('--collision') || seenCollBeacons.has(meta.beacon)) continue;
        seenCollBeacons.add(meta.beacon);
        for (const entry of store.entriesOf(meta.beacon)) {
          collCount++;
          const at = entry.received_at ?? '';
          if (sinceMs !== null) { if (Date.parse(at) >= sinceMs) alerts.push({ source: 'stream', kind: 'collision', summary: `collision evidence in ${meta.beacon} entry ${entry.entry_id} — divergent content for a claimed seq, loser bytes preserved`, at }); }
          else if (collCount > (ack.collision ?? 0)) { collAlertIdx.push(collCount); alerts.push({ source: 'stream', kind: 'collision', summary: `collision evidence in ${meta.beacon} entry ${entry.entry_id} — divergent content for a claimed seq, loser bytes preserved`, at }); }
        }
      }
      nextAck.collision = collCount;
    } catch { /* stream absent — nothing to report */ }
    // 2. relocation ledger — error field present or phase stuck short of done
    try {
      const lp = path.join(home, 'relocate-ledger.jsonl');
      if (fs.existsSync(lp)) {
        const lines = fs.readFileSync(lp, 'utf8').split('\n').filter((l) => l.trim().length > 0);
        lines.forEach((line, idx) => {
          try {
            const rec = JSON.parse(line) as { op_id?: string; memory_id?: string; phase?: string; error?: string; updated_at?: string; started_at?: string };
            if (!rec.error && rec.phase === 'done') return;
            const at = rec.updated_at ?? rec.started_at ?? '';
            const summary = rec.error
              ? `relocation ${rec.op_id} FAILED: ${rec.error}`
              : `relocation ${rec.op_id} STUCK in phase ${rec.phase} — crash-interrupted, replay required`;
            if (sinceMs !== null) { if (Date.parse(at) >= sinceMs) alerts.push({ source: 'relocate', kind: rec.error ? 'relocation-failure' : 'relocation-stuck', summary, at }); }
            else if (idx + 1 > (ack.relocate ?? 0)) alerts.push({ source: 'relocate', kind: rec.error ? 'relocation-failure' : 'relocation-stuck', summary, at });
          } catch { /* malformed line skipped */ }
        });
        nextAck.relocate = lines.length;
      }
    } catch { /* ledger unreadable — nothing to report */ }
    // 3. permanently-undistillable entries — conviction count >= 3 in the distill-failure ledger
    try {
      const fp = path.join(home, 'stream-distill-failures.jsonl');
      if (fs.existsSync(fp)) {
        const lines = fs.readFileSync(fp, 'utf8').split('\n').filter((l) => l.trim().length > 0);
        const counts = new Map<string, number>();
        for (const line of lines) {
          try {
            const rec = JSON.parse(line) as { entry_id?: string; kind?: string; at?: string };
            if (!rec.entry_id || rec.kind !== 'conviction') continue;
            counts.set(rec.entry_id, (counts.get(rec.entry_id) ?? 0) + 1);
          } catch { /* skip */ }
        }
        let idx = 0;
        for (const line of lines) {
          idx++;
          try {
            const rec = JSON.parse(line) as { entry_id?: string; kind?: string; at?: string };
            if (!rec.entry_id || rec.kind !== 'conviction') continue;
            if ((counts.get(rec.entry_id) ?? 0) < 3) continue;
            const at = rec.at ?? '';
            const summary = `entry ${rec.entry_id} permanently undistillable — extraction broke across 3 windows; content preserved verbatim in stream, distiller blind; review via stream-scan`;
            if (sinceMs !== null) { if (at && Date.parse(at) >= sinceMs) alerts.push({ source: 'distill', kind: 'undistillable-entry', summary, at }); }
            else if (idx > (ack.distill ?? 0)) alerts.push({ source: 'distill', kind: 'undistillable-entry', summary, at });
          } catch { /* skip */ }
        }
        nextAck.distill = lines.length;
      }
    } catch { /* ledger unreadable — nothing to report */ }
    // 4. visibility ceremonies — operator-visibility-audit beacons. The audit rail exists
    // exactly so the operator sees flips (their own AND any they did not perform); the
    // alerts surface is the reader the rail was built for.
    try {
      const { StreamStore } = await import('./stream-store.js');
      const { listBeacons } = await import('./beacons.js');
      const visBeacons = new Set(listBeacons(home).filter((b) => b.session_base.startsWith('operator-visibility-audit')).map((b) => b.beacon));
      const store = new StreamStore(home);
      let visCount = 0;
      const seenVisBeacons = new Set<string>();
      for (const meta of store.scanMetadata()) {
        if (!visBeacons.has(meta.beacon) || seenVisBeacons.has(meta.beacon)) continue;
        seenVisBeacons.add(meta.beacon);
        for (const entry of store.entriesOf(meta.beacon)) {
          visCount++;
          const at = entry.received_at ?? '';
          let summary = `visibility ceremony event ${entry.entry_id}`;
          try { if (store.hasKey(entry.entry_id)) summary = store.readVerbatim(entry).user_msg.slice(0, 200); } catch { /* shredded */ }
          if (sinceMs !== null) { if (Date.parse(at) >= sinceMs) alerts.push({ source: 'stream', kind: 'visibility-ceremony', summary, at }); }
          else if (visCount > (ack.visibility ?? 0)) alerts.push({ source: 'stream', kind: 'visibility-ceremony', summary, at });
        }
      }
      nextAck.visibility = visCount;
    } catch { /* stream absent */ }
    // 5. session fractures — fracture lineage audit events (idle-timeout continuation
    // splits; a fracture storm is host misbehavior evidence)
    try {
      const { StreamStore } = await import('./stream-store.js');
      const { listBeacons } = await import('./beacons.js');
      const frBeacons = new Set(listBeacons(home).filter((b) => b.session_base.startsWith('session-fracture-audit')).map((b) => b.beacon));
      const store = new StreamStore(home);
      let frCount = 0;
      const seenFrBeacons = new Set<string>();
      for (const meta of store.scanMetadata()) {
        if (!frBeacons.has(meta.beacon) || seenFrBeacons.has(meta.beacon)) continue;
        seenFrBeacons.add(meta.beacon);
        for (const entry of store.entriesOf(meta.beacon)) {
          frCount++;
          const at = entry.received_at ?? '';
          let summary = `session fracture event ${entry.entry_id}`;
          try { if (store.hasKey(entry.entry_id)) summary = store.readVerbatim(entry).user_msg.slice(0, 200); } catch { /* shredded */ }
          if (sinceMs !== null) { if (Date.parse(at) >= sinceMs) alerts.push({ source: 'stream', kind: 'session-fracture', summary, at }); }
          else if (frCount > (ack.fracture ?? 0)) alerts.push({ source: 'stream', kind: 'session-fracture', summary, at });
        }
      }
      nextAck.fracture = frCount;
    } catch { /* stream absent */ }
    // 6. zombie activity — stream entries in -zombie segregation buckets: sessions that
    // presented dead/never-issued tokens. Segregation is loud by design; this is the loud.
    try {
      const { StreamStore } = await import('./stream-store.js');
      const { listBeacons } = await import('./beacons.js');
      const zBeacons = new Set(listBeacons(home).filter((b) => b.session_base.endsWith('-zombie')).map((b) => b.beacon));
      const store = new StreamStore(home);
      let zCount = 0;
      const seenZBeacons = new Set<string>();
      for (const meta of store.scanMetadata()) {
        if (!zBeacons.has(meta.beacon) || seenZBeacons.has(meta.beacon)) continue;
        seenZBeacons.add(meta.beacon);
        for (const entry of store.entriesOf(meta.beacon)) {
          zCount++;
          const at = entry.received_at ?? '';
          const summary = `zombie-bucket write in ${meta.beacon} entry ${entry.entry_id} — a session presented a dead or never-issued token; content segregated, never distilled`;
          if (sinceMs !== null) { if (Date.parse(at) >= sinceMs) alerts.push({ source: 'stream', kind: 'zombie-activity', summary, at }); }
          else if (zCount > (ack.zombie ?? 0)) alerts.push({ source: 'stream', kind: 'zombie-activity', summary, at });
        }
      }
      nextAck.zombie = zCount;
    } catch { /* stream absent */ }
    // 7. coordination-write bursts — STATE reconstruction not event replay (round-5
    // doctrine: conviction is state). Rescanned each pull; acked window-ids silence repeats.
    // Thresholds mirror the server-side detection: decision >=2/hr, claim/task-state >=5/hr.
    try {
      const { LocalOfflineEngine } = await import('../profile/local-offline/txn-engine.js');
      const { memoryRegistry } = await import('./schema.js');
      const { MemoryBank } = await import('./bank.js');
      const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() } as never);
      const bank = new MemoryBank(engine);
      const entries = bank.scan().filter((e) => !e.superseded && !e.forgotten && (e.category === 'decision' || e.category === 'claim' || e.category === 'task-state'));
      const byHourCat = new Map<string, number>();
      for (const e of entries) {
        const t = Date.parse(e.recorded_at);
        if (Number.isNaN(t)) continue;
        const hourBucket = new Date(Math.floor(t / 3600000) * 3600000).toISOString().slice(0, 13);
        const key = `${e.category}:${hourBucket}`;
        byHourCat.set(key, (byHourCat.get(key) ?? 0) + 1);
      }
      const ackedWindows = new Set(ack.burstWindows ?? []);
      const seenWindows: string[] = [...(ack.burstWindows ?? [])];
      for (const [key, count] of byHourCat) {
        const [cat, hour] = key.split(':');
        const threshold = cat === 'decision' ? 2 : 5;
        if (count < threshold) continue;
        if (!seenWindows.includes(key)) seenWindows.push(key);
        if (ackedWindows.has(key) && sinceMs === null) continue;
        const at = `${hour}:00:00.000Z`;
        if (sinceMs !== null && Date.parse(at) < sinceMs) continue;
        alerts.push({ source: 'bank', kind: 'coordination-burst', summary: `${count} '${cat}' coordination writes within hour-bucket ${hour}Z (threshold ${threshold}) — burst shape is what a guaranteed-channel flood looks like; investigate or dismiss`, at });
      }
      nextAck.burstWindows = seenWindows.slice(-200);
    } catch { /* bank absent */ }
    // 8. frame-decode failures — hostile/corrupt wire batches drop frames; the ledger is
    // the only durable trace (console evaporates in daemon form). xiaoc hunt-s2 round-5
    // supplement: loud means alerts-visible, not just stderr-visible.
    try {
      const fp = path.join(home, 'frame-decode-failures.jsonl');
      if (fs.existsSync(fp)) {
        const lines = fs.readFileSync(fp, 'utf8').split('\n').filter((l) => l.trim().length > 0);
        lines.forEach((line, idx) => {
          try {
            const rec = JSON.parse(line) as { at?: string; batch?: string; frame?: number; errors?: number };
            const at = rec.at ?? '';
            const summary = `wire batch ${rec.batch ?? '?'} frame ${rec.frame ?? '?'} failed decode (${rec.errors ?? '?'} error(s)) — a paired peer shipped a half-corrupt batch; replication may be silently spinning`;
            if (sinceMs !== null) { if (Date.parse(at) >= sinceMs) alerts.push({ source: 'frame-decode', kind: 'frame-decode-failure', summary, at }); }
            else if (idx + 1 > (ack.frameDecode ?? 0)) alerts.push({ source: 'frame-decode', kind: 'frame-decode-failure', summary, at });
          } catch { /* malformed ledger line skips */ }
        });
        nextAck.frameDecode = lines.length;
      }
    } catch { /* ledger absent */ }
    // 9. endpoint changes — routing authority events. A hijack attempt that passes HMAC
    // (compromised pairing secret) or legitimate network moves both land here; the
    // operator must be able to tell which (xiaoc hunt-s2 round-3 condition).
    try {
      const ep = path.join(home, 'endpoint-changes.jsonl');
      if (fs.existsSync(ep)) {
        const lines = fs.readFileSync(ep, 'utf8').split('\n').filter((l) => l.trim().length > 0);
        lines.forEach((line, idx) => {
          try {
            const rec = JSON.parse(line) as { at?: string; device?: string; from?: string | null; to?: string };
            const at = rec.at ?? '';
            const summary = `peer '${rec.device ?? '?'}' endpoint changed ${rec.from ?? '(none)'} -> ${rec.to ?? '?'} — verify this was a legitimate network move, not a hijack`;
            if (sinceMs !== null) { if (Date.parse(at) >= sinceMs) alerts.push({ source: 'endpoint', kind: 'endpoint-change', summary, at }); }
            else if (idx + 1 > (ack.endpointChange ?? 0)) alerts.push({ source: 'endpoint', kind: 'endpoint-change', summary, at });
          } catch { /* malformed ledger line skips */ }
        });
        nextAck.endpointChange = lines.length;
      }
    } catch { /* ledger absent */ }
    // 10. quarantine events — corrupt wire batches isolated by the receiver. Steady
    // quarantine growth means a hostile or broken peer; compaction lines mean the cap
    // fired and raw evidence was deliberately collapsed (xiaoc hunt-s2 round-7).
    try {
      const qp = path.join(home, 'quarantine.jsonl');
      if (fs.existsSync(qp)) {
        const lines = fs.readFileSync(qp, 'utf8').split('\n').filter((l) => l.trim().length > 0);
        lines.forEach((line, idx) => {
          try {
            const rec = JSON.parse(line) as { at?: string; batch?: string; kind?: string; count?: number };
            const at = rec.at ?? '';
            const summary = rec.kind === 'compaction'
              ? `quarantine cap fired — ${rec.count ?? '?'} oldest .bad file(s) compacted into this summary line and deleted (evidence preserved, disk reclaimed)`
              : `wire batch ${rec.batch ?? '?'} quarantined — unparseable payload from a paired peer`;
            if (sinceMs !== null) { if (Date.parse(at) >= sinceMs) alerts.push({ source: 'quarantine', kind: rec.kind === 'compaction' ? 'quarantine-compaction' : 'quarantine-event', summary, at }); }
            else if (idx + 1 > (ack.quarantine ?? 0)) alerts.push({ source: 'quarantine', kind: rec.kind === 'compaction' ? 'quarantine-compaction' : 'quarantine-event', summary, at });
          } catch { /* malformed ledger line skips */ }
        });
        nextAck.quarantine = lines.length;
      }
    } catch { /* ledger absent */ }
    if (alerts.length === 0) {
      console.log('no new alerts');
    } else {
      console.log(`${alerts.length} alert(s):`);
      for (const a of alerts) console.log(`  [${a.kind}] ${a.at ? a.at + ' ' : ''}${a.summary}`);
    }
    if (doAck) {
      writeFileAtomic(ackPath, JSON.stringify(nextAck, null, 2) + '\n');
      console.log('waterline acknowledged — consumption-order cursors advanced past all reported alerts');
    } else if (alerts.length > 0) {
      console.log('(run with --ack to advance the waterline past these alerts)');
    }
    return;
  }

  if (verb === 'bank-visibility') {
    // read-side visibility boundary operator ceremony (blocking-debt closure, signed
    // round-7 prescription): visibility is the dangerous-goods clearance of the read
    // surface — replication routing controls WHERE copies live, visibility controls
    // WHO can query online. NEVER an MCP tool: edge callers must not reach this surface
    // through any tool, or the boundary is a configuration mirage. Fail-closed both ways:
    // absent field = owner-only; opening to edge demands --yes + --reason.
    const space = arg(args, 'space');
    const to = arg(args, 'to');
    const reason = arg(args, 'reason');
    if (!space) fail('bank-visibility requires --space <id>');
    assertSafeSpaceId(space, '--space');
    if (to !== 'edge' && to !== 'owner') fail('bank-visibility requires --to edge|owner');
    if (!reason) fail('bank-visibility requires --reason <why> — visibility flips are dangerous-goods clearance: audit evidence, never silent flips');
    if (to === 'edge' && !args.includes('--yes')) {
      fail(`refused — opening '${space}' to edge visibility makes its ENTIRE corpus readable AND write-addressable from every remote-mcp channel (subject to per-entry category/tag/tier egress filters — item-level curation stays enforced independently). re-run with --yes to confirm the operator accepts this.`);
    }
    const metaPath = path.join(home, 'bank-spaces.json');
    let meta: Record<string, { classification?: number; description?: string; visibility?: 'owner' | 'edge' }> = {};
    try { meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')); } catch { /* absent = empty, fail-closed semantics unchanged */ }
    const existingEntry = Object.hasOwn(meta, space) ? meta[space] : undefined;
    const prior = existingEntry?.visibility ?? 'owner';
    meta[space] = { ...(existingEntry ?? {}), visibility: to === 'edge' ? 'edge' : 'owner' };
    writeFileAtomic(metaPath, JSON.stringify(meta, null, 2) + '\n');
    // audit evidence into the stream rail — visibility flips are dangerous-goods clearance,
    // the rail is where the operator's future forensic self looks
    try {
      const store = new StreamStore(home);
      const { beaconForSession } = await import('./beacons.js');
      const rec = beaconForSession(home, 'operator-visibility-audit', 1);
      const seq = store.entriesOf(rec.beacon).length + 1;
      store.append({
        beacon: rec.beacon,
        turn_seq: seq,
        user_msg: `bank-visibility flip: space='${space}' ${prior} -> ${to} reason='${reason}' at=${new Date().toISOString()} — dangerous-goods clearance of the online-query surface`,
        verbatim: true,
      });
    } catch (e) {
      console.error('mns sync: visibility audit append failed (the config flip stands; audit loss is loud, never silent):', e);
    }
    console.log(`space '${space}' visibility: ${prior} -> ${to} — ${to === 'edge' ? 'edge channels may now read and address this bank (item-level egress filters still apply independently)' : 'edge channels now see NOTHING of this bank — existence-invisible and unaddressable'}`);
    return;
  }
  if (verb === 'retire' || verb === 'unretire') {
    const space = arg(args, 'space');
    const reason = arg(args, 'reason');
    if (!space) fail(`${verb} requires --space <id>`);
    assertSafeSpaceId(space, '--space');
    if (!reason) fail(`${verb} requires --reason <why> — lifecycle events are audit evidence, never silent flips`);
    const { engine } = openBank(home);
    const bank2 = new MemoryBank(engine, { spaceId: space });
    if (verb === 'retire') {
      if (!args.includes('--yes')) fail(`refused — retiring '${space}' makes it read-only for content writes across EVERY replica (the verdict replicates with the bank). tombstones and lifecycle records still flow. re-run with --yes`);
      bank2.retireSpace(reason);
      console.log(`space '${space}' RETIRED — writes refused on every replica once replication carries the record; reversal is 'mns sync unretire'`);
    } else {
      bank2.unretireSpace(reason);
      console.log(`space '${space}' un-retired — writes accepted again; the ceremony is in the audit rail`);
    }
    return;
  }
  if (verb === 'relocate') {
    // bank-sovereignty v1 operator ceremony: move a memory's IDENTITY (full revision chain)
    // between spaces. Never an MCP tool — AI can copy content, only the operator moves identity.
    const id = arg(args, 'id');
    const from = arg(args, 'from') ?? 'bank';
    const to = arg(args, 'to');
    const reason = arg(args, 'reason') ?? 'operator relocation';
    if (!id) fail('relocate requires --id <memory_id>');
    if (!to) fail('relocate requires --to <space> — silent placement is silent loss');
    assertSafeSpaceId(from, '--from');
    assertSafeSpaceId(to, '--to');
    classificationGate(home, from, to, args);
    const { engine } = openBank(home);
    try {
      const res = relocateMemory(engine, id, from, to, reason);
      console.log(`relocated ${res.memory_id}: ${res.revisions_moved} revision(s) moved ${from} -> ${to} (${res.status})`);
      if (res.origin_trust_tier) {
        console.log(`note: origin trust tier was '${res.origin_trust_tier}' — re-executed commits in target derive their own honest tier (round-3 trust-inheritance design open; the tombstone carries the origin tier as evidence)`);
      }
    } catch (err) {
      fail(`relocate failed: ${err instanceof Error ? err.message : String(err)}`);
    }
    return;
  }
  if (verb === 'dump') {
    // xiaoc-signed export design (post-round agenda item 2): export is a MECHANICAL DUMP,
    // never recall — precision questions do not exist on this face. Signed shape:
    //  - jsonl streamed, deterministic ordering (memory_id lexicographic; stream entries
    //    by beacon+turn_seq) — operator diff across time is a charter use
    //  - first line: schema-versioned metadata + the plaintext declaration, in capital
    //    honest terms: forget/deletion does NOT propagate into this file
    //  - DEFAULT encrypted form: whole-file AES-256-GCM under a one-time export key in a
    //    sibling .key file (0600) — this RESTORES forgetting jurisdiction over exports:
    //    destroying the key file crypto-shreds the export, the same doctrine shape as
    //    the stream. --plaintext is the dangerous-goods ceremony requiring --yes
    //  - forgotten tombstones ride as existence facts (id + forgotten_at + tier, never
    //    content) — the export is the bank's holographic state, not a snapshot
    const out = arg(args, 'out') ?? fail('dump requires --out <file.jsonl>');
    const plaintext = args.includes('--plaintext');
    if (plaintext && !args.includes('--yes')) {
      fail('refused — plaintext dump is the dangerous-goods ceremony: the export file is plaintext OUTSIDE key management. forget/deletion never propagates into it; its destruction becomes your physical responsibility. Re-run with --yes to confirm, or omit --plaintext for the default encrypted form (key destruction crypto-shreds the export).');
    }
    const DECLARATION = 'THIS FILE IS A POINT-IN-TIME PLAINTEXT-GRADE COPY OF THE MEMORY BANK. forget/delete operations DO NOT PROPAGATE INTO THIS FILE. If encrypted (default): destroying the sibling .key file crypto-shreds this export — forgetting jurisdiction is preserved. If plaintext: its destruction is your physical responsibility.';
    interface DumpLine { kind: string; [k: string]: unknown }
    const lines: DumpLine[] = [];
    const dumpSpace = arg(args, 'space');
    if (dumpSpace !== undefined && (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(dumpSpace) || dumpSpace === '.' || dumpSpace === '..')) {
      fail(`invalid --space '${dumpSpace}' — must be a safe single-segment identifier`);
    }
    lines.push({ kind: 'dump_header', schema: 'mns-memory-dump/v1', space_id: dumpSpace ?? 'bank', exported_at: new Date().toISOString(), encrypted: !plaintext, declaration: DECLARATION });
    const { bank: dumpBank } = openBank(home, dumpSpace);
    const entries = dumpBank.scan({}).sort((a, b) => a.memory_id.localeCompare(b.memory_id));
    for (const e of entries) {
      lines.push({
        kind: 'memory',
        memory_id: e.memory_id,
        content: e.content ?? null,
        category: e.category,
        importance: e.importance,
        trust_tier: (e as { trust_tier?: string }).trust_tier ?? null,
        tags: e.tags ?? [],
        valid_from: e.valid_from ?? null,
        valid_to: e.valid_to ?? null,
        valid_until: e.valid_to ?? null,
      });
    }
    // forgotten tombstones: existence facts only — audit completeness without content
    try {
      const forgetful = dumpBank.scan({ include_forgotten_metadata: true } as never) as unknown as Array<{ memory_id: string; forgotten?: boolean; trust_tier?: string }>;
      for (const f of forgetful.filter((x) => x.forgotten).sort((a, b) => a.memory_id.localeCompare(b.memory_id))) {
        lines.push({ kind: 'forgotten_tombstone', memory_id: f.memory_id, trust_tier: f.trust_tier ?? null, note: 'existed and was forgotten — content destroyed, existence attested for audit completeness' });
      }
    } catch { /* tombstone metadata is best-effort — absence honest, never fatal */ }
    // stream index: metadata only — verbatim requires the separate ceremony flag
    const includeVerbatim = args.includes('--include-verbatim');
    if (includeVerbatim && !args.includes('--yes')) {
      fail('refused — --include-verbatim exports raw stream verbatim (the most sensitive raw material). Re-run with --yes to confirm the dangerous-goods ceremony.');
    }
    try {
      const sStore = new StreamStore(home);
      for (const meta of (sStore.scanIndex() ?? []).sort((a, b) => a.beacon === b.beacon ? a.turn_seq - b.turn_seq : String(a.beacon ?? "").localeCompare(String(b.beacon ?? "")))) {
        const line: DumpLine = {
          kind: 'stream_entry',
          entry_id: meta.entry_id,
          beacon: meta.beacon,
          turn_seq: meta.turn_seq,
          received_at: meta.received_at,
          consumed: meta.consumed_at !== null,
          shredded: !sStore.hasKey(meta.entry_id),
        };
        if (includeVerbatim && sStore.hasKey(meta.entry_id)) {
          try {
            const full = sStore.entriesOf(meta.beacon).find((x) => x.entry_id === meta.entry_id);
            if (full) {
              const v = sStore.readVerbatim(full);
              line.user_msg = v.user_msg;
              if (v.ai_reply) line.ai_reply = v.ai_reply;
            }
          } catch { /* shredded between scan and read — metadata-only honestly */ }
        }
        lines.push(line);
      }
    } catch { /* no stream store — memory-only bank, honest absence */ }
    const payload = lines.map((l) => JSON.stringify(l)).join('\n') + '\n';
    if (plaintext) {
      fs.writeFileSync(out, payload, { mode: 0o600 });
      console.error(`dump complete: ${lines.length - 1} records (plaintext ceremony) → ${out} [0600] — REMEMBER: forget never propagates into this file`);
    } else {
      const key = crypto.randomBytes(32);
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
      const sealed = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final()]);
      const tag = cipher.getAuthTag();
      fs.writeFileSync(out, JSON.stringify({ schema: 'mns-memory-dump-sealed/v1', iv_b64: iv.toString('base64'), tag_b64: tag.toString('base64'), payload_b64: sealed.toString('base64') }), { mode: 0o600 });
      fs.writeFileSync(out + '.key', JSON.stringify({ schema: 'mns-memory-dump-key/v1', key_b64: key.toString('base64'), warning: 'destroying this file crypto-shreds the export — forgetting jurisdiction preserved; losing it makes the export unrecoverable' }), { mode: 0o600 });
      console.error(`dump complete: ${lines.length - 1} records (encrypted) → ${out} + ${out}.key [both 0600] — destroying the .key file crypto-shreds this export`);
    }
    return;
  }

  if (verb === 'stream-scan') {
    // round-2 residual obligation (xiaoc binding): operator discoverability for
    // cap-omitted / never-distilled stream content. One scan face answering
    // 'is anything stuck?' — unconsumed entries past the staleness horizon are
    // the intervention signal (raise cap / stream-consume ceremony / investigate
    // distiller health). Consumed entries report their TTL countdown state.
    const staleHoursRaw = arg(args, 'stale-hours');
    const staleHours = staleHoursRaw === undefined ? 24 : Number(staleHoursRaw);
    if (!Number.isFinite(staleHours) || staleHours < 0) fail(`stream-scan: invalid --stale-hours '${staleHoursRaw}' — must be a non-negative number`);
    const store = new StreamStore(home);
    const meta = store.scanMetadata();
    const byBeacon = new Map<string, { total: number; consumed: number; unconsumed: number; oldestUnconsumedHours: number | null }>();
    const nowMs = Date.now();
    for (const e of meta) {
      const b = byBeacon.get(e.beacon) ?? { total: 0, consumed: 0, unconsumed: 0, oldestUnconsumedHours: null };
      b.total++;
      if (e.consumed_at !== null) {
        b.consumed++;
      } else {
        b.unconsumed++;
        const ageH = (nowMs - Date.parse(e.received_at)) / 3600_000;
        b.oldestUnconsumedHours = Math.max(b.oldestUnconsumedHours ?? 0, ageH);
      }
      byBeacon.set(e.beacon, b);
    }
    const report = {
      beacons: [...byBeacon.entries()].map(([beacon, b]) => ({
        beacon,
        ...b,
        oldestUnconsumedHours: b.oldestUnconsumedHours === null ? null : Math.round(b.oldestUnconsumedHours * 10) / 10,
        stuck: b.oldestUnconsumedHours !== null && b.oldestUnconsumedHours > staleHours,
      })),
      totals: {
        entries: meta.length,
        consumed: meta.filter((e) => e.consumed_at !== null).length,
        unconsumed: meta.filter((e) => e.consumed_at === null).length,
      },
      staleHorizonHours: staleHours,
      interventionPaths: 'stuck entries mean distillation never consumed them — paths: raise MNS_STREAM_DISTILL_CHAR_CAP / mns sync stream-consume ceremony / check MNS_MEMORY_DISTILL_URL health',
    };
    console.log(JSON.stringify(report, null, 2));
    const stuckCount = report.beacons.filter((b) => b.stuck).length;
    if (stuckCount > 0) console.error(`stream-scan WARNING: ${stuckCount} beacon(s) carry unconsumed entries older than ${staleHours}h — intervention paths in report`);
    process.exit(0);
  }

  if (verb === 'stream-consume') {
    // stream-memory xiaoc binding constraint: manual-consume is DANGEROUS GOODS.
    // It declares 'distillation happened' — if it actually did not, the TTL clock
    // starts anyway and the verbatim dies leaving NO product behind: silent abortion
    // of memory. The ceremony shape is therefore mandatory:
    //  - exact uppercase --yes required (anti-dumb discipline)
    //  - the consequence spelled in capitals at execution time
    //  - every consumed entry's marking is operator-override loud evidence
    // usage: mns sync stream-consume --home <dir> --beacon <mns-sid-...> [--through-turn N] --yes
    const beacon = arg(args, 'beacon');
    if (!beacon) fail('usage: mns sync stream-consume --home <dir> --beacon <mns-sid-...> [--through-turn N] --yes');
    const throughTurnRaw = arg(args, 'through-turn');
    const throughTurn = throughTurnRaw === undefined ? Infinity : Number(throughTurnRaw);
    if (throughTurnRaw !== undefined && (!Number.isInteger(throughTurn) || throughTurn < 0)) {
      fail(`stream-consume: invalid --through-turn '${throughTurnRaw}' — must be a non-negative integer`);
    }
    const yes = args.includes('--yes');
    console.error('WARNING — manual-consume declares that distillation of this session stream is COMPLETE.');
    console.error('If distillation did NOT actually happen, the TTL clock starts now and the verbatim');
    console.error('content will be crypto-shredded after expiry with NO distilled product left behind.');
    console.error('This declaration is irreversible in effect — the consumption watermark cannot be unwound.');
    if (!yes) {
      fail('refused — manual-consume requires the explicit --yes ceremony flag. Re-run with --yes only if you KNOW distillation completed.');
    }
    const store = new StreamStore(home);
    const entries = store.entriesOf(beacon);
    if (entries.length === 0) fail(`no stream entries for beacon ${beacon} — check the beacon id`);
    const eligible = entries.filter((e) => e.turn_seq <= throughTurn);
    const already = eligible.filter((e) => e.consumed_at !== null).length;
    // round-4: batch — one rewrite per ceremony, never per entry
    const marked = store.markConsumedMany(
      eligible.filter((e) => e.consumed_at === null).map((e) => e.entry_id),
      beacon,
    );
    console.error(`stream-consume OPERATOR-OVERRIDE: ${marked} entries of ${beacon.slice(0, 18)}… marked consumed by operator ceremony — TTL clocks started (${already} already consumed, skipped)`);
    process.exit(0);
  }

  if (verb === 'stream-clean') {
    // stream-memory user-seed clause: manual cleanup of stream entries older than N days.
    // Owner authority IS the source of destruction authority — manual-shred is isomorphic
    // to the forget doctrine. xiaoc binding constraints:
    //  - default shape cleans only CONSUMED entries (distillation already extracted value —
    //    destruction is garbage collection, never content loss)
    //  - --include-undistilled is the dangerous shape: undistilled content dies leaving NO
    //    product behind (silent-abortion family). It demands the anti-dumb ceremony:
    //    explicit --yes flag AND a loud warning naming the exact consequence, ceremony not menu.
    const days = Number(arg(args, 'days') ?? NaN);
    if (!Number.isFinite(days) || days < 0) fail('usage: mns sync stream-clean --home <dir> --days N [--include-undistilled --yes]');
    const includeUndistilled = args.includes('--include-undistilled');
    const yes = args.includes('--yes');
    const store = new StreamStore(home);
    const cutoff = Date.now() - days * 24 * 3600_000;
    const entries = store.scanMetadata();
    const consumedTargets: Array<{ entry_id: string; beacon: string; consumed_at: string }> = [];
    const undistilledTargets: Array<{ entry_id: string; beacon: string }> = [];
    for (const e of entries) {
      if (e.consumed_at !== null && Date.parse(e.consumed_at) < cutoff) {
        consumedTargets.push({ entry_id: e.entry_id, beacon: e.beacon, consumed_at: e.consumed_at });
      } else if (e.consumed_at === null && Date.parse(e.received_at) < cutoff) {
        undistilledTargets.push({ entry_id: e.entry_id, beacon: e.beacon });
      }
    }
    console.log(`stream-clean: ${consumedTargets.length} consumed entries older than ${days}d are cleanup candidates; ${undistilledTargets.length} undistilled entries older than ${days}d exist`);
    if (includeUndistilled && undistilledTargets.length > 0) {
      console.error('WARNING — you requested cleanup of UNDISTILLED stream entries.');
      console.error('These entries were NEVER distilled: destroying them loses the content');
      console.error('permanently with NO distilled product left behind. This is irreversible');
      console.error('crypto-shredding, not file deletion — recovery is constructively impossible.');
      if (!yes) {
        fail('refused — undistilled cleanup requires the explicit --yes ceremony flag (anti-dumb discipline). Re-run with --include-undistilled --yes if you fully accept the permanent loss.');
      }
    }
    let shredded = 0;
    for (const t of consumedTargets) {
      if (store.shredKey(t.entry_id)) shredded++;
    }
    console.log(`stream-clean: ${shredded} consumed entries crypto-shredded (keys destroyed, ciphertext permanently undecryptable)`);
    if (includeUndistilled && yes) {
      let hardShredded = 0;
      for (const t of undistilledTargets) {
        if (store.shredKey(t.entry_id)) hardShredded++;
      }
      console.error(`stream-clean OPERATOR-OVERRIDE: ${hardShredded} UNDISTILLED entries destroyed by explicit operator ceremony — content permanently unrecoverable, no distilled product exists`);
    } else if (undistilledTargets.length > 0) {
      console.log(`stream-clean: ${undistilledTargets.length} undistilled entries untouched — undistilled stream is immortal by doctrine (pass --include-undistilled --yes to override)`);
    }
    process.exit(0);
  }

  if (verb === 'gui') {
    // wave-7 P-C: read-only bank browser. loopback-only — there is deliberately no
    // --host flag: exposure is constructively impossible, not discouraged.
    const guiPort = parsePortArg(arg(args, 'port'), 8720);
    const { serveMemoryGui } = await import('./memory-gui.js');
    serveMemoryGui(home, guiPort);
    return;
  }

  if (verb === 'remote-init') {
    // wave-7 P-B: birth a remote-MCP channel identity (per label). Operator-present
    // ceremony — signs with the owner key, pins the channel in the trusted registry,
    // writes the endorsement. Writes entering through the remote endpoint then carry
    // the channel cert and derive at most remote_delegated (mechanism cap, never config).
    const label = arg(args, 'label') ?? 'default';
    const egress = arg(args, 'egress');
    if (!egress || !['strict', 'standard', 'open'].includes(egress)) {
      console.error(
        "remote-init REQUIRES --egress strict|standard|open — the egress level is the operator's explicit ceremony choice (proto2 nail-4).\n" +
          '  strict:   owner_self/human_authority memories never leave the device; secret/no-egress excluded; secret-shape redaction\n' +
          '  standard: secret category + no-egress tagged excluded; secret-shape redaction\n' +
          '  open:     no filtering — for your own trusted remote harness only',
      );
      process.exit(1);
    }
    const { initRemoteChannel } = await import('./delegate-init.js');
    const r = initRemoteChannel(home, label, { egress: egress as 'strict' | 'standard' | 'open' });
    console.log(JSON.stringify({
      channel: r.delegate_device_id,
      cert_id: r.cert_id,
      identity_path: r.identity_path,
      cert_path: r.cert_path,
      next: `mns mcp-http --home <dir> --port 8710  (token label: ${label})`,
    }, null, 2));
    return;
  }

  if (verb === 'fed-edit') {
    // B12 federation editing CLI contract (the GUI orchestrates THIS — never re-implements):
    // federation.json is the replication wiring manifest. Direct hand-editing is error-prone
    // JSON surgery; every mutation here is validated loudly and written atomically.
    //   mns sync fed-edit --home <dir> --show
    //   mns sync fed-edit --home <dir> --remove-peer <device_id>
    //   mns sync fed-edit --home <dir> --peer <device_id> --banks bank,vault
    //   mns sync fed-edit --home <dir> --cycle-ms <n>
    const fedFile = path.join(home, 'federation.json');
    const fed = fs.existsSync(fedFile)
      ? JSON.parse(fs.readFileSync(fedFile, 'utf8')) as { peers?: Array<Record<string, unknown>>; cycle_ms?: number }
      : { peers: [], cycle_ms: 30000 };
    fed.peers = fed.peers ?? [];
    const writeFed = (): void => {
      writeFileAtomic(fedFile, JSON.stringify(fed, null, 2) + '\n');
    };
    if (args.includes('--show') || (!arg(args, 'remove-peer') && !arg(args, 'peer') && !arg(args, 'cycle-ms'))) {
      console.log(JSON.stringify(fed, null, 2));
      return;
    }
    const removePeer = arg(args, 'remove-peer');
    if (removePeer) {
      const before = fed.peers.length;
      fed.peers = fed.peers.filter((x) => x.peer_device_id !== removePeer);
      if (fed.peers.length === before) fail(`fed-edit: no such peer '${removePeer}' — never silently pretend a removal happened`);
      writeFed();
      console.log(`fed-edit: peer ${removePeer} removed (${before} -> ${fed.peers.length} peers)`);
      return;
    }
    const peer = arg(args, 'peer');
    if (peer) {
      const entry = fed.peers.find((x) => x.peer_device_id === peer);
      if (!entry) fail(`fed-edit: no such peer '${peer}' — peers are born by pairing (mns sync pair/pair-complete), never fabricated by editing`);
      const banksArg = arg(args, 'banks');
      if (banksArg !== undefined) {
        const banks = banksArg.split(',').map((b) => b.trim()).filter(Boolean);
        if (banks.length === 0) fail('fed-edit: --banks resolves to an empty list — a peer replicating nothing is dead wiring; remove it instead');
        entry.banks = banks;
      }
      writeFed();
      console.log(`fed-edit: peer ${peer} updated — banks=${JSON.stringify(entry.banks ?? [])}`);
      return;
    }
    const cycleMs = arg(args, 'cycle-ms');
    if (cycleMs) {
      const n = Number(cycleMs);
      if (!Number.isInteger(n) || n < 1000) fail('fed-edit: --cycle-ms must be an integer >= 1000 — tighter loops are churn, not sync');
      fed.cycle_ms = n;
      writeFed();
      console.log(`fed-edit: cycle_ms=${n}`);
      return;
    }
    return;
  }

  if (verb === 'federation') {
    // wave-6 P0 (signed pipe-orchestration v1.0 §9): the production orchestration loop —
    // pipe mechanisms wave-5 built finally get their carrier. Foreground daemon v1;
    // supervision is the operator's choice. `--once` runs a single cycle for
    // diagnostics and tests
    const { runOrchestratorLoop } = await import('../profile/local-offline/orchestration.js');
    // D3 signed v0.2 (wave-6 closure amendment): semantic-arrival ignition. The pipe
    // hauls bytes into rep-inbox; without this hook nothing ever fires activation and
    // replicated memories stay invisible on the receiver forever — the HIGH hole the
    // external audits surfaced. Dependency injection keeps layering pure (profile
    // never imports memory). Engine constructed once, memoized (signed impl duty ② —
    // per-cycle reconstruction is a SQLite handle leak surface).
    runOrchestratorLoop(home, { once: args.includes('--once'), afterCycle: memoryAfterCycleFactory(home, openBank) });
    return;
  }
  const { engine, bank } = openBank(home);

  if (verb === 'device') {
    const id = engine.identity;
    console.log(JSON.stringify({
      device_id: id.device_id,
      public_key_spki_b64: id.public_key_spki_b64,
      encryption_public_key_spki_b64: id.encryption_public_key_spki_b64 ?? null,
    }, null, 2));
    return;
  }

  if (verb === 'init') {
    // wave-4 onboarding (user-flow audit 2026-12-18): the first-run wizard. The home
    // layout self-bootstraps on first engine construction — what a NEW USER actually
    // needs is not machinery but a guided sequence: who am I, who do I trust, how do
    // I wire hosts. Zero new machinery here either — every step points at an existing
    // command; the wizard's job is ordering and copy-paste-ready output, not new verbs.
    const id = engine.identity;
    ensurePrekeyPoolPublished(home, id);
    const pinFile = arg(args, 'pin-file');
    let pinned: string | null = null;
    if (pinFile) {
      const peer = JSON.parse(fs.readFileSync(pinFile, 'utf8')) as { device_id?: string; public_key_spki_b64?: string };
      if (!peer.device_id || !peer.public_key_spki_b64) fail('pin-file must be the JSON output of `mns sync device` from the peer');
      pinTrustedDeviceKey(home, {
        device_id: peer.device_id,
        public_key_spki_b64: peer.public_key_spki_b64,
        namespace_id: 'memory',
        status: 'active',
      } as Parameters<typeof pinTrustedDeviceKey>[1]);
      pinned = peer.device_id;
    }
    const banks = (() => {
      try {
        return bank.scan({}).length;
      } catch {
        return 0;
      }
    })();
    // federation.json skeleton (spec productization-wave7 §2 — implementation debt repaid,
    // spec does not yield to the debt): empty-peers closed-set default. Default closed means
    // every bank replicates NOWHERE until the operator adds a peer — the skeleton documents
    // the shape, not the connectivity.
    const fedFile = path.join(home, 'federation.json');
    if (!fs.existsSync(fedFile)) {
      fs.writeFileSync(fedFile, JSON.stringify({
        peers: [],
        cycle_ms: 30000,
        _comment: 'closed-set replication: a bank absent from every peer banks list replicates NOWHERE. add peers: {peer_device_id, egress_dir, banks[]}',
      }, null, 2));
    }
    const keysFile = path.join(home, 'trusted-device-keys.json');
    const peerCount = fs.existsSync(keysFile)
      ? (JSON.parse(fs.readFileSync(keysFile, 'utf8')) as { keys?: unknown[] }).keys?.length ?? 0
      : 0;
    const steps = [
      '1. IDENTITY — this device is ready. Give the JSON below to your OTHER devices (each runs `mns sync device` and you exchange the outputs out-of-band):',
      '2. TRUST — on each other device run: mns sync init --home <dir> --pin-file <this-device.json>  (one command both bootstraps and pins)',
      '3. FIRST SYNC — on the device holding memories: mns sync export --home <dir> --out pkg --target-device <peer-id> --recipient-pub <peer-encryption-pub>; move pkg + pkg-wraps to the peer; there: mns sync import --home <dir> --pkg pkg',
      '4. DELEGATION — for AI hosts writing on your behalf: mns delegate-init --home <dir> (mints owner_delegated certs; erasure/coverage powers require this in the federation)',
      '5. HOST WIRING — desktop hosts: point at mns mcp (stdio). Web hosts: run mns sync remote-init --home <dir> --label <name> --egress <strict|standard|open> then mns mcp-http --home <dir> --port 8710 behind your TLS tunnel (cloudflared must pass --http-host-header localhost or use the token-label host discipline). The server self-teaches memory discipline through the MCP channel (memory_skill tool + reminders) — no manual skill installation needed for MCP-capable hosts; installing skills/mns/SKILL.md manually is optional belt-and-suspenders for hosts with native skill mechanisms',
      '6. VERIFY — ask the host to memory_write a test fact, then memory_recall it from a second host. Cross-host memory is live when the second host reads what the first one wrote',
    ];
    console.log(JSON.stringify({
      status: 'initialized',
      home,
      device_id: id.device_id,
      public_key_spki_b64: id.public_key_spki_b64,
      encryption_public_key_spki_b64: id.encryption_public_key_spki_b64 ?? null,
      pinned_peer: pinned,
      peers_pinned_total: peerCount,
      memories_in_bank: banks,
      next_steps: steps,
    }, null, 2));
    return;
  }

  if (verb === 'export') {
    const outRaw = arg(args, 'out') ?? fail('export requires --out');
    const out = path.resolve(outRaw).replace(/[\\/]+$/, '') || path.resolve(outRaw);
    let skipArtifactPaths: string[] | undefined;
    const skipManifest = arg(args, 'skip-manifest');
    if (skipManifest) {
      const prior = JSON.parse(fs.readFileSync(skipManifest, 'utf8'));
      skipArtifactPaths = (prior.artifact_entries ?? []).map((e: { path: string }) => e.path);
    }
    const report = exportSyncPackage(engine, 'memory', 'bank', out, { skipArtifactPaths });
    const targetDevice = arg(args, 'target-device');
    const recipientPub = arg(args, 'recipient-pub');
    let wrapCount = 0;
    if (targetDevice || recipientPub) {
      if (!targetDevice || !recipientPub) fail('--target-device and --recipient-pub must be given together');
      const wraps = bank.exportWrappedKeys({ targetDeviceId: targetDevice, recipientEncryptionPubB64: recipientPub });
      // Wraps must NOT live inside the sync package: import validation treats unknown
      // pieces as unexpected and fails the whole package. Sibling dir instead.
      const wrapDir = out + '-wraps';
      fs.mkdirSync(wrapDir, { recursive: true });
      for (const w of wraps) {
        fs.writeFileSync(path.join(wrapDir, `${w.memory_id}.${targetDevice}.wrap.json`), JSON.stringify(w, null, 2), { mode: 0o600 });
        wrapCount++;
      }
    }
    if (wrapCount > 0) {
      // wave-8 signed v0.3 (hole-A closure): the export-side copy is a DESTRUCTION OBLIGATION,
      // not a memory exercise. The obligation registers mechanically here; `export-clean`
      // is the closure ceremony (overwrite+unlink) and stale obligations print loud warnings
      // on every mns sync invocation. Warning-without-mechanism was the death sentence
      // confessing itself — the registry is the mechanism.
      registerDestructionObligation(home, out + '-wraps', wrapCount);
      console.error('WRAP OBLIGATION REGISTERED: ' + out + '-wraps holds ' + wrapCount + ' live key copies. Once the recipient confirms import, close the ceremony: mns sync export-clean --home <this-home>. Until then these copies make forget reversible — timeout only WARNS, never blind-destroys (availability loss outranks leak risk).');
    }
    const localSpaces = new Set<string>(['bank']);
    try {
      const spacesDir = path.join(home, 'namespaces', MEMORY_NAMESPACE, 'spaces');
      if (fs.existsSync(spacesDir)) {
        for (const ent of fs.readdirSync(spacesDir, { withFileTypes: true })) {
          if (ent.isDirectory() && ent.name) localSpaces.add(ent.name);
        }
      }
      for (const sp of Object.keys(loadSpaceLocations(home))) localSpaces.add(sp);
    } catch { /* ignore */ }
    const provTuples = exportProvenanceSyncTuples(home, [...localSpaces]);
    let provFile: string | null = null;
    if (provTuples.length > 0) {
      provFile = out + '-provenance.json';
      writeFileAtomic(
        provFile,
        JSON.stringify({ schema: 'mnesic.provenance-sync.1', tuples: provTuples }, null, 2),
        0o600,
      );
    }
    console.log(JSON.stringify({ ...report, wrapped_keys: wrapCount, provenance_exported: provTuples.length }, null, 2));
    return;
  }

  if (verb === 'export-clean') {
    // wave-8 signed v0.3 — hole-A closure ceremony: operator confirms the recipient imported,
    // the machine executes overwrite+unlink on every registered wrap artifact. This is the
    // honest shape manual out-of-band transport can have: no return channel exists, so the
    // closure is a RITUAL not an automatic — but a ritualized discipline with a closure point,
    // not an open-ended 'remember to delete' obligation that never closes.
    const entries = destructionObligations(home).filter((e) => !e.cleared_at);
    if (entries.length === 0) {
      console.log(JSON.stringify({ pending: 0, note: 'no outstanding wrap destruction obligations' }));
      return;
    }
    const readline = await import('node:readline');
    const rl = readline.createInterface({ input: process.stdin, terminal: false });
    const lineQueue: string[] = [];
    const waiters: Array<(line: string) => void> = [];
    let closed = false;
    rl.on('line', (line) => {
      if (waiters.length > 0) waiters.shift()!(line);
      else lineQueue.push(line);
    });
    rl.on('close', () => {
      closed = true;
      while (waiters.length > 0) waiters.shift()!('');
    });
    const ask = (q: string): Promise<string> => {
      process.stdout.write(q);
      if (lineQueue.length > 0) return Promise.resolve(lineQueue.shift()!);
      if (closed) return Promise.resolve('');
      return new Promise((resolve) => {
        waiters.push(resolve);
      });
    };
    const results: Array<{ wrap_dir: string; outcome: string }> = [];
    try {
      for (const entry of entries) {
        console.log(`  obligation: ${entry.wrap_dir} (${entry.wrap_count} key copies, exported ${entry.exported_at})`);
        const yes = await ask('recipient import CONFIRMED? type YES to destroy the export-side copies (irreversible): ');
        if (yes.trim() !== 'YES') {
          results.push({ wrap_dir: entry.wrap_dir, outcome: 'skipped — not confirmed' });
          continue;
        }
        const destroyed = destroyWrapArtifacts(entry.wrap_dir);
        markObligationCleared(home, entry.wrap_dir);
        results.push({ wrap_dir: entry.wrap_dir, outcome: `destroyed ${destroyed} wrap artifacts — overwrite+unlink complete` });
      }
    } finally {
      rl.close();
    }
    console.log(JSON.stringify({ confirmed: results.filter((r) => r.outcome.startsWith('destroyed')).length, results }, null, 2));
    return;
  }

  if (verb === 'activate') {
    // wave-1 B-section activation consumer driver. --genesis-yes records the operator
    // ceremony (B-5b three-tier semantics): the display leads with the semi-independent
    // references a human CAN judge — time range and entry count — never the digest hex.
    if (args.includes('--genesis-assess')) {
      console.log(JSON.stringify(genesisAssessment(home), null, 2));
      return;
    }
    if (args.includes('--genesis-yes')) {
      const independent = args.includes('--second-copy-compared') ? 'second-copy-compared' as const : 'consent-only' as const;
      if (independent === 'consent-only') {
        console.error('WARNING: consent-only genesis — this anchor carries NO cryptographic verification value, it prevents silence only. The activation record will permanently carry this annotation (honesty over placebo).');
      }
      const assess = genesisAssessment(home);
      console.error(`genesis ceremony: ${assess.artifact_count} artifacts, time range ${assess.time_range?.first ?? '?'} .. ${assess.time_range?.last ?? '?'} — confirm these match your memory of the source device BEFORE accepting.`);
      recordGenesisCeremony(home, independent);
      console.error('genesis ceremony recorded.');
    }
    const report = runActivationScan(home, engine);
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (verb === 'import') {
    const pkgRaw = arg(args, 'pkg') ?? fail('import requires --pkg');
    const pkg = path.resolve(pkgRaw).replace(/[\\/]+$/, '') || path.resolve(pkgRaw);
    const report = importSyncPackage(engine, 'memory', 'bank', pkg);
    // round-4: erasure follows forget evidence wherever sync carries it — replicas shred
    // resident keys for every forgotten memory the package evidences, before any wrap applies
    const shreddedKeys = bank.enforceForgetErasure();
    const wrapDir = arg(args, 'wraps') ?? (pkg + '-wraps');
    const wraps: WrappedMemoryKey[] = [];
    const wrapFiles: Array<{ file: string; memoryId: string }> = [];
    if (fs.existsSync(wrapDir)) {
      for (const f of fs.readdirSync(wrapDir)) {
        if (!f.endsWith('.wrap.json')) continue;
        const parsed = JSON.parse(fs.readFileSync(path.join(wrapDir, f), 'utf8')) as WrappedMemoryKey;
        wraps.push(parsed);
        if (typeof parsed.memory_id === 'string' && parsed.memory_id) {
          wrapFiles.push({ file: f, memoryId: parsed.memory_id });
        }
      }
    }
    const keyReport = wraps.length > 0 ? bank.importWrappedKeys(wraps) : null;
    // round-7 xiaoc HIGH-1: the wrap transport artifact IS a key copy — immutable ciphertext
    // lives forever by doctrine and the recipient device key is never shredded, so any wrap
    // left on disk makes forget mathematically reversible on this device. A wrap whose key is
    // now resident (imported) or already present (identical) has zero residual utility and
    // total residual risk: overwrite+unlink with the same discipline as shredKey. Files whose
    // unwrap failed or conflicted SURVIVE for operator diagnosis — destroying evidence of a
    // failed import would be worse than the residue window.
    let wrapsDestroyed = 0;
    if (keyReport && fs.existsSync(wrapDir)) {
      const consumed = new Set([...keyReport.imported, ...keyReport.identical]);
      for (const { file: f, memoryId } of wrapFiles) {
        if (!consumed.has(memoryId)) continue;
        const fp = path.join(wrapDir, f);
        try {
          const len = fs.statSync(fp).size;
          if (len > 0) {
            const fd = fs.openSync(fp, 'r+');
            try {
              fs.writeSync(fd, crypto.randomBytes(len), 0, len, 0);
              fs.fsyncSync(fd);
            } finally {
              fs.closeSync(fd);
            }
          }
          fs.unlinkSync(fp);
          wrapsDestroyed++;
        } catch {
          // best-effort: a locked remnant is residue, never a wedge — same doctrine as keytree shred
        }
      }
    }
    const explicitProv = arg(args, 'provenance');
    const provPath = explicitProv ?? (pkg + '-provenance.json');
    let provenanceImport: { imported: number; skipped: number } | null = null;
    if (explicitProv && !fs.existsSync(provPath)) {
      fail(`provenance sidecar not found: ${provPath}`);
    }
    if (fs.existsSync(provPath)) {
      try {
        const rawProv = JSON.parse(fs.readFileSync(provPath, 'utf8')) as { schema?: unknown; tuples?: unknown };
        if (rawProv && typeof rawProv === 'object' && rawProv.schema === 'mnesic.provenance-sync.1' && Array.isArray(rawProv.tuples)) {
          provenanceImport = importProvenanceSyncTuples(home, rawProv.tuples as ProvenanceSyncTuple[]);
        } else {
          console.error(`mns sync import: ignoring provenance sidecar ${provPath} — unexpected schema or missing tuples array`);
        }
      } catch (err) {
        console.error(`mns sync import: ignoring malformed provenance sidecar ${provPath}: ${(err as Error).message}`);
      }
    }
    console.log(JSON.stringify({
      ...report,
      key_import: keyReport,
      forget_erasure_shredded: shreddedKeys,
      wraps_destroyed: wrapsDestroyed,
      ...(provenanceImport ? { provenance_import: provenanceImport } : {}),
    }, null, 2));
    return;
  }

  if (verb === 'revoke-key') {
    // xiaoc hunt round-9/round-10 composite: delegation certificates are bearer credentials —
    // death needs an operator path AND the death must propagate. First draft flipped the local
    // registry only (local death, fleet alive — xiaoc's round-10 kill shot); the corrected
    // shape emits a signed DeviceTrustTransition through the existing pipeline: sync packages
    // carry it, admitTrustEvidence applies it on every peer, epoch ordering makes it
    // forward-only fleet-wide. Un-revoking stays impossible — resurrection would reanimate
    // everything signed during the compromise window.
    const devId = arg(args, 'device-id') ?? fail('revoke-key requires --device-id <id>');
    const reg = loadTrustedDeviceKeys(home);
    const targets = reg.keys.filter((k) => k.device_id === devId && k.status === 'active');
    if (targets.length === 0) fail(`no active trusted key for device ${devId} — nothing to revoke (already revoked/retired or never pinned)`);
    const identity = loadOrCreateDeviceIdentity(home);
    for (const k of targets) {
      issueTrustTransition({
        homeDir: home,
        identity,
        namespaceId: k.namespace_id,
        spaceId: k.space_id ?? 'bank',
        subjectDeviceId: k.device_id,
        subjectPublicKeySpkiB64: k.public_key_spki_b64,
        transition: 'revoke',
        toStatus: 'revoked',
        reason: arg(args, 'reason') ?? 'operator revocation via mns revoke-key',
      });
    }
    // apply locally immediately (the transition evidence is the truth; the registry flip is
    // its projection — same path peers will take at admit time)
    for (const k of reg.keys) {
      if (k.device_id === devId && k.status === 'active') {
        (k as { status: string }).status = 'revoked';
      }
    }
    saveTrustedDeviceKeys(home, reg);
    console.log(JSON.stringify({ revoked: targets.length, device_id: devId, propagation: 'signed trust-transition emitted — sync carries revocation fleet-wide; forward-only, irreversible by design' }, null, 2));
    return;
  }

  if (verb === 'pin') {
    // Out-of-band trust pinning: the operator physically carries the source device's
    // `device` output (or its trusted-device-keys.json entries) to this machine.
    // Trust never travels inside sync packages — that would be self-certifying.
    const devFile = arg(args, 'device-file') ?? fail('pin requires --device-file <json>');
    const dev = JSON.parse(fs.readFileSync(devFile, 'utf8'));
    if (typeof dev.device_id !== 'string' || typeof dev.public_key_spki_b64 !== 'string' || !dev.device_id || !dev.public_key_spki_b64) {
      fail('device-file missing required fields device_id/public_key_spki_b64 — refusing to pin unverifiable material');
    }
    const entry = pinTrustedDeviceKey(home, {
      device_id: dev.device_id,
      namespace_id: 'memory',
      space_id: 'bank',
      public_key_spki_b64: dev.public_key_spki_b64,
      encryption_public_key_spki_b64: dev.encryption_public_key_spki_b64 ?? undefined,
      status: 'active',
      note: dev.note ?? 'pinned via mns sync pin (out-of-band)',
    } as Parameters<typeof pinTrustedDeviceKey>[1]);
    console.log(JSON.stringify({ pinned: entry.device_id, status: entry.status }, null, 2));
    return;
  }

  if (verb === 'pin-admin-root') {
    // s2 round-2: trust-admin root authorizations never self-admit from packages
    // (self-certifying prevention) — without this verb the ONLY operator tooling had no
    // path to pin them, so fleet trust lifecycle (pin/retire/revoke transitions) could
    // never validate anywhere and incident response degenerated to hand-editing JSON on
    // every machine. Same out-of-band discipline as pin: the operator physically carries
    // the root authorization file; the CLI validates shape + signature self-consistency
    // so garbage/partial files never mint a trust anchor.
    const authFile = arg(args, 'auth-file') ?? fail('pin-admin-root requires --auth-file <json>');
    const auth = JSON.parse(fs.readFileSync(authFile, 'utf8')) as Record<string, unknown>;
    const shapeOk =
      auth.schema_version === 'mnesic.trust-admin-auth.1' &&
      typeof auth.authorization_id === 'string' &&
      typeof auth.trust_domain_id === 'string' &&
      typeof auth.grantee_device_id === 'string' &&
      typeof auth.issuer_device_id === 'string' &&
      typeof auth.signature_b64 === 'string' &&
      Array.isArray(auth.allowed_operations);
    if (!shapeOk) fail('auth-file is not a well-formed trust-admin authorization — refusing to pin unverifiable material');
    if (auth.parent_authorization_ref) {
      fail('non-root authorization carries parent_authorization_ref — refusing to pin a delegated authorization as a trust anchor; roots have no parent');
    }
    // the root is self-issued: issuer and grantee are the same device, and the signature
    // must verify against the issuer key embedded in the authorization itself. This check
    // cannot substitute for operator verification of provenance — it only refuses
    // corrupted/tampered files before they become anchors.
    const { signature_b64: _sig, ...unsigned } = auth;
    void _sig;
    // signature verification is MANDATORY and needs an independent key source — the auth
    // object never embeds the issuer key (signCanonicalObject signs bare). Sources in
    // priority order: --issuer-pub (operator carries it with the file, same physical
    // channel), or this device's own identity when the issuer IS this device (genesis
    // re-pin shape). Without either the ceremony cannot verify and must refuse.
    const issuerPubArg = arg(args, 'issuer-pub');
    const issuerPub = issuerPubArg
      ?? (auth.issuer_device_id === engine.identity.device_id ? engine.identity.public_key_spki_b64 : undefined);
    if (!issuerPub) {
      fail('cannot verify the authorization signature — pass --issuer-pub <spki-b64> from the issuer device file (the same out-of-band channel as the auth file)');
    }
    if (!verifyCanonicalObjectSignature(auth as never, issuerPub)) {
      fail('authorization signature does not verify against the issuer key — corrupted or tampered file, refusing to pin');
    }
    void unsigned;
    const ref = canonicalObjectHash(auth as never);
    pinTrustedAdminRoot(home, String(auth.trust_domain_id), ref);
    console.log(JSON.stringify({ pinned: ref, trust_domain_id: auth.trust_domain_id }, null, 2));
    return;
  }

  if (verb === 'presence') {
    // presence heartbeat (presence/claim v1): agents beat periodically — each beat is
    // self-signed by construction (the CLI uses the device identity, so signer==claimant
    // structurally). `--seq` optional; scan reads freshness, death is inferred never written
    const { beatPresence, scanLiveness } = await import('./presence.js');
    const { loadOrCreateDeviceIdentity } = await import('../profile/local-offline/crypto-keys.js');
    const identity = loadOrCreateDeviceIdentity(home);
    if (args.includes('--scan')) {
      const live = scanLiveness(home, new Set([identity.device_id]));
      console.log(JSON.stringify(live, null, 2));
      process.exit(0);
    }
    // beat sequence is self-maintained: count existing lines as the next seq
    const fs2 = await import('node:fs');
    const path2 = await import('node:path');
    // wave-5 time-window rotation repair (round-1 R1-1): the legacy single-file stream
    // never exists anymore — seq derived from it collapsed to a constant 1, killing fork
    // detection mathematics (same-seq-different-content is THE fork evidence). Derivation
    // now enumerates every segment: seq = total beats across the whole chain + 1.
    let seq = 1;
    try {
      const dir = path2.join(home, 'presence');
      const segFiles = fs2.readdirSync(dir).filter((f: string) => f.startsWith(`${identity.device_id}.seg`) && f.endsWith('.jsonl'));
      let total = 0;
      for (const f of segFiles) {
        total += fs2.readFileSync(path2.join(dir, f), 'utf8').split('\n').filter((l: string) => l.trim().length > 0 && !l.includes('"summary":true')).length;
      }
      // legacy pre-rotation stream counts too if it exists — migration residue
      try {
        total += fs2.readFileSync(path2.join(dir, `${identity.device_id}.jsonl`), 'utf8').split('\n').filter((l: string) => l.trim().length > 0).length;
      } catch { /* no legacy stream — expected post-rotation */ }
      seq = total + 1;
    } catch {
      seq = 1;
    }
    const beat = beatPresence(home, identity, seq);
    console.log(JSON.stringify({ beat: seq, instance: identity.device_id, wall: beat.wall_iso }));
    process.exit(0);
  }

  if (verb === 'attest') {
    // mns attest (wave-1 C-1b): the ONLY mint channel for human_authority — the owner
    // device key is physically present here, which is exactly what the tier means. MCP YES
    // can never mint this tier (the host model does not hold the owner key); its ceiling is
    // owner_self. Threat-model honesty (C-1d): the cryptographic increment over owner_self
    // is ZERO — same owner key signs; the tier difference is purely procedural (a human
    // being actually read and confirmed). Device-resident malware holding the owner key can
    // mint arbitrary human_authority. Do not imagine more defense than that.
    //
    // Ceremony: each memory's exact content is displayed; the operator types uppercase YES
    // to attest, anything else skips (fail-closed). Batch fatigue countermeasure (xiaoc
    // LOW-4 / spec C-1b): batches over 10 items randomly sample 2 items for
    // proof-of-reading — the operator must type the last 5 characters of the content,
    // which is mechanical evidence they actually read; a mismatch skips the item.
    if (args.includes('--confirm-erasure')) {
      // owner-tier execution of pending delegated erasures (wave-2 W2-1): destruction
      // deserves the same physical-presence evidence as attestation — the owner key is
      // here, so the confirmation can actually mean something. Each pending request is
      // displayed with whatever content remains decryptable; exact YES executes the real
      // tombstone (owner-signed) and shreds. Anything else skips — destruction fail-closed.
      const pending = bank.pendingErasures();
      if (pending.length === 0) {
        console.log(JSON.stringify({ pending: 0, confirmed: 0, note: 'no pending erasures — the queue is normally empty; a non-empty queue is itself an audit signal' }));
        return;
      }
      const readline = await import('node:readline');
      const rl = readline.createInterface({ input: process.stdin, terminal: false });
      const lineQueue: string[] = [];
      const waiters: Array<(line: string) => void> = [];
      let closed = false;
      rl.on('line', (line) => {
        if (waiters.length > 0) waiters.shift()!(line);
        else lineQueue.push(line);
      });
      rl.on('close', () => {
        closed = true;
        while (waiters.length > 0) waiters.shift()!('');
      });
      const ask = (q: string): Promise<string> => {
        process.stdout.write(q);
        if (lineQueue.length > 0) return Promise.resolve(lineQueue.shift()!);
        if (closed) return Promise.resolve('');
        return new Promise((res) => waiters.push((line) => res(line)));
      };
      const results: Array<{ memory_id: string; outcome: string }> = [];
      for (let i = 0; i < pending.length; i++) {
        const p = pending[i];
        const entry = bank.read(p.memory_id);
        console.log(`--- [${i + 1}/${pending.length}] pending erasure: ${p.memory_id}`);
        console.log(`  requested_up_to_revision: ${p.requested_up_to_revision}  reason: ${p.reason}`);
        console.log(`  content: ${entry?.content ? entry.content.slice(0, 200) : '[undecryptable or already absent]'}`);
        const yes = await ask('type YES to EXECUTE destruction (irreversible crypto-shred): ');
        if (yes.trim() !== 'YES') {
          results.push({ memory_id: p.memory_id, outcome: 'skipped — not confirmed' });
          continue;
        }
        try {
          // tombstone human_authority shape (wave-4 item 3, v1.0 signed): mint the ceremony
          // proof AT the moment of YES — binding closure over all four replay dimensions:
          // purpose (erasure-confirm), object (memory_id), instance (petition_binding from
          // the exact petition record being confirmed), time (confirmed_at — 24h execution
          // window enforced downstream). Content binding uses the reviewed plaintext hash
          // when decryptable; undecryptable confirms are blind-confirm evidence by design
          // (scan-visible, never hidden).
          const identity = engine.identity;
          const contentHash = entry?.content
            ? crypto.createHash('sha256').update(entry.content, 'utf8').digest('hex')
            : '0'.repeat(64); // blind-confirm — the null-hash itself is the evidence of its shape
          const petTxn = (p as { commit_txn_id?: string }).commit_txn_id ?? '';
          const unsignedProof = {
            nonce: crypto.randomBytes(16).toString('hex'),
            content_sha256: contentHash,
            purpose: 'erasure-confirm',
            channel: 'local_cli',
            confirmed_at: new Date().toISOString(),
            signer_device_id: identity.device_id,
            public_key_spki_b64: identity.public_key_spki_b64,
            memory_id: p.memory_id,
            requested_up_to_revision: p.requested_up_to_revision,
            petition_binding: erasurePetitionBinding(p.memory_id, p.requested_up_to_revision, petTxn),
          };
          const { canonicalJson } = await import('../core/canonical.js');
          const privKey = crypto.createPrivateKey({
            key: Buffer.from(identity.private_key_pkcs8_b64, 'base64'),
            format: 'der',
            type: 'pkcs8',
          });
          const sig = crypto.sign(null, Buffer.from(canonicalJson(unsignedProof), 'utf8'), privKey);
          const proof = { ...unsignedProof, signature_b64: sig.toString('base64') };
          const r = bank.confirmErasure(p.memory_id, undefined, proof);
          results.push({ memory_id: p.memory_id, outcome: `destroyed (txn ${r.txn_id}) — human_authority tombstone` });
        } catch (error) {
          results.push({ memory_id: p.memory_id, outcome: `failed — ${(error as Error).message.slice(0, 120)}` });
        }
      }
      rl.close();
      console.log(JSON.stringify({ pending: pending.length, confirmed: results.filter((r) => r.outcome.startsWith('destroyed')).length, results }, null, 2));
      return;
    }
    const ids = args.slice(1).filter((a) => !a.startsWith('--'));
    const positional = ids.filter((a) => a !== 'attest');
    const memIds = positional.filter((a, i) => args[args.indexOf(a) - 1] !== '--home' && !['--home'].includes(a) && a !== home);
    const targets = memIds.filter((a) => !a.startsWith('-') && a !== verb);
    if (targets.length === 0) fail('usage: mns sync attest --home <dir> <memory_id...>');
    // line-queue input reader: attach the line listener IMMEDIATELY and buffer every
    // line — rl.question loses piped lines that arrive before a question is pending
    // (line events fire whether or not anyone is listening), which truncates batch
    // ceremonies fed from a pipe. The queue never loses input and behaves identically
    // for interactive TTY use.
    const readline = await import('node:readline');
    const rl = readline.createInterface({ input: process.stdin, terminal: false });
    const lineQueue: string[] = [];
    const waiters: Array<(line: string) => void> = [];
    let closed = false;
    rl.on('line', (line) => {
      if (waiters.length > 0) waiters.shift()!(line);
      else lineQueue.push(line);
    });
    rl.on('close', () => {
      closed = true;
      while (waiters.length > 0) waiters.shift()!('');
    });
    const ask = (q: string): Promise<string> => {
      process.stdout.write(q);
      if (lineQueue.length > 0) return Promise.resolve(lineQueue.shift()!);
      if (closed) return Promise.resolve('');
      return new Promise((res) => waiters.push((line) => res(line)));
    };
    // proof-of-reading sample positions must be UNPREDICTABLE (xiaoc wave-1 closing
    // review): the adversary here is not an attacker but operator fatigue itself — fixed
    // positions are learned after two runs, and the ceremony degrades into two genuine
    // reads plus n-2 unconscious blind signs. Only unpredictable sampling forces reading
    // everything. Behavioral-economics threat model, not an attacker threat model.
    const porIndexes = new Set<number>();
    if (targets.length > 10) {
      while (porIndexes.size < 2) porIndexes.add(crypto.randomInt(0, targets.length));
    }
    const results: Array<{ memory_id: string; outcome: string; revision?: number }> = [];
    for (let i = 0; i < targets.length; i++) {
      const mid = targets[i];
      const entry = bank.read(mid);
      if (!entry || !entry.content) {
        results.push({ memory_id: mid, outcome: 'skipped — missing or forgotten' });
        continue;
      }
      console.log(`--- [${i + 1}/${targets.length}] ${mid} [category=${entry.category}, importance=${entry.importance}]`);
      console.log(entry.content);
      console.log('---');
      let attested = false;
      if (porIndexes.has(i)) {
        const ans = await ask('proof-of-reading: type the LAST 5 characters of the content above exactly: ');
        const want = entry.content.slice(-5);
        if (ans === want) {
          const yes = await ask('content verified. type YES to attest: ');
          attested = yes.trim() === 'YES';
        } else {
          results.push({ memory_id: mid, outcome: 'skipped — proof-of-reading mismatch (fail-closed)' });
          continue;
        }
      } else {
        const yes = await ask('type YES to attest this exact content: ');
        attested = yes.trim() === 'YES';
      }
      if (!attested) {
        results.push({ memory_id: mid, outcome: 'skipped — operator did not confirm' });
        continue;
      }
      // mint the ceremony proof: signature over the canonical unsigned proof with the
      // owner device private key — scan-time verification requires content binding
      // equality (sha256 of this revision's plaintext) and signer/key material match.
      const identity = engine.identity;
      const unsignedProof = {
        nonce: crypto.randomBytes(16).toString('hex'),
        content_sha256: crypto.createHash('sha256').update(entry.content, 'utf8').digest('hex'),
        purpose: 'mns attest',
        channel: 'local_cli',
        confirmed_at: new Date().toISOString(),
        signer_device_id: identity.device_id,
        public_key_spki_b64: identity.public_key_spki_b64,
      };
      const { canonicalJson } = await import('../core/canonical.js');
      const privKey = crypto.createPrivateKey({
        key: Buffer.from(identity.private_key_pkcs8_b64, 'base64'),
        format: 'der',
        type: 'pkcs8',
      });
      const sig = crypto.sign(null, Buffer.from(canonicalJson(unsignedProof), 'utf8'), privKey);
      const proof = { ...unsignedProof, signature_b64: sig.toString('base64') };
      try {
        const u = bank.update(mid, {
          content: entry.content,
          importance: entry.importance,
          category: entry.category,
          tags: entry.tags,
          source: 'operator-attested',
          confirmation_proof: proof,
        });
        results.push({ memory_id: mid, outcome: 'attested -> human_authority', revision: u.revision });
      } catch (error) {
        results.push({ memory_id: mid, outcome: `failed — ${(error as Error).message.slice(0, 120)}` });
      }
    }
    rl.close();
    console.log(JSON.stringify({ attested: results.filter((r) => r.outcome.startsWith('attested')).length, total: targets.length, results }, null, 2));
    return;
  }

  if (verb === 'export-playbooks') {
    const outDir = arg(args, 'out');
    if (!outDir) {
      fail('export-playbooks requires --out <dir>');
    }
    const spaceFilter = arg(args, 'space');
    if (spaceFilter !== undefined && (!/^[a-zA-Z0-9._-]+$/.test(spaceFilter) || spaceFilter.includes('..'))) {
      fail(`export-playbooks invalid --space '${spaceFilter}'`);
    }
    const spacesRoot = path.join(home, 'namespaces', 'memory', 'spaces');
    const locations = loadSpaceLocations(home);
    const discoveredSpaces = spaceFilter
      ? [spaceFilter]
      : [
          ...new Set([
            ...Object.keys(loadSpacesMeta(home)),
            ...(fs.existsSync(spacesRoot)
              ? fs.readdirSync(spacesRoot, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name)
              : []),
            ...Object.keys(locations),
          ]),
        ];
    const effectiveSpaces = discoveredSpaces.length > 0 ? discoveredSpaces : ['bank'];
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
    const entries: ReturnType<MemoryBank['scan']> = [];
    const scannedSpaces: string[] = [];
    for (const sp of effectiveSpaces) {
      const root = locations[sp] ?? path.join(spacesRoot, sp);
      if (!fs.existsSync(path.join(root, 'state.sqlite'))) continue;
      const bank = new MemoryBank(engine, { spaceId: sp });
      entries.push(...bank.scan({}));
      scannedSpaces.push(sp);
    }
    const result = exportPlaybooksToDir(entries, outDir);
    console.log(JSON.stringify({
      out: path.resolve(outDir),
      spaces: scannedSpaces,
      exported_count: result.exported.length,
      skipped_count: result.skipped.length,
      exported: result.exported,
      skipped: result.skipped,
    }, null, 2));
    return;
  }

}

void main();
