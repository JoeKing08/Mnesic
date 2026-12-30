import fs from 'node:fs';
import path from 'node:path';
import { activationIgnition } from './activation.js';
import { StreamStore } from './stream-store.js';
import { scanStreamForgetEvidence, enforceStreamForgetEvidence } from './stream-forget.js';
import { MemoryBank } from './bank.js';
import { MEMORY_DEFAULT_SPACE, MEMORY_NAMESPACE } from './schema.js';
import { keyDistributionCycle, inboxDigestPath, ledgerArtifactPaths } from './rewrap.js';
import { ensurePrekeyPoolPublished } from './prekey-store.js';
import { MemoryKeyStore } from './keys.js';
import type { WrappedMemoryKey } from './keywrap.js';
import { loadSpaceLocations } from '../profile/local-offline/space-locations.js';
import { mirrorSpaceProvenance } from '../profile/local-offline/replication.js';
import { importProvenanceSyncTuples, type ProvenanceSyncTuple } from './provenance-index.js';
import type { LocalOfflineEngine } from '../profile/local-offline/txn-engine.js';

type OpenBankFn = (homeDir: string) => { engine: LocalOfflineEngine; bank: MemoryBank };

function discoverLocalBankSpaces(homeDir: string): string[] {
  const spaces = new Set<string>();
  const spacesDir = path.join(homeDir, 'namespaces', MEMORY_NAMESPACE, 'spaces');
  if (fs.existsSync(spacesDir)) {
    try {
      for (const ent of fs.readdirSync(spacesDir, { withFileTypes: true })) {
        if (ent.isDirectory()) spaces.add(ent.name);
      }
    } catch { /* unreadable spaces dir handled by fallback below */ }
  }
  try {
    for (const [spaceId, extRoot] of Object.entries(loadSpaceLocations(homeDir))) {
      if (fs.existsSync(extRoot)) spaces.add(spaceId);
    }
  } catch (err) {
    console.error(`space-locations.json unreadable in after-cycle (continuing with in-home spaces): ${(err as Error).message}`);
  }
  if (spaces.size === 0) spaces.add(MEMORY_DEFAULT_SPACE);
  return [...spaces].sort();
}

const MAX_PROVENANCE_IMPORT_FILE_BYTES = 4 * 1024 * 1024;
const MAX_PROVENANCE_IMPORT_FANOUT = 64;
const MAX_PROVENANCE_IMPORT_TUPLES_PER_CYCLE = 10_000;

/**
 * Resolves the closed set of local bank spaces federated to `peerDeviceId` in
 * `federation.json` (S35 per-(bank, peer) routing boundary).
 *  - When `federation.json` exists: strictly returns the intersection of `spaces`
 *    and the union of `peer.banks` entries matching `peerDeviceId` (empty if unrouted).
 *  - When `federation.json` is absent (standalone unit harness): permits only the
 *    default `'bank'` space so non-default private vaults never leak keys by default.
 */
function routedSpacesForPeer(homeDir: string, peerDeviceId: string, localSpaces: readonly string[]): string[] {
  const fedPath = path.join(homeDir, 'federation.json');
  const localSet = new Set(localSpaces);
  if (!fs.existsSync(fedPath)) {
    return localSet.has(MEMORY_DEFAULT_SPACE) ? [MEMORY_DEFAULT_SPACE] : [];
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(fedPath, 'utf8')) as {
      peers?: Array<{ peer_device_id?: unknown; banks?: unknown }>;
    };
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.peers)) {
      return [];
    }
    const allowed = new Set<string>();
    for (const p of parsed.peers) {
      if (!p || typeof p !== 'object' || p.peer_device_id !== peerDeviceId || !Array.isArray(p.banks)) continue;
      for (const b of p.banks) {
        if (typeof b === 'string' && localSet.has(b)) allowed.add(b);
      }
    }
    return [...allowed].sort();
  } catch {
    return [];
  }
}

/**
 * The production afterCycle hook — ONE wiring consumed by the federation verb AND by
 * probes (same-effect-path doctrine: a lookalike harness would probe nothing).
 * Lives in its own module so probes import it WITHOUT the CLI side effects of
 * mns sync (`void main()` at import). Duties per cycle, every failure
 * loud-never-fatal:
 *  1. activation ignition (D3 signed v0.2 — pipe hauls bytes, nothing fires without this)
 *  2. EAGER erasure enforcement across ALL local/mounted bank spaces (wave-8 LOW closure —
 *     scan-side invariant-4 is lazy; a replica that never scans leaves key files as residue)
 *  3. pipe-carried key distribution routed per bank space (wave-8 §3bis — rewrap signal/answer/consume)
 */
export function memoryAfterCycleFactory(home: string, openBank: OpenBankFn): () => void {
  let memoEngine: LocalOfflineEngine | null = null;
  const memoBanks = new Map<string, MemoryBank>();
  const ingestedProvenanceFiles = new Map<string, string>();
  const getBank = (spaceId: string): MemoryBank => {
    let bank = memoBanks.get(spaceId);
    if (!bank) {
      bank = new MemoryBank(memoEngine!, { spaceId });
      memoBanks.set(spaceId, bank);
    }
    return bank;
  };
  return (): void => {
    if (!memoEngine) memoEngine = openBank(home).engine;
    activationIgnition(home, memoEngine)();
    const spaces = discoverLocalBankSpaces(home);
    for (const spaceId of spaces) {
      try {
        getBank(spaceId).enforceForgetErasure();
      } catch (err) {
        console.error(`eager forget-erasure incomplete for space '${spaceId}' (retry next cycle): ${(err as Error).message}`);
      }
    }
    // round-5 closure (xiaoc attack accepted): conviction is STATE not EVENT.
    // Every cycle re-folds ALL stream-forget evidence present in this home and
    // re-executes enforcement — a key or segment arriving AFTER its conviction
    // (replication reordering is a spec first-class citizen) meets the convicted
    // set at the next cycle boundary regardless of arrival order. The enforcement
    // seam here is isomorphic to memory's enforceForgetErasure two lines up:
    // evidence is a persistent fact, never a one-shot trigger.
    try {
      const store = new StreamStore(home);
      for (const artifact of scanStreamForgetEvidence(home)) {
        const r = enforceStreamForgetEvidence(home, artifact, (id) => store.shredKey(id));
        if (r.refused) console.error(`stream-forget artifact ${artifact.batch_id} failed verification in after-cycle — refused fail-closed`);
      }
    } catch (err) {
      console.error(`stream-forget cycle enforcement incomplete (retry next cycle): ${(err as Error).message}`);
    }
    try {
      const identity = (memoEngine as unknown as { identity: import('../profile/local-offline/crypto-keys.js').LocalDeviceIdentity }).identity;
      try {
        ensurePrekeyPoolPublished(home, identity);
      } catch (err) {
        console.error(`prekey pool ignition incomplete (retry next cycle): ${(err as Error).message}`);
      }
      const keyStore = new MemoryKeyStore(home);
      keyDistributionCycle({
        homeDir: home,
        identity,
        scanUndecryptableCount: () => {
          let total = 0;
          for (const spaceId of spaces) {
            try {
              total += getBank(spaceId).scan({}).filter((e) => (e as { undecryptable?: boolean }).undecryptable).length;
            } catch (err) {
              console.error(`undecryptable scan incomplete for space '${spaceId}': ${(err as Error).message}`);
            }
          }
          return total;
        },
        exportWraps: (t, pub, freshWrapped) => {
          const all: WrappedMemoryKey[] = [];
          const allowedSpaces = routedSpacesForPeer(home, t, spaces);
          for (const spaceId of allowedSpaces) {
            try {
              const allIds = keyStore.listKeyIds(spaceId);
              const missing = freshWrapped ? allIds.filter((id) => !freshWrapped.has(id)) : allIds;
              if (missing.length === 0) continue;
              all.push(...getBank(spaceId).exportWrappedKeys({ targetDeviceId: t, recipientEncryptionPubB64: pub, memoryIds: missing }));
            } catch (err) {
              console.error(`exportWrappedKeys incomplete for space '${spaceId}': ${(err as Error).message}`);
            }
          }
          return all;
        },
        exportProactiveWraps: (t, pub, alreadyWrapped) => {
          const all: WrappedMemoryKey[] = [];
          const allowedSpaces = routedSpacesForPeer(home, t, spaces);
          for (const spaceId of allowedSpaces) {
            try {
              const missing = keyStore.listKeyIds(spaceId).filter((id) => !alreadyWrapped.has(id));
              if (missing.length === 0) continue;
              all.push(...getBank(spaceId).exportWrappedKeys({ targetDeviceId: t, recipientEncryptionPubB64: pub, memoryIds: missing }));
            } catch (err) {
              console.error(`proactive exportWrappedKeys incomplete for space '${spaceId}': ${(err as Error).message}`);
            }
          }
          return all;
        },
        importWraps: (wraps) => {
          const imported: string[] = [];
          const identical: string[] = [];
          const bySpace = new Map<string, WrappedMemoryKey[]>();
          for (const raw of wraps) {
            if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
            const w = raw as WrappedMemoryKey;
            const targetSpace = typeof w.space_id === 'string' && w.space_id.length > 0 ? w.space_id : MEMORY_DEFAULT_SPACE;
            const list = bySpace.get(targetSpace) ?? [];
            list.push(w);
            bySpace.set(targetSpace, list);
          }
          for (const [spaceId, group] of bySpace) {
            if (!spaces.includes(spaceId)) continue;
            try {
              const res = getBank(spaceId).importWrappedKeys(group);
              imported.push(...res.imported);
              identical.push(...res.identical);
            } catch (err) {
              console.error(`importWrappedKeys incomplete for space '${spaceId}': ${(err as Error).message}`);
            }
          }
          return { imported, identical };
        },
      });
    } catch (err) {
      console.error(`wave-8 key distribution cycle incomplete (retry next cycle): ${(err as Error).message}`);
    }
    try {
      const allowedSpaceSet = new Set(spaces);
      const tuples: ProvenanceSyncTuple[] = [];
      // 1) Primary per-space provenance-mirror/*.json snapshots
      for (const rel of ledgerArtifactPaths(home, 'provenance-mirror/')) {
        if (tuples.length >= MAX_PROVENANCE_IMPORT_TUPLES_PER_CYCLE) break;
        const p = inboxDigestPath(home, rel);
        let st: fs.Stats;
        try {
          st = fs.statSync(p);
        } catch {
          continue;
        }
        if (st.size <= 0) continue;
        if (st.size > MAX_PROVENANCE_IMPORT_FILE_BYTES) {
          console.error(`provenance replication: skipping oversized mirror ${rel} (${st.size}B > ${MAX_PROVENANCE_IMPORT_FILE_BYTES}B cap)`);
          continue;
        }
        const sig = `${st.mtimeMs}:${st.size}`;
        if (ingestedProvenanceFiles.get(p) === sig) continue;
        try {
          const parsed = JSON.parse(fs.readFileSync(p, 'utf8')) as {
            schema?: unknown;
            space?: unknown;
            tuples?: unknown;
          };
          if (
            parsed &&
            typeof parsed === 'object' &&
            parsed.schema === 'mnesic.provenance-sync.1' &&
            Array.isArray(parsed.tuples)
          ) {
            const declaredSpace = typeof parsed.space === 'string' && parsed.space.trim() ? parsed.space.trim() : null;
            for (const rawT of parsed.tuples) {
              if (tuples.length >= MAX_PROVENANCE_IMPORT_TUPLES_PER_CYCLE) break;
              if (!rawT || typeof rawT !== 'object') continue;
              const t = rawT as ProvenanceSyncTuple;
              if (declaredSpace && t.space !== declaredSpace) continue;
              if (!allowedSpaceSet.has(t.space)) continue;
              tuples.push(t);
            }
          }
          ingestedProvenanceFiles.set(p, sig);
        } catch {
          // skip malformed mirror payload
        }
      }
      // 2) Legacy stream-provenance.jsonl fallback (bounded size + bounded fan-out)
      for (const rel of ledgerArtifactPaths(home, 'stream-provenance.jsonl')) {
        if (tuples.length >= MAX_PROVENANCE_IMPORT_TUPLES_PER_CYCLE) break;
        const p = inboxDigestPath(home, rel);
        let st: fs.Stats;
        try {
          st = fs.statSync(p);
        } catch {
          continue;
        }
        if (st.size <= 0) continue;
        if (st.size > MAX_PROVENANCE_IMPORT_FILE_BYTES) {
          console.error(`provenance replication: skipping oversized ledger ${rel} (${st.size}B > ${MAX_PROVENANCE_IMPORT_FILE_BYTES}B cap)`);
          continue;
        }
        const sig = `${st.mtimeMs}:${st.size}`;
        if (ingestedProvenanceFiles.get(p) === sig) continue;
        const lines = fs.readFileSync(p, 'utf8').split('\n');
        for (const line of lines) {
          if (tuples.length >= MAX_PROVENANCE_IMPORT_TUPLES_PER_CYCLE) break;
          const trimmed = line.trim();
          if (!trimmed) continue;
          try {
            const parsed = JSON.parse(trimmed) as Record<string, unknown>;
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue;
            const origin = typeof parsed.origin === 'string' ? parsed.origin : 'distill';
            const at = typeof parsed.at === 'string' ? parsed.at : new Date().toISOString();
            const beacon = typeof parsed.beacon === 'string' ? parsed.beacon : '';
            const space = typeof parsed.space === 'string' && parsed.space.length > 0 ? parsed.space : MEMORY_DEFAULT_SPACE;
            if (!allowedSpaceSet.has(space)) continue;
            const bornIds = Array.isArray(parsed.born_ids)
              ? parsed.born_ids.filter((x): x is string => typeof x === 'string').slice(0, MAX_PROVENANCE_IMPORT_FANOUT)
              : [];
            const updatedIds = Array.isArray(parsed.updated_ids)
              ? parsed.updated_ids.filter((x): x is string => typeof x === 'string').slice(0, MAX_PROVENANCE_IMPORT_FANOUT)
              : [];
            const sourceEntryIds = Array.isArray(parsed.source_entry_ids)
              ? parsed.source_entry_ids.filter((x): x is string => typeof x === 'string').slice(0, MAX_PROVENANCE_IMPORT_FANOUT)
              : [];
            const entryIds = sourceEntryIds.length > 0 ? sourceEntryIds : [''];
            for (const mid of bornIds) {
              for (const eid of entryIds) {
                if (tuples.length >= MAX_PROVENANCE_IMPORT_TUPLES_PER_CYCLE) break;
                tuples.push({
                  origin: origin as ProvenanceSyncTuple['origin'],
                  at,
                  beacon,
                  space,
                  memory_id: mid,
                  entry_id: eid,
                  kind: 'born',
                });
              }
            }
            for (const mid of updatedIds) {
              for (const eid of entryIds) {
                if (tuples.length >= MAX_PROVENANCE_IMPORT_TUPLES_PER_CYCLE) break;
                tuples.push({
                  origin: origin as ProvenanceSyncTuple['origin'],
                  at,
                  beacon,
                  space,
                  memory_id: mid,
                  entry_id: eid,
                  kind: 'updated',
                });
              }
            }
          } catch { /* skip malformed line */ }
        }
        ingestedProvenanceFiles.set(p, sig);
      }
      if (tuples.length > 0) {
        importProvenanceSyncTuples(home, tuples);
      }
      // Keep externally-mounted and in-home space provenance mirrors fresh for the next sender pass
      let extLocations: Record<string, string> = {};
      try {
        extLocations = loadSpaceLocations(home);
      } catch { /* ignore unreadable space-locations.json */ }
      for (const spaceId of spaces) {
        const spaceRoot = extLocations[spaceId] ?? path.join(home, 'namespaces', MEMORY_NAMESPACE, 'spaces', spaceId);
        if (fs.existsSync(spaceRoot)) {
          try {
            mirrorSpaceProvenance(home, spaceRoot, spaceId);
          } catch { /* best-effort mirror refresh */ }
        }
      }
    } catch (err) {
      console.error(`provenance replication ingest incomplete (retry next cycle): ${(err as Error).message}`);
    }
  };
}
