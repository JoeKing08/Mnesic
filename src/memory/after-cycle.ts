import fs from 'node:fs';
import path from 'node:path';
import { activationIgnition } from './activation.js';
import { StreamStore } from './stream-store.js';
import { scanStreamForgetEvidence, enforceStreamForgetEvidence } from './stream-forget.js';
import { MemoryBank } from './bank.js';
import { MEMORY_DEFAULT_SPACE, MEMORY_NAMESPACE } from './schema.js';
import { keyDistributionCycle } from './rewrap.js';
import type { WrappedMemoryKey } from './keywrap.js';
import { loadSpaceLocations } from '../profile/local-offline/space-locations.js';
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
        exportWraps: (t, pub) => {
          const all: WrappedMemoryKey[] = [];
          for (const spaceId of spaces) {
            try {
              all.push(...getBank(spaceId).exportWrappedKeys({ targetDeviceId: t, recipientEncryptionPubB64: pub }));
            } catch (err) {
              console.error(`exportWrappedKeys incomplete for space '${spaceId}': ${(err as Error).message}`);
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
  };
}
