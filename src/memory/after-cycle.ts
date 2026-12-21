import { activationIgnition } from './activation.js';
import { StreamStore } from './stream-store.js';
import { scanStreamForgetEvidence, enforceStreamForgetEvidence } from './stream-forget.js';
import { MemoryBank } from './bank.js';
import { keyDistributionCycle } from './rewrap.js';
import type { LocalOfflineEngine } from '../profile/local-offline/txn-engine.js';

type OpenBankFn = (homeDir: string) => { engine: LocalOfflineEngine; bank: MemoryBank };

/**
 * The production afterCycle hook — ONE wiring consumed by the federation verb AND by
 * probes (same-effect-path doctrine: a lookalike harness would probe nothing).
 * Lives in its own module so probes import it WITHOUT the CLI side effects of
 * memory-sync (`void main()` at import). Duties per cycle, every failure
 * loud-never-fatal:
 *  1. activation ignition (D3 signed v0.2 — pipe hauls bytes, nothing fires without this)
 *  2. EAGER erasure enforcement (wave-8 LOW closure — scan-side invariant-4 is lazy;
 *     a replica that never scans leaves key files as forensic residue)
 *  3. pipe-carried key distribution (wave-8 §3bis — rewrap signal/answer/consume)
 */
export function memoryAfterCycleFactory(home: string, openBank: OpenBankFn): () => void {
  let memoEngine: LocalOfflineEngine | null = null;
  let memoBank: MemoryBank | null = null;
  return (): void => {
    if (!memoEngine) memoEngine = openBank(home).engine;
    activationIgnition(home, memoEngine)();
    if (!memoBank) memoBank = new MemoryBank(memoEngine);
    try {
      memoBank.enforceForgetErasure();
    } catch (err) {
      console.error(`eager forget-erasure incomplete (retry next cycle): ${(err as Error).message}`);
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
        scanUndecryptableCount: () => memoBank!.scan({}).filter((e) => (e as { undecryptable?: boolean }).undecryptable).length,
        exportWraps: (t, pub) => memoBank!.exportWrappedKeys({ targetDeviceId: t, recipientEncryptionPubB64: pub }),
        importWraps: (wraps) => memoBank!.importWrappedKeys(wraps as never),
      });
    } catch (err) {
      console.error(`wave-8 key distribution cycle incomplete (retry next cycle): ${(err as Error).message}`);
    }
  };
}
