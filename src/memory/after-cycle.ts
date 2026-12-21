import { activationIgnition } from './activation.js';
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
