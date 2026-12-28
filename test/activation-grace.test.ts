/**
 * activation-grace.test.ts — grace-window time semantics for transient vs adversarial
 * invalidity. transport-agnostic protection: half-copied artifacts (interrupted manual
 * copies, crashed writes) are byte-indistinguishable from corruption; TIME is the only
 * oracle. (survives the cloud-pipe cut: the protection is not cloud-specific)
 */
import test from 'node:test';
import assert from 'node:assert/strict';

test('WAN-L5: activation grace window — recordInvalid freezes budget in-transit, ticks after grace (function-level lock)', async () => {
  // bite-1 mechanism probe against the PRODUCTION function (doctrine: the probe consumes
  // the same pipe the forest ranger watches). in-grace repeated failures cost nothing;
  // past-grace the corruption budget ticks and escalation arms.
  const { recordInvalid } = await import('../src/memory/activation.js');
  const mkState = () => ({ v: 1 as const, activated: {}, corrupt_failures: {} } as never);
  // in-transit shape: failure repeats every cycle (the scan IS the retry event) but
  // the budget never ticks while time has not spoken
  const st1 = mkState();
  for (let i = 0; i < 8; i++) {
    const { inGrace } = recordInvalid(st1, 'digest-transit', 'pinned range hash mismatch — half upload');
    assert.ok(inGrace, `cycle ${i}: inside grace`);
  }
  const rec1 = (st1 as { corrupt_failures: Record<string, { count: number; permanent: boolean }> }).corrupt_failures['digest-transit'];
  assert.equal(rec1.count, 0, '8 failures inside grace cost ZERO budget — transient-invalid is absorbed not escalated');
  assert.equal(rec1.permanent, false, 'never quarantined in-transit');
  // adversarial shape: the SAME failure persisting past the grace window — time has spoken
  const st2 = mkState();
  recordInvalid(st2, 'digest-evil', 'pinned range hash mismatch — persistent');
  const rec2 = (st2 as { corrupt_failures: Record<string, { count: number; first_invalid_at?: string }> }).corrupt_failures['digest-evil'];
  rec2.first_invalid_at = new Date(Date.now() - 11 * 60 * 1000).toISOString(); // age past the 10min grace
  for (let i = 0; i < 5; i++) {
    const { inGrace } = recordInvalid(st2, 'digest-evil', 'pinned range hash mismatch — persistent');
    assert.ok(!inGrace, `cycle ${i}: past grace, escalation owns it`);
  }
  assert.equal((st2 as { corrupt_failures: Record<string, { count: number; permanent: boolean }> }).corrupt_failures['digest-evil'].count, 5, 'budget ticks past grace — persistent invalidity is corruption evidence');
  assert.equal((st2 as { corrupt_failures: Record<string, { permanent: boolean }> }).corrupt_failures['digest-evil'].permanent, true, 'loud permanent quarantine armed after budget exhaustion');
  // recovery shape: a file that was failing but completed upload stops failing — grace
  // never harmed it (count 0 means no escalation scar even if it was sick for 9 minutes)
});

test('xiaob-r3-ACT1: runActivationScan rejects traversal shard relative_path loudly without escaping staging', async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const crypto = await import('node:crypto');
  const { runActivationScan, recordGenesisCeremony } = await import('../src/memory/activation.js');
  const { LocalOfflineEngine } = await import('../src/profile/local-offline/txn-engine.js');
  const { memoryRegistry } = await import('../src/memory/schema.js');

  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-act-trav-'));
  try {
    const eng = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
    const artifactPath = 'transactions/committed/txn-evil.finalized.json';
    const digest = crypto.createHash('sha256').update(artifactPath).digest('hex').slice(0, 32);
    const certBytes = Buffer.from(JSON.stringify({
      txn_id: 'txn-evil',
      embedded_manifest: {
        shards: [{ relative_path: '../../../escaped.txt', byte_offset: 0, byte_length: 4, range_sha256: '0'.repeat(64) }],
      },
    }));
    fs.mkdirSync(path.join(home, 'rep-inbox'), { recursive: true });
    fs.writeFileSync(path.join(home, 'rep-inbox', digest), certBytes);
    const sha = crypto.createHash('sha256').update(certBytes).digest('hex');
    const chainHash = crypto.createHash('sha256').update(`${artifactPath}:${certBytes.length}:${sha}:genesis:W`).digest('hex');
    fs.writeFileSync(
      path.join(home, 'rep-waterline-ledger.jsonl'),
      JSON.stringify({ v: 1, artifact_path: artifactPath, offset: certBytes.length, bytes_sha256: sha, prev_hash: 'genesis', chain_hash: chainHash, at: new Date().toISOString() }) + '\n',
    );
    recordGenesisCeremony(home, 'consent-only');
    const report = runActivationScan(home, eng);
    assert.equal(report.activated.length, 0, 'traversal cert must never activate');
    assert.ok(report.retryable_errors.some((e) => /traversal|unsafe/i.test(e.error)), 'traversal refused loudly');
    assert.equal(fs.existsSync(path.join(home, 'escaped.txt')), false, 'no file written outside staging');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});
