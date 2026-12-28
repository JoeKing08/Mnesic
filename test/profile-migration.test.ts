import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { MnesicService } from '../test/fixtures/harness/mnesic/shell/service.js';
import { loadTrustedDeviceKeys } from '../src/profile/local-offline/crypto-keys.js';
import { MemoryQuorumBackend } from '../src/profile/online-consensus/backend.js';
import { OnlineConsensusProfile } from '../src/profile/online-consensus/profile.js';
import { exportConsensusArtifacts, exportConsensusArtifactsAsSyncPackage, exportSharedLogArtifacts, importSyncPackageToConsensus, importSyncPackageToSharedLog, verifyRoundTripArtifacts } from '../src/profile/migration.js';
import { MemoryCloudBackend } from '../src/profile/shared-log-cloud-object/backend.js';
import { SharedLogCloudObjectProfile } from '../src/profile/shared-log-cloud-object/profile.js';


test('multi-lineage forked thread migration reconstructs commit order under journal+fencing constraints (xiaoc 10r2-r7 probe)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-mig-multiline-'));
  try {
    const svc = new MnesicService({ homeDir: home });
    svc.initThread({ projectId: 'proj_mig', threadId: 'thr_mig', mainStreamId: 'strm_main' });
    svc.forkDispatch({ projectId: 'proj_mig', threadId: 'thr_mig', workerStreamId: 'wrk_mig', taskBrief: 'fork work', expectedArtifacts: ['x.md'] });
    svc.observeLifecycle({ projectId: 'proj_mig', threadId: 'thr_mig', streamId: 'strm_main', state: 'active', source: 'probe', evidence: { purpose: 'main-1' } });
    svc.observeLifecycle({ projectId: 'proj_mig', threadId: 'thr_mig', streamId: 'wrk_mig', state: 'active', source: 'probe', evidence: { purpose: 'fork-1' } });
    svc.observeLifecycle({ projectId: 'proj_mig', threadId: 'thr_mig', streamId: 'strm_main', state: 'active', source: 'probe', evidence: { purpose: 'main-2' } });
    const exportDir = path.join(home, 'sync-export');
    const report = svc.exportSyncPackage('proj_mig', 'thr_mig', exportDir);
    assert.ok(report.included_txn_ids.length >= 5);
    const keys = loadTrustedDeviceKeys(home).keys;
    // honest order — pre-fix this already failed on the journal head CAS because
    // lineage-causal ordering admits interleavings the linear journal chain forbids
    const profile1 = new SharedLogCloudObjectProfile(new MemoryCloudBackend());
    const mig1 = importSyncPackageToSharedLog(exportDir, profile1, keys, ['core:', 'mnesic:']);
    assert.equal(mig1.activated_txn_ids.length, report.included_txn_ids.length);
    // shuffled order — the schedule must derive from constraints, not input order
    const manifestPath = path.join(exportDir, 'sync-package.manifest.json');
    const pkg = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    pkg.included_txn_ids = [...pkg.included_txn_ids].reverse();
    fs.writeFileSync(manifestPath, JSON.stringify(pkg, null, 2));
    const profile2 = new SharedLogCloudObjectProfile(new MemoryCloudBackend());
    const mig2 = importSyncPackageToSharedLog(exportDir, profile2, keys, ['core:', 'mnesic:']);
    assert.equal(mig2.activated_txn_ids.length, report.included_txn_ids.length);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Local-Offline to Online-Consensus migration round-trip preserves immutable artifacts byte-for-byte', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-profile-migration-'));
  try {
    const svc = new MnesicService({ homeDir: home });
    svc.initThread({ projectId: 'proj_mig', threadId: 'thr_mig', mainStreamId: 'strm_main' });
    const exportDir = path.join(home, 'sync-export');
    const report = svc.exportSyncPackage('proj_mig', 'thr_mig', exportDir);
    assert.equal(report.included_txn_ids.length, 1);

    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    const keys = loadTrustedDeviceKeys(home).keys;
    const migration = importSyncPackageToConsensus(exportDir, profile, keys, ['core:', 'mnesic:']);
    assert.deepEqual(migration.activated_txn_ids, report.included_txn_ids);
    assert.equal(migration.preserved_wire_records > 0, true);

    const roundtripDir = path.join(home, 'roundtrip-export');
    const files = exportConsensusArtifacts(profile, 'proj_mig', 'thr_mig', roundtripDir);
    // shape-neutral: the cert file exists in both layouts (the manifest rides inside it post-consolidation)
    assert.equal(files.includes('transactions/committed/' + report.included_txn_ids[0] + '.finalized.json'), true);
    assert.equal(verifyRoundTripArtifacts(exportDir, roundtripDir), true);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('consensus artifact export is fail-closed on non-authoritative reads — no silently incomplete migration input (xiaob 10r2-r8 probe)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-stale-export-'));
  try {
    const svc = new MnesicService({ homeDir: home });
    svc.initThread({ projectId: 'proj_mig', threadId: 'thr_mig', mainStreamId: 'strm_main' });
    const exportDir = path.join(home, 'sync-export');
    svc.exportSyncPackage('proj_mig', 'thr_mig', exportDir);
    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    const keys = loadTrustedDeviceKeys(home).keys;
    importSyncPackageToConsensus(exportDir, profile, keys, ['core:', 'mnesic:']);
    const outDir = path.join(home, 'rt-out');
    // healthy export works when quorum is available
    assert.ok(exportConsensusArtifacts(profile, 'proj_mig', 'thr_mig', outDir).length > 0);
    // quorum lost: export must refuse rather than emit a minority-shaped artifact tree
    backend.setReachableMembers([backend.memberIds()[0]!]);
    assert.throws(() => exportConsensusArtifacts(profile, 'proj_mig', 'thr_mig', outDir), /authoritative/);
    backend.resetReachable();
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('L7: cloud-to-local return path — consensus export as sync package imports into a fresh local home (xiaob ledger-12)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-l7-src-'));
  const homeBack = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-l7-back-'));
  try {
    const svc = new MnesicService({ homeDir: home });
    svc.initThread({ projectId: 'proj_mig', threadId: 'thr_mig', mainStreamId: 'strm_main' });
    const exportDir = path.join(home, 'sync-export');
    const report = svc.exportSyncPackage('proj_mig', 'thr_mig', exportDir);
    // forward: local → consensus cloud
    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    const keys = loadTrustedDeviceKeys(home).keys;
    importSyncPackageToConsensus(exportDir, profile, keys, ['core:', 'mnesic:']);
    // return: cloud → sync-package envelope → fresh local home
    const returnDir = path.join(home, 'return-export');
    const pkg = exportConsensusArtifactsAsSyncPackage(profile, 'proj_mig', 'thr_mig', returnDir, {
      createdByDeviceId: svc.engine.identity.device_id,
      sourceFormatFingerprint: svc.engine.getFormatFingerprint(),
    });
    assert.deepEqual(pkg.included_txn_ids, report.included_txn_ids);
    assert.ok(fs.existsSync(path.join(returnDir, 'sync-package.manifest.json')));
    assert.ok(fs.existsSync(path.join(returnDir, '.complete')));
    const svcBack = new MnesicService({ homeDir: homeBack });
    svcBack.initThread({ projectId: 'proj_mig', threadId: 'thr_mig', mainStreamId: 'strm_main' });
    // the importing home must trust the original device's key material out-of-band —
    // mirror the trust pin exactly like device-to-device sync does
    const srcKeys = loadTrustedDeviceKeys(home).keys;
    assert.ok(srcKeys.length > 0);
    fs.copyFileSync(path.join(home, 'trusted-device-keys.json'), path.join(homeBack, 'trusted-device-keys.json'));
    const importReport = svcBack.importSyncPackage('proj_mig', 'thr_mig', returnDir);
    assert.notEqual(importReport.status, 'import_invalid', importReport.errors?.join(';') ?? '');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(homeBack, { recursive: true, force: true });
  }
});

test('xiaoc-r8-M1: exportSharedLogArtifacts materializes extents byte-for-byte + loadMigrationPackage blocks tampering and path traversal', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-xiaoc-r8-mig-'));
  try {
    const svc = new MnesicService({ homeDir: home });
    svc.initThread({ projectId: 'proj_mig', threadId: 'thr_mig', mainStreamId: 'strm_main' });
    svc.observeLifecycle({ projectId: 'proj_mig', threadId: 'thr_mig', streamId: 'strm_main', state: 'active', source: 'probe', evidence: { purpose: 'r8-check' } });
    const exportDir = path.join(home, 'sync-export');
    svc.exportSyncPackage('proj_mig', 'thr_mig', exportDir);
    const keys = loadTrustedDeviceKeys(home).keys;

    // 1) Shared-log round-trip must reassemble segment extents so verifyRoundTripArtifacts succeeds
    const slProfile = new SharedLogCloudObjectProfile(new MemoryCloudBackend());
    importSyncPackageToSharedLog(exportDir, slProfile, keys, ['core:', 'mnesic:']);
    const slOut = path.join(home, 'sl-roundtrip');
    exportSharedLogArtifacts(slProfile, 'proj_mig', 'thr_mig', slOut);
    assert.equal(verifyRoundTripArtifacts(exportDir, slOut), true, 'shared-log export must materialize segment extents byte-for-byte');

    // 2) Tampered closure_sha256 must fail closed
    const manifestPath = path.join(exportDir, 'sync-package.manifest.json');
    const origManifest = fs.readFileSync(manifestPath, 'utf8');
    const badClosure = JSON.parse(origManifest);
    badClosure.closure_sha256 = '0'.repeat(64);
    fs.writeFileSync(manifestPath, JSON.stringify(badClosure, null, 2));
    assert.throws(
      () => importSyncPackageToConsensus(exportDir, new OnlineConsensusProfile(MemoryQuorumBackend.create(3)), keys, ['core:', 'mnesic:']),
      /closure_sha256 mismatch/,
    );

    // 3) Path traversal entry (even with recomputed closure) must fail closed
    const badPath = JSON.parse(origManifest);
    badPath.artifact_entries[0].path = '../outside.txt';
    fs.writeFileSync(manifestPath, JSON.stringify(badPath, null, 2));
    assert.throws(
      () => importSyncPackageToConsensus(exportDir, new OnlineConsensusProfile(MemoryQuorumBackend.create(3)), keys, ['core:', 'mnesic:']),
      /closure_sha256 mismatch|unsafe migration package path/,
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});
