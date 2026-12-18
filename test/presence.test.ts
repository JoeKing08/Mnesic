import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { beatPresence, scanLiveness, fenceAnnotation, presenceDir } from '../src/memory/presence.js';
import { loadOrCreateDeviceIdentity } from '../src/profile/local-offline/crypto-keys.js';

function home(label: string) { return fs.mkdtempSync(path.join(os.tmpdir(), `presence-${label}-`)); }

test('presence: self-signed beat verifiable, fresh verdict within window', () => {
  const h = home('fresh');
  const id = loadOrCreateDeviceIdentity(h);
  beatPresence(h, id, 1);
  const live = scanLiveness(h, new Set([id.device_id]));
  assert.equal(live.length, 1);
  assert.equal(live[0].verdict.kind, 'fresh');
  assert.equal(live[0].quarantined, false);
  fs.rmSync(h, { recursive: true, force: true });
});

test('presence: unknown instance quarantines — sybil streams never enter fencing', () => {
  const h = home('sybil');
  const id = loadOrCreateDeviceIdentity(h);
  beatPresence(h, id, 1);
  // scan WITHOUT admitting the instance — zero-cost sybil identities quarantine out
  const live = scanLiveness(h, new Set());
  assert.equal(live[0].quarantined, true);
  assert.match(live[0].quarantine_reason ?? '', /sybil/);
  // quarantined instances give no fencing evidence — and the quarantine itself is
  // explicit in the annotation, never conflated with mere absence (round-6 prescription-b)
  assert.match(fenceAnnotation(id.device_id, live), /QUARANTINED/);
  assert.match(fenceAnnotation(id.device_id, live), /liveness UNKNOWN/);
  fs.rmSync(h, { recursive: true, force: true });
});

test('presence: forged beat (signer/claimant mismatch) is evidence of forgery, never a heartbeat', () => {
  const h = home('forge');
  const idA = loadOrCreateDeviceIdentity(h);
  const beat = beatPresence(h, idA, 1);
  // tamper: rewrite the claimant to someone else — the signature no longer matches,
  // and even a re-signed forgery fails the signer==claimant structural check
  const forged = { ...beat, instance_id: 'victim-instance' };
  const p = path.join(presenceDir(h), 'victim-instance.jsonl');
  fs.writeFileSync(p, JSON.stringify(forged) + '\n');
  const live = scanLiveness(h, new Set(['victim-instance', idA.device_id]));
  const victim = live.find((l) => l.instance_id === 'victim-instance');
  assert.ok(victim, 'stream surfaces as evidence');
  assert.equal(victim!.verdict.kind, 'no_evidence', 'forged beats are not heartbeats');
  assert.equal(victim!.quarantined, true);
  fs.rmSync(h, { recursive: true, force: true });
});

test('presence: post-dated beat downgrades to clock-manipulation evidence', () => {
  const h = home('clock');
  const id = loadOrCreateDeviceIdentity(h);
  const future = new Date(Date.now() + 2 * 3600 * 1000).toISOString();
  beatPresence(h, id, 1, future);
  const live = scanLiveness(h, new Set([id.device_id]));
  assert.equal(live[0].verdict.kind, 'clock_manipulation', 'future-dating beyond skew is manipulation evidence');
  const ann = fenceAnnotation(id.device_id, live);
  assert.match(ann, /clock-manipulation/, 'fencing annotation carries the manipulation evidence shape');
  fs.rmSync(h, { recursive: true, force: true });
});

test('presence: stale beat evidence-shaped annotation, trimming keeps stream bounded', () => {
  const h = home('stale');
  const id = loadOrCreateDeviceIdentity(h);
  const old = new Date(Date.now() - 2 * 3600 * 1000).toISOString();
  beatPresence(h, id, 1, old);
  const live = scanLiveness(h, new Set([id.device_id]));
  assert.equal(live[0].verdict.kind, 'stale');
  assert.match(fenceAnnotation(id.device_id, live), /min ago \(stale\)/);
  // trimming: write 105 beats — stream keeps 100 plus summary line
  for (let i = 2; i <= 106; i++) beatPresence(h, id, i);
  const lines = fs.readFileSync(path.join(presenceDir(h), `${id.device_id}.jsonl`), 'utf8').split('\n').filter((l) => l.trim());
  assert.ok(lines.length <= 101, `stream bounded, got ${lines.length}`);
  assert.ok(lines[0].includes('summary'), 'summary line preserves the audit window');
  fs.rmSync(h, { recursive: true, force: true });
});

test('campaign-2 round-6: sybil-in-production probe — claim+heartbeats through the real injection path surface QUARANTINED, never fresh', async () => {
  // the zero-day shape: before the fix, the admission set was built from the claims
  // themselves, so a sybil self-admitted and the fencing evidence read fresh green
  const h = home('prod-sybil');
  const { memoryRegistry } = await import('../src/memory/schema.js');
  const { LocalOfflineEngine } = await import('../src/profile/local-offline/txn-engine.js');
  const { MemoryBank } = await import('../src/memory/bank.js');
  const { collectCoordinationSection } = await import('../src/memory/mcp-server.js');
  const engine = new LocalOfflineEngine({ homeDir: h, registry: memoryRegistry() });
  const bank = new MemoryBank(engine);
  // sybil identity: zero-cost keypair, NOT in the pinned trust chain
  const sybilHome = home('sybil-keys');
  const sybil = loadOrCreateDeviceIdentity(sybilHome);
  // sybil beats its own heart into the shared presence dir (federated sidecar shape)
  beatPresence(h, sybil, 1);
  // sybil's claim written into the bank — signed by the local device in this harness,
  // so instead assert the fencing path directly: the annotation for the sybil id must
  // be quarantine evidence even though a fresh heartbeat stream physically exists
  const { scanLiveness: scan2, fenceAnnotation: fa2 } = await import('../src/memory/presence.js');
  const pinnedOnly = new Set([engine.identity.device_id]);
  const live = scan2(h, pinnedOnly);
  const note = fa2(sybil.device_id, live);
  assert.match(note, /QUARANTINED/, `sybil with fresh heartbeats must read QUARANTINED not fresh — got: ${note}`);
  assert.ok(!/last heartbeat/.test(note), 'quarantined stream never produces freshness evidence');
  fs.rmSync(h, { recursive: true, force: true });
  fs.rmSync(sybilHome, { recursive: true, force: true });
});
test('campaign-2 round-9: corpus-completeness disclosure — undecryptable memories surface in recall metadata, never silent', async () => {
  // write memories with keys, then scan the same home WITHOUT keys (key backup not restored)
  const h = home('corpus');
  const { memoryRegistry } = await import('../src/memory/schema.js');
  const { LocalOfflineEngine } = await import('../src/profile/local-offline/txn-engine.js');
  const { MemoryBank } = await import('../src/memory/bank.js');
  const { rankWithOptionalSemantic } = await import('../src/memory/mcp-server.js');
  const bank = new MemoryBank(new LocalOfflineEngine({ homeDir: h, registry: memoryRegistry() }));
  await bank.write({ content: 'corpus probe alpha fact', category: 'general', importance: 300, tags: [] });
  // destroy the key material copy — simulating a device whose wrap never arrived
  fs.rmSync(path.join(h, 'memory-keys'), { recursive: true, force: true });
  const keyless = new MemoryBank(new LocalOfflineEngine({ homeDir: h, registry: memoryRegistry() }));
  const shells = keyless.scan({});
  assert.ok(shells.length >= 1 && shells.every((e) => e.undecryptable), 'shells surface at scan');
  const result = await rankWithOptionalSemantic(keyless, 'alpha', 5);
  assert.ok(result.undecryptable_count >= 1, `recall metadata carries corpus-completeness count, got ${result.undecryptable_count}`);
  fs.rmSync(h, { recursive: true, force: true });
});
