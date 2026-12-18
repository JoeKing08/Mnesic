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
  // quarantined instances give no fencing evidence
  assert.equal(fenceAnnotation(id.device_id, live), 'no presence evidence');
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
