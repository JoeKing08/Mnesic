// wave-5 presence replication (design v1.0 signed): heartbeats are device-global,
// live at home level, and the pipe grew a second walk root instead of evicting them.
// These probes pin the load-bearing rulings:
//   (a) presence streams replicate end-to-end — scanArtifacts second walk root emits
//       frames, receiver lands them in rep-inbox/presence/, scanLiveness reads them
//       unified with local streams (storage separated, reading unified)
//   (b) egress isolation — replicated arrivals NEVER re-enter the emit scan (the
//       export directory never contains imports; loop storms constructively impossible)
//   (c) trim death by rotation — no file rewrite: byte offsets stay honest
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { ReplicationSender, ReplicationReceiver, scanArtifacts } from '../src/profile/local-offline/replication.js';
import { beatPresence, scanLiveness } from '../src/memory/presence.js';
import { loadOrCreateDeviceIdentity } from '../src/profile/local-offline/crypto-keys.js';

function home(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `presrep-${label}-`));
}

function wirePair(label: string): { aHome: string; bHome: string; cleanup: () => void } {
  const aHome = home(`${label}a`);
  const bHome = home(`${label}b`);
  return {
    aHome, bHome,
    cleanup: () => { fs.rmSync(aHome, { recursive: true, force: true }); fs.rmSync(bHome, { recursive: true, force: true }); },
  };
}

test('P5a: presence streams replicate — remote heartbeat becomes liveness evidence on receiver', () => {
  const { aHome, bHome, cleanup } = wirePair('e2e');
  try {
    const aId = loadOrCreateDeviceIdentity(aHome);
    for (let seq = 1; seq <= 3; seq++) beatPresence(aHome, aId, seq);
    // simulate rotation: the active window passed — rename the segment into a past
    // window number (rotation is a pure naming fact; beat bytes and signatures are
    // untouched, which is exactly what real rotation looks like to the pipe)
    const pdir = path.join(aHome, 'presence');
    const cur = fs.readdirSync(pdir).find((f) => f.includes('.seg'));
    const pastWindow = Math.floor(Date.now() / (5 * 60 * 1000)) - 2;
    fs.renameSync(path.join(pdir, cur!), path.join(pdir, `${aId.device_id}.seg${pastWindow}.jsonl`));
    // sender on A scans home-level presence/ via the second walk root
    const sender = new ReplicationSender(path.join(aHome, 'namespaces', 'memory', 'spaces', 'bank'), 'spaceS', 'devA', undefined, aHome);
    const frames = sender.emitPending(new Map(), new Set());
    const presenceFrames = frames.filter((f) => f.artifact_path.startsWith('presence/'));
    assert.ok(presenceFrames.length > 0, `presence frames emitted, got kinds: ${frames.map((f) => f.artifact_path).join('|')}`);
    // receiver on B ingests — bytes land in rep-inbox/presence/
    const receiver = new ReplicationReceiver(bHome, { deviceId: 'devB' });
    receiver.ingest(frames);
    // inbox is digest-named flat files (collision-proof layout) — the ledger is the
    // path namespace; completion is asserted through scanLiveness below
    assert.ok(fs.existsSync(path.join(bHome, 'rep-inbox')), 'inbox materialized');
    assert.ok(fs.readdirSync(path.join(bHome, 'rep-inbox')).length > 0, 'artifact bytes landed');
    // scanLiveness reads the replicated stream — storage separated, reading unified
    const live = scanLiveness(bHome, new Set([aId.device_id]));
    assert.equal(live.length, 1);
    assert.equal(live[0].verdict.kind, 'fresh', `replicated heartbeat reads fresh, got ${live[0].verdict.kind}`);
  } finally {
    cleanup();
  }
});

test('P5b: egress isolation — replicated arrivals never re-emit (loop storm constructively impossible)', () => {
  const { aHome, bHome, cleanup } = wirePair('iso');
  try {
    const aId = loadOrCreateDeviceIdentity(aHome);
    beatPresence(aHome, aId, 1);
    const senderA = new ReplicationSender(path.join(aHome, 'namespaces', 'memory', 'spaces', 'bank'), 'spaceS', 'devA', undefined, aHome);
    const frames = senderA.emitPending(new Map(), new Set());
    const receiverB = new ReplicationReceiver(bHome, { deviceId: 'devB' });
    receiverB.ingest(frames);
    // B's sender scans its own home — the replicated stream lives in rep-inbox/presence/
    // which is NOT a walk root. If egress isolation holds, zero presence frames re-emit.
    const senderB = new ReplicationSender(path.join(bHome, 'namespaces', 'memory', 'spaces', 'bank'), 'spaceS', 'devB', undefined, bHome);
    const framesB = senderB.emitPending(new Map(), new Set());
    const reEmitted = framesB.filter((f) => f.artifact_path.startsWith('presence/'));
    assert.equal(reEmitted.length, 0, `no re-emission — got ${reEmitted.map((f) => f.artifact_path).join('|')}`);
  } finally {
    cleanup();
  }
});

test('P5c: sealed-window byte stability — past segments never change, waterline offsets never lie', () => {
  const h = home('rot');
  try {
    const id = loadOrCreateDeviceIdentity(h);
    beatPresence(h, id, 1);
    const dir = path.join(h, 'presence');
    const cur = fs.readdirSync(dir).find((f) => f.includes('.seg'));
    assert.ok(cur, 'active window segment exists');
    assert.match(cur!, /\.seg\d+\.jsonl$/, 'window-numbered naming');
    // rotate by renaming into the past, beat again — the sealed file must be byte-stable
    const pastWindow = Math.floor(Date.now() / (5 * 60 * 1000)) - 1;
    const sealedName = `${id.device_id}.seg${pastWindow}.jsonl`;
    fs.renameSync(path.join(dir, cur!), path.join(dir, sealedName));
    const before = fs.readFileSync(path.join(dir, sealedName), 'utf8');
    beatPresence(h, id, 2);
    beatPresence(h, id, 3);
    const after = fs.readFileSync(path.join(dir, sealedName), 'utf8');
    assert.equal(before, after, 'sealed window byte-stable — append-only contract holds across rotation');
    // new beats land in a NEW current-window segment, never the sealed one
    const files = fs.readdirSync(dir).filter((f) => f.includes('.seg'));
    assert.ok(files.length >= 2, 'post-rotation beats open a fresh segment');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('P5d: clock rollback never unseals — monotone window floor survives wall-clock lies', () => {
  const h = home('clk');
  try {
    const id = loadOrCreateDeviceIdentity(h);
    beatPresence(h, id, 1);
    // rotate into the past so the segment scans as sealed — this ratchets the floor
    const pdir = path.join(h, 'presence');
    const cur = fs.readdirSync(pdir).find((f) => f.includes('.seg'));
    const currentWindow = Math.floor(Date.now() / (5 * 60 * 1000));
    fs.renameSync(path.join(pdir, cur!), path.join(pdir, `${id.device_id}.seg${currentWindow - 1}.jsonl`));
    // scanArtifacts imported at module head
    const spaceRoot = path.join(h, 'namespaces', 'memory', 'spaces', 'bank');
    const first = scanArtifacts(spaceRoot, h);
    const sealedFirst = first.find((a) => a.artifact_path.includes(`seg${currentWindow - 1}`));
    assert.equal(sealedFirst?.born_sealed, true, 'past window seals');
    // clock rollback attack/simulation: pretend the wall clock jumped backwards by
    // pushing the high-water mark into the future — the floor must never move down,
    // so a window sealed under the ratchet stays sealed even when wall time says active
    fs.writeFileSync(path.join(pdir, '.window-high-water'), String(currentWindow + 10));
    const second = scanArtifacts(spaceRoot, h);
    const afterRollback = second.find((a) => a.artifact_path.includes(`seg${currentWindow - 1}`));
    assert.equal(afterRollback?.born_sealed, true, 'sealed stays sealed — monotone floor ignores rollback');
    // and the current window (now below the ratcheted floor) also seals — fail-safe
    // direction: evidence replicates sooner, never later
    beatPresence(h, id, 2);
    const third = scanArtifacts(spaceRoot, h);
    // R4-1 single-clock semantics (round-4 signed shape): the writer follows the SAME
    // ratchet — after rollback the beat lands in the ratcheted window, not the wall
    // window. One clock means the pipe can never seal a window the writer still
    // considers active: the armor no longer forks itself
    const ratcheted = third.find((a) => a.artifact_path.includes(`seg${currentWindow + 10}.`));
    assert.ok(ratcheted, 'writer follows the ratchet — single clock, no live-window mis-seal');
    const wallWindowGone = third.find((a) => a.artifact_path.includes(`seg${currentWindow}.`));
    assert.equal(wallWindowGone, undefined, 'wall window never written after rollback — writer and sealer share one clock');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});
