/**
 * B14 part-2 probes EE-L7..L14 (e2e-encryption-v1 signed v0.6) — one-time prekey machinery.
 * the erase-ordering invariant is load-bearing: decrypt → persist fsync-grade → erase.
 * consumption uniqueness is receiver-side final arbitration; cross-sender collision is
 * mathematically uneliminable and its cost is a rare signed rewrap roundtrip.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { mintPrekeys, publishBundle, loadPeerBundle, selectPrekey, markPrekeyUsed, arbitrateConsumption, loadPrekeyPrivate, erasePrekey, prekeyPoolSize, bundleSeenBefore, PREKEY_POOL_TARGET } from '../src/memory/prekey-store.js';
import { wrapMemoryKey, unwrapMemoryKey } from '../src/memory/keywrap.js';
import { loadOrCreateDeviceIdentity } from '../src/profile/local-offline/crypto-keys.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';

function mkHome(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function pinTrust(home: string, deviceId: string, pubSpkiB64: string): void {
  fs.writeFileSync(path.join(home, 'trusted-device-keys.json'), JSON.stringify({ keys: [{
    device_id: deviceId, namespace_id: 'memory', public_key_spki_b64: pubSpkiB64, status: 'active',
  }] }), { mode: 0o600 });
}

test('EE-L7 forward-secrecy positive lock: consumed-erased prekey makes recorded wrap traffic immune to static compromise', () => {
  const recvHome = mkHome('mns-pk-recv-');
  const idR = loadOrCreateDeviceIdentity(recvHome);
  const idS = loadOrCreateDeviceIdentity(mkHome('mns-pk-send-'));
  mintPrekeys(recvHome, 2);
  const bundle = publishBundle(recvHome, idR)!;
  assert.ok(bundle, 'bundle published');
  const prekey = bundle.prekeys[0];
  const rawKey = crypto.randomBytes(32);
  const wrap = wrapMemoryKey({
    memoryId: 'mem1', spaceId: 'space1', targetDeviceId: idR.device_id,
    recipientEncryptionPubB64: idR.encryption_public_key_spki_b64!,
    rawKey, senderIdentity: idS, recipientPrekey: prekey,
  });
  assert.equal(wrap.prekey_id, prekey.id, 'wrap carries the prekey binding');
  const recordedWire = JSON.stringify(wrap); // attacker records
  const priv = loadPrekeyPrivate(recvHome, prekey.id)!;
  const unwrapped = unwrapMemoryKey({
    wrap, recipientDeviceId: idR.device_id,
    recipientEncryptionPrivB64: idR.encryption_private_key_pkcs8_b64!,
    recipientEncryptionPubB64: idR.encryption_public_key_spki_b64!,
    prekeyPrivateB64: priv,
  });
  assert.deepEqual(unwrapped.rawKey, rawKey, 'positive control: prekey wrap roundtrips');
  erasePrekey(recvHome, prekey.id, 'mem1');
  assert.equal(loadPrekeyPrivate(recvHome, prekey.id), null, 'prekey private erased after persist');
  // THE LOCK: time passes, attacker compromises the device and obtains the STATIC private key.
  // the recorded wrap is undecryptable — the prekey private is gone.
  const recorded = JSON.parse(recordedWire);
  assert.throws(() => unwrapMemoryKey({
    wrap: recorded, recipientDeviceId: idR.device_id,
    recipientEncryptionPrivB64: idR.encryption_private_key_pkcs8_b64!,
    recipientEncryptionPubB64: idR.encryption_public_key_spki_b64!,
    // note: no prekeyPrivateB64 — the attacker has the whole post-erasure device, nothing more
  }), /private is absent/, 'FORWARD SECRECY LOCK: erased prekey + static compromise = recorded history unreadable');
});

test('EE-L8 exhaustion loud stall: sender hits empty pool and stalls loud — no downgrade to static exists', () => {
  const recvHome = mkHome('mns-pk-exh-');
  const sendHome = mkHome('mns-pk-exhs-');
  const idR = loadOrCreateDeviceIdentity(recvHome);
  mintPrekeys(recvHome, 1);
  publishBundle(recvHome, idR);
  const srcBundle = path.join(recvHome, 'keywrap', `prekey-bundle.${idR.device_id}.bundle.json`);
  fs.mkdirSync(path.join(sendHome, 'keywrap'), { recursive: true });
  fs.copyFileSync(srcBundle, path.join(sendHome, 'keywrap', path.basename(srcBundle)));
  pinTrust(sendHome, idR.device_id, idR.public_key_spki_b64);
  const first = selectPrekey(sendHome, idR.device_id);
  assert.ok(first, 'fresh pool selectable');
  markPrekeyUsed(sendHome, idR.device_id, first!.id);
  assert.equal(selectPrekey(sendHome, idR.device_id), null, 'exhausted pool = null = the loud-stall signal; no silent static downgrade exists in the machinery');
});

test('EE-L9 bundle forgery rejection: unsigned/wrong-signer bundles never load', () => {
  const victimHome = mkHome('mns-pk-forge-');
  const idR = loadOrCreateDeviceIdentity(victimHome);
  const attacker = loadOrCreateDeviceIdentity(mkHome('mns-pk-att-'));
  mintPrekeys(victimHome, 1);
  const bundle = publishBundle(victimHome, idR)!;
  pinTrust(victimHome, idR.device_id, idR.public_key_spki_b64);
  // attacker self-signs while naming the victim's device — signer!=device kills it
  const forged = { ...bundle, device_id: idR.device_id, signer_device_id: attacker.device_id };
  fs.writeFileSync(path.join(victimHome, 'keywrap', `prekey-bundle.${idR.device_id}.bundle.json`), JSON.stringify(forged));
  assert.equal(loadPeerBundle(victimHome, idR.device_id), null, 'attacker-signed bundle rejected');
  const stripped = { ...bundle, signature_b64: 'aaaa' };
  fs.writeFileSync(path.join(victimHome, 'keywrap', `prekey-bundle.${idR.device_id}.bundle.json`), JSON.stringify(stripped));
  assert.equal(loadPeerBundle(victimHome, idR.device_id), null, 'garbage-signature bundle rejected');
});

test('EE-L10 consumption uniqueness + pre-decrypt dedup: same-memory redelivery absorbs, cross-memory claim never decrypts', () => {
  const home = mkHome('mns-pk-uniq-');
  mintPrekeys(home, 1);
  const id = fs.readdirSync(path.join(home, 'prekey-store', 'private'))[0].replace('.json', '');
  assert.equal(arbitrateConsumption(home, id, 'mem-x'), null, 'unconsumed prekey clears arbitration');
  erasePrekey(home, id, 'mem-x');
  assert.equal(arbitrateConsumption(home, id, 'mem-x'), 'duplicate', 'same-memory redelivery = dedup absorbs (idempotent, pre-decrypt)');
  assert.equal(arbitrateConsumption(home, id, 'mem-OTHER'), 'snatched', 'different memory claiming a consumed prekey = snatch alarm, never decrypt');
});

test('EE-L12 erase-ordering invariant: load is side-effect-free, erase is a separate explicit post-persist call', () => {
  const home = mkHome('mns-pk-ord-');
  mintPrekeys(home, 1);
  const id = fs.readdirSync(path.join(home, 'prekey-store', 'private'))[0].replace('.json', '');
  const priv1 = loadPrekeyPrivate(home, id);
  const priv2 = loadPrekeyPrivate(home, id);
  assert.ok(priv1 && priv2, 'load is side-effect-free — decryption failure after load never loses the prekey (crash-before-persist safety)');
  erasePrekey(home, id, 'mem-y');
  erasePrekey(home, id, 'mem-y'); // crash-replay idempotence
  assert.equal(loadPrekeyPrivate(home, id), null);
});

test('EE-L13 cross-sender collision receiver arbitration: two senders picking the same prekey — first consumes, second loud-refused (NOT disjointness — mathematically absent)', () => {
  const recvHome = mkHome('mns-pk-coll-');
  const idR = loadOrCreateDeviceIdentity(recvHome);
  const idS1 = loadOrCreateDeviceIdentity(mkHome('mns-pk-s1-'));
  const idS2 = loadOrCreateDeviceIdentity(mkHome('mns-pk-s2-'));
  mintPrekeys(recvHome, 1);
  const bundle = publishBundle(recvHome, idR)!;
  const samePrekey = bundle.prekeys[0]; // both senders select the same one — the birthday shape
  const wrap1 = wrapMemoryKey({
    memoryId: 'mem-from-s1', spaceId: 'sp', targetDeviceId: idR.device_id,
    recipientEncryptionPubB64: idR.encryption_public_key_spki_b64!,
    rawKey: crypto.randomBytes(32), senderIdentity: idS1, recipientPrekey: samePrekey,
  });
  const priv = loadPrekeyPrivate(recvHome, samePrekey.id)!;
  unwrapMemoryKey({
    wrap: wrap1, recipientDeviceId: idR.device_id,
    recipientEncryptionPrivB64: idR.encryption_private_key_pkcs8_b64!,
    recipientEncryptionPubB64: idR.encryption_public_key_spki_b64!,
    prekeyPrivateB64: priv,
  });
  erasePrekey(recvHome, samePrekey.id, 'mem-from-s1');
  const wrap2 = wrapMemoryKey({
    memoryId: 'mem-from-s2', spaceId: 'sp', targetDeviceId: idR.device_id,
    recipientEncryptionPubB64: idR.encryption_public_key_spki_b64!,
    rawKey: crypto.randomBytes(32), senderIdentity: idS2, recipientPrekey: samePrekey,
  });
  assert.equal(arbitrateConsumption(recvHome, samePrekey.id, wrap2.memory_id), 'snatched',
    'RECEIVER FINAL ARBITRATION: the colliding second wrap is loud-refused before decryption — safety never depended on sender selection care');
});

test('EE-L14 pairing initial bundle: minting at ceremony shape produces full pool + signed bundle artifact', () => {
  const home = mkHome('mns-pk-pair-');
  const id = loadOrCreateDeviceIdentity(home);
  // the pairing paths run exactly this sequence (injected at both ceremony completion sites)
  if (prekeyPoolSize(home) < PREKEY_POOL_TARGET) {
    mintPrekeys(home, PREKEY_POOL_TARGET - prekeyPoolSize(home));
    publishBundle(home, id);
  }
  assert.equal(prekeyPoolSize(home), PREKEY_POOL_TARGET, 'initial pool at target');
  assert.ok(fs.existsSync(path.join(home, 'keywrap', `prekey-bundle.${id.device_id}.bundle.json`)), 'signed bundle artifact exists — EE-L14 lock');
  // and the ceremony injection is really wired in cluster.ts — never a vacuum mechanism
  const src = fs.readFileSync(path.join(process.cwd(), 'src', 'memory', 'cluster.ts'), 'utf8');
  const sites = src.split('publishBundle(homeDir').length - 1;
  assert.ok(sites >= 2, `pairing ceremony mints the initial bundle at both completion paths (${sites} sites)`);
});

test('prekey wrap without prekey private is a loud stall — never a silent static fallback', () => {
  const recvHome = mkHome('mns-pk-nofb-');
  const idR = loadOrCreateDeviceIdentity(recvHome);
  const idS = loadOrCreateDeviceIdentity(mkHome('mns-pk-nofbs-'));
  mintPrekeys(recvHome, 1);
  const bundle = publishBundle(recvHome, idR)!;
  const wrap = wrapMemoryKey({
    memoryId: 'mem-z', spaceId: 'sp', targetDeviceId: idR.device_id,
    recipientEncryptionPubB64: idR.encryption_public_key_spki_b64!,
    rawKey: crypto.randomBytes(32), senderIdentity: idS, recipientPrekey: bundle.prekeys[0],
  });
  assert.throws(() => unwrapMemoryKey({
    wrap, recipientDeviceId: idR.device_id,
    recipientEncryptionPrivB64: idR.encryption_private_key_pkcs8_b64!,
    recipientEncryptionPubB64: idR.encryption_public_key_spki_b64!,
  }), /loud stall/, 'the downgrade path back to static wrapping is constructively absent');
});

test('EE-L13b hash-order selection: two senders first-pick diverge with overwhelming probability (collision 1/pool not constructed-certain)', () => {
  const recvHome = mkHome('mns-pk-hash-');
  const sendHome = mkHome('mns-pk-hashs-');
  const idR = loadOrCreateDeviceIdentity(recvHome);
  mintPrekeys(recvHome, 20);
  publishBundle(recvHome, idR);
  const srcBundle = path.join(recvHome, 'keywrap', `prekey-bundle.${idR.device_id}.bundle.json`);
  fs.mkdirSync(path.join(sendHome, 'keywrap'), { recursive: true });
  fs.copyFileSync(srcBundle, path.join(sendHome, 'keywrap', path.basename(srcBundle)));
  pinTrust(sendHome, idR.device_id, idR.public_key_spki_b64);
  const pickA = selectPrekey(sendHome, idR.device_id, 'dev-sender-AAAA');
  const pickB = selectPrekey(sendHome, idR.device_id, 'dev-sender-BBBB');
  assert.ok(pickA && pickB, 'both senders select');
  assert.notEqual(pickA!.id, pickB!.id, 'HASH-ORDER LOCK: distinct senders walk distinct permutations — first-pick collision is no longer constructed-certain (residual 1/pool is the mathematically honest floor, receiver arbitration carries it)');
});

test('absence-after-seen is a loud stall, never migration-priced static wrapping (the bundle-layer ratchet)', () => {
  const home = mkHome('mns-pk-seen-');
  const idR = loadOrCreateDeviceIdentity(mkHome('mns-pk-seenr-'));
  // never-seen: no ledger entry
  assert.equal(bundleSeenBefore(home, idR.device_id), false, 'never-seen peer has no ledger entry');
  // simulate a verified load marking the ledger
  const recvHome2 = mkHome('mns-pk-seen2-');
  const idR2 = loadOrCreateDeviceIdentity(recvHome2);
  mintPrekeys(recvHome2, 1);
  publishBundle(recvHome2, idR2);
  const srcBundle = path.join(recvHome2, 'keywrap', `prekey-bundle.${idR2.device_id}.bundle.json`);
  fs.mkdirSync(path.join(home, 'keywrap'), { recursive: true });
  fs.copyFileSync(srcBundle, path.join(home, 'keywrap', path.basename(srcBundle)));
  pinTrust(home, idR2.device_id, idR2.public_key_spki_b64);
  assert.ok(loadPeerBundle(home, idR2.device_id), 'bundle loads while present');
  assert.equal(bundleSeenBefore(home, idR2.device_id), true, 'verified load marks the seen-ledger');
  // bundle disappears (replication gap / republish failure) — the ledger remembers
  fs.unlinkSync(path.join(home, 'keywrap', path.basename(srcBundle)));
  assert.equal(loadPeerBundle(home, idR2.device_id), null, 'absent bundle loads nothing');
  assert.equal(bundleSeenBefore(home, idR2.device_id), true, 'SEEN-LEDGER LOCK: absence-after-seen is remembered — the downgrade surface stays visible');
});

test('xiaoc-r3: torn trailing line in consumed.jsonl never wipes prior arbitration records & markBundleSeen deduplicates', () => {
  const home = mkHome('mns-pk-r3-');
  const minted = mintPrekeys(home, 2);
  erasePrekey(home, minted[0].id, 'mem-alpha');
  // simulate crash-torn trailing line in consumed.jsonl
  fs.appendFileSync(path.join(home, 'prekey-store', 'consumed.jsonl'), '{"prekey_id":"truncated');
  assert.equal(arbitrateConsumption(home, minted[0].id, 'mem-alpha'), 'duplicate', 'intact record survives torn trailing line');
  assert.equal(arbitrateConsumption(home, minted[0].id, 'mem-evil'), 'snatched', 'snatch detection still fires after torn trailing line');

  // markBundleSeen must be idempotent (no unbounded duplicate lines)
  const idR = loadOrCreateDeviceIdentity(mkHome('mns-pk-r3-peer-'));
  const recvHome = mkHome('mns-pk-r3-recv-');
  const idRecv = loadOrCreateDeviceIdentity(recvHome);
  mintPrekeys(recvHome, 2);
  publishBundle(recvHome, idRecv);
  const srcBundle = path.join(recvHome, 'keywrap', `prekey-bundle.${idRecv.device_id}.bundle.json`);
  fs.mkdirSync(path.join(home, 'keywrap'), { recursive: true });
  fs.copyFileSync(srcBundle, path.join(home, 'keywrap', path.basename(srcBundle)));
  pinTrust(home, idRecv.device_id, idRecv.public_key_spki_b64);
  for (let i = 0; i < 5; i++) assert.ok(loadPeerBundle(home, idRecv.device_id));
  const seenLines = fs.readFileSync(path.join(home, 'prekey-store', 'bundles-seen.jsonl'), 'utf8').split('\n').filter(Boolean);
  assert.equal(seenLines.length, 1, 'bundles-seen.jsonl must deduplicate repeated loads for the same peer');
  // path traversal peerDeviceId refused cleanly
  assert.equal(loadPeerBundle(home, '../evil'), null, 'traversal peerDeviceId rejected');
  void idR;
});

test('xiaob-r6: importWrappedKeys erases consumed one-time prekey when refusing a stale wrap for a forgotten memory', () => {
  const sendHome = mkHome('mns-pk-r6s-');
  const recvHome = mkHome('mns-pk-r6r-');
  try {
    const engineS = new LocalOfflineEngine({ homeDir: sendHome, registry: memoryRegistry() });
    const engineR = new LocalOfflineEngine({ homeDir: recvHome, registry: memoryRegistry() });
    const bankS = new MemoryBank(engineS);
    const bankR = new MemoryBank(engineR);

    // Receiver mints & publishes prekeys; sender loads receiver's bundle
    mintPrekeys(recvHome, 2);
    const bundle = publishBundle(recvHome, engineR.identity)!;
    const prekey = bundle.prekeys[0];
    pinTrust(recvHome, engineS.identity.device_id, engineS.identity.public_key_spki_b64);

    // Write & immediately forget a memory on receiver so receiver has a forgotten tombstone
    const w = bankR.write({ content: 'ephemeral secret to forget', category: 'task-state', importance: 300 });
    bankR.forget(w.memory_id, 'owner-forget');

    // Sender creates a stale wrap for that forgotten memory using receiver's one-time prekey
    const wrap = wrapMemoryKey({
      memoryId: w.memory_id,
      spaceId: 'bank',
      targetDeviceId: engineR.identity.device_id,
      recipientEncryptionPubB64: engineR.identity.encryption_public_key_spki_b64!,
      rawKey: crypto.randomBytes(32),
      senderIdentity: engineS.identity,
      createdAt: new Date().toISOString(),
      keyRevision: 1,
      recipientPrekey: { id: prekey.id, pub_b64: prekey.pub_b64 },
    });

    const res = bankR.importWrappedKeys([wrap]);
    assert.equal(res.refused_forgotten.length, 1, 'stale wrap for forgotten memory must be refused');
    assert.equal(
      loadPrekeyPrivate(recvHome, prekey.id),
      null,
      'consumed one-time prekey must be erased on forgotten-refusal path for forward secrecy',
    );
  } finally {
    fs.rmSync(sendHome, { recursive: true, force: true });
    fs.rmSync(recvHome, { recursive: true, force: true });
  }
});

test('xiaob-r5-audit: publishBundle survives a corrupt private key file and loadPeerBundle rejects malformed prekeys', async () => {
  const { signCanonicalObject } = await import('../src/profile/local-offline/crypto-keys.js');
  const h = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-r5-prekey-'));
  try {
    const eng = new LocalOfflineEngine({ homeDir: h, registry: memoryRegistry() });
    mintPrekeys(h, 2);
    // Inject one corrupt private prekey file alongside the 2 valid ones
    fs.writeFileSync(path.join(h, 'prekey-store', 'private', 'corrupt.json'), '{bad json');
    const bundle = publishBundle(h, eng.identity);
    assert.ok(bundle && bundle.prekeys.length === 2, 'publishBundle must skip corrupt private file and publish valid prekeys');

    // Malformed peer bundle with invalid prekey id signed by a pinned peer must be rejected
    const peerHome = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-r5-peer-'));
    try {
      const peerEng = new LocalOfflineEngine({ homeDir: peerHome, registry: memoryRegistry() });
      pinTrust(h, peerEng.identity.device_id, peerEng.identity.public_key_spki_b64);
      const badBundle = signCanonicalObject(peerEng.identity, {
        version: 1 as const,
        kind: 'prekey_bundle' as const,
        device_id: peerEng.identity.device_id,
        created_at: new Date().toISOString(),
        prekeys: [{ id: '../bad', pub_b64: 'abc' }],
        signer_device_id: peerEng.identity.device_id,
      });
      const kdir = path.join(h, 'keywrap');
      fs.mkdirSync(kdir, { recursive: true });
      fs.writeFileSync(path.join(kdir, `prekey-bundle.${peerEng.identity.device_id}.bundle.json`), JSON.stringify(badBundle));
      assert.equal(loadPeerBundle(h, peerEng.identity.device_id), null, 'malformed prekey id in peer bundle must be rejected');
    } finally {
      fs.rmSync(peerHome, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('xiaob-s2-r3-audit: loadConsumed and bundleSeenBefore fail closed on non-ENOENT errors (EISDIR)', () => {
  const h = mkHome('mns-pk-s2r3-');
  try {
    fs.mkdirSync(path.join(h, 'prekey-store', 'consumed.jsonl'), { recursive: true });
    assert.throws(
      () => arbitrateConsumption(h, 'a'.repeat(32), 'mem-1'),
      /EISDIR|EPERM|EACCES/i,
      'unreadable consumed.jsonl must fail closed instead of allowing prekey replay',
    );
    fs.mkdirSync(path.join(h, 'prekey-store', 'bundles-seen.jsonl'), { recursive: true });
    assert.throws(
      () => bundleSeenBefore(h, 'peer-a'),
      /EISDIR|EPERM|EACCES/i,
      'unreadable bundles-seen.jsonl must fail closed instead of downgrading forward-secrecy ratchet',
    );
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});
