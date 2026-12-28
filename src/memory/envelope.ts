/**
 * sealed-envelope — B14 e2e encryption layer (e2e-encryption-v1 signed v0.6):
 * ECIES hybrid encryption for device-to-device federation traffic.
 *
 * Construction pinned by spec (textbook compose, nothing invented):
 *  - ephemeral x25519 (fresh per batch) × recipient static encryption key → ECDH
 *  - HKDF-SHA256, info binds "mns-e2e-v1" || recipient_device_id || ephemeral_pub || sender_device_id
 *    (cross-protocol/cross-recipient/cross-envelope confusion welded shut)
 *  - AES-256-GCM, 96-bit random nonce (per-envelope unique key means nonce reuse is a non-issue)
 *  - AAD = the full envelope header (version/ephemeral_pub/recipient/sender) — header tampering
 *    fails authentication loudly
 *
 * Honest accounting (signed): NO forward secrecy — confidentiality rides the recipient's
 * static key; recorded traffic + a future static-key compromise opens historical METADATA.
 * Accepted because the envelope protects the metadata residual; the content layer has
 * per-entry keys as an independent floor, and key material itself rides the prekey
 * channel (true FS where it matters). EE-L6 is the confession lock: when true FS ever
 * lands here, that probe must flip red.
 */
import crypto from 'node:crypto';

const INFO_PREFIX = 'mns-e2e-v1';

export interface Envelope {
  mns_e2e: 1;
  ephem_pub_b64: string;
  recipient_device_id: string;
  sender_device_id: string;
  nonce_b64: string;
  ct_b64: string;
}

function x25519Pub(spkiB64: string): crypto.KeyObject {
  return crypto.createPublicKey({ key: Buffer.from(spkiB64, 'base64'), format: 'der', type: 'spki' });
}

function x25519Priv(pkcs8B64: string): crypto.KeyObject {
  return crypto.createPrivateKey({ key: Buffer.from(pkcs8B64, 'base64'), format: 'der', type: 'pkcs8' });
}

function aadOf(ephemPubB64: string, recipient: string, sender: string): Buffer {
  return Buffer.from(JSON.stringify({ v: 1, ephem_pub_b64: ephemPubB64, recipient_device_id: recipient, sender_device_id: sender }), 'utf8');
}

function deriveKey(shared: Buffer, ephemPubB64: string, recipient: string, sender: string): Buffer {
  const info = Buffer.from(`${INFO_PREFIX}|${recipient}|${ephemPubB64}|${sender}`, 'utf8');
  return Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.alloc(32), info, 32));
}

/** seal plaintext to a recipient device's static encryption key */
export function sealEnvelope(
  plaintext: Buffer,
  recipientEncPubSpkiB64: string,
  recipientDeviceId: string,
  senderDeviceId: string,
): Buffer {
  const eph = crypto.generateKeyPairSync('x25519');
  const ephemPubB64 = (eph.publicKey.export({ format: 'der', type: 'spki' }) as Buffer).toString('base64');
  const shared = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: x25519Pub(recipientEncPubSpkiB64) });
  const key = deriveKey(shared, ephemPubB64, recipientDeviceId, senderDeviceId);
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aadOf(ephemPubB64, recipientDeviceId, senderDeviceId));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  const env: Envelope = {
    mns_e2e: 1,
    ephem_pub_b64: ephemPubB64,
    recipient_device_id: recipientDeviceId,
    sender_device_id: senderDeviceId,
    nonce_b64: nonce.toString('base64'),
    ct_b64: ct.toString('base64'),
  };
  return Buffer.from(JSON.stringify(env), 'utf8');
}

export class EnvelopeOpenError extends Error {}

/** open an envelope — loud on every failure shape (never a silent wrong-recipient or tamper) */
export function openEnvelope(
  envelopeBytes: Buffer,
  recipientEncPrivPkcs8B64: string,
  recipientDeviceId: string,
): Buffer {
  let parsed: unknown;
  try {
    parsed = JSON.parse(envelopeBytes.toString('utf8'));
  } catch {
    throw new EnvelopeOpenError('envelope unparseable — not a sealed batch');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new EnvelopeOpenError('envelope must be a JSON object — malformed envelope refused loudly');
  }
  const env = parsed as Envelope;
  if (env.mns_e2e !== 1) throw new EnvelopeOpenError(`envelope version unknown — downgrade/foreign shapes are loud, never silently accepted`);
  if (env.recipient_device_id !== recipientDeviceId) {
    throw new EnvelopeOpenError(`envelope addressed to '${env.recipient_device_id}' not '${recipientDeviceId}' — wrong-recipient is loud`);
  }
  if (
    typeof env.ephem_pub_b64 !== 'string' ||
    typeof env.sender_device_id !== 'string' ||
    typeof env.nonce_b64 !== 'string' ||
    typeof env.ct_b64 !== 'string'
  ) {
    throw new EnvelopeOpenError('envelope missing required fields — malformed envelope refused loudly');
  }
  const nonce = Buffer.from(env.nonce_b64, 'base64');
  if (nonce.length !== 12) {
    throw new EnvelopeOpenError(`envelope nonce invalid length (${nonce.length}, expected 12) — malformed envelope refused loudly`);
  }
  const ct = Buffer.from(env.ct_b64, 'base64');
  if (ct.length < 16) {
    throw new EnvelopeOpenError(`envelope ciphertext truncated (${ct.length} bytes < 16-byte GCM tag) — malformed envelope refused loudly`);
  }
  let key: Buffer;
  try {
    const shared = crypto.diffieHellman({ privateKey: x25519Priv(recipientEncPrivPkcs8B64), publicKey: x25519Pub(env.ephem_pub_b64) });
    key = deriveKey(shared, env.ephem_pub_b64, env.recipient_device_id, env.sender_device_id);
  } catch {
    throw new EnvelopeOpenError('envelope key agreement failed — malformed ephemeral public key or recipient key');
  }
  const tag = ct.subarray(ct.length - 16);
  const body = ct.subarray(0, ct.length - 16);
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAAD(aadOf(env.ephem_pub_b64, env.recipient_device_id, env.sender_device_id));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(body), decipher.final()]);
  } catch {
    throw new EnvelopeOpenError('GCM authentication failed — tampered ciphertext or header; destroyed loudly');
  }
}

/** sniff: is this payload a sealed envelope? (ratchet enforcement + receiver routing)
 *  xiaoc implementation-round-1 wound-1: full-shape validation, never substring matching —
 *  legitimate memory content can literally contain the text "mns_e2e":1 (users store
 *  protocol discussions!), and a false positive routes plaintext into the opening path
 *  where it dies loud and loops forever. parse + validate the full field shape instead:
 *  false positives become constructively absent (a memory entry whose entire body is a
 *  well-formed envelope-shaped JSON document is adversarial, not accidental). */
export function isEnvelope(payload: Buffer): boolean {
  if (payload.length < 32 || payload.length > 80 * 1024 * 1024) return false;
  if (payload[0] !== 0x7b) return false; // '{' — envelopes are JSON
  try {
    const obj = JSON.parse(payload.toString('utf8')) as Record<string, unknown>;
    return (
      obj.mns_e2e === 1 &&
      typeof obj.ephem_pub_b64 === 'string' &&
      typeof obj.recipient_device_id === 'string' &&
      typeof obj.sender_device_id === 'string' &&
      typeof obj.nonce_b64 === 'string' &&
      typeof obj.ct_b64 === 'string'
    );
  } catch {
    return false;
  }
}
