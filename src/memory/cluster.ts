/**
 * cluster.ts — LAN cluster formation: pairing ceremony + peer registry (v1, round-1 signed shape).
 *
 * Doctrine (cluster round-1 rulings):
 * - cluster membership is NOT a first-class fact — it is the derived state of mutual device-key
 *   pins. No membership record type exists (a second fact source is a double-Main family member).
 *   Kicking a member IS revoking the key pin — one thing one meaning.
 * - invite packages carry a birth certificate trio: one-time (consumed on use — a leaked invite
 *   is not a permanent admission credential), short-lived (TTL in hours — operator carry is a
 *   minute-scale ceremony), bilateral confirmation (both sides land pairing evidence in their
 *   audit rail; one-sided pin is not a pair).
 * - one-sided pin state = loud refusal at sync handshake, never silent — a misconfigured operator
 *   must learn WHICH side is missing.
 * - v1 scope is LAN-only: endpoint addressing across WAN is an unsolved layer (cf quick-tunnel
 *   URLs are per-restart random) and WAN continuous sync without it would be a false promise.
 *   That debt is explicit, not hidden.
 * - trust-first ordering: the cluster's first essence is trust, not connectivity — pairing
 *   establishes mutual key pins entirely offline (operator-carried files); the network transport
 *   only ever sees encrypted artifacts and HMAC handshakes.
 */
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { mintPrekeys, publishBundle, prekeyPoolSize, PREKEY_POOL_TARGET } from './prekey-store.js';
import { loadOrCreateDeviceIdentity } from '../profile/local-offline/crypto-keys.js';

export type DeviceRole = 'full' | 'read-only';

export interface ClusterInvite {
  schema: 'mns-cluster-invite/1';
  /** role the inviter offers the joiner — restrictive-wins negotiation (round-1 signed) */
  offered_role?: DeviceRole;
  /** the inviter's OWN role — the joiner needs it because enforcement records THE PEER's
   *  role, never one's own (round-1 implementation catch: storing own role on the peer
   *  record inverts the gate and rejects legitimate convergence traffic) */
  inviter_role?: DeviceRole;
  /** endpoint candidates (host strings) + TCP port — endpoints are cache, never trust
   *  input: these seed the ferry so pairing alone suffices on shared networks */
  endpoint_candidates?: string[];
  tcp_port?: number;
  invite_id: string;
  device_id: string;
  public_key_spki_b64: string;
  encryption_public_key_spki_b64: string | null;
  nonce: string;
  created_at: string;
  expires_at: string;
  signature_b64: string;
}

export interface ClusterPairResponse {
  schema: 'mns-cluster-pair-response/1';
  accepted_role?: DeviceRole;
  endpoint_candidates?: string[];
  tcp_port?: number;
  invite_id: string;
  nonce_echo: string;
  device_id: string;
  public_key_spki_b64: string;
  encryption_public_key_spki_b64: string | null;
  pairing_secret_b64: string;
  created_at: string;
  signature_b64: string;
}

export interface ClusterPeer {
  peer_device_id: string;
  public_key_spki_b64: string;
  encryption_public_key_spki_b64: string | null;
  pairing_secret_b64: string;
  paired_at: string;
  invite_id: string;
  /** enforcement-grade role (pairwise v1): read-only peers receive everything, write nothing */
  role?: DeviceRole;
  /** last known LAN endpoint — cache, refreshed by discovery announcements; never trust input */
  endpoint?: { host: string; port: number; seen_at: string };
  /** B16 multi-candidate failover: every endpoint this peer has ever credibly advertised
   *  (pairing ceremony exchange + discovery-verified updates). the ferry tries them in
   *  order — preferred endpoint first, then the rest; first success becomes the new
   *  preferred (persisted, loud). candidates are cache like everything endpoint-shaped:
   *  never trust input, worst case is wasted connection attempts never wrong trust. */
  endpoint_candidates?: Array<{ host: string; port: number }>;
}

function peersPath(homeDir: string): string {
  return path.join(homeDir, 'cluster-peers.json');
}

export function loadClusterPeers(homeDir: string): { peers: ClusterPeer[] } {
  try {
    return JSON.parse(fs.readFileSync(peersPath(homeDir), 'utf8')) as { peers: ClusterPeer[] };
  } catch {
    return { peers: [] };
  }
}

const SAFE_CLUSTER_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const MIN_PAIRING_SECRET_BYTES = 32;

function isSafeClusterId(id: unknown): id is string {
  return typeof id === 'string' && SAFE_CLUSTER_ID_RE.test(id) && id !== '.' && id !== '..' && !id.includes('..');
}

function isValidRole(role: unknown): role is DeviceRole | undefined {
  return role === undefined || role === 'full' || role === 'read-only';
}

function isValidPort(port: unknown): port is number {
  return typeof port === 'number' && Number.isInteger(port) && port >= 1 && port <= 65535;
}

function writeFileAtomic(filePath: string, data: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  try {
    fs.writeFileSync(tmp, data, { mode: 0o600 });
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* ignore cleanup failure */ }
    throw err;
  }
}

function saveClusterPeers(homeDir: string, data: { peers: ClusterPeer[] }): void {
  writeFileAtomic(peersPath(homeDir), JSON.stringify(data, null, 2));
}

function invitesConsumedPath(homeDir: string): string {
  return path.join(homeDir, 'cluster-invites-consumed.json');
}

function loadConsumed(homeDir: string): string[] {
  try {
    const parsed = JSON.parse(fs.readFileSync(invitesConsumedPath(homeDir), 'utf8'));
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

function markConsumed(homeDir: string, inviteId: string): void {
  const list = loadConsumed(homeDir);
  if (!list.includes(inviteId)) {
    list.push(inviteId);
    writeFileAtomic(invitesConsumedPath(homeDir), JSON.stringify(list, null, 2));
  }
}

export function localEndpointCandidates(): string[] {
  const out: string[] = [];
  for (const iface of Object.values(os.networkInterfaces()).flat()) {
    if (!iface || iface.family !== 'IPv4' || iface.internal) continue;
    out.push(iface.address);
  }
  return [...new Set(out)];
}

function keyFromPkcs8B64(b64: string): crypto.KeyObject {
  return crypto.createPrivateKey({ key: Buffer.from(b64, 'base64'), type: 'pkcs8', format: 'der' });
}

function signPayload(privKeyPkcs8B64: string, obj: Record<string, unknown>): string {
  const canonical = JSON.stringify(obj, Object.keys(obj).sort());
  return crypto.sign(null, Buffer.from(canonical), keyFromPkcs8B64(privKeyPkcs8B64)).toString('base64');
}

export function verifyInviteSignature(invite: ClusterInvite): boolean {
  const { signature_b64, ...rest } = invite;
  const canonical = JSON.stringify(rest, Object.keys(rest).sort());
  try {
    return crypto.verify(null, Buffer.from(canonical), crypto.createPublicKey({ key: Buffer.from(invite.public_key_spki_b64, 'base64'), type: 'spki', format: 'der' }), Buffer.from(signature_b64, 'base64'));
  } catch {
    return false;
  }
}

/** step 1 (device A): mint a one-time short-lived invite. TTL in hours — operator carry is minutes. */
export function createInvite(
  homeDir: string,
  identity: { device_id: string; public_key_spki_b64: string; encryption_public_key_spki_b64?: string | null; private_key_pkcs8_b64: string },
  ttlHours = 4,
  offeredRole: DeviceRole = 'full',
  inviterRole: DeviceRole = 'full',
  endpoints?: { candidates: string[]; tcpPort: number },
): ClusterInvite {
  const now = new Date();
  const invite: Omit<ClusterInvite, 'signature_b64'> = {
    schema: 'mns-cluster-invite/1',
    invite_id: `inv-${crypto.randomBytes(8).toString('hex')}`,
    device_id: identity.device_id,
    public_key_spki_b64: identity.public_key_spki_b64,
    encryption_public_key_spki_b64: identity.encryption_public_key_spki_b64 ?? null,
    nonce: crypto.randomBytes(16).toString('hex'),
    ...(offeredRole !== 'full' ? { offered_role: offeredRole } : {}),
    ...(inviterRole !== 'full' ? { inviter_role: inviterRole } : {}),
    ...(endpoints && endpoints.candidates.length > 0 ? { endpoint_candidates: endpoints.candidates, tcp_port: endpoints.tcpPort } : {}),
    created_at: now.toISOString(),
    expires_at: new Date(now.getTime() + ttlHours * 3600 * 1000).toISOString(),
  };
  return { ...invite, signature_b64: signPayload(identity.private_key_pkcs8_b64, invite as unknown as Record<string, unknown>) };
}

/** step 2 (device B): consume the invite — refuses expired/consumed/forged loudly. */
export function consumeInvite(
  homeDir: string,
  invite: ClusterInvite,
  identity: { device_id: string; public_key_spki_b64: string; encryption_public_key_spki_b64?: string | null; private_key_pkcs8_b64: string },
  requestedRole: DeviceRole = 'full',
  endpoints?: { candidates: string[]; tcpPort: number },
): { response: ClusterPairResponse; peer: ClusterPeer } {
  if (!invite || typeof invite !== 'object' || invite.schema !== 'mns-cluster-invite/1') {
    throw new Error('invite schema INVALID — refusing malformed invite');
  }
  if (!isSafeClusterId(invite.device_id) || !isSafeClusterId(invite.invite_id)) {
    throw new Error('invite device_id or invite_id is unsafe — refusing malformed invite');
  }
  if (typeof invite.nonce !== 'string' || invite.nonce.length < 16) {
    throw new Error('invite nonce is missing or too short — refusing weak invite');
  }
  if (!isValidRole(invite.offered_role) || !isValidRole(invite.inviter_role)) {
    throw new Error('invite role field is invalid — refusing malformed invite');
  }
  if (!verifyInviteSignature(invite)) {
    throw new Error('invite signature INVALID — a forged or corrupted invite is not a pairing ceremony, it is evidence of tampering');
  }
  const expMs = Date.parse(invite.expires_at);
  if (!Number.isFinite(expMs) || expMs < Date.now()) {
    throw new Error(`invite EXPIRED or unparseable expires_at '${invite.expires_at}' — operator carry is a minutes-scale ceremony; mint a fresh one`);
  }
  if (loadConsumed(homeDir).includes(invite.invite_id)) {
    throw new Error(`invite ${invite.invite_id} already CONSUMED — invites are one-time; a replayed invite is not a second pairing, it is a leak`);
  }
  if (invite.device_id === identity.device_id) {
    throw new Error('cannot pair a device with itself — a cluster of one is a soliloquy');
  }
  markConsumed(homeDir, invite.invite_id);
  const secret = crypto.randomBytes(32).toString('base64');
  // restrictive-wins: the joiner never gains more than the inviter offered, and may
  // voluntarily narrow further — escalation is impossible inside the ceremony
  const offered = invite.offered_role ?? 'full';
  const joinerRole: DeviceRole = offered === 'read-only' || requestedRole === 'read-only' ? 'read-only' : 'full';
  const inviteCandidates = Array.isArray(invite.endpoint_candidates)
    ? invite.endpoint_candidates.filter((h): h is string => typeof h === 'string' && h.length > 0 && h.length <= 253)
    : [];
  const peer: ClusterPeer = {
    peer_device_id: invite.device_id,
    public_key_spki_b64: invite.public_key_spki_b64,
    encryption_public_key_spki_b64: invite.encryption_public_key_spki_b64,
    pairing_secret_b64: secret,
    paired_at: new Date().toISOString(),
    invite_id: invite.invite_id,
    // THE PEER's role — the inviter's own declared role. enforcement on THIS device
    // consults this record about THAT peer; my own role is the inviter's business
    role: invite.inviter_role ?? 'full',
    // seed reachability from the invite's candidates — cache only, discovery corrects
    ...(inviteCandidates.length > 0 && isValidPort(invite.tcp_port)
      ? {
        endpoint: { host: inviteCandidates[0], port: invite.tcp_port, seen_at: new Date().toISOString() },
        endpoint_candidates: inviteCandidates.map((h) => ({ host: h, port: invite.tcp_port as number })),
      }
      : {}),
  };
  const registry = loadClusterPeers(homeDir);
  registry.peers = registry.peers.filter((p) => p.peer_device_id !== invite.device_id);
  registry.peers.push(peer);
  saveClusterPeers(homeDir, registry);
  // B14 part-2 (signed v0.6 EE-L14): the pairing ceremony mints the initial one-time
  // prekey bundle — a fresh peer's first keywraps never hit an empty pool. best-effort:
  // bundle machinery failure never blocks pairing itself (the loud stall at wrap time
  // is the designed failure shape, and it is diagnosable).
  try {
    if (prekeyPoolSize(homeDir) < PREKEY_POOL_TARGET) {
      mintPrekeys(homeDir, PREKEY_POOL_TARGET - prekeyPoolSize(homeDir));
      publishBundle(homeDir, loadOrCreateDeviceIdentity(homeDir));
    }
  } catch { /* initial-bundle failure never vetoes a completed pairing — the stall downstream is loud */ }
  const unsigned = {
    schema: 'mns-cluster-pair-response/1' as const,
    invite_id: invite.invite_id,
    nonce_echo: invite.nonce,
    device_id: identity.device_id,
    public_key_spki_b64: identity.public_key_spki_b64,
    encryption_public_key_spki_b64: identity.encryption_public_key_spki_b64 ?? null,
    pairing_secret_b64: secret,
    accepted_role: joinerRole,
    ...(endpoints && endpoints.candidates.length > 0 ? { endpoint_candidates: endpoints.candidates, tcp_port: endpoints.tcpPort } : {}),
    created_at: new Date().toISOString(),
  };
  const response: ClusterPairResponse = { ...unsigned, signature_b64: signPayload(identity.private_key_pkcs8_b64, unsigned as unknown as Record<string, unknown>) };
  return { response, peer };
}

/** step 3 (device A): complete the pair — verifies the response binds the invite nonce. */
export function completePairing(
  homeDir: string,
  invite: ClusterInvite,
  response: ClusterPairResponse,
): ClusterPeer {
  if (!invite || typeof invite !== 'object' || !response || typeof response !== 'object') {
    throw new Error('pair-response or invite malformed — refusing to complete pairing');
  }
  if (response.schema !== 'mns-cluster-pair-response/1') {
    throw new Error('pair-response schema INVALID — refusing to complete pairing');
  }
  if (!isSafeClusterId(response.device_id) || !isSafeClusterId(invite.invite_id)) {
    throw new Error('pair-response device_id or invite_id is unsafe — refusing to complete pairing');
  }
  if (typeof invite.nonce !== 'string' || invite.nonce.length < 16) {
    throw new Error('invite nonce is missing or too short — refusing to complete pairing');
  }
  if (response.invite_id !== invite.invite_id || response.nonce_echo !== invite.nonce) {
    throw new Error('pair-response does not bind this invite nonce — a response for another ceremony is not completion evidence');
  }
  const expMs = Date.parse(invite.expires_at);
  if (!Number.isFinite(expMs) || expMs < Date.now()) {
    throw new Error(`invite EXPIRED or unparseable expires_at '${invite.expires_at}' — refusing to complete pairing on an expired ceremony`);
  }
  if (response.device_id === invite.device_id) {
    throw new Error('cannot complete pairing with self — a cluster of one is a soliloquy');
  }
  if (!isValidRole(response.accepted_role)) {
    throw new Error('pair-response accepted_role is invalid — refusing to complete pairing');
  }
  if (
    typeof response.pairing_secret_b64 !== 'string' ||
    Buffer.from(response.pairing_secret_b64, 'base64').length < MIN_PAIRING_SECRET_BYTES
  ) {
    throw new Error('pair-response pairing_secret_b64 is missing or shorter than 32 bytes — refusing weak pairing secret');
  }
  const offered = invite.offered_role ?? 'full';
  const accepted = response.accepted_role ?? 'full';
  if (offered === 'read-only' && accepted !== 'read-only') {
    throw new Error(`pair-response attempts role escalation ('${accepted}' > offered '${offered}') — restrictive-wins is enforced by the inviter too`);
  }
  const { signature_b64, ...rest } = response;
  const canonical = JSON.stringify(rest, Object.keys(rest).sort());
  let ok = false;
  try {
    ok = typeof signature_b64 === 'string' && crypto.verify(null, Buffer.from(canonical), crypto.createPublicKey({ key: Buffer.from(response.public_key_spki_b64, 'base64'), type: 'spki', format: 'der' }), Buffer.from(signature_b64, 'base64'));
  } catch {
    ok = false;
  }
  if (!ok) throw new Error('pair-response signature INVALID — refusing to complete pairing on forged evidence');
  const respCandidates = Array.isArray(response.endpoint_candidates)
    ? response.endpoint_candidates.filter((h): h is string => typeof h === 'string' && h.length > 0 && h.length <= 253)
    : [];
  const peer: ClusterPeer = {
    peer_device_id: response.device_id,
    public_key_spki_b64: response.public_key_spki_b64,
    encryption_public_key_spki_b64: response.encryption_public_key_spki_b64,
    pairing_secret_b64: response.pairing_secret_b64,
    paired_at: new Date().toISOString(),
    invite_id: invite.invite_id,
    role: response.accepted_role ?? 'full',
    ...(respCandidates.length > 0 && isValidPort(response.tcp_port)
      ? {
        endpoint: { host: respCandidates[0], port: response.tcp_port, seen_at: new Date().toISOString() },
        endpoint_candidates: respCandidates.map((h) => ({ host: h, port: response.tcp_port as number })),
      }
      : {}),
  };
  const registry = loadClusterPeers(homeDir);
  registry.peers = registry.peers.filter((p) => p.peer_device_id !== response.device_id);
  registry.peers.push(peer);
  saveClusterPeers(homeDir, registry);
  // B14 part-2 (signed v0.6 EE-L14): the pairing ceremony mints the initial one-time
  // prekey bundle — a fresh peer's first keywraps never hit an empty pool. best-effort:
  // bundle machinery failure never blocks pairing itself (the loud stall at wrap time
  // is the designed failure shape, and it is diagnosable).
  try {
    if (prekeyPoolSize(homeDir) < PREKEY_POOL_TARGET) {
      mintPrekeys(homeDir, PREKEY_POOL_TARGET - prekeyPoolSize(homeDir));
      publishBundle(homeDir, loadOrCreateDeviceIdentity(homeDir));
    }
  } catch { /* initial-bundle failure never vetoes a completed pairing — the stall downstream is loud */ }
  return peer;
}

export function updatePeerEndpoint(homeDir: string, peerDeviceId: string, host: string, port: number): void {
  const registry = loadClusterPeers(homeDir);
  const peer = registry.peers.find((p) => p.peer_device_id === peerDeviceId);
  if (!peer) return;
  peer.endpoint = { host, port, seen_at: new Date().toISOString() };
  // B16: a verified-live endpoint is first-class candidate evidence — merge, dedupe, cap
  // (candidate memory must never grow unboundedly with network churn; the cap is honest
  // because stale candidates cost only wasted connection attempts, never wrong trust)
  const CANDIDATE_CAP = 16;
  const list = peer.endpoint_candidates ?? [];
  if (!list.some((c) => c.host === host && c.port === port)) {
    list.unshift({ host, port });
    peer.endpoint_candidates = list.slice(0, CANDIDATE_CAP);
  }
  saveClusterPeers(homeDir, registry);
}

/** HMAC handshake proof — the wire never carries the secret itself. */
export function handshakeProof(secretB64: string, deviceId: string, timestampMs: number): string {
  return crypto.createHmac('sha256', Buffer.from(secretB64, 'base64')).update(`${deviceId}:${timestampMs}`).digest('base64');
}

export function verifyHandshake(secretB64: string, deviceId: string, timestampMs: number, proofB64: string, skewMs = 120_000): boolean {
  if (
    typeof secretB64 !== 'string' ||
    Buffer.from(secretB64, 'base64').length < 16 ||
    typeof deviceId !== 'string' ||
    !deviceId ||
    typeof proofB64 !== 'string' ||
    !proofB64 ||
    !Number.isFinite(timestampMs) ||
    !Number.isFinite(skewMs) ||
    skewMs < 0
  ) {
    return false;
  }
  if (Math.abs(Date.now() - timestampMs) > skewMs) return false;
  const expect = handshakeProof(secretB64, deviceId, timestampMs);
  const a = Buffer.from(expect);
  const b = Buffer.from(proofB64);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
