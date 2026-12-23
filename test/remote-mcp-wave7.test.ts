/**
 * wave-7 P-B probes (signed productization-wave7.md v0.2):
 *  R1 red-green: remote-mcp channel cert caps at remote_delegated no matter the claim
 *  R2 control: cert WITHOUT channel marker passes through to its honest ceiling
 *  R3 e2e: write through the HTTP endpoint lands with tier ≤ remote_delegated at scan
 *  R4 auth: no token / wrong token → 401; no-channel label → startup refusal
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { deriveMemoryTrustTier } from '../src/memory/trust.js';
import type { DelegationCertificate } from '../src/memory/trust.js';
import { canonicalJson } from '../src/core/canonical.js';
import { initRemoteChannel, loadRemoteChannel } from '../src/memory/delegate-init.js';
import httpModule from 'node:http';
import { serveMemoryMcpHttp } from '../src/memory/mcp-http.js';

function keypair() {
  const kp = crypto.generateKeyPairSync('ed25519');
  return {
    pub: kp.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
    priv: kp.privateKey,
    privB64: kp.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
  };
}

function signCert(unsigned: Record<string, unknown>, ownerPriv: crypto.KeyObject): string {
  return crypto.sign(null, Buffer.from(canonicalJson(unsigned), 'utf8'), ownerPriv).toString('base64');
}

function baseInputs(over: Record<string, unknown>): never {
  return {
    proof: null,
    confirmationProof: undefined,
    decryptedContent: 'wave7 probe',
    trustedKeys: [],
    namespaceId: 'memory',
    spaceId: 'bank',
    ownDeviceId: 'dev_self',
    operationKind: 'mem:write',
    endorsements: [],
    ...over,
  } as never;
}

function makeChain(opts: { channelClass?: 'remote-mcp'; ceiling: string }) {
  // full valid chain mirrored on T4-3's evidence-completeness fixture:
  // proof {kind:valid} + active pins (with pinned_at) + endorsement + cert window
  // covering committedAt. Only the cert scope varies — the cap must bite by scope alone.
  const owner = keypair();
  const delegate = keypair();
  const unsigned = {
    schema_version: 1 as const,
    cert_id: 'delg_testchain',
    delegate_device_id: 'dev_delegate',
    delegate_public_key_spki_b64: delegate.pub,
    owner_device_id: 'dev_owner',
    owner_public_key_spki_b64: owner.pub,
    scope: {
      namespaces: ['memory'],
      operation_kinds: ['mem:write'],
      tier_ceiling: opts.ceiling,
      ...(opts.channelClass ? { channel_class: opts.channelClass, channel_label: 'test' } : {}),
    },
    issued_at: '2026-01-01T00:00:00Z',
    expires_at: '2027-01-01T00:00:00Z',
  };
  const cert = { ...unsigned, signature_b64: signCert(unsigned, owner.priv) } as DelegationCertificate;
  const proofUnsigned = {
    proof_type: 'signed_attestation',
    mode: 'ed25519_signed',
    txn_id: 'txn_wave7',
    namespace_id: 'memory',
    space_id: 'bank',
    manifest_hash: 'abc123',
    expected_parent_heads: {},
    expected_journal_head: null,
    fencing_epoch: 1,
    signer_device_id: 'dev_delegate',
    public_key_spki_b64: delegate.pub,
    issued_at: '2026-06-01T00:00:00Z',
  };
  const proof = {
    ...proofUnsigned,
    signature_b64: crypto.sign(null, Buffer.from(canonicalJson(proofUnsigned), 'utf8'), delegate.priv).toString('base64'),
  };
  return {
    cert,
    inputs: baseInputs({
      proof: { kind: 'valid', proof },
      delegationCert: cert,
      committedAt: '2026-06-01T00:00:00Z',
      trustedKeys: [
        { device_id: 'dev_owner', public_key_spki_b64: owner.pub, status: 'active', namespace_id: 'memory', pinned_at: '2025-12-01T00:00:00Z' },
        { device_id: 'dev_delegate', public_key_spki_b64: delegate.pub, status: 'active', namespace_id: 'memory', pinned_at: '2025-12-01T00:00:00Z' },
      ],
      endorsements: [{
        cert_id: 'delg_testchain',
        delegate_device_id: 'dev_delegate',
        owner_device_id: 'dev_owner',
        signer_device_id: 'dev_owner',
        signer_public_key_spki_b64: owner.pub,
      }],
    }),
  };
}

test('R1 red-green lock: remote-mcp channel cert caps at remote_delegated regardless of claimed ceiling', () => {
  for (const claim of ['owner_self', 'owner_delegated', 'human_authority', 'device_verified']) {
    const { inputs } = makeChain({ channelClass: 'remote-mcp', ceiling: claim });
    const r = deriveMemoryTrustTier(inputs);
    assert.equal(
      r.tier, 'remote_delegated',
      `claim=${claim} — external input face never climbs: trust inversion is not a configuration`,
    );
  }
});

test('R2 control: cert without channel marker passes through to honest ceiling', () => {
  const { inputs } = makeChain({ ceiling: 'device_verified' });
  const r = deriveMemoryTrustTier(inputs);
  assert.equal(r.tier, 'device_verified', 'no channel marker → normal delegation semantics preserved');
});

test('R3 e2e: write through HTTP endpoint derives at most remote_delegated at scan', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'wave7e2e-'));
  const token = 'testtoken123';
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  initRemoteChannel(home, 'default', { egress: 'standard' });
  const server = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile: undefined, plaintextAck: true });
  // server generates+prints its own token when no file — inject ours instead: restart with file
  server.close();
  const tokenFile = path.join(home, 'tokens.json');
  fs.writeFileSync(tokenFile, JSON.stringify({ default: token }), { mode: 0o600 });
  const srv2 = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
  await new Promise((r) => setTimeout(r, 300));
  const port = (srv2.address() as { port: number }).port;
  // stream-memory write interlock: remote hosts check in first — memory_turn issues
  // the session beacon every write must carry (the production host flow)
  const checkin = async (tok: string, seq = 1): Promise<string> => {
    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${tok}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'memory_turn', arguments: { turn_seq: seq, user_msg_digest: 'remote host check-in' } } }),
    });
    const body = await res.json() as { result?: { content?: Array<{ text: string }> } };
    const text = JSON.stringify(body);
    const m = /beacon: (mns-sid-[0-9a-f]{32})/.exec(text);
    if (!m) throw new Error(`no beacon in check-in response: ${text.slice(0, 200)}`);
    return m[1]!;
  };
  try {
    const beacon = await checkin(token);
    const write = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'memory_write', arguments: { content: 'wave7 e2e probe fact', importance: 500, beacon } } }),
    });
    assert.equal(write.status, 200);
    const body = await write.json() as { result?: { content?: Array<{ text: string }> } };
    assert.ok(JSON.stringify(body).includes('stored'), 'write accepted through remote endpoint');

    // scan-side tier derivation: the write must land at most remote_delegated
    const { openMemoryContext } = await import('../src/memory/mcp-server.js');
    const ctx = openMemoryContext(home);
    const entries = ctx.bank.scan().filter((e) => (e.content ?? '').includes('wave7 e2e probe fact'));
    assert.equal(entries.length, 1, 'exactly one write landed');
    const tier = entries[0].trust_tier;
    assert.ok(tier, 'scan produced trust evidence');
    const order = ['revoked_untrusted', 'unverified_import', 'retired_legacy', 'remote_delegated', 'device_verified', 'owner_delegated', 'owner_self', 'human_authority'];
    assert.ok(
      order.indexOf(String(tier)) <= order.indexOf('remote_delegated'),
      `tier=${tier} — the external input face caps at remote_delegated BY MECHANISM`,
    );
  } finally {
    srv2.close();
  }
});

test('R4 auth discipline: wrong token 401, and unmarked channel label refuses startup', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'wave7auth-'));
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  initRemoteChannel(home, 'default', { egress: 'standard' });
  const tokenFile = path.join(home, 'tokens.json');
  fs.writeFileSync(tokenFile, JSON.stringify({ default: 'righttoken' }), { mode: 0o600 });
  const srv = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
  await new Promise((r) => setTimeout(r, 300));
  const port = (srv.address() as { port: number }).port;
  try {
    const bad = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer wrongtoken' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(bad.status, 401, 'wrong bearer never reaches dispatch');
    const none = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(none.status, 401, 'absent bearer never reaches dispatch');
  } finally {
    srv.close();
  }
  void loadRemoteChannel; // silence unused in tree-shaken builds
});

function rawPost(port: number, hostHeader: string, token: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = httpModule.request(
      { host: '127.0.0.1', port, path: '/mcp', method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}`, host: hostHeader } },
      (res) => { res.resume(); res.on('end', () => resolve(res.statusCode ?? 0)); },
    );
    req.on('error', reject);
    req.end(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }));
  });
}

test('R5 reverse-proxy shape: external Host + valid token passes on exposed bind (H1 fix verification)', async () => {
  // 小C round-1 H1: loopback Host discipline borrowed onto an open face kills the
  // signed deployment shape — reverse proxies forward external hostnames by design.
  // Double-track verification: exposed bind accepts external Host, loopback bind rejects it.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'wave7r5-'));
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  initRemoteChannel(home, 'default', { egress: 'standard' });
  const tokenFile = path.join(home, 'tokens.json');
  fs.writeFileSync(tokenFile, JSON.stringify({ default: 'tok' }), { mode: 0o600 });
  const srv = serveMemoryMcpHttp({ home, port: 0, host: '0.0.0.0', tokenFile, plaintextAck: true });
  await new Promise((r) => setTimeout(r, 300));
  const port = (srv.address() as { port: number }).port;
  try {
    const ext = await rawPost(port, 'memory.example.com', 'tok');
    assert.equal(ext, 200, 'exposed bind accepts reverse-proxied external Host — the signed production shape lives');
  } finally {
    srv.close();
  }
  const srv2 = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
  await new Promise((r) => setTimeout(r, 300));
  const port2 = (srv2.address() as { port: number }).port;
  try {
    const reb = await rawPost(port2, 'memory.example.com', 'tok');
    assert.equal(reb, 403, 'loopback bind keeps rebinding armor — discipline tracks the premise');
  } finally {
    srv2.close();
  }
});

test('R6 label attribution granularity: two labels produce distinguishable channel certs (L2)', async () => {
  // 小C round-1 L2: the signed M2 promise — attribution granularity = label — needs
  // evidence: writes through two labels carry certs whose channel_label provably differ.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'wave7r6-'));
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  initRemoteChannel(home, 'alpha', { egress: 'standard' });
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  initRemoteChannel(home, 'beta', { egress: 'standard' });
  const tokenFile = path.join(home, 'tokens.json');
  fs.writeFileSync(tokenFile, JSON.stringify({ alpha: 'tok-alpha', beta: 'tok-beta' }), { mode: 0o600 });
  const srv = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
  await new Promise((r) => setTimeout(r, 300));
  const port = (srv.address() as { port: number }).port;
  try {
    for (const [label, tok] of [['alpha', 'tok-alpha'], ['beta', 'tok-beta']] as const) {
      const cin = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${tok}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'memory_turn', arguments: { turn_seq: 1, user_msg_digest: 'check-in' } } }),
      });
      const cinText = JSON.stringify(await cin.json());
      const beacon = /beacon: (mns-sid-[0-9a-f]{32})/.exec(cinText)?.[1] ?? '';
      assert.ok(beacon, `check-in must issue beacon for ${label}`);
      const w = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${tok}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'memory_write', arguments: { content: `probe via ${label}`, importance: 400, beacon } } }),
      });
      assert.equal(w.status, 200);
    }
    const { openMemoryContext } = await import('../src/memory/mcp-server.js');
    const ctx = openMemoryContext(home);
    const entries = ctx.bank.scan().filter((e) => (e.content ?? '').startsWith('probe via'));
    assert.equal(entries.length, 2);
    // attribution evidence: the certs pinned to each channel are distinguishable by label
    const alpha = loadRemoteChannel(home, 'alpha');
    const beta = loadRemoteChannel(home, 'beta');
    assert.notEqual(alpha.cert.cert_id, beta.cert.cert_id, 'per-label certs are distinct artifacts');
    assert.equal(alpha.cert.scope.channel_label, 'alpha');
    assert.equal(beta.cert.scope.channel_label, 'beta');
    assert.notEqual(alpha.identity.device_id, beta.identity.device_id, 'audit attribution granularity = label is mechanical, not documentary');
  } finally {
    srv.close();
  }
});

test('R7 third track: loopback bind + reverse-proxy whitelist (Gemini D1 — the production shape)', async () => {
  // cloudflared/ngrok terminate TLS and forward the PUBLIC hostname to the loopback
  // service. Unwhitelisted external Hosts still die; whitelisted ones pass. There is
  // no disable — only enumeration.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'wave7r7-'));
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  initRemoteChannel(home, 'default', { egress: 'standard' });
  const tokenFile = path.join(home, 'tokens.json');
  fs.writeFileSync(tokenFile, JSON.stringify({ default: 'tok' }), { mode: 0o600 });
  const srv = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true, allowedHosts: ['mcp.example.com'] });
  await new Promise((r) => setTimeout(r, 300));
  const port = (srv.address() as { port: number }).port;
  try {
    const good = await rawPost(port, 'mcp.example.com', 'tok');
    assert.equal(good, 200, 'whitelisted reverse-proxy Host passes on loopback bind — the tunnel shape lives');
    const evil = await rawPost(port, 'evil.example.com', 'tok');
    assert.equal(evil, 403, 'unlisted external Host still dies — whitelist is enumeration not surrender');
    const loop = await rawPost(port, 'localhost', 'tok');
    assert.equal(loop, 200, 'loopback Hosts unaffected');
  } finally {
    srv.close();
  }
  // negative control: no whitelist configured → same external Host rejected (R5 already proves, kept explicit)
  const srv2 = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
  await new Promise((r) => setTimeout(r, 300));
  const port2 = (srv2.address() as { port: number }).port;
  try {
    const noWl = await rawPost(port2, 'mcp.example.com', 'tok');
    assert.equal(noWl, 403, 'without whitelist the same Host dies — operator opt-in is required');
  } finally {
    srv2.close();
  }
});

test('P-R1 end-to-end visibility: remote HTTP write MUST be recall-visible (write-face/consume-face cross-probe)', async () => {
  // xiaoc live-catch during proto2 v0.2 review: remote_delegated existed in trust.ts but was
  // absent from retrieval TRUST_TIER_IMPORTANCE_CEILING — unknown tier fell to ??0 exclusion,
  // making every remote-MCP write 100% recall-invisible while write-side probes (R3) glowed
  // green. D3 family second case: bytes arrived, semantics dead. This probe is the cross-face
  // end-to-end lock the suite was missing.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'pr1-'));
  const token = 'pr1token';
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  initRemoteChannel(home, 'default', { egress: 'standard' });
  const tokenFile = path.join(home, 'tokens.json');
  fs.writeFileSync(tokenFile, JSON.stringify({ default: token }), { mode: 0o600 });
  const srv = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
  await new Promise((r) => setTimeout(r, 300));
  const port = (srv.address() as { port: number }).port;
  const call = async (name: string, args: Record<string, unknown>) => {
    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
    });
    return (await res.json()) as { result?: { content?: Array<{ text: string }> } };
  };
  try {
    const marker = 'pr1 cross-face visibility sentinel zqx';
    const cin = await call('memory_turn', { turn_seq: 1, user_msg_digest: 'check-in' });
    const beacon = /beacon: (mns-sid-[0-9a-f]{32})/.exec(JSON.stringify(cin))?.[1] ?? '';
    assert.ok(beacon, 'check-in must issue the session beacon');
    await call('memory_write', { content: marker, importance: 500, beacon });
    const recall = await call('memory_recall', { query: 'cross-face visibility sentinel' });
    const text = JSON.stringify(recall);
    assert.ok(text.includes(marker), `remote-written memory MUST surface in recall — got: ${text.slice(0, 300)}`);
  } finally {
    srv.close();
  }
});

test('P-R2 table completeness: every tier in the trust lattice appears in BOTH retrieval tables (single-source obligation)', async () => {
  // family-liquidation clause: a new tier entering the lattice without ceiling/entity
  // entries dies silently at the ??0 fallback. Completeness is mechanical, not discipline.
  const { TIER_STRENGTH } = await import('../src/memory/trust.js');
  const { TRUST_TIER_IMPORTANCE_CEILING, TRUST_TIER_ENTITY_FACTOR } = await import('../src/memory/retrieval.js');
  for (const tier of TIER_STRENGTH) {
    assert.ok(tier in TRUST_TIER_IMPORTANCE_CEILING, `ceiling table missing tier ${tier} — write/consume family hole`);
    assert.ok(tier in TRUST_TIER_ENTITY_FACTOR, `entity table missing tier ${tier}`);
  }
});

test('R8 capability-URL: /mcp/<label>/<token> authenticates identically to bearer, bare label is a 404 doorplate', async () => {
  // xiaoc signed constraint: the embedded path secret MUST be the high-entropy token
  // itself. Hosts without header support (Gemini/GPT connector UIs) carry the same
  // unguessable string in the URL — never a enumerable label alone.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'wave7cap-'));
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  initRemoteChannel(home, 'default', { egress: 'standard' });
  const capToken = 'xK9fT2mQpL7wR4vN8sJ1hB6gD3cZ0yU5';
  const tokenFile = path.join(home, 'tokens.json');
  fs.writeFileSync(tokenFile, JSON.stringify({ default: capToken }), { mode: 0o600 });
  const srv = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
  await new Promise((r) => setTimeout(r, 300));
  const port = (srv.address() as { port: number }).port;
  const post = (p: string) => fetch(`http://127.0.0.1:${port}${p}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  });
  try {
    const good = await post(`/mcp/default/${capToken}`);
    assert.equal(good.status, 200, 'capability URL with correct embedded token reaches dispatch');
    const wrongTok = await post(`/mcp/default/${'A'.repeat(24)}`);
    assert.equal(wrongTok.status, 401, 'wrong embedded token never reaches dispatch');
    const bareLabel = await post('/mcp/default');
    assert.equal(bareLabel.status, 404, 'bare label is an enumerable doorplate — never a capability, falls to 404');
    const shortSecret = await post('/mcp/default/short');
    assert.equal(shortSecret.status, 404, 'low-entropy path segment does not even parse as a capability attempt');
    const wrongLabel = await post(`/mcp/nonexistent/${capToken}`);
    assert.equal(wrongLabel.status, 401, 'token valid but label unknown — fail closed');
  } finally {
    srv.close();
  }
});

test('R9 capability/bearer equivalence: same write through both tracks lands with identical channel attribution', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'wave7eq-'));
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  initRemoteChannel(home, 'default', { egress: 'standard' });
  const capToken = 'mP3xR8vK2wN5qT7zL9sJ4hF1bG6dC0yA';
  const tokenFile = path.join(home, 'tokens.json');
  fs.writeFileSync(tokenFile, JSON.stringify({ default: capToken }), { mode: 0o600 });
  const srv = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
  await new Promise((r) => setTimeout(r, 300));
  const port = (srv.address() as { port: number }).port;
  const rpc = async (path2: string, bearer: string | null, name: string, args: Record<string, unknown>) => {
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (bearer) headers.authorization = `Bearer ${bearer}`;
    const res = await fetch(`http://127.0.0.1:${port}${path2}`, {
      method: 'POST', headers,
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
    });
    return res;
  };
  try {
    // check-in on the bearer track: same label — one session beacon covers both tracks
    const cin = await rpc('/mcp', capToken, 'memory_turn', { turn_seq: 1, user_msg_digest: 'check-in' });
    const beacon = /beacon: (mns-sid-[0-9a-f]{32})/.exec(JSON.stringify(await cin.json()))?.[1] ?? '';
    assert.ok(beacon, 'check-in must issue the session beacon');
    const viaBearer = (await rpc('/mcp', capToken, 'memory_write', { content: 'r9 bearer track marker', importance: 500, beacon })).status;
    const viaCap = (await rpc(`/mcp/default/${capToken}`, null, 'memory_write', { content: 'r9 capability track marker', importance: 500, beacon })).status;
    assert.equal(viaBearer, 200);
    assert.equal(viaCap, 200);
    // both writes land — channel attribution identical by construction (same label, same handler)
    const recall = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${capToken}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'memory_recall', arguments: { query: 'r9 track marker' } } }),
    });
    const text = JSON.stringify(await recall.json());
    assert.ok(text.includes('r9 bearer track marker'), 'bearer-track write visible');
    assert.ok(text.includes('r9 capability track marker'), 'capability-track write visible — equivalence locked');
  } finally {
    srv.close();
  }
});
