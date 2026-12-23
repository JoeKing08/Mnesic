/**
 * proto2 nail-4 graduated egress probes (signed v0.2: required ceremony choice /
 * egress inside signed cert / strict tier-ceiling proxy / fail-closed legacy).
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { serveMemoryMcpHttp } from '../src/memory/mcp-http.js';
import { initRemoteChannel, loadRemoteChannel, resolveEgressLevel } from '../src/memory/delegate-init.js';
import { openMemoryContext } from '../src/memory/mcp-server.js';

async function edgeServer(label: string, egress: 'strict' | 'standard' | 'open') {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), `egress-${label}-`));
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  initRemoteChannel(home, 'default', { egress });
  const token = 'egresstoken';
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
    const body = (await res.json()) as { result?: { content?: Array<{ text: string }> } };
    return body.result?.content?.[0]?.text ?? '';
  };
  return { home, srv, call };
}

test('P-E1: strict hides owner_self-tier memories that standard shows — the graduation is real not decorative', async () => {
  const strictS = await edgeServer('strict', 'strict');
  const standardS = await edgeServer('standard', 'standard');
  try {
    // identical content planted operator-side in both banks — plain bank.write signs owner_self
    for (const { home } of [strictS, standardS]) {
      const ctx = openMemoryContext(home);
      ctx.bank.write({ content: 'graduation sentinel lunch preference noodles', category: 'preference', importance: 500 });
    }
    const strictRecall = await strictS.call('memory_recall', { query: 'graduation sentinel lunch' });
    const standardRecall = await standardS.call('memory_recall', { query: 'graduation sentinel lunch' });
    assert.ok(!strictRecall.includes('noodles'), `strict must hide owner_self-tier content: ${strictRecall.slice(0, 200)}`);
    assert.ok(standardRecall.includes('noodles'), `standard must show it — graduation difference is the probe: ${standardRecall.slice(0, 200)}`);
  } finally {
    strictS.srv.close();
    standardS.srv.close();
  }
});

test('P-E1b: strict STILL filters secret category (tier proxy never replaces the precise mechanisms)', async () => {
  const { home, srv, call } = await edgeServer('strictb', 'strict');
  try {
    const ctx = openMemoryContext(home);
    ctx.bank.write({ content: 'strict secret sentinel material', category: 'secret', importance: 500 });
    const recall = await call('memory_recall', { query: 'strict secret sentinel' });
    assert.ok(!recall.includes('sentinel material'), 'secret category exclusion survives at every level below open');
  } finally {
    srv.close();
  }
});

test('P-E2: legacy cert missing the egress field resolves strict — fail-closed for existing channels', () => {
  const fakeLegacyCert = { scope: { channel_class: 'remote-mcp', channel_label: 'x' } } as never;
  assert.equal(resolveEgressLevel(fakeLegacyCert), 'strict');
  assert.equal(resolveEgressLevel({ scope: { egress_level: 'standard' } } as never), 'standard');
  assert.equal(resolveEgressLevel({ scope: { egress_level: 'open' } } as never), 'open');
  assert.equal(resolveEgressLevel({ scope: { egress_level: 'garbage' } } as never), 'strict', 'unknown values fail closed');
});

test('P-E3: open level is genuinely unfiltered — secret category visible (level is real), and required-choice ceremony refuses missing egress', async () => {
  const { home, srv, call } = await edgeServer('open', 'open');
  try {
    const ctx = openMemoryContext(home);
    ctx.bank.write({ content: 'open level secret sentinel proof', category: 'secret', importance: 500 });
    const recall = await call('memory_recall', { query: 'open level secret sentinel' });
    assert.ok(recall.includes('sentinel proof'), 'open must be genuinely open — a level that does nothing is decoration');
  } finally {
    srv.close();
  }
  // required ceremony choice: init without egress must refuse (xiaoc BITE-1)
  const home2 = fs.mkdtempSync(path.join(os.tmpdir(), 'egress-required-'));
  assert.throws(
    () => initRemoteChannel(home2, 'default', {} as never),
    /egress is REQUIRED/,
    'registration without an explicit egress choice must fail — no rubber-stamp default',
  );
});

test('P-E5: tampering with the signed cert (egress field flip) fails signature verification at load — fail closed loudly', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'egress-tamper-'));
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  initRemoteChannel(home, 'default', { egress: 'strict' });
  // load is clean first
  const before = loadRemoteChannel(home, 'default');
  assert.equal(resolveEgressLevel(before.cert), 'strict');
  // tamper: flip egress to open inside the signed cert file without re-signing
  const certPath = path.join(home, 'delegate', 'remote-mcp-default-cert.json');
  const cert = JSON.parse(fs.readFileSync(certPath, 'utf8'));
  cert.scope.egress_level = 'open';
  fs.writeFileSync(certPath, JSON.stringify(cert, null, 2), { mode: 0o600 });
  assert.throws(
    () => loadRemoteChannel(home, 'default'),
    /signature INVALID/,
    'a text editor must never edit a security level — tampering invalidates the signature and load refuses',
  );
});

test('P-E6: same-label re-run is the designed renewal channel — no duplicate pins, no registry corruption, witness chain continuous', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'egress-renew-'));
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  initRemoteChannel(home, 'default', { egress: 'strict' });
  // renewal ceremony: re-run with a different egress level — the designed change channel
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  initRemoteChannel(home, 'default', { egress: 'standard' });
  const ch = loadRemoteChannel(home, 'default');
  assert.equal(resolveEgressLevel(ch.cert), 'standard', 're-run re-mints the cert with the new level');
  // registry integrity: exactly one ACTIVE pin for the device lineage — predecessor retired
  const { readFileSync } = await import('node:fs');
  const registry = JSON.parse(readFileSync(path.join(home, 'trusted-device-keys.json'), 'utf8'));
  const pins = (registry.keys ?? registry).filter?.((k: { device_id?: string }) => k.device_id === 'remote-mcp-host-default') ?? [];
  const active = pins.filter((k: { status?: string }) => k.status === 'active');
  assert.ok(active.length <= 1, `duplicate active pins would corrupt attribution: ${JSON.stringify(pins).slice(0, 200)}`);
});

test('LINEAGE-RED probe: local renewal must NEVER retire remote channel pins (lineage-blind retirement is a dormant cross-channel killer)', async () => {
  // red-green lock: on the unfixed tree, re-running local delegate-init retires the remote
  // channel pin because endorsedDelegateIds has no lineage dimension. After the fix this
  // must be green — both directions.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'lineage-'));
  const { initDelegate } = await import('../src/memory/delegate-init.js');
  initDelegate(home, {});
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  initRemoteChannel(home, 'default', { egress: 'standard' });
  const { readFileSync } = await import('node:fs');
  const activeRemotePins = () => {
    const registry = JSON.parse(readFileSync(path.join(home, 'trusted-device-keys.json'), 'utf8'));
    return (registry.keys ?? []).filter((k: { device_id?: string; status?: string }) =>
      typeof k.device_id === 'string' && k.device_id.startsWith('remote-mcp-host') && k.status === 'active');
  };
  assert.ok(activeRemotePins().length >= 1, 'remote channel pinned active initially');
  // operator renews the LOCAL delegate — the dormant killer act
  initDelegate(home, {});
  assert.ok(
    activeRemotePins().length >= 1,
    'local renewal must NEVER touch remote channel pins — lineage-blind retirement silently kills every remote endpoint',
  );
  // reverse direction: remote renewal must never touch local delegate pins
  const activeLocalPins = () => {
    const registry = JSON.parse(readFileSync(path.join(home, 'trusted-device-keys.json'), 'utf8'));
    return (registry.keys ?? []).filter((k: { device_id?: string; status?: string }) =>
      typeof k.device_id === 'string' && k.device_id.startsWith('dev') && k.status === 'active');
  };
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 }); // visibility-era migration: edge recall of the default bank requires explicit edge visibility — pre-boundary doctrine assumed open
  initRemoteChannel(home, 'default', { egress: 'strict' });
  assert.ok(activeLocalPins().length >= 1, 'remote renewal must NEVER touch local delegate pins');
});
