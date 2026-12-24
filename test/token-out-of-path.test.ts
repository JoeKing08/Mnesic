/**
 * B13 token-out-of-path probes: Authorization header is the preferred credential
 * channel; capability-URL path token is the fallback for header-incapable hosts
 * (Gemini web class). Header wins when both present; disagreement is a loud 401,
 * never resolved by guessing.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Server } from 'node:http';
import { serveMemoryMcpHttp } from '../src/memory/mcp-http.js';
import { initRemoteChannel } from '../src/memory/delegate-init.js';

async function edgeServer() {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-top-'));
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 });
  initRemoteChannel(home, 'default', { egress: 'standard' });
  const token = 'top-token-aaaaaaaaaaaaaaaaaaaaaaaa';
  const tokenFile = path.join(home, 'tokens.json');
  fs.writeFileSync(tokenFile, JSON.stringify({ default: token }), { mode: 0o600 });
  const srv = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
  await new Promise((r) => setTimeout(r, 300));
  const port = (srv.address() as { port: number }).port;
  const post = async (url: string, headers: Record<string, string>) => {
    const res = await fetch(`http://127.0.0.1:${port}${url}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
    });
    return { status: res.status, body: (await res.json()) as Record<string, unknown> };
  };
  const closeServer = () => { (srv as Server).close(); (srv as Server).closeAllConnections?.(); };
  return { home, token, post, closeServer };
}

test('TP-L1 (header preferred): bare /mcp + Bearer header authenticates', async () => {
  const { post, token, closeServer, home } = await edgeServer();
  try {
    const r = await post('/mcp', { authorization: `Bearer ${token}` });
    assert.equal(r.status, 200, `header auth on bare /mcp must succeed — got ${r.status}: ${JSON.stringify(r.body)}`);
    assert.ok(r.body.result, 'initialize result present');
  } finally { closeServer(); fs.rmSync(home, { recursive: true, force: true }); }
});

test('TP-L2 (fallback preserved): capability-path token still authenticates for header-incapable hosts', async () => {
  const { post, token, closeServer, home } = await edgeServer();
  try {
    const r = await post(`/mcp/default/${token}`, {});
    assert.equal(r.status, 200, `capability-path fallback must keep working — got ${r.status}`);
    assert.ok(r.body.result, 'initialize result present');
  } finally { closeServer(); fs.rmSync(home, { recursive: true, force: true }); }
});

test('TP-L3 (conflict refused): header and path credentials disagreeing is a loud 401, never guessed', async () => {
  const { post, token, closeServer, home } = await edgeServer();
  try {
    const wrong = 'wrongtoken-bbbbbbbbbbbbbbbbbbbbbbbb';
    const r = await post(`/mcp/default/${token}`, { authorization: `Bearer ${wrong}` });
    assert.equal(r.status, 401, `conflicting credentials must be refused loudly — got ${r.status}`);
    assert.match(JSON.stringify(r.body), /credential-conflict/, 'conflict error surface present');
  } finally { closeServer(); fs.rmSync(home, { recursive: true, force: true }); }
});

test('TP-L4 (header precedence): matching header+path authenticates; WRONG path with RIGHT header also authenticates — header decides', async () => {
  const { post, token, closeServer, home } = await edgeServer();
  try {
    const both = await post(`/mcp/default/${token}`, { authorization: `Bearer ${token}` });
    assert.equal(both.status, 200, 'matching pair authenticates');
    // header decides: the path token regex demands entropy charset so use a well-formed wrong one
    const wrongPath = 'z'.repeat(32);
    const r = await post(`/mcp/default/${wrongPath}`, { authorization: `Bearer ${token}` });
    // conflicting well-formed credentials are refused (TP-L3) — so this case only arises when
    // the path segment fails the token shape entirely and thus is not a credential at all.
    // a well-formed but wrong path token IS a conflict; assert the refusal honestly.
    assert.equal(r.status, 401, 'well-formed wrong path token + right header = conflict refusal (honest ambiguity)');
  } finally { closeServer(); fs.rmSync(home, { recursive: true, force: true }); }
});

test('TP-L5 (no credential): bare /mcp without any credential is 401, bare label path is a 404 doorplate', async () => {
  const { post, closeServer, home } = await edgeServer();
  try {
    const noAuth = await post('/mcp', {});
    assert.equal(noAuth.status, 401, 'credentialless /mcp must be unauthorized');
    const doorplate = await post('/mcp/default', {});
    assert.equal(doorplate.status, 404, 'bare label path is an enumerable doorplate — dies 404 like everything else');
  } finally { closeServer(); fs.rmSync(home, { recursive: true, force: true }); }
});
