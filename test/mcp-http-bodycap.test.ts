/**
 * mcp-http body-cap probes (xiaoc hunt-s2 round-1 closure):
 * BC1  positive control: normal KB-scale JSON-RPC passes — the door exists
 * BC2  >4MB body rejected 413 with honest error — the insurance fires
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { serveMemoryMcpHttp } from '../src/memory/mcp-http.js';
import { initRemoteChannel } from '../src/memory/delegate-init.js';

test('BC1+BC2: KB-scale passes, 5MB rejected with honest 413', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-bc-'));
  try {
    fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }), { mode: 0o600 });
    initRemoteChannel(home, 'bcch', { egress: 'standard' });
    const tokenFile = path.join(home, 'tokens.json');
    fs.writeFileSync(tokenFile, JSON.stringify({ bcch: 'tok-bc' }), { mode: 0o600 });
    const srv = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
    await new Promise((r) => setTimeout(r, 400));
    const port = (srv.address() as { port: number }).port;
    try {
      // positive control: normal initialize handshake passes
      const ok = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer tok-bc' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 't', version: '1' } } }),
      });
      assert.equal(ok.status, 200, `positive control: normal handshake passes (got ${ok.status})`);
      // oversized: 5MB body rejected
      const big = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer tok-bc' },
        body: 'x'.repeat(5 * 1024 * 1024),
      });
      assert.equal(big.status, 413, 'oversized body rejected 413');
      const errBody = await big.text();
      assert.ok(errBody.includes('body cap') || errBody.includes('too large'), 'honest error message names the insurance');
    } finally {
      srv.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('xiaob-r3-HTTP1: non-object JSON-RPC payloads return 400 (-32600) instead of 500', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-http-r3-'));
  try {
    fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }), { mode: 0o600 });
    initRemoteChannel(home, 'bcch', { egress: 'standard' });
    const tokenFile = path.join(home, 'tokens.json');
    fs.writeFileSync(tokenFile, JSON.stringify({ bcch: 'tok-bc' }), { mode: 0o600 });
    const srv = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
    await new Promise((r) => setTimeout(r, 300));
    const port = (srv.address() as { port: number }).port;
    try {
      for (const body of ['null', '42', '[]']) {
        const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: 'Bearer tok-bc' },
          body,
        });
        assert.equal(res.status, 400, `body=${body} should return 400`);
        const json = await res.json() as { error?: { code?: number } };
        assert.equal(json.error?.code, -32600, `body=${body} should return JSON-RPC -32600`);
      }
    } finally {
      srv.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});
