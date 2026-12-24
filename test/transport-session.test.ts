/**
 * nail-5 (钉5) transport-session fallback probes: the MCP streamable-HTTP Mcp-Session-Id
 * header is a HOST-maintained attribution signal needing zero model cooperation. The
 * fallback shape (signed): absent the model's explicit session token, the transport id
 * bridges to a server-minted token riding the same lifecycle machinery. Explicit model
 * token always wins; cross-channel collision is structurally impossible (label-keyed).
 * The per-host empirical question (which hosts actually echo the header) rides U1 —
 * these probes lock the mechanism side.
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
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mns-tsess-'));
  fs.writeFileSync(path.join(home, 'bank-spaces.json'), JSON.stringify({ bank: { visibility: 'edge' } }, null, 2), { mode: 0o600 });
  initRemoteChannel(home, 'default', { egress: 'standard' });
  const token = 'tsestoken';
  const tokenFile = path.join(home, 'tokens.json');
  fs.writeFileSync(tokenFile, JSON.stringify({ default: token }), { mode: 0o600 });
  const srv = serveMemoryMcpHttp({ home, port: 0, host: '127.0.0.1', tokenFile, plaintextAck: true });
  await new Promise((r) => setTimeout(r, 300));
  const port = (srv.address() as { port: number }).port;
  const rpc = async (body: Record<string, unknown>, transportId?: string): Promise<{ headers: Headers; body: Record<string, unknown> }> => {
    const headers: Record<string, string> = { 'content-type': 'application/json', authorization: `Bearer ${token}` };
    if (transportId) headers['mcp-session-id'] = transportId;
    const res = await fetch(`http://127.0.0.1:${port}/mcp`, { method: 'POST', headers, body: JSON.stringify(body) });
    return { headers: res.headers, body: (await res.json()) as Record<string, unknown> };
  };
  const turn = (seq: number, transportId?: string, sessionToken?: string) =>
    rpc({
      jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: { name: 'memory_turn', arguments: { turn_seq: seq, user_msg_digest: `turn ${seq} digest`, ...(sessionToken ? { session_token: sessionToken } : {}) } },
    }, transportId).then((r) => {
      const content = (r.body.result as { content?: Array<{ text: string }> })?.content;
      return { text: content?.[0]?.text ?? '', headers: r.headers, body: r.body };
    });
  const closeServer = () => { (srv as Server).close(); (srv as Server).closeAllConnections?.(); };
  return { home, srv, rpc, turn, closeServer };
}

const tokenOf = (text: string): string | null => {
  const m = /\[session_token: (mns-st-[0-9a-f]{32})/.exec(text);
  return m ? m[1]! : null;
};

test('TS-L1: initialize response mints an Mcp-Session-Id header', async () => {
  const { rpc, closeServer, home } = await edgeServer();
  try {
    const r = await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    const hdr = r.headers.get('mcp-session-id');
    assert.ok(hdr && /^mns-ts-[0-9a-f]{32}$/.test(hdr), `initialize mints the transport session id — got ${hdr}`);
  } finally { closeServer(); fs.rmSync(home, { recursive: true, force: true }); }
});

test('TS-L2: tokenless turns echoing the same transport id land in ONE session bucket — attribution without any model cooperation', async () => {
  const { rpc, turn, closeServer, home } = await edgeServer();
  try {
    const init = await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    const tid = init.headers.get('mcp-session-id')!;
    const t1 = await turn(1, tid);
    const tok1 = tokenOf(t1.text);
    assert.ok(tok1, 'first turn issues a session token');
    // second turn: model carries NOTHING — only the transport header rides along
    const t2 = await turn(2, tid);
    const tok2 = tokenOf(t2.text);
    assert.equal(tok2, tok1, 'same transport id, no model token → same session bucket: the fallback shape works');
  } finally { closeServer(); fs.rmSync(home, { recursive: true, force: true }); }
});

test('TS-L3: no header at all (or a different one) fractures — never collapses two conversations into one bucket', async () => {
  const { rpc, turn, closeServer, home } = await edgeServer();
  try {
    const init = await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    const tid = init.headers.get('mcp-session-id')!;
    const t1 = await turn(1, tid);
    const tok1 = tokenOf(t1.text);
    // a second host conversation: its own initialize, its own transport id
    const init2 = await rpc({ jsonrpc: '2.0', id: 2, method: 'initialize', params: {} });
    const tid2 = init2.headers.get('mcp-session-id')!;
    assert.notEqual(tid2, tid, 'each initialize mints a distinct transport id');
    const t2 = await turn(1, tid2);
    const tok2 = tokenOf(t2.text);
    assert.notEqual(tok2, tok1, 'distinct transport ids never share a bucket — fracture is the honest direction');
    // headerless turn: no signal at all — fresh birth, never attribution to someone else
    const t3 = await turn(1, undefined);
    const tok3 = tokenOf(t3.text);
    assert.notEqual(tok3, tok1, 'headerless never joins a transport-attributed session');
  } finally { closeServer(); fs.rmSync(home, { recursive: true, force: true }); }
});

test('TS-L4: the explicit model token WINS over the transport hint — declared boundary beats fallback', async () => {
  const { rpc, turn, closeServer, home } = await edgeServer();
  try {
    const init = await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    const tidA = init.headers.get('mcp-session-id')!;
    const t1 = await turn(1, tidA);
    const tokA = tokenOf(t1.text)!;
    // now the model carries its token explicitly — but over a DIFFERENT transport session
    // (host reconnect rots the transport id; the token is the durable boundary)
    const init2 = await rpc({ jsonrpc: '2.0', id: 2, method: 'initialize', params: {} });
    const tidB = init2.headers.get('mcp-session-id')!;
    const t2 = await turn(2, tidB, tokA);
    const tok2 = tokenOf(t2.text);
    assert.equal(tok2, tokA, 'explicit token continuity survives transport-id rotation — token wins, transport is fallback');
  } finally { closeServer(); fs.rmSync(home, { recursive: true, force: true }); }
});

test('TS-L5: tokenless close disambiguated by the transport id — the bridge names exactly which session ends', async () => {
  const { rpc, turn, closeServer, home } = await edgeServer();
  try {
    const init = await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    const tid = init.headers.get('mcp-session-id')!;
    await turn(1, tid); // session born through the bridge, model never saw a token
    const res = await rpc({
      jsonrpc: '2.0', id: 3, method: 'tools/call',
      params: { name: 'memory_close', arguments: { final_reply_digest: 'closing digest' } },
    }, tid);
    const content = (res.body.result as { content?: Array<{ text: string }>; isError?: boolean });
    const text = content?.content?.[0]?.text ?? '';
    assert.ok(!/refused — tokenless close/.test(text), `transport-bridged close is not ambiguous — got: ${text.slice(0, 140)}`);
  } finally { closeServer(); fs.rmSync(home, { recursive: true, force: true }); }
});

test('TS-L6: garbage transport ids are ignored, never crash nor attribute', async () => {
  const { turn, closeServer, home } = await edgeServer();
  try {
    const t = await turn(1, 'bad id with spaces');
    assert.ok(tokenOf(t.text), 'invalid header ignored — turn still births honestly');
    const t2 = await turn(1, 'x'.repeat(500));
    assert.ok(tokenOf(t2.text), 'overlength header ignored — turn still births honestly');
  } finally { closeServer(); fs.rmSync(home, { recursive: true, force: true }); }
});
