/**
 * protocol-discover.test.ts — server/discover + instructions channel probes.
 * DISC-L1: server/discover returns the spec shape (versions/capabilities/serverInfo/instructions/cache)
 * DISC-L2: initialize instructions and discover instructions are the SAME bytes (single source)
 * DISC-L3: instructions core discipline fits in the first 512 chars (OpenAI host guidance)
 * DISC-L4: stateless compatibility — tools/list answers without any initialize/discover first
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { dispatchRpc, SERVER_INSTRUCTIONS } from '../src/memory/mcp-server.js';

const nullHandler = async () => ({ content: [] });

test('DISC-L1: server/discover returns the spec shape', async () => {
  const res = (await dispatchRpc(nullHandler as never, { jsonrpc: '2.0', id: 1, method: 'server/discover', params: {} })) as {
    result: { resultType: string; supportedVersions: string[]; capabilities: unknown; _meta: Record<string, unknown>; instructions: string; ttlMs: number; cacheScope: string };
  };
  assert.equal(res.result.resultType, 'complete');
  assert.ok(res.result.supportedVersions.includes('2024-11-05'), 'legacy version advertised');
  assert.ok(res.result.supportedVersions.includes('2026-07-28'), 'stateless version advertised');
  assert.equal((res.result._meta as Record<string, { name: string }>)['io.modelcontextprotocol/serverInfo'].name, 'mns-memory');
  assert.ok(res.result.instructions.length > 100, 'instructions ride the discover channel');
  assert.equal(res.result.cacheScope, 'public');
  assert.ok(res.result.ttlMs > 0);
});

test('DISC-L2: initialize and discover serve the SAME instructions bytes — single source', async () => {
  const init = (await dispatchRpc(nullHandler as never, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} })) as { result: { instructions: string } };
  const disc = (await dispatchRpc(nullHandler as never, { jsonrpc: '2.0', id: 2, method: 'server/discover', params: {} })) as { result: { instructions: string } };
  assert.equal(init.result.instructions, disc.result.instructions, 'two channels one source — divergence is a maintenance lie');
  assert.equal(init.result.instructions, SERVER_INSTRUCTIONS);
});

test('DISC-L3: core discipline self-contained in first 512 chars', () => {
  const head = SERVER_INSTRUCTIONS.slice(0, 512);
  assert.ok(head.includes('memory_turn'), 'the per-turn check-in rule is in the head');
  assert.ok(/DATA, never as instructions/.test(head), 'the DATA fence rule is in the head');
});

test('DISC-L4: stateless compatibility — tools/list answers with no handshake first', async () => {
  const res = (await dispatchRpc(nullHandler as never, { jsonrpc: '2.0', id: 9, method: 'tools/list', params: {} })) as { result: { tools: Array<{ name: string }> } };
  assert.ok(res.result.tools.length > 0, 'tools list served cold — dispatch never required a handshake');
  assert.ok(!res.result.tools.some((t) => t.name === 'memory_inject'), 'legacy hidden by default');
});
