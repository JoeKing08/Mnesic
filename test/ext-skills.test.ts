/**
 * ext-skills (SEP-2640) distribution probes (signed shape, B1 implementation-plan).
 * The usage discipline ships through the STANDARD Skills-over-MCP channel: hosts
 * implementing the extension discover + content-verify it without a single tool call —
 * the cold-start surface tool-folding would otherwise kill. Single-file static skill,
 * content-bound (never "dynamic" — the bytes are static, digests are computable).
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { dispatchRpc } from '../src/memory/mcp-server.js';

const repoSkillPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../skills/mns-memory/SKILL.md');
const SKILL_URI = 'skill://mns-memory/SKILL.md';

const nullHandler = (async () => ({})) as never;

async function rpc(method: string, params?: Record<string, unknown>): Promise<Record<string, unknown>> {
  const res = (await dispatchRpc(nullHandler, { jsonrpc: '2.0', id: 1, method, params: params ?? {} })) as Record<string, unknown>;
  return res;
}

test('SK-L1: both initialize and server/discover declare the extension AND the resources capability it depends on', async () => {
  for (const method of ['initialize', 'server/discover']) {
    const res = await rpc(method);
    const caps = (res.result as Record<string, unknown>).capabilities as Record<string, unknown>;
    assert.ok(caps.resources !== undefined, `${method} must declare resources capability — the extension depends on the Resources primitive`);
    const ext = (caps.extensions ?? {}) as Record<string, unknown>;
    assert.ok('io.modelcontextprotocol/skills' in ext, `${method} must declare io.modelcontextprotocol/skills`);
  }
});

test('SK-L2: skills/list serves exactly one content-bound entry — complete manifest, never "dynamic"', async () => {
  const res = await rpc('skills/list');
  const result = res.result as { skills: Array<Record<string, unknown>>; ttlMs: number; cacheScope: string };
  assert.equal(result.skills.length, 1, 'single static skill served');
  const entry = result.skills[0];
  assert.equal(entry.uri, SKILL_URI, 'uri is the skill-path-final-segment-conformant address');
  const fm = entry.frontmatter as Record<string, unknown>;
  assert.equal(fm.name, 'mns-memory', 'frontmatter name — final path segment equality is a MUST');
  assert.ok(typeof fm.description === 'string' && fm.description.length > 10, 'description carried verbatim');
  assert.equal(typeof fm.version, 'number', 'version renders as a number');
  assert.ok(Array.isArray(entry.resources), 'content-bound resources array — "dynamic" would be a lie for static bytes');
  assert.ok(typeof result.ttlMs === 'number' && typeof result.cacheScope === 'string', 'CacheableResult fields required by spec');
});

test('SK-L3: manifest digest+size match the repo file raw bytes — host-side verification semantics hold', async () => {
  const res = await rpc('skills/list');
  const entry = (res.result as { skills: Array<{ resources: Array<{ uri: string; digest: string; size: number }> }> }).skills[0];
  const fileBytes = fs.readFileSync(repoSkillPath);
  const want = `sha256:${crypto.createHash('sha256').update(fileBytes).digest('hex')}`;
  const main = entry.resources.find((r) => r.uri === SKILL_URI)!;
  assert.ok(main, 'manifest enumerates SKILL.md itself');
  assert.equal(main.digest, want, 'digest covers the raw file bytes — a drifted copy trips verification');
  assert.equal(main.size, fileBytes.length, 'size covers the raw file bytes');
  assert.ok(/^sha256:[0-9a-f]{64}$/.test(main.digest), 'digest format spec-conformant');
});

test('SK-L4: skills/get answers the served uri with the same entry shape; foreign uri refused', async () => {
  const got = await rpc('skills/get', { uri: SKILL_URI });
  const skill = (got.result as { skill: Record<string, unknown> }).skill;
  assert.equal(skill.uri, SKILL_URI);
  assert.ok(Array.isArray(skill.resources), 'same content-bound shape as the listing');
  const bad = await rpc('skills/get', { uri: 'skill://someone-else/SKILL.md' });
  assert.ok(bad.error, 'a skill this server does not serve errors — never a silent empty');
});

test('SK-L5: resources/read of the skill uri returns bytes identical to the repo file — the single-source law binds the standard channel too', async () => {
  const res = await rpc('resources/read', { uri: SKILL_URI });
  const contents = (res.result as { contents: Array<{ uri: string; mimeType: string; text: string }> }).contents;
  assert.equal(contents.length, 1);
  assert.equal(contents[0].mimeType, 'text/markdown');
  const repoText = fs.readFileSync(repoSkillPath, 'utf8');
  assert.equal(contents[0].text, repoText, 'served bytes identical — no copy, no interpolation, no drift');
  // round-trip honesty: digesting the served text re-encoded must reproduce the manifest digest
  const list = await rpc('skills/list');
  const entry = (list.result as { skills: Array<{ resources: Array<{ digest: string }> }> }).skills[0];
  const recompute = `sha256:${crypto.createHash('sha256').update(Buffer.from(contents[0].text, 'utf8')).digest('hex')}`;
  assert.equal(recompute, entry.resources[0].digest, 'host re-digesting what it read reproduces the manifest — verification actually verifies');
  const bad = await rpc('resources/read', { uri: 'skill://mns-memory/NOPE.md' });
  assert.ok(bad.error, 'unknown resource errors');
});

test('SK-L6: resources/list enumerates the skill resource (ordinary-resource fallback path for extension-blind clients)', async () => {
  const res = await rpc('resources/list');
  const resources = (res.result as { resources: Array<{ uri: string; name: string; mimeType: string }> }).resources;
  const hit = resources.find((r) => r.uri === SKILL_URI);
  assert.ok(hit, 'extension-blind clients still see it as an ordinary resource');
  assert.equal(hit.mimeType, 'text/markdown');
});
