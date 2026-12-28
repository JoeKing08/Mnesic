#!/usr/bin/env node
/**
 * relocate-tool-surface-lint (bank-sovereignty v1 §5-7): memory identity continuity is
 * operator sovereignty — relocate must NEVER appear in the MCP tool surface. AI can copy
 * content (write+forget composition, honestly attribution-breaking); only the operator
 * moves identity. The lint greps the tool registrations in mcp-server.ts and fails if
 * any relocate-shaped verb appears. Cheap, deterministic, CI-enforced.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const src = fs.readFileSync(path.join(here, '..', 'src', 'memory', 'mcp-server.ts'), 'utf8');

const toolsBlockMatch = src.match(/const TOOLS\s*=\s*\[([\s\S]*?)\n\];/);
const scanTarget = toolsBlockMatch ? toolsBlockMatch[1] : src;
const toolNames = [...scanTarget.matchAll(/name:\s*['"]([a-z][a-z0-9_]+)['"]/g)].map((m) => m[1]);
const forbidden = toolNames.filter((n) => /relocat|move_memory|move_playbook|migrate/.test(n));
if (forbidden.length > 0) {
  console.error(`relocate-tool-surface-lint FAIL: forbidden identity-continuity verbs in MCP surface: ${forbidden.join(', ')}`);
  console.error('memory identity continuity is operator sovereignty — AI copies content, only the operator moves identity (bank-sovereignty v1 §2)');
  process.exit(1);
}
// positive control: the relocate machinery must exist in the operator surface (CLI),
// or this lint is vacuously guarding nothing
const cliSrc = fs.existsSync(path.join(here, '..', 'src', 'memory', 'memory-sync.ts'))
  ? fs.readFileSync(path.join(here, '..', 'src', 'memory', 'memory-sync.ts'), 'utf8')
  : '';
if (!cliSrc.includes('relocateMemory')) {
  console.error('relocate-tool-surface-lint FAIL: operator CLI relocate path missing — the lint would guard a vacuum');
  process.exit(1);
}
console.log(`relocate-tool-surface-lint PASS: ${toolNames.length} MCP tools scanned, zero identity-continuity verbs; operator CLI path present`);