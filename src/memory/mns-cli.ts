#!/usr/bin/env node
/**
 * mns — unified command router (kubectl/git shape). Zero re-implemented logic:
 * every verb delegates to the existing CLI entrypoints as a child process,
 * argv passed through untouched. The memory-* bins remain first-class; this
 * is a convenience router, not a replacement.
 *
 *   mns sync <verb> [args]      -> mns sync
 *   mns mcp [args]              -> mns mcp (stdio server)
 *   mns mcp-http [args]         -> mns mcp-http
 *   mns attest [args]           -> mns attest
 *   mns delegate-init [args]    -> mns delegate-init
 *   mns chain [args]            -> src/memory/remote-chain.ts (compiled sibling)
 */
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));

const ROUTES: Record<string, { target: string; desc: string }> = {
  sync: { target: path.join(here, 'memory-sync.js'), desc: '记忆库运维 CLI（init/device/export/dump/gui/…）' },
  mcp: { target: path.join(here, 'mcp-server.js'), desc: 'MCP stdio server（harness 系本地直连）' },
  'mcp-http': { target: path.join(here, 'mcp-http-server.js'), desc: 'MCP streamableHTTP server（远程链路本体）' },
  attest: { target: path.join(here, 'memory-attest.js'), desc: '人证仪式 CLI' },
  'delegate-init': { target: path.join(here, 'delegate-init.js'), desc: '委派证书铸造' },
  chain: { target: path.join(here, 'remote-chain.js'), desc: '远程链路一键拉起（mcp-http+隧道+接线指引）' },
  tunnel: { target: path.join(here, 'tunnel-cli.js'), desc: '反向 MCP 隧道客户端（直连 mns-relay，免公网端口）' },
  ingest: { target: path.join(here, 'mns-ingest.js'), desc: '批量旧会话收编（Event IR + 验证门 + 离线提炼）' },
};

const verb = process.argv[2];
if (!verb || verb === 'help' || verb === '--help' || verb === '-h') {
  console.log('mns — Mnesic unified command router\n');
  for (const [name, r] of Object.entries(ROUTES)) {
    console.log(`  mns ${name.padEnd(14)} ${r.desc}`);
  }
  console.log('\nverb 后的参数原样透传。原 memory-* 独立命令仍然有效。');
  process.exit(verb ? 0 : 1);
}

const route = Object.hasOwn(ROUTES, verb) ? ROUTES[verb] : undefined;
if (!route) {
  console.error(`mns: unknown verb '${verb}' — run 'mns help'`);
  process.exit(1);
}

const child = spawn(process.execPath, [route.target, ...process.argv.slice(3)], {
  stdio: 'inherit',
  env: process.env,
});
const forwardSignal = (sig: NodeJS.Signals): void => {
  try { child.kill(sig); } catch { /* already exited */ }
};
process.on('SIGINT', () => forwardSignal('SIGINT'));
process.on('SIGTERM', () => forwardSignal('SIGTERM'));
child.on('exit', (code) => process.exit(code ?? 1));
child.on('error', (err) => {
  console.error(`mns: failed to spawn ${verb}: ${err.message}`);
  process.exit(1);
});
