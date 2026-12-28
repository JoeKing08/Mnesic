#!/usr/bin/env node
/**
 * mns mcp-http — standalone HTTP endpoint launcher.
 *
 * Split from mns mcp (mcp-server.ts) because `--http` there was a circular-import
 * deadlock: mcp-server dynamically imported mcp-http, which statically imports
 * mcp-server — top-level-await cycle, the import never settles and the process
 * silently hangs. The dependency arrow is one-way here:
 *   mcp-http-server → mcp-http → mcp-server   (nothing imports back)
 */
import os from 'node:os';
import path from 'node:path';
import { serveMemoryMcpHttp } from './mcp-http.js';

const flagVal = (name: string): string | undefined => {
  const i = process.argv.indexOf(name);
  const next = i >= 0 ? process.argv[i + 1] : undefined;
  return next && !next.startsWith('--') ? next : undefined;
};

const home = flagVal('--home') ?? path.join(os.homedir(), '.mns');
const port = Number(flagVal('--port') ?? '8710');
if (!Number.isInteger(port) || port <= 0 || port > 65535) {
  console.error('mns mcp-http: --port must be a valid TCP port');
  process.exit(1);
}
const host = flagVal('--host') ?? '127.0.0.1';
const allowedHosts = process.argv
  .map((a, i) => (a === '--allowed-host' ? process.argv[i + 1] : null))
  .filter((x): x is string => typeof x === 'string' && !x.startsWith('--'));
const allowedHostSuffixes = process.argv
  .map((a, i) => (a === '--allowed-host-suffix' ? process.argv[i + 1] : null))
  .filter((x): x is string => typeof x === 'string' && !x.startsWith('--'));

try {
  const server = serveMemoryMcpHttp({
    home,
    port,
    host,
    tokenFile: flagVal('--token-file'),
    plaintextAck: process.argv.includes('--i-know-its-plaintext'),
    allowedHosts,
    allowedHostSuffixes,
  });
  server.on('error', (err: unknown) => {
    console.error(`mns mcp-http: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
} catch (err: unknown) {
  console.error(`mns mcp-http: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
}
