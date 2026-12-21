/**
 * remote-chain — one-click remote MCP chain for web hosts, first-class src citizen (attack round-6: bites 6+9 — chain logic migrates from scripts/ into src/memory and electron orchestrates the CLI, never a bare script).
 *
 * What it does, in order:
 *   1. verifies the memory home is initialized — refuses loudly with the exact repair
 *      command when not, never auto-mints silently (identity ceremonies are operator acts)
 *   2. verifies the remote channel cert exists — same refusal discipline
 *   3. ensures the bearer token file exists (operator-present generation, 0600,
 *      high-entropy, per label) — existing tokens are never rotated silently
 *   4. starts mns mcp-http on loopback
 *   5. if ngrok is on PATH, opens the tunnel and prints the EXACT capability URL
 *      plus per-host connector instructions; without ngrok prints the loopback
 *      capability URL for your own tunnel/reverse-proxy
 *
 * Usage:
 *   mns chain --home ~/.mns-memory --label gpt [--port 8710]
 *
 * Security shape: the capability URL embeds the high-entropy token in its PATH
 * (/mcp/<label>/<token>) — it IS the credential. Printed once here, never logged,
 * never committed. Bare /mcp/<label> is an enumerable doorplate and dies 404.
 */
import { spawn, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';

const args = process.argv.slice(2);
function argVal(name: string): string | undefined {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
}
const home = argVal('home') ?? path.join(process.env.HOME ?? process.env.USERPROFILE ?? '.', '.mns-memory');
const label = argVal('label') ?? 'default';
const port = Number(argVal('port') ?? 8710);

function fail(msg: string): never {
  console.error(`remote-chain: ${msg}`);
  process.exit(1);
}

// 1. home initialized? the init shape is the device-identity directory
if (!fs.existsSync(path.join(home, 'device-identity', 'device-key.json'))) {
  fail(`memory home ${home} is not initialized — run first:\n  mns sync init --home "${home}"`);
}
// 2. channel cert minted?
const certPath = path.join(home, 'delegate', `remote-mcp-${label}-cert.json`);
if (!fs.existsSync(certPath)) {
  fail(`remote channel '${label}' not initialized — run first:\n  mns sync remote-init --home "${home}" --label ${label} --egress strict|standard|open`);
}

// 3. token file — generate for this label when missing, never rotate existing silently
const tokenFile = path.join(home, 'tokens.json');
let tokens: Record<string, string> = {};
if (fs.existsSync(tokenFile)) {
  try {
    tokens = JSON.parse(fs.readFileSync(tokenFile, 'utf8'));
  } catch (err) {
    fail(`tokens.json exists but is unreadable JSON — operator intervention required: ${err instanceof Error ? err.message : String(err)}`);
  }
}
if (!tokens[label]) {
  tokens[label] = crypto.randomBytes(24).toString('base64url');
  fs.writeFileSync(tokenFile, JSON.stringify(tokens, null, 2), { mode: 0o600 });
  console.error(`remote-chain: generated bearer token for label '${label}' (stored 0600 in tokens.json — stable across restarts)`);
}
const token = tokens[label];

// dist-layout sibling resolution: this file compiles to dist/src/memory/remote-chain.js
// and the http server is its neighbor — no repo-root computation survives packaging anyway
const hereDir = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const serverPath = path.join(hereDir, 'mcp-http-server.js');
if (!fs.existsSync(serverPath)) {
  fail(`build missing — run first: node node_modules/typescript/bin/tsc  (expected ${serverPath})`);
}

console.error(`remote-chain: home=${home} label=${label} port=${port}`);
const server = spawn(process.execPath, [serverPath, '--home', home, '--port', String(port), '--host', '127.0.0.1', '--token-file', tokenFile], {
  stdio: ['ignore', 'pipe', 'pipe'],
});
server.stderr.on('data', (d) => process.stderr.write(`[mcp-http] ${d}`));
server.on('exit', (code) => {
  console.error(`remote-chain: mns mcp-http exited (${code}) — chain down`);
  process.exit(code ?? 1);
});

async function waitReady(timeoutMs = 8000): Promise<void> {
  const start = Date.now();
  for (;;) {
    const ok = await new Promise((resolve) => {
      const req = http.request({ host: '127.0.0.1', port, path: '/mcp', method: 'POST' }, () => resolve(true));
      req.on('error', () => resolve(false));
      req.end();
    });
    if (ok) return;
    if (Date.now() - start > timeoutMs) fail(`mns mcp-http never came up on 127.0.0.1:${port}`);
    await new Promise((r) => setTimeout(r, 250));
  }
}
await waitReady();
console.error(`remote-chain: mns mcp-http up on 127.0.0.1:${port}`);

const capabilityPath = `/mcp/${label}/${token}`;
const printInstructions = (baseUrl: string): void => {
  // machine interface for orchestrating shells (electron console): the full capability
  // URL persisted 0600 — same sensitivity as tokens.json, same protection level
  try {
    fs.writeFileSync(path.join(home, `capability-url-${label}.txt`), `${baseUrl}${capabilityPath}
`, { mode: 0o600 });
  } catch { /* display fallback is the human banner — file failure never kills the chain */ }
  console.log('');
  console.log('='.repeat(72));
  console.log('CAPABILITY URL — this is the credential itself, treat it like a password:');
  console.log('');
  console.log(`  ${baseUrl}${capabilityPath}`);
  console.log('');
  console.log('Host wiring:');
  console.log('  ChatGPT:  chatgpt.com/plugins → custom MCP → paste the URL, auth NONE (uppercase)');
  console.log('  Gemini:   gemini.google.com/customize/connectors → paste as MCP Server URL,');
  console.log('            leave OAuth fields empty, tick the risk checkbox manually');
  console.log('  Others:   any streamableHTTP-capable MCP client, same URL, no extra auth');
  console.log('');
  console.log('Host discipline: install skills/mns-memory/SKILL.md per the host skill mechanism.');
  console.log('Verify: ask the host to memory_write a test fact, recall it from a second host.');
  console.log('='.repeat(72));
};

// 5. ngrok if present
let ngrokBin: string | null = null;
try {
  execFileSync(process.platform === 'win32' ? 'where' : 'which', ['ngrok'], { stdio: 'pipe' });
  ngrokBin = 'ngrok';
} catch { /* not on PATH */ }

if (ngrokBin) {
  console.error('remote-chain: ngrok found — opening tunnel…');
  const tunnel = spawn(ngrokBin, ['http', String(port), '--log', 'stdout', '--log-format', 'json'], { stdio: ['ignore', 'pipe', 'pipe'] });
  let urlPrinted = false;
  const tryApi = async () => {
    try {
      const api = await new Promise<string>((resolve, reject) => {
        http.get('http://127.0.0.1:4040/api/tunnels', (res) => {
          let body = '';
          res.on('data', (c) => { body += c; });
          res.on('end', () => resolve(body));
        }).on('error', reject);
      });
      const tunnels = JSON.parse(api).tunnels ?? [];
      const pub = tunnels.find((t: { proto?: string }) => t.proto === 'https')?.public_url ?? tunnels[0]?.public_url;
      if (pub && !urlPrinted) {
        urlPrinted = true;
        printInstructions(pub);
      }
    } catch { /* api not up yet */ }
  };
  tunnel.stdout.on('data', () => { if (!urlPrinted) void tryApi(); });
  tunnel.on('exit', (code) => {
    console.error(`remote-chain: ngrok exited (${code}) — public URL dead, loopback service still up`);
  });
  for (const delay of [2000, 4000, 8000]) {
    setTimeout(() => { if (!urlPrinted) void tryApi(); }, delay);
  }
  setTimeout(() => {
    if (!urlPrinted) console.error('remote-chain: ngrok tunnel URL not yet visible — check http://127.0.0.1:4040 for the public URL, then append ' + capabilityPath);
  }, 10000);
} else {
  console.error('remote-chain: ngrok not on PATH — loopback-only mode. Install ngrok or point your own tunnel/reverse-proxy at the loopback service.');
  printInstructions(`http://127.0.0.1:${port}`);
  console.error('NOTE: the loopback URL is for YOUR tunnel termination — never expose the token path in logs.');
}
