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
 *   mns chain --home ~/.mns --label gpt [--port 8710]
 *
 * Security shape (B13): bearer-in-header is the preferred credential channel;
 * the capability URL embeds the token in its PATH (/mcp/<label>/<token>) only as
 * the fallback for header-incapable hosts (Gemini web class). Either way it IS
 * the credential. Printed once here, never logged, never committed.
 * Bare /mcp/<label> is an enumerable doorplate and dies 404.
 */
import { spawn, execFileSync, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { fileURLToPath } from 'node:url';

const args = process.argv.slice(2);
function argVal(name: string): string | undefined {
  const i = args.indexOf(`--${name}`);
  if (i < 0) return undefined;
  const v = args[i + 1];
  return v !== undefined && !v.startsWith('--') ? v : undefined;
}
const home = argVal('home') ?? path.join(process.env.HOME ?? process.env.USERPROFILE ?? '.', '.mns');
const label = argVal('label') ?? 'default';
const port = Number(argVal('port') ?? 8710);

function fail(msg: string): never {
  console.error(`remote-chain: ${msg}`);
  process.exit(1);
}

function writeAtomic0600(filePath: string, data: string): void {
  const tmpPath = `${filePath}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  try {
    fs.writeFileSync(tmpPath, data, { mode: 0o600 });
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try { fs.unlinkSync(tmpPath); } catch { /* ignore cleanup errors */ }
    throw err;
  }
}

if (!/^[A-Za-z0-9_-]{1,64}$/.test(label)) {
  fail(`invalid --label '${label}' — must match /^[A-Za-z0-9_-]{1,64}$/`);
}
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  fail(`invalid --port '${String(argVal('port') ?? port)}' — must be an integer between 1 and 65535`);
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
const tokens: Record<string, string> = Object.create(null) as Record<string, string>;
if (fs.existsSync(tokenFile)) {
  try {
    const parsed: unknown = JSON.parse(fs.readFileSync(tokenFile, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      fail('tokens.json must be a JSON object mapping labels to bearer tokens');
    }
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      if (typeof v === 'string' && v.length > 0) tokens[k] = v;
    }
  } catch (err) {
    fail(`tokens.json exists but is unreadable JSON — operator intervention required: ${err instanceof Error ? err.message : String(err)}`);
  }
}
// birth certificate — tokens.json credential artifact (bite-11 declarative audit):
// 复制分类 NEVER leaves this machine — bearer credentials are home-local by definition,
// replication of credentials would be replication of the attack surface itself.
// 封口语义 one entry per label, bounded by channel count; entries never rotate silently,
// operator ceremonies own rotation. 点火源 minted here at chain birth when absent —
// operator-present by construction since the chain only runs operator-invoked.
if (!Object.hasOwn(tokens, label) || !tokens[label]) {
  tokens[label] = crypto.randomBytes(24).toString('base64url');
  writeAtomic0600(tokenFile, JSON.stringify(tokens, null, 2));
  console.error(`remote-chain: generated bearer token for label '${label}' (stored 0600 in tokens.json — stable across restarts)`);
}
const token = tokens[label];

// dist-layout sibling resolution: this file compiles to dist/src/memory/remote-chain.js
// and the http server is its neighbor — use fileURLToPath so install paths with spaces
// or non-ASCII characters (e.g. C:\Program Files\...) decode cleanly instead of %20
const hereDir = path.dirname(fileURLToPath(import.meta.url));
const serverPath = path.join(hereDir, 'mcp-http-server.js');
if (!fs.existsSync(serverPath)) {
  fail(`build missing — run first: node node_modules/typescript/bin/tsc  (expected ${serverPath})`);
}

console.error(`remote-chain: home=${home} label=${label} port=${port}`);
// backend decided BEFORE the server spawns: the tunnel-front suffix must ride the
// server's flags at birth (random quick-tunnel hostnames cannot be exact-matched later)
const preBin = (argVal('tunnel') ?? process.env.MNS_TUNNEL) === 'ngrok' ? null : findBin('cloudflared');
// probe-caught (B5 ngrok ignition, 2026-12-24): the free tier's actual domain shape is
// <random-words>.ngrok-free.dev — the .app suffix in the old list never matches a real
// free-tier tunnel, so a working tunnel would have 403'd every request at the host gate.
// Empirical free-tier reality, recorded: exactly ONE static dev domain per account —
// a second machine cannot start a tunnel while the first holds it (ERR_NGROK_334), and
// custom subdomains are paid-only (ERR_NGROK_313). ngrok as backend therefore means
// "the operator dedicates their one free domain to mns, or pays".
const tunnelSuffixArgs: string[] = preBin ? ['--allowed-host-suffix', 'trycloudflare.com'] : ['--allowed-host-suffix', 'ngrok-free.dev', '--allowed-host-suffix', 'ngrok-free.app', '--allowed-host-suffix', 'ngrok.io'];
let activeTunnel: ChildProcess | null = null;
let shuttingDown = false;
const server = spawn(process.execPath, [serverPath, '--home', home, '--port', String(port), '--host', '127.0.0.1', '--token-file', tokenFile, ...tunnelSuffixArgs], {
  stdio: ['ignore', 'pipe', 'pipe'],
});
function shutdown(code: number): void {
  if (shuttingDown) return;
  shuttingDown = true;
  try { activeTunnel?.kill('SIGTERM'); } catch { /* already exited */ }
  try { server.kill('SIGTERM'); } catch { /* already exited */ }
  process.exit(code);
}
process.on('SIGINT', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));
server.stderr.on('data', (d) => process.stderr.write(`[mcp-http] ${d}`));
server.on('exit', (code) => {
  if (!shuttingDown) {
    console.error(`remote-chain: mns mcp-http exited (${code}) — chain down`);
  }
  shutdown(code ?? 1);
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
    writeAtomic0600(path.join(home, `capability-url-${label}.txt`), `${baseUrl}${capabilityPath}\n`);
  } catch { /* display fallback is the human banner — file failure never kills the chain */ }
    // birth certificate — capability-url-history ledger: 复制分类 drift evidence local
    // to this home, never replicates (operator-facing GUI state, not memory content).
    // 封口语义 one line per chain start — volume bounded by restart frequency, trivially
    // small forever; no rotation needed. 点火源 written synchronously at URL mint.
    // bite-G: URL drift silently invalidates every pasted host wiring — the history is
    // what lets the GUI say so loudly instead of letting users meet a 'dead' memory bank.
    try {
      // birth-cert: replication=never-local-drift-evidence; closure=append-only-bounded-by-restart-frequency; ignition=capability-url-mint
      fs.appendFileSync(path.join(home, `capability-url-history.jsonl`), JSON.stringify({ at: new Date().toISOString(), label, url: `${baseUrl}${capabilityPath}` }) + '\n', { mode: 0o600 });
    } catch { /* history is advisory — the current-url file remains the machine interface */ }
  console.log('');
  console.log('='.repeat(72));
  console.log('CAPABILITY URL — this is the credential itself, treat it like a password:');
  console.log('');
  console.log(`  ${baseUrl}${capabilityPath}`);
  console.log('');
  console.log('Host wiring (B13 — header-first: the Authorization header is the preferred');
  console.log('credential channel; URL-path tokens are the fallback for hosts without header support):');
  console.log('  Claude web/desktop: connectors → custom MCP server → paste base URL');
  console.log(`    ${baseUrl}/mcp`);
  console.log(`    auth: Bearer token  ${token}`);
  console.log('  CLI/Harness/dev hosts (codex/claude-code/antigravity/etc): streamableHTTP config');
  console.log(`    url ${baseUrl}/mcp  +  header  Authorization: Bearer ${token}`);
  console.log('  ChatGPT (Business+): custom MCP → URL + bearer auth fields if offered;');
  console.log('    if the UI exposes no auth field, fall back to the capability URL below');
  console.log('  Gemini web (no header support — capability URL fallback, full URL is the credential):');
  console.log(`    ${baseUrl}${capabilityPath}`);
  console.log('    gemini.google.com/customize/connectors → paste as MCP Server URL,');
  console.log('    leave OAuth fields empty, tick the risk checkbox manually');
  console.log('');
  if (!baseUrl.includes('127.0.0.1') && !baseUrl.includes('localhost')) {
    console.log('');
    console.log('TRUST TRANSFER — read before wiring: the tunnel terminates TLS at the');
    console.log('cloudflare edge — cloudflare can technically read what passes (your memory');
    console.log('content, egress-redacted but still memory, and the token in this URL path).');
    console.log('the https lock means encrypted-in-transit, never no-third-party. if that');
    console.log('price is wrong for you: harness-local direct connect rides no third party.');
  }
  console.log('Host discipline: the server self-teaches memory discipline over MCP — no manual skill install needed; skills/mns/SKILL.md manual install is optional belt-and-suspenders.');
  console.log('Verify: ask the host to memory_write a test fact, recall it from a second host.');
  console.log('='.repeat(72));
};

// 5. tunnel backends — pluggable by design (user ruling: user-selectable tunnels).
//    cloudflared quick tunnel is the zero-config default: single binary, NO ACCOUNT,
//    NO token — the zero-commandline doctrine survives end-to-end (attack round-7 bite-F:
//    ngrok's account+token requirement collapsed the doctrine for exactly the users the
//    electron console exists for. verified end-to-end: binary -> public https URL in ~10s).
//    honest tradeoffs, declared not hidden: quick-tunnel URLs are random per restart
//    (the GUI re-displays; connector re-paste is the price of zero-config), and
//    trycloudflare is cloudflare's free best-effort tier — fine for personal memory
//    access, not an SLA. ngrok stays for operators who already have accounts and want
//    fixed domains. self-hosted relay is the endgame option (design debt, recorded).
const tunnelChoice = argVal('tunnel') ?? process.env.MNS_TUNNEL ?? 'auto';

function findBin(name: string): string | null {
  // bundled-sidecar first (electron ships it next to the chain), then PATH
  const exe = process.platform === 'win32' ? `${name}.exe` : name;
  for (const cand of [
    path.join(hereDir, exe),
    path.join(hereDir, '..', '..', '..', 'bin', exe),      // packaged: mns-runtime/bin/
    path.join(hereDir, '..', '..', '..', 'vendor', exe),   // dev: repo vendor/ override
  ]) {
    if (fs.existsSync(cand)) return cand;
  }
  try {
    execFileSync(process.platform === 'win32' ? 'where' : 'which', [name], { stdio: 'pipe' });
    return name;
  } catch { return null; }
}

const cfBin = tunnelChoice === 'ngrok' ? null : findBin('cloudflared');
if (cfBin) {
  console.error('remote-chain: cloudflared found — opening zero-config quick tunnel (no account, no token; URL is random per restart — the connector URL re-pastes, that is the price of zero-config)');
  const tunnel = spawn(cfBin, ['tunnel', '--url', `http://127.0.0.1:${port}`, '--no-autoupdate'], { stdio: ['ignore', 'pipe', 'pipe'] });
  activeTunnel = tunnel;
  let urlPrinted = false;
  const onData = (d: Buffer) => {
    const m = /https:\/\/[a-zA-Z0-9-]+\.trycloudflare\.com/.exec(String(d));
    if (m && !urlPrinted) {
      urlPrinted = true;
      printInstructions(m[0]);
    }
    process.stderr.write(`[cloudflared] ${d}`);
  };
  tunnel.stderr.on('data', onData);
  tunnel.on('exit', (code) => {
    console.error(`remote-chain: cloudflared exited (${code}) — public URL dead, loopback service still up`);
  });
  setTimeout(() => {
    if (!urlPrinted) console.error('remote-chain: quick tunnel URL not yet visible after 15s — cloudflare edge may be slow; the loopback service is up regardless');
  }, 15000);
} else {
// ngrok path — operator-supplied account+token, fixed-domain advantage
let ngrokBin: string | null = null;
try {
  execFileSync(process.platform === 'win32' ? 'where' : 'which', ['ngrok'], { stdio: 'pipe' });
  ngrokBin = 'ngrok';
} catch { /* not on PATH */ }

if (ngrokBin) {
  console.error('remote-chain: ngrok found — opening tunnel…');
  const tunnel = spawn(ngrokBin, ['http', String(port), '--log', 'stdout', '--log-format', 'json'], { stdio: ['ignore', 'pipe', 'pipe'] });
  activeTunnel = tunnel;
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
  // hunt-s2 round-2: the fallback used to name ONLY ngrok — but cloudflared is the
  // zero-config primary (no account, no token). Telling a binary-less user to install
  // the account-required option first collapses the zero-commandline doctrine exactly
  // at the fallback path. Name both, primary first.
  console.error('remote-chain: no tunnel binary found — loopback-only mode. Zero-config path: install cloudflared (single binary, no account — https://github.com/cloudflare/cloudflared/releases). Fixed-domain path: install ngrok (account+token required). Or point your own tunnel/reverse-proxy at the loopback service.');
  printInstructions(`http://127.0.0.1:${port}`);
  console.error('NOTE: the loopback URL is for YOUR tunnel termination — never expose the token path in logs.');
}
}
