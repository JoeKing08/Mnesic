/* packaging prepare: copy the compiled mns runtime + chain script + node.exe into
   mns-runtime/ so electron-builder can bundle them. zero-prerequisite doctrine:
   the msi must be self-sufficient on a bare windows machine. */
const fs = require('node:fs');
const path = require('node:path');

const out = path.join(__dirname, 'mns-runtime');
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });

// compiled mns — the whole dist tree (cross-imports span core/profile/memory)
const rootDist = path.join(__dirname, '..', 'dist');
if (!fs.existsSync(path.join(rootDist, 'src', 'memory', 'memory-sync.js'))) {
  throw new Error('Root dist/src/memory/memory-sync.js missing — run `npm run build` in the repository root before packaging Electron.');
}
fs.cpSync(rootDist, path.join(out, 'dist'), { recursive: true });

// skill discipline single-source — skill-service.js resolves ../../../skills/mns/SKILL.md relative to dist/src/memory/
fs.cpSync(path.join(__dirname, '..', 'skills'), path.join(out, 'skills'), { recursive: true });

// the chain orchestrator + its script-dir siblings it may reference

// cloudflared — the zero-config tunnel backend (attack round-7 bite-F fix: ngrok's
// account+token collapsed the zero-commandline doctrine for exactly the users this
// console exists for). pinned version + sha256: auto-downloading unpinned binaries is
// a supply-chain hole, so the pin IS the security boundary. bump both together, never
// one alone.
const CLOUDFLARED_VERSION = '2026.12.2';
const CLOUDFLARED_SHA256 = '6957105acaf646bd45a85f651057bde93738a7124dc41d6324f8abfe530a7264';
const cfOut = path.join(out, 'bin');
fs.mkdirSync(cfOut, { recursive: true });
const cfTarget = path.join(cfOut, 'cloudflared.exe');
const localCf = path.join(__dirname, '..', 'vendor', 'cloudflared.exe');
if (fs.existsSync(localCf)) {
  fs.copyFileSync(localCf, cfTarget);
} else {
  const { execFileSync } = require('node:child_process');
  execFileSync('powershell', ['-NoProfile', '-Command',
    `Invoke-WebRequest -Uri "https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED_VERSION}/cloudflared-windows-amd64.exe" -OutFile "${cfTarget}"`], { stdio: 'inherit' });
}
const actualSha = require('node:crypto').createHash('sha256').update(fs.readFileSync(cfTarget)).digest('hex');
if (actualSha !== CLOUDFLARED_SHA256) {
  fs.rmSync(cfTarget, { force: true });
  throw new Error(`cloudflared sha256 mismatch — REFUSING to bundle a supply-chain-suspect binary (got ${actualSha})`);
}
console.log('cloudflared pinned binary verified + staged');

// node runtime — end users have no node install
fs.mkdirSync(path.join(out, 'node-runtime'), { recursive: true });
fs.copyFileSync(process.execPath, path.join(out, 'node-runtime', 'node.exe'));

const size = (dir) => {
  let total = 0;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    total += e.isDirectory() ? size(p) : fs.statSync(p).size;
  }
  return total;
};
console.log('mns-runtime staged:', Math.round(size(out) / 1024 / 1024), 'MB');
