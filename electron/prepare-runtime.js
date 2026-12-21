/* packaging prepare: copy the compiled mns runtime + chain script + node.exe into
   mns-runtime/ so electron-builder can bundle them. zero-prerequisite doctrine:
   the msi must be self-sufficient on a bare windows machine. */
const fs = require('node:fs');
const path = require('node:path');

const out = path.join(__dirname, 'mns-runtime');
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });

// compiled mns — the whole dist tree (cross-imports span core/profile/memory)
fs.cpSync(path.join(__dirname, '..', 'dist'), path.join(out, 'dist'), { recursive: true });

// the chain orchestrator + its script-dir siblings it may reference
fs.mkdirSync(path.join(out, 'scripts'), { recursive: true });
fs.copyFileSync(path.join(__dirname, '..', 'scripts', 'start-remote-chain.mjs'), path.join(out, 'scripts', 'start-remote-chain.mjs'));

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
