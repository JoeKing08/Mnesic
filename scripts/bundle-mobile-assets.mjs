#!/usr/bin/env node
/**
 * Copies compiled Mnesic JS runtime (`dist/src/`) into the Android, iOS, and
 * HarmonyOS mobile thin-shell asset directories so native packaging is a
 * single build command in Android Studio, Xcode, or DevEco Studio.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const distSrc = path.join(repoRoot, 'dist', 'src');

if (!fs.existsSync(distSrc)) {
  console.error('bundle-mobile-assets: dist/src not found — run `npm run build` first');
  process.exit(1);
}

const targets = [
  path.join(repoRoot, 'mobile', 'android', 'app', 'src', 'main', 'assets', 'nodejs-project', 'dist', 'src'),
  path.join(repoRoot, 'mobile', 'ios', 'MnesicMobile', 'nodejs-project', 'dist', 'src'),
  path.join(repoRoot, 'mobile', 'harmonyos', 'entry', 'src', 'main', 'resources', 'rawfile', 'nodejs-project', 'dist', 'src'),
];

for (const dest of targets) {
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.cpSync(distSrc, dest, { recursive: true });
  // Write minimal ESM package.json alongside dist so Node resolves .js as ESM
  const pkgPath = path.join(path.dirname(path.dirname(dest)), 'package.json');
  fs.writeFileSync(
    pkgPath,
    JSON.stringify({ name: 'mnesic-mobile-runtime', private: true, type: 'module', main: './main.mjs' }, null, 2) + '\n',
    'utf8',
  );
  console.log(`bundled -> ${path.relative(repoRoot, dest)}`);
}
