#!/usr/bin/env node
// vendor-sync lint — the copy-rot family defense for vendored upstream contracts.
// reads the sha256 pins in VENDORED.md, recomputes content shas, red on any drift.
// exit 1 red (drift or missing file), exit 0 green.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const vendored = path.join(here, '..', 'docs', 'specs', 'upstream-vendored');
const manifest = fs.readFileSync(path.join(vendored, 'VENDORED.md'), 'utf8');

const pins = new Map();
for (const m of manifest.matchAll(/`([^`]+\.md)`\s*→\s*`([0-9a-f]{64})`/g)) {
  pins.set(m[1], m[2]);
}
if (pins.size === 0) {
  console.error('vendor-sync-lint: FAIL — no pins parsed from VENDORED.md');
  process.exit(1);
}
let red = 0;
for (const [file, expected] of pins) {
  const p = path.join(vendored, file);
  if (!fs.existsSync(p)) {
    console.error(`vendor-sync-lint: FAIL — ${file} pinned but missing`);
    red++;
    continue;
  }
  // line endings are platform noise (git CRLF normalization), not content drift —
  // identity means LF-normalized content, the only cross-platform honest comparison
  const normalized = fs.readFileSync(p, 'utf8').replace(/\r\n/g, '\n');
  const actual = crypto.createHash('sha256').update(normalized, 'utf8').digest('hex');
  if (actual !== expected) {
    console.error(`vendor-sync-lint: FAIL — ${file} drifted from its pin (copy-rot family: a copy whose freshness is unverified rots silently) — re-vendor from upstream or fix the pin`);
    red++;
  }
}
if (red) {
  console.error(`vendor-sync-lint: ${red} FAIL`);
  process.exit(1);
}
console.log(`vendor-sync-lint: PASS — ${pins.size} vendored copies byte-exact at their pins`);
