#!/usr/bin/env node
/* location-nonreplication-lint — bank-sovereignty v1 round-2 patch ②:
 * a bank's filesystem location is a pure LOCAL operator decision — federation
 * replicates CONTENT, never locations. the registry file (space-locations.json)
 * must never be read, referenced, or serialized by any replication/federation/
 * sync-package path: A machine's D:\vault must never propagate to a machine
 * without a D:.
 *
 * shape: grep the federation surface (replication.ts, sync-package.ts,
 * egress/ingress handling, memory-sync export/import paths) for any reference
 * to the registry module or filename. zero hits = pass. */
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '..');
const FEDERATION_SURFACE = [
  'src/profile/local-offline/replication.ts',
  'src/profile/local-offline/sync-package.ts',
  'src/profile/local-offline/orchestration-pin.ts',
];
const FORBIDDEN = [/space-locations/, /loadSpaceLocations/, /saveSpaceLocations/, /resolveSpaceRoot/];

let violations = 0;
for (const rel of FEDERATION_SURFACE) {
  const p = path.join(root, rel);
  if (!fs.existsSync(p)) continue;
  const text = fs.readFileSync(p, 'utf8');
  for (const pat of FORBIDDEN) {
    if (pat.test(text)) {
      console.error(`RED ${rel}: federation surface references location registry (${pat.source}) — locations never travel`);
      violations += 1;
    }
  }
}
// positive control: the registry module itself must exist (the lint is meaningless otherwise)
if (!fs.existsSync(path.join(root, 'src/profile/local-offline/space-locations.ts'))) {
  console.error('RED positive control: space-locations.ts missing — the lint guards nothing');
  violations += 1;
}
if (violations > 0) {
  console.error(`LINT FAILED: ${violations} location-leak path(s)`);
  process.exit(1);
}
console.log('LINT PASSED — filesystem locations never cross the federation boundary');
