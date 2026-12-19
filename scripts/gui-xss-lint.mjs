/**
 * wave-7 P-C signed red line: GUI rendering never uses innerHTML/eval/document.write.
 * Zero client JS makes this nearly vacuous — that is exactly the point: the lint is
 * cheap insurance that the constructive posture survives future edits.
 */
import fs from 'node:fs';
const src = fs.readFileSync('src/memory/memory-gui.ts', 'utf8');
const banned = [/innerHTML/, /\beval\s*\(/, /document\.write/];
const hits = banned.filter((p) => p.test(src));
if (hits.length > 0) {
  console.error(`GUI-XSS-LINT RED: banned sink(s) in memory-gui.ts: ${hits.map((h) => h.source).join(', ')}`);
  process.exit(1);
}
console.log('GUI-XSS-LINT PASSED — no HTML injection sinks in server-rendered GUI');
