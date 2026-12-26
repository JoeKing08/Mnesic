#!/usr/bin/env node
/**
 * same-effect-path enumerator lint (wave-6 P2, signed v0.1+②b amendment).
 *
 * Seven-case family autopsy: the disease is never "forgot to verify" — it is
 * "the NUMBER of consumption paths of the same evidence artifact was never
 * enumerated". One armored path, N-1 naked ones. This lint is the sterilization:
 * for each registered evidence-artifact type, mechanically enumerate every read
 * site in production code and require each reading file to import the canonical
 * validation gate — plus rule ②b: raw-read syntax points (readFileSync+path
 *特征 / direct parse calls) of the artifact OUTSIDE the gate's own home file
 * are RED regardless of imports, killing the "import the gate for show, raw-read
 * beside it" posture.
 *
 * KNOWN BOUNDARY (honest declaration, signed): indirect dataflow through helper
 * indirection is invisible to grep-level analysis. We accept it, publicly, here —
 * boundary review is a governance act, not a compiler tax.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Evidence-artifact registry — the lint's own fact source (not code annotations;
 *  annotations drift). MANUAL clause in the signoff manifest: a NEW artifact type
 *  must register here at birth — the registry's own drift defense is signing
 *  discipline, one of the few clauses a lint cannot self-verify. Admit it. */
/**
 * MANUAL trigger clauses （小C wave-7 closure — these live HERE, not in relays):
 *  1. href-review-trigger: memory-gui.ts currently renders NO href/attribute-bound
 *     memory content — esc() single-source discipline covers text nodes only. The
 *     FIRST link-rendering demand in the GUI automatically triggers a security
 *     re-review of attribute-injection surfaces. Any commit adding href/src/attr
 *     interpolation of memory bytes without a signed review is a registry violation.
 *  2. interop-probe: real-host end-to-end interop evidence (P-B transport subset vs
 *     a real MCP host) is deferred to the live-testing phase — highest priority there.
 */
const REGISTRY = [
  {
    id: 'commit-intent-proof',
    artifact: 'commit intent proofs inside transactions/committed/*.finalized.json',
    gate: 'loadCommitIntentProof',
    gateHome: 'src/memory/trust.ts',
    rawReadPatterns: [/\.finalized\.json/, /parseCertFilePayload/],
    exempt: ['src/profile/local-offline/committed-cert.ts', 'src/profile/local-offline/txn-engine.ts', 'src/profile/local-offline/replication.ts', 'src/profile/local-offline/sync-package.ts', 'src/memory/activation.ts', 'src/profile/local-offline/trust-evidence.ts', 'src/profile/migration.ts', 'src/profile/online-consensus/profile.ts', 'src/profile/shared-log-cloud-object/profile.ts', 'src/profile/low-latency-directory/hot-path-session.ts', 'src/memory/bank.ts', 'src/memory/relocate.ts'],
    exemptReason: 'cert machinery homes + transport carriers (pipe hauls bytes, never consumes semantics — verified at ingest boundary)',
  },
  {
    id: 'rep-ack-artifact',
    artifact: 'witness ack artifacts in ctl/ack/*.json',
    gate: 'verifyAckWitness',
    gateHome: 'src/profile/local-offline/replication.ts',
    rawReadPatterns: [/ctl\/ack\//, /rep-ack-ledger/],
    exempt: ['src/profile/local-offline/orchestration.ts', 'src/memory/cluster-net.ts', 'src/memory/relay-server.ts'],
    exemptReason: 'orchestrator routes through drainCtlInbox whose verifyWitness IS verifyAckWitness — downstream of the gate by construction; cluster-net/relay-server are transport carriers (channel classification only, ack retirement gated via loadAckLedger)',
  },
  {
    id: 'delegation-certificate',
    artifact: 'delegation certs in delegate/*-cert.json (device + remote-mcp channel)',
    gate: 'loadDelegation',
    gateHome: 'src/memory/delegate-init.ts',
    rawReadPatterns: [/delegate\/.*-cert\.json/, /loadRemoteChannel/],
    exempt: ['src/memory/mcp-server.ts', 'src/memory/mcp-http.ts', 'src/memory/memory-sync.ts'],
    exemptReason: 'mcp servers consume certs exclusively through loadDelegation/loadRemoteChannel typed loaders (wave-7 P-B); mns sync remote-init is the birth ceremony — it WRITES certs, never reads them for trust decisions',
  },
  {
    id: 'trust-evidence-artifact',
    artifact: 'trust evidence mirror artifacts',
    gate: 'admitTrustEvidence',
    gateHome: 'src/profile/local-offline/trust-evidence.ts',
    rawReadPatterns: [/trust-evidence-mirror\//],
    exempt: ['src/profile/local-offline/replication.ts', 'src/memory/activation.ts'],
    exemptReason: 'pipe mirrors evidence into scan domain — transport-pure, admission verified downstream',
  },
];

/** exemption scar table (小C execution discipline a): every exemption publicly
 *  displays its reason verbatim in lint output — an exemption is not silence but a
 *  scar on public display. expires-if conditions: exemptions tied to a STATE (not a
 *  nature) carry their own expiry — a simulation profile graduating to production
 *  voids the exemption on the spot */
export const EXEMPTION_SCARS = [
  { file: 'src/memory/activation.ts', reason: 'verifier home — closure/fsck verification machinery; it verifies certs, never consumes trust', expires_if: null },
  { file: 'src/profile/local-offline/trust-evidence.ts', reason: 'verifier home — it IS the evidence-validation machinery', expires_if: null },
  { file: 'src/profile/migration.ts', reason: 'transport carrier — bytes never enter semantics, pipe同族', expires_if: null },
  { file: 'src/profile/online-consensus/profile.ts', reason: 'NON-PRODUCTION in-memory simulation (runtime-selection honest label)', expires_if: 'profile-graduates-to-production' },
  { file: 'src/profile/shared-log-cloud-object/profile.ts', reason: 'NON-PRODUCTION in-memory simulation (runtime-selection honest label)', expires_if: 'profile-graduates-to-production' },
  { file: 'src/profile/low-latency-directory/hot-path-session.ts', reason: 'verifier home — closure set enumeration machinery', expires_if: null },
  { file: 'src/profile/local-offline/committed-cert.ts', reason: 'cert machinery home', expires_if: null },
  { file: 'src/profile/local-offline/txn-engine.ts', reason: 'verifier home — scan-time signature verification lives here', expires_if: null },
  { file: 'src/profile/local-offline/replication.ts', reason: 'transport carrier — pipe hauls bytes, never consumes semantics', expires_if: null },
  { file: 'src/profile/local-offline/sync-package.ts', reason: 'transport carrier with its own scan-time verification (line 764)', expires_if: null },
  { file: 'src/memory/mcp-server.ts', reason: 'consumes delegation certs exclusively through loadDelegation typed loader', expires_if: null },
  { file: 'src/memory/mcp-http.ts', reason: 'wave-7 P-B — consumes exclusively through loadRemoteChannel typed loader', expires_if: null },
  { file: 'src/memory/memory-sync.ts', reason: 'remote-init is the cert birth ceremony — writes never consumes', expires_if: null },
  { file: 'src/memory/bank.ts', reason: 'wave-B relocation export — byte-preserving transport carrier: artifact bytes hauled verbatim for cross-space custody transfer, never consumed at the read site; ALL trust semantics verification lands in MemoryBank.relocationProofOverride (bank.ts) cryptographic walk — exemption without pointer is indulgence without parish', expires_if: null },
  { file: 'src/memory/relocate.ts', reason: 'wave-B relocation ceremony — same transport-carrier nature as bank.ts export path: bytes moved house, semantics never consumed at the read site; verification lands in MemoryBank.relocationProofOverride (bank.ts)', expires_if: null },
  { file: 'src/profile/local-offline/orchestration.ts', reason: 'downstream of gate by construction — verifyWitness IS verifyAckWitness', expires_if: null },
  { file: 'src/memory/cluster-net.ts', reason: 'transport ferry — classifies wire channel (\'ack\' | \'data\') by ctl/ack/ path prefix for relay quota routing; outbox retirement reads ack waterlines exclusively through loadAckLedger() (hash-chain verified, fail-closed on corruption)', expires_if: null },
  { file: 'src/memory/relay-server.ts', reason: 'transport relay — holds no keys and reads no ctl/ack/ artifacts; routes solely on explicit wire channel field (\'ack\' | \'data\') for separate mailbox quota', expires_if: null },
];

function walk(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name === '.git' || e.name === 'dist') continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith('.ts') && !e.name.endsWith('.test.ts')) out.push(p);
  }
  return out;
}

const files = walk(path.join(root, 'src'));
let violations = 0;
const report = [];

for (const entry of REGISTRY) {
  const readers = [];
  for (const f of files) {
    const rel = path.relative(root, f).split(path.sep).join('/');
    const text = fs.readFileSync(f, 'utf8');
    const hitsGate = text.includes(entry.gate);
    const rawHits = entry.rawReadPatterns.filter((pat) => pat.test(text));
    if (rawHits.length === 0 && !hitsGate) continue;
    readers.push({ rel, hitsGate, rawHits: rawHits.map((r) => r.source) });
  }
  for (const r of readers) {
    const isGateHome = r.rel === entry.gateHome;
    const isExempt = entry.exempt.includes(r.rel);
    // ②b: raw-read syntax points outside the gate home are RED unless exempt —
    // imports do not launder raw reads
    if (!isGateHome && !isExempt && r.rawHits.length > 0) {
      violations++;
      report.push(`RED [${entry.id}] ${r.rel}: raw artifact read syntax outside gate home (②b) — patterns: ${r.rawHits.join(', ')}`);
    } else if (!isGateHome && !isExempt && r.hitsGate === false && r.rawHits.length > 0) {
      violations++;
      report.push(`RED [${entry.id}] ${r.rel}: reads artifact without importing gate ${entry.gate}`);
    }
  }
  const count = readers.filter((r) => r.rawHits.length > 0 || r.hitsGate).length;
  report.push(`enumerated [${entry.id}]: ${count} consumption-relevant file(s), gate=${entry.gate}`);
}

console.log('same-effect-path enumeration report');
console.log('  exemption scars on public display:');
for (const scar of EXEMPTION_SCARS) {
  console.log(`    EXEMPT ${scar.file} — reason: ${scar.reason}${scar.expires_if ? ` [expires-if: ${scar.expires_if}]` : ''}`);
}
for (const line of report) console.log('  ' + line);
if (violations > 0) {
  console.log(`LINT FAILED: ${violations} unarmored consumption path(s) — the family needs no eighth case`);
  process.exit(1);
}
console.log('LINT PASSED — every enumerated consumption path is gated or publicly exempted');
