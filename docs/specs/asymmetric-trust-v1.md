# asymmetric-trust-v1 — read-only device trust specification

status: v1 implemented, probes RO-L1/L1b/L2/L3/L4 green. signed shape: cluster round-1 debt
discharged per WAN-closing era round-1 adjudication + counter-evidence amendment.

## what this is

a read-only device (phone, spare laptop) receives EVERYTHING the federation replicates to
it — memories readable, key dance served — and writes NOTHING. losing the device leaks the
ability to see, never the power to write. the trust surface shrinks; availability doesn't.

## v1 scope honesty

- enforcement is **pairwise**: the admission gate consults the local pin record's role.
  this is sound in v1 because replication trust is strictly pairwise — an unpaired device
  dies at the off-book gate before role is even consulted (probe-locked).
- **blocking debt**: if mesh/transitive trust is EVER introduced, role MUST migrate onto
  operator-signed trust transitions (which replicate domain-wide through trust-evidence-mirror)
  BEFORE the mesh ignites. the two are ONE issue and must never ship separately — shipping
  mesh first opens a window where role enforcement nominally exists but covers only direct
  paths. (xiaoc round-1 main bite; counter-evidence: the hole is future, not present)
- write-only producers (sensor-shaped) rejected for v1, debt.

## the ceremony

- `mns sync invite --role read-only` — inviter offers a role. `--role` on `pair` lets the
  joiner narrow further, never widen: restrictive-wins, escalation inside the ceremony is
  structurally impossible (RO-L1b).
- the invite carries the inviter's OWN role; both sides record THE PEER's role. enforcement
  consults the record about the peer — never one's own (the inversion bug is probe-guarded).
- role changes require re-pairing in v1.

## enforcement semantics

write-intent artifact kinds from a read-only peer are **intrusion evidence, not input**:
rejected at admission AND appended to `intrusion-evidence.jsonl` — louder than ordinary
rejection because ordinary rejection is hygiene and this is a break-in signal.

- write-intent: history_shard, journal_shard, finalization_cert, txn_manifest, blob,
  stream_segment, stream_forget, stream_provenance, key_wrap, trust_evidence, and anything
  unclassified
- exempt (legitimate read-only traffic): ctl_ack (witness receipts), rewrap_request
  (protocol noise — carries no semantic fact, never writes the stream), presence_stream
  (liveness)
- honesty boundary: read-only devices read EVERYTHING replicated to them; no
  role-based content clipping. the operator accepted that when choosing read-only over nothing.

## non-retroactivity (law does not reach backwards)

artifacts written while a device validly held full role remain valid after a downgrade.
downgrade propagation latency is NOT retroactive cause: what was legal when written stays
legal. retroactive purge would be rewriting history — in a federation that is the cardinal
sin. enforcement is forward-looking only (RO-L4).
