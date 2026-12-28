# Bidirectional Stream-Memory Provenance

## Overview

Mnesic already records distillation batches in `stream-provenance.jsonl` (mapping `beacon`, `bucket`, `memory_ids`, `updated_ids`, and `source_entry_ids`). This spec extends that ledger into a bidirectional provenance index so both users and AI models can trace:

1. **Forward (stream -> artifacts)**: given a stream `beacon` or `entry_id`, which memories and playbooks were born or updated from it.
2. **Reverse (artifact -> stream)**: given a `memory_id` (or playbook `slug`), which stream entries created it (`born_from`) and which later sessions revised or merged into it (`updated_from[]`).

## Provenance Ledger Schema & Closure

`stream-provenance.jsonl` remains append-only, home-scoped, and written with `0o600` permissions. Every write site carries a machine-verifiable `birth-cert` declaration (`replication`, `closure`, `ignition`) satisfying `check:birth-cert`. Each line records one emission event:

```json
{
  "at": "2026-12-28T08:00:00.000Z",
  "origin": "distill | direct_write | direct_update | projection",
  "beacon": "mns-sid-...",
  "space": "bank",
  "born_ids": ["mem-..."],
  "updated_ids": ["mem-..."],
  "source_entry_ids": ["se-..."]
}
```

- **Unified capture & write ordering**: `memory_write`, `memory_update`, and `playbook_write` append a provenance record linking the caller's session `beacon` (and latest stream `entry_id` when available) to the resulting `memory_id`. Because `MemoryBank` commits and provenance appends span separate files, the write path always commits to `MemoryBank` first and appends provenance best-effort afterward so provenance I/O issues never block memory writes.
- **Cardinality**: a memory has a single `born_from` provenance link (its birth beacon and source entry IDs) and an ordered list of `updated_from[]` links for subsequent refinements, conflict resolutions, or projections.
- **Compaction closure**: when `stream-provenance.jsonl` exceeds a line threshold (default 2,000 lines), an atomic unique-tempfile compaction folds duplicate edges, preserves all active `born_from` / `updated_from[]` mappings and tombstoned references, and renames into place with `0o600` permissions and `finally` cleanup.

## Query Index & Visibility Boundary

A pure read-only helper `src/memory/provenance-index.ts` folds `stream-provenance.jsonl` in memory (cached by file `mtimeMs + size`, matching `beacons.ts`), parsing each line inside `try/catch` so concurrent appends or a truncated tail line from another process are skipped cleanly:

- **`lookupByStream(homeDir, visibleSpaces, { beacon?, entry_id? })`**: returns `{ born: ProvenanceLink[], updated: ProvenanceLink[] }` restricted strictly to `visibleSpaces`.
- **`lookupByMemory(homeDir, visibleSpaces, memoryId)`**: returns `{ born_from: ProvenanceRef | null, updated_from: ProvenanceRef[] }` restricted strictly to `visibleSpaces`, tagging each referenced `entry_id` with its live stream status (`available`, `shredded`, or `not_local`). Records belonging to spaces outside `visibleSpaces` are omitted identically to absent IDs so hidden bank names, beacons, and entry IDs remain undisclosed.
- **MCP & GUI integration**:
  - `memory_provenance` (read-only MCP tool): accepts `{ memory_id }` or `{ beacon }` / `{ entry_id }`; passes `readVisibleSpaces()` on edge channels and returns only metadata/IDs on `strict` egress (verbatim stream excerpts remain owner-channel or CLI/GUI only).
  - GUI memory detail drawer displays clickable `born_from` / `updated_from` badges, and the stream viewer displays derived memories and playbooks under each turn.

## Erasure & Replication Boundaries

- **Crypto-shredding compatibility**: when a stream entry expires under TTL or is explicitly shredded, its `entry_id` remains in the provenance index as a tombstoned reference (`status: "shredded"`) with zero recovered plaintext. When a memory is forgotten via `memory_forget`, forward queries mark it as `forgotten` without resurrecting content.
- **Optional cross-device sync**: `stream-provenance.jsonl` stays home-local by default. If cross-device provenance sync is enabled, it replicates only opaque ID tuples `(space, memory_id, beacon, entry_id, origin, at)` deduplicated by `(memory_id, beacon, entry_id, origin)`, scheduled at lower QoS priority than evidence and memory records, and carrying zero local filesystem paths (preserving `check:location-nonreplication`).
