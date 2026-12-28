# On-Demand Playbooks

## Overview

Long procedural documents (environment runbooks, tool guides, project conventions) are poorly served by general memory recall, which truncates entries to 500 characters and competes for conversational recall budget. On-demand Playbooks separate procedural knowledge from conversational facts while preserving Mnesic's encryption, trust tiering, and zero-lock-in portability.

The single built-in meta-skill (`skills/mns/SKILL.md`) remains the only always-served MCP skill. User playbooks are exposed as a lightweight catalog and fetched in full only when matched to a task.

## Data Model

Playbooks reuse the existing `MemoryBank` encrypted record storage with `category = "playbook"`, avoiding a parallel storage engine or new Core record types.

- **Encrypted envelope fields**: `slug`, `when_to_use`, and the full Markdown `body` are serialized inside the encrypted memory payload (rather than plaintext `MemWritePayload` metadata) so business semantics stay opaque outside the decrypted view:
  - `slug`: lowercase hyphenated identifier (e.g., `desktop-commander-cua-driver`), validated by `/^[a-z0-9][a-z0-9-]{0,63}$/`.
  - `when_to_use`: 1–2 sentence trigger description (max 240 chars) displayed in the catalog.
  - `body`: full Markdown document, capped at 64 KiB UTF-8 bytes per playbook to bound sync mailbox quotas.
- **Recall isolation**: `memory_recall` and `memory_inject` exclude `category === "playbook"` from inline 500-char snippets and instead append matching catalog hints (`slug` + `when_to_use`) when a query hits a playbook's keywords or entities.
- **Offline multi-writer `slug` collisions**: because `mem:write` is monotonic with no global lock, two offline devices may create distinct `memory_id` records sharing the same `slug`. When `playbook_read({ slug })` finds multiple active records for one `slug`, it returns the candidate list (`memory_id`, `space`, `trust_tier`, `updated_at`) instead of silently picking one, allowing selection by `memory_id` or explicit reconciliation.

## MCP Tool Surface & Security Controls

Three focused tools are added to `mcp-server.ts`. All three enforce `readVisibleSpaces()`, `egressFilterEntries()`, and `mutationAllowedByChannel()` uniformly:

- **`playbook_list`**: returns `{ slug, memory_id, space, when_to_use, tags, trust_tier, updated_at }` for active playbooks across visible spaces. Applies `egressFilterEntries()` identically to `playbook_read` (excluding `secret` / `no-egress`, and hiding `owner_self` / `human_authority` playbooks on `strict` channels so `when_to_use` metadata stays gated). On `standard` channels, `when_to_use` passes through `egressRedactText`.
- **`playbook_read`**: accepts `{ slug }` or `{ memory_id }`, returns the complete untruncated body wrapped in the same DATA fence and triple-quote escaping (`sanitizeForScaffolding`) used by `formatInjectionBlock`, prefixed with explicit `trust_tier` and `source` provenance headers. Entries at `remote_delegated` or `unverified_import` carry a clear provenance notice indicating they were not owner-signed. On `standard` edge channels, body text passes `egressRedactText`.
- **`playbook_write`**: creates or updates a playbook by `slug` (requires a valid session `beacon`, write `targets` on multi-bank servers, 64 KiB size check, `SlidingWindowRedactor.scanForSecrets()` check, and the same importance ceiling as `memory_write`). Updates to `owner_self` / `human_authority` playbooks from remote channels are refused via `mutationAllowedByChannel`.

## Distillation, Export & Lint Alignment

- **Distiller routing**: when `distiller.ts` detects multi-step operational procedures, troubleshooting runbooks, or durable configuration guides exceeding ~400 chars, it may emit `category: "playbook"` with a proposed `slug` and `when_to_use`, or suggest updating an existing playbook rather than splitting steps across many `fact` entries.
- **Zero-lock-in export**: CLI `mns sync export-playbooks --home <dir> --out <dir> [--space <id>]` validates every `slug` with `assertSafeIdentifier` + `path.resolve` containment, escapes YAML frontmatter values (`name`, `description`, stripping/escaping newlines and `---` delimiters), and writes `<out>/<slug>/SKILL.md` for direct use in any skill-compatible host.
- **Tool-surface lint**: `scripts/relocate-surface-lint.mjs` expands its tool-name scan from `memory_[a-z_]+` to all registered MCP tool names so identity-continuity verbs remain blocked across `playbook_*` tools as well.
