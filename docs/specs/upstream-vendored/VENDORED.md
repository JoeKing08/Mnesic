# Vendored upstream contracts — READ-ONLY copies

These files are byte-exact copies of the upstream PCA contracts living at
`JoeKing08/Poly-Consistency-Architecture` under `docs/contracts/`. They exist so the
conformance lint can mechanically verify clause-number references **in this repo**
without a cross-repo read dependency — 护林是开发者侧机制，用户拿到的是文档.

## Laws

1. NEVER edit these copies — edit upstream, then re-vendor (copy + update pins below).
2. Any drift from upstream is mechanically red: the vendor-sync lint compares content shas.
3. Upstream commit these were vendored from: **fb9062c** (PCA repo, 2026-12-21).

## Content pins (sha256)

- `universal-distributed-kernel.md` → `ee1bd83f695ed925d71f5f9f306cf6df1f74ec11cb0d5251ed31c8932b1682f0`
- `heterogeneous-application-targets.md` → `236389678e21fac38dc6a95ffac631e27bec9e33138d07dd04b7d6b8b3527889`
