#!/usr/bin/env node
/**
 * memory-attest — standalone bin alias for `memory-sync attest`.
 * Single implementation, no second edge (same-effect-path doctrine):
 * this file only rewrites argv and delegates to memory-sync.
 */
process.argv.splice(2, 0, 'attest');
await import('./memory-sync.js');
