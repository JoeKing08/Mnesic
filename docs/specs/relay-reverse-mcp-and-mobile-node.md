# Relay Reverse MCP Tunnel & Mobile Equal-Citizen Node

## Overview

Mnesic serves two primary workloads:

1. **Memory bank**: short, bursty online sessions when a user chats with an AI and wants recall or capture.
2. **Multi-agent collaboration blackboard**: longer active sessions where multiple agents read and write shared state.

Mobile devices (Android, iOS, HarmonyOS) participate as full equal-citizen Mnesic nodes (holding a local encrypted bank, syncing peer-to-peer via `mns-relay`, and serving Remote MCP on demand) without requiring Termux, `cloudflared`, or a VPN slot. Desktop, NAS, or VPS remains recommended for multi-hour blackboard runs, while mobile supports both workloads honestly within OS lifecycle limits.

## `mns-relay` Reverse MCP Tunnel

`mns-relay` extends its self-hosted daemon with an optional HTTPS reverse-tunnel listener (`mcp_tunnel_port`), preserving the relay's zero-decryption dumb-pipe role:

- **Relay configuration**: `RelayConfig` adds optional `device_pubkeys?: Record<string, string>` (Ed25519 SPKI base64 public keys, registered during operator pairing alongside device tokens) and `tunnel_routes?: Record<string, string>` mapping high-entropy 128-bit+ random `tunnel_route_id` strings to `device_id`. Holding public keys and route mappings gives the relay zero decryption or cluster-signing power.
- **Outbound node registration & reconnection**: a Mnesic node opens a single outbound TLS WebSocket to `wss://<relay>/tunnel/connect`, authenticates with its per-device relay token and a signed challenge proving possession of its key, and sends a monotonically increasing `conn_epoch`. When a mobile device switches networks (4G/Wi-Fi) before the old socket times out, a newly authenticated connection with a higher `conn_epoch` atomically takes over the route and closes the stale socket; in-flight requests on the replaced socket return HTTP `503` (`node_reconnecting`).
- **High-entropy ingress routing**: external AI hosts send Streamable-HTTP JSON-RPC requests to `https://<relay>/mcp/<tunnel_route_id>` carrying the channel's `Bearer` token. Unknown `tunnel_route_id` paths return HTTP `404` immediately without waking the node or disclosing any metadata. Valid routes whose node is offline return HTTP `503` (`node_offline`) without exposing `last_seen_at` to unauthenticated scanners.
- **Multiplexing & DoS caps**: every tunneled request carries a `request_id` over the single WebSocket. The relay enforces per-node `max_inflight` (default 8), per-request timeout (default 30s), frame size cap aligned with `mcp-http`'s body cap, and IP-level rate limiting.
- **Single-path node verification**: the tunnel client invokes the same in-process Bearer authentication and `dispatchRpc` helper shared with `mcp-http.ts` rather than looping back over local TCP. This avoids loopback `Host`/`Origin` 403 conflicts, removes the need to bind a local port on mobile, and preserves a single enforcement path for per-label delegation, visibility, and egress rules.

## Node Lifecycle & Two-Phase Readiness

Mobile operating systems suspend background processes unpredictably. The tunnel client implements a two-phase lifecycle:

- **Heartbeat**: 20-second ping/pong keepalive; missed pongs mark the node offline within 45 seconds.
- **Pre-suspend flush**: on OS background/pause callbacks, the node flushes pending stream writes and replication outbox frames before yielding the socket.
- **Two-phase resume (`SYNCING` -> `READY`)**: after reconnecting, the tunnel enters `SYNCING` state (during which incoming MCP calls receive HTTP `503` `node_syncing` with `Retry-After: 2`). Once the node pulls and activates pending mailbox deltas from `mns-relay`, it sends `tunnel:ready` to transition to `READY`, preventing AI hosts from reading stale pre-sleep state or writing avoidable forks.

## Mobile Thin-Shell Packaging & Runtime Verification

Because Mnesic Core and `src/memory` have zero runtime npm dependencies, the TypeScript/JS bundle targets a lightweight mobile shell without Termux:

- **Pre-implementation runtime PoC (Android)**: `state-store.ts` and `ingest.ts` use Node 22+ built-in `node:sqlite` (`DatabaseSync`), whereas prebuilt `nodejs-mobile` distributions often ship Node 18/20. Before Android shell development begins, a minimal PoC verifies `node:sqlite` and `node:crypto` (Ed25519, X25519, AES-256-GCM) on the target `nodejs-mobile` build; if `node:sqlite` is absent, a thin SQLite adapter (native bridge or WASM fallback) is wired behind the storage interface first.
- **Android (first target)**: thin UI shell embedding `nodejs-mobile` behind an explicit user-toggled Foreground Service with persistent notification ("Mnesic Node Online — Tap to Stop"), providing local encrypted bank storage, sync, local GUI, and one-tap Reverse MCP Tunnel control.
- **iOS**: thin shell with embedded runtime for local encrypted bank, foreground sync, and foreground on-demand Reverse MCP Tunnel (leaving the OS VPN Network Extension slot untouched so user proxy/VPN tools remain unobstructed).
- **HarmonyOS**: starts with local encrypted sync and offline search/management, adding the in-process Reverse MCP Tunnel as native Node/JS runtime bindings mature.
