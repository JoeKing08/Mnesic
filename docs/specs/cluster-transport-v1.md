# cluster-transport-v1 — cluster transport tiers and operator networking guide

status: v1. supersedes the cloud-folder experiment (CUT by operator decision 2026-12-22 —
the sync-folder pipe was physically correct but operationally wrong: minute-scale latency,
third-party dependency, and resurrection semantics nobody should have to think about).

## the doctrine that survives every transport

the pipe's promise is byte replication. the orchestrator never knows the network exists —
every transport is made to look like a shared filesystem. artifact-level signatures are the
only authentication; every channel is assumed adversary-controlled. endpoints are cache,
never trust input.

## the tier ladder (operator-facing)

**tier 0 — same LAN (zero setup).** both devices on the same network: pair and done.
UDP broadcast discovery keeps endpoints fresh automatically.

**tier 1 — mesh VPN (DEFAULT for cross-internet).** install Tailscale or ZeroTier on both
devices, join the same virtual network — the internet now looks like a LAN and everything
in tier 0 works unchanged. this is the recommended path: free for personal use, minutes of
one-time setup, NAT-immune, encrypted transport as a bonus layer.
honest caveats:
- Tailscale does NOT carry UDP broadcast — auto-discovery is dead there, but pairing now
  exchanges endpoint candidates inside the ceremony, so devices paired AFTER joining the
  mesh already know where to find each other. ZeroTier does carry multicast.
- the mesh vendor sees connection metadata (not content — everything is ciphertext anyway).
- trust transfer declaration: installing a mesh VPN means trusting the vendor's client and
  coordination service with your network path — a supply-chain and account dependency outside
  this system's cryptographic perimeter. the system's own guarantees are unaffected (artifact
  signatures authenticate regardless of channel), but the operator should know the perimeter
  they just extended.

**tier 2 — own VPS relay (implemented 2026-12-24, self-hosted-relay-v1 signed v0.3).**
the operator runs `mns-relay` on their own cheap VPS — a dumb mailbox daemon both devices
dial OUT to (NAT-immune, zero third-party coordination in the trust graph). operator setup:
① provision the VPS, place a TLS cert+key (letsencrypt or self-signed with ca-pinning —
TLS is hygiene never a trust root) ② write relay-config.json: per-device tokens (isolation
accounting units, never trust roots), quotas (default 64MB data + 1MB ack-channel per
device), TTL (default 7d) ③ run `mns-relay <homeDir>` as a service ④ on each device write
relay-client.json {host, port, token, tls_ca or tls_insecure for dev}. the ferry then
carries relay as a fallthrough candidate in the B16 failover ordering — direct endpoints
first, relay when direct fails. load-bearing doctrine: RELAY IS CACHE NEVER DURABILITY —
outbox bytes retire only on receiver ingest evidence (ack waterline), never on PUT success;
a vandalized/lost relay costs delay, never data.

**CUT — cloud sync folder.** physically correct, operationally wrong. removed.
surviving part (and why): the activation grace window (`recordInvalid` time oracle) is NOT
a cloud-pipe component — it is transport-agnostic corrosion protection covering interrupted
manual copies and crashed writes too. it survives the execution on its own merits, with its
probe (activation-grace.test.ts). everything else — ferry, spec, WAN-L1..L4 — is gone.

## endpoint-in-pairing (v1)

the invite and pair-response carry `endpoint_candidates` (the device's interface IPs at
ceremony time) plus the TCP port. pairing alone seeds reachability on any shared network —
manual IP entry is the exception, not the ritual. candidates are cache: UDP discovery
(where available) and operator override (`updatePeerEndpoint`) correct them later.
multi-candidate failover ordering **implemented 2026-12-24** (B16): the ferry tries preferred-then-candidates in order, first success at a non-preferred promotes it (persisted+loud via updatePeerEndpoint); all-dead retains files loudly for the next cycle. probes EP-L1/L2 (test/endpoint-failover.test.ts).

## operator quick reference

same network at home? pair, done.
laptop leaves the house? install Tailscale/ZeroTier on both, THEN pair (or re-seed the
endpoint once: the mesh IP of the peer).
nothing works? `mns sync cluster-status` shows the pinned endpoint; the outbox depth is
the honest signal of a dead pipe.
