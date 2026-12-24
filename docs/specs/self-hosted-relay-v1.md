# self-hosted-relay-v1 — tier-2 rendezvous/relay design (B15+B16-rendezvous merged arc)

status: v0.1 DRAFT — awaiting adversarial rounds. merges ledger rows #9 (self-hosted relay)
and the VPS-rendezvous body of #26: the relay software IS the tier-2 rendezvous — one
piece of software, one arc.

## the problem shape

tier 0 (LAN) dies when devices leave the house. tier 1 (mesh VPN) works but injects a
third-party coordination server into the trust graph — Tailscale's control plane knows
your device inventory, and the mesh vendor is a permanent quiet dependency. tier 2 is
the endgame: the operator's own cheap VPS (or any host they control) becomes the
rendezvous both devices dial OUT to — no NAT piercing, no third-party coordination,
no vendor in the trust graph at all.

## design constraints (inherited doctrine, non-negotiable)

1. the pipe's promise is byte replication. the orchestrator never knows the network
   exists — the relay must be made to look like the same shared-filesystem shape every
   other transport wears.
2. artifact-level signatures are the only authentication. the relay is assumed
   adversary-controlled EVEN THOUGH the operator owns it — because the correct response
   to "I own it" is never trust-relaxation, it is blast-radius accounting: a compromised
   or subpoenaed relay must be able to drop/delay/duplicate and nothing more. never
   forge (signatures), never read sealed content (born-sealed artifacts), and drops are
   loud (ack/repair machinery already exists).
3. endpoints are cache, never trust input — the relay address is operator config, and
   peers learned THROUGH the relay are still verified at the artifact layer.
4. no trust transfer: adopting the relay must REMOVE a vendor from the graph, never add
   one. the operator's VPS provider sees ciphertext-shaped traffic volumes and timing —
   the honest metadata leak, documented, never hidden (B14 e2e is the shrink-wrapped
   answer for the content half; metadata leakage is physically irreducible for any
   store-and-forward design and must be confessed in the operator-facing docs).

## v0.1 mechanism shape

### relay server — one dumb mailbox daemon

a single small node process (`mns-relay`, ~few hundred lines) the operator runs on
their VPS:

- listens on one TCP port, TLS optional-but-recommended (the operator's own cert —
  transport encryption here is hygiene, never a trust root: artifacts self-authenticate)
- protocol: line-shaped mailbox operations over the same framed-TCP discipline as
  cluster-net (length-prefixed headers, byte budgets, overshoot destruction — the
  hardening family ports wholesale):
  - `PUT <target-device> <filename> <size>` + payload bytes — drop into the target's mailbox
  - `LIST <device>` — enumerate waiting mail (device lists only its OWN box)
  - `GET <device> <filename>` — fetch one mail piece
  - `ACK <device> <filename>` — delete after successful ingest (at-least-once delivery:
    deletion only after the artifact has landed AND verified — duplicates are normal
    and deduped downstream exactly like cluster-net retransmission)
- anti-abuse: one operator-chosen pre-shared token gates ALL operations (the token is
  not a trust root — it exists so internet randos cannot fill the disk; even a leaked
  token buys an attacker only vandalism, never forgery, never readability)
- quotas per device-mailbox + TTL on unconsumed mail, both loud on enforcement
  (a full mailbox must never silently drop: the PUT is refused loudly so the sender's
  outbox retention keeps the bytes alive — retransmission-is-the-safe-direction rides
  the relay too)
- the relay holds NO cluster secrets: no pairing secrets, no signing keys. it is
  furniture, not a member. compromise of the relay host compromises availability of
  the rendezvous and nothing else.

### device side — relay transport adapter in the ferry

the ferry gains a second push channel beside direct TCP:

- per-peer routing verdict: try direct endpoints first (B16 ordering), relay mailbox
  as the fallthrough candidate — the relay is just one more candidate in the failover
  ordering, but one that works through NAT because both sides dial OUT
- upload shape: outbox file → PUT to peer's mailbox; the ferry treats a successful PUT
  exactly like a successful direct push (outbox file consumed — durability has moved
  to the relay's disk, and at-least-once is preserved because the relay only deletes
  on the receiver's post-ingest ACK)
- download shape: a poller LISTs/GETs this device's own mailbox on the ferry cycle;
  landed files go to the SAME federation-ingress directory the direct transport uses —
  the orchestrator literally cannot tell which transport carried the bytes (the
  shared-filesystem disguise holds)
- rendezvous bonus: because both devices dial the same relay, the relay is ALSO the
  endpoint-learning channel — a device that freshly roams publishes its reachability
  hint as an artifact through the relay (signed like everything else); endpoints stay
  cache, the hint is verified at the artifact layer or ignored

### failure shape accounting (the honest table)

| failure | consequence | detection |
|---|---|---|
| relay host dies | ferry falls back to direct candidates; outbox retention keeps bytes | loud — ferry logs already |
| relay compromised (vandal) | drops/delays/duplicates mail | ack-gap repair machinery, already exists |
| relay compromised (forgery attempt) | forged artifacts fail signature verification | constructive — signatures |
| VPS provider traffic analysis | metadata: volumes, timing, device reachability patterns | irreducible — confessed in docs, never hidden |
| operator token leaked | vandalism only — never forgery, never readability | token rotation is operator ceremony |

## open questions for adversarial rounds

1. should the relay be mailbox-pull (this draft) or streaming-push (relay holds open
   connections and forwards live)? pull is dumber and more robust; push is lower
   latency but reintroduces connection-state machinery. starting position: pull,
   with the poll interval as the latency dial.
2. multi-relay redundancy: outbox PUT to N relays in parallel? starting position:
   v1 single relay, redundancy is debt — duplication machinery already tolerates it
   when it arrives.
3. the endpoint-hint artifact shape needs a concrete schema — or should v1 leave
   endpoint-learning to the pairing ceremony + discovery as today, relay carrying
   data-plane only? starting position: data-plane only in v1; rendezvous-of-endpoints
   is a v2 conversation once the data plane is probe-locked.
4. quota/TTL numbers are operator knobs — what are honest defaults? starting position:
   64MB per mailbox, 7-day TTL, both loud.

## probe plan (shape, pre-attack)

- RL-L1 positive control: artifact round-trips through relay into federation-ingress
  byte-intact; orchestrator ingest indistinguishable from direct transport
- RL-L2 relay-down honesty: ferry retains outbox, loud, recovers on relay return
  without operator intervention
- RL-L3 forgery wall: relay-side artifact tampering fails signature verification at
  ingest (relay compromise blast radius probe)
- RL-L4 mailbox quota enforcement loud: PUT refused, sender outbox retention intact
- RL-L5 duplicate delivery deduped (at-least-once honesty)
- RL-L6 failover integration: direct-dead + relay-alive routes through the relay via
  the B16 candidate ordering, and recovery re-promotes direct when it heals
