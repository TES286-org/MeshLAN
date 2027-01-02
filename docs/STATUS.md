# Status

This document records what the MeshLAN implementation supports. It is
for a reader deciding whether MeshLAN fits a use case. It describes the
code in this repository, not plans; `docs/ROADMAP.md` carries the
plans.

## Implemented

- The full protocol in `docs/PROTOCOL.md`: handshake, data packets,
  roaming, neighbour replacement, and session lifecycle.
- Frame compression: EtherType plus payload on the wire, full Ethernet
  header reconstruction on arrival. IPv4, IPv6, and ARP payloads drop
  Ethernet padding and any trailing FCS on the way out and return
  zero-padded to the 60-byte minimum frame on arrival; GSO
  super-frames and protocols whose length they do not state travel
  whole.
- Hybrid X25519 plus ML-KEM-768 key agreement, AES-256-GCM traffic,
  HKDF-SHA-256 key derivation, Ed25519 transcripts.
- Implicit nonce counters with a forward and backward window. The
  receive window keeps a bitmap of the counters each tag has
  accepted: the candidate walk skips them, so a reordered packet pays
  attempts only for the counters the session has not delivered, and
  a re-delivered duplicate fails every candidate and is dropped —
  the window never tests a used nonce twice. The burst path carries
  its counter in the burst id, so a reassembled burst opens in one
  attempt however far behind the interleaved traffic of its session
  it completes; the walk and its window serve the plain packets.
- Proxy ARP and proxy NDP answered from the handshake-declared
  neighbour cache; permanent kernel neighbour entries.
- Broadcast and multicast frames other than neighbour discovery, in a
  group form that carries the destination MAC inside the encrypted
  packet: one packet per peer with a session, rate-limited discovery
  toward the rest, and split-horizon drops for frames the local
  kernel reflects back.
- Asymmetric peer visibility: a node handshakes with, exchanges frames
  with, and learns neighbour facts from only the peers its own
  configuration lists, and never relays a frame between peers. A hub
  reaches two spokes and each spoke reaches only the hub, without
  learning the other spoke; the protocol tests and the kernel TAP test
  cover that shape.
- Offload metadata in the data packets: a frame whose virtio net
  header is nonzero travels in a marked form that carries the
  header, so checksum and GSO metadata reach the receiving kernel.
- Giant frames: a data packet larger than the underlay path budget
  travels as a segmented burst through the UDP-GSO path — a header
  per segment that a session key authenticates, and parity that
  recovers a contiguous lost block under the network's profile: the
  adaptive mapping by default — one XOR parity for a short burst, two
  EVENODD parities for a medium one, and four EVENODD parities over
  two interleaved groups for a long one — no parity at all for a
  clean path, or the four-parity striped form at every burst size for
  a lossy one, each group encoded in one pass over its data chunks
  that folds every block into both parities and the adjuster at eight
  bytes per step. The receiver takes the schemes every profile may
  pick, so peers of different profiles exchange bursts. The
  receiver
  reassembles from whatever runs of segments arrive, merged by the
  receive offload — including adjacent bursts in one datagram or
  segments in arrival order — or one datagram each, so the delivery
  no longer depends on the merge. Each peer keeps a bounded ring of
  decode windows — sixteen unfinished bursts within a two-megabyte
  budget at the default, released after twenty milliseconds of
  silence that each arriving segment renews — so a straggler of an
  older burst completes its own window instead of dying at a newer
  burst's boundary, and a whole burst the reordering delayed behind
  its successors reopens a window of its own; the duplicate of a
  reassembled burst stays ignored. The bounds grow under the peer's
  own pressure — an eviction doubles the window count or the byte
  budget that fired, a grace expiry doubles the grace, each up to a
  hard limit — and outlive the session replacements, with the lane
  of a replaced session sharing them. A GSO
  super-frame splits into budget-sized sub-frames on a node without
  the giant path. With the interface offloads on, a TSO super-frame
  takes the giant path whenever the probe records the merge, even
  with the derived MTU. A jumbo frame without GSO metadata on a path
  without the merge is dropped, never fragmented.
- Lazy session establishment with rate-limited discovery triggers.
- The per-datagram peer dispatch from an endpoint map whose entries
  the roaming paths keep current, with the walk as the fallback.
- Batched engine events: the datagrams of one receive burst and the
  frames of one interface drain arrive as one event each, the frames
  one engine turn writes leave as one batch, the outgoing datagram
  group survives across events, and the underlay send retries a group
  the output queue refuses before it drops it. On Linux the send
  groups reuse their scatter-gather structures, fill them directly
  from the family's datagrams, and resume a partial `sendmmsg` at the
  first datagram the kernel did not take.
- One daemon runtime worker carries the engine and every IO task of
  every network, so channel handoffs stay on one thread; the
  daemon-path benchmark mirrors that runtime shape.
- Reusable receive pools: the Linux underlay receive tasks and TAP
  reader fill their slots from a bounded buffer pool under one lock
  per batch, and the engine loop returns one event's buffers with
  one lock and one wake. A reader at the cap waits for a return, so
  a backlog costs backpressure instead of unbounded buffers.
- The Linux TAP writer keeps one drain queue across passes and holds
  writability across the frames of a batch, so a burst of queued
  frames costs no allocation per drain and one readiness wait only
  when the device refuses.
- The traffic key holds the AES-256 key schedule built at handshake
  time; the seal encrypts in place with the tag in the reserved tail,
  and the open decrypts the datagram in place across the candidate
  counters, so the frame it reconstructs is the one copy the receive
  path makes.
- The Linux TAP reader reads frames into pooled slots with `readv`:
  the virtio header lands in its own stack buffer and the frame in
  the slot's spare capacity, so a frame crosses without a scratch
  copy or per-frame allocation. The slots cover the largest frame
  the kernel hands over — a TSO super-frame plus its virtio net
  header — and the daemon caps the device's GSO size at the largest
  frame one giant data packet carries, turning TSO off when the
  kernel refuses the cap.
- The macOS feth reader: one BPF read drains every frame the store
  holds — the 128 KiB buffer carries dozens of full-size frames —
  hands them over as one batch without cloning each parsed frame, and
  one `AF_NDRV` write injects each frame the engine queued in one
  pass.
- A correct GSO split for the paths without the merge: every
  sub-frame stands alone with its own sequence number, flags,
  identification, IP length, and transport checksum, following the
  kernel's GSO segmentation, RFC 793, and RFC 8200 section 8.1.
- Periodic re-handshake, crossed-initiation tie-break, duplicate
  initiation suppression.
- A metrics endpoint from a `[metrics]` section: the daemon serves the
  reassembly counters of every network on a configured address, in the
  Prometheus text format, labeled by interface and peer. The engine
  loop publishes a snapshot on every tick that moved one, and the
  endpoint answers scrapes with the latest.
- A rekey that hands the session over without dropping in-flight
  frames: the replaced session stays valid for receive until an
  overlap elapses that covers the peer's full retry budget plus the
  span to its next periodic handshake, its burst lane travelling with
  it so the two eras reassemble apart; the responder seals under the
  replaced session until the fresh one is confirmed — the initiator's
  keepalive confirms it at once, and any packet the fresh keys open
  confirms it too — and a retried initiation gets the stored response
  sent again.
- Return routability for initiations: every initiation ends with an
  address tag the responder checks for one HMAC, a source that
  presents no cookie spends a per-address allowance and a global
  budget, and a source past either receives a cookie reply it must
  answer before the handshake proceeds. See `docs/PROTOCOL.md`.
- A source penalty after failed data decryptions: thirty-two
  undecryptable, unparsable packets from one session endpoint skip
  the data attempt for one second; a fresh handshake clears it.
- Neighbour entry reconciliation: a peer that withdraws an address in
  a later handshake takes its kernel neighbour entry with it.
- One UDP port for the whole overlay; endpoint learning only from
  handshakes.
- IPv4 and IPv6 underlays, including a dual-stack bind that reaches
  peers of both families from one port; roaming across families;
  the overlay MTU follows the largest per-family header budget in
  use.
- Several networks per daemon process, each with its own TAP device,
  port, peers, and key material, from a `[[network]]` configuration.
- A MAC that changes on the interface is redeclared with an immediate
  handshake; the daemon watches the device address and the engine
  announces the new one to every peer it holds a session with.
- Unit tests over the protocol logic and an in-process integration
  test that runs two engines against each other over real UDP sockets
  and virtual interfaces.
- A local overlay benchmark against the kernel tunnels, WireGuard, and
  the copy baseline (`scripts/bench.sh`), criterion micro benchmarks
  of the seal and open paths, a criterion benchmark of the daemon path
  over loopback UDP sockets and mock interfaces, a seeded loss
  benchmark of the same drive loops through a userspace wire that
  drops burst segments independently, with the decision-repeat
  correlation of netem, or in contiguous runs, and the daily workflow
  that runs them.

## Platform support

| Platform | Runtime support | Notes |
| --- | --- | --- |
| Linux | full | TAP device, offloads, netlink setup, neighbour entries |
| Windows | full with the TAP driver, layer-3 without it | tap-windows6 adapter, both address families; the Wintun fallback |
| macOS | layer 2, no offloads | feth pair device, BPF and NDRV I/O, both address families |

The pure protocol crate and its tests run on all three platforms.
Every platform opens a real Ethernet device: Linux its TAP, macOS a
pair of the kernel's fake Ethernet interfaces, Windows the
`tap-windows6` adapter — the kernel runs the whole Ethernet stack on
each, so ARP and NDP requests reach the daemon as frames and the
engine answers them from the neighbour facts the handshakes
declared. The Windows driver arrives with the `OpenVPN` installer;
without it the Windows layer falls back to the Wintun adapter, a
layer-3 device whose edge synthesizes the Ethernet header with the
frame's destination resolved from the route's next hop — see
`docs/ARCHITECTURE.md`. Neither macOS nor the Windows devices carry
offloads, and the driver accepts a locally administered unicast
`interface.mac` only; see `docs/CONFIGURATION.md` for both installs.

## Not carried over the overlay

- Neighbour discovery is answered locally and never crosses the
  overlay; the group transport carries the rest of the broadcast and
  multicast traffic, so protocols such as DHCP and mDNS work across
  the overlay. Snooping protocols such as IGMP or MLD that would let
  the daemon forward multicast to interested peers only is not
  implemented: every group frame reaches every peer.
- 802.3 length-framed Ethernet; frames with an EtherType below
  0x0600 never enter the protocol.
- The underlay path MTU is a configured assumption; there is no
  path-MTU discovery.
