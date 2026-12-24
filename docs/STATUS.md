# Status

This document records what the MeshLAN implementation supports. It is
for a reader deciding whether MeshLAN fits a use case. It describes the
code in this repository, not plans; `docs/ROADMAP.md` carries the
plans.

## Implemented

- The full protocol in `docs/PROTOCOL.md`: handshake, data packets,
  roaming, neighbour replacement, and session lifecycle.
- Frame compression: EtherType plus payload on the wire, full Ethernet
  header reconstruction on arrival.
- Hybrid X25519 plus ML-KEM-768 key agreement, AES-256-GCM traffic,
  HKDF-SHA-256 key derivation, Ed25519 transcripts.
- Implicit nonce counters with a forward and backward window.
- Proxy ARP and proxy NDP answered from the handshake-declared
  neighbour cache; permanent kernel neighbour entries.
- Broadcast and multicast frames other than neighbour discovery, in a
  group form that carries the destination MAC inside the encrypted
  packet: one packet per peer with a session, rate-limited discovery
  toward the rest, and split-horizon drops for frames the local
  kernel reflects back.
- Offload metadata in the data packets: a frame whose virtio net
  header is nonzero travels in a marked form that carries the
  header, so checksum and GSO metadata reach the receiving kernel.
- Giant frames: a data packet larger than the underlay path budget
  travels through the UDP-GSO path when the underlay merges segments,
  and a GSO super-frame splits into budget-sized sub-frames when it
  does not. A jumbo frame without GSO metadata on a path without the
  merge is dropped, never fragmented.
- Lazy session establishment with rate-limited discovery triggers.
- The per-datagram peer dispatch from an endpoint map whose entries
  the roaming paths keep current, with the walk as the fallback.
- Batched engine events: the datagrams of one receive burst and the
  frames of one interface drain arrive as one event each, the
  outgoing datagram group survives across events, and the underlay
  send retries a group the output queue refuses before it drops it.
- The traffic key holds the AES-256 key schedule built at handshake
  time; the seal encrypts in place with the tag in the reserved tail,
  and the open decrypts one copy of the packet in place across the
  candidate counters.
- The TAP reader's buffer covers the largest frame the kernel hands
  over — a TSO super-frame plus its virtio net header — and the
  daemon caps the device's GSO size at the largest frame one giant
  data packet carries, turning TSO off when the kernel refuses the
  cap.
- A correct GSO split for the paths without the merge: every
  sub-frame stands alone with its own IP length and transport
  checksum, following RFC 793 and RFC 8200 section 8.1.
- Periodic re-handshake, crossed-initiation tie-break, duplicate
  initiation suppression.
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
  over loopback UDP sockets and mock interfaces, and the daily
  workflow that runs the first two.

## Platform support

| Platform | Runtime support | Notes |
| --- | --- | --- |
| Linux | full | TAP device, offloads, netlink setup, neighbour entries |
| Windows | runs, packet device | Wintun adapter, route-aware Ethernet synthesis, IPv4 addresses |
| macOS | runs, packet device | utun device, route-aware Ethernet synthesis, IPv4 and IPv6 addresses |

The pure protocol crate and its tests run on all three platforms.
macOS exposes no layer-2 device the daemon could open, and the
supported Windows tunnel adapter, Wintun, is layer 3, so their layers
adapt the packet device to the engine's frames: the overlay between
peers stays layer 2, and the Ethernet header is synthesized at the
local edge — on the way in from the route's next hop, resolved from
the kernel routes that point at the device, and stripped on the way
out. The interface MAC is synthetic. Both carry no offloads,
and Windows assigns IPv4 addresses only; see `docs/CONFIGURATION.md`
for the Wintun library the Windows layer loads.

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
