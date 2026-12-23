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
- Lazy session establishment with rate-limited discovery triggers.
- Periodic re-handshake, crossed-initiation tie-break, duplicate
  initiation suppression.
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

## Platform support

| Platform | Runtime support | Notes |
| --- | --- | --- |
| Linux | yes | TAP device, netlink setup, neighbour entries |
| Windows | compiles, refuses to start | interface layer returns `Unsupported` |
| macOS | compiles, refuses to start | interface layer returns `Unsupported` |

The pure protocol crate and its tests run on all three platforms; the
daemon needs the platform layer.

## Not carried over the overlay

- Broadcast and multicast frames other than neighbour discovery;
  protocols that depend on them, such as DHCP and mDNS, do not work
  across the overlay.
- 802.3 length-framed Ethernet; frames with an EtherType below
  0x0600 never enter the protocol.
- The underlay path MTU is a configured assumption; there is no
  path-MTU discovery.
