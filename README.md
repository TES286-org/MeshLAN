# MeshLAN

MeshLAN links Ethernet segments that live on different hosts into one
layer-2 network. Frames enter a TAP device, travel encrypted over a single
UDP port, and reappear in a peer's TAP device. This README is for a reader
who wants to know what MeshLAN does, build it from source, or run a first
two-node network.

## What MeshLAN does differently

MeshLAN aims at routing daemons that name a next hop by a link-local
address. Such daemons need a real Ethernet-like link, one configuration
file per host, and one firewall rule for the whole overlay.

- **One UDP port for the whole network.** Every peer, session, and
  roaming update arrives on that single port, so firewall rules stay
  short and NAT mappings live in one place. The port is shared by
  the IPv4 and IPv6 sockets of a dual-stack node, and a peer may
  roam across families.
- **No ARP or NDP on the overlay.** Peers state their MAC and addresses
  during the handshake, the daemon caches them as neighbour facts, and
  the kernel gets permanent neighbour entries plus local proxy answers
  from that cache. Nothing floods across the tunnel.
- **Headerless data packets.** A data packet carries the encrypted frame
  and nothing else. The receiver reconstructs the Ethernet header from
  neighbour facts and derives the AES-GCM nonce from an implicit counter,
  so the cryptographic layer adds no header bytes beyond the
  authentication tag.
- **Hybrid post-quantum key agreement.** Each handshake combines X25519
  (RFC 7748) with ML-KEM-768 (FIPS 203), so a captured handshake stays
  secret as long as either scheme holds.
- **A handshake that holds up under floods.** An initiation ends with
  an authentication tag the responder checks with one hash, a source
  that proves no return routability spends a bounded allowance, and a
  spoofed flood receives a cookie it can never answer. See
  `docs/PROTOCOL.md`.
- **Lazy connections.** A node establishes a session only when a frame
  needs it. The mesh reaches at most one session per pair of peers, and
  idle pairs cost nothing.

## Status

MeshLAN is under initial development. Linux carries the full overlay.
macOS opens a pair of the kernel's fake Ethernet interfaces — a real
layer-2 device the kernel runs its Ethernet stack over. Windows opens
the TAP adapter of the tap-windows6 driver when it is installed, and
falls back to the Wintun layer-3 device otherwise, synthesizing the
Ethernet header at the local edge; the overlay between peers stays
layer 2 either way. See `docs/STATUS.md` for what works and
`docs/ROADMAP.md` for what comes next.

## Build

MeshLAN builds with the Rust toolchain:

```sh
cargo build --release
```

The resulting binary is `target/release/mlan`. The kernel-level test
script additionally uses `ip`, `ping`, and `mktemp` from iproute2,
iputils, and coreutils; the daemon itself talks netlink directly.

## Quick start

Generate a key file and a configuration file on each host:

```sh
mlan genkey --output keys.toml
```

Write a configuration file `mlan.toml`:

```toml
[interface]
name = "mlan0"
addresses = ["fe80::1/64"]

[underlay]
bind = "0.0.0.0"
port = 4700

[keys]
file = "keys.toml"

[[peers]]
id = "ed25519-public-key-of-the-peer-in-hex"
kem = "ml-kem-768-encapsulation-key-of-the-peer-in-hex"
endpoint = "198.51.100.7:4700"
```

The peer's `id` and `kem` values are the public halves of its key file.
Run the daemon:

```sh
mlan run --config mlan.toml
```

Ping the peer over the overlay:

```sh
ping -I mlan0 fe80::2%mlan0
```

A host that joins several networks repeats the same sections under
`[[network]]` entries with distinct interface names and ports; each
network is an independent overlay with its own key file. See
`docs/CONFIGURATION.md` for that shape.

`docs/CONFIGURATION.md` documents every setting. The first
handshake happens when the first frame needs the peer, so the first ping
may lose its first echo request while the session comes up.

## Documentation

- `docs/PROTOCOL.md` — wire format, handshake, and data protection
- `docs/ARCHITECTURE.md` — how the crates and processes fit together
- `docs/CONFIGURATION.md` — file and command-line reference
- `docs/BENCHMARKS.md` — how MeshLAN is measured and against what
- `docs/PERFORMANCE.md` — where the cost sits, what real paths do,
  and the optimization avenues
- `docs/SECURITY.md` — threat model and deliberate limitations
- `docs/STATUS.md` — what is implemented
- `docs/ROADMAP.md` — what is planned

## License

MeshLAN is licensed under the GNU Affero General Public License,
version 3 or later. See `LICENSE`.
