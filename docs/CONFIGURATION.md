# Configuration

This document is the reference for the MeshLAN configuration file and
command line. It is for an operator setting up a node. The protocol
behaviour behind these settings is specified in `docs/PROTOCOL.md`.

## One network or several

A file that holds one network uses the top-level sections below. A
host that joins several networks — each with its own interface, port,
peers, and key material — repeats them under `[[network]]` entries
instead:

```toml
[[network]]
[network.interface]
name = "mlan0"
addresses = ["fe80::1/64"]

[network.underlay]
bind = "0.0.0.0"
port = 4700

[network.keys]
file = "keys-a.toml"

[[network.peers]]
id = "peer of the first network"
kem = "ml-kem encapsulation key of the peer"
endpoint = "198.51.100.7:4700"

[[network]]
[network.interface]
name = "mlan1"
addresses = ["fe80::9/64"]

[network.underlay]
bind = ["0.0.0.0", "::"]
port = 4701

[network.keys]
file = "keys-b.toml"

[[network.peers]]
id = "peer of the second network"
kem = "ml-kem encapsulation key of the peer"
```

The networks are independent overlays: no frame, peer, or key crosses
between them. Interface names and bound address/port pairs must be
distinct across networks, and the configuration is refused otherwise.
Everything the sections mean is the same in both shapes.

## Command line

The `mlan` binary has two subcommands:

- `mlan run --config <path>` — run the daemon with a configuration
  file, one network per network entry it defines. `--verbose` raises
  the log level from `info` to `debug`, which includes per-packet drop
  reasons.
- `mlan genkey --output <path>` — generate a fresh key file for this
  node and print the public halves to standard output. Print the peer
  stanza that the other nodes need.

## Key file

`mlan genkey` writes a TOML file with the node's private key material
for one network. The file is the only place private material lives;
keep it readable by its owner only:

```toml
ed25519 = "32-byte Ed25519 seed in hex"
mlkem = "2400-byte ML-KEM-768 decapsulation key in hex"
```

`mlan genkey` also prints the matching public halves — the `id` and
`kem` values that peers put in their configuration — to standard
output.

## Daemon configuration

```toml
[interface]
name = "mlan0"
mac = ""
mtu = 0
addresses = ["fe80::1/64"]

[underlay]
bind = "0.0.0.0"
port = 4700
mtu = 1500

[keys]
file = "keys.toml"

[session]
handshake_period_secs = 30
retry_secs = 5
retry_max = 4

[[peers]]
id = "ed25519 public key in hex"
kem = "ml-kem-768 encapsulation key in hex"
endpoint = "198.51.100.7:4700"

[metrics]
bind = "127.0.0.1:9130"
```

### `[interface]`

- `name` — the interface name. Linux creates the TAP device with it;
  the daemon creates it on start and it disappears when the daemon
  stops. Windows names the adapter's connection: the daemon finds
  the TAP adapter by it, creates one under it when the driver is
  installed, and passes it to the Wintun fallback otherwise. macOS
  hashes the name into the unit of the feth pair the kernel numbers
  on its own — the daemon logs the interface it received — so an
  unchanged configuration owns the same pair across restarts.
- `mac` — the overlay MAC address in colon-separated hex. Empty means
  the kernel picks one on Linux, the Wintun fallback derives one
  from the interface name and the first declared address — stable
  for an unchanged configuration, locally administered, and declared
  in the handshakes — and the Windows TAP driver generates one from
  the adapter's GUID. A value is useful when a peer pins neighbour
  entries or when the name implies the role. The Windows TAP driver
  applies a configured value through its registry keyword and one
  adapter restart, and it accepts a locally administered unicast
  address only.
- `mtu` — the overlay interface MTU. `0` computes it from the
  underlay MTU and the families in use, as `docs/PROTOCOL.md`
  describes. A value above the computed one enables jumbo frames up
  to that size for the interface, and every node of the network must
  set the same mode. The value is bounded by what one burst of the
  giant form holds below the 16-bit IP length boundary — the parity
  segments the underlay's `parity` profile spends and a header per
  segment lower it as the underlay
  MTU shrinks: 60955 over IPv4 with an underlay MTU of 1500, 60115
  over IPv6 — and the daemon clamps anything larger. A giant frame
  travels as a burst whose parity recovers any contiguous
  lost block up to its parity count and restores the expected frame
  loss below the single-segment loss at ordinary loss rates (see
  `docs/PROTOCOL.md`).
- `offload` — whether the interface runs with the virtio net header
  and its offloads: checksum offload and TSO. Offload costs 11 bytes
  of the derived overlay MTU, which the marked form of a data packet
  spends on the marker and the virtio net header, and buys the kernel
  the checksum and segmentation work. When the underlay probe records
  the segment merge, a TSO super-frame takes the giant path as one
  burst and the daemon caps the device's GSO size at the giant
  overlay MTU; a path without the merge splits each super-frame into
  standalone frames. On the giant path a super-frame travels as a
  burst with the same adaptive parity and boundary-closing decode
  window as any giant frame. Off without it, the
  kernel computes checksums in software and every frame travels in the
  unmarked form. The setting
  must match across a network, because a node without the virtio mode
  cannot write a frame that carries offload metadata. A Linux-only
  setting: the devices of macOS and Windows carry no offloads, and the
  daemon refuses the setting on them.
- `addresses` — the overlay addresses, with prefix length, that the
  daemon assigns to the interface and declares to peers in every
  handshake. The initiation carries them all, so the daemon refuses
  more than ten: an address list beyond that exceeds a 1500-byte
  underlay datagram.

### `[underlay]`

- `bind` — the local addresses the network's sockets bind. One
  address names a single-family underlay: `"0.0.0.0"` for IPv4,
  `"::"` for IPv6. A list of one IPv4 and one IPv6 address binds a
  dual-stack underlay that reaches peers of both families from the
  same port. At most one address of each family is allowed. Each
  peer `endpoint` must name a family that appears here, and the
  daemon refuses the configuration otherwise.
- `port` — the local UDP port. Every peer of this network reaches it
  on this port; the port is shared by the IPv4 and IPv6 sockets of a
  dual-stack bind.
- `mtu` — the MTU of the underlay path toward the peers. The daemon
  derives the overlay MTU from it when `interface.mtu` is `0`, using
  the largest per-family header budget of the addresses in use: 46
  bytes for IPv4, 66 for IPv6, or 57 and 77 with the interface
  offloads on, per `docs/PROTOCOL.md`. Set it below 1500 when the
  underlay sits behind a tunnel. A giant network segments its
  oversized packets at this MTU with UDP GSO. Underlay addresses with
  a zone (for example `fe80::1%eth0`) are not supported; bind a
  usable global or unique-local address instead.
- `parity` — the parity profile the giant path seals its bursts
  under, from `docs/PROTOCOL.md`: `adaptive` (the default) maps the
  burst size to one XOR parity, two EVENODD parities, or four striped
  ones; `none` sends every burst without parity, which spends the
  least wire and serves the widest giant MTU — a path whose loss rate
  never spends the parity, a clean datacentre underlay; `resilient`
  sends the four-parity striped form at every burst size it covers,
  which halves the unrecoverable probability of the adaptive mapping
  on a lossy wide-area path and narrows the giant MTU. The receiver
  accepts every profile's bursts, so the setting needs no agreement
  between the peers.

### `[keys]`

- `file` — path to the key file written by `mlan genkey`.

### `[session]`

- `handshake_period_secs` — the periodic re-handshake interval from
  `docs/PROTOCOL.md`. A session is refreshed once per interval; the
  interval also keeps NAT mappings and endpoint knowledge fresh.
- `retry_secs` — seconds between retries of a pending handshake.
- `retry_max` — retries before the daemon gives up on a pending
  handshake and waits for the next trigger.

### `[[peers]]`

- `id` — the peer's Ed25519 public key in hex. This is the peer
  identity and the whitelist entry.
- `kem` — the peer's ML-KEM-768 encapsulation key in hex.
- `endpoint` — the peer's underlay address as `ip:port`. Optional: a
  peer that initiates toward this node needs no endpoint here, and
  the daemon learns it from the first handshake.

Every peer in the list must be reachable at least one way: either this
node knows its `endpoint`, or the peer knows this node's.

### `[metrics]`

A top-level section beside the network or the network array, serving
every network the daemon runs. A missing section serves nothing.

- `bind` — the address to listen on, as `ip:port`. The endpoint answers
  `GET /metrics` with the reassembly counters of every network in the
  Prometheus text format — the counters `docs/PERFORMANCE.md` states,
  labeled by the interface name and the peer's public key. The counters
  name the peers, so an operator binds a loopback address unless the
  scrapers sit on another host.

## The Windows devices

The Windows layer prefers the TAP adapter of the `tap-windows6`
driver — the `tap0901` NDIS device of the `OpenVPN` project, a real
Ethernet adapter — and it needs no extra library: the daemon finds the
adapter by the connection name the configuration asks for, creates
one through the setup API when the driver is installed and no adapter
carries the name, and applies a configured MAC through the driver's
registry keyword and one adapter restart. The driver arrives with the
`OpenVPN` installer or the standalone tap-windows6 installer of its
releases; a machine without it falls back to the layer below.

Without the driver, the layer falls back to the Wintun adapter — the
layer-3 tunnel device of the `WireGuard` project — through the
`wintun.dll` library. The daemon loads it from the `MLAN_WINTUN_DLL`
path, from a `wintun.dll` beside its own executable, or from the
process's library search path; a daemon that finds none refuses to
start with an error that names the search. The fallback assigns IPv4
addresses to the adapter; a declared IPv6 address is skipped with a
warning.
