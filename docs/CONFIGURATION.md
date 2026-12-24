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
```

### `[interface]`

- `name` — the interface name. Linux creates the TAP device with it;
  the daemon creates it on start and it disappears when the daemon
  stops. Windows passes it to the Wintun adapter. macOS ignores it:
  the kernel numbers its `utun` devices on its own, and the daemon
  logs the name it received.
- `mac` — the overlay MAC address in colon-separated hex. Empty means
  the kernel picks one on Linux and the packet-device platforms
  derive one from the interface name and the first declared
  address — stable for an unchanged configuration, locally
  administered, and declared in the handshakes; a value is useful
  when a peer pins neighbour entries or when the name implies the
  role.
- `mtu` — the overlay interface MTU. `0` computes it from the
  underlay MTU and the families in use, as `docs/PROTOCOL.md`
  describes. A value above the computed one enables the giant mode:
  the interface carries frames up to that size, TCP traffic rides TSO
  super-frames, and every node of the network must set the same
  mode. The value is bounded by the largest IP datagram minus the
  offload header budget — 65478 over IPv4, 65458 over IPv6 — and the
  daemon clamps anything larger.
- `offload` — whether the interface runs with the virtio net header
  and its offloads: checksum offload and TSO. Offload costs 11 bytes
  of the derived overlay MTU, which the marked form of a data packet
  spends on the marker and the virtio net header, and buys the kernel
  the checksum and segmentation work. Off without it, the kernel
  computes checksums in software and every frame travels in the
  unmarked form. The setting must match across a network, because a
  node without the virtio mode cannot write a frame that carries
  offload metadata. A Linux-only setting: the packet devices of
  macOS and Windows have no offloads, and the daemon refuses the
  setting on them.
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

## The Wintun library on Windows

The Windows layer drives the Wintun adapter through the `wintun.dll`
library of the WireGuard project. The daemon loads it from the
`MLAN_WINTUN_DLL` path, from a `wintun.dll` beside its own
executable, or from the process's library search path; a daemon that
finds none refuses to start with an error that names the search. The
layer assigns IPv4 addresses to the adapter; a declared IPv6 address
is skipped with a warning.
