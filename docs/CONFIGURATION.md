# Configuration

This document is the reference for the MeshLAN configuration file and
command line. It is for an operator setting up a node. The protocol
behaviour behind these settings is specified in `docs/PROTOCOL.md`.

## Command line

The `mlan` binary has two subcommands:

- `mlan run --config <path>` — run the daemon with a configuration
  file. `--verbose` raises the log level from `info` to `debug`,
  which includes per-packet drop reasons.
- `mlan genkey --output <path>` — generate a fresh key file for this
  node and print the public halves to standard output. Print the peer
  stanza that the other nodes need.

## Key file

`mlan genkey` writes a TOML file with the node's private key material.
The file is the only place private material lives; keep it readable by
its owner only:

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

- `name` — the TAP device name. The daemon creates it on start and it
  disappears when the daemon stops.
- `mac` — the overlay MAC address in colon-separated hex. Empty means
  the kernel picks one; a value is useful when a peer pins neighbour
  entries or when the name implies the role.
- `mtu` — the overlay interface MTU. `0` computes it from the
  underlay MTU as `underlay_mtu − 46`, the header budget in
  `docs/PROTOCOL.md`.
- `addresses` — the overlay addresses, with prefix length, that the
  daemon assigns to the interface and declares to peers in every
  handshake.

### `[underlay]`

- `bind` — the local address the single UDP socket binds.
- `port` — the local UDP port. Every peer of this node reaches it on
  this port; one port serves the whole overlay.
- `mtu` — the MTU of the underlay path toward the peers. The daemon
  derives the overlay MTU from it when `interface.mtu` is `0`. Set it
  below 1500 when the underlay is IPv6 or sits behind a tunnel.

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
