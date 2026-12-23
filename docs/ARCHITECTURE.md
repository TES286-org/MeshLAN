# Architecture

This document explains how the MeshLAN code is organized and how a frame
travels through the daemon. It is for a contributor changing the code or
packaging the daemon. The behaviour it describes is specified in
`docs/PROTOCOL.md`.

## Crates

The repository is a Cargo workspace with two crates:

- `crates/mlan-core` — the protocol: frame compression, the wire format,
  the crypto, the session state, the neighbour cache, and the engine
  that drives them. The crate is pure: no sockets, no files, no
  platform calls. It takes events in and returns actions out, which
  makes every protocol behaviour testable in-process.
- `crates/mlan` — the daemon: configuration, command line, platform
  integration, and the tokio tasks that feed the engine. It contains
  the TAP device, the UDP socket, the netlink client, and the timers.

The dependency direction is one-way: `mlan` depends on `mlan-core`,
never the reverse.

## The engine

`mlan_core::engine::Engine` owns every byte of protocol state: the peer
table, the sessions, the neighbour cache, the pending handshakes, and
the timers. It is a plain struct with no locks and no I/O:

```rust
impl Engine {
    pub fn new(config: NodeConfig, keys: NodeKeys) -> Engine;
    pub fn on_udp_packet(&mut self, from: SocketAddr, bytes: &[u8]);
    pub fn on_tap_frame(&mut self, frame: &[u8]);
    pub fn on_tick(&mut self, now: Instant);
    pub fn take_actions(&mut self) -> Vec<Action>;
}
```

`on_udp_packet` handles one datagram, `on_tap_frame` handles one
Ethernet frame from the local interface, and `on_tick` advances timers
such as the periodic re-handshake. Each method buffers its results as
`Action` values, which the daemon drains with `take_actions`:

```rust
pub enum Action {
    SendPacket { to: SocketAddr, bytes: Vec<u8> },
    WriteFrame { frame: Vec<u8> },
    InstallNeighbor { ip: IpAddr, mac: Mac },
    LogEvent { event: Event },
}
```

`SendPacket` becomes one UDP datagram, `WriteFrame` becomes one TAP
write, and `InstallNeighbor` becomes one netlink neighbour replacement.
The engine decides what happens; the daemon moves bytes. All time
enters the engine as the `now` argument, so tests drive protocol
timers without sleeping.

## Daemon tasks

`mlan::daemon` assembles one tokio runtime task set around the engine:

- **UDP task** — owns the single UDP socket, reads datagrams, and
  forwards `(SocketAddr, bytes)` pairs to the engine task.
- **TAP task** — owns the interface file descriptor, reads Ethernet
  frames, and forwards them to the engine task.
- **Timer task** — calls `on_tick` at a fixed interval, which is
  granular enough for the seconds-scale timers the protocol uses.
- **Engine task** — runs the engine under a channel multiplexer, drains
  actions, and executes them against the socket, the TAP device, and
  the netlink connection.

The UDP and TAP tasks never share state with the engine task; the
bound channels in between are the only coupling. A datagram costs one
channel hop and one engine call on the hot path, and no lock is ever
taken.

## Platform layer

`mlan::platform` defines the interface contract that each operating
system implements and picks an implementation at build time:

```rust
pub trait VirtualInterface {
    fn read_frame(&mut self, out: &mut [u8]) -> io::Result<Option<usize>>;
    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()>;
    fn name(&self) -> &str;
    fn mac(&self) -> Mac;
}
```

The Linux implementation creates a TAP device with the `TUNSETIFF`
ioctl (`IFF_TAP | IFF_NO_PI`), which yields one Ethernet frame per
read and one frame per write. The daemon then brings the link up,
assigns the configured addresses, and sets the MTU over netlink; the
neighbour cache also writes permanent neighbour entries over netlink
as sessions come up.

The Windows and macOS builds compile the same daemon around the
engine, but their interface layer reports `Unsupported` at startup.
`docs/ROADMAP.md` records the plan for both.

## Key material

`mlan::keys` generates the two long-term key pairs with the
operating system RNG and writes them to a TOML file:

```toml
ed25519 = "seed in hex"
mlkem = "decapsulation key in hex"
```

The daemon never writes keys anywhere else. The peer list in the
configuration file carries the two public halves of the same pair, so
the whitelist and the key material come from the same source.
