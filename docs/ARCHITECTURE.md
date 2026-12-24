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

## The underlay sockets

A network binds one UDP socket per address family named in
`underlay.bind`, all on the network's single port: `mlan::transport::
SocketSet` builds them and keeps one IPv4 and one IPv6 socket at
most. Each socket asks for deep buffers, which keep a receive burst
from costing the receiver a gap wider than the counter window; on
Linux the kernel clamps a plain request to `net.core.rmem_max` — a
fraction of the request on a default system — so the bind raises the
sizes again with the force variants, `SO_RCVBUFFORCE` and
`SO_SNDBUFFORCE`, which require `CAP_NET_ADMIN`, the capability the
daemon holds for its interface anyway. Without the capability, a
process that runs only the socket tests, the clamped sizes stay. The
IPv6 socket is IPv6-only, which is what lets it share the
port with the IPv4 socket on Linux, Windows, and macOS. A datagram
leaves on the socket of its destination's family, so a dual-stack
node reaches IPv4 peers over IPv4 and IPv6 peers over IPv6 from the
same port. The daemon refuses to start a configuration whose peer
endpoints name a family no socket of that network serves.

On Linux, binding also probes the giant path: the socket sends a
datagram of two segments and a tail to its own address with
`UDP_SEGMENT` and reads what comes back — one datagram the size of
the whole means the path merges the segments (`UDP_GRO`), one segment
means it does not. A send of a datagram larger than the wire budget
segments it with `UDP_SEGMENT` regardless, so the wire datagrams stay
within the path MTU; the merge decides whether the receiver sees one
datagram or several. `mlan::daemon` records the probe result in the
engine configuration before any traffic flows, and the startup order
follows it: sockets bind before the interface opens, because the MTU
and the giant flag the interface and the engine take depend on it.

## The engine

`mlan_core::engine::Engine` owns every byte of protocol state of one
network: the peer table, the sessions, the neighbour cache, the
pending handshakes, and the timers. It is a plain struct with no locks
and no I/O:

```rust
impl Engine {
    pub fn new(config: NodeConfig, secrets: NodeSecrets, our_mac: Mac) -> Result<Engine, Error>;
    pub fn on_udp_packet(&mut self, now: Instant, from: SocketAddr, bytes: &[u8]);
    pub fn on_tap_frame(
        &mut self,
        now: Instant,
        frame_bytes: &[u8],
        vnet: mlan_core::frame::VnetHeader,
    );
    pub fn on_tick(&mut self, now: Instant);
    pub fn take_actions(&mut self) -> Vec<Action>;
}
```

`on_udp_packet` handles one datagram, `on_tap_frame` handles one
Ethernet frame from the local interface — unicast frames to a peer's
MAC and group frames, which the engine floods to every session — and
`on_tick` advances timers such as the periodic re-handshake. Each
method buffers its results as `Action` values, which the daemon drains
with `take_actions`:

```rust
pub enum Action {
    SendPacket { to: SocketAddr, bytes: Vec<u8> },
    WriteFrame { frame: Vec<u8>, vnet: mlan_core::frame::VnetHeader },
    InstallNeighbor { ip: IpAddr, mac: Mac },
    RemoveNeighbor { ip: IpAddr },
}
```

`SendPacket` becomes one UDP datagram, `WriteFrame` becomes one TAP
write, `InstallNeighbor` becomes one netlink neighbour replacement, and
`RemoveNeighbor` becomes one netlink neighbour removal — the withdrawal
of an address a later handshake no longer declares. The engine decides
what happens; the daemon moves bytes. All time enters the engine as
the `now` argument, so tests drive protocol timers without sleeping.

The engine also carries the return-routability machinery of the
initiation path — the address-tag check, the per-source allowance, the
baked cookies, and the per-endpoint data-failure penalty — all of it
advanced by the same `now` and reclaimed on the tick; see
`docs/PROTOCOL.md` for what each one does.

## Daemon tasks

`mlan::daemon` assembles one tokio runtime task set per network
around the engine:

- **UDP tasks** — one per bound socket of the network's socket set.
  Each task owns one receive batch and fills it per readiness: one
  `recvmmsg` call on Linux, one `recv_from` elsewhere. The datagrams
  of a burst reach the engine task as one event, so a burst costs one
  channel hop and one clock reading.
- **TAP task** — owns the interface file descriptor. One readiness
  wait drains every frame the kernel queued, up to a budget that keeps
  one burst from monopolising the task between channel sends. The
  forwarder that hands the frames to the engine batches what the
  reader queued into one event, so a burst costs one channel hop and
  one clock reading instead of one per frame.
- **Timer task** — calls `on_tick` at a fixed interval, which is
  granular enough for the seconds-scale timers the protocol uses.
- **Engine task** — runs the engine under a channel multiplexer, drains
  actions, and executes them against the socket set, the TAP device,
  and the netlink connection. The datagrams of one event leave in one
  group per family: one `sendmmsg` call carries up to 32 of them on
  Linux, so a flood or a burst costs a constant number of syscalls.

The UDP and TAP tasks never share state with the engine task; the
bound channels in between are the only coupling. A datagram costs one
channel hop and one engine call on the hot path, and no lock is ever
taken. The TAP writer drains the frames the engine queued in one pass
per writability, so a received burst costs one channel wait instead of
one per frame.

## The packet-device platforms: macOS and Windows

The overlay protocol stays layer 2 between peers everywhere. The
macOS and Windows interface layers, however, drive devices that
carry IP packets, not Ethernet frames. The `utun` kernel-control
socket of macOS prefixes every IP datagram with a four-byte
address-family header, and the kernel exposes no TAP device. The
Wintun adapter of Windows — the layer-3 tunnel device of the
WireGuard project — hands bare IP packets to its session. Neither
system offers the daemon a frame device, so the platform layers
bridge the gap at the local edge: the wire, the sessions, and every
peer still see pure Ethernet frames.

The shared `mlan::platform::packet_device` module holds the bridge.
It synthesizes the Ethernet header around every packet the kernel
sends into the device. A kernel with a layer-2 device resolves the
next hop before it writes a frame — the gateway of the route that
covers the destination, or the destination itself on a direct route —
so the adaptation does the same: each platform keeps the kernel
routes that point at the device in a shared table, refreshed once a
second — over the routing `sysctl` on macOS and the IP Helper table
on Windows — and the next hop maps through the neighbour facts the
engine installs, which these platforms keep in a shared index instead
of a kernel table. A routed next hop, `192.168.1.0/24` via a peer's
link-local, therefore reaches that peer with the destination intact
in the payload, and the far side routes or forwards the packet. The
module strips the header from every frame the engine reconstructed
before the write onto the device. The interface MAC is synthetic,
stable for an unchanged configuration, and declared in the handshakes;
the interface never changes it, so no MAC watch exists. Neither
platform carries offloads; `mlan::platform::windows` documents the
Wintun library it loads.

## Several networks in one process

`mlan::daemon::run` starts every network of the configuration: it
opens all the interfaces and binds all the sockets first, so a
network that fails to start fails the whole start instead of leaving
part of the set running. Each network then gets its own `drive` loop
in its own tokio task, tagged with an `info_span!` carrying the
interface name, so the log lines of parallel networks stay
distinguishable. The daemon ends with the first network task that
fails; the process exits, the interfaces disappear with it, and the
operator restarts it. See `docs/CONFIGURATION.md` for the
`[[network]]` file shape.

## Platform layer

`mlan::platform` gives every operating system the same interface
plumbing, the `InterfaceIo` struct: a receiver that yields the frames
the local kernel sends, a sender that writes frames back onto the
device, a sender that installs permanent neighbour entries, and a
receiver that reports a new MAC address on the device. The platform
layer reports a changed MAC because the address can move under the
daemon — udev's link policy rewrites the address of a freshly created
TAP device, and an operator may set one at any time — and the engine
redeclares the new address to its peers with a handshake.
`platform::open_interface` builds it once at startup.

The Linux implementation creates a TAP device with the `TUNSETIFF`
ioctl (`IFF_TAP | IFF_NO_PI`), which yields one Ethernet frame per
read and one frame per write. The daemon then brings the link up,
assigns the configured addresses, and sets the MTU over netlink; the
neighbour cache also writes permanent neighbour entries over netlink
as sessions come up. A dedicated thread reads the device address
every half second and reports each change to the engine.
`platform::mock` builds the same plumbing with channels only, which
the integration tests use.

With `interface.offload`, the device runs in the virtio-net-header
mode: `IFF_VNET_HDR` on the flags, `TUNSETVNETLE` for the little
endian header, and `TUNSETOFFLOAD` for the checksum and TSO features
the kernel may then use. Every read carries the 10-byte header in
front of the frame — the reader strips it into the offload metadata
the engine carries in the data packets — and every write takes it
back through one `writev` call. A GSO frame the kernel hands over
travels as the marked form or the sub-frames of a split, both in
`docs/PROTOCOL.md`; the receiving side writes each frame with the
metadata it arrived with, and the kernel's receive offload merges
the segments back.

The Windows and macOS builds compile the same daemon around the
engine over their packet devices; `platform::packet_device` carries
the shared adaptation, and the section above records what the
adaptation changes for an operator. `platform::open_interface`
refuses a configuration that asks for offloads on either platform,
because their devices carry no offload metadata.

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
