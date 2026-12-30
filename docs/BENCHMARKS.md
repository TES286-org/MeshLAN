# Benchmarks

This document explains how MeshLAN is measured and what the numbers
mean. It is for an operator or contributor who wants to reproduce a
measurement or read the daily results. The protocol behind the data
path is specified in `docs/PROTOCOL.md`.

## What is measured

Three kinds of measurement exist:

- The micro benchmarks of the data path, under `crates/mlan-core`:
  the seal and open cost of one data packet, the open of a reordered
  burst through one session, and the memory copy of the same sizes as
  the baseline. `cargo bench` runs them; the sizes are a small frame,
  a common interactive one, and a full-MTU one, and the reordering
  covers a burst whose blocks of eight travel reversed and one whose
  blocks of sixteen travel shuffled.
- The daemon-path benchmark, under `crates/mlan`: two complete drive
  loops over loopback UDP sockets and mock interfaces, a full-MTU
  frame stream in one direction, and the payload rate the path
  delivers. Its runtime mirrors the daemon's single worker. It
  measures everything the overlay does per packet except the platform
  device, so it separates the engine, the channels, and the crypto
  from the interface syscalls. A run whose receiving kernel buffer
  drops datagrams — a saturated host exhausts it — ends at a bounded
  silence instead of a stall, and the rate covers the frames that
  crossed, so loss reads as a lower rate rather than as a
  twenty-second wait.
- The giant variant of the daemon-path benchmark: the same drive loops
  carry a 55 KB frame stream — a payload every parity profile's giant
  cap serves — once under each profile, so the daily numbers read the
  wire and encode cost a profile spends next to the plain path. The
  benchmark names the giant path outright, because the loopback of a
  hosted runner may refuse the segment merge and the daemon's probe
  only ever turns the path on; the receiver then takes one datagram
  per segment, the form the reassembly carries on a path without the
  merge. The measurement paces itself — a credit of frames in flight,
  replenished per delivered frame — because a flood of whole bursts
  would lose them to the receiving kernel buffer and the rate would
  report the drop boundary instead of the path.
- The overlay throughput of `scripts/bench.sh`: one TCP stream for a
  fixed time across the overlay, against the alternatives a tunnel
  competes with:

  | Name | What it is |
  | --- | --- |
  | loopback | TCP over the loopback of one namespace: the copy baseline |
  | veth | A plain veth pair: the fastest a two-node link gets |
  | gretap | The kernel layer-2 tunnel |
  | vxlan | The kernel layer-2 tunnel with an outer UDP header |
  | wireguard | Kernel WireGuard: the layer-3 comparison |
  | wireguard-go | The userspace WireGuard, when installed |
  | mlan-plain | MeshLAN with the derived MTU and no offloads |
  | mlan-offload | MeshLAN with the interface offloads on |
  | mlan-giant | MeshLAN with the offloads and a giant overlay MTU |

Both measurement kinds run in the daily `benchmark` workflow, whose
results land in the workflow summary and the run's artifacts. The
environment of a hosted runner is not a controlled benchmarking
machine: the absolute numbers move with the host, and the ratios
between the tunnels on the same run are the numbers to read.

## Running the overlay benchmark

```sh
cargo build --release
sudo scripts/bench.sh [seconds-per-test]
```

The script must run as root because it creates network namespaces,
virtual links, and TAP devices; it removes everything on exit. Each
test runs one `iperf3` TCP stream for the given seconds and prints
one line of results; the summary sorts the lines by bandwidth. The
userspace WireGuard test is skipped when `wireguard-go` is not
installed; build it with `go install
golang.zx2c4.com/wireguard-go@latest` to include it.

## Reading a run

The summary lists each test with its bandwidth in gigabits per
second. The expectations behind the ordering:

- `loopback` bounds everything: it moves bytes through one kernel.
- `veth` bounds the tunnels: it adds one hop of kernel forwarding.
- `gretap` and `vxlan` are the kernel layer-2 tunnels with no
  userspace in the path; their gap to `veth` is what any tunnel pays.
- `wireguard` is the layer-3 comparison; it has no Ethernet to
  carry, which makes it the reference rather than a peer.
- The MeshLAN rows sit where a userspace tunnel sits: their gap to
  the kernel tunnels is the cost of the seal and open per packet,
  which the micro benchmarks measure directly. `mlan-offload` and
  `mlan-giant` close part of it on paths that carry the merge,
  because one seal covers a whole TSO super-frame; `mlan-giant` also
  raises the overlay MTU for jumbo frames.

## Where the per-packet time goes

The two layers of the data path are measured apart, and the frame
size decides which one limits the daemon:

- **The cipher limits the offload and giant paths.** One giant packet
  seals a whole TSO super-frame, so the syscalls and channel hops per
  byte fall while the cipher runs on every byte; the offload mode
  takes that path whenever the underlay probe records the merge.
  Profiles of the offload and giant modes are dominated by the cipher
  — the VAES counter-mode pass, its polynomial GHASH, and the
  AES-GCM wrapper — with the TAP reader a small fraction; pooling the
  reader's slots removes its copy and allocation from that path.
  Within the cipher the GHASH of the open
  dominates: the key schedule no longer runs per packet, the seal
  appends its tag without a copy, and the open decrypts the datagram
  in place over the candidate counters — a rejected candidate costs
  one authentication pass and no keystream, because the cipher
  verifies the tag before it applies one — so what remains of the
  layer is the cipher itself. A reordered packet costs the passes of
  the candidates before its own, which is why the candidate walk
  tries the counters nearest the expected one first and skips the
  counters the window has already accepted — the bitmap keeps one bit
  per counter, and a re-delivered duplicate fails the
  unmarked candidates and is dropped: the window never tests a used
  nonce twice. The micro
  benchmarks put the seal and the open of a full-MTU frame at the
  same order as one microsecond together, a per-core ceiling in the
  tens of gigabits per second of payload.
- **The IO path limits the plain mode.** At MTU-sized frames the
  per-packet time goes to the syscalls of the underlay and the
  interface, the channel hops between the tasks, and the buffers that
  cross them. The daemon runs its tasks on one runtime worker so a hop
  does not wake another thread; one event carries a whole receive
  burst or a whole drain of interface frames, the frames one engine
  turn writes leave as one batch, one send group carries the
  datagrams of one engine turn in reusable scatter-gather structures
  and resumes a partial `sendmmsg` from the unsent offset, and the
  TAP writer keeps one drain queue across passes and holds readiness
  across the frames of a batch. On Linux
  both the underlay receive slots and the TAP read slots come from
  bounded pools: the kernel writes a datagram or frame into the slot
  the engine receives, a read task fills its batch under one lock,
  and the engine loop returns an event's buffers with one lock and
  one wake. A reader at the pool cap waits for a return, so a queue
  backlog costs backpressure instead of unbounded buffers. The copies
  are the next cost: the receive path decrypts the datagram where it
  arrived and the decompressed form borrows the plaintext, so the
  reconstructed frame is the one copy the path makes, and the TAP
  reader writes a frame into its pooled slot through `readv` with the
  virtio header in its own stack buffer instead of copying out of a
  scratch buffer; the transmit path copies once, into the sealed
  packet that leaves. The underlay sockets carry deep buffers, and a
  send group the output queue refuses retries before it drops,
  because a gap wider than the counter window silences the session's
  receive side until the next rekey.

The platform device sets the floor the daemon path cannot reach: the
TAP device of Linux costs one read and one write per frame, and the
layer-3 devices of macOS and Windows one receive and one send per
packet, all under the kernel's scheduling. The offload mode exists
because of that floor: one TSO super-frame replaces dozens of
per-frame pairs, and on a path that merges it rides the giant path
with its size capped at what one burst carries; on a path
without the merge it splits into standalone frames.

## The burst micro benchmarks

The `burst` group of `crates/mlan-core/benches/throughput.rs` measures
the giant form's own cost apart from the cipher: `build` wraps one
sealed packet into the segmented form — the single-pass parity fold,
the chunk copies, and one AES block per segment header — and `absorb`
walks one merged datagram — a tag check per segment and a store per
chunk into the padded sealed packet buffer. A 60 KB burst of a
1500-byte underlay (two EVENODD parities) builds in about 4
microseconds — half the time of the multi-pass encode it replaced —
and absorbs in about 2.2, next to the roughly 40
microseconds of AES-GCM work the sealed packet itself costs at that
size, so the form stays a small fraction of the path it makes
loss-resilient.
