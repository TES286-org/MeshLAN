# Benchmarks

This document explains how MeshLAN is measured and what the numbers
mean. It is for an operator or contributor who wants to reproduce a
measurement or read the daily results. The protocol behind the data
path is specified in `docs/PROTOCOL.md`.

## What is measured

Three kinds of measurement exist:

- The micro benchmarks of the data path, under `crates/mlan-core`:
  the seal and open cost of one data packet and the memory copy of
  the same sizes as the baseline. `cargo bench` runs them; the sizes
  are a small frame, a common interactive one, and a full-MTU one.
- The daemon-path benchmark, under `crates/mlan`: two complete drive
  loops over loopback UDP sockets and mock interfaces, a full-MTU
  frame stream in one direction, and the payload rate the path
  delivers. It measures everything the overlay does per packet except
  the platform device, so it separates the engine, the channels, and
  the crypto from the interface syscalls. A run whose receiving kernel
  buffer drops datagrams — a saturated host exhausts it — ends at a
  bounded silence instead of a stall, and the rate covers the frames
  that crossed, so loss reads as a lower rate rather than as a
  twenty-second wait.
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
  which the micro benchmarks measure directly. `mlan-giant` closes
  part of it on paths that carry the merge, because one seal covers a
  whole super-frame.

## Where the per-packet time goes

The two layers of the data path are measured apart, and their sizes
decide where tuning pays:

- **The AES layer is not the limiter.** The micro benchmarks put the
  seal and the open of a full-MTU frame at the same order as one
  microsecond together — a per-core ceiling in the tens of gigabits
  per second of payload — while the daemon-path benchmark delivers
  single-digit gigabits on the same host. The GHASH of the open
  dominates it: the key schedule no longer runs per packet, the seal
  appends its tag without a copy, and the open decrypts the datagram
  in place over the candidate counters — a rejected candidate costs
  one authentication pass and no keystream, because the cipher
  verifies the tag before it applies one — so what remains of the
  layer is the cipher itself. A reordered packet costs the passes of
  the candidates before its own, which is why the candidate walk
  tries the counters nearest the expected one first.
- **The IO layer takes the rest.** The daemon path spends its
  per-packet time on the syscalls of the underlay and the interface,
  the channel hops between the tasks, and the allocations of the
  buffers that cross them. The batching addresses the first two: one
  event carries a whole receive burst or a whole queue of interface
  frames, one send group carries the datagrams of one engine turn,
  and the writer takes a frame without a timer when it has room. The
  copies are the next cost: the receive path decrypts the datagram
  where it arrived and the decompressed form borrows the plaintext,
  so the frame the receiver writes is the one copy the path makes;
  the transmit path still copies once, into the sealed packet that
  leaves. The underlay sockets carry deep buffers, and a send group
  the output queue refuses retries before it drops, because a gap
  wider than the counter window silences the session's receive side
  until the next rekey.

The platform device sets the floor the daemon path cannot reach: the
TAP device of Linux costs one read and one write per frame, and the
layer-3 devices of macOS and Windows one receive and one send per
packet, all under the kernel's scheduling. The offload mode exists
because of that floor: one TSO super-frame replaces dozens of
per-frame pairs, which is why the giant path caps the super-frame
size at what one data packet carries.
