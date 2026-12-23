# Benchmarks

This document explains how MeshLAN is measured and what the numbers
mean. It is for an operator or contributor who wants to reproduce a
measurement or read the daily results. The protocol behind the data
path is specified in `docs/PROTOCOL.md`.

## What is measured

Two kinds of measurement exist:

- The micro benchmarks of the data path, under `crates/mlan-core`:
  the seal and open cost of one data packet and the memory copy of
  the same sizes as the baseline. `cargo bench` runs them; the sizes
  are a small frame, a common interactive one, and a full-MTU one.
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
