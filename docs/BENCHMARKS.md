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
- The loss-path benchmark, under `crates/mlan/benches/loss.rs`: the
  same drive loops through a userspace wire that drops burst segments
  under a seeded model — independent per-segment loss, the
  decision-repeat correlation of `tc netem`, or contiguous
  Gilbert-Elliott runs — and counts the frames the receiver's
  interface saw. The section below carries its matrix and its
  readings.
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

## The loss-path benchmark

`cargo bench -p mlan --bench loss` measures what the burst parity
buys on a path that loses segments. Two complete daemon loops run
over loopback UDP sockets with a userspace wire between them: the
nodes bind their underlay sockets at the loopback's own MTU, so every
datagram leaves whole, and the wire takes each burst-form datagram,
splits it at the segment boundaries its headers name — the same cut
the kernel's UDP-GSO split makes — and drops each segment under the
cell's loss model. Everything else crosses untouched, the handshake
included; the cell's MTU lives in the node configuration, which is
what sizes the burst stride. Three models cover the shapes a real
path shows:

- independent loss — each segment drops on its own Bernoulli draw,
  the assumption the scheme thresholds of `docs/PROTOCOL.md` state;
- correlated loss — with probability one half the wire repeats the
  previous decision, else draws fresh: the marginal rate stays, the
  drops cluster into runs near two segments;
- run loss — a Gilbert-Elliott chain whose bad state drops every
  segment of a contiguous block, mean run four or eight segments,
  the way a queue overflow or a link flap takes a block together.

The matrix walks the underlay MTUs 1500, 1400, and 1280, every parity
profile, and 2 KB, 10 KB, and 55 KB frames, 3000 frames a cell; a
seeded generator drives every draw, so a row reproduces, `--frames`
sizes a cell, `--seed` moves the draws, and `--mtu` reruns one
underlay block. The delivery ratio is the reading: the unrecoverable
share `q` of frames, next to the per-segment loss rate the wire
applied. As everywhere in this document, the absolute numbers move
with the host; the ratios between the profiles on one run are the
result.

A 55 KB frame spans 38 data chunks at an underlay of 1500 — two
EVENODD parities under the adaptive profile — 41 at 1400, still two,
and 45 at 1280, where the chunk count crosses into the striped
four-parity tier. The unrecoverable share of that frame:

| Loss the wire applied | no parity | adaptive 1500 | adaptive 1280 | resilient 1500 |
| --- | ---: | ---: | ---: | ---: |
| independent 0.5% | 18.2% | 0.07% | 0.07% | 0.03% |
| independent 1% | 30.2% | 0.80% | 0.53% | 0.27% |
| independent 2% | 54.1% | 4.7% | 2.7% | 1.8% |
| correlated 1%, runs of 2 | 17.6% | 5.3% | 1.8% | 1.7% |
| correlated 2%, runs of 2 | 33.5% | 11.1% | 5.3% | 5.2% |
| runs 1%, mean run 4 | 9.9% | 4.5% | 3.8% | 3.4% |
| runs 2%, mean run 8 | 11.1% | 7.4% | 7.1% | 6.0% |

The readings:

- Under independent loss the adaptive mapping keeps the promise
  `docs/PROTOCOL.md` states: at a per-segment rate of one percent or
  less, the unrecoverable share stays below the single-segment rate
  at every frame size — 0.03% for a 2 KB frame, 0.4% for 10 KB, 0.8%
  for 55 KB — and the measured shares sit next to the probabilities
  the scheme thresholds derive.
- Correlated loss at the same marginal breaks the below-the-rate
  promise of the tiers it outlasts: runs near two segments defeat a
  single parity (a 10 KB frame loses 1.6% at a 1% marginal) and runs
  past two defeat the two-parity form (5.3% for a 55 KB frame). What
  survives is the contiguous-block guarantee — any block up to the
  parity count recovers — so on a path that clusters loss, the
  parity's promise is the block it covers, not the rate bound.
- The striped tier buys the block back: the same 55 KB frame at the
  1280-byte underlay maps to the four-parity striped form and loses
  1.8% under the correlated 1% — close to three times less than at
  1500 — so the smaller underlay serves the lossy path better, at
  nine more segments a frame. The `resilient` profile takes the same
  form at every MTU and lands within noise of it.
- Run loss longer than any parity count is fatal for every tier: at
  a 2% marginal with runs near eight segments, all profiles sit
  between 6% and 7.5%. Past the block guarantee, recovery is the
  transport's retransmission, not the parity's.
- No parity collapses with the frame size — one lost segment loses
  the whole frame — from 18% at a 0.5% rate to 54% at 2%. A clean
  path is the only place the profile pays.

The smaller frames follow the same ordering at lower shares: the
single-parity tier of the adaptive profile holds independent loss
(0.1% for 2 KB at a 1% rate) and gives to runs of two (1.1%), where
the striped form of `resilient` keeps 0.07%. A lossy path serves
small frames best of all through the plain path, where a frame loses
only itself; the giant form is for the clean path's throughput.
