# Roadmap

This document lists the work items the MeshLAN maintainers accept as
planned. It is for a contributor picking up a next step. Items here are
not scheduled; `docs/STATUS.md` records what is implemented.

## Platform layers

- **A Windows smoke test with the TAP driver or the Wintun library
  present.** Both devices need a component the hosted runners do not
  install — the tap-windows6 driver in the store, `wintun.dll` on
  disk — so the layers prove themselves through their unit tests
  only. A runner that places either component would prove the
  adapter beyond the compile and unit checks.
- **IPv6 addresses on the Wintun fallback.** The TAP adapter assigns
  IPv4 and IPv6 addresses over `netsh`; the Wintun fallback assigns
  IPv4 through its library and skips IPv6 with a warning. The
  fallback needs the IP Helper entry API for the other family.

## Transport features

- **A peer-path merge probe.** The giant path probes the merge on the
  node's own address, and the local delivery always answers yes: the
  loopback segments nothing. A path between peers can refuse the
  merge — the veth underlay of `scripts/bench.sh` does — and the
  burst reassembly carries the frame anyway, one datagram per
  segment, so a refusal now costs receive events instead of the
  frame. The probe still gates the giant path, because a burst
  without the merge costs a receive event per segment; a probe the
  peers exchange at handshake would measure the path in use, and a
  refusal could fall the network back to the split.
- **Path MTU adaptation.** Derive the overlay MTU from the observed
  path MTU rather than the configured assumption.
- **Receive-window resynchronization.** A loss burst wider than the
  forward window leaves the session's receive side silent until the
  next rekey; a resynchronization probe on total candidate failure
  would close the gap. WireGuard shares the behaviour, and the
  periodic rekey bounds the outage.

## Giant-path coding

- **A single-pass, vectorised EVENODD encode.** The encode walks the
  data chunks once for the row parity `P`, once for the adjuster, and
  once per diagonal block for `Q`, so the send side pays several
  passes over every byte. One pass that folds each chunk into both
  parities, vectorised over the blocks, would cut the lossless cost
  of the parity — the throughput a clean path gives up for
  protection it cannot use.
- **Parity profiles.** The scheme is fixed by the data chunk count —
  the segment header validation rejects any other — so every burst
  carries parity and every clean path pays for it. A profile knob
  that selects no parity for a datacentre underlay, or four parities
  for a lossy wide-area one, changes the scheme the header
  validation ties to the chunk count and needs a protocol revision;
  the default profile keeps the adaptive mapping.
- **In-order delivery of completed bursts.** The reassembly ring
  delivers frames in completion order, and the counter window's
  backward span bounds how far behind a late burst still opens —
  plain packets interleaved with giant ones advance the highest and
  narrow that span below the window count. A bounded hold that
  delivers completed bursts in seal order would keep the counter
  guess monotone for burst traffic; whether the inversion the ring
  leaves behind measurably hurts upper layers decides the item.
- **Correlated-loss benchmarks.** The scheme thresholds rest on an
  independent per-segment loss rate; real paths lose segments in
  bursts — queue drops, link flaps — where a contiguous block is
  what the parity deterministically recovers. Benchmarks with
  netem loss correlation, underlay MTUs below 1500 where the striped
  scheme carries frames the two-parity one cannot fit, and longer
  TCP runs would put numbers the thresholds can follow.
