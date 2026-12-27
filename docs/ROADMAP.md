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
  merge — the veth underlay of `scripts/bench.sh` does — and a giant
  data packet then dies as segments no receiver recombines, which the
  giant row of the overlay benchmark measures as the collapse it is;
  the offload mode carries its TSO super-frames the same way, so it
  shares the probe. A probe the peers exchange at handshake would
  measure the path in use, and a refusal could fall the network back
  to the split.
- **Path MTU adaptation.** Derive the overlay MTU from the observed
  path MTU rather than the configured assumption.
- **Loss-resilient giant frames.** A giant data packet is sealed whole
  and rides one UDP-GSO datagram, so one lost segment discards the
  whole frame and costs the receiver a full candidate-window walk.
  Options to evaluate: parity/FEC over the segments (one or two
  erasures recovered for a few percent of bandwidth), or a loss
  signal that falls the network back to split sub-frames when the
  underlay loses segments.
- **Receive-window resynchronization.** A loss burst wider than the
  forward window leaves the session's receive side silent until the
  next rekey; a resynchronization probe on total candidate failure
  would close the gap. WireGuard shares the behaviour, and the
  periodic rekey bounds the outage.
