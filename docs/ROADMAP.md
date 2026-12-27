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
- **Two-erasure parity for giant bursts.** One XOR parity segment
  recovers any single lost segment of a burst; two lost segments
  lose the frame. A second parity over GF(256) — two erasures
  recovered for another segment of bandwidth — needs a per-byte
  multiply on every giant send and a per-byte solve on the recovery,
  where the XOR parity costs one pass; the burst header already
  carries the scheme, so a second parity is a sender and receiver
  change alone.
- **Receive-window resynchronization.** A loss burst wider than the
  forward window leaves the session's receive side silent until the
  next rekey; a resynchronization probe on total candidate failure
  would close the gap. WireGuard shares the behaviour, and the
  periodic rekey bounds the outage.
