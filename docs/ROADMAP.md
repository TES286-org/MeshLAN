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
- **Carry the handshake below the wire budget.** The initiation and
  the response of the hybrid key agreement each span about 1.3 KB on
  the wire — past the path budget an underlay MTU at the IPv6 minimum
  of 1280 bytes (RFC 8200 section 5) leaves. The sender's transport
  segments them with UDP GSO like any oversized datagram, and a
  receiver whose path merges nothing sees halves no parser accepts,
  so the session never comes up; the data plane crosses such a path
  fine, because the burst form never depends on the merge. The
  control plane needs the same independence: a fragmentation of the
  control messages the receiver reassembles, or a handshake that
  fits the budget. The loss benchmark of `crates/mlan/benches/loss.rs`
  found this on its 1280-byte cells.
- **Path MTU adaptation.** Derive the overlay MTU from the observed
  path MTU rather than the configured assumption.
- **Receive-window resynchronization.** A loss burst wider than the
  forward window leaves the session's receive side silent until the
  next rekey; a resynchronization probe on total candidate failure
  would close the gap. WireGuard shares the behaviour, and the
  periodic rekey bounds the outage.
- **An idle keepalive option.** A session refreshes its NAT binding
  with the periodic handshake, but a peer behind a NAT with no
  session sends nothing: its binding expires, and the peer that
  wants to reach it waits for its next outbound frame. An optional
  rate-limited initiation on an idle sessionless peer — the
  persistent keepalive of the WireGuard configuration — would hold
  the binding for a spoke that only receives.
- **DSCP passthrough to the underlay.** The underlay datagram leaves
  its type-of-service byte at zero, so the DSCP marking of the
  encapsulated IPv4 or IPv6 packet dies at the tunnel. Copying the
  inner marking onto the outer datagram — one field of the send
  controls the transport layer already builds — lets a QoS domain on
  the path see the flow's class; WireGuard carries its inner marking
  the same way.

## Giant-path coding

- **Pacing a burst's segments.** One UDP-GSO send pushes up to
  sixty-four path-MTU datagrams back to back, and a shallow queue at
  a rate step-down — the home router of a wide-area path, the
  active queue management on it — drops the tail of the burst: a
  contiguous loss block the parity then eats, on a path whose loss
  rate the sender chose none of. A measurement against a shaped
  bottleneck, then a pacing that spaces the segments of one burst
  across its own serialisation time, would trade a sliver of latency
  for the arrival spacing the queue needs.
- **A parity profile the path picks.** The profiles are static
  configuration while the path's loss rate is observable: the
  reassembly counters the engine states already carry the frames the
  parity recovered and the windows the bounds retired, so a sender
  that reads its path could pick the profile that covers it — none on
  a fraction of a percent, resilient on a lossy one. The receiver
  accepts every profile's schemes, so the sender decides without a
  handshake word; `docs/PERFORMANCE.md` states the avenue.
- **Parity across bursts.** The burst form protects one burst alone,
  and a loss run longer than its parity count eats it whole — the
  correlated models of the loss benchmark show runs. Stripes that
  span neighbouring bursts would recover the runs at the price of
  holding a burst until its stripe completes, and the receiver's
  window policy — one burst per window today — is the design work;
  `docs/PERFORMANCE.md` states the avenue.
- **Zero-copy sends.** The send path hands the kernel one sealed
  buffer per datagram, and a giant burst is sixty kilobytes the
  kernel copies out of userspace. A `MSG_ZEROCOPY` send trades the
  copy for a completion notification; the daemon-throughput
  benchmark prices the copy today, so it decides the trade without
  new machinery; `docs/PERFORMANCE.md` states the avenue.
