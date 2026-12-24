# Roadmap

This document lists the work items the MeshLAN maintainers accept as
planned. It is for a contributor picking up a next step. Items here are
not scheduled; `docs/STATUS.md` records what is implemented.

## Platform layers

- **IPv6 addresses on the Windows layer.** The Wintun layer assigns
  IPv4 addresses only; IPv6 needs the IP Helper entry API.
- **A Wintun smoke test with the library present.** The layer loads
  `wintun.dll` and runs its session; a CI job that places the library
  would prove the adapter beyond the compile check.

## Protocol hardening

- **Return-routability check for initiations.** A cookie exchange,
  in the style of WireGuard's cookie mechanism, would let a responder
  discard spoofed initiations before it pays for the ML-KEM
  decapsulation.
- **Source penalty after failed data decryptions.** A short-lived
  drop before the cryptographic work would blunt the spoofed-source
  amplification described in `docs/SECURITY.md`.
- **Neighbour entry reconciliation.** Remove kernel neighbour entries
  when a peer withdraws an address in a later handshake.

## Transport features

- **A peer-path merge probe.** The giant path probes the merge on the
  node's own address, and the local delivery always answers yes: the
  loopback segments nothing. A path between peers can refuse the
  merge — the veth underlay of `scripts/bench.sh` does — and a giant
  data packet then dies as segments no receiver recombines, which the
  giant row of the overlay benchmark measures as the collapse it is.
  A probe the peers exchange at handshake would measure the path in
  use, and a refusal could fall the network back to the split.
- **Path MTU adaptation.** Derive the overlay MTU from the observed
  path MTU rather than the configured assumption.
- **Receive-window resynchronization.** A loss burst wider than the
  forward window leaves the session's receive side silent until the
  next rekey; a resynchronization probe on total candidate failure
  would close the gap. WireGuard shares the behaviour, and the
  periodic rekey bounds the outage.
