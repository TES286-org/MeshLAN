# Roadmap

This document lists the work items the MeshLAN maintainers accept as
planned. It is for a contributor picking up a next step. Items here are
not scheduled; `docs/STATUS.md` records what is implemented.

## Platform layers

- **Windows interface layer.** Wrap a layer-3 device, synthesize the
  Ethernet header, and declare the synthesized MAC in handshakes. The
  pure engine needs no change: a frame is an EtherType plus payload
  either way.
- **macOS interface layer.** Same approach over a `utun` device.
- **Static neighbour entries on layer-3 platforms.** Decide whether the
  layer-3 platforms need proxy answers at all, since the operating
  system has no ARP for the device.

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

- **Path MTU adaptation.** Derive the overlay MTU from the underlay
  family and the observed path MTU rather than the configured
  assumption.
- **Broadcast transport with loop avoidance.** Carry broadcast frames
  across the overlay for DHCP-style protocols without a forwarding
  loop.
- **IPv6 underlay.** Bind the UDP socket on IPv6 and account for the
  larger outer header in the overlay MTU.
