# Changelog

All notable changes to this project are documented in this file. The
format follows Keep a Changelog; the project follows semantic
versioning.

## Unreleased

### Added

- Protocol specification: handshake, headerless data packets, roaming,
  and neighbour discovery replacement, in `docs/PROTOCOL.md`.
- `mlan-core` crate: frame compression, wire format, crypto, session
  and neighbour state, and the engine that drives them.
- `mlan` daemon: configuration, command line, TAP device and netlink
  integration on Linux, UDP transport, and timers.
- Unit tests over the protocol logic and an in-process integration
  test that runs two engines against each other over real UDP sockets.
- CI: formatting, lint, unit and integration tests, a kernel-level
  end-to-end test on Linux, and cross-platform build checks.
- Documentation set: architecture, configuration reference, security
  model, status, and roadmap.

### Fixed

- Data packets whose ciphertext collides with a control discriminator
  in their first byte are delivered instead of dropped: packets from
  an address with a session decrypt as data before control parsing.

[Keep a Changelog]: https://keepachangelog.com/en/1.1.0/
