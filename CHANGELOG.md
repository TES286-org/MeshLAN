# Changelog

All notable changes to this project are documented in this file. The
format follows Keep a Changelog; the project follows semantic
versioning.

## Unreleased

### Fixed

- A rekey no longer drops the traffic around it. The responder of a
  rekey installs the fresh session while the initiator keeps sealing
  under the replaced keys, and those packets used to fail every
  counter candidate, spend the endpoint's failure allowance within
  milliseconds at line rate, and engage the one-second penalty that
  drops everything — a full second of traffic lost per rekey. The
  replaced session now stays valid for receive until an overlap
  elapses that covers the peer's full retry budget plus the span to
  its next periodic handshake, and its burst lane travels with it, so
  the frames and giant bursts in flight under the old keys deliver
  through the session that sealed them.

### Changed

- A reassembled burst opens at the counter its burst id names. The id
  is the handshake token's first four bytes plus the counter of the
  sealed packet the burst wraps, so the receiver derives the counter
  from the authenticated id and opens the reassembled packet in one
  attempt instead of the counter-window walk. A burst that completes
  far behind the interleaved plain traffic of its session — further
  than the backward window, which the walk would need to cover it —
  now delivers instead of dropping despite complete reassembly, and
  the re-delivery of a burst stays refused by the reassembly ring's
  id memory rather than the window's bitmap. A plain packet keeps
  the walk; the burst path no longer bounds how far behind a
  straggled burst may complete, so the ring's count and byte bounds
  size reassembly memory alone.
- The reassembly bounds grow under the peer's own pressure. They
  start at the fixed defaults — sixteen windows, two megabytes, a
  twenty-millisecond grace — and an eviction doubles the window count
  or the byte budget that fired, a grace expiry doubles the grace,
  each up to a hard limit of sixty-four windows, eight megabytes, and
  one hundred sixty milliseconds. The growth happens before the
  eviction, so the burst that exposed the pressure keeps its window,
  and the limits hold the memory a whitelisted peer can pin. The
  bounds live with the peer's reassembly counters and outlive its
  session replacements; the lane of a replaced session shares them
  through the receive overlap.

### Added

- A metrics endpoint: a top-level `[metrics]` section names an address,
  and the daemon serves the reassembly counters of every network on it
  in the Prometheus text format — the counters the one-minute summary
  states, labeled by interface and peer, plus the open windows as a
  gauge. The engine loop publishes a snapshot on every tick that moved
  one; a scrape answers with the latest. A missing section serves
  nothing, and the endpoint serves GET requests only.
- The session keepalive: a data packet of the bare marker form — no
  group destination, no offload header, a zero EtherType, no payload,
  a form no frame takes — that carries nothing but the authentication
  of the session's keys. The initiator of a handshake sends one when
  it installs the session, which proves to the responder at once that
  the response arrived; until the proof lands, the responder keeps
  sealing under the session the fresh one replaced, whose keys the
  peer demonstrably holds.
- The stored response: a retry of the initiation that produced the
  session a responder holds gets the same response bytes again, so a
  response a lossy path lost costs one retry period, not the next
  periodic handshake. The retry names a handshake the responder
  verified and answered in full, so the answer re-spends no allowance
  and does no cryptographic work.
- Rekey regressions on the daemon path: a numbered stream of six
  hundred frames crosses three rekeys of a two-second period over the
  real sockets and arrives whole and in order, and a stream of giant
  frames crosses a one-second rekey period under a reordering netem
  loopback and loses nothing — the netem test needs the rights `tc`
  needs and returns without them, like the reorder test before it.
- A performance document: where the data path spends its cost — the
  cipher, the burst form, the syscalls, the scheduler — what a real
  underlay does to the overlay, with the RFC, ITU, and kernel
  citations for each impairment and the mechanism that answers it,
  and the optimization avenues that remain, each with the measurement
  that decides it. The roadmap carries the accepted items the document
  distills.
- A reorder test on the real socket path: two daemons over the
  loopback under `tc netem` at a delay past the old reassembly grace,
  a stream of giant frames whose whole bursts arrive behind their
  successors, reordered at a quarter and a half. The test needs the
  rights `tc` needs and prints a line and returns without them, so
  the unprivileged test job skips it; inside a user network namespace
  it runs the whole kernel path and loses nothing.
- A reorder measurement in the kernel end-to-end test: the giant-mode
  TCP transfer runs under a reordering netem on the underlay — the
  loopback holds each burst and releases a share early — and the
  script prints the retransmitted share of the overlay's TCP
  segments, the number that decides whether a delivery hold for
  completed bursts is worth its delay. On the runner's first runs the
  transfer of 64 MB arrived intact at gigabit rates under a quarter
  and half of the bursts released early, with under two percent of
  the segments retransmitted: the reordering window of RFC 8985
  absorbs the completion-order inversion, the hold buys nothing
  measurable, and the roadmap item leaves with its answer.
- A loss-path benchmark (`cargo bench -p mlan --bench loss`): two
  complete daemon loops over loopback UDP through a seeded userspace
  wire that drops each segment of the burst form under a chosen loss
  model — independent per-segment loss, the decision-repeat
  correlation of netem, or contiguous Gilbert-Elliott runs — across
  the underlay MTUs 1500, 1400, and 1280, every parity profile, and
  2 KB, 10 KB, and 55 KB frames. The delivery ratio of each cell is
  the number the parity thresholds answer to; the daily benchmark
  workflow runs it. Building it surfaced a control-plane limit the
  roadmap now carries: the handshake messages of the hybrid key
  agreement exceed the path budget of an underlay MTU at the IPv6
  minimum, and a path without the receive-offload merge cannot carry
  them.
- Parity profiles: the `parity` setting of `[underlay]` picks what a
  giant path spends on erasure cover — `adaptive` (the default) keeps
  the size-to-parity mapping, `none` sends every burst without parity
  for a clean path, and `resilient` sends the four-parity striped
  form at every burst size it covers for a lossy one. No parity buys
  the widest giant MTU — the burst spends nothing but a header per
  segment, so the sixty-fourth data chunk of the kernel's segment
  limit rides — and resilience halves the unrecoverable probability of
  the adaptive mapping at the cost of a narrower one. The receiver
  accepts the schemes every profile may pick, so peers of different
  profiles exchange bursts without a handshake word about it. The
  protocol version is 6, so peers on different versions complete no
  handshake and no session mixes the forms.
- Loss-resilient giant frames: a data packet beyond the underlay path
  budget travels as a segmented burst — a 20-byte header per segment
  that a per-direction session key authenticates with one AES block,
  and adaptive parity — so the receiver reassembles from whatever
  runs of segments arrive, merged by the receive offload or one
  datagram each. A short burst adds one XOR parity, a medium one two
  EVENODD parities, and a long one four striped EVENODD parities over
  two interleaved groups, so any contiguous lost block up to the
  parity count recovers and the expected frame loss stays below the
  single-segment loss rate at ordinary loss rates. A bounded ring of
  decode windows per peer reorders bursts by burst id: at most sixteen
  unfinished bursts within a two-megabyte budget stay open for a
  five-millisecond grace, so a straggler of an older burst completes
  its own window instead of dying at a newer burst's boundary, while
  ids without a window — older stragglers, duplicates — stay ignored;
  a session replacement clears the ring. A merged
  datagram may carry the tail of one burst and the head of the next,
  or equal-sized segments in arrival order; the receiver walks every
  run it carries in order and the next burst starts at its verified
  header. The burst form
  names itself before any tag attempt, so a merged burst never pays
  the candidate walk, and a data packet whose ciphertext starts with
  the magic byte falls through to the data attempt unchanged. The
  kernel limits the form — at most 64 segments per UDP-GSO send, the
  whole burst below the 16-bit IP length boundary with the giant
  headroom — which lowers the giant overlay MTU cap to 60955 over an
  IPv4 underlay of 1500 bytes and 60115 over IPv6. The protocol
  version is 5, so peers on different versions complete no handshake
  and no session mixes the forms.
- An end-to-end test carries a 60 KB frame through two full daemon
  loops over real UDP sockets as one burst.

### Changed

- The EVENODD parity encode folds into one pass over every data chunk.
  A column's rows land on the diagonal parity in two straight runs —
  one from the column's offset upward, one wrapped past the prime from
  zero — so one read of the source folds into the row parity, both
  runs of the diagonal parity, and the adjuster the missing diagonal
  needs. The XOR helpers move eight bytes per step, and the weighted
  tail bytes read compile-time GF(256) tables. The build of a 60 KB
  burst costs about half the time the multi-pass encode took, and the
  parities on the wire stay byte for byte what the formulas define.
- The receive window drops re-delivered duplicates instead of
  decrypting them. The bitmap of accepted counters keeps the
  candidate walk off the counters the session has delivered, and a
  packet that fails every unmarked candidate is dropped — the window
  never tests a used nonce twice, a replayed packet reaches no
  interface, and a duplicate costs the one walk a forgery pays
  instead of a second walk over the accepted counters. Reordered
  packets still open: their counters sit below the highest unmarked,
  and the backward candidates cover them.
- The interface offload mode takes the giant path for TSO super-frames
  whenever the underlay probe records the merge. The daemon caps the
  device's GSO size at the giant overlay MTU and seals the whole
  super-frame as one data packet even with the derived MTU; a path
  without the merge keeps the split sub-frames.
- Interface frames and writes cross the platform channels in bursts:
  the Linux and macOS readers hand a whole drain over as one batch, the
  engine loop receives frame bursts directly and sends the frames of
  one turn to the writer as one batch, and the Linux and macOS writers
  hold writability across a batch. The macOS reader moves each parsed
  frame out of the BPF read without the per-frame clone.
- Data packets drop Ethernet padding and the FCS from the compressed
  payload. The sender trims IPv4, IPv6, and ARP frames to the length
  their headers state; the receiver rebuilds the Ethernet header and
  zero-pads the frame to the 60-byte minimum without a trailing FCS,
  and the Wintun fallback strips that padding before handing an IP
  packet to the layer-3 adapter. The outer AES-GCM tag authenticates
  the transmitted bytes. GSO super-frames and protocols whose length
  a frame does not state travel whole. The protocol version is 4, so
  peers on different versions complete no handshake and no session
  mixes the two forms.
- The Linux TAP reader takes its frames in pooled slots. The shared
  buffer pool that serves the underlay receive batches now serves
  the reader: `readv` splits the virtio net header into a stack
  buffer and the kernel writes the frame in place into the slot, so
  a frame crosses without a scratch-buffer copy or allocation. The
  daemon returns the frames of an event to the pool in a batch with
  one wake, and the pool caps the read slots at two read budgets.
- The receive pool fills a whole batch and returns a whole event's
  buffers under one lock and one wake, instead of locking a channel
  receiver between receive tasks and waking per returned buffer. A
  receive task at the cap waits for a returned slot, which keeps a
  backlogged queue bounded.
- The Linux send groups fill their reusable scatter-gather
  structures directly from the family's datagrams, without the
  per-batch grouping vectors, and a partial `sendmmsg` resumes at
  the first datagram the kernel did not take.
- The Linux TAP writer keeps its drain queue in the writer task
  across passes, so filling a burst to the write budget costs no
  allocation per pass.
- The daemon builds its tokio runtime with one worker thread, and
  the daemon-path benchmark mirrors it. The engine is single-threaded
  per network, so a channel handoff between its tasks stays on one
  thread instead of waking another worker.
- The Linux send groups reuse their scatter-gather structures. One
  `sendmmsg` call built its message headers, address slots, and
  segmentation controls fresh — four allocations per group, per
  chunk, per retry — which the structures now carry across calls in
  the socket set and refill per group.
- The Linux receive path hands the datagrams over in the slots they
  arrived in. The batched receive copied every datagram out of its
  fixed buffer — one allocation and one copy per datagram — because
  the buffer had to serve the next burst. The slots now come from a
  pool: the slot a datagram landed in crosses to the engine loop as
  the datagram's own storage, and the loop returns it once the event
  is processed. The pool caps how many slots exist and a receive
  task at the cap waits for a return, which keeps a queue backlog
  from holding unbounded memory. The other platforms keep their
  per-datagram copy.
- The receive path decrypts the datagram where it arrived. The open
  copied the packet into a session scratch buffer per candidate and
  the decompressed form owned a copy of the payload, so a delivered
  packet paid three copies and two allocations beyond the cipher. The
  cipher verifies the tag before it applies the keystream — a
  rejected candidate touches nothing — so the candidates now share
  the datagram's own bytes, the decompressed form borrows the
  plaintext, and the reconstructed frame is the one copy the receive
  path makes. The micro benchmark of the open drops by a quarter on
  a full-MTU packet.
- The receive window tries the counters nearest the expected one
  first. A reordered packet used to walk the whole forward window
  before the backward one — a duplicate of the highest accepted
  counter cost 66 authentication attempts — so a single swap on the
  underlay multiplied the receive cost by an order of magnitude. The
  candidates now alternate one step forward and one step backward
  from the expected counter, which puts every reorder and duplicate
  within a handful of attempts; the windows and their acceptance
  sets stay the same.

### Fixed

- The single-pass EVENODD encode built a slice backwards on a tail
  chunk that ends before the row its column places on the missing
  diagonal — the stride the giant path uses at a 1500-byte underlay
  meets the shape just past forty-five kilobytes — and the panic cost
  the frame and a daemon worker. The chunk holds the sealed packet's
  implicit zero padding at that row, and a zero block changes neither
  parity, so the encode skips it; two sweeps of every EVENODD and
  striped data count with the short tails now build, rebuild the lost
  tail through the row parity, and rebuild an interior chunk through
  the diagonal parity alone.
- The reassembly grace ran from a window's first arriving segment, so
  a path that spread one burst over more than the grace — reorder at
  a five-millisecond delay sat exactly on the five-millisecond grace
  — released the window while its stragglers were still in flight and
  lost the frame whole. The grace now runs from each arriving
  segment, so a spread burst reassembles while the gaps between its
  arrivals stay inside the grace, and a span bound of one second
  retires a window that arrivals keep renewing forever.
- A burst whose every segment arrived behind a newer burst lost the
  frame silently: its id was never the newest when its first segment
  landed, so no window ever opened and every segment stored nothing.
  An id within the stale reopen distance behind the newest now
  reopens a window of its own — bounded by the same count and byte
  budget as any opening — and the ids of reassembled bursts sit in a
  direct-mapped memory one slot deeper than the reopen distance, so
  the duplicate of a completed burst stays ignored for exactly as
  long as its segments may still reopen one, whatever else completes
  around it. Every drop the reassembly ring makes now names its
  reason in the log.
- The GSO split of a super-frame on a path without the merge built
  sub-frames no receiver accepted: each carried the IP length and the
  partial transport checksum of the whole super-frame, and repeated
  the super-frame's TCP sequence number, identification, and FIN and
  PSH flags. The split now rewrites the IP length, the IPv4 header
  checksum, and the full TCP checksum per sub-frame, advances the
  sequence number past the body the earlier sub-frames took, clears
  FIN and PSH on every sub-frame but the last, advances the IPv4
  identification by one per sub-frame, and refuses to split a
  super-frame that carries a SYN segment, following the kernel's GSO
  segmentation, RFC 793, and RFC 8200 section 8.1, so the receiver's
  GRO merges the sub-frames back.
- The giant overlay MTU capped at the largest IP datagram exactly:
  a datagram that fills the whole 16-bit length dies silently on
  aggregation layers between the two ends, where no probe of the
  endpoints sees it. The cap now keeps a headroom of 128 bytes below
  the boundary.
- The TAP reader's buffer truncated the largest TSO super-frame the
  kernel hands over in place. The buffer now covers the super-frame
  plus its virtio net header.
- The micro-benchmark workflow failed before any measurement ran:
  `cargo bench --workspace` also runs the unit-test binaries, whose
  libtest harness rejects criterion's `--quick`. The workflow now
  selects the bench target alone.
- The userspace-WireGuard step of the benchmark workflow cloned a
  dead import path and skipped the test; it now clones the repository
  mirror and builds the binary.
- A saturated underlay could lose a whole send group to `ENOBUFS` and
  a gap past the counter window silenced the session until the next
  rekey. The send retries a refused group a bounded number of times,
  and the sockets carry deeper buffers, which the Linux bind raises
  past the kernel's per-socket clamp under the capability the daemon
  holds anyway.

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
- IPv4 and IPv6 underlays, including a dual-stack bind: one UDP socket
  per family shares the network's port, a datagram leaves on the
  socket of its destination's family, and roaming may cross families.
  The overlay MTU follows the largest per-family header budget of the
  addresses in use, and configurations whose peer endpoints name an
  unbound family are rejected.
- Several networks per daemon process: a `[[network]]` array names
  independent overlays, each with its own interface, port, peers, and
  key material, and the daemon starts them all or none.
- Broadcast and multicast transport: frames other than neighbour
  discovery travel the overlay in a group form that carries the
  destination MAC inside the encrypted packet. Each node floods one
  packet per session it holds, drops the frames the local kernel
  reflects back, and never re-forwards frames that arrived over the
  overlay. Protocols such as DHCP and mDNS now work across the
  overlay; see `docs/PROTOCOL.md` for the form and the loop rules.
- Batched underlay IO on Linux: `sendmmsg` carries the datagrams of
  one engine event in groups of up to 32 per family, and `recvmmsg`
  fills a receive batch per readiness, so a burst of traffic costs a
  constant number of syscalls. The TAP reader drains every queued
  frame per readiness and the TAP writer drains the queued frames per
  writability. The other platforms keep one call per datagram behind
  the same interface.
- Offload metadata in data packets: a frame with a nonzero virtio net
  header travels in a marker-prefixed form that carries the 10-byte
  header, so a partial checksum or a GSO marking survives the
  crossing; the unmarked form stays `EtherType` plus payload. The
  protocol version rises to 2, so a handshake of one version refuses
  the other rather than mixing forms.
- Giant frames: a data packet beyond the underlay path budget travels
  through the UDP-GSO path when the underlay merges segments — the
  daemon probes the merge at start-up — and a GSO super-frame on a
  path without the merge travels as budget-sized sub-frames the
  receiving kernel merges back with its receive offload. A jumbo
  frame without GSO metadata on such a path is dropped instead of
  fragmented.
- The Linux TAP device in the virtio mode: `interface.offload` brings
  `IFF_VNET_HDR`, the little-endian header convention, and the
  checksum and TSO offloads to the device; the reader strips the
  10-byte header into the offload metadata and the writer prepends it
  in one `writev` call. The start-up probe for the giant path sends a
  segmented datagram to the socket's own address and reads back
  whether the path merged it, and the overlay MTU is clamped to the
  giant cap when a configuration asks for more.
- Benchmarks: `scripts/bench.sh` measures one TCP stream across the
  overlay against the loopback copy baseline, a veth pair, gretap,
  vxlan, kernel WireGuard, the userspace WireGuard when installed, and
  MeshLAN plain, offload, and giant modes, and the daily `benchmark`
  workflow runs it and the criterion micro benchmarks of the seal and
  open paths. The candidate walk of the receive window no longer
  allocates the candidate vector per packet.
- The macOS and Windows interface layers, one real layer-2 device
  each. macOS crosses a pair of the kernel's fake Ethernet interfaces
  — the driver-specific peer command of `bsd/net/if_fake.c` — with
  the public end carrying the overlay's MAC, addresses, and routes
  and the address-less service end carrying the daemon's I/O: one
  BPF read drains every frame the store holds — a batch, where the
  `utun` device gave one packet per read — and one `AF_NDRV` write
  injects each frame the engine queued. Windows opens the TAP adapter
  of the `tap-windows6` driver, a real Ethernet adapter: the daemon
  finds it by the connection name, creates one through the setup API
  when the driver is installed, applies the configured MAC through
  the driver's registry keyword and one adapter restart, and assigns
  IPv4 and IPv6 addresses over `netsh`. Without the driver the layer
  falls back to the Wintun adapter — a layer-3 TUN device — through
  `mlan::platform::packet_device`: the Ethernet header is synthesized
  around every packet from the next hop of the kernel routes that
  point at the adapter and stripped on the way back, the fallback's
  interface MAC is synthetic, and the overlay between peers stays
  layer 2 either way. The layers carry unit tests that run on their
  targets in the cross-platform CI job, and the fallback assigns IPv4
  addresses only.
- A criterion benchmark of the daemon path: two drive loops over
  loopback UDP sockets and mock interfaces measure the payload rate
  without the platform device. A run that loses datagrams ends at a
  bounded silence, and the rate covers the frames that crossed.
- Return routability for initiations, in the style of the WireGuard
  cookie exchange. Every initiation ends with an address tag — an
  HMAC keyed by the responder's identity over the message — that
  costs one HMAC to check and drops every message not addressed to
  the node before any cryptographic work. A source that presents no
  cookie spends a per-address allowance of sixteen initiations and a
  global budget of sixty-four per second; past either, the responder
  answers with a cookie reply sealed under the address tag, and only
  a source that receives it completes the handshake. The initiator
  keeps the cookie for two minutes and the responder remembers it for
  twice that, so a later handshake under load carries a valid cookie
  tag and skips the round. The protocol version rises to 3.
- A source penalty after failed data decryptions: a packet from a
  session's endpoint that decrypts as no data and parses as no
  control message is the work of nobody the engine knows, and each
  cost the receiver a window's worth of failed AES-GCM tags.
  Thirty-two of them from one endpoint skip the data attempt for one
  second; the control parse still runs, and a delivered packet or a
  fresh session clears the count.
- Neighbour entry reconciliation: a peer that withdraws an address in
  a later handshake — by restarting with a shorter address list —
  takes its kernel neighbour entry with it, over netlink on Linux
  and from the packet-device index on the layer-3 platforms.

### Fixed

- A configuration file without a `[session]` section no longer gets a
  zero re-handshake interval: the derived `Default` of the section
  zeroed every timer, so the engine replaced each session on every
  timer tick, and the frames in flight died under stale keys. A
  missing section now takes the documented defaults, and an explicit
  zero interval or retry period is refused.
- A MAC address that changes on the interface under the daemon no
  longer strands the overlay: udev's link policy rewrites the address
  of a freshly created TAP device, and peers kept reconstructing
  frames with the previous MAC, so every frame died at the receiver.
  The platform layer now watches the device address, and the engine
  redeclares a change with an immediate handshake; until that lands,
  the frames in flight are lost and upper layers retransmit them.
- The kernel-level test runs both of its nodes on one host, so the
  kernel dropped the arriving overlay packets as martian local
  sources and silenced the IPv4 probes; the test enables
  `accept_local` and a loose reverse-path check for its duration,
  restores both afterwards, and dumps the daemon logs, the counters,
  and the interface state on any failure.
- Data packets whose ciphertext collides with a control discriminator
  in their first byte are delivered instead of dropped: packets from
  an address with a session decrypt as data before control parsing.

### Changed

- Updated the cryptographic dependency stack: `aes-gcm` 0.11,
  `ed25519-dalek` 3, `hkdf` 0.13, `hmac` 0.13, `sha2` 0.11, and the
  dev-only `rand` 0.10; the code no longer uses interfaces those
  releases deprecate, and the minimum supported Rust version follows
  the new stack (`rust-version` in `Cargo.toml`).
- Updated the GitHub Actions used by the workflows to their current
  major versions.
- The engine takes one event per underlay receive burst and one per
  interface drain, keeps its outgoing datagram group across events,
  and dispatches each datagram from an endpoint map whose entries the
  roaming paths keep current. The interface forwarder batches the
  frames the reader queued into one engine event, so a burst of
  overlay traffic costs one channel hop and one clock reading per
  batch instead of per frame.
- The traffic key keeps its AES-256 key schedule from handshake time.
  The seal encrypts in place with the tag in the reserved tail, and
  the open decrypts one copy of the packet in place across the
  candidate counters, so the data path builds no cipher schedule per
  packet and copies the ciphertext once.
- The packet-device platforms synthesize the frame's destination from
  the route's next hop, not from the packet's destination address. A
  kernel with a layer-2 device resolves the next hop before it writes
  a frame — the gateway of the covering route, or the destination
  itself on a direct route — and the adaptation now does the same:
  each platform reads the kernel routes that point at the device into
  a shared table (the routing `sysctl` on macOS, the IP Helper table
  on Windows, refreshed once a second) and maps the hop through the
  neighbour index. A routed next hop such as
  `192.168.1.0/24 via fe80::abcd` now reaches the peer that declared
  `fe80::abcd` with the destination intact, so the far side routes or
  forwards the packet, where the address-keyed synthesis dropped it.

[Keep a Changelog]: https://keepachangelog.com/en/1.1.0/
