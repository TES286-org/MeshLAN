# Performance and the real paths

This document states where the data path spends its cost, what a real
underlay does to the overlay, and which optimizations remain. It is for
a contributor choosing the next optimization and for an operator
reading what their network will do to the tunnel.
`docs/BENCHMARKS.md` explains how every number below is measured;
`docs/PROTOCOL.md` specifies the mechanisms this document names;
`docs/ROADMAP.md` lists the accepted work items. The numbers stay in
the benchmarks — this document carries the shape of the costs, the
citations for the claims, and the avenues worth measuring.

## Where the cost sits

A byte crosses the overlay through four costs: the cipher that seals
it, the form that carries it, the syscalls that move it, and the
scheduler hops between the pieces. Which one dominates depends on the
frame size, and `docs/BENCHMARKS.md` measures the balance directly.

**The cipher.** Every byte runs through AES-256-GCM before the wire.
The RustCrypto crates behind `mlan_core::crypto` run the counter pass
on the AES hardware path of the target, and the benchmarks profile the
offload and giant modes as dominated by the cipher. The practical
consequence: on a host with hardware AES, the cipher is a per-byte
floor no batching removes, and a host without it is the wrong host for
a multi-gigabit overlay.

**The form.** A frame near the underlay path budget travels as one
sealed datagram. A giant frame travels as a burst of wire-sized
segments, each with its twenty-byte header, plus the parity segments
the network's profile picks — `mlan_core::burst` states the shapes.
The parity costs encode time at the sender and reassembly memory at
the receiver, and the single-pass EVENODD encode walks every data
chunk once, so the encode is a small multiple of one memory pass over
the frame, not the several passes the multi-pass form took.

**The syscalls.** One `sendmmsg` carries a whole group of datagrams
and one `recvmmsg` fills a whole receive batch — `mlan::transport`
batches both directions, and the giant path hands one UDP-GSO
datagram to the kernel, which segments it on the egress path
(the kernel documents UDP segmentation offload as distinct datagrams,
not IP fragments). The syscall count per byte falls with the frame
size, which is why the giant mode exists.

**The scheduler.** Every datagram crosses the channels between the
receive tasks, the engine, and the interface writer, and every frame
crosses them back. The daemon runs one worker per network, so the hops
are queue operations on one core, not cross-core wakeups; a host that
steers the underlay flows across cores still lands every flow of one
network on its worker, because one socket set feeds one engine.

## What a real underlay does

The impairments below are the normal behaviour of real paths, not
failure. Each one names what it does to the overlay and which
mechanism answers it today; the avenues that follow cover what
answers nothing yet.

### Reordering

A path reorders whenever two of its segments race: per-packet
multipath spreads one flow across links of different delay
(RFC 2991 collects the behaviour under multipath routing), queue
management that empties in bursts reorders whatever it holds
(RFC 8290), and a wireless hop reorders inside its aggregation. The
IETF defines the measurement — reordering has a metric of its own, the
reordering extent (RFC 4737) — precisely because paths do it.

What reordering does to the overlay depends on the frame size. A
plain datagram carries its counter and opens wherever it lands. A
burst is many segments: they arrive spread, behind the segments of
the bursts after them, or — when the delay takes a whole burst — the
entire burst lands behind its successors. The receiver answers with
the decode-window ring of `mlan_core::engine`: a segment of a burst
an open window holds fills its window and renews the grace of its
arrival; an id within the stale reopen distance behind the newest
opens a window of its own, so a whole delayed burst reassembles. The
reassembly counters of the engine state how often a path exercises
each answer.

The bounds the ring runs under are not fixed. They start at the
defaults — sixteen windows, two megabytes, a twenty-millisecond grace
— and grow when the peer's own traffic says a default is short: an
eviction doubles the window count or the byte budget that fired, and
a grace expiry doubles the grace, each up to a hard limit of
sixty-four windows, eight megabytes, and one hundred sixty
milliseconds. The growth happens before the eviction, so the burst
that exposed the pressure keeps its window, and the limits hold the
memory a whitelisted peer — the only sender whose segments pass a
lane's tag — can pin, the ceiling `docs/SECURITY.md` states. A
gigabit path that delays a burst thirty milliseconds behind its
successors holds about sixty in flight, which is what the window
limit covers; a rekey keeps the bounds with the peer, because a
path's reordering outlives any one session, and the lane of the
replaced session shares them while the receive overlap holds it —
doubling the ceiling for the overlap's duration, which is the price
the security document states.

The counters state the segment-level receive path too. The wire order
of a burst puts its parity segments ahead of its data chunks, and a
path that merges nothing hands the engine one datagram per segment,
so a burst completes as soon as its parities plus its leading data
chunks rebuild the tail: the `recovered` counter names those
completions, and the data chunks that arrive after one count as
`duplicates`. A path that merges — the receive offload of the giant
form — hands the whole burst over at once, so a clean burst counts
neither. The `[metrics]` endpoint of `docs/CONFIGURATION.md` serves
these counters to a scraper, labeled by interface and peer, so a path
reads without a log or a benchmark rig.

### Bursty loss

Real paths lose packets in runs, not at independent flips: a wireless
hop loses the tail of an aggregation burst, a rate step-down drops a
queue's worth, and the Gilbert-Elliott
model — the two-state chain of good and bad periods — names the shape;
the ITU adopts it as the loss model of its IP impairment test model
(ITU-T Rec. G.1050; the model itself: Gilbert 1960, Elliott 1963). The
loss benchmark of `crates/mlan/benches/loss.rs` drives the burst path
under independent loss, the correlated model of `tc netem`, and
contiguous Gilbert-Elliott runs, so every claim about what parity
covers has a matrix behind it.

The parity of a burst covers at most its parity count of lost
segments per group: the XOR form recovers one, the two-parity EVENODD
form two, the striped form two per group with four across the burst.
Independent loss at the per-segment rates the profiles admit stays
under the bound; a loss run longer than the parity count eats parity
without recovery, and the correlated models lose runs, so the bursty
regime is the one the profile choice — `underlay.parity` — trades
wire cost against.

### Delay and its spread

A queue that grows under load delays the packets behind it, and the
growth and drain spread one burst's segments over time
(RFC 8290 names the growth bufferbloat). The overlay answers by
measuring the reassembly grace from each arriving segment: a spread
burst reassembles while the gaps between its arrivals stay inside the
grace, and the span bound retires a window that arrivals keep renewing
without completing. The grace needs no configuration because it adapts
to the path's own spread — an arrival pattern with tight gaps holds
its window open as long as it keeps arriving.

### The MTU budget

The underlay MTU is a configuration assumption, and the path can
disagree with it: a path that carries PPPoE leaves 1492 bytes where
the configuration assumed 1500 (RFC 2516 caps the PPP MTU at 1492), a
nested tunnel stacks its own headers (RFC 4459 collects the costs),
and a path that answers an oversized datagram with silence
instead of an ICMP error blackholes it (RFC 2923 collects the
behaviour; RFC 8899 defines the packetization-layer probing that
learns the path MTU without trusting ICMP). The overlay carries an
inner Ethernet frame, so a blackhole costs the overlay its packets
whole — the roadmap carries the PMTU adaptation as an accepted item.

### NAT and firewall state

A NAT or a firewall pins a UDP mapping with a timeout, and the
binding expires when no packet refreshes it. RFC 4787 states the
behavioural requirement: a NAT's UDP mapping timer must not expire in
less than two minutes (its REQ-5) and carries five minutes as the
recommended default (its REQ-5c), and a receiver that answers only
after its mapping expired cannot be reached until it sends again. The
session's periodic handshake refreshes the binding while traffic
flows; the roadmap carries the idle keepalive for the spoke that only
receives.

A NAT may also rewrite a live mapping's public port — a table
rotation, or a failover between NAT instances. The overlay pins a
peer's endpoint from handshakes alone, so the rewrite costs both
directions until the next one: the peer's data arrives from an
address the dispatch map holds no session for, and this node's own
traffic leaves toward the address the mapping abandoned. The periodic
handshake bounds the outage at one interval, and the peer's next
initiation moves the endpoint onto whatever address it roamed onto;
an operator who cannot afford the interval shortens
`session.handshake_period_secs`.

### Rate steps and shallow queues

A wide-area path serialises a gigabit burst over the uplink that
carries a fraction of it, and the queue at the step-down drops the
tail of what arrives faster than it drains. One UDP-GSO send pushes
up to sixty-four path-MTU datagrams back to back, so the burst form
concentrates the tail: a contiguous loss block, exactly the shape the
parity can least afford. The roadmap carries the pacing item — spacing
a burst's segments across their own serialisation time — as the
accepted answer; the measurement to run is the loss benchmark behind
a shaped bottleneck.

The overlay adds no congestion control of its own, which is what
RFC 8085 section 3.1.11 tells a UDP tunnel to do while the flows
inside it bring theirs: a TCP flow adapts across the tunnel as it
would without it. A flow that brings none — a UDP stream inside the
overlay — floods as freely as one outside it, and the giant path's
back-to-back segments concentrate it further, which the pacing item
answers.

## The optimization avenues

Each avenue states its mechanism, the reason it helps, and the
measurement that decides it. The batching, the GSO, and the hardware
cipher are already in the path — `docs/BENCHMARKS.md` measures them —
so nothing below restates them.

**Zero-copy sends.** A `MSG_ZEROCOPY` send hands the kernel pages the
kernel copies out of userspace today (the kernel documents the flag
and its completion notification in
`Documentation/networking/msg_zerocopy.rst`, and measures the saving
only above about ten kilobytes — the giant datagram's size). The
giant datagram is the one worth serving: a whole burst is tens of
kilobytes the daemon seals into one buffer and copies into the
socket, and the interface side keeps its copy either way — the
kernel document notes that a datagram looped to a local device, a
TAP among them, still takes one. The completion plumbing is the
design work: the kernel reports every handed-over buffer on the
socket's error queue, and the daemon must drain the queue to learn
when a buffer is free to reuse — an undrained queue grows without
bound — so the drain rides the readiness loop the receive tasks
already multiplex. The measurement is the daemon-throughput
benchmark against a host that pages succeed on — the copy is a memory
pass the micro benchmarks already price, so the benchmark reads the
saving without new machinery.

**A parity profile the path picks.** The profiles are static
configuration; the path's loss rate is observable. The reassembly
counters of the engine already state the frames the parity recovered
and the windows the bounds retired, so the sender can measure the
loss a path shows a burst and pick the profile that covers it: a path
at a fraction of a percent wants none, a lossy one resilient. The
measurement is the loss benchmark under each profile. The design
question the avenue turns on is the feedback: the counters that
observe the loss live at the receiver, and the sender that picks the
profile has no channel that carries them back — the data path carries
no acknowledgements, by design. A counter block the receiver rides on
its own data toward the peer — compact, and authenticated by the
session that carries it — closes the loop without a new message form;
a direction with no traffic to ride stays on its configured profile.
The choice itself lives with the sender and reacts with hysteresis,
so a loss burst moves it once, not once per burst. The receiver
accepts every profile's schemes already — the sender decides, per
path, without a handshake word.

**Parity across bursts.** The burst form protects one burst on its
own; a loss run longer than the parity count eats it, and the
correlated models show runs. Interleaving — stripes that span
neighbouring bursts, or a stripe depth the sender varies with the
observed loss — trades the recovery of long runs for the latency of
holding a burst until its stripe completes. The measurement is the
loss benchmark under the correlated and Gilbert-Elliott models; the
design work is the window policy at the receiver, which today holds
one burst per window.

**Latency tuning under load.** The daemon's worker sleeps between
receive batches; a loaded host wakes it late, and the giant burst
arrives as one event either way. `SO_BUSY_POLL` trades a spin for
wake-up latency (`socket(7)` documents it), the same trade a routing
daemon makes. The measurement is the round-trip time of a giant ping
under load on the kernel end-to-end test, before anyone accepts the
cost of the spin.

**io_uring, measured before taken.** The receive path pays one
syscall per batch; io_uring completes many operations per submission
(`io_uring(7)` documents the interface). The receive path already
batches, so the share on the table is the syscall per batch — not the
copy or the crypto, which batching never touches. The measurement is
the daemon-throughput benchmark with an io_uring receive task against
the `recvmmsg` one; the avenue is worth a prototype only where that
benchmark shows the syscall share mattering.

## What the avenues share

Every avenue above feeds the same two benchmarks, and every claim in
this document is falsifiable by them: the micro benchmarks price a
mechanism, the loss benchmark prices a coding choice, and the
kernel end-to-end test prices a path behaviour. The reassembly
counters the engine states are the bridge — they turn a path's
reordering and loss into numbers a contributor reads without a
benchmark rig, which is where the next avenue starts.
