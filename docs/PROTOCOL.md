# Protocol

This document defines the MeshLAN wire protocol: how a session is set up,
how frames are carried, and how neighbour facts replace ARP and NDP. It is
for protocol implementers, auditors, and anyone debugging packets on the
underlay. `docs/ARCHITECTURE.md` covers where this protocol runs inside
the daemon.

## Terms

- **Underlay**: the IP network that carries MeshLAN UDP packets.
- **Overlay**: the single Ethernet segment the peers form together.
- **Node**: a host running the MeshLAN daemon.
- **Peer**: another node, named by its Ed25519 public key.
- **Session**: the traffic keys and counters that protect the frames
  exchanged between a pair of nodes.
- **Endpoint**: the underlay address (IP and port) a peer currently
  speaks from.

All multi-byte integers on the wire are big-endian.

## Packet dispatch

Every control message starts with a discriminator in its first byte:

- `0x01` — handshake initiation
- `0x02` — handshake response
- `0x03` — cookie reply

A data packet carries the first byte of an EtherType instead, which is
at least 0x06 for real traffic (IANA registry). An Ethernet frame that
carries a length instead of an EtherType (802.3 framing) never enters
the protocol: the daemon drops such frames at the TAP device.

Because the ciphertext of a data packet is uniform, its first byte can
collide with a control discriminator, so dispatch follows the session:
a packet from the address a session runs with is tried as a burst
segment first — its form carries a header tag a session key
authenticates, which names it before any decryption — then decrypted
as data, and only when every counter candidate fails does it go through
control parsing. A periodic re-handshake arrives from that same
address, which is why the control parsing runs after the failed data
attempt rather than instead of it. A packet from any other address goes
straight to control parsing.

Every packet that fails to parse, authenticate, or decrypt is dropped
without a response, without a log line at the default log level, and
without any state change. Only handshakes create or change state.

## The handshake

A session begins with a two-message handshake. The initiator sends an
initiation; the responder answers with a response. Both messages are
signed with the sender's long-term Ed25519 key (RFC 8032), which the
receiving side matches against its configured peer list, and the shared
secret combines an ephemeral X25519 exchange (RFC 7748) with an
ML-KEM-768 encapsulation (FIPS 203) to the responder's long-term
ML-KEM key. An attacker who records the handshake learns the session
keys only by breaking both X25519 and ML-KEM-768.

Each node owns two long-term key pairs:

- an Ed25519 signing pair, whose public key names the node;
- an ML-KEM-768 pair, whose encapsulation key lets peers address
  post-quantum key material to this node.

A node learns a peer's two public keys from configuration. The
configured set of peers is the whitelist: initiations from keys outside
it are dropped.

### Peer visibility

Peer visibility follows the configured list on each node. A node
handshakes with, exchanges frames with, and learns neighbour facts from
only the peers its own configuration lists; it sends group frames only
to those peers, and a peer that receives a frame writes it to its own
interface and never relays it to another peer. Visibility can therefore
be asymmetric. A hub that lists two spokes reaches both, and each spoke
that lists only the hub reaches the hub and learns only the hub's MAC
and addresses; neither spoke reaches, handshakes with, or learns the
other spoke. A peer listed on one node and absent from the other node's
configuration completes no handshake from either side.

### Initiation

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+---------------+-----------------------------------------------+
| type = 0x01   |              version = 6                     |
+---------------+-----------------------------------------------+
|                                                               |
|                 token (32 bytes, random)                      |
|                                                               |
+---------------------------------------------------------------+
|                 initiator identity (32 bytes)                  |
|                 Ed25519 public key of the initiator            |
+---------------------------------------------------------------+
|                 ephemeral X25519 public key (32)               |
+---------------------------------------------------------------+
|                                                               |
|                 ML-KEM-768 ciphertext (1088 bytes)             |
|                 encapsulated to the responder's ML-KEM key    |
|                                                               |
+---------------------------------------------------------------+
|                 initiator MAC (6 bytes)                       |
+---------------+-----------------------------------------------+
| addr count    |  address entries (variable)                   |
+---------------+-----------------------------------------------+
|                                                               |
|                 signature (64 bytes)                          |
|                 Ed25519 over the initiation transcript         |
|                                                               |
+---------------+-----------------------------------------------+
|                 address tag (16 bytes)                        |
+---------------+-----------------------------------------------+
|                 cookie tag (16 bytes)                        |
+---------------+-----------------------------------------------+
```

- **token**: random bytes chosen by the initiator. It identifies the
  handshake attempt while it is in flight.
- **identity**: the initiator's Ed25519 public key.
- **ephemeral**: a fresh X25519 public key.
- **ciphertext**: the ML-KEM-768 encapsulation under the responder's
  long-term ML-KEM encapsulation key.
- **MAC**: the MAC address of the initiator's overlay interface.
- **address entries**: the overlay addresses assigned to the
  initiator's interface. Each entry is one family byte (`4` or `6`)
  followed by 4 or 16 address bytes. The count byte bounds the list.
- **signature**: covers the transcript below.
- **address tag**: the first 16 bytes of HMAC-SHA-256 over the whole
  message with both trailing tags zeroed, keyed by SHA-256 of the
  label and the responder's identity. See "Return routability".
- **cookie tag**: the same MAC keyed by a cookie the responder handed
  the initiator, over the message with the cookie tag alone zeroed.
  It is all zeros while the initiator holds no cookie.

An initiation that declares no MAC and no addresses is valid; the
sender then accepts traffic but declares no neighbour facts.

The signature covers neither trailing tag, so the retry a cookie reply
triggers resends the same signed bytes with the cookie tag filled.

### Response

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+---------------+-----------------------------------------------+
| type = 0x02   |              version = 6                      |
+---------------+-----------------------------------------------+
|                 token (32 bytes, echoed from the initiation) |
|                                                               |
+---------------------------------------------------------------+
|                 responder identity (32 bytes)                 |
|                 Ed25519 public key of the responder            |
+---------------------------------------------------------------+
|                 ephemeral X25519 public key (32)              |
+---------------------------------------------------------------+
|                 responder MAC (6 bytes)                       |
+---------------+-----------------------------------------------+
| addr count    |  address entries (variable)                   |
+---------------+-----------------------------------------------+
|                                                               |
|                 signature (64 bytes)                          |
|                 Ed25519 over the response transcript           |
|                                                               |
+---------------------------------------------------------------+
|                 confirmation (16 bytes)                       |
+---------------------------------------------------------------+
```

### Transcripts

The signatures cover the full handshake context, including fields that
are implied rather than transmitted. Both sides build two transcript
hashes with SHA-256:

- **H1**, the initiation transcript, over the wire fields of the
  initiation plus the responder's identity key.
- **H2**, the response transcript, over all fields of both messages:
  both identities, the token, both ephemeral keys, the ciphertext, both
  MACs, and both address lists.

The initiation signature is Ed25519 over H1; the response signature is
Ed25519 over H2. Binding the responder's identity into H1 makes an
initiation addressed to one peer unusable against another.

### Key derivation

Both sides compute the same shared secrets:

- `ss_ecdh`, the X25519 shared secret of the two ephemeral keys;
- `ss_kem`, the ML-KEM shared secret inside the ciphertext. The
  responder decapsulates it; FIPS 203 defines decapsulation of a bad
  ciphertext to yield a pseudorandom secret, so a modified ciphertext
  fails the confirmation check instead of leaking an oracle.

From `ikm = ss_ecdh || ss_kem` and the transcript hash `H2`:

- `prk = HKDF-Extract(salt = H2, ikm)` (RFC 5869, SHA-256)
- `k_send = HKDF-Expand(prk, "MeshLAN-v1 initiate traffic", 32)`, the
  key the initiator uses to encrypt data
- `k_recv = HKDF-Expand(prk, "MeshLAN-v1 respond traffic", 32)`, the
  key the responder uses to encrypt data
- `k_confirm = HKDF-Expand(prk, "MeshLAN-v1 confirmation", 32)`

Separate keys per direction mean the two sides never encrypt under the
same key, which keeps nonce spaces disjoint.

The confirmation field is the first 16 bytes of
`HMAC-SHA-256(k_confirm, H2)`. The initiator checks it after checking
the response signature; it proves the responder derived the same
secrets.

A response carries no address or cookie tag. The initiator accepts it
only against the token of its pending initiation, and a replayed
response is inert once that first copy consumed the pending
initiation, so the message has no spoofing surface that a tag would
close.

## Return routability

The initiation is the only message whose processing is expensive: the
responder pays an Ed25519 verification and an ML-KEM decapsulation
for every initiation that reaches it, and an attacker who holds no
keys can only replay recorded ones. Three mechanisms shape that cost,
in the order the responder applies them.

**The address tag.** The responder checks it first, at the price of
one HMAC. The tag is keyed by the responder's own identity, so every
message not addressed to this node — a replayed initiation aimed at
another node, or garbage with a random tag — dies before any
signature or decapsulation work.

**The allowance.** An initiation that passes the whitelist, token,
and crossed-initiation checks presents either a valid cookie tag or
it spends the claimed source's allowance: sixteen unverified
initiations, refilled at four per second, with a separate budget of
sixty-four unverified initiations per second across every source. A
source past either receives no handshake at all.

**The cookie reply.** Instead, the responder sends one cookie reply
and drops the initiation:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+---------------+-----------------------------------------------+
| type = 0x03   |              version = 6                      |
+---------------+-----------------------------------------------+
|                 token (32 bytes, echoed from the initiation) |
|                                                               |
+---------------------------------------------------------------+
|                 nonce (12 bytes, random)                     |
+---------------+-----------------------------------------------+
|                 sealed cookie (32 bytes)                      |
+---------------+-----------------------------------------------+
```

The cookie is the first 16 bytes of SHA-256 of a label, the
responder's identity, and the nonce. The reply seals it under
AES-256-GCM keyed by SHA-256 of a label and the address tag of the
initiation it answers, so only the initiator that computed that tag —
the sender of the initiation — can read the cookie. A party that
never saw the initiation cannot forge a reply the initiator accepts,
and an on-path replay of an old cookie reply costs the initiator one
rejected cookie tag and a fresh round.

The initiator stores the cookie, fills the cookie tag of the same
signed initiation, and resends it at once. The responder verifies the
tag against the cookies it baked — bypassing the allowance — and the
handshake proceeds.

The responder bakes a fresh cookie at most every sixty seconds, and
replies within the window reuse the current cookie, so concurrent
initiators all hold one that verifies. It remembers each cookie for
twice the initiator's two-minute lifetime, so a cookie handed out
just before a rotation still serves its holder's next handshake. An
initiator that keeps its cookie past its lifetime drops it silently,
and its next initiation spends the allowance like a first one.

What remains is the honest cost: an attacker speaking from an address
it owns receives the cookie, completes the round, and buys one full
handshake per initiation at the same price a real peer pays. The
cookie reply mechanism follows the cookie exchange of the WireGuard
protocol (https://www.wireguard.com/protocol/).

## Data packets

A data packet is the AES-256-GCM (NIST SP 800-38D) encryption of a
compressed Ethernet frame:

```text
plaintext  = ether_type (2 bytes) || trimmed frame payload
nonce      = 96-bit big-endian of a 64-bit counter,
             zero-padded on the left to 12 bytes
ciphertext = AES-256-GCM(k_send or k_recv, nonce, plaintext)
```

The packet on the wire is `ciphertext`, which ends in the 128-bit
authentication tag appended by AES-GCM. There is no other header: no
session identifier, no counter, no flags. The receiver identifies the
sender by the UDP source address, looks up the session for that address,
and uses the session's receive key. One data packet carries no frame:
the session keepalive, whose plaintext is the bare marker form — see
"Session lifecycle" — writes nothing to the interface.

### Frame compression

The overlay Ethernet header is 14 bytes: destination MAC, source MAC,
and EtherType. A transmitted data packet needs only the EtherType. The
receiver reconstructs the other 12 bytes from neighbour facts:

- source MAC: the MAC the peer declared in the handshake;
- destination MAC: the MAC of the receiving node's own interface.

Reconstruction fails only when a frame arrives over a session whose
peer declared no MAC; such a frame is dropped. The compression saves
12 bytes per frame against a plain Ethernet-in-Ethernet tunnel, which
pays for the 16 bytes of AES-GCM tag in most comparisons.

The payload also omits Ethernet padding and the FCS. On transmit the
sender trims a frame to the length its carried protocol states: the
IPv4 total length (RFC 791), the IPv6 payload length plus its 40-byte
header (RFC 8200), or the fixed 28-byte Ethernet/IPv4 ARP payload
(RFC 826). A frame that is too short, carries another EtherType, or
states a length that does not fit travels whole, as does a GSO
super-frame, whose IP length describes one segment. On arrival the
receiver writes the Ethernet header and the payload, then zero-pads
the frame to the 60-byte minimum from destination MAC through payload
(IEEE 802.3). It appends no FCS: the outer AES-GCM tag authenticates
the transmitted bytes, and neither the local Ethernet stack nor the
interface driver needs a trailing checksum. The padding and FCS rule
applies to every compressed form below.

The unicast form without offload metadata is `EtherType || payload`.
Every other form begins with a marker byte that carries one bit per
appended field — the group bit adds the destination MAC, the offload
bit adds the virtio net header — followed by the fields its bits
name, the `EtherType`, and the payload:

```text
group form   = 0x01 || dst (6) || ether_type || payload
offload form = 0x02 || vnet (10) || ether_type || payload
both         = 0x03 || dst (6) || vnet (10) || ether_type || payload
```

The first byte of the unmarked form is the `EtherType`'s high byte,
which is at least `0x06` for every real EtherType, so a marked packet
is distinguishable by its first byte and can never be mistaken for an
unmarked one. A marker with bits beyond the two defined is rejected.

The group form carries the destination because the receiver cannot
reconstruct it; it spends 7 bytes more than the unmarked form. The
offload form carries the virtio net header — the 10-byte struct of
`include/uapi/linux/virtio_net.h`, in the little-endian layout the
`TUNSETVNETLE` convention defines — because the frame's checksum and
GSO metadata must reach the receiving kernel or it would treat a
partial checksum as a final one and drop the frame. The offload form
spends 11 bytes more than the unmarked form.

### Offload metadata

A node whose interface runs with offloads — `interface.offload` in
the configuration — reads a virtio net header alongside every frame
from its TAP device. A frame whose header is all zero travels in the
unmarked form; a header with the `NEEDS_CSUM` flag, or a nonzero GSO
type, travels in the offload form so the receiving kernel can finish
the checksum and merge the segments. The receiving side writes the
frame with the same header; a node without the virtio mode cannot,
so the offload setting must match across a network.

### Group frames

Broadcast and multicast frames other than neighbour discovery travel
the overlay in the group form:

- A node sends one group frame to every peer it holds a session with,
  sealed under that session's send key, so each destination costs one
  packet and one counter step. The group form carries the destination
  MAC; a group frame with offload metadata carries the virtio net
  header too.
- Peers without a session cost one rate-limited discovery trigger and
  no packet; the same kind of frame reaches them once their session
  and neighbour entry exist. Upper-layer retransmissions — a DHCP
  client's retry schedule, a mDNS query's repeat — provide the second
  frame.
- The receiver reconstructs the full frame with the destination MAC
  from the packet and the source MAC from its neighbour facts.

Two rules keep the flood from looping. A node only floods frames it
reads from its own interface, never frames that arrived over the
underlay: a frame that crosses the overlay is written to the
receiver's interface and never re-enters it. And a frame read from
the interface whose source MAC belongs to a remote peer is dropped:
such a frame is one the local kernel reflected back — an operator's
bridge forwarding an overlay frame onto the device again — and
carrying it would return it to peers that already received it.

A data packet larger than the underlay path budget toward its
destination is dropped, never fragmented. Fragmentation would hide a
misconfigured MTU behind a performance cliff; the overlay MTU rules
below keep packets within the budget when the configuration matches
the path. A group frame's budget is 7 bytes tighter than a unicast
frame's, so a full-MTU broadcast does not fit; broadcast traffic is
in practice small, and the overlay MTU follows the unicast form.

### Implicit nonce counters

Each direction of a session keeps a 64-bit counter that starts at zero
and increments once per packet the sender encrypts. The counter is the
GCM nonce, and it is not transmitted. Reusing a nonce under one key
would break AES-GCM, so the sender's counter is monotonic and the two
directions use different keys.

The receiver must guess the counter to decrypt. It keeps the highest
counter it has accepted, `last`, and tries candidates by their
distance from the expected next counter: `last + 1` first — in-order
traffic takes the first candidate — then one step forward and one
step backward alternating, `last + 2`, `last`, `last + 3`, `last - 1`,
and so on, because a reordered packet lands within a few counters of
the expected one. The forward walk covers reordering after loss up to
`last + W_f`; the backward walk covers the counters below the highest
that the window has not accepted — a reordered arrival that follows a
newer one, or the re-delivery of a packet whose first copy was lost —
down to `last - W_b + 1`; the backward window, the smaller, ends first
and the forward walk continues to its end alone.

The window also keeps one bit per counter — a bitmap of the counters
a tag has already accepted, the shape the anti-replay window of
RFC 4303 §3.4.3 keeps for the same purpose of recording what a tag
accepted. The walk skips the marked counters, so a packet that lands
below the highest spends its attempts on the counters the session
has not delivered instead of re-trying the ones it has. When every
unmarked candidate fails, the packet is dropped: the one arrival
whose counter the walk cannot name is a re-delivered duplicate of a
counter the window already accepted, and the window never tests a
used nonce twice. The bitmap moves with the highest, and a counter
the window slides past loses its bit and its duplicate coverage
with it.

A packet whose counter falls outside the window fails every candidate
and is dropped the same way. The default forward window is `W_f = 64`
and the backward window is `W_b = 16`. Each tried candidate is one
AES-GCM authentication attempt; a forged packet costs the receiver at
most `W_f + W_b` attempts before the tag check rejects it.

The giant path carries its counter instead of leaving the receiver to
guess it: the burst id names the counter of the sealed packet the
burst wraps — see "The burst form" — so the receiver derives it from
the authenticated id and opens the reassembled packet in one attempt.
The candidate walk is the plain path's; a reassembled burst opens
however far behind the interleaved traffic of its session pushed the
highest accepted counter.

A retransmission at the TCP level produces a new IP packet, a new
frame, and therefore a new counter, so the backward window only has to
cover true packet duplication on the underlay. The counter window
rejects replayed packets by design: a duplicate never reaches the
interface, which rids the overlay of most re-delivery at the session
layer, and anti-replay beyond that stays the job of upper layers,
which carry their own sequence numbers and checksums.

A packet whose first byte names no control message and whose data
attempt fails every candidate costs the receiver the full window of
AES-GCM attempts, and a spoofed source can send those at line rate.
The receiver counts such packets per session endpoint, and after
thirty-two of them it skips the data attempt entirely for one
second — the control parse still runs, so a re-handshake still lands
and ends the penalty, and one delivered packet clears the count. The
window trades the session's real traffic against the spoofed for one
second; a loss burst wider than the forward window engages the same
penalty on traffic that no longer decrypts anyway, which the skip
spares the receiver from burning the attempts on.

## Giant frames

A data packet larger than the underlay path budget travels only
through the giant path, as a burst: a sequence of wire-budget-sized
segments the underlay socket sends with UDP GSO (`UDP_SEGMENT`) in
one call, which the kernel splits into path-sized datagrams. Each
segment carries a 20-byte header, and parity segments adapt to the
number of data chunks: a short burst adds one XOR parity, a medium
one two EVENODD parities, and a long one four EVENODD parities over
two interleaved groups. The receiver reassembles the sealed packet
from whatever segments arrive and rebuilds the lost chunks each
group's surviving parity covers. The daemon probes the underlay at
start-up and records the result in the configuration the engine
sees; a network whose nodes disagree about the giant capability drops
its oversized frames on the nodes without it. With the interface
offloads on, a TSO super-frame takes the giant path as one burst
whenever the probe records the merge, even when the overlay MTU stays
at the derived value; the device's GSO cap keeps the super-frame
within the giant bound.

### The burst form

The sender cuts the sealed packet into chunks of the wire budget
minus the header — the exact size the kernel's UDP-GSO split uses, so
every header lands on a segment boundary — and lays the segments out
in wire order: the parity segments in slot order first, then the data
segments, with the tail — the only segment that may be shorter than
the stride — last, so the kernel's split places it at the end. Each
segment header holds:

```text
0   magic 0x00            names the form; no control message starts
                           with it and no EtherType's first byte
                           reaches it
1   scheme                parity count and layout:
                           0x00 no parity segments
                           0x01 one XOR parity
                           0x02 two EVENODD parities, one group
                           0x04 four EVENODD parities, two groups
2   stride                the full segment size, header included
4   chunk index           0..k-1 names a data chunk; k+s names the
                           parity segment in slot s (0 <= s < r)
5   data chunk count k
6   sealed length         the bytes of the sealed packet
8   burst id              32 bits, fresh per burst of a session
12  header tag            8 bytes, below
20  chunk bytes           the payload of the segment
```

All integers are big-endian. The parity profile of the sender's
network fixes the scheme by the data chunk count. The adaptive
profile — the default — maps 1 to 14 chunks to one XOR parity
(`r = 1`), 15 to 42 to two EVENODD parities (`r = 2`), and 43 to 60
to four EVENODD parities (`r = 4`). The `none` profile maps every
count up to 64 to no parity segments (`r = 0`). The `resilient`
profile maps every count up to 60 to the four-parity striped form.
Larger counts are refused under every profile, so a burst spans at
most 64 segments. The receiver accepts the union of the profiles: a
burst of 1 to 64 chunks may carry no parity, one of 1 to 14 the XOR
parity, one of 15 to 42 the two-parity form, and one of 1 to 60 the
striped form; a scheme outside the union names no burst any sender
built. A parity segment's slot is its wire position among
the parity segments, and its header index is `k + slot`; data chunk
`i` has wire position `r + i`.

The header tag is the first eight bytes of one AES-256 block over the
twelve field bytes, zero-padded, under a per-direction key the
handshake derives alongside the traffic keys
(`crypto::SegmentKey`, labels "MeshLAN-v1 initiate segment" and
"MeshLAN-v1 respond segment"). One block encryption covers a header,
so the form names itself before any tag attempt: a data packet's
ciphertext is uniform, so its first byte matches the magic once per
256 packets, and the tag settles those. The chunks carry no
authentication of their own — the AES-GCM tag of the sealed packet
the reassembly rebuilds remains the only authenticator of the
content, so a tampered chunk loses exactly the frame a dropped
segment would, and an attacker gains nothing beyond what jamming the
underlay already buys.

The parity layout adapts to the data chunk count:

- With `r = 1`, slot 0 is the XOR of every padded data chunk.
- With `r = 2`, all data chunks form one EVENODD group; slot 0 is
  its row XOR `P` and slot 1 its diagonal parity `Q`.
- With `r = 4`, global data chunk index parity splits the chunks
  into group 0 (even indices) and group 1 (odd indices). Slots 0 and
  2 hold group 0's `P0` and `Q0`; slots 1 and 3 hold group 1's `P1`
  and `Q1`. Parity slots and data chunks alternate groups along the
  wire, so a contiguous block of up to four segments puts at most two
  segments of either group into the block.

An EVENODD group of `g` data chunks pads each chunk to the full chunk
length and picks the smallest prime `p >= g` with `p >= 3`. Its
leading `rows * block` bytes form `rows = p - 1` rows of `block =
floor(chunk_len / rows)` bytes across the group's data columns; the
remaining `chunk_len - rows * block` bytes are the tail. Write
`D_j[i]` for row `i` of data chunk `j` in the group, treating row
`p - 1` as zero everywhere. `P` is the full-chunk XOR of the group's
padded data chunks, covering both the leading blocks and the tail.
For the leading blocks, let

```text
S    = XOR over j >= 1 of D_j[(p - 1 - j) mod p]
Q[i] = S XOR (XOR over all j of D_j[(i - j) mod p]),  0 <= i < p - 1
```

so the missing diagonal `p - 1` contributes the adjuster `S` to
every stored diagonal. For each tail byte position, with the tail byte
of data column `j` named `T_j`, `P` holds `XOR_j T_j` and `Q` holds
`XOR_j ((j + 1) * T_j)`, where multiplication is in GF(256) modulo
`x^8 + x^4 + x^3 + x^2 + 1` with `j + 1` as the field element. Send
cost is XOR over the leading blocks and one GF(256) multiply per tail
byte, which is shorter than the row count.

Decoding is XOR-only over the leading blocks: one erased chunk in a
group is rebuilt from `P`, or from `Q` alone when `P` was lost by
solving the missing diagonal along the diagonal cycle, and two erased
chunks are rebuilt by peeling the row and diagonal equations along
that cycle. The tail solves the two GF(256) equations for its missing
bytes. A group completes when its missing data chunks do not exceed
its arrived parity segments: zero is already complete, one needs `P`
or `Q`, and two need both; all groups must complete before the sealed
packet opens. The burst id is the handshake token's first four bytes
plus the counter of the sealed packet the burst wraps, modulo 2^32,
so every burst of a session names a different one and two sessions
never meet on the same id. The receiver reads the counter straight
off the authenticated id — the high bits follow from the counter the
window expects next, because a session rekeys long before its counter
crosses 2^32 — and opens the reassembled packet in one attempt at it.

### Loss behaviour

A burst recovers any contiguous loss block up to its parity count:
one contiguous lost segment with `r = 1`, any two lost segments with
`r = 2`, and any contiguous block of four with `r = 4`, since the
striped wire order puts at most two of those four segments in either
group. Each EVENODD group also recovers any two erased segments in
the group, data or parity. At a per-segment loss rate of one percent
or less, the scheme thresholds keep the unrecoverable probability
below the loss probability of a single segment: a burst of at most 15
segments with one XOR parity fails with probability about 0.0096; a
burst of at most 44 segments with two EVENODD parities fails with
probability about 0.0098; and with four parities each group carries
at most 32 segments (30 data chunks and two parities) and fails with
probability about 0.0040, leaving either group's failure below 0.0080.
Beyond the guaranteed contiguous block the receiver still recovers
whenever every group's missing data chunks fit its surviving parities.
The probabilities above assume the segments drop independently. A
path that clusters its drops — a queue overflow, a link flap — hands
a burst contiguous blocks, and a block the parity count covers
recovers however long the path's loss runs; a run past the count
loses the frame at whatever marginal rate the path drops at. On such
a path the parity's guarantee is the contiguous block, not the rate
bound; `docs/BENCHMARKS.md` measures where the boundary sits.
A plain 1.4 KB frame still loses only itself, so a lossy underlay
serves small frames better than any giant form.

The receiver never depends on the merge. The underlay path's receive
offload (`UDP_GRO`) merges consecutive surviving segments into one
datagram, and a loss splits the burst into a prefix run and a suffix
run; a path that merges nothing delivers every segment as its own
datagram. Because the offload matches only the flow and the segment
size, one merged datagram may also carry the tail of one burst and
the head of the next, or equal-sized segments of one burst in arrival
order rather than wire order. Each verified header names its burst,
chunk, and wire length, so the receiver walks every run a datagram
carries in order, ends a run at a verified header of another burst,
takes segments in the order they arrived, and checks the window the
run filled for completion before walking the next; one datagram can
deliver one burst and leave the next pending. Each run pays one tag
check per segment and stores its chunks in the burst decode window;
the walk knows where every header sits, so a segment whose header
fails its tag skips that segment alone and the chunks around it still
reassemble, with the parity covering the hole. Once the data chunks
and surviving parities complete every group, the sealed packet opens
at the one counter its burst id names, in a single attempt. A
re-delivered segment changes nothing: a chunk the assembly holds
keeps its first copy.

The state is bounded to a ring of decode windows per peer: at most
sixteen unfinished bursts, one window each, accounted at the worst
case a window can hold and capped at two megabytes across the ring.
The ring remembers the newest burst id it has seen. A segment of a
burst an open window holds stores into that window; a segment of a
newer id — ordered by the burst id modulo 2^32, with the halfway
distance treated as stale — opens a window for the newer burst
without closing the older ones, so a straggler of an older burst — a
segment the underlay delivered after the newer burst's first segment
— fills the window it belongs to and the burst completes as if it
had arrived in order. Opening past either bound evicts the oldest
window. A window releases after twenty milliseconds of silence since
its burst's last arriving segment, and no window outlives one second
from its opening: each arrival renews the window, so a reordering
path that spreads one burst's segments over longer than the grace
still reassembles the burst while the gaps between its arrivals stay
inside it, and a peer that drips segments of a burst it never
completes holds its window no longer than the span. The check runs
as each datagram enters and on the timer tick. The bounds hold
reassembly memory, not delivery: a burst opens at the counter its id
names however far behind it completes, so the count and the byte
budget size the ring against the concurrent bursts a reordering path
leaves open, not against the counter window.

Reordering can delay a whole burst past its successors: every
segment of the older burst arrives behind a newer burst's first
segment, so the older id was never the newest while its segments
landed, and a first window never opened. A burst id within the stale
reopen distance behind the remembered newest — just under sixteen
thousand counters, which covers the id space a reorder delay can
spread traffic over — opens a window of its own without moving the
newest id, and the re-delivered segments of a burst whose window the
bounds or the grace retired reassemble it the same way. Only two
kinds of id stay ignored without opening a window: the duplicate of
a reassembled burst, and the straggler of a burst too far behind.
The ids of reassembled bursts sit in a direct-mapped memory one slot
deeper than the reopen distance, so an id stays remembered for
exactly as long as a segment may still reopen it, whatever else
completes around it: a replayed datagram cannot deliver its frame
twice however much traffic separates the capture from the replay.
The memory covers a completed burst the way the counter window's
bitmap covers a plain packet, so the derived open needs no bitmap
check of its own, and a session replacement clears the ring, the
newest id, and the memory together. A burst whose assembly completes
but whose sealed packet fails the one counter its id names — content
nobody authenticated, two segments swapped for forgeries — counts
one failure of the endpoint's
data-failure penalty, the same as any unopenable datagram; a
verified stale or duplicate segment is ignored without counting a
failure.

An older burst may complete and deliver after a newer one already
did, and after the plain packets of the same session pushed the
highest accepted counter past it — the derived open places no
distance limit on how far behind a reassembled burst completes. The
plain packets keep the walk and its window: a plain packet that
arrives more than `W_b` counters behind the highest fails every
candidate and is dropped as a duplicate. The ring holds no delivery
order: frames reach the interface in completion order, and the
protocols above IP absorb the inversion.

### Sizes

The kernel's own limits size the form: one UDP-GSO send spans at most
64 segments (`UDP_MAX_SEGMENTS` in `net/ipv4/udp.c`), and the whole
burst — what a merging path reassembles into one datagram — must
stay below the 16-bit IP length boundary with the giant headroom of
128 bytes, where aggregation layers between the two ends refuse
datagrams silently in a place the two endpoints' own probes cannot
see. The parity segments and the per-segment headers therefore lower
the overlay MTU a giant network may set: 60955 for an IPv4 underlay
of 1500 bytes, 60115 for IPv6, both computed from the underlay MTU by
`NodeConfig::giant_overlay_mtu`. At that stride the largest burst
below the merged datagram budget carries 42 data chunks and two
EVENODD parities; a 43rd chunk moves to four parities and crosses the
budget. On smaller underlay MTUs, where the stride and the two-parity
capacity shrink, the four-parity striped form carries frames the
single-group form cannot fit.

A GSO super-frame on a node without the giant path travels split: the
engine cuts the super-frame into sub-frames the path budget carries,
and each sub-frame stands on the wire as a complete frame — the
header prefix GSO segmentation replicates, with the TCP sequence
number advanced past the body the earlier sub-frames took, the FIN
and PSH flags cleared on every sub-frame but the last, the IPv4
identification advanced by one per sub-frame, and the IP length, the
IPv4 header checksum, and the TCP checksum rewritten for the
sub-frame's own body per RFC 793 and RFC 8200 section 8.1, and no
GSO metadata left. Only TCP GSO splits, because the cut points of a
byte-stream protocol are free; a super-frame of any other GSO type,
whose headers do not parse, or whose TCP header carries a SYN — a
segment the kernel always sends alone — is dropped. A frame beyond
the path budget without GSO metadata — a jumbo datagram of a non-TCP
flow on a path without the giant capability — is dropped as well:
carrying it would need IP fragmentation on the underlay, which hides
a misconfigured MTU behind a performance cliff.

A loss burst wider than the forward counter window leaves the
session's receive side silent — every later packet's counter lies
beyond the candidates — until the periodic rekey replaces the
session and resets the counters. The underlay send retries a group
the output queue refuses before it drops it, which keeps a saturated
path from manufacturing such bursts.

## Roaming

A node may change its underlay address at any time, including the
family it speaks over; the rules keep roaming cheap and spoofing
hard:

- The receiver of a handshake records the UDP source address of the
  initiation or response as the peer's endpoint. Handshakes are
  signed, so the new endpoint is authenticated.
- Data packets never update an endpoint. A data packet from an
  address with no session is dropped.
- A node that roams therefore re-establishes reachability by sending
  a handshake from its new address. The periodic handshake in
  "Session lifecycle" does this without any extra mechanism.
- Both configured endpoints and learned endpoints serve as the
  destination when initiating; a configured endpoint is the fallback
  when nothing has been learned yet.

A data packet that a peer sends to a stale endpoint is dropped by
whatever host receives it; the node that moved is the one that must
re-handshake. Two nodes that roam at the same moment lose packets
until one of them sends a handshake, the same trade-off WireGuard
makes without persistent keepalive.

## Neighbour discovery without ARP and NDP

The overlay replaces the two neighbour discovery protocols with facts
declared at handshake time:

- Each side records the peer's MAC and addresses as a neighbour entry
  keyed by MAC, plus the reverse mapping from each address to the MAC.
- The daemon installs the addresses as permanent kernel neighbour
  entries on its own interface, so the kernel resolves overlay
  destinations without broadcasting anything. A peer that withdraws
  an address in a later handshake — one that restarts with a shorter
  address list — takes its kernel entry with it; an address another
  peer took over keeps the newer entry.
- If the kernel asks anyway — the first frame to an address with no
  entry yet — the daemon answers the ARP request (RFC 826) or the
  neighbour solicitation (RFC 4861) locally from its cache and starts
  discovery handshakes toward peers it has no session with.

Nothing is broadcast or flooded across the overlay for discovery: the
ARP requests and NDP solicitations the kernel emits are answered from
the cache, and no resolution traffic crosses the overlay. Group
frames other than neighbour discovery — a DHCP discover, an mDNS
query — travel the overlay in the group form; see "Group frames".

### Proxy ARP

An ARP request that the kernel emits onto the interface carries the
broadcast MAC. If the requested address is in the cache, the daemon
answers on the peer's behalf: an ARP reply whose hardware address is
the peer's declared MAC. The reply never leaves the local host. An
address that is not in the cache triggers discovery handshakes toward
peers without sessions, and the request itself is dropped.

### Proxy NDP

A neighbour solicitation (ICMPv6 type 135) is answered the same way
with a neighbour advertisement (type 136): target address, the peer's
MAC as the target link-layer option, and the solicited and override
flags set. The advertisement carries a correct ICMPv6 checksum. A
solicitation sent from the unspecified address is address duplication
detection (RFC 4862) and is never answered, because answering would
report a duplicate that does not exist.

### Discovery on demand

Handshakes are established only when needed:

- a frame whose destination MAC belongs to a peer with no session;
- an ARP request or neighbour solicitation for an address no session
  has declared.

Both triggers start initiations toward the peers they implicate, or
toward every peer without a session when the owner is unknown. Each
trigger is rate-limited per destination, so kernel retries do not
cause handshake storms. The frames themselves are dropped; the
kernel's own retry interval retransmits them once the session exists
and the neighbour entry is installed.

## Session lifecycle

A session lives through these events:

- **Establishment.** The initiator sends an initiation and waits for
  the response. It retries the same token and the same ephemeral keys
  until `retry_max` retries or `retry_secs` intervals pass, then drops
  the pending handshake and waits for the next trigger.
- **MAC redeclaration.** The MAC of a node's interface can change
  under its daemon — udev's link policy rewrites the address of a
  freshly created TAP device, and an operator may set one at any time.
  The daemon watches the address and reports a change to the engine,
  which starts a handshake with every peer that holds a session; the
  handshake carries the new MAC, so both sides update their neighbour
  facts. Frames in flight before the handshake lands are addressed to
  the previous MAC and are lost; upper-layer retransmissions cover
  them.
- **Replacement.** The initiator installs the new session when its
  response is confirmed; the responder installs one when the
  initiation verifies. The replaced session stays valid for receive
  until an overlap elapses — the peer's full retry budget plus the
  span to its next periodic handshake — so the frames a peer sealed
  under the old keys before it noticed the switch still open. The
  responder keeps sending under the replaced session until the fresh
  one is confirmed to it: the initiator's keepalive confirms it at
  once, and any packet that opens under the fresh keys confirms it
  too. The keys never mix; each session's counters start at zero
  under fresh keys, and its burst ids live in its own handshake
  token, so the two eras reassemble apart.
- **Keepalive.** A keepalive is a data packet of the bare marker form:
  no group destination, no offload header, a zero EtherType, no
  payload — a form no frame takes, because the transmit path drops
  EtherTypes below the Ethernet minimum. It carries no frame; it
  carries the authentication of the session's keys, which is the
  proof a responder needs before it seals under them. The initiator
  of a handshake sends one when it installs the session.
- **Periodic re-handshake.** Every `handshake_period_secs` while a
  session exists, the node that initiated the session initiates a new
  one; the responder initiates after twice that period, covering an
  initiator that died. The periodic handshake also refreshes NAT
  mappings and brings the sender's current address to the peer.
- **Crossed initiations.** If two nodes send initiations to each other
  at the same moment, both keep the handshake with the lower token —
  compared as a big-endian integer — and ignore the higher one. The
  node with the higher token abandons its own and responds to the
  other. Both sides converge on one session.
- **Duplicate initiations.** A retry of the initiation that produced
  the session a responder holds gets the stored response sent again,
  so a response a lossy path lost costs one retry period, not the
  next periodic handshake. Other duplicate tokens drop: tokens the
  bounded cache saw recently, and the token of a session the receiver
  itself initiated. Replaying an initiation after the cache forgets
  it reinstalls a session the attacker cannot use, which interrupts
  traffic until the next periodic handshake; this is an availability
  risk recorded in `docs/SECURITY.md`, not a confidentiality break.
  The cookie round trips nothing for a replay that arrives while the
  receiver is flooded: the replay spends the allowance or answers a
  cookie reply the spoofed source never sees.
- **Teardown.** Sessions have no idle timeout in this version, so a
  session survives until the daemon stops or a new handshake replaces
  it. A session the engine replaced retires with its receive overlap,
  and nothing opens its packets after that.

## Sizes and the overlay MTU

The on-wire sizes follow from the primitives:

- Ed25519 public key 32 bytes, signature 64 (RFC 8032)
- X25519 public key 32, shared secret 32 (RFC 7748)
- ML-KEM-768 ciphertext 1088, shared secret 32 (FIPS 203)
- AES-256-GCM key 32, nonce 12, tag 16 (NIST SP 800-38D)

An initiation is 1291 bytes plus 17 bytes per IPv6 address and 5 bytes
per IPv4 address; it fits one 1500-byte underlay datagram with up to
10 declared IPv6 addresses. A response is 187 bytes plus its address
list. A cookie reply is 79 bytes.

The overhead a data packet spends on the underlay depends on the
family it travels over:

- IPv4: 20 (IP) + 8 (UDP) + 2 (`EtherType`) + 16 (tag) = 46 bytes;
- IPv6: 40 (IP) + 8 (UDP) + 2 (`EtherType`) + 16 (tag) = 66 bytes.

A group form packet adds its 7 bytes to these budgets.

One overlay interface serves every peer of its network, so its MTU
follows the family with the larger budget in use. The families in
use are the bind addresses plus the configured peer endpoints:
`NodeConfig::overlay_mtu` in `mlan-core` subtracts the largest budget
from the underlay MTU. With a 1500-byte underlay path, an IPv4-only
network runs at MTU 1454, and any IPv6 address in use lowers the
interface to 1434. A node whose underlay path is smaller must lower
`underlay.mtu`, because a data packet larger than the underlay path
MTU fragments or dies; there is no path-MTU discovery.
