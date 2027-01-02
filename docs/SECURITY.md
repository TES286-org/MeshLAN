# Security

This document states what the MeshLAN protocol protects, what it
deliberately leaves to upper layers, and where its surfaces remain. It
is for an operator deciding whether MeshLAN fits a deployment and for
an auditor starting a review. The guarantees described here are
specified in `docs/PROTOCOL.md`.

## Threat model

The underlay is hostile: an observer records every packet, an
on-path attacker rewrites, replays, drops, and injects packets, and an
off-path attacker can spoof UDP source addresses. The overlay itself
is trusted: every peer with a configured public key may send frames
into the overlay.

## What the protocol guarantees

- **Peer authentication.** Both handshake messages carry an Ed25519
  signature over the transcript, and the receiving side accepts only
  identities from its configured peer list. A session exists only
  between two whitelisted keys, and a session is installed only after
  the signature and the key-confirmation value check out.
- **Confidentiality and integrity of frames.** Data packets use
  AES-256-GCM under per-session, per-direction keys derived through
  HKDF-SHA-256 from a hybrid shared secret. A modified frame fails
  the authentication tag; a recorded frame from another session fails
  because the keys differ.
- **Forward secrecy for the classical part.** Every handshake uses
  fresh X25519 ephemeral keys, so recorded traffic cannot be decrypted
  later by recovering the long-term Ed25519 key. Recovering the
  long-term ML-KEM key also breaks nothing recorded before the
  recovery, because the encapsulation used that key only to wrap a
  fresh shared secret.
- **Post-quantum confidentiality.** The session keys depend on both
  X25519 and ML-KEM-768, so an attacker must break both to compute
  them.

## What the protocol does not guarantee

- **Anti-replay beyond a delivered packet.** The counter window drops
  a re-delivered duplicate — a counter a tag already accepted never
  opens again — but a captured packet whose counter the window never
  accepted, because its first copy was lost, still opens while the
  window covers it. TCP, QUIC, and every protocol above IP carry
  their own anti-replay machinery; the protocol counts on that and
  skips the bytes an anti-replay window would cost.
- **Traffic analysis resistance.** Packet sizes and timing are
  visible on the underlay; only the payload is hidden.
- **Denial-of-service resistance beyond the handshake path.** The
  address tag, the allowance, the cookie exchange, and the source
  penalty bound what a spoofed-source flood costs the receiver —
  see "Deliberate design consequences". Nothing here rate-limits a
  peer that holds a whitelist entry and a working address: group
  frames widen the effect — a whitelisted peer that floods broadcast
  or multicast traffic makes every peer of the network decrypt one
  packet per frame, where unicast traffic costs one peer. The
  whitelist is the boundary.

## Deliberate design consequences

An auditor reading the code or the packet stream should expect these
properties:

- A data packet from a spoofed source address that matches a real
  session costs the receiver up to `W_f + W_b` AES-GCM attempts —
  eighty with the default windows — before the tag fails. This
  per-packet work is bounded and constant; it is the price of the
  headerless nonce. Thirty-two such packets from one endpoint
  engage a one-second penalty that skips the data attempt, a fresh
  handshake ends the penalty at once, and one delivered packet
  clears the count. A forged burst segment costs one AES block —
  its header tag — before it falls to the same data attempt, and a
  completed reassembly whose sealed packet opens as nothing counts
  one failure of the same penalty: the reassembled packet opens at
  the one counter its burst id names, so a forgery that completes a
  reassembly pays a single AES-GCM attempt, not the window's walk.
  A header that passes the segment
  tag can open one of the peer's own decode windows — a bounded ring
  of sixteen windows within a two-megabyte budget at the default,
  which grows under the peer's own eviction pressure up to sixty-four
  windows within eight megabytes, with a grace that grows from twenty
  milliseconds to one hundred sixty; a receive overlap adds the
  replaced session's lane for its duration, doubling the ceiling while
  it lives — so a malicious peer can hold only that much reassembly
  memory and can evict only its own incomplete bursts by opening newer
  ids, never another peer's; a verified stale or duplicate segment is
  ignored without counting a failure.
- An initiation from a source that names no valid cookie costs the
  responder one HMAC (the address tag), and past the source's
  allowance buys a cookie reply instead of a signature check, an
  ML-KEM decapsulation, and a signed response. A spoofed source
  never receives the reply it needs to continue.
- A replayed initiation older than the token cache reinstalls a
  session whose keys the attacker does not hold. Traffic between the
  pair drops until the next periodic handshake re-establishes keys
  both sides know. Availability is lost, not confidentiality. A
  replay of the initiation that produced the session the responder
  holds gets the stored response sent again — bytes the path already
  carried — and reinstalls nothing; the answer re-spends no allowance
  and does no cryptographic work.
- A handshake response replayed during the same pending handshake is
  caught by the token match; after the session is installed, the
  pending token is gone, so the response is dropped.
- The whitelist accepts a peer from any source address, which is what
  makes roaming work. Authentication therefore rests on the
  signature, never on the address; the cookie proves return
  routability under load, nothing more.
- Peer visibility follows each node's own peer list. A node
  handshakes with, exchanges frames with, and learns neighbour facts
  from only the peers its configuration lists, and never relays a
  frame between peers. When a hub lists two spokes and each spoke
  lists only the hub, the hub reaches both and both reach the hub,
  while neither spoke reaches or learns the other. Listing a peer on
  one side alone completes no handshake.

## Key material

Private keys live only in the key file written by `mlan genkey`, which
should be readable by its owner only. The configuration file carries
only public keys. Memory holding secrets is zeroized by the crypto
crates where they support it.
