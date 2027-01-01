//! Session state: traffic keys and the implicit nonce counters.
//!
//! Each direction of a session keeps a 64-bit counter that doubles as
//! the AES-GCM nonce; the counter never travels on the wire. The
//! receiver guesses it within a window, and a bitmap of the counters
//! the window has already accepted keeps the guess off them, so a
//! packet the window already delivered — a re-delivered duplicate —
//! fails the guess and is dropped. See `docs/PROTOCOL.md`.

use std::time::Instant;

use crate::crypto::{self, SessionKeys, TrafficKey};
use crate::frame::{self, DecompressedView};
use crate::Mac;

/// How many counters past the expected one the receiver accepts, to
/// cover reordering after loss.
pub const RECV_WINDOW_FORWARD: u64 = 64;

/// How many counters below the highest accepted one the receiver still
/// accepts, to cover re-delivered duplicates.
pub const RECV_WINDOW_BACKWARD: u64 = 16;

/// Which role this node played in the handshake that produced a
/// session. The role picks the traffic key to send with and the
/// re-handshake duty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// This node sent the initiation.
    Initiator,
    /// This node answered one.
    Responder,
}

impl Role {
    /// The key this node sends with under this role.
    fn send_key(self, keys: &SessionKeys) -> &TrafficKey {
        match self {
            Role::Initiator => &keys.initiate,
            Role::Responder => &keys.respond,
        }
    }

    /// The key this node receives with under this role.
    fn recv_key(self, keys: &SessionKeys) -> &TrafficKey {
        match self {
            Role::Initiator => &keys.respond,
            Role::Responder => &keys.initiate,
        }
    }

    /// The key this node authenticates burst segment headers with
    /// under this role.
    fn send_segment_key(self, keys: &SessionKeys) -> &crypto::SegmentKey {
        match self {
            Role::Initiator => &keys.initiate_segments,
            Role::Responder => &keys.respond_segments,
        }
    }

    /// The key this node verifies burst segment headers with under
    /// this role.
    fn recv_segment_key(self, keys: &SessionKeys) -> &crypto::SegmentKey {
        match self {
            Role::Initiator => &keys.respond_segments,
            Role::Responder => &keys.initiate_segments,
        }
    }
}

/// One established session.
pub struct Session {
    /// The traffic keys of both directions.
    keys: SessionKeys,
    /// This node's role in the handshake that produced the session.
    pub role: Role,
    /// The counter of the next packet this node encrypts.
    send_counter: u64,
    /// The receiver-side counter window.
    recv: RecvWindow,
    /// The token of the handshake that produced the session, to drop
    /// duplicate initiations.
    pub token: [u8; crate::sizes::TOKEN],
    /// When the session was installed.
    pub established: Instant,
    /// Whether the peer proved it holds this session's receive keys:
    /// the response confirmed an initiator's install, or a packet the
    /// session opened. The sender prefers the session this one
    /// replaced until the proof lands, because the peer demonstrably
    /// holds those keys.
    confirmed: bool,
}

impl Session {
    /// Install a session from derived keys. The role sets the
    /// confirmation: an initiator's install is confirmed at once,
    /// because the response it processed carried the confirmation tag
    /// the fresh keys derive; a responder's install waits for the
    /// proof, because the response it sent may never arrive.
    pub fn new(
        keys: SessionKeys,
        role: Role,
        token: [u8; crate::sizes::TOKEN],
        now: Instant,
    ) -> Self {
        Session {
            keys,
            role,
            send_counter: 0,
            recv: RecvWindow::default(),
            token,
            established: now,
            confirmed: role == Role::Initiator,
        }
    }

    /// Encrypt one unicast frame into a data packet and return it with
    /// the counter it was sealed under. `vnet` is the frame's offload
    /// metadata; the packet stays markerless when it is trivial. The
    /// counter names the packet on the burst path: the burst id the
    /// wrap derives from it lets the receiver open the reassembled
    /// packet without the candidate walk.
    pub fn seal_frame(
        &mut self,
        ethertype: u16,
        payload: &[u8],
        vnet: Option<frame::VnetHeader>,
    ) -> (Vec<u8>, u64) {
        let counter = self.send_counter;
        let packet = crypto::seal_data(
            self.role.send_key(&self.keys),
            counter,
            ethertype,
            payload,
            vnet,
        );
        self.send_counter += 1;
        (packet, counter)
    }

    /// Encrypt one group frame into a data packet and return it with
    /// the counter it was sealed under. The destination travels inside
    /// the encrypted plaintext in the group form; see
    /// `docs/PROTOCOL.md`.
    pub fn seal_group_frame(
        &mut self,
        dst: Mac,
        ethertype: u16,
        payload: &[u8],
        vnet: Option<frame::VnetHeader>,
    ) -> (Vec<u8>, u64) {
        let counter = self.send_counter;
        let packet = crypto::seal_group_data(
            self.role.send_key(&self.keys),
            counter,
            dst,
            ethertype,
            payload,
            vnet,
        );
        self.send_counter += 1;
        (packet, counter)
    }

    /// Seal one keepalive: a data packet that carries no frame, only
    /// the authentication of this session's keys under the next
    /// counter. The initiator of a handshake sends one when it
    /// installs the session, which proves to the responder at once
    /// that the response arrived; see `docs/PROTOCOL.md`.
    pub fn seal_keepalive(&mut self) -> Vec<u8> {
        let counter = self.send_counter;
        self.send_counter += 1;
        crypto::seal_keepalive(self.role.send_key(&self.keys), counter)
    }

    /// Whether the peer proved it holds this session's receive keys:
    /// the response confirmed an initiator's install, or a packet the
    /// session opened. Until the proof lands, the engine seals
    /// outgoing frames under the session this one replaced.
    pub fn confirmed(&self) -> bool {
        self.confirmed
    }

    /// Decrypt one data packet and hand its decompressed form to
    /// `deliver`. Returns `None` when every candidate in the window
    /// fails the tag, and the value `deliver` returned when one
    /// accepts. An accepting packet proves the peer holds this
    /// session's keys, which confirms it.
    ///
    /// The decryption runs in place over the packet's own bytes: the
    /// cipher leaves them untouched while a candidate's tag rejects
    /// and applies the keystream once a candidate accepts, so the
    /// candidates share one copy of the packet and no other copy
    /// exists. The view the decrypt returns borrows the plaintext, so
    /// it lives inside `deliver`: the caller copies what it keeps,
    /// once, into the frame it reconstructs.
    pub fn open_packet<T>(
        &mut self,
        packet: &mut [u8],
        deliver: impl FnMut(frame::DecompressedView<'_>) -> T,
    ) -> Option<T> {
        let opened = self
            .recv
            .try_open(self.role.recv_key(&self.keys), packet, deliver);
        if opened.is_some() {
            self.confirmed = true;
        }
        opened
    }

    /// Decrypt one reassembled burst whose segments carried the id `id`
    /// and hand its decompressed form to `deliver`. Returns `None` when
    /// the packet fails the one counter the id names.
    ///
    /// The burst id is the handshake token's first four bytes plus the
    /// counter of the sealed packet the burst wraps, so the receiver
    /// holds the counter without a guess: the derived counter opens the
    /// packet in one attempt, whatever distance the highest accepted
    /// counter sits at. A reassembled burst therefore never dies at the
    /// counter window — a straggler of an older burst completes and
    /// opens however far behind the interleaved traffic of the same
    /// session pushed the highest. The ring's id memory covers the
    /// re-delivery of a burst — a completed burst's window is gone and
    /// its id stays remembered for exactly as long as a segment may
    /// still reopen one — so the bitmap check the plain walk makes is
    /// not needed here.
    pub fn open_burst_packet<T>(
        &mut self,
        id: u32,
        packet: &mut [u8],
        deliver: impl FnMut(frame::DecompressedView<'_>) -> T,
    ) -> Option<T> {
        let counter = self.counter_of_burst(id);
        let opened =
            self.recv
                .try_open_at(counter, self.role.recv_key(&self.keys), packet, deliver);
        if opened.is_some() {
            self.confirmed = true;
        }
        opened
    }

    /// The counter of the sealed packet the burst id names. The id
    /// carries the counter's low 32 bits — the handshake token's first
    /// four bytes plus the counter, modulo 2^32 — so the high bits
    /// follow from the counter the window expects next: the
    /// representative of the low bits nearest it. A session rekeys long
    /// before its counter crosses 2^32, so the nearest representative
    /// is the counter the sender used.
    fn counter_of_burst(&self, id: u32) -> u64 {
        let mut prefix = [0u8; 4];
        prefix.copy_from_slice(&self.token[..4]);
        let low = i128::from(u64::from(id.wrapping_sub(u32::from_be_bytes(prefix))));
        let expected = i128::from(self.recv.highest.map_or(0, |highest| highest + 1));
        let turns = (expected - low + (1 << 31)) >> 32;
        u64::try_from(low + turns * (1 << 32)).unwrap_or(0)
    }

    /// The key that verifies the burst segment headers of this
    /// session's incoming direction.
    pub fn recv_segment_key(&self) -> &crypto::SegmentKey {
        self.role.recv_segment_key(&self.keys)
    }

    /// Wrap one sealed packet, sealed under `counter`, into the
    /// segmented burst form of the giant path, in segments of `stride`
    /// bytes under `profile`. Returns `None` when no lawful burst
    /// holds the packet; `burst::layout` states the laws.
    ///
    /// The burst id derives from the handshake token and `counter`, so
    /// every burst of the session names a different one, two sessions
    /// never meet on the same id, and the receiver reads the counter
    /// straight off the authenticated id — `open_burst_packet`.
    pub fn wrap_burst(
        &mut self,
        sealed: &[u8],
        counter: u64,
        stride: u16,
        profile: crate::burst::ParityProfile,
    ) -> Option<Vec<u8>> {
        let id = self.burst_id(counter);
        crate::burst::build(
            self.role.send_segment_key(&self.keys),
            sealed,
            stride,
            id,
            profile,
        )
    }

    /// The id of the burst that wraps a packet sealed under
    /// `counter`: the handshake token's first four bytes plus the
    /// counter, modulo 2^32.
    #[allow(clippy::cast_possible_truncation)]
    fn burst_id(&self, counter: u64) -> u32 {
        let mut base = [0u8; 4];
        base.copy_from_slice(&self.token[..4]);
        u32::from_be_bytes(base).wrapping_add(counter as u32)
    }

    /// The highest counter this session has decrypted, for tests and
    /// logging.
    pub fn highest_received(&self) -> Option<u64> {
        self.recv.highest
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("role", &self.role)
            .field("send_counter", &self.send_counter)
            .field("highest_received", &self.recv.highest)
            .finish_non_exhaustive()
    }
}

/// The receiver-side counter guess: the highest counter accepted, a
/// bitmap of the counters the window accepted, and the candidate order
/// around the highest.
///
/// A first packet has no highest yet, so candidates start at zero.
/// After the first accepted counter, the candidates walk outward from
/// the expected next counter: it first, then one forward and one
/// backward alternating — `last + 2`, `last`, `last + 3`, `last - 1`,
/// and so on — because a reordered packet lands within a few counters
/// of the expected one while a candidate far away is almost always a
/// forgery. The walk covers the forward window for reordering after
/// loss and the backward window for counters the window marked, and
/// nothing outside them.
///
/// The bitmap keeps one bit per counter of the window, set only after
/// a tag accepted the counter, the same shape the anti-replay window
/// of RFC 4303 §3.4.3 keeps for the same purpose of recording what a
/// tag accepted. The walk skips the set bits, so a packet that lands
/// below the highest spends its attempts on the counters the session
/// has not delivered instead of re-trying the ones it has. A packet
/// whose counter the window already accepted — a re-delivered
/// duplicate — fails every unmarked candidate and is dropped: the
/// window never tests a used nonce twice, which keeps a replayed
/// packet from reaching the interface and spares the tag attempts a
/// second walk over the accepted counters would spend.
#[derive(Debug, Default)]
struct RecvWindow {
    highest: Option<u64>,
    /// The counter the bitmap's bit zero names: the lower edge of the
    /// window, `highest - RECV_WINDOW_BACKWARD + 1`, clamped at zero
    /// while the highest is too small to hold a full window.
    base: u64,
    /// The accepted counters of the window, one bit each, indexed by
    /// `counter - base`. The window covers `RECV_WINDOW_FORWARD +
    /// RECV_WINDOW_BACKWARD` counters, and a `u128` holds their bits
    /// with room to spare.
    used: u128,
}

/// The bitmap covers the counters of both windows, in bits.
const _: () = assert!(
    RECV_WINDOW_FORWARD + RECV_WINDOW_BACKWARD < 128 && RECV_WINDOW_FORWARD + 1 < 128,
    "the window bits fit a u128"
);

impl RecvWindow {
    /// Decrypt the packet with the first candidate whose tag accepts
    /// it, in place, and hand the plaintext to `deliver`. A rejected
    /// candidate leaves the packet untouched for the next, so the
    /// candidates share the packet's one copy. A packet whose counter
    /// the window already accepted fails every candidate — the walk
    /// skips the marked counters — and returns `None`: the duplicate
    /// is dropped without a second attempt over the accepted ones.
    fn try_open<T>(
        &mut self,
        key: &TrafficKey,
        packet: &mut [u8],
        mut deliver: impl FnMut(DecompressedView<'_>) -> T,
    ) -> Option<T> {
        for counter in self.candidates() {
            if let Some(opened) = crypto::open_data(key, counter, packet) {
                self.note_accepted(counter);
                return Some(deliver(opened));
            }
        }
        None
    }

    /// Decrypt the packet under the one counter `counter` names, in
    /// place, and hand the plaintext to `deliver`. The burst path
    /// derives the counter from the authenticated burst id, so one
    /// attempt opens the packet; a failure is content nobody sealed
    /// under that id. The window records the acceptance, sliding over
    /// a counter above the highest and marking no bit for one below
    /// the base — the ring's id memory, not the bitmap, covers the
    /// re-delivery of a burst that old.
    fn try_open_at<T>(
        &mut self,
        counter: u64,
        key: &TrafficKey,
        packet: &mut [u8],
        mut deliver: impl FnMut(DecompressedView<'_>) -> T,
    ) -> Option<T> {
        let opened = crypto::open_data(key, counter, packet)?;
        self.note_accepted(counter);
        Some(deliver(opened))
    }

    /// The candidate counters in the order to try them, walking
    /// outward from the expected next counter of the highest
    /// accepted, without the counters whose bits the window set. The
    /// iterator carries the window's facts by value, so the window
    /// stays free to mutate while it iterates — this is the first pass
    /// of the open, and its order is the attempt order the packet pays.
    fn candidates(&self) -> Candidates {
        Candidates {
            highest: self.highest,
            base: self.base,
            used: self.used,
            step: 0,
        }
    }

    /// Whether the window already accepted `counter`. Counters below
    /// the base hold no bit, so they read as unused.
    #[cfg(test)]
    fn is_used(&self, counter: u64) -> bool {
        counter
            .checked_sub(self.base)
            .is_some_and(|index| (self.used >> index) & 1 == 1)
    }

    /// Record `counter` as accepted and slide the window over it. The
    /// base follows the highest, so the bits below the new base drop
    /// with their counters, and the bit of the accepted counter lands
    /// at its distance from the base. A counter below the base — one
    /// the burst path derived from an id far behind the highest —
    /// holds no bit: the re-delivery of a packet that old is the
    /// ring's to refuse, not the bitmap's.
    fn note_accepted(&mut self, counter: u64) {
        let highest = self.highest.unwrap_or(0).max(counter);
        let base = highest
            .saturating_sub(RECV_WINDOW_BACKWARD - 1)
            .max(self.base);
        debug_assert!(self.base <= base, "the base never moves backward");
        // A counter the burst path derived can sit far past the
        // highest — a burst whose sealed packet outran every plain
        // packet before it — so the slide can leave the bitmap's
        // width; every bit the window held is then below the new base.
        if base - self.base >= 128 {
            self.used = 0;
        } else {
            self.used >>= base - self.base;
        }
        self.base = base;
        self.highest = Some(highest);
        if let Some(index) = counter.checked_sub(base) {
            self.used |= 1 << index;
        }
    }
}

/// The candidate counters of one window, in the order to try them:
/// the expected next counter first, then the counters outward from
/// it — one forward, one backward, alternating — within the forward
/// and backward windows, without the counters the window accepted,
/// in one iteration with no allocation.
struct Candidates {
    highest: Option<u64>,
    /// The lower edge of the window the walk covers.
    base: u64,
    /// The accepted counters of the window, one bit each, indexed by
    /// `counter - base`.
    used: u128,
    step: usize,
}

impl Candidates {
    /// Whether the window accepted `counter` before this walk began.
    fn is_used(&self, counter: u64) -> bool {
        counter
            .checked_sub(self.base)
            .is_some_and(|index| (self.used >> index) & 1 == 1)
    }

    /// The next counter of the plain outward walk, before the bitmap
    /// filter drops the accepted ones.
    fn next_in_window(&mut self) -> Option<u64> {
        let forward = usize::try_from(RECV_WINDOW_FORWARD).expect("the window fits a usize");
        let backward = usize::try_from(RECV_WINDOW_BACKWARD).expect("the window fits a usize");
        let step = self.step;
        self.step += 1;
        match self.highest {
            None => u64::try_from(step).ok().filter(|_| step <= forward),
            Some(base) => {
                if step == 0 {
                    return Some(base.wrapping_add(1));
                }
                if step <= 2 * backward {
                    // The walk alternates around the expected counter:
                    // the odd steps walk forward, the even steps walk
                    // backward from the highest, both at the same
                    // distance from the expected one.
                    let distance = u64::try_from(step.div_ceil(2)).expect("a distance fits a u64");
                    if step % 2 == 1 {
                        Some(base.wrapping_add(1 + distance))
                    } else {
                        Some(base.saturating_sub(distance - 1))
                    }
                } else {
                    // The backward window, the smaller, ends first;
                    // the walk continues to the end of the forward
                    // window alone.
                    let distance = u64::try_from(step - backward).expect("a distance fits a u64");
                    (distance < u64::try_from(forward).expect("the window fits a u64"))
                        .then(|| base.wrapping_add(1 + distance))
                }
            }
        }
    }
}

impl Iterator for Candidates {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        let counter = self.next_in_window()?;
        if self.is_used(counter) {
            // The window already accepted this counter; the walk
            // spends no attempt on it. A re-delivery of it decrypts
            // in the second pass of the open instead.
            self.next()
        } else {
            Some(counter)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{self, TrafficKey};

    fn key() -> TrafficKey {
        TrafficKey::new(&[0x42u8; 32])
    }

    fn sealed(key: &TrafficKey, counter: u64) -> Vec<u8> {
        crypto::seal_data(key, counter, 0x0800, &[1, 2, 3, 4], None)
    }

    fn sealed_group(key: &TrafficKey, counter: u64, dst: Mac) -> Vec<u8> {
        crypto::seal_group_data(key, counter, dst, 0x0800, &[1, 2, 3, 4], None)
    }

    /// Feed one sealed packet to a window the way the engine hands a
    /// received datagram over: in place, over the packet's own bytes.
    /// The view the window hands over borrows the packet, so the
    /// tests inspect it through the closure the same way the engine
    /// does.
    fn open_sealed(
        window: &mut RecvWindow,
        key: &TrafficKey,
        packet: &mut Vec<u8>,
        mut inspect: impl FnMut(DecompressedView<'_>),
    ) {
        let slice = packet.as_mut_slice();
        window
            .try_open(key, slice, |view| {
                inspect(view);
            })
            .expect("the packet opens");
    }

    /// The same handover without an inspection: whether the packet
    /// opened.
    fn open_sealed_bool(window: &mut RecvWindow, key: &TrafficKey, packet: &mut Vec<u8>) -> bool {
        let slice = packet.as_mut_slice();
        window.try_open(key, slice, |_| ()).is_some()
    }

    #[test]
    fn in_order_packets_take_the_first_candidate() {
        let key = key();
        let mut window = RecvWindow::default();
        for counter in 0..8 {
            let mut packet = sealed(&key, counter);
            open_sealed(&mut window, &key, &mut packet, |opened| {
                assert_eq!(opened.dst, None);
                assert_eq!(opened.ethertype, 0x0800);
                assert_eq!(opened.payload, &[1, 2, 3, 4]);
                assert_eq!(opened.vnet, None);
            });
        }
        assert_eq!(window.highest, Some(7));
    }

    #[test]
    fn a_keepalive_round_trips_and_confirms_the_responder() {
        // An initiator's install is confirmed at once: the response it
        // processed carried the confirmation tag the fresh keys
        // derive. A responder's install waits for the proof, and the
        // keepalive the initiator sends is one: the open succeeds, no
        // frame comes of it, and the session stands confirmed.
        let traffic_key = TrafficKey::new(&[0x42u8; 32]);
        let segment_key = crypto::SegmentKey::new(&[0x42u8; 32]);
        let keys = SessionKeys {
            initiate: traffic_key.clone(),
            respond: traffic_key,
            initiate_segments: segment_key.clone(),
            respond_segments: segment_key,
        };
        let mut initiator = Session::new(
            keys.clone(),
            Role::Initiator,
            [0u8; crate::sizes::TOKEN],
            Instant::now(),
        );
        assert!(initiator.confirmed(), "the response confirmed the install");
        let mut responder = Session::new(
            keys,
            Role::Responder,
            [0u8; crate::sizes::TOKEN],
            Instant::now(),
        );
        assert!(
            !responder.confirmed(),
            "the response proves nothing to its sender"
        );
        let mut keepalive = initiator.seal_keepalive();
        responder
            .open_packet(&mut keepalive, |opened| {
                assert!(frame::is_keepalive(&opened));
            })
            .expect("the keepalive opens");
        assert!(responder.confirmed(), "the open proved the keys");
    }

    #[test]
    fn offload_metadata_round_trips_through_the_window() {
        let traffic_key = TrafficKey::new(&[0x42u8; 32]);
        let vnet = frame::VnetHeader {
            flags: 1,
            gso_type: 1,
            hdr_len: 54,
            gso_size: 1440,
            csum_start: 20,
            csum_offset: 16,
        };
        let segment_key = crypto::SegmentKey::new(&[0x42u8; 32]);
        let mut session = Session::new(
            SessionKeys {
                initiate: traffic_key.clone(),
                respond: traffic_key,
                initiate_segments: segment_key.clone(),
                respond_segments: segment_key,
            },
            Role::Initiator,
            [0u8; crate::sizes::TOKEN],
            Instant::now(),
        );
        let (mut packet, _) = session.seal_frame(0x0800, &[7; 100], Some(vnet));
        session
            .open_packet(&mut packet, |opened| {
                assert_eq!(opened.dst, None);
                assert_eq!(opened.ethertype, 0x0800);
                assert_eq!(opened.payload, &[7; 100]);
                assert_eq!(opened.vnet, Some(vnet));
            })
            .expect("the packet opens");
    }

    #[test]
    fn group_frames_round_trip_through_the_window() {
        let key = key();
        let dst: Mac = [0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb];
        let mut window = RecvWindow::default();
        let mut packet = sealed_group(&key, 0, dst);
        open_sealed(&mut window, &key, &mut packet, |opened| {
            assert_eq!(opened.dst, Some(dst));
            assert_eq!(opened.ethertype, 0x0800);
            assert_eq!(opened.payload, &[1, 2, 3, 4]);
            assert_eq!(opened.vnet, None);
        });
    }

    #[test]
    fn loss_is_covered_by_the_forward_window() {
        let key = key();
        let mut window = RecvWindow::default();
        let mut first = sealed(&key, 0);
        open_sealed(&mut window, &key, &mut first, |_| ());
        // Counters 1 through 9 are lost; 10 arrives.
        let mut tenth = sealed(&key, 10);
        open_sealed(&mut window, &key, &mut tenth, |_| ());
        assert_eq!(window.highest, Some(10));
    }

    #[test]
    fn beyond_the_forward_window_is_dropped() {
        let key = key();
        let mut window = RecvWindow::default();
        let mut first = sealed(&key, 0);
        open_sealed(&mut window, &key, &mut first, |_| ());
        let far = RECV_WINDOW_FORWARD + 1;
        let mut beyond = sealed(&key, far);
        assert!(!open_sealed_bool(&mut window, &key, &mut beyond));
        assert_eq!(window.highest, Some(0));
    }

    #[test]
    fn re_delivered_duplicates_are_dropped() {
        // The window marks every counter a tag accepted, and the
        // candidate walk skips the marked ones. A re-delivered
        // duplicate therefore fails every candidate and is dropped
        // instead of decrypting a second time: the session never
        // tests a used nonce again, which replays no packet to the
        // interface and spends no tag attempts on the delivery.
        let key = key();
        let mut window = RecvWindow::default();
        let mut first = sealed(&key, 5);
        open_sealed(&mut window, &key, &mut first, |_| ());
        let mut duplicate = sealed(&key, 5);
        assert!(!open_sealed_bool(&mut window, &key, &mut duplicate));
        assert_eq!(window.highest, Some(5));
    }

    #[test]
    fn duplicates_do_not_lower_the_highest() {
        let key = key();
        let mut window = RecvWindow::default();
        let mut first = sealed(&key, 5);
        open_sealed(&mut window, &key, &mut first, |_| ());
        let mut earlier = sealed(&key, 4);
        open_sealed(&mut window, &key, &mut earlier, |_| ());
        assert_eq!(window.highest, Some(5));
    }

    #[test]
    fn a_packet_below_the_backward_window_is_dropped() {
        let key = key();
        let mut window = RecvWindow::default();
        let mut first = sealed(&key, 50);
        open_sealed(&mut window, &key, &mut first, |_| ());
        let old = 50 - RECV_WINDOW_BACKWARD;
        let mut below = sealed(&key, old);
        assert!(!open_sealed_bool(&mut window, &key, &mut below));
    }

    /// A session with both directions under one traffic key and one
    /// segment key, so a test can seal and open through the same
    /// object the way two nodes would through two.
    fn mirrored_session(token: [u8; crate::sizes::TOKEN]) -> Session {
        let traffic_key = key();
        let segment_key = crypto::SegmentKey::new(&[0x42u8; 32]);
        Session::new(
            SessionKeys {
                initiate: traffic_key.clone(),
                respond: traffic_key,
                initiate_segments: segment_key.clone(),
                respond_segments: segment_key,
            },
            Role::Initiator,
            token,
            Instant::now(),
        )
    }

    #[test]
    fn a_straggled_burst_opens_far_behind_the_window() {
        // A burst completes after the plain packets of its session
        // pushed the highest far past its own counter. The plain walk
        // would drop it — its counter sits below the backward window —
        // but the id names the counter, so the open takes one attempt
        // at it however far behind the burst completes.
        let mut token = [0u8; crate::sizes::TOKEN];
        token[..4].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        let mut session = mirrored_session(token);
        let (mut straggler, counter) = session.seal_frame(0x0800, &[9; 200], None);
        let id = session.burst_id(counter);
        let depth = RECV_WINDOW_BACKWARD * 4;
        for _ in 0..depth {
            let (mut plain, _) = session.seal_frame(0x0800, &[4; 20], None);
            session
                .open_packet(&mut plain, |_| ())
                .expect("the plain packet opens");
        }
        assert!(
            session
                .highest_received()
                .expect("the plain packets opened")
                > counter + RECV_WINDOW_BACKWARD
        );
        session
            .open_burst_packet(id, &mut straggler, |opened| {
                assert_eq!(opened.payload, &[9; 200]);
            })
            .expect("the straggled burst opens at the counter its id names");
        // The burst's counter sits below the base, so it marks no bit
        // and drags neither the highest nor the window backward.
        assert_eq!(session.highest_received(), Some(depth));
    }

    #[test]
    fn the_burst_counter_resolves_the_wrap_of_the_id() {
        // The id carries the counter's low 32 bits, so a session whose
        // counter crosses 2^32 wraps the id. The receiver resolves the
        // high bits from the counter the window expects, and the burst
        // opens at the counter the sender used, not at the low bits
        // read alone.
        let mut token = [0u8; crate::sizes::TOKEN];
        token[..4].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        let mut session = mirrored_session(token);
        // The straggler seals past the wrap, at a counter whose low
        // bits read as a small number.
        session.send_counter = u64::from(u32::MAX) + 6;
        let (mut straggler, counter) = session.seal_frame(0x0800, &[9; 50], None);
        let id = session.burst_id(counter);
        // The plain traffic that passed the straggler brought the
        // window past the wrap with it.
        session.recv.highest = Some(u64::from(u32::MAX) + 12);
        session
            .open_burst_packet(id, &mut straggler, |opened| {
                assert_eq!(opened.payload, &[9; 50]);
            })
            .expect("the burst opens across the id's wrap");
    }

    #[test]
    fn a_burst_of_the_wrong_id_fails_its_one_attempt() {
        let mut token = [0u8; crate::sizes::TOKEN];
        token[..4].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        let mut session = mirrored_session(token);
        let (mut packet, _) = session.seal_frame(0x0800, &[9; 50], None);
        // An id no packet of the session was sealed under names a
        // counter nobody used; the one attempt fails and the packet
        // drops.
        let stranger = session.burst_id(9_999);
        assert!(session
            .open_burst_packet(stranger, &mut packet, |_| ())
            .is_none());
    }

    #[test]
    fn an_open_far_above_the_highest_resets_the_bitmap() {
        // A burst whose sealed packet outran every plain packet before
        // it slides the window past the bitmap's whole width; the bits
        // below the new base drop instead of shifting out of the word.
        let key = key();
        let mut window = RecvWindow::default();
        for counter in 0..4 {
            let mut packet = sealed(&key, counter);
            open_sealed(&mut window, &key, &mut packet, |_| ());
        }
        assert!(window.is_used(2));
        let far_ahead = 1_000;
        let mut far = sealed(&key, far_ahead);
        window
            .try_open_at(far_ahead, &key, &mut far, |_| ())
            .expect("the far-ahead counter opens");
        assert_eq!(window.highest, Some(far_ahead));
        assert!(!window.is_used(2));
        assert!(window.is_used(far_ahead));
    }

    #[test]
    fn a_packet_from_the_wrong_key_is_dropped() {
        let one = key();
        let two = TrafficKey::new(&[0x00u8; 32]);
        let mut window = RecvWindow::default();
        let mut foreign = sealed(&two, 0);
        assert!(!open_sealed_bool(&mut window, &one, &mut foreign));
        assert_eq!(window.highest, None);
    }

    #[test]
    fn a_first_packet_needs_no_prior_highest() {
        let key = key();
        let mut window = RecvWindow::default();
        let mut first = sealed(&key, 0);
        assert!(open_sealed_bool(&mut window, &key, &mut first));
        assert_eq!(window.highest, Some(0));
    }

    #[test]
    fn the_candidates_walk_outward_from_the_expected_counter() {
        // A reordered packet lands within a few counters of the
        // expected one, so the walk tries the nearest counters first:
        // the expected one, then one forward and one backward,
        // alternating. The backward window, the smaller, ends first
        // and the forward walk continues alone.
        let window = RecvWindow {
            highest: Some(100),
            base: 100 - RECV_WINDOW_BACKWARD + 1,
            used: 0,
        };
        let candidates: Vec<u64> = window.candidates().collect();
        assert_eq!(candidates[0], 101, "the expected counter first");
        assert_eq!(candidates[1], 102);
        assert_eq!(candidates[2], 100);
        assert_eq!(candidates[3], 103);
        assert_eq!(candidates[4], 99);
        assert_eq!(candidates[31], 117);
        assert_eq!(candidates[32], 85, "the backward window end");
        assert_eq!(candidates[33], 118, "the forward walk continues alone");
        assert_eq!(candidates[79], 164, "the forward window end");
        assert_eq!(
            candidates.len(),
            usize::try_from(RECV_WINDOW_FORWARD + RECV_WINDOW_BACKWARD)
                .expect("the windows fit a usize"),
            "the windows admit nothing else"
        );
        // No counter is tried twice, and the candidates cover exactly
        // the two windows.
        let mut sorted = candidates.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), candidates.len(), "no candidate repeats");
        assert_eq!(sorted.first(), Some(&(100 - RECV_WINDOW_BACKWARD + 1)));
        assert_eq!(sorted.last(), Some(&(100 + RECV_WINDOW_FORWARD)));
    }

    #[test]
    fn the_candidates_of_a_first_packet_start_at_zero() {
        let window = RecvWindow::default();
        let candidates: Vec<u64> = window.candidates().collect();
        assert_eq!(candidates.first(), Some(&0));
        assert_eq!(
            candidates.len(),
            usize::try_from(RECV_WINDOW_FORWARD + 1).expect("the window fits a usize"),
            "the forward window covers the counters from zero"
        );
    }

    /// Accept the counters of a packet sequence into a fresh window,
    /// the way a stream of sealed packets would.
    fn window_with(counters: &[u64]) -> RecvWindow {
        let mut window = RecvWindow::default();
        for counter in counters {
            window.note_accepted(*counter);
        }
        window
    }

    #[test]
    fn the_walk_skips_the_accepted_counters() {
        // The counters 0 and 2 are accepted; the counter 1 packet
        // lands below the highest. Its pass tries the counters the
        // window has not accepted, in the walk's distance order — the
        // accepted 2 costs it no attempt, where the plain walk would
        // have spent one on it before reaching 1.
        let window = window_with(&[0, 2]);
        let unused: Vec<u64> = window.candidates().collect();
        assert_eq!(&unused[..5], &[3, 4, 5, 1, 6]);
        assert!(!unused.contains(&0), "the accepted counter is skipped");
        assert!(!unused.contains(&2), "the accepted counter is skipped");
    }

    #[test]
    fn a_duplicate_arriving_after_other_packets_is_dropped() {
        // The counters 5 and 7 are accepted, so a re-delivery of 5
        // rides out the whole unused pass and dies there: every
        // candidate it holds fails, and the window spends no attempt
        // on the accepted counters.
        let key = key();
        let mut window = window_with(&[5, 7]);
        let mut duplicate = sealed(&key, 5);
        assert!(!open_sealed_bool(&mut window, &key, &mut duplicate));
        assert_eq!(window.highest, Some(7));
    }

    #[test]
    fn the_window_slides_with_the_highest() {
        // A window that accepted 0 through 20 slides its base to 20
        // minus the backward window, and the bits of the counters
        // below the base drop with their counters.
        let window = window_with(&(0..=20).collect::<Vec<u64>>());
        assert_eq!(window.highest, Some(20));
        assert_eq!(window.base, 20 - RECV_WINDOW_BACKWARD + 1);
        assert!(window.is_used(20));
        assert!(window.is_used(20 - RECV_WINDOW_BACKWARD + 1));
        assert!(
            !window.is_used(4),
            "a counter below the window holds no bit"
        );
        // A duplicate of any accepted counter fails the walk: the
        // bitmap keeps it off the candidates.
        let key = key();
        let mut window = window_with(&(0..=20).collect::<Vec<u64>>());
        let mut duplicate = sealed(&key, 20);
        assert!(!open_sealed_bool(&mut window, &key, &mut duplicate));
    }

    #[test]
    fn the_bitmap_survives_a_far_forward_arrival() {
        // A first arrival at the forward window's edge slides the
        // window onto itself and keeps its own bit; nothing else
        // holds a bit yet, so the window admits the whole forward
        // range above it.
        let key = key();
        let mut window = RecvWindow::default();
        let far = RECV_WINDOW_FORWARD;
        let mut edge = sealed(&key, far);
        assert!(open_sealed_bool(&mut window, &key, &mut edge));
        assert_eq!(window.highest, Some(far));
        assert!(window.is_used(far));
        assert!(
            !window.is_used(far - 1),
            "the counters before the edge hold no bit"
        );
        // The next in-order packet takes the first candidate again.
        let mut next = sealed(&key, far + 1);
        assert!(open_sealed_bool(&mut window, &key, &mut next));
        assert_eq!(window.highest, Some(far + 1));
    }
}
