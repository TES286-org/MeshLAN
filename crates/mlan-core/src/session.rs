//! Session state: traffic keys and the implicit nonce counters.
//!
//! Each direction of a session keeps a 64-bit counter that doubles as
//! the AES-GCM nonce; the counter never travels on the wire. The
//! receiver guesses it within a window, and a bitmap of the counters
//! the window has already accepted keeps the guess off them. See
//! `docs/PROTOCOL.md`.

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
}

impl Session {
    /// Install a session from derived keys.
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
        }
    }

    /// Encrypt one unicast frame into a data packet. `vnet` is the
    /// frame's offload metadata; the packet stays markerless when it
    /// is trivial.
    pub fn seal_frame(
        &mut self,
        ethertype: u16,
        payload: &[u8],
        vnet: Option<frame::VnetHeader>,
    ) -> Vec<u8> {
        let packet = crypto::seal_data(
            self.role.send_key(&self.keys),
            self.send_counter,
            ethertype,
            payload,
            vnet,
        );
        self.send_counter += 1;
        packet
    }

    /// Encrypt one group frame into a data packet. The destination
    /// travels inside the encrypted plaintext in the group form; see
    /// `docs/PROTOCOL.md`.
    pub fn seal_group_frame(
        &mut self,
        dst: Mac,
        ethertype: u16,
        payload: &[u8],
        vnet: Option<frame::VnetHeader>,
    ) -> Vec<u8> {
        let packet = crypto::seal_group_data(
            self.role.send_key(&self.keys),
            self.send_counter,
            dst,
            ethertype,
            payload,
            vnet,
        );
        self.send_counter += 1;
        packet
    }

    /// Decrypt one data packet and hand its decompressed form to
    /// `deliver`. Returns `None` when every candidate in the window
    /// fails the tag, and the value `deliver` returned when one
    /// accepts.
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
        self.recv
            .try_open(self.role.recv_key(&self.keys), packet, deliver)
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
/// loss and the backward window for re-delivered duplicates, and
/// nothing outside them.
///
/// The bitmap keeps one bit per counter of the window, set only after
/// a tag accepted the counter, the same shape the anti-replay window
/// of RFC 4303 §3.4.3 keeps for the same purpose of recording what a
/// tag accepted. The walk skips the set bits, so a packet that lands
/// below the highest spends its attempts on the counters the session
/// has not delivered instead of re-trying the ones it has; when every
/// cleared bit fails, the set ones are walked from the highest
/// downward, which decrypts a re-delivered duplicate — the one arrival
/// whose counter the first pass cannot name is the one the window
/// already holds.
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
    /// candidates share the packet's one copy.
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
        // Every candidate the window has not accepted failed, so the
        // packet is a re-delivery of a counter the window accepted, or
        // no packet of this session. The accepted counters, nearest
        // the highest first, hold the duplicates; the rest of the
        // arrivals end at the drop.
        for counter in self.accepted_descending() {
            if let Some(opened) = crypto::open_data(key, counter, packet) {
                return Some(deliver(opened));
            }
        }
        None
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
    fn is_used(&self, counter: u64) -> bool {
        counter
            .checked_sub(self.base)
            .is_some_and(|index| (self.used >> index) & 1 == 1)
    }

    /// Record `counter` as accepted and slide the window over it. The
    /// base follows the highest, so the bits below the new base drop
    /// with their counters, and the bit of the accepted counter lands
    /// at its distance from the base.
    fn note_accepted(&mut self, counter: u64) {
        let highest = self.highest.unwrap_or(0).max(counter);
        let base = highest
            .saturating_sub(RECV_WINDOW_BACKWARD - 1)
            .max(self.base);
        debug_assert!(self.base <= base, "the base never moves backward");
        let slide = base - self.base;
        self.used >>= slide;
        self.base = base;
        self.highest = Some(highest);
        let index = counter
            .checked_sub(base)
            .expect("the accepted counter sits inside the window");
        self.used |= 1 << index;
    }

    /// The accepted counters of the backward window, from the highest
    /// downward — the order a re-delivered duplicate is nearest in.
    fn accepted_descending(&self) -> AcceptedCounters<'_> {
        AcceptedCounters {
            window: self,
            step: 0,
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

/// The accepted counters of the backward window, from the highest
/// downward: the counters whose bits are set, the nearest first.
struct AcceptedCounters<'a> {
    window: &'a RecvWindow,
    step: usize,
}

impl Iterator for AcceptedCounters<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        let highest = self.window.highest?;
        let backward = usize::try_from(RECV_WINDOW_BACKWARD).expect("the window fits a usize");
        while self.step < backward {
            // A counter below zero ends the backward window; the
            // counters below the base read unused anyway, so their
            // bits stop the walk there.
            let counter =
                highest.checked_sub(u64::try_from(self.step).expect("the window fits a u64"))?;
            self.step += 1;
            if self.window.is_used(counter) {
                return Some(counter);
            }
        }
        None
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
        let mut session = Session::new(
            SessionKeys {
                initiate: traffic_key.clone(),
                respond: traffic_key,
            },
            Role::Initiator,
            [0u8; crate::sizes::TOKEN],
            Instant::now(),
        );
        let mut packet = session.seal_frame(0x0800, &[7; 100], Some(vnet));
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
    fn duplicates_are_accepted_below_the_highest() {
        let key = key();
        let mut window = RecvWindow::default();
        let mut first = sealed(&key, 5);
        open_sealed(&mut window, &key, &mut first, |_| ());
        let mut duplicate = sealed(&key, 5);
        assert!(open_sealed_bool(&mut window, &key, &mut duplicate));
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
        // The accepted counters walk from the highest downward, in
        // the order a re-delivered duplicate is nearest in.
        let accepted: Vec<u64> = window.accepted_descending().collect();
        assert_eq!(accepted, vec![2, 0]);
    }

    #[test]
    fn a_duplicate_arriving_after_other_packets_still_opens() {
        // The counters 5 and 7 are accepted, so a re-delivery of 5
        // rides out the whole unused pass first — every candidate it
        // holds fails — and decrypts in the second pass over the
        // accepted counters.
        let key = key();
        let mut window = window_with(&[5, 7]);
        let mut duplicate = sealed(&key, 5);
        assert!(open_sealed_bool(&mut window, &key, &mut duplicate));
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
        let accepted: Vec<u64> = window.accepted_descending().collect();
        assert_eq!(accepted, (5..=20).rev().collect::<Vec<u64>>());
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
