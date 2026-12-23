//! Session state: traffic keys and the implicit nonce counters.
//!
//! Each direction of a session keeps a 64-bit counter that doubles as
//! the AES-GCM nonce; the counter never travels on the wire. The
//! receiver guesses it within a window. See `docs/PROTOCOL.md`.

use std::time::Instant;

use crate::crypto::{self, SessionKeys, TrafficKey};
use crate::frame::{self, Decompressed};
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

    /// Decrypt one data packet into its decompressed form. Returns
    /// `None` when every candidate in the window fails the tag.
    pub fn open_packet(&mut self, packet: &[u8]) -> Option<Decompressed> {
        let key = self.role.recv_key(&self.keys).clone();
        self.recv.try_open(&key, packet)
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

/// The receiver-side counter guess: the highest counter accepted, and
/// the candidate order around it.
///
/// A first packet has no highest yet, so candidates start at zero. The
/// candidate order puts the next counter first, then the remaining
/// forward range for reordering after loss, then the backward range
/// for re-delivered duplicates.
#[derive(Debug, Default)]
struct RecvWindow {
    highest: Option<u64>,
}

impl RecvWindow {
    fn try_open(&mut self, key: &TrafficKey, packet: &[u8]) -> Option<Decompressed> {
        let candidates: Vec<u64> = match self.highest {
            None => (0..=RECV_WINDOW_FORWARD).collect(),
            Some(base) => {
                let mut order = Vec::with_capacity(
                    usize::try_from(RECV_WINDOW_FORWARD + RECV_WINDOW_BACKWARD)
                        .expect("the counter windows fit a usize"),
                );
                order.extend(base + 1..=base + RECV_WINDOW_FORWARD);
                let backward_start = base.saturating_sub(RECV_WINDOW_BACKWARD - 1);
                order.extend((backward_start..=base).rev());
                order
            }
        };
        for counter in candidates {
            if let Some(opened) = crypto::open_data(key, counter, packet) {
                if self.highest.is_none_or(|highest| counter > highest) {
                    self.highest = Some(counter);
                }
                return Some(opened);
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
        TrafficKey([0x42u8; 32])
    }

    fn sealed(key: &TrafficKey, counter: u64) -> Vec<u8> {
        crypto::seal_data(key, counter, 0x0800, &[1, 2, 3, 4], None)
    }

    fn sealed_group(key: &TrafficKey, counter: u64, dst: Mac) -> Vec<u8> {
        crypto::seal_group_data(key, counter, dst, 0x0800, &[1, 2, 3, 4], None)
    }

    #[test]
    fn in_order_packets_take_the_first_candidate() {
        let key = key();
        let mut window = RecvWindow::default();
        for counter in 0..8 {
            let opened = window.try_open(&key, &sealed(&key, counter)).unwrap();
            assert_eq!(
                opened,
                Decompressed::Unicast {
                    ethertype: 0x0800,
                    payload: vec![1, 2, 3, 4],
                    vnet: None
                }
            );
        }
        assert_eq!(window.highest, Some(7));
    }

    #[test]
    fn offload_metadata_round_trips_through_the_window() {
        let traffic_key = TrafficKey([0x42u8; 32]);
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
        let packet = session.seal_frame(0x0800, &[7; 100], Some(vnet));
        let opened = session.open_packet(&packet).expect("the packet opens");
        assert_eq!(
            opened,
            Decompressed::Unicast {
                ethertype: 0x0800,
                payload: vec![7; 100],
                vnet: Some(vnet)
            }
        );
    }

    #[test]
    fn group_frames_round_trip_through_the_window() {
        let key = key();
        let dst: Mac = [0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb];
        let mut window = RecvWindow::default();
        let opened = window
            .try_open(&key, &sealed_group(&key, 0, dst))
            .expect("the group packet opens");
        assert_eq!(
            opened,
            Decompressed::Group {
                dst,
                ethertype: 0x0800,
                payload: vec![1, 2, 3, 4],
                vnet: None
            }
        );
    }

    #[test]
    fn loss_is_covered_by_the_forward_window() {
        let key = key();
        let mut window = RecvWindow::default();
        window.try_open(&key, &sealed(&key, 0)).unwrap();
        // Counters 1 through 9 are lost; 10 arrives.
        window.try_open(&key, &sealed(&key, 10)).unwrap();
        assert_eq!(window.highest, Some(10));
    }

    #[test]
    fn beyond_the_forward_window_is_dropped() {
        let key = key();
        let mut window = RecvWindow::default();
        window.try_open(&key, &sealed(&key, 0)).unwrap();
        let far = RECV_WINDOW_FORWARD + 1;
        assert!(window.try_open(&key, &sealed(&key, far)).is_none());
        assert_eq!(window.highest, Some(0));
    }

    #[test]
    fn duplicates_are_accepted_below_the_highest() {
        let key = key();
        let mut window = RecvWindow::default();
        window.try_open(&key, &sealed(&key, 5)).unwrap();
        assert!(window.try_open(&key, &sealed(&key, 5)).is_some());
        assert_eq!(window.highest, Some(5));
    }

    #[test]
    fn duplicates_do_not_lower_the_highest() {
        let key = key();
        let mut window = RecvWindow::default();
        window.try_open(&key, &sealed(&key, 5)).unwrap();
        window.try_open(&key, &sealed(&key, 4)).unwrap();
        assert_eq!(window.highest, Some(5));
    }

    #[test]
    fn a_packet_below_the_backward_window_is_dropped() {
        let key = key();
        let mut window = RecvWindow::default();
        window.try_open(&key, &sealed(&key, 50)).unwrap();
        let old = 50 - RECV_WINDOW_BACKWARD;
        assert!(window.try_open(&key, &sealed(&key, old)).is_none());
    }

    #[test]
    fn a_packet_from_the_wrong_key_is_dropped() {
        let one = key();
        let two = TrafficKey([0x00u8; 32]);
        let mut window = RecvWindow::default();
        assert!(window.try_open(&one, &sealed(&two, 0)).is_none());
        assert_eq!(window.highest, None);
    }

    #[test]
    fn a_first_packet_needs_no_prior_highest() {
        let key = key();
        let mut window = RecvWindow::default();
        assert!(window.try_open(&key, &sealed(&key, 0)).is_some());
        assert_eq!(window.highest, Some(0));
    }
}
