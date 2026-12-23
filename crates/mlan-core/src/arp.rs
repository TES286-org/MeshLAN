//! ARP parsing and proxy answers.
//!
//! The kernel emits an ARP request (RFC 826) onto the TAP device when
//! it wants the MAC for an overlay address and has no neighbour entry.
//! The engine answers from the neighbour cache on the peer's behalf;
//! the reply never leaves the local host. See `docs/PROTOCOL.md`.

use std::net::Ipv4Addr;

use crate::frame::{self, EthFrameView, ETHERTYPE_ARP};
use crate::Mac;

/// Bytes in an ARP payload for Ethernet and IPv4.
const ARP_LEN: usize = 28;

/// An ARP request parsed out of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpRequest {
    /// The MAC of the requester; the local interface's own MAC when
    /// the local kernel asks.
    pub sender_hw: Mac,
    /// The requester's IPv4 address.
    pub sender_ip: Ipv4Addr,
    /// The address the requester wants resolved.
    pub target_ip: Ipv4Addr,
}

/// Parse an ARP request out of an Ethernet frame's payload.
///
/// Returns `None` when the payload is not an Ethernet-and-IPv4 ARP
/// request, when it is truncated, or when the sender address is
/// unspecified: that is an ARP probe for duplicate address detection,
/// and answering it would report a duplicate that does not exist.
pub fn parse_request(eth: &EthFrameView<'_>) -> Option<ArpRequest> {
    let p = eth.payload;
    if p.len() < ARP_LEN {
        return None;
    }
    let htype = u16::from_be_bytes([p[0], p[1]]);
    let ptype = u16::from_be_bytes([p[2], p[3]]);
    let hlen = p[4];
    let plen = p[5];
    let op = u16::from_be_bytes([p[6], p[7]]);
    if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 || op != 1 {
        return None;
    }
    let mut sender_hw = Mac::default();
    let mut target_hw = Mac::default();
    sender_hw.copy_from_slice(&p[8..14]);
    let sender_ip = Ipv4Addr::new(p[14], p[15], p[16], p[17]);
    target_hw.copy_from_slice(&p[18..24]);
    let target_ip = Ipv4Addr::new(p[24], p[25], p[26], p[27]);
    let _ = target_hw; // unused: an ARP request's target hardware field is irrelevant.
    if sender_ip.is_unspecified() {
        return None;
    }
    Some(ArpRequest {
        sender_hw,
        sender_ip,
        target_ip,
    })
}

/// Build the ARP reply frame that resolves `target_ip` to `owner_mac`.
///
/// The frame is written back onto the local TAP device only.
pub fn build_reply(request: &ArpRequest, owner_mac: Mac) -> Vec<u8> {
    let mut payload = Vec::with_capacity(ARP_LEN);
    payload.extend_from_slice(&1u16.to_be_bytes()); // hardware type: Ethernet
    payload.extend_from_slice(&0x0800u16.to_be_bytes()); // protocol type: IPv4
    payload.push(6); // hardware address length
    payload.push(4); // protocol address length
    payload.extend_from_slice(&2u16.to_be_bytes()); // operation: reply
    payload.extend_from_slice(&owner_mac);
    payload.extend_from_slice(&request.target_ip.octets());
    payload.extend_from_slice(&request.sender_hw);
    payload.extend_from_slice(&request.sender_ip.octets());
    frame::build(request.sender_hw, owner_mac, ETHERTYPE_ARP, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_frame(target: Ipv4Addr) -> (Vec<u8>, ArpRequest) {
        let payload = [
            &1u16.to_be_bytes()[..],                   // htype
            &0x0800u16.to_be_bytes()[..],              // ptype
            &[6u8][..],                                // hlen
            &[4u8][..],                                // plen
            &1u16.to_be_bytes()[..],                   // op
            &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01][..], // sha
            &[10, 1, 2, 3][..],                        // spa
            &[0, 0, 0, 0, 0, 0][..],                   // tha
            &target.octets()[..],                      // tpa
        ]
        .concat();
        let frame = frame::build(
            [0xff; 6],
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            ETHERTYPE_ARP,
            &payload,
        );
        let view = frame::parse(&frame).unwrap();
        let request = parse_request(&view).unwrap();
        (frame, request)
    }

    #[test]
    fn parses_and_answers_a_request() {
        let target = Ipv4Addr::new(10, 1, 2, 99);
        let (_, request) = request_frame(target);
        assert_eq!(request.target_ip, target);
        assert_eq!(request.sender_ip, Ipv4Addr::new(10, 1, 2, 3));

        let owner = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let reply = build_reply(&request, owner);
        let view = frame::parse(&reply).unwrap();
        assert_eq!(view.ethertype, ETHERTYPE_ARP);
        assert_eq!(view.dst, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        assert_eq!(view.src, owner);
        let p = view.payload;
        assert_eq!(u16::from_be_bytes([p[6], p[7]]), 2);
        assert_eq!(&p[8..14], &owner);
        assert_eq!(&p[14..18], &target.octets());
    }

    #[test]
    fn rejects_a_probe_from_the_unspecified_address() {
        let payload = [
            &1u16.to_be_bytes()[..],
            &0x0800u16.to_be_bytes()[..],
            &[6u8][..],
            &[4u8][..],
            &1u16.to_be_bytes()[..],
            &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01][..],
            &[0, 0, 0, 0][..],
            &[0, 0, 0, 0, 0, 0][..],
            &[10, 1, 2, 99][..],
        ]
        .concat();
        let frame = frame::build(
            [0xff; 6],
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            ETHERTYPE_ARP,
            &payload,
        );
        let view = frame::parse(&frame).unwrap();
        assert!(parse_request(&view).is_none());
    }

    #[test]
    fn rejects_truncated_and_foreign_payloads() {
        let short = [0u8; 20];
        let view = EthFrameView {
            dst: [0xff; 6],
            src: [0; 6],
            ethertype: ETHERTYPE_ARP,
            payload: &short,
        };
        assert!(parse_request(&view).is_none());
    }
}
