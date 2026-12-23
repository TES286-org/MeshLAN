//! NDP parsing and proxy answers.
//!
//! The kernel emits a neighbour solicitation (RFC 4861, `ICMPv6` type
//! 135) onto the TAP device when it wants the MAC for an overlay
//! address and has no neighbour entry. The engine answers with a
//! neighbour advertisement (type 136) built from the neighbour cache;
//! the advertisement never leaves the local host. See
//! `docs/PROTOCOL.md`.

use std::net::Ipv6Addr;

use crate::frame::{self, EthFrameView, ETHERTYPE_IPV6};
use crate::Mac;

/// Bytes in an IPv6 header.
const IPV6_HEADER_LEN: usize = 40;

/// `ICMPv6` neighbour solicitation, RFC 4861 section 4.3.
const ICMPV6_NS: u8 = 135;

/// `ICMPv6` neighbour advertisement, RFC 4861 section 4.4.
const ICMPV6_NA: u8 = 136;

/// `ICMPv6` target link-layer address option, RFC 4861 section 4.6.2.
const ND_OPTION_TARGET_LL: u8 = 2;

/// A neighbour solicitation parsed out of an Ethernet frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeighbourSolicitation {
    /// The address the kernel wants resolved.
    pub target: Ipv6Addr,
    /// The IPv6 source of the solicitation: the local interface's own
    /// address.
    pub sender: Ipv6Addr,
    /// The MAC that sent the solicitation: the local interface's own
    /// MAC.
    pub sender_hw: Mac,
}

/// Parse a neighbour solicitation out of an Ethernet frame.
///
/// Returns `None` when the frame is not an IPv6 neighbour solicitation
/// the local kernel emitted: wrong `EtherType`, wrong next header,
/// truncated, or sent from the unspecified address — that last case is
/// duplicate address detection (RFC 4862), which answering would
/// wrongly report as a duplicate.
pub fn parse_solicitation(eth: &EthFrameView<'_>) -> Option<NeighbourSolicitation> {
    if eth.ethertype != ETHERTYPE_IPV6 || eth.payload.len() < IPV6_HEADER_LEN + 24 {
        return None;
    }
    let p = eth.payload;
    let next_header = p[6];
    if next_header != 58 {
        return None;
    }
    let sender = ipv6(&p[8..24]);
    if sender.is_unspecified() {
        return None;
    }
    let icmp = &p[IPV6_HEADER_LEN..];
    if icmp[0] != ICMPV6_NS || icmp[1] != 0 {
        return None;
    }
    // Type, code, checksum, and a 4-byte reserved field precede the
    // target address (RFC 4861 section 4.3).
    let target = ipv6(&icmp[8..24]);
    Some(NeighbourSolicitation {
        target,
        sender,
        sender_hw: eth.src,
    })
}

/// Build the neighbour advertisement frame that resolves `target` to
/// `owner_mac`.
///
/// The advertisement carries the solicited and override flags and a
/// correct `ICMPv6` checksum. The frame is written back onto the local
/// TAP device only.
pub fn build_advertisement(ns: &NeighbourSolicitation, owner_mac: Mac) -> Vec<u8> {
    // ICMPv6 body: type, code, checksum, reserved flags, target, and
    // the target link-layer option.
    let mut body = Vec::with_capacity(32);
    body.push(ICMPV6_NA);
    body.push(0);
    body.extend_from_slice(&[0, 0]); // checksum, filled below.
    body.extend_from_slice(&0x6000_0000u32.to_be_bytes()); // solicited | override
    body.extend_from_slice(&ns.target.octets());
    body.push(ND_OPTION_TARGET_LL);
    body.push(1); // option length in units of 8 octets.
    body.extend_from_slice(&owner_mac);
    debug_assert_eq!(body.len(), 32);

    let checksum = icmpv6_checksum(&ns.target, &ns.sender, &body);
    body[2..4].copy_from_slice(&checksum.to_be_bytes());

    // IPv6 header: payload length 32, next header ICMPv6, hop limit
    // 255, source the resolved address, destination the requester.
    let mut packet = Vec::with_capacity(IPV6_HEADER_LEN + body.len());
    packet.extend_from_slice(&0x6000_0000u32.to_be_bytes()); // version and flow.
    packet.extend_from_slice(
        &u16::try_from(body.len())
            .expect("the advertisement body fits a u16")
            .to_be_bytes(),
    );
    packet.push(58);
    packet.push(255);
    packet.extend_from_slice(&ns.target.octets());
    packet.extend_from_slice(&ns.sender.octets());
    packet.extend_from_slice(&body);

    frame::build(ns.sender_hw, owner_mac, ETHERTYPE_IPV6, &packet)
}

/// Read an IPv6 address out of a 16-byte slice.
fn ipv6(bytes: &[u8]) -> Ipv6Addr {
    let mut octets = [0u8; 16];
    octets.copy_from_slice(bytes);
    Ipv6Addr::from(octets)
}

/// The `ICMPv6` checksum of RFC 4413: a 16-bit one's complement sum over
/// the pseudo-header and the body with its checksum field zeroed.
fn icmpv6_checksum(src: &Ipv6Addr, dst: &Ipv6Addr, body: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in src.octets().chunks(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    for chunk in dst.octets().chunks(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    // Upper-layer packet length, zero pad, next header 58.
    sum += u32::try_from(body.len()).expect("the ICMPv6 body fits a u32");
    sum += 58;
    for (i, chunk) in body.chunks(2).enumerate() {
        let pair = match chunk.len() {
            1 => [chunk[0], 0],
            _ => [chunk[0], chunk[1]],
        };
        let value = if i == 1 {
            // The checksum field itself contributes zero.
            0
        } else {
            u32::from(u16::from_be_bytes(pair))
        };
        sum += value;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    u16::try_from(sum).expect("the folded one's complement sum fits a u16") ^ 0xffff
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solicitation_frame() -> Vec<u8> {
        let target = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
        let sender = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let mut body = Vec::new();
        body.push(ICMPV6_NS);
        body.push(0);
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&[0, 0, 0, 0]);
        body.extend_from_slice(&target.octets());
        body.extend_from_slice(&[0x01, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        let checksum = icmpv6_checksum(&sender, &target, &body);
        body[2..4].copy_from_slice(&checksum.to_be_bytes());

        let mut packet = Vec::new();
        packet.extend_from_slice(&0x6000_0000u32.to_be_bytes());
        packet.extend_from_slice(
            &u16::try_from(body.len())
                .expect("the solicitation body fits a u16")
                .to_be_bytes(),
        );
        packet.push(58);
        packet.push(255);
        packet.extend_from_slice(&sender.octets());
        packet.extend_from_slice(&target.octets());
        packet.extend_from_slice(&body);

        frame::build(
            [0xff; 6],
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            ETHERTYPE_IPV6,
            &packet,
        )
    }

    #[test]
    fn parses_a_solicitation() {
        let frame = solicitation_frame();
        let view = frame::parse(&frame).unwrap();
        let ns = parse_solicitation(&view).unwrap();
        assert_eq!(ns.target, Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2));
        assert_eq!(ns.sender, Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
    }

    #[test]
    fn advertisement_checksum_and_fields() {
        let frame = solicitation_frame();
        let view = frame::parse(&frame).unwrap();
        let ns = parse_solicitation(&view).unwrap();
        let owner = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let advertisement = build_advertisement(&ns, owner);
        let parsed = frame::parse(&advertisement).unwrap();
        assert_eq!(parsed.ethertype, ETHERTYPE_IPV6);
        assert_eq!(parsed.src, owner);
        assert_eq!(parsed.dst, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);

        let p = parsed.payload;
        assert_eq!(p[6], 58); // next header
        assert_eq!(p[7], 255); // hop limit
        let icmp = &p[IPV6_HEADER_LEN..];
        assert_eq!(icmp[0], ICMPV6_NA);
        let src = ipv6(&p[8..24]);
        let dst = ipv6(&p[24..40]);
        assert_eq!(src, ns.target);
        assert_eq!(dst, ns.sender);
        assert_eq!(&icmp[4..8], &0x6000_0000u32.to_be_bytes());
        assert_eq!(ipv6(&icmp[8..24]), ns.target);
        assert_eq!(icmp[24], ND_OPTION_TARGET_LL);
        assert_eq!(&icmp[26..32], &owner);

        // The checksum verifies when recomputing it with the field
        // zeroed reproduces the embedded bytes.
        let expected = icmpv6_checksum(&src, &dst, icmp);
        assert_eq!(&icmp[2..4], &expected.to_be_bytes());
    }

    #[test]
    fn rejects_a_solicitation_from_the_unspecified_address() {
        let frame = solicitation_frame();
        let mut modified = frame.clone();
        let offset = frame::ETH_HEADER_LEN + 8;
        modified[offset..offset + 16].copy_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
        let view = frame::parse(&modified).unwrap();
        assert!(parse_solicitation(&view).is_none());
    }
}
