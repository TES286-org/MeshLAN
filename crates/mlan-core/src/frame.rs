//! Ethernet frame handling.
//!
//! The engine reads full Ethernet frames from the TAP device and writes
//! full frames back. What crosses the underlay is the compressed form:
//! the `EtherType` followed by the payload, without either MAC address.
//! See `docs/PROTOCOL.md` for the layout.

use crate::{Mac, BROADCAST_MAC};

/// Bytes in an Ethernet II header.
pub const ETH_HEADER_LEN: usize = 14;

/// The smallest `EtherType` that is not an 802.3 length field.
pub const MIN_ETHERTYPE: u16 = 0x0600;
/// `EtherType` for IPv4.
pub const ETHERTYPE_IPV4: u16 = 0x0800;

/// `EtherType` for ARP.
pub const ETHERTYPE_ARP: u16 = 0x0806;

/// `EtherType` for IPv6.
pub const ETHERTYPE_IPV6: u16 = 0x86dd;

/// A parsed view over a full Ethernet frame.
#[derive(Debug, Clone, Copy)]
pub struct EthFrameView<'a> {
    /// Destination MAC.
    pub dst: Mac,
    /// Source MAC.
    pub src: Mac,
    /// The `EtherType`; frames with a value below [`MIN_ETHERTYPE`] use
    /// 802.3 length framing and never enter the protocol.
    pub ethertype: u16,
    /// The payload after the header.
    pub payload: &'a [u8],
}

/// Parse a full Ethernet frame. Returns `None` for short frames.
pub fn parse(frame: &[u8]) -> Option<EthFrameView<'_>> {
    if frame.len() < ETH_HEADER_LEN {
        return None;
    }
    let mut dst = Mac::default();
    let mut src = Mac::default();
    dst.copy_from_slice(&frame[0..6]);
    src.copy_from_slice(&frame[6..12]);
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    Some(EthFrameView {
        dst,
        src,
        ethertype,
        payload: &frame[ETH_HEADER_LEN..],
    })
}

/// Build a full Ethernet frame.
pub fn build(dst: Mac, src: Mac, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(ETH_HEADER_LEN + payload.len());
    frame.extend_from_slice(&dst);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Compress a frame to the on-wire form: `EtherType` plus payload.
pub fn compress(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + payload.len());
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Compress a group frame to the on-wire form: the group marker, the
/// destination MAC, the `EtherType`, and the payload. The receiver
/// cannot reconstruct the destination of a group frame from
/// neighbour facts, so the address travels inside the encrypted
/// plaintext; see `docs/PROTOCOL.md`.
pub fn compress_group(dst: Mac, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 6 + 2 + payload.len());
    out.push(MARK_GROUP);
    out.extend_from_slice(&dst);
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// The marker byte that flags a compressed form beyond the unicast
/// one of `EtherType` plus payload.
///
/// The marker carries one bit per appended field. A unicast frame's
/// plaintext starts with the `EtherType`'s high byte, which is at
/// least `MIN_ETHERTYPE >> 8` for every real `EtherType`, so a first
/// byte below that bound can never collide with the unicast form.
/// Values 0x01 and below are therefore unambiguous markers.
pub const MARK_GROUP: u8 = 0x01;

/// A decompressed data packet: the fields the receiver needs to
/// reconstruct a full frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decompressed {
    /// A frame addressed to one MAC: the fields of the unicast form.
    Unicast {
        /// The `EtherType`.
        ethertype: u16,
        /// The payload after the Ethernet header.
        payload: Vec<u8>,
    },
    /// A frame addressed to a group MAC: the destination travels in
    /// the packet because the receiver cannot reconstruct it.
    Group {
        /// The destination MAC: broadcast or multicast.
        dst: Mac,
        /// The `EtherType`.
        ethertype: u16,
        /// The payload after the Ethernet header.
        payload: Vec<u8>,
    },
}

/// Split a compressed packet back into the fields the receiver
/// needs. Returns `None` when the buffer holds neither the unicast
/// form nor a marker-prefixed one, or when a marked form is
/// truncated.
///
/// The input is plaintext, so the caller decrypts first.
pub fn parse_decompressed(data: &[u8]) -> Option<Decompressed> {
    if data.is_empty() {
        return None;
    }
    let ethertype_bound = u8::try_from(MIN_ETHERTYPE >> 8).expect("the bound fits a byte");
    if data[0] == MARK_GROUP {
        if data.len() < 1 + 6 + 2 {
            return None;
        }
        let mut dst = Mac::default();
        dst.copy_from_slice(&data[1..7]);
        let ethertype = u16::from_be_bytes([data[7], data[8]]);
        Some(Decompressed::Group {
            dst,
            ethertype,
            payload: data[9..].to_vec(),
        })
    } else if data[0] >= ethertype_bound {
        split_uncompressed(data).map(|(ethertype, payload)| Decompressed::Unicast {
            ethertype,
            payload: payload.to_vec(),
        })
    } else {
        // Below the EtherType bound and not the marker: neither form.
        None
    }
}

/// Split a compressed unicast packet back into `EtherType` and
/// payload. Returns `None` when the buffer is shorter than the
/// `EtherType`.
fn split_uncompressed(data: &[u8]) -> Option<(u16, &[u8])> {
    if data.len() < 2 {
        return None;
    }
    let ethertype = u16::from_be_bytes([data[0], data[1]]);
    Some((ethertype, &data[2..]))
}

/// Reconstruct the full frame the receiver writes to its TAP device.
pub fn reconstruct(ethertype: u16, payload: &[u8], dst: Mac, src: Mac) -> Vec<u8> {
    build(dst, src, ethertype, payload)
}

/// Whether the MAC addresses a group: broadcast or multicast. Such
/// frames travel the overlay in the group form; only neighbour
/// discovery — ARP requests and NDP solicitations — is answered
/// locally instead of carried.
pub fn is_group_address(mac: &Mac) -> bool {
    mac[0] & 0x01 == 1
}

/// Whether the MAC is the broadcast address.
pub fn is_broadcast(mac: &Mac) -> bool {
    mac == &BROADCAST_MAC
}

/// Format a MAC for logs and errors.
pub fn format_mac(mac: &Mac) -> String {
    let parts: Vec<String> = mac.iter().map(|b| format!("{b:02x}")).collect();
    parts.join(":")
}

/// Parse a MAC from colon-separated hex.
pub fn parse_mac(text: &str) -> Option<Mac> {
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = Mac::default();
    for (slot, part) in mac.iter_mut().zip(parts) {
        *slot = u8::from_str_radix(part, 16).ok()?;
    }
    Some(mac)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_form_round_trips() {
        let dst: Mac = [0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb];
        let compressed = compress_group(dst, ETHERTYPE_IPV6, b"multicast payload");
        let decompressed = parse_decompressed(&compressed).expect("the group form parses");
        assert_eq!(
            decompressed,
            Decompressed::Group {
                dst,
                ethertype: ETHERTYPE_IPV6,
                payload: b"multicast payload".to_vec(),
            }
        );
    }

    #[test]
    fn a_unicast_form_round_trips() {
        let compressed = compress(ETHERTYPE_IPV4, b"unicast payload");
        assert_eq!(
            parse_decompressed(&compressed),
            Some(Decompressed::Unicast {
                ethertype: ETHERTYPE_IPV4,
                payload: b"unicast payload".to_vec(),
            })
        );
    }

    #[test]
    fn an_empty_payload_parses() {
        assert_eq!(
            parse_decompressed(&compress(ETHERTYPE_ARP, b"")),
            Some(Decompressed::Unicast {
                ethertype: ETHERTYPE_ARP,
                payload: Vec::new(),
            })
        );
        let dst: Mac = [0xff; 6];
        assert_eq!(
            parse_decompressed(&compress_group(dst, ETHERTYPE_ARP, b"")),
            Some(Decompressed::Group {
                dst,
                ethertype: ETHERTYPE_ARP,
                payload: Vec::new(),
            })
        );
    }

    #[test]
    fn the_marker_cannot_collide_with_an_ethertype() {
        // The high byte of a real EtherType is at least 0x06; the
        // marker stays below that bound.
        assert!(MARK_GROUP < u8::try_from(MIN_ETHERTYPE >> 8).expect("fits a byte"));
    }

    #[test]
    fn a_truncated_group_form_is_rejected() {
        let dst: Mac = [0xff; 6];
        let full = compress_group(dst, ETHERTYPE_ARP, b"x");
        // Cuts below the marker, destination, and EtherType of the
        // group form are malformed; the form without a payload is not.
        for cut in 1..1 + 6 + 2 {
            assert!(parse_decompressed(&full[..cut]).is_none(), "cut at {cut}");
        }
    }

    #[test]
    fn an_empty_buffer_is_rejected() {
        assert!(parse_decompressed(&[]).is_none());
    }
}
