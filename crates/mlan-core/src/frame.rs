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

/// Split a compressed frame back into `EtherType` and payload. Returns
/// `None` when the buffer is shorter than the `EtherType`.
pub fn split_compressed(data: &[u8]) -> Option<(u16, &[u8])> {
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
/// frames never travel the overlay; the resolution module answers
/// neighbour discovery locally.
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
