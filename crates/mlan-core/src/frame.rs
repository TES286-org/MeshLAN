//! Ethernet frame handling.
//!
//! The engine reads full Ethernet frames from the TAP device and writes
//! full frames back. What crosses the underlay is the compressed form:
//! the `EtherType` followed by the payload, without either MAC address,
//! without Ethernet padding or FCS, and a marker-prefixed form for the
//! frames that carry more. See `docs/PROTOCOL.md` for the layouts.

use crate::{Mac, BROADCAST_MAC};

/// Bytes in an Ethernet II header.
pub const ETH_HEADER_LEN: usize = 14;

/// The smallest Ethernet frame from destination MAC through payload,
/// without its 4-byte FCS: the header plus 46 payload bytes.
pub const MIN_FRAME_LEN: usize = 60;

/// Bytes in the fixed Ethernet/IPv4 ARP payload (RFC 826).
const ARP_PAYLOAD_LEN: usize = 28;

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

/// Compress a session keepalive to the on-wire form: the bare marker
/// — no group destination, no offload header — and a zero
/// `EtherType`. No frame takes this form: the transmit path drops
/// `EtherType`s below the Ethernet minimum, and every group or
/// offload form sets a marker bit, so the form names the keepalive
/// and nothing else.
pub fn compress_keepalive() -> Vec<u8> {
    vec![0, 0, 0]
}

/// Compress a group frame to the on-wire form: the group marker, the
/// destination MAC, the `EtherType`, and the payload. The receiver
/// cannot reconstruct the destination of a group frame from
/// neighbour facts, so the address travels inside the encrypted
/// plaintext; see `docs/PROTOCOL.md`.
///
/// A group frame with offload metadata takes the marked form instead:
/// the group and offload bits in the marker, then the destination, the
/// virtio net header, the `EtherType`, and the payload.
pub fn compress_group(
    dst: Mac,
    ethertype: u16,
    payload: &[u8],
    vnet: Option<VnetHeader>,
) -> Vec<u8> {
    let vnet = vnet.filter(|header| !header.is_trivial());
    let mut out = Vec::with_capacity(
        1 + 6 + 2 + payload.len() + vnet.map_or(0, |_| VNET_HEADER_LEN) + crate::sizes::AES_TAG,
    );
    let marker = MARK_GROUP | if vnet.is_some() { MARK_VNET } else { 0 };
    out.push(marker);
    out.extend_from_slice(&dst);
    if let Some(header) = vnet {
        out.extend_from_slice(&header.serialize());
    }
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Compress a unicast frame with offload metadata: the offload marker
/// bit, the virtio net header, the `EtherType`, and the payload. The
/// unmarked unicast form stays `EtherType` plus payload, so frames
/// without metadata spend nothing on it.
pub fn compress_vnet(ethertype: u16, payload: &[u8], vnet: VnetHeader) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(1 + VNET_HEADER_LEN + 2 + payload.len() + crate::sizes::AES_TAG);
    out.push(MARK_VNET);
    out.extend_from_slice(&vnet.serialize());
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// The TCP SYN flag, in the flags byte of the TCP header. The kernel
/// never hands a SYN segment over as GSO — it sends a SYN alone — so
/// a super-frame that carries one does not split.
const TCP_FLAG_SYN: u8 = 0x02;
/// The TCP FIN and PSH flags, in the flags byte of the TCP header.
const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_PSH: u8 = 0x08;

/// Split one GSO super-frame into sub-frames of at most `max_frame`
/// bytes that stand on the wire as complete frames in their own
/// right.
///
/// The path budget cannot carry the super-frame whole, so the split
/// builds what the kernel's own GSO segmentation would: every
/// sub-frame carries the header prefix GSO replicates — the Ethernet,
/// IP, and TCP headers — plus a slice of the body, with the sequence
/// number advanced past the body the earlier sub-frames took, the FIN
/// and PSH flags cleared on every sub-frame but the last, the IPv4
/// identification advanced by one per sub-frame, and the IP length,
/// the IPv4 header checksum, and the TCP checksum rewritten
/// for the sub-frame's own body. The sub-frame's offload metadata
/// describes a plain frame with a full checksum, so the receiving
/// kernel needs no offload to accept it.
///
/// Only TCP GSO splits: the cut points of a byte-stream protocol are
/// free, while a datagram protocol such as UDP L4 GSO needs one
/// transport header per segment. A header that does not parse — a
/// prefix that is not Ethernet plus IP plus TCP, a super-frame that
/// carries a SYN segment, or a GSO type other than TCP — does not
/// split, and the caller drops the frame rather than fragment it
/// into sub-frames no receiver would accept.
pub fn split_gso_frame(
    frame: &[u8],
    vnet: &VnetHeader,
    max_frame: usize,
) -> Vec<(Vec<u8>, VnetHeader)> {
    let gso_type = vnet.gso_type & !VNET_GSO_ECN;
    let expected_ethertype = match gso_type {
        VNET_GSO_TCPV4 => ETHERTYPE_IPV4,
        VNET_GSO_TCPV6 => ETHERTYPE_IPV6,
        _ => return Vec::new(),
    };
    let Some(headers) = SegmentHeaders::parse(frame, expected_ethertype) else {
        return Vec::new();
    };
    let prefix_len = usize::from(vnet.hdr_len);
    if prefix_len != headers.l4_offset() + headers.tcp_header_len {
        // The replicated prefix is not exactly the headers; the
        // kernel never hands such a combination over, and a frame
        // with an invented prefix does not split.
        return Vec::new();
    }
    if prefix_len == 0 || prefix_len >= frame.len() || prefix_len + 1 > max_frame {
        return Vec::new();
    }
    if headers.tcp_syn_set(frame) {
        return Vec::new();
    }
    let sequence = headers.tcp_sequence(frame);
    let ip_id = (headers.version == 4).then(|| SegmentHeaders::ipv4_id(frame));
    let chunk = max_frame - prefix_len;
    let prefix = &frame[..prefix_len];
    let body = &frame[prefix_len..];
    let mut out = Vec::with_capacity(body.len().div_ceil(chunk));
    let mut offset = 0;
    while offset < body.len() {
        let end = (offset + chunk).min(body.len());
        let sub_len = end - offset;
        let mut sub_frame = Vec::with_capacity(prefix_len + sub_len);
        sub_frame.extend_from_slice(prefix);
        sub_frame.extend_from_slice(&body[offset..end]);
        let l4_offset = headers.l4_offset();
        // Each sub-frame carries the sequence number of its own
        // first body byte: the super-frame's sequence advanced past
        // the body the earlier sub-frames took. Without the advance,
        // every sub-frame repeats the super-frame's sequence number,
        // the receiver keeps only the first as in-order data, and
        // the rest reads as retransmissions.
        let sequence =
            sequence.wrapping_add(u32::try_from(offset).expect("a body offset fits a sequence"));
        sub_frame[l4_offset + 4..l4_offset + 8].copy_from_slice(&sequence.to_be_bytes());
        if end < body.len() {
            // The kernel's own segmentation clears FIN and PSH on
            // every segment but the last (net/ipv4/tcp_offload.c,
            // tcp_gso_segment); the receive offload requires it to
            // merge the sub-frames back into the super-frame.
            sub_frame[l4_offset + 13] &= !(TCP_FLAG_FIN | TCP_FLAG_PSH);
        }
        if let Some(id) = ip_id {
            // The kernel's own segmentation increments the IPv4
            // identification by one per segment
            // (net/ipv4/af_inet.c, inet_gso_segment), and the
            // receive offload accepts a fixed or an incrementing
            // identification, nothing between.
            let sub_id = id.wrapping_add(
                u16::try_from(out.len()).expect("a sub-frame count fits an identification"),
            );
            sub_frame[ETH_HEADER_LEN + 4..ETH_HEADER_LEN + 6]
                .copy_from_slice(&sub_id.to_be_bytes());
        }
        headers.rewrite_lengths(&mut sub_frame);
        headers.write_tcp_checksum(&mut sub_frame);
        out.push((sub_frame, VnetHeader::ZERO));
        offset = end;
    }
    out
}

/// The header layout of one GSO super-frame, which the split rewrites
/// per sub-frame: the Ethernet header, the IP header of one family,
/// and the TCP header the GSO segmentation replicates.
struct SegmentHeaders {
    /// The IP version the frame carries: `4` or `6`.
    version: u8,
    /// The byte length of the IP header, from the IPv4 `IHL` or the
    /// fixed IPv6 size.
    ip_header_len: usize,
    /// The byte length of the TCP header, from the data offset.
    tcp_header_len: usize,
}

impl SegmentHeaders {
    /// The frame offset the TCP header starts at.
    const fn l4_offset(&self) -> usize {
        ETH_HEADER_LEN + self.ip_header_len
    }

    /// Parse the header layout of a super-frame of the given
    /// `ethertype`. Returns `None` for anything but an IPv4 or IPv6
    /// frame whose TCP header fits in the frame.
    fn parse(frame: &[u8], ethertype: u16) -> Option<SegmentHeaders> {
        if ethertype != ETHERTYPE_IPV4 && ethertype != ETHERTYPE_IPV6 {
            return None;
        }
        let view = parse(frame)?;
        if view.ethertype != ethertype {
            return None;
        }
        let version = match ethertype {
            ETHERTYPE_IPV4 => 4,
            _ => 6,
        };
        let ip_header_len = match ethertype {
            ETHERTYPE_IPV4 => {
                let version_ihl = frame.get(ETH_HEADER_LEN)?;
                if version_ihl >> 4 != version {
                    // The version nibble disagrees with the EtherType.
                    return None;
                }
                (usize::from(version_ihl & 0x0f)) * 4
            }
            _ => 40,
        };
        if ip_header_len < 20 {
            return None;
        }
        let l4_offset = ETH_HEADER_LEN + ip_header_len;
        let data_offset_byte = frame.get(l4_offset + 12)?;
        let tcp_header_len = (usize::from(data_offset_byte >> 4)) * 4;
        if tcp_header_len < 20 || l4_offset + tcp_header_len > frame.len() {
            return None;
        }
        Some(SegmentHeaders {
            version,
            ip_header_len,
            tcp_header_len,
        })
    }

    /// Whether the super-frame's TCP header carries a SYN flag. The
    /// kernel sends a SYN segment alone, never as GSO.
    fn tcp_syn_set(&self, frame: &[u8]) -> bool {
        frame[self.l4_offset() + 13] & TCP_FLAG_SYN != 0
    }

    /// The TCP sequence number of the super-frame's first body byte,
    /// which the first sub-frame keeps and the rest advance.
    fn tcp_sequence(&self, frame: &[u8]) -> u32 {
        let offset = self.l4_offset() + 4;
        u32::from_be_bytes([
            frame[offset],
            frame[offset + 1],
            frame[offset + 2],
            frame[offset + 3],
        ])
    }

    /// The IPv4 identification of the super-frame, which the split
    /// advances by one per sub-frame.
    fn ipv4_id(frame: &[u8]) -> u16 {
        let offset = ETH_HEADER_LEN + 4;
        u16::from_be_bytes([frame[offset], frame[offset + 1]])
    }

    /// The byte offset of the IP total length field.
    fn length_offset(&self) -> usize {
        match self.version {
            4 => ETH_HEADER_LEN + 2,
            _ => ETH_HEADER_LEN + 4,
        }
    }

    /// Rewrite the IP length of one sub-frame: the IPv4 total length
    /// and its header checksum, or the IPv6 payload length.
    fn rewrite_lengths(&self, sub_frame: &mut [u8]) {
        let ip_bytes = sub_frame.len() - ETH_HEADER_LEN;
        if self.version == 4 {
            let total = u16::try_from(ip_bytes).expect("a sub-frame fits an IPv4 datagram");
            sub_frame[self.length_offset()..self.length_offset() + 2]
                .copy_from_slice(&total.to_be_bytes());
            // The header checksum covers the header with the
            // checksum field itself read as zero.
            let checksum_offset = ETH_HEADER_LEN + 10;
            sub_frame[checksum_offset..checksum_offset + 2].fill(0);
            let checksum = !fold_ones_complement(ones_complement_sum(
                &sub_frame[ETH_HEADER_LEN..ETH_HEADER_LEN + self.ip_header_len],
            ));
            sub_frame[checksum_offset..checksum_offset + 2]
                .copy_from_slice(&checksum.to_be_bytes());
        } else {
            let payload = u16::try_from(ip_bytes - 40).expect("a sub-frame fits an IPv6 datagram");
            sub_frame[self.length_offset()..self.length_offset() + 2]
                .copy_from_slice(&payload.to_be_bytes());
        }
    }

    /// Write the full TCP checksum of one sub-frame over its
    /// pseudo-header and TCP bytes, replacing whatever partial
    /// checksum the GSO frame carried.
    fn write_tcp_checksum(&self, sub_frame: &mut [u8]) {
        let l4_offset = self.l4_offset();
        let l4_len = sub_frame.len() - l4_offset;
        let mut sum = if self.version == 4 {
            // RFC 793: source address, destination address, zero,
            // protocol, and the TCP length.
            let src = &sub_frame[ETH_HEADER_LEN + 12..ETH_HEADER_LEN + 16];
            let dst = &sub_frame[ETH_HEADER_LEN + 16..ETH_HEADER_LEN + 20];
            let protocol = sub_frame[ETH_HEADER_LEN + 9];
            let tcp_len = u16::try_from(l4_len).expect("a sub-frame fits a u16 length");
            let mut sum = ones_complement_sum(src);
            sum = sum.wrapping_add(ones_complement_sum(dst));
            sum = sum.wrapping_add(u32::from(protocol));
            sum = sum.wrapping_add(u32::from(tcp_len));
            sum
        } else {
            // RFC 8200 section 8.1: both addresses, the upper-layer
            // packet length, the 24 zero bits, and the next header.
            let src = &sub_frame[ETH_HEADER_LEN + 8..ETH_HEADER_LEN + 24];
            let dst = &sub_frame[ETH_HEADER_LEN + 24..ETH_HEADER_LEN + 40];
            let next_header = sub_frame[ETH_HEADER_LEN + 6];
            let tcp_len = u32::try_from(l4_len).expect("a sub-frame fits a u32 length");
            let mut sum = ones_complement_sum(src);
            sum = sum.wrapping_add(ones_complement_sum(dst));
            sum = sum.wrapping_add(ones_complement_sum(&tcp_len.to_be_bytes()));
            sum = sum.wrapping_add(u32::from(next_header));
            sum
        };
        // The TCP bytes with the checksum field itself read as zero.
        let field = l4_offset + 16;
        sum = sum.wrapping_add(ones_complement_sum(&sub_frame[l4_offset..field]));
        sum = sum.wrapping_add(ones_complement_sum(&sub_frame[field + 2..]));
        let checksum = !fold_ones_complement(sum);
        sub_frame[field..field + 2].copy_from_slice(&checksum.to_be_bytes());
    }
}

/// The one's complement sum of a byte slice, unfolded: the 16-bit
/// words summed big-endian, an odd trailing byte counted as the high
/// byte of one word.
fn ones_complement_sum(bytes: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes(*chunk)));
    }
    if let Some(last) = remainder.first() {
        sum = sum.wrapping_add(u32::from(*last) << 8);
    }
    sum
}

/// Fold an unfolded one's complement sum into one 16-bit value.
fn fold_ones_complement(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    u16::try_from(sum).expect("a folded sum fits a u16")
}

/// The virtio net header: the offload metadata a TAP device in the
/// virtio-net-header mode prefixes to every frame it hands over, and
/// the metadata a frame needs for the receiving kernel to treat it as
/// a checksum-offloaded or GSO frame. The fields follow the 12-byte
/// layout of `struct virtio_net_hdr` (the TUNSETVNETLE little-endian
/// convention), with the constants of `include/uapi/linux/virtio_net.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VnetHeader {
    /// The `flags` byte: `VIRTIO_NET_HDR_F_NEEDS_CSUM` (1) says the
    /// frame carries a partial checksum at `csum_start`/`csum_offset`.
    pub flags: u8,
    /// The `gso_type` byte: `NONE` (0), `TCPV4` (1), `UDP` (3, the
    /// deprecated UFO), `TCPV6` (4), or `UDP_L4` (5), possibly `OR`ed
    /// with `ECN` (0x80).
    pub gso_type: u8,
    /// The header length: the bytes of Ethernet, IP, and transport
    /// headers the GSO segmentation replicates in every segment.
    pub hdr_len: u16,
    /// The GSO size: the payload bytes every GSO segment carries
    /// beyond `hdr_len`.
    pub gso_size: u16,
    /// Where the partial checksum starts, from the frame's first byte.
    pub csum_start: u16,
    /// Where within the checksum field it lands, past `csum_start`.
    pub csum_offset: u16,
}

/// Bytes in a virtio net header: the v1 struct without the
/// mergeable-receive buffers field, which only the variant with
/// merged receive buffers carries.
pub const VNET_HEADER_LEN: usize = 10;

/// `VIRTIO_NET_HDR_F_NEEDS_CSUM`.
pub const VNET_F_NEEDS_CSUM: u8 = 1;

/// `VIRTIO_NET_HDR_GSO_NONE`.
pub const VNET_GSO_NONE: u8 = 0;

/// `VIRTIO_NET_HDR_GSO_TCPV4`.
pub const VNET_GSO_TCPV4: u8 = 1;

/// `VIRTIO_NET_HDR_GSO_TCPV6`.
pub const VNET_GSO_TCPV6: u8 = 4;

/// `VIRTIO_NET_HDR_GSO_ECN`, `OR`ed into a TCP GSO type.
pub const VNET_GSO_ECN: u8 = 0x80;

impl VnetHeader {
    /// The header a frame without offload metadata carries: all zero.
    pub const ZERO: VnetHeader = VnetHeader {
        flags: 0,
        gso_type: 0,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 0,
        csum_offset: 0,
    };

    /// Whether every field is zero: the frame needs no metadata on the
    /// wire, so the unicast form stays markerless.
    pub fn is_trivial(&self) -> bool {
        *self == Self::ZERO
    }

    /// Whether the header marks a GSO frame: a nonzero GSO type.
    pub fn is_gso(&self) -> bool {
        self.gso_type & !VNET_GSO_ECN != VNET_GSO_NONE
    }

    /// Whether the frame's checksum is only partial.
    pub fn needs_csum(&self) -> bool {
        self.flags & VNET_F_NEEDS_CSUM != 0
    }

    /// The wire bytes of the header: the field order and the
    /// little-endian shorts of `struct virtio_net_hdr`.
    pub fn serialize(&self) -> [u8; VNET_HEADER_LEN] {
        let mut out = [0u8; VNET_HEADER_LEN];
        out[0] = self.flags;
        out[1] = self.gso_type;
        out[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        out[4..6].copy_from_slice(&self.gso_size.to_le_bytes());
        out[6..8].copy_from_slice(&self.csum_start.to_le_bytes());
        out[8..10].copy_from_slice(&self.csum_offset.to_le_bytes());
        out
    }

    /// Read the header back from its wire bytes.
    pub fn parse(bytes: &[u8]) -> VnetHeader {
        let mut out = VnetHeader::ZERO;
        if bytes.len() < VNET_HEADER_LEN {
            return out;
        }
        out.flags = bytes[0];
        out.gso_type = bytes[1];
        out.hdr_len = u16::from_le_bytes([bytes[2], bytes[3]]);
        out.gso_size = u16::from_le_bytes([bytes[4], bytes[5]]);
        out.csum_start = u16::from_le_bytes([bytes[6], bytes[7]]);
        out.csum_offset = u16::from_le_bytes([bytes[8], bytes[9]]);
        out
    }
}

/// The marker byte that flags a compressed form beyond the unicast
/// one of `EtherType` plus payload.
///
/// The marker carries one bit per appended field: the group bit adds
/// the destination MAC and the offload bit adds the virtio net header.
/// A unicast frame's plaintext starts with the `EtherType`'s high byte,
/// which is at least `MIN_ETHERTYPE >> 8` for every real `EtherType`,
/// so a first byte below that bound can never collide with the unicast
/// form. Every marker value is therefore unambiguous.
pub const MARK_GROUP: u8 = 0x01;

/// The marker bit that adds the virtio net header of an offloaded
/// frame to the compressed form.
pub const MARK_VNET: u8 = 0x02;

/// A decompressed data packet: the fields the receiver needs to
/// reconstruct a full frame and its offload metadata, borrowed from
/// the decrypted plaintext the view parses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecompressedView<'a> {
    /// The destination MAC, when the group form carried it. The
    /// unicast form reconstructs with the receiver's own, so the
    /// packet carries none.
    pub dst: Option<Mac>,
    /// The `EtherType`.
    pub ethertype: u16,
    /// The payload after the Ethernet header.
    pub payload: &'a [u8],
    /// The virtio net header, when the sender carried one.
    pub vnet: Option<VnetHeader>,
}

/// Whether a decompressed packet is a session keepalive: the bare
/// marker form that `compress_keepalive` builds — no destination, no
/// offload header, a zero `EtherType`, no payload. No frame takes the
/// form, so the packet names the keepalive and nothing else.
pub fn is_keepalive(decompressed: &DecompressedView<'_>) -> bool {
    decompressed.dst.is_none()
        && decompressed.vnet.is_none()
        && decompressed.ethertype == 0
        && decompressed.payload.is_empty()
}

/// Split a compressed packet back into the fields the receiver
/// needs. Returns `None` when the buffer holds neither the unicast
/// form nor a marker-prefixed one, or when a marked form is
/// truncated.
///
/// The input is plaintext, so the caller decrypts first. The view
/// borrows the plaintext, so the receiver copies once, into the
/// reconstructed frame.
pub fn parse_decompressed(data: &[u8]) -> Option<DecompressedView<'_>> {
    if data.is_empty() {
        return None;
    }
    let ethertype_bound = u8::try_from(MIN_ETHERTYPE >> 8).expect("the bound fits a byte");
    let marker = data[0];
    if marker >= ethertype_bound {
        // The unicast form without a marker: an `EtherType` first.
        let (ethertype, payload) = split_uncompressed(data)?;
        return Some(DecompressedView {
            dst: None,
            ethertype,
            payload,
            vnet: None,
        });
    }
    // A marked form: one bit per appended field, and no unknown bits.
    if marker & !(MARK_GROUP | MARK_VNET) != 0 {
        return None;
    }
    let group = marker & MARK_GROUP != 0;
    let vnet = marker & MARK_VNET != 0;
    let mut offset = 1;
    let mut dst = Mac::default();
    if group {
        if data.len() < offset + 6 {
            return None;
        }
        dst.copy_from_slice(&data[offset..offset + 6]);
        offset += 6;
    }
    let vnet = if vnet {
        if data.len() < offset + VNET_HEADER_LEN {
            return None;
        }
        let header = VnetHeader::parse(&data[offset..offset + VNET_HEADER_LEN]);
        offset += VNET_HEADER_LEN;
        Some(header)
    } else {
        None
    };
    if data.len() < offset + 2 {
        return None;
    }
    let ethertype = u16::from_be_bytes([data[offset], data[offset + 1]]);
    offset += 2;
    let payload = &data[offset..];
    Some(DecompressedView {
        dst: group.then_some(dst),
        ethertype,
        payload,
        vnet,
    })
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

/// The payload bytes a frame carries, without Ethernet padding or a
/// trailing FCS.
///
/// IPv4, IPv6, and ARP state their length in their own headers, so any
/// bytes past that length are padding and the FCS an interface may have
/// handed over. A frame that is too short, disagrees with its version,
/// carries a length outside the payload, or uses another `EtherType`
/// travels whole. A GSO super-frame must not pass through here: its IP
/// length describes one segment, not the whole super-frame.
pub fn trim_payload(ethertype: u16, payload: &[u8]) -> &[u8] {
    let len = match ethertype {
        ETHERTYPE_IPV4 => ipv4_payload_len(payload),
        ETHERTYPE_IPV6 => ipv6_payload_len(payload),
        ETHERTYPE_ARP => arp_payload_len(payload),
        _ => None,
    };
    match len {
        Some(len) => &payload[..len],
        None => payload,
    }
}

/// The payload length an IPv4 header states, when the header is valid
/// and the stated total length fits the payload.
fn ipv4_payload_len(payload: &[u8]) -> Option<usize> {
    if payload.len() < 20 {
        return None;
    }
    let first = payload[0];
    let header_len = usize::from(first & 0x0f) * 4;
    if first >> 4 != 4 || header_len < 20 {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
    (total_len >= header_len && total_len <= payload.len()).then_some(total_len)
}

/// The payload length an IPv6 header states, when the header is valid
/// and the stated length fits the payload. A zero payload length on a
/// frame with trailing bytes is a jumbogram or an offload super-frame,
/// whose end the fixed header does not state.
fn ipv6_payload_len(payload: &[u8]) -> Option<usize> {
    if payload.len() < 40 || payload[0] >> 4 != 6 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([payload[4], payload[5]]));
    if payload_len == 0 && payload.len() > 40 {
        return None;
    }
    let total_len = 40 + payload_len;
    (total_len <= payload.len()).then_some(total_len)
}

/// The fixed 28-byte payload length of an Ethernet/IPv4 ARP packet.
fn arp_payload_len(payload: &[u8]) -> Option<usize> {
    if payload.len() < ARP_PAYLOAD_LEN {
        return None;
    }
    let ethernet_ipv4 = payload[0..2] == [0, 1]
        && payload[2..4] == [0x08, 0x00]
        && payload[4] == 6
        && payload[5] == 4;
    ethernet_ipv4.then_some(ARP_PAYLOAD_LEN)
}

/// Reconstruct the full frame the receiver writes to its TAP device:
/// the Ethernet header, the payload, and zero padding up to the
/// 60-byte minimum frame size. No FCS is appended: the outer AEAD
/// authenticated the compressed frame, and the interface driver and
/// the local Ethernet stack need no trailing checksum.
pub fn reconstruct(ethertype: u16, payload: &[u8], dst: Mac, src: Mac) -> Vec<u8> {
    let mut frame = build(dst, src, ethertype, payload);
    if frame.len() < MIN_FRAME_LEN {
        frame.resize(MIN_FRAME_LEN, 0);
    }
    frame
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
        let compressed = compress_group(dst, ETHERTYPE_IPV6, b"multicast payload", None);
        let decompressed = parse_decompressed(&compressed).expect("the group form parses");
        assert_eq!(decompressed.dst, Some(dst));
        assert_eq!(decompressed.ethertype, ETHERTYPE_IPV6);
        assert_eq!(decompressed.payload, b"multicast payload");
        assert_eq!(decompressed.vnet, None);
    }

    #[test]
    fn a_unicast_form_round_trips() {
        let compressed = compress(ETHERTYPE_IPV4, b"unicast payload");
        let decompressed = parse_decompressed(&compressed).expect("the unicast form parses");
        assert_eq!(decompressed.dst, None);
        assert_eq!(decompressed.ethertype, ETHERTYPE_IPV4);
        assert_eq!(decompressed.payload, b"unicast payload");
        assert_eq!(decompressed.vnet, None);
    }

    #[test]
    fn an_empty_payload_parses() {
        let compressed = compress(ETHERTYPE_ARP, b"");
        let decompressed = parse_decompressed(&compressed).expect("an empty payload parses");
        assert_eq!(decompressed.ethertype, ETHERTYPE_ARP);
        assert_eq!(decompressed.payload, b"");
        let dst: Mac = [0xff; 6];
        let compressed = compress_group(dst, ETHERTYPE_ARP, b"", None);
        let decompressed = parse_decompressed(&compressed).expect("an empty group payload parses");
        assert_eq!(decompressed.dst, Some(dst));
        assert_eq!(decompressed.ethertype, ETHERTYPE_ARP);
        assert_eq!(decompressed.payload, b"");
    }

    #[test]
    fn the_marker_cannot_collide_with_an_ethertype() {
        // The high byte of a real EtherType is at least 0x06; the
        // marker stays below that bound.
        assert!(MARK_GROUP < u8::try_from(MIN_ETHERTYPE >> 8).expect("fits a byte"));
    }

    #[test]
    fn ipv4_padding_and_fcs_are_trimmed_to_the_stated_length() {
        // A 20-byte IPv4 header with total length 28: eight data bytes.
        let mut payload = vec![
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
        ];
        payload.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let declared = payload.len();
        payload.extend_from_slice(&[0xaa; 22]);
        payload.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let trimmed = trim_payload(ETHERTYPE_IPV4, &payload);
        assert_eq!(trimmed.len(), declared);
        assert_eq!(trimmed, &payload[..declared]);
    }

    #[test]
    fn ipv6_padding_and_fcs_are_trimmed_to_the_stated_length() {
        let mut payload = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
        payload.extend_from_slice(&[0u8; 32]);
        payload.extend_from_slice(&[9u8; 8]);
        let declared = payload.len();
        assert_eq!(declared, 48);
        payload.extend_from_slice(&[0xbb; 14]);
        payload.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let trimmed = trim_payload(ETHERTYPE_IPV6, &payload);
        assert_eq!(trimmed.len(), declared);
        assert_eq!(trimmed, &payload[..declared]);
    }

    #[test]
    fn arp_padding_is_trimmed_to_the_fixed_payload() {
        let mut payload = vec![
            0, 1, 0x08, 0x00, 6, 4, 0, 1, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 192, 0, 2, 1, 0, 0,
            0, 0, 0, 0, 192, 0, 2, 2,
        ];
        assert_eq!(payload.len(), ARP_PAYLOAD_LEN);
        let declared = payload.clone();
        payload.extend_from_slice(&[0xcc; 18]);
        assert_eq!(trim_payload(ETHERTYPE_ARP, &payload), declared.as_slice());
        // An ARP-like payload with another hardware layout travels whole.
        let foreign = [0u8, 2, 0x08, 0x00, 6, 4, 0, 1];
        assert_eq!(trim_payload(ETHERTYPE_ARP, &foreign), foreign);
    }

    #[test]
    fn malformed_or_unknown_payloads_travel_whole() {
        let unknown = [0xaa, 0xbb, 0xcc, 0xdd];
        assert_eq!(trim_payload(0x88b5, &unknown), unknown);
        // Truncated IPv4, a wrong version, and a length beyond the
        // payload all leave the bytes untouched.
        let short = [0x45, 0, 0, 20];
        assert_eq!(trim_payload(ETHERTYPE_IPV4, &short), short);
        let mut wrong_version = [0u8; 20];
        wrong_version[0] = 0x65;
        wrong_version[3] = 20;
        assert_eq!(trim_payload(ETHERTYPE_IPV4, &wrong_version), wrong_version);
        let mut beyond = [0u8; 24];
        beyond[0] = 0x45;
        beyond[3] = 60;
        assert_eq!(trim_payload(ETHERTYPE_IPV4, &beyond), beyond);
        // A zero IPv6 payload length with trailing bytes states no end.
        let mut ipv6 = [0u8; 48];
        ipv6[0] = 0x60;
        assert_eq!(trim_payload(ETHERTYPE_IPV6, &ipv6), ipv6);
    }

    #[test]
    fn reconstruction_pads_short_frames_to_the_minimum_without_an_fcs() {
        let dst: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
        let src: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
        let payload = &[0x5au8; 8];
        let frame = reconstruct(ETHERTYPE_IPV4, payload, dst, src);
        assert_eq!(frame.len(), MIN_FRAME_LEN);
        let view = parse(&frame).expect("the reconstructed frame parses");
        assert_eq!(view.dst, dst);
        assert_eq!(view.src, src);
        assert_eq!(view.ethertype, ETHERTYPE_IPV4);
        assert_eq!(&view.payload[..payload.len()], payload);
        assert!(view.payload[payload.len()..].iter().all(|&b| b == 0));
        // A frame already at or above the minimum keeps its length.
        let long = &[0x77u8; 100];
        let frame = reconstruct(ETHERTYPE_IPV4, long, dst, src);
        assert_eq!(frame.len(), ETH_HEADER_LEN + long.len());
        assert_eq!(parse(&frame).unwrap().payload, long);
    }

    #[test]
    fn a_truncated_group_form_is_rejected() {
        let dst: Mac = [0xff; 6];
        let full = compress_group(dst, ETHERTYPE_ARP, b"x", None);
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

    /// Build one TSO-style super-frame: Ethernet, IP, and TCP headers
    /// over `body` bytes, the way the kernel hands a GSO frame over.
    /// The IP and TCP checksums stay zero, as partial-checksum frames
    /// do.
    fn tcp_super_frame(ethertype: u16, body: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(ETH_HEADER_LEN + 40 + body.len());
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        frame.extend_from_slice(&ethertype.to_be_bytes());
        // IPv4 carries a 20-byte header — version and IHL, DSCP, a
        // total length the split rewrites, identification, flags,
        // TTL, protocol 6, a checksum the split rewrites, and the
        // addresses of the reference frame — and IPv6 a 40-byte one:
        // version and flow label, a payload length the split
        // rewrites, next header 6, and the addresses.
        let ip = if ethertype == ETHERTYPE_IPV4 {
            let mut ip = vec![0x45, 0, 0, 0, 0, 1, 0, 0, 64, 6, 0, 0];
            ip.extend_from_slice(&[198, 51, 100, 1]);
            ip.extend_from_slice(&[198, 51, 100, 2]);
            ip
        } else {
            let mut ip = vec![0x60, 0, 0, 0, 0, 0, 6, 64];
            ip.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            ip.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
            ip
        };
        frame.extend_from_slice(&ip);
        // Source port, destination port, sequence, acknowledgment,
        // data offset 5, flags PSH and ACK, window, checksum, urgent.
        // A TSO super-frame never carries a SYN; the kernel sends a
        // SYN segment alone.
        frame.extend_from_slice(&1234u16.to_be_bytes());
        frame.extend_from_slice(&80u16.to_be_bytes());
        frame.extend_from_slice(&1000u32.to_be_bytes());
        frame.extend_from_slice(&2000u32.to_be_bytes());
        frame.push(5 << 4);
        frame.push(0x18);
        frame.extend_from_slice(&1024u16.to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(body);
        frame
    }

    /// The super-frame offload metadata of a TCP GSO frame: the
    /// header prefix of Ethernet, IP, and TCP, and the segment size.
    fn tcp_vnet(ethertype: u16) -> VnetHeader {
        let (prefix_len, gso_type) = if ethertype == ETHERTYPE_IPV4 {
            (14 + 20 + 20, VNET_GSO_TCPV4)
        } else {
            (14 + 40 + 20, VNET_GSO_TCPV6)
        };
        VnetHeader {
            flags: VNET_F_NEEDS_CSUM,
            gso_type,
            hdr_len: u16::try_from(prefix_len).expect("the prefix fits a u16"),
            gso_size: 1460,
            csum_start: u16::try_from(prefix_len - 20).expect("fits a u16"),
            csum_offset: 16,
        }
    }

    #[test]
    fn an_ipv4_gso_frame_splits_into_standalone_sub_frames() {
        // One expected sub-frame: its checksums, sequence number, flags,
        // and identification, from a reference implementation of
        // RFC 793 and RFC 8200 section 8.1.
        #[derive(Debug, Clone, Copy)]
        struct Expected {
            ip_checksum: [u8; 2],
            tcp_checksum: [u8; 2],
            sequence: u32,
            flags: u8,
            identification: u16,
        }
        let body: Vec<u8> = (0..3000usize)
            .map(|index| u8::try_from((index * 7 + 3) % 256).expect("fits a u8"))
            .collect();
        let frame = tcp_super_frame(ETHERTYPE_IPV4, &body);
        let vnet = tcp_vnet(ETHERTYPE_IPV4);
        let sub_frames = split_gso_frame(&frame, &vnet, 500);
        assert_eq!(sub_frames.len(), 7, "3000 bytes in 446-byte chunks");
        let expected: [Expected; 7] = [
            Expected {
                ip_checksum: [0x24, 0xa7],
                tcp_checksum: [0x8b, 0xff],
                sequence: 1000,
                flags: 0x10,
                identification: 1,
            },
            Expected {
                ip_checksum: [0x24, 0xa6],
                tcp_checksum: [0xfb, 0xb2],
                sequence: 1446,
                flags: 0x10,
                identification: 2,
            },
            Expected {
                ip_checksum: [0x24, 0xa5],
                tcp_checksum: [0x6b, 0x66],
                sequence: 1892,
                flags: 0x10,
                identification: 3,
            },
            Expected {
                ip_checksum: [0x24, 0xa4],
                tcp_checksum: [0xdb, 0x19],
                sequence: 2338,
                flags: 0x10,
                identification: 4,
            },
            Expected {
                ip_checksum: [0x24, 0xa3],
                tcp_checksum: [0x49, 0xcd],
                sequence: 2784,
                flags: 0x10,
                identification: 5,
            },
            Expected {
                ip_checksum: [0x24, 0xa2],
                tcp_checksum: [0xbd, 0x82],
                sequence: 3230,
                flags: 0x10,
                identification: 6,
            },
            Expected {
                ip_checksum: [0x25, 0x1b],
                tcp_checksum: [0xfd, 0x23],
                sequence: 3676,
                flags: 0x18,
                identification: 7,
            },
        ];
        let mut rebuilt = Vec::new();
        for ((sub_frame, sub_vnet), expect) in sub_frames.into_iter().zip(&expected) {
            assert!(sub_frame.len() <= 500, "the sub-frame fits the budget");
            assert_eq!(sub_vnet, VnetHeader::ZERO, "the sub-frame is plain");
            let view = parse(&sub_frame).expect("the sub-frame parses");
            // The IPv4 total length covers exactly the sub-frame.
            let total = u16::from_be_bytes([sub_frame[16], sub_frame[17]]);
            assert_eq!(usize::from(total), sub_frame.len() - 14);
            assert_eq!(
                &sub_frame[24..26],
                &expect.ip_checksum,
                "the IPv4 header checksum"
            );
            assert_eq!(sub_frame[23], 6, "the protocol is TCP");
            assert_eq!(
                &sub_frame[18..20],
                &expect.identification.to_be_bytes(),
                "the identification advances one per sub-frame"
            );
            assert_eq!(
                u32::from_be_bytes([sub_frame[38], sub_frame[39], sub_frame[40], sub_frame[41],]),
                expect.sequence,
                "the sequence number covers the sub-frame's own body"
            );
            assert_eq!(
                sub_frame[47], expect.flags,
                "the last sub-frame alone keeps the FIN and PSH flags"
            );
            assert_eq!(
                sub_frame[34 + 12] >> 4,
                5,
                "the TCP data offset survives the split"
            );
            assert_eq!(
                &sub_frame[34 + 16..34 + 18],
                &expect.tcp_checksum,
                "the TCP checksum"
            );
            rebuilt.extend_from_slice(&view.payload[40..]);
        }
        assert_eq!(rebuilt, body, "the bodies rebuild the super-frame body");
    }

    #[test]
    fn an_ipv6_gso_frame_splits_into_standalone_sub_frames() {
        // One expected sub-frame: its checksum, sequence number, and
        // flags, from a reference implementation of RFC 8200
        // section 8.1.
        #[derive(Debug, Clone, Copy)]
        struct Expected {
            tcp_checksum: [u8; 2],
            sequence: u32,
            flags: u8,
        }
        let body: Vec<u8> = (0..3000usize)
            .map(|index| u8::try_from((index * 7 + 3) % 256).expect("fits a u8"))
            .collect();
        let frame = tcp_super_frame(ETHERTYPE_IPV6, &body);
        let vnet = tcp_vnet(ETHERTYPE_IPV6);
        let sub_frames = split_gso_frame(&frame, &vnet, 500);
        assert_eq!(sub_frames.len(), 8, "3000 bytes in 426-byte chunks");
        let expected: [Expected; 8] = [
            Expected {
                tcp_checksum: [0xf8, 0xd5],
                sequence: 1000,
                flags: 0x10,
            },
            Expected {
                tcp_checksum: [0xd8, 0x0a],
                sequence: 1426,
                flags: 0x10,
            },
            Expected {
                tcp_checksum: [0xb6, 0x42],
                sequence: 1852,
                flags: 0x10,
            },
            Expected {
                tcp_checksum: [0x99, 0x7d],
                sequence: 2278,
                flags: 0x10,
            },
            Expected {
                tcp_checksum: [0x78, 0xb2],
                sequence: 2704,
                flags: 0x10,
            },
            Expected {
                tcp_checksum: [0x57, 0xeb],
                sequence: 3130,
                flags: 0x10,
            },
            Expected {
                tcp_checksum: [0x3a, 0x25],
                sequence: 3556,
                flags: 0x10,
            },
            Expected {
                tcp_checksum: [0x9f, 0x03],
                sequence: 3982,
                flags: 0x18,
            },
        ];
        let mut rebuilt = Vec::new();
        for ((sub_frame, sub_vnet), expect) in sub_frames.into_iter().zip(&expected) {
            assert!(sub_frame.len() <= 500);
            assert_eq!(sub_vnet, VnetHeader::ZERO);
            // The IPv6 payload length covers exactly the sub-frame.
            let payload = u16::from_be_bytes([sub_frame[18], sub_frame[19]]);
            assert_eq!(usize::from(payload), sub_frame.len() - 54);
            assert_eq!(
                u32::from_be_bytes([sub_frame[58], sub_frame[59], sub_frame[60], sub_frame[61],]),
                expect.sequence,
                "the sequence number covers the sub-frame's own body"
            );
            assert_eq!(
                sub_frame[67], expect.flags,
                "the last sub-frame alone keeps the FIN and PSH flags"
            );
            assert_eq!(
                &sub_frame[54 + 16..54 + 18],
                &expect.tcp_checksum,
                "the TCP checksum"
            );
            rebuilt.extend_from_slice(&parse(&sub_frame).expect("parses").payload[60..]);
        }
        assert_eq!(rebuilt, body);
    }

    #[test]
    fn a_syn_segment_does_not_split() {
        // The kernel never hands a SYN segment over as GSO, so a
        // super-frame that claims to carry one does not split.
        let body = vec![0x11u8; 1000];
        let mut frame = tcp_super_frame(ETHERTYPE_IPV4, &body);
        frame[47] = 0x02;
        let vnet = tcp_vnet(ETHERTYPE_IPV4);
        assert_eq!(split_gso_frame(&frame, &vnet, 500).len(), 0);
    }

    #[test]
    fn an_ecn_marked_gso_frame_still_splits() {
        let body = vec![0x11u8; 1000];
        let frame = tcp_super_frame(ETHERTYPE_IPV4, &body);
        let mut vnet = tcp_vnet(ETHERTYPE_IPV4);
        vnet.gso_type |= VNET_GSO_ECN;
        assert_eq!(split_gso_frame(&frame, &vnet, 500).len(), 3);
    }

    #[test]
    fn a_udp_l4_gso_frame_does_not_split() {
        let body = vec![0x11u8; 1000];
        let frame = tcp_super_frame(ETHERTYPE_IPV4, &body);
        let mut vnet = tcp_vnet(ETHERTYPE_IPV4);
        vnet.gso_type = 5;
        assert_eq!(split_gso_frame(&frame, &vnet, 500).len(), 0);
    }

    #[test]
    fn a_prefix_shorter_than_the_headers_does_not_split() {
        let body = vec![0x11u8; 1000];
        let frame = tcp_super_frame(ETHERTYPE_IPV4, &body);
        let mut vnet = tcp_vnet(ETHERTYPE_IPV4);
        vnet.hdr_len = 40;
        assert_eq!(split_gso_frame(&frame, &vnet, 500).len(), 0);
    }

    #[test]
    fn a_frame_shorter_than_the_prefix_does_not_split() {
        let frame = tcp_super_frame(ETHERTYPE_IPV4, &[]);
        let vnet = tcp_vnet(ETHERTYPE_IPV4);
        assert_eq!(split_gso_frame(&frame, &vnet, 500).len(), 0);
    }

    #[test]
    fn a_sub_frame_budget_above_the_frame_returns_one_frame() {
        let body = vec![0x11u8; 100];
        let frame = tcp_super_frame(ETHERTYPE_IPV4, &body);
        let vnet = tcp_vnet(ETHERTYPE_IPV4);
        let sub_frames = split_gso_frame(&frame, &vnet, 2000);
        assert_eq!(sub_frames.len(), 1);
        let (sub_frame, sub_vnet) = &sub_frames[0];
        assert_eq!(sub_frame.len(), frame.len());
        assert_eq!(*sub_vnet, VnetHeader::ZERO);
        // Even a frame that needs no split leaves with the standalone
        // headers: one segment is a plain frame, not a GSO one.
        let total = u16::from_be_bytes([sub_frame[16], sub_frame[17]]);
        assert_eq!(usize::from(total), sub_frame.len() - 14);
    }
}
