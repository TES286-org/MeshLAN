//! The burst form of a giant data packet: per-segment headers and one
//! XOR parity segment.
//!
//! A data packet larger than the underlay path budget cannot travel as
//! one UDP datagram, so the giant path hands the whole sealed packet
//! to UDP GSO and the kernel splits it into path-sized segments. A
//! receiver that the path's receive offload serves sees the segments
//! merged back into one datagram, but the merge is all-or-nothing:
//! lose one segment anywhere and the merged remains fail the AES-GCM
//! tag, which loses the whole frame — a 60 KB frame spans 41 segments
//! of a 1500-byte path, so a one-percent per-segment loss rate kills
//! one frame in three.
//!
//! The burst form fixes the loss instead of avoiding it. The sender
//! lays the sealed packet out as segments of the wire budget — the
//! size the kernel's UDP-GSO split uses — each prefixed with a small
//! header that names its place in the burst, and appends one parity
//! segment whose chunk is the XOR of every data chunk. The headers
//! let the receiver reassemble from whatever runs of segments arrive,
//! merged or not, and the parity recovers any single lost segment:
//! one erasure costs 2.4 percent of bandwidth on a 60 KB frame
//! instead of the frame.
//!
//! The wire order is the parity segment first, then the data
//! segments, with the tail — the only segment that may be shorter
//! than the stride — last, so the kernel's split places every header
//! at a multiple of the stride. Every header carries a tag under a
//! per-direction session key (see `crypto::SegmentKey`): one AES
//! block over the header fields, which makes the form unmistakable
//! for a data packet before any tag attempt and a forged header as
//! hard as 64 bits of an AES output. The chunks themselves stay
//! unauthenticated until the reassembled packet opens — the AES-GCM
//! tag of the sealed packet remains the only authenticator of the
//! content, so a tampered chunk loses exactly the frame a dropped
//! segment would.
//!
//! The size laws, from the kernel's own limits: one UDP-GSO send
//! spans at most `UDP_MAX_SEGMENTS` segments, and the datagram a
//! merge reassembles — here the whole burst — must stay below the
//! 16-bit IP length boundary, minus the headroom the giant path keeps
//! for the aggregation layers between the two ends. `layout` encodes
//! both; the engine and the configuration share it.

/// The first byte of every segment header. No control message starts
/// with it and no `EtherType` begins with a byte below `0x06`, so the
/// byte names this form alone among the packets a session endpoint
/// sends; the header tag settles the rest.
pub const MAGIC: u8 = 0x00;

/// The parity scheme the burst form uses: one extra segment whose
/// chunk is the XOR of every data chunk, padded to the chunk length,
/// which recovers any single lost data segment — or makes the loss of
/// the parity itself free.
pub const SCHEME_XOR: u8 = 0x01;

/// How many parity segments the burst form appends.
pub const PARITY_SEGMENTS: usize = 1;

/// The length of one segment header: the fields the tag covers, then
/// the tag.
pub const HEADER_LEN: usize = 20;

/// The length of the header fields: the magic, the scheme, the
/// stride, the chunk index, the data chunk count, the sealed length,
/// and the burst id.
pub const FIELDS_LEN: usize = 12;

/// The length of the tag that covers the header fields.
pub const TAG_LEN: usize = 8;

/// The most segments one burst may span. The kernel's UDP-GSO send
/// refuses more: `UDP_MAX_SEGMENTS` in `net/ipv4/udp.c`.
pub const MAX_SEGMENTS: usize = 64;

/// The shortest packet the burst form carries: an `EtherType` and an
/// AES-GCM tag.
const MIN_SEALED_LEN: usize = 2 + crate::sizes::AES_TAG;

/// The layout of one burst: the facts the sender builds from and the
/// receiver checks against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// The full segment size on the wire, header included. It equals
    /// the underlay wire budget, so the kernel's UDP-GSO split lands
    /// on every header.
    pub stride: u16,
    /// How many data chunks the sealed packet splits into.
    pub data_count: usize,
    /// The bytes of the whole burst: every segment, headers included.
    pub burst_len: usize,
}

impl Layout {
    /// The bytes one data chunk holds: the stride without the header.
    pub fn chunk_len(&self) -> usize {
        usize::from(self.stride) - HEADER_LEN
    }

    /// The bytes of the last data chunk: the sealed length minus the
    /// full chunks before it, between one byte and one full chunk.
    pub fn tail_len(&self, sealed_len: usize) -> usize {
        sealed_len - self.chunk_len() * (self.data_count - 1)
    }
}

/// The layout of the burst that carries a sealed packet of
/// `sealed_len` bytes in segments of `stride`, or `None` when no
/// lawful burst holds it: the stride must leave room for a header and
/// a chunk byte, the sealed length must fit the field that carries
/// it, and the segments — data plus parity — must stay within the
/// kernel's UDP-GSO limit.
pub fn layout(sealed_len: usize, stride: u16) -> Option<Layout> {
    let stride_len = usize::from(stride);
    if stride_len <= HEADER_LEN {
        return None;
    }
    if sealed_len < MIN_SEALED_LEN || sealed_len > u16::MAX as usize {
        return None;
    }
    let chunk_len = stride_len - HEADER_LEN;
    let data_count = sealed_len.div_ceil(chunk_len);
    if data_count + PARITY_SEGMENTS > MAX_SEGMENTS {
        return None;
    }
    let tail_len = sealed_len - chunk_len * (data_count - 1);
    let burst_len = (data_count + PARITY_SEGMENTS - 1) * stride_len + HEADER_LEN + tail_len;
    Some(Layout {
        stride,
        data_count,
        burst_len,
    })
}

/// The largest sealed packet whose burst, in segments of `stride`,
/// fits `datagram_budget` bytes — the budget the underlay may spend
/// on one whole merged datagram, IP and UDP headers excluded. The
/// burst length grows with the sealed length, so the answer is the
/// highest point a binary search finds; a stride no lawful burst
/// uses returns zero.
pub fn sealed_budget(stride: u16, datagram_budget: usize) -> usize {
    let mut low = MIN_SEALED_LEN;
    let mut high = u16::MAX as usize;
    if layout(low, stride).is_none_or(|layout| layout.burst_len > datagram_budget) {
        return 0;
    }
    while low < high {
        let mid = (low + high).div_ceil(2);
        if layout(mid, stride).is_some_and(|layout| layout.burst_len <= datagram_budget) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    low
}

/// The facts of one burst that every segment header agrees on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BurstFacts {
    /// The stride every segment of the burst was cut at.
    pub stride: u16,
    /// How many data chunks the burst carries.
    pub data_count: u8,
    /// The length of the sealed packet the chunks reassemble into.
    pub sealed_len: u16,
    /// The id that tells this burst from the next one of the same
    /// session.
    pub id: u32,
}

impl BurstFacts {
    /// The layout the facts describe, when they describe a lawful one.
    fn layout(&self) -> Option<Layout> {
        let stride_len = usize::from(self.stride);
        let sealed_len = usize::from(self.sealed_len);
        if stride_len <= HEADER_LEN {
            return None;
        }
        let chunk_len = stride_len - HEADER_LEN;
        let data_count = usize::from(self.data_count);
        // The chunk count and the sealed length must agree: the full
        // chunks before the last one leave a positive tail the last
        // one holds, and no chunk before the last is short.
        if data_count < 2
            || data_count + PARITY_SEGMENTS > MAX_SEGMENTS
            || sealed_len < MIN_SEALED_LEN
            || sealed_len <= chunk_len * (data_count - 1)
            || sealed_len > chunk_len * data_count
        {
            return None;
        }
        let tail_len = sealed_len - chunk_len * (data_count - 1);
        Some(Layout {
            stride: self.stride,
            data_count,
            burst_len: (data_count + PARITY_SEGMENTS - 1) * stride_len + HEADER_LEN + tail_len,
        })
    }

    /// The chunk index a segment at `position` wire places after the
    /// one before it carries: the parity segment comes first, then
    /// the data chunks in order, and nothing follows the tail.
    fn successor(&self, index: u8) -> Option<u8> {
        let count = self.data_count;
        match index {
            i if i == count => Some(0),
            i if usize::from(i) + 1 < usize::from(count) => Some(i + 1),
            _ => None,
        }
    }
}

/// Whether a datagram's first byte names the burst form: the cheap
/// prefix check the engine runs before the data attempt. A data
/// packet's ciphertext is uniform, so its first byte matches by
/// chance once per 256 packets; the header tag settles those, and the
/// engine falls back to the data attempt when the parse rejects them.
pub fn looks_like_segment(bytes: &[u8]) -> bool {
    bytes.first() == Some(&MAGIC) && bytes.len() > HEADER_LEN
}

/// Build the burst of one sealed packet: the parity segment first,
/// then the data segments, the tail last. Every segment carries its
/// header with the tag over the fields. Returns `None` when no lawful
/// burst holds the packet; `layout` states the laws.
pub fn build(
    key: &crate::crypto::SegmentKey,
    sealed: &[u8],
    stride: u16,
    id: u32,
) -> Option<Vec<u8>> {
    let layout = layout(sealed.len(), stride)?;
    let chunk_len = layout.chunk_len();
    let mut out = vec![0u8; layout.burst_len];

    // The parity chunk: the XOR of every data chunk, the tail padded
    // with the zeros the buffer began as.
    let parity_chunk = &mut out[HEADER_LEN..HEADER_LEN + chunk_len];
    for chunk in sealed.chunks(chunk_len) {
        for (parity, byte) in parity_chunk.iter_mut().zip(chunk) {
            *parity ^= *byte;
        }
    }

    // The data chunks, each behind its header, one stride apart.
    for (i, chunk) in sealed.chunks(chunk_len).enumerate() {
        let offset = (i + PARITY_SEGMENTS) * usize::from(stride) + HEADER_LEN;
        out[offset..offset + chunk.len()].copy_from_slice(chunk);
    }

    // The headers: the parity segment names the data count as its
    // index, the data segments name their chunk.
    for position in 0..=layout.data_count {
        let index = if position == 0 {
            layout.data_count
        } else {
            position - 1
        };
        let offset = position * usize::from(stride);
        put_header(
            &mut out[offset..offset + HEADER_LEN],
            key,
            stride,
            u8::try_from(index).expect("the chunk count fits a byte"),
            u8::try_from(layout.data_count).expect("the chunk count fits a byte"),
            sealed.len(),
            id,
        );
    }
    Some(out)
}

/// Walk one datagram of a burst — a run of consecutive segments, as
/// the receive offload merged them or the loss split them — verify
/// every header's tag, and hand each chunk to `absorb` with its chunk
/// index. Returns the facts the verified headers agree on, or `None`
/// when the first header fails its tag or its fields.
///
/// The walk knows where every header sits — one stride apart from the
/// one before — so a header that fails its tag costs its segment
/// alone: the walk skips the segment and continues with the next,
/// whose index the wire order names just the same. The chunks around
/// a corrupted segment still reassemble, and the parity covers the
/// hole. A short trailing segment holds the tail — the last data
/// chunk — and nothing else; the walk accepts it as such and no
/// further.
pub fn absorb_run(
    bytes: &[u8],
    key: &crate::crypto::SegmentKey,
    mut absorb: impl FnMut(&BurstFacts, u8, &[u8]),
) -> Option<BurstFacts> {
    let (scheme, stride, index, count, sealed_len, id) = take_header(bytes, key)?;
    if scheme != SCHEME_XOR {
        return None;
    }
    let facts = BurstFacts {
        stride,
        data_count: count,
        sealed_len,
        id,
    };
    let layout = facts.layout()?;
    let tail_len = layout.tail_len(usize::from(sealed_len));

    let mut offset = 0;
    let mut expected = index;
    loop {
        let remaining = bytes.len() - offset;
        let stride_len = usize::from(stride);
        if remaining >= stride_len {
            // A full segment. Its header must carry the tag, the
            // facts, and the index the wire order places here; one
            // that fails any of them skips its segment alone.
            match take_header_at(bytes, offset, key) {
                Some((_, stride_i, index_i, count_i, sealed_i, id_i))
                    if (stride_i, count_i, sealed_i, id_i) == (stride, count, sealed_len, id)
                        && index_i == expected =>
                {
                    absorb(
                        &facts,
                        index_i,
                        &bytes[offset + HEADER_LEN..offset + stride_len],
                    );
                }
                _ => {}
            }
            let Some(next) = facts.successor(expected) else {
                return Some(facts);
            };
            expected = next;
            offset += stride_len;
        } else if remaining > HEADER_LEN {
            // The short tail: only the last data chunk may fall short
            // of the stride, and by exactly its own length.
            if let Some((_, _, index_i, _, _, _)) = take_header_at(bytes, offset, key) {
                if usize::from(index_i) + 1 == layout.data_count
                    && index_i == expected
                    && remaining == HEADER_LEN + tail_len
                {
                    absorb(&facts, index_i, &bytes[offset + HEADER_LEN..]);
                }
            }
            return Some(facts);
        } else {
            // A remainder too short for a header ends the walk.
            return Some(facts);
        }
    }
}

/// Read and verify the header at the front of `bytes`.
fn take_header(
    bytes: &[u8],
    key: &crate::crypto::SegmentKey,
) -> Option<(u8, u16, u8, u8, u16, u32)> {
    take_header_at(bytes, 0, key)
}

/// Read and verify the header at `offset`: the tag over the fields
/// must match. Returns the scheme, the stride, the chunk index, the
/// data chunk count, the sealed length, and the burst id.
fn take_header_at(
    bytes: &[u8],
    offset: usize,
    key: &crate::crypto::SegmentKey,
) -> Option<(u8, u16, u8, u8, u16, u32)> {
    if bytes.len() < offset + HEADER_LEN {
        return None;
    }
    let header = &bytes[offset..offset + HEADER_LEN];
    if header[0] != MAGIC {
        return None;
    }
    let mut fields = [0u8; FIELDS_LEN];
    fields.copy_from_slice(&header[..FIELDS_LEN]);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&header[FIELDS_LEN..]);
    if key.header_tag(&fields) != tag {
        return None;
    }
    Some((
        header[1],
        u16::from_be_bytes([header[2], header[3]]),
        header[4],
        header[5],
        u16::from_be_bytes([header[6], header[7]]),
        u32::from_be_bytes([header[8], header[9], header[10], header[11]]),
    ))
}

/// Write one segment header: the fields, then the tag over them.
fn put_header(
    out: &mut [u8],
    key: &crate::crypto::SegmentKey,
    stride: u16,
    index: u8,
    count: u8,
    sealed_len: usize,
    id: u32,
) {
    let sealed_len = u16::try_from(sealed_len).expect("the sealed length fits the field");
    let mut fields = [0u8; FIELDS_LEN];
    fields[0] = MAGIC;
    fields[1] = SCHEME_XOR;
    fields[2..4].copy_from_slice(&stride.to_be_bytes());
    fields[4] = index;
    fields[5] = count;
    fields[6..8].copy_from_slice(&sealed_len.to_be_bytes());
    fields[8..12].copy_from_slice(&id.to_be_bytes());
    let tag = key.header_tag(&fields);
    out[..FIELDS_LEN].copy_from_slice(&fields);
    out[FIELDS_LEN..].copy_from_slice(&tag);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SegmentKey;

    fn key() -> SegmentKey {
        SegmentKey::new(&[0x42u8; 32])
    }

    fn other_key() -> SegmentKey {
        SegmentKey::new(&[0x24u8; 32])
    }

    /// A sealed packet of 60000 bytes: the frame size the giant path
    /// exists for, 42 data chunks of a 1472-byte stride.
    fn sealed() -> Vec<u8> {
        let mut sealed = Vec::with_capacity(60_000);
        let mut state = 0x1234_5678u32;
        for _ in 0..60_000 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            sealed.push(u8::try_from(state >> 24).expect("the byte fits"));
        }
        sealed
    }

    const STRIDE: u16 = 1472;

    #[test]
    fn the_layout_splits_the_packet_into_budget_sized_segments() {
        let sealed = sealed();
        let layout = layout(sealed.len(), STRIDE).expect("the layout");
        let chunk_len = usize::from(STRIDE) - HEADER_LEN;
        assert_eq!(layout.data_count, sealed.len().div_ceil(chunk_len));
        // All but the last segment fill the stride; the tail carries
        // the remainder and closes the burst.
        let tail = layout.tail_len(sealed.len());
        assert!(tail <= chunk_len);
        assert_eq!(
            layout.burst_len,
            (layout.data_count + PARITY_SEGMENTS - 1) * usize::from(STRIDE) + HEADER_LEN + tail
        );
        assert!(layout.burst_len > sealed.len());
    }

    #[test]
    fn a_stride_without_room_for_a_header_builds_nothing() {
        let stride = u16::try_from(HEADER_LEN).expect("the header fits the field");
        assert!(layout(60_000, stride).is_none());
        // One chunk byte is enough for a packet the segment count
        // holds.
        let room = stride + 1;
        assert!(layout(40, room).is_some());
        // A packet too short to be a sealed data packet builds
        // nothing.
        assert!(layout(MIN_SEALED_LEN - 1, STRIDE).is_none());
    }

    #[test]
    fn more_segments_than_the_kernel_accepts_builds_nothing() {
        // A stride of 21 bytes holds one chunk byte, so a packet of
        // 64 chunks spans more segments than the kernel's UDP-GSO
        // send accepts.
        assert!(layout(64, 21).is_none());
        assert!(layout(63, 21).is_some());
    }

    #[test]
    fn the_burst_round_trips_through_whole_runs() {
        let key = key();
        let sealed = sealed();
        let layout = layout(sealed.len(), STRIDE).expect("the layout");
        let burst = build(&key, &sealed, STRIDE, 0x0dd0_bee5).expect("the burst");
        assert_eq!(burst.len(), layout.burst_len);

        // The whole burst as one datagram — the merge the receive
        // offload builds — hands over every chunk in wire order.
        let mut absorbed: Vec<(u8, Vec<u8>)> = Vec::new();
        let facts = absorb_run(&burst, &key, |_, index, chunk| {
            absorbed.push((index, chunk.to_vec()));
        })
        .expect("the run parses");
        assert_eq!(
            facts,
            BurstFacts {
                stride: STRIDE,
                data_count: u8::try_from(layout.data_count).expect("the count fits a byte"),
                sealed_len: u16::try_from(sealed.len()).expect("the length fits the field"),
                id: 0x0dd0_bee5,
            }
        );
        // The parity segment comes first, then the data chunks.
        assert_eq!(absorbed.len(), layout.data_count + PARITY_SEGMENTS);
        let count = u8::try_from(layout.data_count).expect("the count fits a byte");
        assert_eq!(absorbed[0].0, count);
        for (position, (index, chunk)) in absorbed.iter().enumerate().skip(1) {
            let i = position - 1;
            assert_eq!(*index as usize, i);
            let start = i * layout.chunk_len();
            let end = (start + layout.chunk_len()).min(sealed.len());
            assert_eq!(chunk.as_slice(), &sealed[start..end]);
        }
        // The parity chunk is the XOR of the padded data chunks.
        let mut parity = vec![0u8; layout.chunk_len()];
        for (_, chunk) in &absorbed[1..] {
            for (p, byte) in parity.iter_mut().zip(chunk) {
                *p ^= *byte;
            }
        }
        assert_eq!(absorbed[0].1, parity);
    }

    #[test]
    fn a_run_missing_its_head_still_parses() {
        // A loss before the first surviving segment leaves the run
        // starting mid-burst; the walk follows the wire order from
        // whichever header leads it.
        let key = key();
        let sealed = sealed();
        let layout = layout(sealed.len(), STRIDE).expect("the layout");
        let burst = build(&key, &sealed, STRIDE, 7).expect("the burst");
        let start = 3 * usize::from(STRIDE);
        let mut absorbed = Vec::new();
        absorb_run(&burst[start..], &key, |_, index, chunk| {
            absorbed.push((index, chunk.to_vec()));
        })
        .expect("the run parses");
        // The wire position 3 is the data chunk 2.
        assert_eq!(absorbed.first().map(|(i, _)| *i), Some(2));
        assert_eq!(absorbed.len(), layout.data_count + PARITY_SEGMENTS - 3);
    }

    #[test]
    fn a_foreign_key_parses_nothing() {
        let key = key();
        let sealed = sealed();
        let burst = build(&key, &sealed, STRIDE, 7).expect("the burst");
        assert!(absorb_run(&burst, &other_key(), |_, _, _| {}).is_none());
    }

    #[test]
    fn a_tampered_header_skips_its_segment_alone() {
        let key = key();
        let sealed = sealed();
        let layout = layout(sealed.len(), STRIDE).expect("the layout");
        let mut burst = build(&key, &sealed, STRIDE, 7).expect("the burst");
        // Flip the chunk index of the second segment: the tag no
        // longer covers the fields it carries, so the walk skips that
        // segment and continues with the next, whose index the wire
        // order still names.
        burst[usize::from(STRIDE) + 4] ^= 1;
        let mut absorbed = Vec::new();
        let facts = absorb_run(&burst, &key, |_, index, chunk| {
            absorbed.push((index, chunk.to_vec()));
        });
        // The first header still verifies, so the facts come back.
        assert!(facts.is_some());
        assert_eq!(absorbed.len(), layout.data_count + PARITY_SEGMENTS - 1);
        assert!(
            !absorbed.iter().any(|(index, _)| *index == 0),
            "the tampered chunk is skipped"
        );
        // Every other chunk is there, so the parity covers the hole.
        let count = u8::try_from(layout.data_count).expect("the count fits a byte");
        for index in 1..count {
            assert!(absorbed.iter().any(|(i, _)| *i == index));
        }
        assert!(absorbed.iter().any(|(i, _)| *i == count));
    }

    #[test]
    fn a_tampered_first_header_parses_nothing() {
        let key = key();
        let sealed = sealed();
        let mut burst = build(&key, &sealed, STRIDE, 7).expect("the burst");
        burst[4] ^= 1;
        assert!(absorb_run(&burst, &key, |_, _, _| {}).is_none());
    }

    #[test]
    fn random_bytes_almost_never_look_like_a_segment() {
        // The magic byte is the only claim the cheap check makes; a
        // uniform packet of data matches once per 256.
        let mut matches = 0;
        for seed in 0..2560u32 {
            let bytes: Vec<u8> = (0..64u32)
                .map(|b| u8::try_from((seed.wrapping_mul(31) + b) & 0xff).expect("the byte fits"))
                .collect();
            if looks_like_segment(&bytes) && bytes[0] == MAGIC {
                matches += 1;
            }
        }
        assert_eq!(matches, 10, "only the magic-first buffers match");
    }

    #[test]
    fn the_budget_bounds_the_sealed_length() {
        // The IPv4 datagram budget of a 1500-byte underlay: the IP
        // length boundary minus the giant headroom and the headers.
        let budget = usize::from(crate::MAX_IP_DATAGRAM - crate::GIANT_PATH_HEADROOM) - 28;
        let largest = sealed_budget(STRIDE, budget);
        let fits = layout(largest, STRIDE).expect("the largest bursts");
        assert!(fits.burst_len <= budget);
        let beyond = layout(largest + 1, STRIDE).expect("one more byte bursts too");
        assert!(beyond.burst_len > budget);
        // A stride no lawful burst uses yields nothing.
        let stride = u16::try_from(HEADER_LEN).expect("the header fits the field");
        assert_eq!(sealed_budget(stride, budget), 0);
    }

    #[test]
    fn the_facts_reject_the_laws_a_sender_never_breaks() {
        // A count that leaves no room for a positive tail, a sealed
        // length beyond the chunk count, and a stride without a chunk
        // byte: none of these describe a burst any builder made.
        let key = key();
        let sealed = sealed();
        let mut burst = build(&key, &sealed, STRIDE, 7).expect("the burst");
        // Tamper the count of the first header and rebuild its tag
        // with the same key: the facts themselves are unlawful.
        burst[5] = 60;
        let mut fields = [0u8; FIELDS_LEN];
        fields.copy_from_slice(&burst[..FIELDS_LEN]);
        let tag = key.header_tag(&fields);
        burst[FIELDS_LEN..HEADER_LEN].copy_from_slice(&tag);
        assert!(absorb_run(&burst, &key, |_, _, _| {}).is_none());

        // A lawful burst with the scheme byte rewritten fails the
        // same way once its tag is rebuilt: only the XOR scheme is
        // defined.
        let mut burst = build(&key, &sealed, STRIDE, 7).expect("the burst");
        burst[1] = 0x02;
        let mut fields = [0u8; FIELDS_LEN];
        fields.copy_from_slice(&burst[..FIELDS_LEN]);
        let tag = key.header_tag(&fields);
        burst[FIELDS_LEN..HEADER_LEN].copy_from_slice(&tag);
        assert!(absorb_run(&burst, &key, |_, _, _| {}).is_none());
    }
}
