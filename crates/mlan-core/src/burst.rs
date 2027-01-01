//! The burst form of a giant data packet: per-segment headers and an
//! adaptive erasure code built around block erasures.
//!
//! A data packet larger than the underlay path budget cannot travel as
//! one UDP datagram, so the giant path hands the whole sealed packet
//! to UDP GSO and the kernel splits it into path-sized segments. A
//! receiver that the path's receive offload serves sees the segments
//! merged back into one datagram, but the merge is all-or-nothing:
//! lose one segment anywhere and the merged datagram fails the AES-GCM
//! tag, which loses the whole frame. The burst form lays the sealed
//! packet out as segments of the wire budget, each prefixed with a
//! small header that names its place in the burst, and adds parity
//! segments that recover lost ones.
//!
//! The parity budget adapts to the number of data chunks:
//!
//! - A short burst (at most 14 data chunks) adds one XOR parity
//!   segment.
//! - A medium burst (at most 42 data chunks) adds two EVENODD parity
//!   segments: row XOR `P` and diagonal XOR `Q`.
//! - A long burst (at most 60 data chunks) adds four parity segments in
//!   two interleaved EVENODD groups. The wire alternates groups, so a
//!   contiguous erasure block of up to four segments puts at most two
//!   erasures in either group.
//!
//! A network's configuration picks the profile that maps the chunk
//! count to a scheme: the adaptive mapping above, no parity at all for
//! a path whose loss rate never spends it, or the striped form at
//! every count it covers for a lossy one. The receiver accepts the
//! schemes every profile may pick, so peers of different profiles
//! exchange bursts without a handshake word about it.
//!
//! Each EVENODD group recovers any two erased segments, data or parity,
//! with XOR-only decoding over the bulk of each chunk. The short tail
//! of a chunk below the array's row boundary is covered by a
//! two-parity Reed-Solomon code over GF(256), so the group covers the
//! whole chunk. The encode walks every data chunk once, folding each
//! block into both parities and into the adjuster the missing diagonal
//! needs, so no per-byte multiply runs outside the small tail.
//!
//! At a per-segment loss rate of one percent, the binomial probability
//! of more erasures than the parity count is below one percent for
//! every burst size the policy admits: at most 15 segments with one
//! parity, at most 44 with two, and at most 32 per group with four.
//! A contiguous loss block of up to the parity count is recovered
//! deterministically.
//!
//! The wire order is the parity segments first, then the data segments,
//! with the tail — the only segment that may be shorter than the
//! stride — last, so the kernel's split places every header at a
//! multiple of the stride. Every header carries a tag under a
//! per-direction session key (see `crypto::SegmentKey`): one AES block
//! over the header fields, which makes the form unmistakable for a
//! data packet before any tag attempt and a forged header as hard as 64
//! bits of an AES output. The chunks themselves stay unauthenticated
//! until the reassembled packet opens — the AES-GCM tag of the sealed
//! packet remains the only authenticator of the content, so a tampered
//! chunk loses exactly the frame a dropped segment would.
//!
//! The size laws, from the kernel's own limits: one UDP-GSO send spans
//! at most `UDP_MAX_SEGMENTS` segments, and the datagram a merge
//! reassembles — here the whole burst — must stay below the 16-bit IP
//! length boundary, minus the headroom the giant path keeps for the
//! aggregation layers between the two ends. `layout` encodes all these
//! laws; the engine and the configuration share it.

/// The first byte of every segment header. No control message starts
/// with it and no `EtherType` begins with a byte below `0x06`, so the
/// byte names this form alone among the packets a session endpoint
/// sends; the header tag settles the rest.
pub const MAGIC: u8 = 0x00;

/// No parity segments: the burst carries the data chunks alone. A
/// path whose loss rate never spends the parity prefers it — every
/// parity segment costs wire bytes and encode time.
pub const SCHEME_NONE: u8 = 0x00;

/// One XOR parity segment: the XOR of every data chunk, padded to the
/// chunk length, which recovers any single lost segment.
pub const SCHEME_XOR: u8 = 0x01;

/// Two EVENODD parity segments over one group: row XOR `P` and
/// diagonal XOR `Q`. Recovers any two lost segments, data or parity,
/// including a contiguous block of two.
pub const SCHEME_EVENODD: u8 = 0x02;

/// Four EVENODD parity segments over two interleaved groups: slots 0
/// and 2 cover group 0, slots 1 and 3 cover group 1. Recovers any two
/// erased segments in either group, including a contiguous block of
/// four across the burst.
pub const SCHEME_STRIPED_EVENODD: u8 = 0x04;

/// The most parity segments any scheme adds: the striped EVENODD
/// form carries four, and the others fewer.
pub const MAX_PARITY_SEGMENTS: usize = 4;

/// The longest burst that the single XOR parity covers while keeping
/// the unrecoverable probability at or below a one-percent per-segment
/// loss rate.
pub const XOR_MAX_DATA_CHUNKS: usize = 14;

/// The longest burst that one EVENODD group covers under the same
/// bound: 42 data chunks and two parity segments.
pub const EVENODD_MAX_DATA_CHUNKS: usize = 42;

/// The longest data chunk count any parity scheme carries. Two striped
/// EVENODD groups keep every group at 30 data chunks and the whole
/// burst at 64 segments, the kernel's UDP-GSO cap. The scheme without
/// parity carries up to `MAX_SEGMENTS` data chunks alone.
pub const MAX_DATA_CHUNKS: usize = 60;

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
/// refuses more: `UDP_MAX_SEGMENTS` in `net/ipv4/udp.c`. The
/// parity-carrying schemes cap data chunks at 60 and parity segments
/// at four; the scheme without parity spans up to this limit in data
/// chunks alone.
pub const MAX_SEGMENTS: usize = 64;

/// The shortest packet the burst form carries: an `EtherType` and an
/// AES-GCM tag.
const MIN_SEALED_LEN: usize = 2 + crate::sizes::AES_TAG;

/// How many parity segments a scheme appends, or `None` when the
/// scheme byte names no scheme this implementation defines.
pub fn parity_segments(scheme: u8) -> Option<usize> {
    match scheme {
        SCHEME_NONE => Some(0),
        SCHEME_XOR => Some(1),
        SCHEME_EVENODD => Some(2),
        SCHEME_STRIPED_EVENODD => Some(4),
        _ => None,
    }
}

/// The parity a network's bursts carry, from its configuration. The
/// profile picks the scheme a data chunk count maps to; the receiver
/// accepts the schemes every profile may pick, so peers of different
/// profiles exchange bursts without a handshake word about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParityProfile {
    /// One XOR parity for a short burst, two EVENODD parities for a
    /// medium one, four striped parities for a long one.
    Adaptive,
    /// No parity at all: the burst spends the wire the plain packet
    /// pays, and the largest sealed packet the kernel's segment limit
    /// carries rides with the widest wire budget any profile serves.
    None,
    /// Four striped EVENODD parities for every burst they cover: a
    /// lossy path trades the wire for the stronger erasure cover at
    /// every size the striped form reaches.
    Resilient,
}

impl ParityProfile {
    /// The scheme a burst of `data_count` chunks carries under this
    /// profile, or `None` when the count exceeds what the profile
    /// covers.
    fn scheme_for(self, data_count: usize) -> Option<u8> {
        if data_count == 0 || data_count > MAX_SEGMENTS {
            return None;
        }
        match self {
            ParityProfile::Adaptive => {
                if data_count <= XOR_MAX_DATA_CHUNKS {
                    Some(SCHEME_XOR)
                } else if data_count <= EVENODD_MAX_DATA_CHUNKS {
                    Some(SCHEME_EVENODD)
                } else if data_count <= MAX_DATA_CHUNKS {
                    Some(SCHEME_STRIPED_EVENODD)
                } else {
                    None
                }
            }
            ParityProfile::None => Some(SCHEME_NONE),
            ParityProfile::Resilient => {
                if data_count <= MAX_DATA_CHUNKS {
                    Some(SCHEME_STRIPED_EVENODD)
                } else {
                    None
                }
            }
        }
    }
}

/// Whether a scheme byte names a burst some profile builds for
/// `data_count`: the receiver takes the union the profiles pick, and a
/// header outside them all is not a burst any sender built.
fn scheme_lawful(scheme: u8, data_count: usize) -> bool {
    if data_count == 0 || data_count > MAX_SEGMENTS {
        return false;
    }
    match scheme {
        SCHEME_NONE => true,
        SCHEME_XOR => data_count <= XOR_MAX_DATA_CHUNKS,
        SCHEME_EVENODD => XOR_MAX_DATA_CHUNKS < data_count && data_count <= EVENODD_MAX_DATA_CHUNKS,
        SCHEME_STRIPED_EVENODD => data_count <= MAX_DATA_CHUNKS,
        _ => false,
    }
}

/// How many data chunks a scheme splits into parity groups.
pub(crate) fn group_count(scheme: u8) -> usize {
    match scheme {
        SCHEME_STRIPED_EVENODD => 2,
        SCHEME_XOR | SCHEME_EVENODD => 1,
        _ => 0,
    }
}

/// The parity slot that holds kind `0` (`P`) or `1` (`Q`) of `group`,
/// or `None` when the scheme has no such parity. A slot is also the
/// wire position of the parity segment (and its header index is
/// `data_count + slot`).
pub(crate) fn parity_slot(scheme: u8, group: usize, kind: usize) -> Option<usize> {
    match scheme {
        SCHEME_XOR if group == 0 && kind == 0 => Some(0),
        SCHEME_EVENODD if group == 0 && kind < 2 => Some(kind),
        SCHEME_STRIPED_EVENODD if group < 2 && kind < 2 => Some(group + 2 * kind),
        _ => None,
    }
}

/// The number of data chunks in `group`.
fn group_data_count(scheme: u8, data_count: usize, group: usize) -> usize {
    match scheme {
        SCHEME_STRIPED_EVENODD if group < 2 => (data_count + 1 - group) / 2,
        SCHEME_XOR | SCHEME_EVENODD if group == 0 => data_count,
        _ => 0,
    }
}

/// The global data chunk index of local column `local` in `group`.
fn group_chunk_index(scheme: u8, group: usize, local: usize) -> usize {
    match scheme {
        SCHEME_STRIPED_EVENODD => group + 2 * local,
        _ => local,
    }
}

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
    /// The erasure-coding scheme the burst uses.
    pub scheme: u8,
    /// The bytes of the whole burst: every segment, headers included.
    pub burst_len: usize,
}

impl Layout {
    /// How many parity segments the burst carries.
    pub fn parity_count(&self) -> usize {
        parity_segments(self.scheme).expect("a lawful layout names a scheme")
    }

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
/// `sealed_len` bytes in segments of `stride` under `profile`, or
/// `None` when no lawful burst holds it: the stride must leave room
/// for a header and a chunk byte, the sealed length must fit the field
/// that carries it, the chunk count must fit the profile's scheme,
/// and the segments — data plus parity — must stay within the
/// kernel's UDP-GSO limit.
pub fn layout(sealed_len: usize, stride: u16, profile: ParityProfile) -> Option<Layout> {
    let stride_len = usize::from(stride);
    if stride_len <= HEADER_LEN {
        return None;
    }
    if sealed_len < MIN_SEALED_LEN || sealed_len > u16::MAX as usize {
        return None;
    }
    let chunk_len = stride_len - HEADER_LEN;
    let data_count = sealed_len.div_ceil(chunk_len);
    let scheme = profile.scheme_for(data_count)?;
    let parities = parity_segments(scheme)?;
    if data_count + parities > MAX_SEGMENTS {
        return None;
    }
    let tail_len = sealed_len - chunk_len * (data_count - 1);
    let burst_len = (data_count + parities - 1) * stride_len + HEADER_LEN + tail_len;
    Some(Layout {
        stride,
        data_count,
        scheme,
        burst_len,
    })
}

/// The largest sealed packet whose burst, in segments of `stride`
/// under `profile`, fits `datagram_budget` bytes — the budget the
/// underlay may spend on one whole merged datagram, IP and UDP
/// headers excluded. The burst length grows with the sealed length,
/// so the answer is the highest point a binary search finds; a stride
/// no lawful burst uses returns zero.
pub fn sealed_budget(stride: u16, datagram_budget: usize, profile: ParityProfile) -> usize {
    let mut low = MIN_SEALED_LEN;
    let mut high = u16::MAX as usize;
    if layout(low, stride, profile).is_none_or(|layout| layout.burst_len > datagram_budget) {
        return 0;
    }
    while low < high {
        let mid = (low + high).div_ceil(2);
        if layout(mid, stride, profile).is_some_and(|layout| layout.burst_len <= datagram_budget) {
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
    /// The erasure-coding scheme the burst carries.
    pub scheme: u8,
    /// How many data chunks the burst carries.
    pub data_count: u8,
    /// The length of the sealed packet the chunks reassemble into.
    pub sealed_len: u16,
    /// The id that tells this burst from the next one of the same
    /// session.
    pub id: u32,
}

impl BurstFacts {
    /// How many parity segments the burst carries.
    pub fn parity_count(&self) -> Option<usize> {
        parity_segments(self.scheme)
    }

    /// The layout the facts describe, when they describe a lawful one.
    fn layout(&self) -> Option<Layout> {
        let stride_len = usize::from(self.stride);
        let sealed_len = usize::from(self.sealed_len);
        if stride_len <= HEADER_LEN {
            return None;
        }
        let chunk_len = stride_len - HEADER_LEN;
        let data_count = usize::from(self.data_count);
        // The scheme must be one a profile picks for this chunk count:
        // the sender never mixes schemes for one count under one
        // profile, and a header outside every profile's choice is not
        // a burst any sender built.
        if !scheme_lawful(self.scheme, data_count) {
            return None;
        }
        let parities = self.parity_count()?;
        // The chunk count and the sealed length must agree: the full
        // chunks before the last one leave a positive tail the last
        // one holds, and no chunk before the last is short.
        if data_count == 0
            || data_count + parities > MAX_SEGMENTS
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
            scheme: self.scheme,
            burst_len: (data_count + parities - 1) * stride_len + HEADER_LEN + tail_len,
        })
    }

    /// The chunk index a segment at `position` wire places after the
    /// one before it carries: the parity segments come first, then
    /// the data chunks in order, and nothing follows the tail.
    fn successor(&self, index: u8) -> Option<u8> {
        let count = usize::from(self.data_count);
        let parities = self.parity_count()?;
        let current = usize::from(index);
        if current >= count + parities {
            None
        } else if current >= count {
            if current + 1 < count + parities {
                Some(index + 1)
            } else {
                Some(0)
            }
        } else if current + 1 < count {
            Some(index + 1)
        } else {
            None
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

/// Build the burst of one sealed packet under `profile`: the parity
/// segments first, then the data segments, the tail last. Every
/// segment carries its header with the tag over the fields. Returns
/// `None` when no lawful burst holds the packet; `layout` states the
/// laws.
pub fn build(
    key: &crate::crypto::SegmentKey,
    sealed: &[u8],
    stride: u16,
    id: u32,
    profile: ParityProfile,
) -> Option<Vec<u8>> {
    let layout = layout(sealed.len(), stride, profile)?;
    let parities = layout.parity_count();
    let chunk_len = layout.chunk_len();
    let stride_len = usize::from(stride);
    let mut out = vec![0u8; layout.burst_len];

    match layout.scheme {
        // The form without parity carries the data segments alone.
        SCHEME_NONE => {}
        SCHEME_XOR => {
            // The parity chunk: the XOR of every data chunk, the tail
            // padded with the zeros the buffer began as.
            let parity_chunk = &mut out[HEADER_LEN..HEADER_LEN + chunk_len];
            for chunk in sealed.chunks(chunk_len) {
                xor_into(parity_chunk, chunk);
            }
        }
        SCHEME_EVENODD | SCHEME_STRIPED_EVENODD => {
            for group in 0..group_count(layout.scheme) {
                let p_slot =
                    parity_slot(layout.scheme, group, 0).expect("the group has a P parity");
                let q_slot =
                    parity_slot(layout.scheme, group, 1).expect("the group has a Q parity");
                let (p_chunk, q_chunk) =
                    parity_payloads_mut(&mut out, stride_len, p_slot, q_slot, chunk_len);
                encode_evenodd_group(
                    sealed,
                    layout.scheme,
                    layout.data_count,
                    group,
                    chunk_len,
                    p_chunk,
                    q_chunk,
                );
            }
        }
        _ => unreachable!("the layout names a lawful scheme"),
    }

    // The data chunks, each behind its header, one stride apart.
    for (i, chunk) in sealed.chunks(chunk_len).enumerate() {
        let offset = (i + parities) * stride_len + HEADER_LEN;
        out[offset..offset + chunk.len()].copy_from_slice(chunk);
    }

    // The headers: the parity segments name the data count and the
    // chunks past it; the data segments name their own chunk.
    let total_segments = layout.data_count + parities;
    for position in 0..total_segments {
        let index = if position < parities {
            layout.data_count + position
        } else {
            position - parities
        };
        let offset = position * stride_len;
        put_header(
            &mut out[offset..offset + HEADER_LEN],
            key,
            layout.scheme,
            stride,
            u8::try_from(index).expect("the chunk index fits a byte"),
            u8::try_from(layout.data_count).expect("the chunk count fits a byte"),
            sealed.len(),
            id,
        );
    }
    Some(out)
}

/// Two disjoint parity payloads in the wire-order prefix of `out`.
fn parity_payloads_mut(
    out: &mut [u8],
    stride_len: usize,
    first: usize,
    second: usize,
    chunk_len: usize,
) -> (&mut [u8], &mut [u8]) {
    assert!(first < second, "P precedes Q in wire order");
    let first_start = first * stride_len + HEADER_LEN;
    let second_start = second * stride_len + HEADER_LEN;
    let (before, after) = out.split_at_mut(second_start);
    (
        &mut before[first_start..first_start + chunk_len],
        &mut after[..chunk_len],
    )
}

/// The GF(256) exponential and logarithm tables the tail code uses,
/// with generator 2 and the reduction polynomial `0x11d`
/// (`x^8 + x^4 + x^3 + x^2 + 1`). The tables double the exponential
/// table so a sum of two logarithms indexes it without a reduction.
#[allow(clippy::cast_possible_truncation)]
const fn gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut value = 1u16;
    let mut power = 0usize;
    while power < 255 {
        exp[power] = value as u8;
        log[value as usize] = power as u8;
        value <<= 1;
        if value & 0x100 != 0 {
            value ^= 0x11d;
        }
        power += 1;
    }
    let mut i = 255;
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    (exp, log)
}

/// The GF(256) tables, built at compile time.
const GF_TABLES: ([u8; 512], [u8; 256]) = gf_tables();

/// The most a tail weight reaches: the largest EVENODD group carries
/// forty-two data columns, and column `local` weights its tail by
/// `local + 1`.
const MAX_TAIL_WEIGHT: usize = EVENODD_MAX_DATA_CHUNKS;

/// The GF(256) multiplication tables the tail code reads, one per
/// column weight, built at compile time from the field tables. A
/// weighted tail byte costs one lookup instead of a logarithm pair
/// and a branch.
#[allow(clippy::cast_lossless)]
const fn tail_weight_tables() -> [[u8; 256]; MAX_TAIL_WEIGHT] {
    let (exp, log) = GF_TABLES;
    let mut tables = [[0u8; 256]; MAX_TAIL_WEIGHT];
    let mut weight = 1usize;
    while weight <= MAX_TAIL_WEIGHT {
        let log_weight = log[weight] as usize;
        let mut byte = 1usize;
        while byte < 256 {
            // Zero times anything stays zero; the tables hold it so.
            tables[weight - 1][byte] = exp[log_weight + log[byte] as usize];
            byte += 1;
        }
        weight += 1;
    }
    tables
}

/// The per-weight tail multiplication tables, built at compile time.
const TAIL_TABLES: [[u8; 256]; MAX_TAIL_WEIGHT] = tail_weight_tables();

/// Multiply two elements of GF(256).
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        let (exp, log) = &GF_TABLES;
        exp[usize::from(log[a as usize]) + usize::from(log[b as usize])]
    }
}

/// The multiplicative inverse of a nonzero element of GF(256).
fn gf_inv(a: u8) -> u8 {
    debug_assert_ne!(a, 0);
    let (exp, log) = &GF_TABLES;
    exp[255 - usize::from(log[a as usize])]
}

/// The width the parity XOR helpers move at once: one `u64` word,
/// which no platform the project builds on aligns, carries eight bytes
/// per load.
const WORD: usize = 8;

/// XOR `src` into `dst`, stopping at the shorter slice, one word at a
/// time with a byte tail. The parity paths are the cost a giant
/// frame's sender pays, so the helper moves the memory in words.
fn xor_into(dst: &mut [u8], src: &[u8]) {
    let bytes = dst.len().min(src.len());
    let whole = bytes - bytes % WORD;
    let (dst_words, _) = dst[..whole].as_chunks_mut::<WORD>();
    let (src_words, _) = src[..whole].as_chunks::<WORD>();
    for (target, source) in dst_words.iter_mut().zip(src_words) {
        let value = u64::from_le_bytes(*source) ^ u64::from_le_bytes(*target);
        *target = value.to_le_bytes();
    }
    for (target, byte) in dst[whole..bytes].iter_mut().zip(&src[whole..bytes]) {
        *target ^= *byte;
    }
}

/// XOR `src` into both `first` and `second`, stopping at the shortest
/// slice: one read of the source serves two parity destinations.
fn xor_into_both(first: &mut [u8], second: &mut [u8], src: &[u8]) {
    let bytes = first.len().min(second.len()).min(src.len());
    let whole = bytes - bytes % WORD;
    let (first_words, _) = first[..whole].as_chunks_mut::<WORD>();
    let (second_words, _) = second[..whole].as_chunks_mut::<WORD>();
    let (source_words, _) = src[..whole].as_chunks::<WORD>();
    for ((first_word, second_word), source) in first_words
        .iter_mut()
        .zip(second_words.iter_mut())
        .zip(source_words)
    {
        let value = u64::from_le_bytes(*source);
        *first_word = (u64::from_le_bytes(*first_word) ^ value).to_le_bytes();
        *second_word = (u64::from_le_bytes(*second_word) ^ value).to_le_bytes();
    }
    let tails = first[whole..bytes]
        .iter_mut()
        .zip(second[whole..bytes].iter_mut())
        .zip(&src[whole..bytes]);
    for ((first_byte, second_byte), byte) in tails {
        *first_byte ^= *byte;
        *second_byte ^= *byte;
    }
}

/// The data chunk at `index`, clamped to the sealed packet's end: the
/// bytes past the end are implicitly zero, so a shorter chunk carries
/// only the bytes it holds.
fn chunk_slice(sealed: &[u8], chunk_len: usize, index: usize) -> &[u8] {
    let start = (index * chunk_len).min(sealed.len());
    let end = (start + chunk_len).min(sealed.len());
    &sealed[start..end]
}

/// The full padded data chunk at `index` in a reassembly buffer.
fn padded_chunk(buffer: &[u8], chunk_len: usize, index: usize) -> &[u8] {
    let start = index * chunk_len;
    &buffer[start..start + chunk_len]
}

/// The smallest prime at least `count`, and at least three: the
/// EVENODD array code needs an odd prime for its diagonal cycle.
fn prime_for_columns(count: usize) -> usize {
    let mut candidate = count.max(3);
    while !is_prime(candidate) {
        candidate += 1;
    }
    candidate
}

/// Whether `n` is prime, by trial division.
fn is_prime(n: usize) -> bool {
    if n < 2 {
        return false;
    }
    let mut divisor = 2;
    while divisor * divisor <= n {
        if n.is_multiple_of(divisor) {
            return false;
        }
        divisor += 1;
    }
    true
}

/// Encode one EVENODD group into its row parity `p` and diagonal
/// parity `q`, given the data chunks in wire order.
///
/// The leading `rows * block` bytes of every chunk form an array of
/// `rows = p - 1` rows by `p` data columns. `P` is the row XOR — the
/// plain XOR of every data chunk — and `Q` is the diagonal XOR
/// `q[d] = s XOR sum_j data[j][(d - j) mod p]` where the adjuster
/// `s` is the XOR of the blocks on the missing diagonal `p - 1`.
/// The remaining tail bytes form one GF(256) symbol each under a
/// two-parity systematic code: `P` is their XOR and `Q` weights
/// column `j` by `j + 1`.
///
/// The pass over each data chunk is single and word-wide: a column's
/// rows land on `q` in two straight runs — from `local * block`
/// upward, and past the prime from zero — so one read of the source
/// XORs into `p`, into both runs of `q`, and, for the one row on the
/// missing diagonal, into the adjuster. The parity buffers arrive
/// zeroed, so the adjuster can be broadcast into `q` after the pass
/// instead of seeded before it.
fn encode_evenodd_group(
    sealed: &[u8],
    scheme: u8,
    data_count: usize,
    group: usize,
    chunk_len: usize,
    p: &mut [u8],
    q: &mut [u8],
) {
    let group_data = group_data_count(scheme, data_count, group);
    let prime = prime_for_columns(group_data);
    let rows = prime - 1;
    let block = chunk_len / rows;
    let logical = block * rows;

    // The adjuster: the XOR of the blocks on the missing diagonal
    // `prime - 1`. Column zero's block there is the imaginary row
    // `prime - 1`, so the columns past zero carry it alone.
    let mut adjuster = vec![0u8; block];
    for local in 0..group_data {
        let index = group_chunk_index(scheme, group, local);
        let chunk = chunk_slice(sealed, chunk_len, index);
        // The rows this column lands on `q`: `a_rows` of them straight
        // from `local * block` upward, one on the missing diagonal,
        // then `local - 1` of them straight from zero. Column zero
        // skips the missing diagonal — its row there is imaginary —
        // and keeps every row in the first run.
        let b_rows = local.saturating_sub(1);
        let a_rows = rows - b_rows - usize::from(local > 0);
        let a_len = (a_rows * block).min(chunk.len());
        xor_into_both(
            &mut p[..a_len],
            &mut q[local * block..local * block + a_len],
            &chunk[..a_len],
        );
        if local > 0 {
            let start = a_rows * block;
            let end = (start + block).min(chunk.len());
            // The missing-diagonal block: `p` takes it like any row,
            // and the adjuster takes it for the broadcast. A chunk
            // whose bytes end before the block holds zeros there — the
            // sealed packet's implicit padding — and a zero block
            // changes neither parity, so a short tail chunk skips it.
            if start < chunk.len() {
                xor_into_both(&mut p[start..end], &mut adjuster, &chunk[start..end]);
            }
        }
        let b_start = (a_rows + 1) * block;
        let b_len = (b_rows * block).min(chunk.len().saturating_sub(b_start));
        if b_len > 0 {
            xor_into_both(
                &mut p[b_start..b_start + b_len],
                &mut q[..b_len],
                &chunk[b_start..b_start + b_len],
            );
        }
        // The tail bytes past the row array: `p` takes their plain XOR,
        // and `q` takes their weight, which column `local` fixes at
        // `local + 1`.
        for (x, &byte) in chunk.get(logical..).unwrap_or(&[]).iter().enumerate() {
            p[logical + x] ^= byte;
            q[logical + x] ^= TAIL_TABLES[local][usize::from(byte)];
        }
    }

    // The adjuster enters every stored diagonal, so it is XORed into
    // every row of `q` after the pass.
    if block > 0 {
        for q_row in q[..logical].chunks_exact_mut(block) {
            xor_into(q_row, &adjuster);
        }
    }
}

/// Recover the missing data chunks of one parity group in place in the
/// padded reassembly buffer, setting their bits in `present`. `p` and
/// `q` are the group's surviving parity chunks, when their segments
/// arrived. Returns whether the group is now complete: either every
/// data chunk is present, or the surviving parity covers the missing
/// ones. Nothing is changed when the group cannot yet recover.
#[allow(clippy::too_many_arguments)]
pub(crate) fn recover_group(
    scheme: u8,
    data_count: usize,
    chunk_len: usize,
    group: usize,
    buffer: &mut [u8],
    present: &mut u64,
    p: Option<&[u8]>,
    q: Option<&[u8]>,
) -> bool {
    let groups = group_count(scheme);
    if scheme == 0 || groups == 0 || group >= groups {
        return false;
    }
    debug_assert!(buffer.len() >= data_count * chunk_len);
    let group_data = group_data_count(scheme, data_count, group);
    let mut missing = [0usize; 2];
    let mut missing_count = 0usize;
    for local in 0..group_data {
        let index = group_chunk_index(scheme, group, local);
        if *present & (1u64 << index) == 0 {
            if missing_count == missing.len() {
                return false;
            }
            missing[missing_count] = local;
            missing_count += 1;
        }
    }
    if missing_count == 0 {
        return true;
    }

    if scheme == SCHEME_XOR {
        if missing_count != 1 {
            return false;
        }
        let Some(p) = p else {
            return false;
        };
        let local = missing[0];
        let index = group_chunk_index(scheme, group, local);
        let mut recovered = p[..chunk_len].to_vec();
        for other in 0..group_data {
            if other == local {
                continue;
            }
            let other_index = group_chunk_index(scheme, group, other);
            if *present & (1u64 << other_index) == 0 {
                continue;
            }
            xor_into(&mut recovered, padded_chunk(buffer, chunk_len, other_index));
        }
        write_chunk(buffer, chunk_len, index, &recovered, present);
        return true;
    }

    if missing_count == 1 {
        let local = missing[0];
        let index = group_chunk_index(scheme, group, local);
        let recovered = if let Some(p) = p {
            let mut recovered = p[..chunk_len].to_vec();
            for other in 0..group_data {
                if other == local {
                    continue;
                }
                let other_index = group_chunk_index(scheme, group, other);
                if *present & (1u64 << other_index) == 0 {
                    continue;
                }
                xor_into(&mut recovered, padded_chunk(buffer, chunk_len, other_index));
            }
            recovered
        } else if let Some(q) = q {
            rebuild_one_from_q(
                buffer,
                scheme,
                data_count,
                chunk_len,
                group,
                *present,
                local,
                &q[..chunk_len],
            )
        } else {
            return false;
        };
        write_chunk(buffer, chunk_len, index, &recovered, present);
        return true;
    }

    let (Some(p), Some(q)) = (p, q) else {
        return false;
    };
    let (first, second) = (missing[0], missing[1]);
    let (first_chunk, second_chunk) = rebuild_two(
        buffer,
        scheme,
        data_count,
        chunk_len,
        group,
        *present,
        first,
        second,
        &p[..chunk_len],
        &q[..chunk_len],
    );
    let first_index = group_chunk_index(scheme, group, first);
    let second_index = group_chunk_index(scheme, group, second);
    write_chunk(buffer, chunk_len, first_index, &first_chunk, present);
    write_chunk(buffer, chunk_len, second_index, &second_chunk, present);
    true
}

/// Try to recover every missing data chunk of the burst in `buffer`
/// from the parity slots at hand. `buffer` holds every data chunk
/// padded to the full chunk length. Returns whether the burst is now
/// complete; on success every data bit of `present` is set and the
/// sealed bytes sit at the front of `buffer`.
pub(crate) fn recover(
    facts: &BurstFacts,
    buffer: &mut [u8],
    present: &mut u64,
    parities: &[Option<Vec<u8>>],
) -> bool {
    let Some(layout) = facts.layout() else {
        return false;
    };
    let chunk_len = layout.chunk_len();
    if buffer.len() < layout.data_count * chunk_len || parities.len() < layout.parity_count() {
        return false;
    }
    let mut complete = true;
    for group in 0..group_count(layout.scheme) {
        let p = parity_slot(layout.scheme, group, 0)
            .and_then(|slot| parities.get(slot))
            .and_then(|parity| parity.as_deref());
        let q = parity_slot(layout.scheme, group, 1)
            .and_then(|slot| parities.get(slot))
            .and_then(|parity| parity.as_deref());
        if !recover_group(
            layout.scheme,
            layout.data_count,
            chunk_len,
            group,
            buffer,
            present,
            p,
            q,
        ) {
            complete = false;
        }
    }
    let mask = (1u64 << layout.data_count) - 1;
    complete && (*present & mask) == mask
}

/// Write one rebuilt full chunk into the padded reassembly buffer.
fn write_chunk(buffer: &mut [u8], chunk_len: usize, index: usize, chunk: &[u8], present: &mut u64) {
    let offset = index * chunk_len;
    buffer[offset..offset + chunk_len].copy_from_slice(chunk);
    *present |= 1u64 << index;
}

/// Rebuild one missing data chunk of an EVENODD group from `Q` alone,
/// when the row parity `P` was lost. The diagonal array has enough
/// structure to recover the column without `P`: the adjuster ties the
/// missing column's block on the missing diagonal to the known
/// blocks, and one diagonal yields that block directly.
#[allow(clippy::too_many_arguments)]
fn rebuild_one_from_q(
    buffer: &[u8],
    scheme: u8,
    data_count: usize,
    chunk_len: usize,
    group: usize,
    present: u64,
    missing_local: usize,
    q: &[u8],
) -> Vec<u8> {
    let group_data = group_data_count(scheme, data_count, group);
    let prime = prime_for_columns(group_data);
    let rows = prime - 1;
    let block = chunk_len / rows;
    let logical = block * rows;
    let tail = chunk_len - logical;
    let mut out = vec![0u8; chunk_len];

    if block > 0 {
        // The XOR of the present blocks on each diagonal.
        let mut diagonals = vec![0u8; prime * block];
        for local in 0..group_data {
            if local == missing_local {
                continue;
            }
            let index = group_chunk_index(scheme, group, local);
            if present & (1u64 << index) == 0 {
                continue;
            }
            let chunk = padded_chunk(buffer, chunk_len, index);
            for row in 0..rows {
                let diagonal = (row + local) % prime;
                let source = row * block;
                let target = diagonal * block;
                xor_into(
                    &mut diagonals[target..target + block],
                    &chunk[source..source + block],
                );
            }
        }
        let missing_diagonal = &diagonals[rows * block..prime * block];
        if missing_local == 0 {
            // Column zero has no block on the missing diagonal, so
            // the present blocks there give the full adjuster and
            // every row follows from its own diagonal.
            for row in 0..rows {
                let diagonal = row * block;
                for x in 0..block {
                    out[row * block + x] =
                        q[diagonal + x] ^ diagonals[diagonal + x] ^ missing_diagonal[x];
                }
            }
        } else {
            let missing_row = prime - 1 - missing_local;
            let special = missing_local - 1;
            let mut missing_block = vec![0u8; block];
            for x in 0..block {
                missing_block[x] =
                    q[special * block + x] ^ diagonals[special * block + x] ^ missing_diagonal[x];
            }
            out[missing_row * block..(missing_row + 1) * block].copy_from_slice(&missing_block);
            for diagonal in 0..rows {
                let row = (diagonal + prime - missing_local) % prime;
                if row >= rows {
                    continue;
                }
                let diagonal_start = diagonal * block;
                for x in 0..block {
                    out[row * block + x] = q[diagonal_start + x]
                        ^ diagonals[diagonal_start + x]
                        ^ missing_diagonal[x]
                        ^ missing_block[x];
                }
            }
        }
    }

    if tail > 0 {
        let weight =
            u8::try_from(missing_local + 1).expect("a group column weight fits a nonzero byte");
        let inverse = gf_inv(weight);
        let mut known = q[logical..chunk_len].to_vec();
        for local in 0..group_data {
            if local == missing_local {
                continue;
            }
            let index = group_chunk_index(scheme, group, local);
            if present & (1u64 << index) == 0 {
                continue;
            }
            let chunk = padded_chunk(buffer, chunk_len, index);
            let local_weight =
                u8::try_from(local + 1).expect("a group column weight fits a nonzero byte");
            for x in 0..tail {
                known[x] ^= gf_mul(local_weight, chunk[logical + x]);
            }
        }
        for x in 0..tail {
            out[logical + x] = gf_mul(inverse, known[x]);
        }
    }
    out
}

/// Rebuild two missing data chunks of an EVENODD group from both `P`
/// and `Q`: peel the row and diagonal equations along the diagonal
/// chain, then solve the two GF(256) tail symbols at each byte position.
#[allow(clippy::too_many_arguments)]
fn rebuild_two(
    buffer: &[u8],
    scheme: u8,
    data_count: usize,
    chunk_len: usize,
    group: usize,
    present: u64,
    first: usize,
    second: usize,
    p: &[u8],
    q: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let group_data = group_data_count(scheme, data_count, group);
    let prime = prime_for_columns(group_data);
    let rows = prime - 1;
    let block = chunk_len / rows;
    let logical = block * rows;
    let tail = chunk_len - logical;
    let mut first_chunk = vec![0u8; chunk_len];
    let mut second_chunk = vec![0u8; chunk_len];

    if block > 0 {
        // The adjuster is the XOR of every stored row of P and Q:
        // the row parities cover every block once, and the diagonal
        // parities cover every block off the missing diagonal once,
        // leaving the missing diagonal's blocks.
        let mut adjuster = vec![0u8; block];
        for row in 0..rows {
            let start = row * block;
            for x in 0..block {
                adjuster[x] ^= p[start + x] ^ q[start + x];
            }
        }

        // Row syndromes: X[row] XOR Y[row].
        let mut row_rhs = p[..logical].to_vec();
        for local in 0..group_data {
            if local == first || local == second {
                continue;
            }
            let index = group_chunk_index(scheme, group, local);
            if present & (1u64 << index) == 0 {
                continue;
            }
            let chunk = padded_chunk(buffer, chunk_len, index);
            for row in 0..rows {
                let start = row * block;
                xor_into(
                    &mut row_rhs[start..start + block],
                    &chunk[start..start + block],
                );
            }
        }

        // Diagonal syndromes `T[d]`: the missing columns' contribution
        // to every diagonal, including the missing diagonal `p - 1`.
        let mut diagonals = vec![0u8; prime * block];
        for diagonal in 0..rows {
            let start = diagonal * block;
            for x in 0..block {
                diagonals[start + x] = q[start + x] ^ adjuster[x];
            }
        }
        diagonals[rows * block..prime * block].copy_from_slice(&adjuster);
        for local in 0..group_data {
            if local == first || local == second {
                continue;
            }
            let index = group_chunk_index(scheme, group, local);
            if present & (1u64 << index) == 0 {
                continue;
            }
            let chunk = padded_chunk(buffer, chunk_len, index);
            for row in 0..rows {
                let diagonal = (row + local) % prime;
                let source = row * block;
                let target = diagonal * block;
                xor_into(
                    &mut diagonals[target..target + block],
                    &chunk[source..source + block],
                );
            }
        }

        // Walk the diagonal cycle. Start from the diagonal whose X
        // row is the imaginary row `p - 1`, which solves one Y row
        // directly; then each row parity solves the matching X row
        // and each diagonal solves the next Y row.
        let start_diagonal = (prime - 1 + first) % prime;
        let start_block = start_diagonal * block;
        let mut y_current = diagonals[start_block..start_block + block].to_vec();
        let mut row = (start_diagonal + prime - second) % prime;
        second_chunk[row * block..(row + 1) * block].copy_from_slice(&y_current);
        let mut x_current = vec![0u8; block];
        for _ in 0..rows {
            let row_start = row * block;
            for x in 0..block {
                x_current[x] = y_current[x] ^ row_rhs[row_start + x];
            }
            first_chunk[row_start..row_start + block].copy_from_slice(&x_current);
            let diagonal = (row + first) % prime;
            let diagonal_start = diagonal * block;
            for x in 0..block {
                diagonals[diagonal_start + x] ^= x_current[x];
            }
            let next = (diagonal + prime - second) % prime;
            if next == prime - 1 {
                break;
            }
            y_current.copy_from_slice(&diagonals[diagonal_start..diagonal_start + block]);
            second_chunk[next * block..(next + 1) * block].copy_from_slice(&y_current);
            row = next;
        }
    }

    if tail > 0 {
        let first_weight =
            u8::try_from(first + 1).expect("a group column weight fits a nonzero byte");
        let second_weight =
            u8::try_from(second + 1).expect("a group column weight fits a nonzero byte");
        let mut sum = p[logical..chunk_len].to_vec();
        let mut weighted = q[logical..chunk_len].to_vec();
        for local in 0..group_data {
            if local == first || local == second {
                continue;
            }
            let index = group_chunk_index(scheme, group, local);
            if present & (1u64 << index) == 0 {
                continue;
            }
            let chunk = padded_chunk(buffer, chunk_len, index);
            let weight =
                u8::try_from(local + 1).expect("a group column weight fits a nonzero byte");
            for x in 0..tail {
                let byte = chunk[logical + x];
                sum[x] ^= byte;
                weighted[x] ^= gf_mul(weight, byte);
            }
        }
        let inverse = gf_inv(first_weight ^ second_weight);
        for x in 0..tail {
            let first_tail = gf_mul(inverse, weighted[x] ^ gf_mul(second_weight, sum[x]));
            first_chunk[logical + x] = first_tail;
            second_chunk[logical + x] = sum[x] ^ first_tail;
        }
    }
    (first_chunk, second_chunk)
}

/// Walk one run of a burst at the front of `bytes` — the segments a
/// receive offload merged, or one segment the loss left alone —
/// verify every header's tag, and hand each chunk to `absorb` with
/// its chunk index. Returns the facts the verified headers agree on
/// and how many bytes of `bytes` the run spans, or `None` when the
/// first header fails its tag or its fields.
///
/// A receive offload merges packets by flow and size alone, so one
/// datagram can carry the end of one burst and the beginning of the
/// next, and segments of one burst in arrival order rather than wire
/// order. A verified header of another burst ends the run before it:
/// the caller walks the rest of the datagram from there. Each verified
/// header names its own wire length — the last data chunk may be
/// shorter by its tail, every other segment fills the stride — so the
/// walk takes segments in whatever order they arrived. A header that
/// fails its tag or fields costs the wire position it sits at alone:
/// the walk advances by the expected wire length and continues, so the
/// chunks around a corrupted segment still reassemble and the parities
/// cover the hole — unless `other`, the segment key of the other
/// session of a rekey, verifies the header, which names a segment of
/// that session: the run ends before it, and the caller walks what
/// follows under that key, so a merged datagram that spans the switch
/// holds runs of both sessions. A short trailing segment holds the
/// tail — the last data chunk — and nothing else; the walk accepts it
/// as such and no further.
pub fn absorb_run(
    bytes: &[u8],
    key: &crate::crypto::SegmentKey,
    other: Option<&crate::crypto::SegmentKey>,
    mut absorb: impl FnMut(&BurstFacts, u8, &[u8]),
) -> Option<(BurstFacts, usize)> {
    let (scheme, stride, index, count, sealed_len, id) = take_header(bytes, key)?;
    let parities = parity_segments(scheme)?;
    let facts = BurstFacts {
        stride,
        scheme,
        data_count: count,
        sealed_len,
        id,
    };
    let layout = facts.layout()?;
    let data_count = usize::from(count);
    let total_segments = data_count + parities;
    if usize::from(index) >= total_segments {
        return None;
    }
    let stride_len = usize::from(stride);
    let tail_len = layout.tail_len(usize::from(sealed_len));
    let wire_len = |index: u8| {
        if usize::from(index) + 1 == data_count {
            HEADER_LEN + tail_len
        } else {
            stride_len
        }
    };

    let mut offset = 0;
    let mut expected = index;
    loop {
        let remaining = bytes.len() - offset;
        if remaining < HEADER_LEN {
            return Some((facts, bytes.len()));
        }
        let (skip_len, next) = match take_header_at(bytes, offset, key) {
            Some((scheme_i, stride_i, index_i, count_i, sealed_i, id_i)) => {
                let header = BurstFacts {
                    stride: stride_i,
                    scheme: scheme_i,
                    data_count: count_i,
                    sealed_len: sealed_i,
                    id: id_i,
                };
                if header != facts {
                    // A verified header of another burst begins here.
                    // The current burst ended before it or lost its
                    // remaining segments; the caller walks it next.
                    return Some((facts, offset));
                }
                if usize::from(index_i) < total_segments {
                    let wire_len = wire_len(index_i);
                    if remaining < wire_len {
                        // The datagram ends inside this segment.
                        return Some((facts, bytes.len()));
                    }
                    absorb(
                        &facts,
                        index_i,
                        &bytes[offset + HEADER_LEN..offset + wire_len],
                    );
                    (wire_len, facts.successor(index_i).unwrap_or(index_i))
                } else {
                    // A header whose index names no segment of the
                    // burst fails like a corrupted one.
                    (
                        wire_len(expected),
                        facts.successor(expected).unwrap_or(expected),
                    )
                }
            }
            // A header that fails its tag or fields costs the segment
            // at this wire position alone — unless the other key the
            // caller names verifies one, which names a segment of the
            // other session of a rekey: the run ends here, and the
            // caller walks what follows under that key. The walk
            // advances past a header both keys reject.
            None if other.is_some_and(|other| take_header_at(bytes, offset, other).is_some()) => {
                return Some((facts, offset));
            }
            None => (
                wire_len(expected),
                facts.successor(expected).unwrap_or(expected),
            ),
        };
        if remaining < skip_len {
            // The datagram ends inside the segment at this position.
            return Some((facts, bytes.len()));
        }
        offset += skip_len;
        expected = next;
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
#[allow(clippy::too_many_arguments)]
fn put_header(
    out: &mut [u8],
    key: &crate::crypto::SegmentKey,
    scheme: u8,
    stride: u16,
    index: u8,
    count: u8,
    sealed_len: usize,
    id: u32,
) {
    let sealed_len = u16::try_from(sealed_len).expect("the sealed length fits the field");
    let mut fields = [0u8; FIELDS_LEN];
    fields[0] = MAGIC;
    fields[1] = scheme;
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

    /// A deterministic sealed packet of `len` bytes.
    fn pattern(len: usize) -> Vec<u8> {
        let mut sealed = Vec::with_capacity(len);
        let mut state = 0x1234_5678u32;
        for _ in 0..len {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            sealed.push(u8::try_from(state >> 24).expect("the byte fits"));
        }
        sealed
    }

    /// The 60 KB sealed packet the giant path exists for.
    fn sealed() -> Vec<u8> {
        pattern(60_000)
    }

    const STRIDE: u16 = 1472;

    /// The segments of a burst, split at the stride.
    fn segments(burst: &[u8], stride: u16) -> Vec<&[u8]> {
        burst.chunks(usize::from(stride)).collect()
    }

    /// The layout facts of one burst.
    fn facts_of(layout: Layout, sealed_len: usize, id: u32) -> BurstFacts {
        BurstFacts {
            stride: layout.stride,
            scheme: layout.scheme,
            data_count: u8::try_from(layout.data_count).expect("the count fits a byte"),
            sealed_len: u16::try_from(sealed_len).expect("the length fits the field"),
            id,
        }
    }

    /// Reassemble a burst the way the engine's assembly does, with the
    /// data chunks in `missing` and the parity slots in
    /// `lost_parities` absent. Returns the rebuilt sealed packet when
    /// every group recovers.
    fn rebuilt_with(
        sealed: &[u8],
        stride: u16,
        profile: ParityProfile,
        missing: &[usize],
        lost_parities: &[usize],
    ) -> Option<Vec<u8>> {
        let layout = layout(sealed.len(), stride, profile)?;
        let chunk_len = layout.chunk_len();
        let parities = layout.parity_count();
        let burst = build(&key(), sealed, stride, 7, profile)?;
        let segs = segments(&burst, stride);
        let mut buffer = vec![0u8; layout.data_count * chunk_len];
        let mut present = 0u64;
        for index in 0..layout.data_count {
            if missing.contains(&index) {
                continue;
            }
            let offset = index * chunk_len;
            let end = (offset + chunk_len).min(sealed.len());
            buffer[offset..offset + end - offset].copy_from_slice(&sealed[offset..end]);
            present |= 1u64 << index;
        }
        let mut parity: Vec<Option<Vec<u8>>> = (0..parities)
            .map(|slot| {
                if lost_parities.contains(&slot) {
                    None
                } else {
                    Some(segs[slot][HEADER_LEN..HEADER_LEN + chunk_len].to_vec())
                }
            })
            .collect();
        for group in 0..group_count(layout.scheme) {
            let p = parity_slot(layout.scheme, group, 0).and_then(|slot| parity[slot].take());
            let q = parity_slot(layout.scheme, group, 1).and_then(|slot| parity[slot].take());
            if !recover_group(
                layout.scheme,
                layout.data_count,
                chunk_len,
                group,
                &mut buffer,
                &mut present,
                p.as_deref(),
                q.as_deref(),
            ) {
                return None;
            }
        }
        let mask = (1u64 << layout.data_count) - 1;
        if present != mask {
            return None;
        }
        Some(buffer[..sealed.len()].to_vec())
    }

    fn rebuilt(
        sealed: &[u8],
        stride: u16,
        missing: &[usize],
        lost_parities: &[usize],
    ) -> Option<Vec<u8>> {
        rebuilt_with(
            sealed,
            stride,
            ParityProfile::Adaptive,
            missing,
            lost_parities,
        )
    }

    #[test]
    fn the_layout_splits_the_packet_into_budget_sized_segments() {
        let sealed = sealed();
        let layout = layout(sealed.len(), STRIDE, ParityProfile::Adaptive).expect("the layout");
        let chunk_len = usize::from(STRIDE) - HEADER_LEN;
        assert_eq!(layout.data_count, sealed.len().div_ceil(chunk_len));
        assert_eq!(layout.scheme, SCHEME_EVENODD);
        assert_eq!(layout.parity_count(), 2);
        // All but the last segment fill the stride; the tail carries
        // the remainder and closes the burst.
        let tail = layout.tail_len(sealed.len());
        assert!(tail <= chunk_len);
        assert_eq!(
            layout.burst_len,
            (layout.data_count + layout.parity_count() - 1) * usize::from(STRIDE)
                + HEADER_LEN
                + tail
        );
        assert!(layout.burst_len > sealed.len());
    }

    #[test]
    fn the_scheme_adapts_to_the_chunk_count() {
        // A short burst up to fourteen data chunks takes one XOR
        // parity; the next chunk takes two EVENODD parities; the
        // forty-third takes the four-parity striped form; the
        // sixty-first is refused.
        let stride = 100u16;
        let chunk_len = usize::from(stride) - HEADER_LEN;
        let xor_max = chunk_len * XOR_MAX_DATA_CHUNKS;
        let xor_layout = layout(xor_max, stride, ParityProfile::Adaptive).expect("the XOR layout");
        assert_eq!(xor_layout.data_count, XOR_MAX_DATA_CHUNKS);
        assert_eq!(xor_layout.scheme, SCHEME_XOR);
        assert_eq!(xor_layout.parity_count(), 1);

        let evenodd_layout =
            layout(xor_max + 1, stride, ParityProfile::Adaptive).expect("the EVENODD layout");
        assert_eq!(evenodd_layout.data_count, XOR_MAX_DATA_CHUNKS + 1);
        assert_eq!(evenodd_layout.scheme, SCHEME_EVENODD);
        assert_eq!(evenodd_layout.parity_count(), 2);

        let evenodd_max = chunk_len * EVENODD_MAX_DATA_CHUNKS;
        let striped_layout =
            layout(evenodd_max + 1, stride, ParityProfile::Adaptive).expect("the striped layout");
        assert_eq!(striped_layout.data_count, EVENODD_MAX_DATA_CHUNKS + 1);
        assert_eq!(striped_layout.scheme, SCHEME_STRIPED_EVENODD);
        assert_eq!(striped_layout.parity_count(), 4);

        let max = chunk_len * MAX_DATA_CHUNKS;
        assert!(layout(max, stride, ParityProfile::Adaptive).is_some());
        assert!(layout(max + 1, stride, ParityProfile::Adaptive).is_none());
    }

    #[test]
    fn the_profiles_pick_their_own_schemes() {
        // The profile owns the mapping: none carries the data chunks
        // alone up to the kernel's segment limit, resilient takes the
        // striped form at every count it covers, and both refuse what
        // lies past their reach.
        let stride = 100u16;
        let chunk_len = usize::from(stride) - HEADER_LEN;
        let small = chunk_len * 4;
        let small_none = layout(small, stride, ParityProfile::None).expect("the none layout");
        assert_eq!(small_none.scheme, SCHEME_NONE);
        assert_eq!(small_none.parity_count(), 0);
        assert_eq!(small_none.burst_len, small + 4 * HEADER_LEN);

        let small_resilient =
            layout(small, stride, ParityProfile::Resilient).expect("the resilient layout");
        assert_eq!(small_resilient.scheme, SCHEME_STRIPED_EVENODD);
        assert_eq!(small_resilient.parity_count(), 4);

        // The none profile reaches the sixty-fourth data chunk alone;
        // the resilient and adaptive ones refuse the sixty-first.
        let none_max = chunk_len * MAX_SEGMENTS;
        let none_max_layout =
            layout(none_max, stride, ParityProfile::None).expect("the longest none burst");
        assert_eq!(none_max_layout.data_count, MAX_SEGMENTS);
        assert_eq!(
            none_max_layout.burst_len,
            none_max + MAX_SEGMENTS * HEADER_LEN
        );
        assert!(layout(none_max + 1, stride, ParityProfile::None).is_none());
        let past_adaptive = chunk_len * (MAX_DATA_CHUNKS + 1);
        assert!(layout(past_adaptive, stride, ParityProfile::Adaptive).is_none());
        assert!(layout(past_adaptive, stride, ParityProfile::Resilient).is_none());
    }

    #[test]
    fn the_none_profile_round_trips_and_recovers_nothing() {
        // A path without parity spends the wire the plain packet pays:
        // the burst carries the data segments alone, the walk reads
        // every one, and no parity rebuilds a lost chunk — the sealed
        // packet opens only when every segment arrives.
        let key = key();
        let sealed = sealed();
        let layout = layout(sealed.len(), STRIDE, ParityProfile::None).expect("the layout");
        assert_eq!(layout.scheme, SCHEME_NONE);
        assert_eq!(layout.parity_count(), 0);
        assert_eq!(
            layout.burst_len,
            sealed.len() + layout.data_count * HEADER_LEN
        );
        let burst = build(&key, &sealed, STRIDE, 0x0dd0_bee5, ParityProfile::None)
            .expect("the burst builds");
        let mut indices = Vec::new();
        let (facts, consumed) = absorb_run(&burst, &key, None, |_, index, _| indices.push(index))
            .expect("the run parses");
        assert_eq!(facts, facts_of(layout, sealed.len(), 0x0dd0_bee5));
        assert_eq!(consumed, burst.len());
        assert_eq!(indices.len(), layout.data_count);

        // One lost chunk costs the whole frame: no parity exists to
        // rebuild it from.
        let mut present = 0u64;
        let mut buffer = vec![0u8; layout.data_count * layout.chunk_len()];
        let chunk_len = layout.chunk_len();
        for index in 0..layout.data_count {
            if index == 3 {
                continue;
            }
            let offset = index * chunk_len;
            let end = (offset + chunk_len).min(sealed.len());
            buffer[offset..end].copy_from_slice(&sealed[offset..end]);
            present |= 1u64 << index;
        }
        assert!(!recover(&facts, &mut buffer, &mut present, &[]));
    }

    #[test]
    fn the_resilient_profile_covers_small_bursts_with_four_parities() {
        // Twenty data chunks take the striped form under the resilient
        // profile — a mapping the adaptive one reserves for counts
        // past forty-two — and a contiguous block of four lost
        // segments still recovers through the two interleaved groups.
        let stride = 1000u16;
        let chunk_len = usize::from(stride) - HEADER_LEN;
        let sealed = pattern(20 * chunk_len);
        let layout = layout(sealed.len(), stride, ParityProfile::Resilient).expect("the layout");
        assert_eq!(layout.data_count, 20);
        assert_eq!(layout.scheme, SCHEME_STRIPED_EVENODD);
        for start in 0..=20 {
            let missing_data: Vec<usize> = (start..start + 4)
                .filter(|&position| position >= 4)
                .map(|position| position - 4)
                .collect();
            let lost_parities: Vec<usize> = (start..start + 4)
                .filter(|&position| position < 4)
                .collect();
            assert_eq!(
                rebuilt_with(
                    &sealed,
                    stride,
                    ParityProfile::Resilient,
                    &missing_data,
                    &lost_parities
                )
                .as_deref(),
                Some(sealed.as_slice()),
                "contiguous loss at wire position {start}"
            );
        }
    }

    #[test]
    fn the_facts_take_the_union_of_the_profiles() {
        // The receiver accepts the scheme any profile may pick for the
        // count: none everywhere it fits, the striped form at every
        // count up to sixty, and the adaptive mapping in between. A
        // scheme no profile picks for the count parses nothing.
        let key = key();
        let stride = 1000u16;
        let chunk_len = usize::from(stride) - HEADER_LEN;
        let sealed = pattern(20 * chunk_len);
        for (profile, scheme) in [
            (ParityProfile::Adaptive, SCHEME_EVENODD),
            (ParityProfile::None, SCHEME_NONE),
            (ParityProfile::Resilient, SCHEME_STRIPED_EVENODD),
        ] {
            let burst = build(&key, &sealed, stride, 7, profile).expect("the burst builds");
            let (facts, consumed) =
                absorb_run(&burst, &key, None, |_, _, _| {}).expect("the run parses");
            assert_eq!(facts.scheme, scheme, "profile {profile:?}");
            assert_eq!(consumed, burst.len());
        }

        // A burst of the none form lawfully carries the sixty-four
        // data chunks the segment limit admits.
        let longest = pattern(MAX_SEGMENTS * chunk_len);
        let longest_burst =
            build(&key, &longest, stride, 7, ParityProfile::None).expect("the longest burst");
        assert_eq!(
            absorb_run(&longest_burst, &key, None, |_, _, _| {})
                .expect("the run parses")
                .0
                .data_count,
            u8::try_from(MAX_SEGMENTS).expect("the count fits a byte")
        );

        // The striped form beyond sixty and the XOR parity beyond
        // fourteen name no burst any sender built.
        for (scheme, len, note) in [
            (
                SCHEME_STRIPED_EVENODD,
                61 * chunk_len,
                "striped past its reach",
            ),
            (
                SCHEME_XOR,
                20 * chunk_len,
                "the XOR form past fourteen chunks",
            ),
            (SCHEME_NONE, 65 * chunk_len, "none past the segment limit"),
        ] {
            let mut burst =
                build(&key, &sealed, stride, 7, ParityProfile::None).expect("the burst builds");
            let count = u8::try_from(len.div_ceil(chunk_len)).expect("the count fits a byte");
            burst[1] = scheme;
            burst[5] = count;
            let mut fields = [0u8; FIELDS_LEN];
            fields.copy_from_slice(&burst[..FIELDS_LEN]);
            let tag = key.header_tag(&fields);
            burst[FIELDS_LEN..HEADER_LEN].copy_from_slice(&tag);
            assert!(
                absorb_run(&burst, &key, None, |_, _, _| {}).is_none(),
                "{note} parses nothing"
            );
        }
    }

    #[test]
    fn the_profiles_move_the_sealed_budget() {
        // The wire the parity spends bounds the sealed packet: no
        // parity serves the most, four parities the least, and the
        // adaptive mapping sits between them.
        let budget = usize::from(crate::MAX_IP_DATAGRAM - crate::GIANT_PATH_HEADROOM) - 28;
        let none = sealed_budget(STRIDE, budget, ParityProfile::None);
        let adaptive = sealed_budget(STRIDE, budget, ParityProfile::Adaptive);
        let resilient = sealed_budget(STRIDE, budget, ParityProfile::Resilient);
        assert!(none > adaptive);
        assert!(adaptive > resilient);
        let fits = layout(none, STRIDE, ParityProfile::None).expect("the largest none burst");
        assert!(fits.burst_len <= budget);
        let beyond = layout(none + 1, STRIDE, ParityProfile::None).expect("the next burst");
        assert!(beyond.burst_len > budget);
    }

    #[test]
    fn the_longest_striped_burst_uses_all_sixty_four_segments() {
        // A one-byte chunk admits sixty data chunks plus four parity
        // segments, the kernel's UDP-GSO limit exactly.
        let longest = layout(60, 21, ParityProfile::Adaptive).expect("sixty chunks fit");
        assert_eq!(longest.data_count, 60);
        assert_eq!(longest.scheme, SCHEME_STRIPED_EVENODD);
        assert_eq!(longest.parity_count(), 4);
        assert_eq!(longest.data_count + longest.parity_count(), MAX_SEGMENTS);
        assert!(layout(61, 21, ParityProfile::Adaptive).is_none());
        // The striped form also serves the largest sealed length that
        // fits the 16-bit header field when the stride is large.
        assert!(layout(u16::MAX as usize, 1472, ParityProfile::Adaptive).is_some());
        assert!(layout(u16::MAX as usize + 1, 1472, ParityProfile::Adaptive).is_none());
    }

    #[test]
    fn a_stride_without_room_for_a_header_builds_nothing() {
        let stride = u16::try_from(HEADER_LEN).expect("the header fits the field");
        assert!(layout(60_000, stride, ParityProfile::Adaptive).is_none());
        // A short packet at a stride that leaves a chunk byte still
        // builds: a count in the XOR range uses the single parity, and
        // a longer one puts its whole tiny chunk under the tail code.
        let room = stride + 1;
        assert_eq!(
            layout(MIN_SEALED_LEN, stride + 2, ParityProfile::Adaptive).map(|layout| layout.scheme),
            Some(SCHEME_XOR)
        );
        assert_eq!(
            layout(40, room, ParityProfile::Adaptive).map(|layout| layout.scheme),
            Some(SCHEME_EVENODD)
        );
        assert_eq!(
            rebuilt(&pattern(40), room, &[3, 17], &[]),
            Some(pattern(40))
        );
        // A packet too short to be a sealed data packet builds
        // nothing.
        assert!(layout(MIN_SEALED_LEN - 1, STRIDE, ParityProfile::Adaptive).is_none());
    }

    #[test]
    fn more_segments_than_the_kernel_limit_builds_nothing() {
        // One chunk byte means one segment per data chunk; sixty-one
        // data chunks plus four parities cross the 64-segment limit.
        assert!(layout(61, 21, ParityProfile::Adaptive).is_none());
        assert!(layout(64, 21, ParityProfile::Adaptive).is_none());
        // The longest single EVENODD column builds at a normal
        // stride.
        assert!(layout(42 * 1452, STRIDE, ParityProfile::Adaptive).is_some());
    }

    #[test]
    fn the_burst_round_trips_through_whole_runs() {
        let key = key();
        let sealed = sealed();
        let layout = layout(sealed.len(), STRIDE, ParityProfile::Adaptive).expect("the layout");
        let burst =
            build(&key, &sealed, STRIDE, 0x0dd0_bee5, ParityProfile::Adaptive).expect("the burst");
        assert_eq!(burst.len(), layout.burst_len);

        // The whole burst as one datagram — the merge the receive
        // offload builds — hands over every chunk in wire order.
        let mut absorbed: Vec<(u8, Vec<u8>)> = Vec::new();
        let (facts, consumed) = absorb_run(&burst, &key, None, |_, index, chunk| {
            absorbed.push((index, chunk.to_vec()));
        })
        .expect("the run parses");
        assert_eq!(facts, facts_of(layout, sealed.len(), 0x0dd0_bee5));
        assert_eq!(consumed, burst.len());
        // The parity segments come first, then the data chunks.
        assert_eq!(absorbed.len(), layout.data_count + layout.parity_count());
        let count = u8::try_from(layout.data_count).expect("the count fits a byte");
        for (position, (index, chunk)) in absorbed.iter().enumerate() {
            if position < layout.parity_count() {
                assert_eq!(*index, count + u8::try_from(position).unwrap());
            } else {
                let i = position - layout.parity_count();
                assert_eq!(*index as usize, i);
                let start = i * layout.chunk_len();
                let end = (start + layout.chunk_len()).min(sealed.len());
                assert_eq!(chunk.as_slice(), &sealed[start..end]);
            }
        }
    }

    #[test]
    fn the_striped_burst_round_trips_and_alternates_groups() {
        // Forty-six data chunks at a smaller stride cross into the
        // striped scheme while fitting the header's length field.
        let stride = 1000u16;
        let chunk_len = usize::from(stride) - HEADER_LEN;
        let sealed = pattern(46 * chunk_len);
        let layout = layout(sealed.len(), stride, ParityProfile::Adaptive).expect("the layout");
        assert_eq!(layout.data_count, 46);
        assert_eq!(layout.scheme, SCHEME_STRIPED_EVENODD);
        let burst = build(&key(), &sealed, stride, 9, ParityProfile::Adaptive).expect("the burst");
        let mut indices = Vec::new();
        let (facts, consumed) = absorb_run(&burst, &key(), None, |_, index, _| indices.push(index))
            .expect("the run parses");
        assert_eq!(facts, facts_of(layout, sealed.len(), 9));
        assert_eq!(consumed, burst.len());
        let count = u8::try_from(layout.data_count).expect("the count fits a byte");
        assert_eq!(&indices[..4], &[count, count + 1, count + 2, count + 3]);
        for (position, index) in indices.iter().enumerate().skip(4) {
            assert_eq!(usize::from(*index), position - 4);
        }
        // A contiguous block of four lost segments leaves at most two
        // missing in either group, and the burst rebuilds.
        let segments = segments(&burst, stride);
        for start in 0..=segments.len() - 4 {
            let missing_data: Vec<usize> = (start..start + 4)
                .filter(|&position| position >= 4)
                .map(|position| position - 4)
                .collect();
            let lost_parities: Vec<usize> = (start..start + 4)
                .filter(|position| *position < 4)
                .collect();
            assert_eq!(
                rebuilt_with(
                    &sealed,
                    stride,
                    ParityProfile::Adaptive,
                    &missing_data,
                    &lost_parities
                )
                .as_deref(),
                Some(sealed.as_slice()),
                "contiguous loss at wire position {start}"
            );
        }
    }

    #[test]
    fn the_tail_tables_agree_with_the_field_multiply() {
        // One lookup per weighted tail byte replaces the logarithm
        // pair; the tables must hold exactly what `gf_mul` computes.
        for weight in 1..=u8::try_from(MAX_TAIL_WEIGHT).expect("the weight fits a byte") {
            for byte in 0..=u8::MAX {
                assert_eq!(
                    TAIL_TABLES[usize::from(weight) - 1][usize::from(byte)],
                    gf_mul(weight, byte),
                    "weight {weight} times byte {byte}"
                );
            }
        }
    }

    #[test]
    fn the_parity_segments_match_their_formulas() {
        // The single-pass encode and the parity formulas of
        // `docs/PROTOCOL.md` must agree byte for byte: a slow
        // block-by-block walk computes `P`, the adjuster, `Q`, and the
        // GF(256) tail on its own, over one striped burst with a full
        // tail and one single-group burst whose last chunk is clamped.
        let stride = 1000u16;
        let chunk_len = usize::from(stride) - HEADER_LEN;
        for len in [46 * chunk_len, 30 * chunk_len + 7] {
            let sealed = pattern(len);
            let layout = layout(len, stride, ParityProfile::Adaptive).expect("the layout");
            let burst =
                build(&key(), &sealed, stride, 5, ParityProfile::Adaptive).expect("the burst");
            let stride_len = usize::from(stride);
            for group in 0..group_count(layout.scheme) {
                let group_data = group_data_count(layout.scheme, layout.data_count, group);
                let prime = prime_for_columns(group_data);
                let rows = prime - 1;
                let block = chunk_len / rows;
                let logical = block * rows;
                let tail = chunk_len - logical;

                // The padded data columns of the group, in local order.
                let columns: Vec<Vec<u8>> = (0..group_data)
                    .map(|local| {
                        let index = group_chunk_index(layout.scheme, group, local);
                        let start = index * chunk_len;
                        let mut column = vec![0u8; chunk_len];
                        let end = (start + chunk_len).min(sealed.len());
                        column[..end - start].copy_from_slice(&sealed[start..end]);
                        column
                    })
                    .collect();

                // `P`: the XOR of every padded data chunk.
                let mut ref_p = vec![0u8; chunk_len];
                for column in &columns {
                    for (target, &byte) in ref_p.iter_mut().zip(column) {
                        *target ^= byte;
                    }
                }

                // The adjuster: the blocks on the missing diagonal of
                // the columns past zero.
                let mut adjuster = vec![0u8; block];
                for (local, column) in columns.iter().enumerate().skip(1) {
                    let missing_row = prime - 1 - local;
                    for (target, &byte) in adjuster
                        .iter_mut()
                        .zip(&column[missing_row * block..(missing_row + 1) * block])
                    {
                        *target ^= byte;
                    }
                }

                // `Q`: the adjuster broadcast into every stored
                // diagonal, with the matching block of every column.
                let mut ref_q = vec![0u8; chunk_len];
                for diagonal in 0..rows {
                    let mut row = adjuster.clone();
                    for (local, column) in columns.iter().enumerate() {
                        let source_row = (diagonal + prime - local) % prime;
                        if source_row < rows {
                            for (target, &byte) in row
                                .iter_mut()
                                .zip(&column[source_row * block..(source_row + 1) * block])
                            {
                                *target ^= byte;
                            }
                        }
                    }
                    ref_q[diagonal * block..(diagonal + 1) * block].copy_from_slice(&row);
                }

                // The tail: `P` holds the plain XOR, `Q` the weighted
                // sum under `gf_mul`, which the tables under test do
                // not serve here.
                for x in 0..tail {
                    let mut p_byte = 0u8;
                    let mut q_byte = 0u8;
                    for (local, column) in columns.iter().enumerate() {
                        let byte = column[logical + x];
                        p_byte ^= byte;
                        let weight = u8::try_from(local + 1).expect("a column weight fits a byte");
                        q_byte ^= gf_mul(weight, byte);
                    }
                    ref_p[logical + x] = p_byte;
                    ref_q[logical + x] = q_byte;
                }

                let p_slot =
                    parity_slot(layout.scheme, group, 0).expect("the group has a P parity");
                let q_slot =
                    parity_slot(layout.scheme, group, 1).expect("the group has a Q parity");
                let p = &burst[p_slot * stride_len + HEADER_LEN..][..chunk_len];
                let q = &burst[q_slot * stride_len + HEADER_LEN..][..chunk_len];
                assert_eq!(
                    p,
                    ref_p.as_slice(),
                    "the row parity of group {group} at {len} bytes"
                );
                assert_eq!(
                    q,
                    ref_q.as_slice(),
                    "the diagonal parity of group {group} at {len} bytes"
                );
            }
        }
    }

    #[test]
    fn evenodd_rebuilds_any_single_or_double_lost_chunk() {
        // The whole 42-chunk array, all leading rows and the GF tail,
        // over every single data chunk with every parity combination
        // and every pair of data chunks.
        let sealed = sealed();
        let layout = layout(sealed.len(), STRIDE, ParityProfile::Adaptive).expect("the layout");
        assert_eq!(layout.data_count, 42);
        assert_eq!(layout.scheme, SCHEME_EVENODD);
        for first in 0..layout.data_count {
            assert_eq!(
                rebuilt(&sealed, STRIDE, &[first], &[]).as_deref(),
                Some(sealed.as_slice())
            );
            // Without P, Q alone still rebuilds one missing chunk;
            // without Q, P does.
            assert_eq!(
                rebuilt(&sealed, STRIDE, &[first], &[0]).as_deref(),
                Some(sealed.as_slice()),
                "Q-only recovery of chunk {first}"
            );
            assert_eq!(
                rebuilt(&sealed, STRIDE, &[first], &[1]).as_deref(),
                Some(sealed.as_slice()),
                "P-only recovery of chunk {first}"
            );
            for second in (first + 1)..layout.data_count {
                assert_eq!(
                    rebuilt(&sealed, STRIDE, &[first, second], &[]).as_deref(),
                    Some(sealed.as_slice()),
                    "lost data chunks {first} and {second}"
                );
                assert!(rebuilt(&sealed, STRIDE, &[first, second], &[0]).is_none());
                assert!(rebuilt(&sealed, STRIDE, &[first, second], &[1]).is_none());
            }
        }
        // Losing both parities alone costs nothing; a whole chunk of
        // three missing data chunks is beyond two parities.
        assert_eq!(
            rebuilt(&sealed, STRIDE, &[], &[0, 1]).as_deref(),
            Some(sealed.as_slice())
        );
        assert!(rebuilt(&sealed, STRIDE, &[0, 1, 2], &[]).is_none());
    }

    #[test]
    fn evenodd_tail_only_chunks_rebuild_through_gf() {
        // A stride whose chunk is shorter than the EVENODD row count
        // puts every byte under the GF tail code; the array's bulk
        // path has zero rows.
        let stride = 40u16;
        let chunk_len = usize::from(stride) - HEADER_LEN;
        assert!(chunk_len < 30);
        let sealed = pattern(chunk_len * 20 + 5);
        let layout = layout(sealed.len(), stride, ParityProfile::Adaptive).expect("the layout");
        assert_eq!(layout.scheme, SCHEME_EVENODD);
        for first in 0..layout.data_count {
            assert_eq!(
                rebuilt(&sealed, stride, &[first], &[0]).as_deref(),
                Some(sealed.as_slice())
            );
            for second in (first + 1)..layout.data_count {
                assert_eq!(
                    rebuilt(&sealed, stride, &[first, second], &[]).as_deref(),
                    Some(sealed.as_slice())
                );
            }
        }
    }

    #[test]
    fn short_tail_chunks_encode_and_recover_through_the_row_array() {
        // The tail chunk of a burst may end before the row its column
        // places on the missing diagonal — the missing-diagonal block
        // then starts past the chunk's end, in the implicit zero
        // padding. Every such length once panicked the encode; the
        // sweep covers the whole region the panic lived in: every
        // EVENODD data count at the packet stride, tails short enough
        // to land one row inside the array or before it. The parity of
        // each length rebuilds the lost tail through P and an interior
        // chunk through Q alone, which reads the adjuster the short
        // tail contributed to.
        let long = pattern(60 * usize::from(STRIDE));
        let chunk_len = usize::from(STRIDE) - HEADER_LEN;
        let tail_span = 320;
        for data_count in 15..=EVENODD_MAX_DATA_CHUNKS {
            for tail in 1..=tail_span {
                let sealed = &long[..(data_count - 1) * chunk_len + tail];
                let layout =
                    layout(sealed.len(), STRIDE, ParityProfile::Adaptive).expect("the layout");
                assert_eq!(layout.data_count, data_count, "the count the length names");
                assert_eq!(layout.scheme, SCHEME_EVENODD);
                assert_eq!(
                    rebuilt_with(
                        sealed,
                        STRIDE,
                        ParityProfile::Adaptive,
                        &[data_count - 1],
                        &[]
                    )
                    .as_deref(),
                    Some(sealed),
                    "P rebuilds the short tail at count {data_count} tail {tail}"
                );
                assert_eq!(
                    rebuilt_with(sealed, STRIDE, ParityProfile::Adaptive, &[1], &[0]).as_deref(),
                    Some(sealed),
                    "Q alone rebuilds chunk one at count {data_count} tail {tail}"
                );
            }
        }
    }

    #[test]
    fn short_tail_chunks_encode_and_recover_in_a_striped_burst() {
        // The striped scheme lays the tail chunk in its group's row
        // array the same way, with the group's own prime. A stride the
        // sixty-chunk counts lawfully use sweeps every striped count,
        // tails again across the whole region the missing-diagonal
        // block could start past.
        let long = pattern(60 * 1000);
        let stride = 1000u16;
        let chunk_len = usize::from(stride) - HEADER_LEN;
        for data_count in (EVENODD_MAX_DATA_CHUNKS + 1)..=MAX_DATA_CHUNKS {
            for tail in 1..=520 {
                let sealed = &long[..(data_count - 1) * chunk_len + tail];
                let layout =
                    layout(sealed.len(), stride, ParityProfile::Adaptive).expect("the layout");
                assert_eq!(layout.data_count, data_count);
                assert_eq!(layout.scheme, SCHEME_STRIPED_EVENODD);
                assert_eq!(
                    rebuilt_with(
                        sealed,
                        stride,
                        ParityProfile::Adaptive,
                        &[data_count - 1],
                        &[]
                    )
                    .as_deref(),
                    Some(sealed),
                    "the group parity rebuilds the short tail at count {data_count} tail {tail}"
                );
                assert_eq!(
                    rebuilt_with(sealed, stride, ParityProfile::Adaptive, &[1], &[]).as_deref(),
                    Some(sealed),
                    "the group parity rebuilds chunk one at count {data_count} tail {tail}"
                );
            }
        }
    }

    #[test]
    fn striped_groups_rebuild_any_two_in_one_group_and_four_in_a_block() {
        // A 60-chunk burst at a stride where its chunks fit the header
        // length field: two groups of thirty data chunks each, with a
        // non-empty bulk and a short GF tail.
        let stride = 1000u16;
        let chunk_len = usize::from(stride) - HEADER_LEN;
        let sealed = pattern(59 * chunk_len + 500);
        let layout = layout(sealed.len(), stride, ParityProfile::Adaptive).expect("the layout");
        assert_eq!(layout.data_count, 60);
        assert_eq!(layout.scheme, SCHEME_STRIPED_EVENODD);
        // Every group rebuilds a single missing chunk through P, and
        // through Q alone; any two missing chunks in one group need
        // both of that group's parities.
        for first in 0..layout.data_count {
            assert_eq!(
                rebuilt(&sealed, stride, &[first], &[]).as_deref(),
                Some(sealed.as_slice())
            );
            let p_slot = first % 2;
            assert_eq!(
                rebuilt(&sealed, stride, &[first], &[p_slot]).as_deref(),
                Some(sealed.as_slice())
            );
            for second in ((first + 2)..layout.data_count).step_by(2) {
                assert_eq!(
                    rebuilt(&sealed, stride, &[first, second], &[]).as_deref(),
                    Some(sealed.as_slice()),
                    "lost chunks {first} and {second}"
                );
                assert!(rebuilt(&sealed, stride, &[first, second], &[p_slot]).is_none());
            }
        }
        // Loss of both data and parity across groups stays within the
        // group capacity: one missing chunk in each group needs one
        // surviving parity of each.
        assert_eq!(
            rebuilt(&sealed, stride, &[0, 1], &[1, 2]).as_deref(),
            Some(sealed.as_slice())
        );
    }

    #[test]
    fn the_xor_form_rebuilds_one_lost_chunk() {
        let sealed = pattern(1800);
        let layout = layout(sealed.len(), STRIDE, ParityProfile::Adaptive).expect("the layout");
        assert_eq!(layout.scheme, SCHEME_XOR);
        assert_eq!(layout.parity_count(), 1);
        let burst = build(&key(), &sealed, STRIDE, 7, ParityProfile::Adaptive).expect("the burst");
        let key = key();
        let mut absorbed = Vec::new();
        let (_, consumed) = absorb_run(&burst, &key, None, |_, index, chunk| {
            absorbed.push((index, chunk.to_vec()));
        })
        .expect("the run parses");
        assert_eq!(consumed, burst.len());
        assert_eq!(absorbed.len(), layout.data_count + 1);
        assert_eq!(
            absorbed[0].0,
            u8::try_from(layout.data_count).expect("the count fits a byte")
        );
        // The parity is the XOR of the padded data chunks.
        let chunk_len = layout.chunk_len();
        let mut parity = vec![0u8; chunk_len];
        for (index, chunk) in &absorbed[1..] {
            assert!(usize::from(*index) < layout.data_count);
            for (p, byte) in parity.iter_mut().zip(chunk) {
                *p ^= *byte;
            }
        }
        assert_eq!(absorbed[0].1, parity);
    }

    #[test]
    fn the_reliability_bound_holds_for_every_scheme_range() {
        // Probability of more than `parity` erasures among `segments`
        // at a one-percent per-segment loss rate.
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_possible_wrap,
            clippy::cast_precision_loss
        )]
        fn binomial_tail(segments: usize, parity: usize, p: f64) -> f64 {
            let mut fail = 0.0;
            let mut choose = 1.0;
            for losses in 0..=segments {
                let probability =
                    choose * p.powi(losses as i32) * (1.0 - p).powi((segments - losses) as i32);
                if losses > parity {
                    fail += probability;
                }
                choose *= (segments - losses) as f64 / (losses + 1) as f64;
            }
            fail
        }
        let p = 0.01;
        for data in 1..=XOR_MAX_DATA_CHUNKS {
            assert!(
                binomial_tail(data + 1, 1, p) <= p,
                "{data} data chunks with XOR parity"
            );
        }
        for data in (XOR_MAX_DATA_CHUNKS + 1)..=EVENODD_MAX_DATA_CHUNKS {
            assert!(
                binomial_tail(data + 2, 2, p) <= p,
                "{data} data chunks with EVENODD parity"
            );
        }
        for data in (EVENODD_MAX_DATA_CHUNKS + 1)..=MAX_DATA_CHUNKS {
            let group0 = data.div_ceil(2);
            let group1 = data / 2;
            let fail0 = binomial_tail(group0 + 2, 2, p);
            let fail1 = binomial_tail(group1 + 2, 2, p);
            let fail = 1.0 - (1.0 - fail0) * (1.0 - fail1);
            assert!(fail <= p, "{data} data chunks with striped EVENODD parity");
        }
        // The XOR and single-group boundaries are tight: one more data
        // chunk crosses the one-percent bound. The striped form stops
        // at the kernel's 64-segment cap before its group bound binds;
        // its per-group limit is thirty data chunks and two parities.
        assert!(binomial_tail(16, 1, p) > p);
        assert!(binomial_tail(45, 2, p) > p);
        let group_limit = binomial_tail(32, 2, p);
        assert!(1.0 - (1.0 - group_limit).powi(2) <= p);
        let beyond_group = 1.0 - (1.0 - binomial_tail(35, 2, p)).powi(2);
        assert!(beyond_group > p);
    }

    #[test]
    fn a_run_missing_its_head_still_parses() {
        // A loss before the first surviving segment leaves the run
        // starting mid-burst; the walk follows the wire order from
        // whichever header leads it.
        let key = key();
        let sealed = sealed();
        let layout = layout(sealed.len(), STRIDE, ParityProfile::Adaptive).expect("the layout");
        let burst = build(&key, &sealed, STRIDE, 7, ParityProfile::Adaptive).expect("the burst");
        let parities = layout.parity_count();
        let start = (parities + 2) * usize::from(STRIDE);
        let mut absorbed = Vec::new();
        let (facts, consumed) = absorb_run(&burst[start..], &key, None, |_, index, chunk| {
            absorbed.push((index, chunk.to_vec()));
        })
        .expect("the run parses");
        assert_eq!(facts, facts_of(layout, sealed.len(), 7));
        assert_eq!(consumed, burst.len() - start);
        // The wire position after the parities and two data chunks
        // starts at data chunk 2.
        assert_eq!(absorbed.first().map(|(i, _)| *i), Some(2));
        assert_eq!(
            absorbed.len(),
            layout.data_count + layout.parity_count() - parities - 2
        );
    }

    #[test]
    fn a_datagram_walks_each_burst_it_carries() {
        // A receive offload merges packets by flow and size alone, so
        // one datagram can carry the end of one burst and the head of
        // the next. A run stops at its own wire end, even when its
        // last data chunk is shorter than the stride, and the next run
        // starts at the next burst's leading header.
        let key = key();
        let first = pattern(1800);
        let first_layout =
            layout(first.len(), STRIDE, ParityProfile::Adaptive).expect("the layout");
        assert_eq!(first_layout.scheme, SCHEME_XOR);
        let first_tail = first_layout.tail_len(first.len());
        assert!(first_tail < first_layout.chunk_len());
        let first_burst =
            build(&key, &first, STRIDE, 11, ParityProfile::Adaptive).expect("the burst");
        let second = sealed();
        let second_layout =
            layout(second.len(), STRIDE, ParityProfile::Adaptive).expect("the layout");
        let second_burst =
            build(&key, &second, STRIDE, 12, ParityProfile::Adaptive).expect("the burst");
        let mut datagram = first_burst.clone();
        datagram.extend_from_slice(&second_burst);

        let mut chunks = Vec::new();
        let (facts, consumed) = absorb_run(&datagram, &key, None, |_, index, chunk| {
            chunks.push((index, chunk.to_vec()));
        })
        .expect("the first run parses");
        assert_eq!(facts, facts_of(first_layout, first.len(), 11));
        assert_eq!(consumed, first_burst.len());
        assert_eq!(chunks.len(), first_layout.data_count + 1);
        // The short tail is the last chunk of the run and keeps its
        // own length; the next burst's header is not part of it.
        let count = u8::try_from(first_layout.data_count).expect("the count fits a byte");
        let (index, tail) = chunks.last().expect("the tail chunk");
        assert_eq!(*index, count - 1);
        assert_eq!(tail.len(), first_tail);
        let tail_start = (first_layout.data_count - 1) * first_layout.chunk_len();
        assert_eq!(tail.as_slice(), &first[tail_start..]);

        let mut second_chunks = 0;
        let (second_facts, second_consumed) =
            absorb_run(&datagram[consumed..], &key, None, |_, _, _| {
                second_chunks += 1;
            })
            .expect("the second run parses");
        assert_eq!(second_facts, facts_of(second_layout, second.len(), 12));
        assert_eq!(second_consumed, second_burst.len());
        assert_eq!(consumed + second_consumed, datagram.len());
        assert_eq!(
            second_chunks,
            second_layout.data_count + second_layout.parity_count()
        );
    }

    #[test]
    fn a_merged_run_accepts_segments_in_arrival_order() {
        // The receive offload merges by flow and size with no transport
        // sequence to sort by, so equal-sized segments that arrive
        // swapped still merge into one datagram. Every header names its
        // own chunk and wire length, so the walk absorbs the run in
        // arrival order.
        let key = key();
        let sealed = sealed();
        let layout = layout(sealed.len(), STRIDE, ParityProfile::Adaptive).expect("the layout");
        let burst = build(&key, &sealed, STRIDE, 7, ParityProfile::Adaptive).expect("the burst");
        let pieces = segments(&burst, STRIDE);
        let mut order: Vec<usize> = (0..pieces.len()).collect();
        order.swap(0, 1);
        order.swap(2, 3);
        let mut merged = Vec::new();
        for position in order {
            merged.extend_from_slice(pieces[position]);
        }
        let mut indices = Vec::new();
        let (facts, consumed) = absorb_run(&merged, &key, None, |_, index, chunk| {
            indices.push((index, chunk.len()));
        })
        .expect("the reordered run parses");
        assert_eq!(facts, facts_of(layout, sealed.len(), 7));
        assert_eq!(consumed, merged.len());
        assert_eq!(indices.len(), layout.data_count + layout.parity_count());
        let count = u8::try_from(layout.data_count).expect("the count fits a byte");
        // The first four segments arrived as Q, P, data 1, data 0.
        assert_eq!(
            indices[..4],
            [(count + 1, 1452), (count, 1452), (1, 1452), (0, 1452)]
        );
        let tail = indices.last().expect("the tail segment");
        assert_eq!(*tail, (count - 1, layout.tail_len(sealed.len())));
    }

    #[test]
    fn a_lost_tail_ends_a_run_at_the_next_bursts_header() {
        // When the end of a burst is lost, the next burst's verified
        // header sits at the wire position the walk still expects.
        // The walk ends the run before that header instead of consuming
        // it as a missing segment, and the next run starts there.
        let key = key();
        let sealed = sealed();
        let first_layout =
            layout(sealed.len(), STRIDE, ParityProfile::Adaptive).expect("the layout");
        let burst = build(&key, &sealed, STRIDE, 7, ParityProfile::Adaptive).expect("the burst");
        let pieces = segments(&burst, STRIDE);
        let next = pattern(1800);
        let next_layout =
            layout(next.len(), STRIDE, ParityProfile::Adaptive).expect("the next layout");
        let next_burst =
            build(&key, &next, STRIDE, 8, ParityProfile::Adaptive).expect("the next burst");
        for dropped in [1usize, 2] {
            let kept = pieces.len() - dropped;
            let mut prefix = Vec::new();
            for piece in &pieces[..kept] {
                prefix.extend_from_slice(piece);
            }
            let mut datagram = prefix.clone();
            datagram.extend_from_slice(&next_burst);
            let mut indices = Vec::new();
            let (facts, consumed) = absorb_run(&datagram, &key, None, |_, index, _| {
                indices.push(index);
            })
            .expect("the first run parses");
            assert_eq!(facts, facts_of(first_layout, sealed.len(), 7));
            assert_eq!(consumed, prefix.len());
            assert_eq!(indices.len(), kept);
            let (next_facts, next_consumed) =
                absorb_run(&datagram[consumed..], &key, None, |_, _, _| {})
                    .expect("the next run parses");
            assert_eq!(next_facts, facts_of(next_layout, next.len(), 8));
            assert_eq!(next_consumed, next_burst.len());
        }
    }

    #[test]
    fn a_foreign_key_parses_nothing() {
        let key = key();
        let sealed = sealed();
        let burst = build(&key, &sealed, STRIDE, 7, ParityProfile::Adaptive).expect("the burst");
        assert!(absorb_run(&burst, &other_key(), None, |_, _, _| {}).is_none());
    }

    #[test]
    fn a_run_ends_where_the_other_keys_segment_begins() {
        // One datagram the receive offload merged across a rekey: the
        // whole of a burst under one session's key, then the whole of
        // a burst under the other's. The walk under the first key ends
        // at the other's segment — the caller walks it under its own
        // key — instead of skipping it the way a corrupted segment is
        // skipped, which is what the walk does when no other key is
        // named.
        let key = key();
        let other = other_key();
        let sealed = sealed();
        let ours = build(&key, &sealed, STRIDE, 7, ParityProfile::Adaptive).expect("the burst");
        let theirs = build(&other, &sealed, STRIDE, 8, ParityProfile::Adaptive).expect("the burst");
        let mut merged = ours.clone();
        merged.extend_from_slice(&theirs);

        let mut indices = Vec::new();
        let (_facts, consumed) = absorb_run(&merged, &key, Some(&other), |_, index, _| {
            indices.push(index);
        })
        .expect("the run of the first key parses");
        assert_eq!(
            consumed,
            ours.len(),
            "the run ends where the other key's segment begins"
        );
        assert!(!indices.is_empty(), "the run absorbed its own segments");

        let (_their_facts, their_consumed) =
            absorb_run(&merged[consumed..], &other, Some(&key), |_, _, _| {})
                .expect("the other key walks its own run");
        assert_eq!(their_consumed, theirs.len());

        // Without the other key named, the walk cannot tell the
        // foreign segment from a corrupted one of its own burst, and
        // skips it: the run then spans the whole datagram.
        let (_facts, consumed_alone) =
            absorb_run(&merged, &key, None, |_, _, _| {}).expect("the run parses");
        assert_eq!(
            consumed_alone,
            merged.len(),
            "the walk without the other key steps over the foreign segments"
        );
    }

    #[test]
    fn a_tampered_header_skips_its_segment_alone() {
        let key = key();
        let sealed = sealed();
        let layout = layout(sealed.len(), STRIDE, ParityProfile::Adaptive).expect("the layout");
        let mut burst =
            build(&key, &sealed, STRIDE, 7, ParityProfile::Adaptive).expect("the burst");
        // Flip the chunk index of the third segment (the first data
        // segment): the tag no longer covers the fields it carries,
        // so the walk skips that segment and continues with the next,
        // whose index the wire order still names.
        burst[2 * usize::from(STRIDE) + 4] ^= 1;
        let mut absorbed = Vec::new();
        let run = absorb_run(&burst, &key, None, |_, index, chunk| {
            absorbed.push((index, chunk.to_vec()));
        });
        let (_, consumed) = run.expect("a tampered header skips its own segment");
        assert_eq!(consumed, burst.len());
        assert_eq!(
            absorbed.len(),
            layout.data_count + layout.parity_count() - 1
        );
        let count = u8::try_from(layout.data_count).expect("the count fits a byte");
        assert!(!absorbed.iter().any(|(index, _)| *index == 0));
        assert!(absorbed.iter().any(|(index, _)| *index == count));
        assert!(absorbed.iter().any(|(index, _)| *index == count + 1));
    }

    #[test]
    fn a_tampered_first_header_parses_nothing() {
        let key = key();
        let sealed = sealed();
        let mut burst =
            build(&key, &sealed, STRIDE, 7, ParityProfile::Adaptive).expect("the burst");
        burst[4] ^= 1;
        assert!(absorb_run(&burst, &key, None, |_, _, _| {}).is_none());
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
        let largest = sealed_budget(STRIDE, budget, ParityProfile::Adaptive);
        let fits = layout(largest, STRIDE, ParityProfile::Adaptive).expect("the largest bursts");
        assert!(fits.burst_len <= budget);
        // The next byte starts the striped scheme, whose extra two
        // parity segments cross the datagram budget.
        let beyond =
            layout(largest + 1, STRIDE, ParityProfile::Adaptive).expect("the next burst is lawful");
        assert!(beyond.burst_len > budget);
        assert_eq!(fits.data_count, EVENODD_MAX_DATA_CHUNKS);
        assert_eq!(fits.scheme, SCHEME_EVENODD);
        // A stride no lawful burst uses yields nothing.
        let stride = u16::try_from(HEADER_LEN).expect("the header fits the field");
        assert_eq!(sealed_budget(stride, budget, ParityProfile::Adaptive), 0);
    }

    #[test]
    fn the_facts_reject_the_laws_a_sender_never_breaks() {
        // A count that leaves no room for a positive tail, a sealed
        // length beyond the chunk count, and a stride without a chunk
        // byte: none of these describe a burst any builder made.
        let key = key();
        let sealed = sealed();
        let mut burst =
            build(&key, &sealed, STRIDE, 7, ParityProfile::Adaptive).expect("the burst");
        // Tamper the count of the first header and rebuild its tag
        // with the same key: the facts themselves are unlawful.
        burst[5] = 61;
        let mut fields = [0u8; FIELDS_LEN];
        fields.copy_from_slice(&burst[..FIELDS_LEN]);
        let tag = key.header_tag(&fields);
        burst[FIELDS_LEN..HEADER_LEN].copy_from_slice(&tag);
        assert!(absorb_run(&burst, &key, None, |_, _, _| {}).is_none());

        // A lawful burst with the scheme byte rewritten fails the
        // same way once its tag is rebuilt: the scheme must be the
        // one its data chunk count selects.
        let mut burst =
            build(&key, &sealed, STRIDE, 7, ParityProfile::Adaptive).expect("the burst");
        burst[1] = SCHEME_XOR;
        let mut fields = [0u8; FIELDS_LEN];
        fields.copy_from_slice(&burst[..FIELDS_LEN]);
        let tag = key.header_tag(&fields);
        burst[FIELDS_LEN..HEADER_LEN].copy_from_slice(&tag);
        assert!(absorb_run(&burst, &key, None, |_, _, _| {}).is_none());

        // A scheme byte no scheme uses fails too.
        let mut burst =
            build(&key, &sealed, STRIDE, 7, ParityProfile::Adaptive).expect("the burst");
        burst[1] = 0x7f;
        let mut fields = [0u8; FIELDS_LEN];
        fields.copy_from_slice(&burst[..FIELDS_LEN]);
        let tag = key.header_tag(&fields);
        burst[FIELDS_LEN..HEADER_LEN].copy_from_slice(&tag);
        assert!(absorb_run(&burst, &key, None, |_, _, _| {}).is_none());

        // An index outside the data and parity range names no segment.
        let mut burst =
            build(&key, &sealed, STRIDE, 7, ParityProfile::Adaptive).expect("the burst");
        burst[4] = 200;
        let mut fields = [0u8; FIELDS_LEN];
        fields.copy_from_slice(&burst[..FIELDS_LEN]);
        let tag = key.header_tag(&fields);
        burst[FIELDS_LEN..HEADER_LEN].copy_from_slice(&tag);
        assert!(absorb_run(&burst, &key, None, |_, _, _| {}).is_none());
    }
}
