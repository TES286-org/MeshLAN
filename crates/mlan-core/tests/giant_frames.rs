//! Giant-path loss behaviour: a sealed giant frame travels as one
//! segmented burst, so the receiver reassembles it from whatever runs
//! of segments arrive and recovers the lost blocks the burst's parity
//! covers. The burst's parity follows the network's profile: adaptive
//! — a short one carries one XOR parity, a medium one two EVENODD
//! parities, and a long one four striped EVENODD parities over two
//! interleaved groups — none at all, or the striped form at every
//! count it covers.
//!
//! The tests simulate the receiver's UDP-GRO view: consecutive
//! surviving segments arrive merged into one datagram each, the loss
//! splitting the burst into a prefix run and a suffix run, and a
//! path that merges nothing delivers every segment as its own
//! datagram. The decode windows form a bounded ring: a straggler of
//! an older burst fills its own window even after newer bursts
//! opened theirs, the oldest window leaves when the count bound
//! overflows, and every window releases once the reassembly grace
//! elapses.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use mlan_core::crypto::NodeSecrets;
use mlan_core::engine::{MAX_OPEN_BURSTS_LIMIT, REASSEMBLY_GRACE};
use mlan_core::frame::{self, VnetHeader, ETHERTYPE_IPV4};
use mlan_core::{
    Action, Engine, InterfaceConfig, IpNet, Mac, NodeConfig, PeerConfig, SessionConfig,
    UnderlayConfig,
};

const MAC_A: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
const MAC_B: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
const ADDR_A: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4700);
const ADDR_B: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4701);
const V4_A: Ipv4Addr = Ipv4Addr::new(192, 168, 77, 1);
const V4_B: Ipv4Addr = Ipv4Addr::new(192, 168, 77, 2);
/// The IPv4 underlay wire budget of a 1500-byte path: 1500 - 20 - 8.
const WIRE_BUDGET: usize = 1500 - 20 - 8;
/// The largest overlay MTU the giant cap allows over an IPv4 underlay.
const GIANT_MTU: u16 = 65350;
/// An underlay MTU whose stride puts a 60 KB burst into the striped
/// four-parity scheme while still fitting under the datagram budget.
const STRIPED_UNDERLAY_MTU: u16 = 1073;

fn node_config(
    port: u16,
    address: Ipv4Addr,
    peer: PeerConfig,
    underlay_mtu: u16,
    parity: mlan_core::burst::ParityProfile,
) -> NodeConfig {
    NodeConfig {
        interface: InterfaceConfig {
            name: "mlan0".into(),
            mac: None,
            mtu: GIANT_MTU,
            offload: false,
            addresses: vec![IpNet {
                addr: IpAddr::V4(address),
                prefix: 24,
            }],
        },
        underlay: UnderlayConfig {
            bind: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            port,
            mtu: underlay_mtu,
            giant: true,
            parity,
        },
        session: SessionConfig {
            handshake_period: Duration::from_secs(3600),
            retry_period: Duration::from_secs(5),
            retry_max: 4,
        },
        peers: vec![peer],
    }
}

/// Move every packet/response between the two engines until quiet.
fn pump(a: &mut Engine, b: &mut Engine, now: Instant) {
    loop {
        let mut moved = 0;
        for action in a.drain_actions() {
            if let Action::SendPacket { mut bytes, .. } = action {
                b.on_udp_packet(now, ADDR_A, &mut bytes);
                moved += 1;
            }
        }
        for action in b.drain_actions() {
            if let Action::SendPacket { mut bytes, .. } = action {
                a.on_udp_packet(now, ADDR_B, &mut bytes);
                moved += 1;
            }
        }
        if moved == 0 {
            return;
        }
    }
}

/// Two engines with established sessions in both directions at the
/// given underlay MTU under the given parity profile.
fn warm_pair_under(
    now: Instant,
    underlay_mtu: u16,
    parity: mlan_core::burst::ParityProfile,
) -> (Engine, Engine) {
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let peer_of_a = PeerConfig {
        id: secrets_b.identity(),
        kem: secrets_b.kem_public().to_vec(),
        endpoint: Some(ADDR_B),
    };
    let peer_of_b = PeerConfig {
        id: secrets_a.identity(),
        kem: secrets_a.kem_public().to_vec(),
        endpoint: None,
    };
    let mut a = Engine::new(
        node_config(ADDR_A.port(), V4_A, peer_of_a, underlay_mtu, parity),
        secrets_a,
        MAC_A,
    )
    .expect("engine A");
    let mut b = Engine::new(
        node_config(ADDR_B.port(), V4_B, peer_of_b, underlay_mtu, parity),
        secrets_b,
        MAC_B,
    )
    .expect("engine B");
    let small = frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, &[0x5au8; 100]);
    let small_back = frame::build(MAC_A, MAC_B, ETHERTYPE_IPV4, &[0x5au8; 100]);
    for _ in 0..20 {
        a.on_tap_frame(now, &small, VnetHeader::ZERO);
        pump(&mut a, &mut b, now);
        b.on_tap_frame(now, &small_back, VnetHeader::ZERO);
        pump(&mut a, &mut b, now);
    }
    for _ in a.drain_actions() {}
    for _ in b.drain_actions() {}
    (a, b)
}

/// Two engines with established sessions at the given underlay MTU
/// under the adaptive profile.
fn warm_pair_with_mtu(now: Instant, underlay_mtu: u16) -> (Engine, Engine) {
    warm_pair_under(now, underlay_mtu, mlan_core::burst::ParityProfile::Adaptive)
}

/// Two engines with established sessions at the normal 1500-byte
/// underlay MTU.
fn warm_pair(now: Instant) -> (Engine, Engine) {
    warm_pair_with_mtu(now, 1500)
}

/// Seal one Ethernet frame of `payload_len` bytes from A and return
/// the burst the underlay socket would segment.
fn seal_payload(a: &mut Engine, now: Instant, payload_len: usize, fill: u8) -> Vec<u8> {
    let giant = frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, &vec![fill; payload_len]);
    a.on_tap_frame(now, &giant, VnetHeader::ZERO);
    a.drain_actions()
        .find_map(|action| match action {
            Action::SendPacket { bytes, .. } => Some(bytes),
            _ => None,
        })
        .expect("the giant frame is sealed")
}

/// Seal one 60 KB giant Ethernet frame from A and return the burst
/// the underlay socket would segment. Every burst carries its own
/// payload so the tests tell their deliveries apart.
fn seal_giant(a: &mut Engine, now: Instant, fill: u8) -> Vec<u8> {
    seal_payload(a, now, 60_000, fill)
}

/// The wire stride named by the first segment header.
/// One millisecond short of the reassembly grace: the renewal cadence
/// the trickle test uses, inside the grace by construction.
fn grace_step() -> Duration {
    REASSEMBLY_GRACE
        .checked_sub(Duration::from_millis(1))
        .expect("the grace holds more than a millisecond")
}

fn wire_stride(burst: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([burst[2], burst[3]]))
}

/// The burst id named by the first segment header.
fn burst_id(burst: &[u8]) -> u32 {
    u32::from_be_bytes([burst[8], burst[9], burst[10], burst[11]])
}

/// The wire segments of one burst: the stride-sized pieces the
/// kernel's UDP-GSO split builds, the last one short.
fn segments_of(burst: &[u8]) -> Vec<&[u8]> {
    burst.chunks(wire_stride(burst)).collect()
}

/// Feed one datagram to B, drain its actions, and report how many
/// frames it wrote.
fn deliver(b: &mut Engine, now: Instant, bytes: &[u8]) -> usize {
    let mut buffer = bytes.to_vec();
    b.on_udp_packet(now, ADDR_A, &mut buffer);
    b.drain_actions()
        .filter(|action| matches!(action, Action::WriteFrame { .. }))
        .count()
}

/// Feed one datagram to B and report whether it wrote a frame.
fn delivers(b: &mut Engine, now: Instant, bytes: &[u8]) -> bool {
    deliver(b, now, bytes) > 0
}

/// Deliver the surviving segments of `burst` as runs of consecutive
/// segments, dropping the positions in `dropped`.
fn deliver_dropping(b: &mut Engine, now: Instant, burst: &[u8], dropped: &[usize]) -> usize {
    let segments = segments_of(burst);
    let mut delivered = 0;
    let mut run = Vec::new();
    for (position, segment) in segments.iter().enumerate() {
        if dropped.contains(&position) {
            if !run.is_empty() {
                delivered += deliver(b, now, &run);
                run.clear();
            }
        } else {
            run.extend_from_slice(segment);
        }
    }
    if !run.is_empty() {
        delivered += deliver(b, now, &run);
    }
    delivered
}

/// Drop `count` contiguous wire positions starting at `start`.
fn deliver_dropping_range(
    b: &mut Engine,
    now: Instant,
    burst: &[u8],
    start: usize,
    count: usize,
) -> usize {
    let dropped: Vec<usize> = (start..start + count).collect();
    deliver_dropping(b, now, burst, &dropped)
}

#[test]
fn a_giant_frame_travels_as_one_burst_of_strided_segments() {
    let now = Instant::now();
    let (mut a, _) = warm_pair(now);
    let burst = seal_giant(&mut a, now, 0x5a);
    assert!(
        burst.len() > WIRE_BUDGET,
        "the burst spans many wire segments"
    );
    let segments = segments_of(&burst);
    assert!(segments.len() > 2, "the burst spans many wire segments");
    assert!(segments.len() <= 64, "the kernel's UDP-GSO limit holds");
    // Every segment carries the burst header at a stride boundary.
    for segment in &segments {
        assert_eq!(segment[0], mlan_core::burst::MAGIC);
    }
    // All but the last fill the stride; the last carries the tail.
    for segment in &segments[..segments.len() - 1] {
        assert_eq!(segment.len(), WIRE_BUDGET);
    }
    assert!(segments.last().expect("the tail").len() <= WIRE_BUDGET);
}

#[test]
fn an_intact_burst_delivers_merged_and_segment_by_segment() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    // One merged datagram: the whole burst, as a merging path's
    // receive offload hands it over.
    let burst = seal_giant(&mut a, now, 0x5a);
    let mut delivered_total = deliver(&mut b, now, &burst);
    assert_eq!(delivered_total, 1);
    // A path that merges nothing: every segment its own datagram.
    let burst = seal_giant(&mut a, now, 0x5b);
    for segment in segments_of(&burst) {
        delivered_total += deliver(&mut b, now, segment);
    }
    // Both bursts wrote one frame each along the way; the count
    // above the loop covers the merged one.
    assert_eq!(delivered_total, 2, "both bursts delivered one frame each");
}

#[test]
fn merged_adjacent_bursts_deliver_from_one_datagram() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let first = seal_giant(&mut a, now, 0x5a);
    let second = seal_giant(&mut a, now, 0x5b);
    assert_ne!(burst_id(&first), burst_id(&second));
    let first_segments = segments_of(&first);
    let second_segments = segments_of(&second);
    // The receive offload fills up in the middle of the first burst,
    // so one datagram carries its tail and the second burst's parity
    // and leading data segments together.
    let split = 28;
    let head = 12;
    let mut prefix = Vec::new();
    for segment in &first_segments[..split] {
        prefix.extend_from_slice(segment);
    }
    let mut mixed = Vec::new();
    for segment in &first_segments[split..] {
        mixed.extend_from_slice(segment);
    }
    for segment in &second_segments[..head] {
        mixed.extend_from_slice(segment);
    }
    let mut rest = Vec::new();
    for segment in &second_segments[head..] {
        rest.extend_from_slice(segment);
    }
    assert_eq!(deliver(&mut b, now, &prefix), 0);
    assert_eq!(
        deliver(&mut b, now, &mixed),
        1,
        "the first burst completes in the mixed datagram"
    );
    assert_eq!(
        deliver(&mut b, now, &rest),
        1,
        "the second burst completes after its merged head"
    );
}

#[test]
fn one_datagram_can_deliver_two_short_bursts() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let first = seal_payload(&mut a, now, 20_000, 0x5a);
    let second = seal_payload(&mut a, now, 20_000, 0x5b);
    assert_ne!(burst_id(&first), burst_id(&second));
    let mut merged = first.clone();
    merged.extend_from_slice(&second);
    assert_eq!(
        deliver(&mut b, now, &merged),
        2,
        "both bursts open from one merged datagram"
    );
}

#[test]
fn parities_merged_with_the_previous_burst_still_recover_a_loss() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let first = seal_giant(&mut a, now, 0x5a);
    let second = seal_giant(&mut a, now, 0x5b);
    let first_segments = segments_of(&first);
    let second_segments = segments_of(&second);
    let split = 30;
    let head = 8;
    let mut prefix = Vec::new();
    for segment in &first_segments[..split] {
        prefix.extend_from_slice(segment);
    }
    let mut mixed = Vec::new();
    for segment in &first_segments[split..] {
        mixed.extend_from_slice(segment);
    }
    for segment in &second_segments[..head] {
        mixed.extend_from_slice(segment);
    }
    // Lose one data segment of the second burst. Its two parity
    // segments arrived in the mixed datagram, so the burst recovers
    // from the runs before and after the hole.
    let lost = 20;
    let mut before_lost = Vec::new();
    for segment in &second_segments[head..lost] {
        before_lost.extend_from_slice(segment);
    }
    let mut after_lost = Vec::new();
    for segment in &second_segments[lost + 1..] {
        after_lost.extend_from_slice(segment);
    }
    assert_eq!(deliver(&mut b, now, &prefix), 0);
    assert_eq!(deliver(&mut b, now, &mixed), 1);
    assert_eq!(deliver(&mut b, now, &before_lost), 0);
    assert_eq!(deliver(&mut b, now, &after_lost), 1);
}

#[test]
fn any_single_lost_segment_is_recovered() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    // Lose one segment at a time — each parity segment, the first and
    // last data segments, and the middle — and feed what the receive
    // offload would hand over: runs of surviving segments.
    let burst = seal_giant(&mut a, now, 0x5a);
    let segment_count = segments_of(&burst).len();
    assert_eq!(burst[1], 2, "a 60 KB burst uses the two-parity scheme");
    let drops = [
        0,
        1,
        segment_count / 2,
        segment_count - 2,
        segment_count - 1,
    ];
    for drop in drops {
        let burst = seal_giant(&mut a, now, 0x5a);
        assert_eq!(
            deliver_dropping(&mut b, now, &burst, &[drop]),
            1,
            "the burst survives the loss of segment {drop} of {segment_count}"
        );
    }
}

#[test]
fn any_two_lost_segments_are_recovered() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let burst = seal_giant(&mut a, now, 0x5a);
    let segment_count = segments_of(&burst).len();
    assert_eq!(burst[1], 2, "a 60 KB burst uses the two-parity scheme");
    // Both parities, parity plus data, adjacent data chunks across
    // the burst, the tail pair, and a far-apart pair.
    let pairs = [
        (0, 1),
        (0, 2),
        (1, 2),
        (2, 3),
        (segment_count / 2, segment_count / 2 + 1),
        (segment_count - 2, segment_count - 1),
        (0, segment_count - 1),
    ];
    for (first, second) in pairs {
        let burst = seal_giant(&mut a, now, 0x5a);
        assert_eq!(
            deliver_dropping(&mut b, now, &burst, &[first, second]),
            1,
            "the burst recovers lost segments {first} and {second}"
        );
    }
    // Every contiguous block of two wire positions recovers, since
    // EVENODD covers any two erasures.
    for start in 0..segment_count - 1 {
        let burst = seal_giant(&mut a, now, 0x5a);
        assert_eq!(
            deliver_dropping_range(&mut b, now, &burst, start, 2),
            1,
            "the burst recovers the contiguous block at {start}"
        );
    }
}

#[test]
fn the_short_burst_uses_one_parity_and_recovers_one_loss() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let burst = seal_payload(&mut a, now, 20_000, 0x5a);
    assert_eq!(burst[1], 1, "a short burst uses the single XOR parity");
    let segment_count = segments_of(&burst).len();
    assert_eq!(segment_count, 15, "fourteen data chunks and one parity");
    for drop in [0, 1, segment_count / 2, segment_count - 1] {
        let burst = seal_payload(&mut a, now, 20_000, 0x5a);
        assert_eq!(
            deliver_dropping(&mut b, now, &burst, &[drop]),
            1,
            "the XOR burst survives segment {drop}"
        );
    }
    let burst = seal_payload(&mut a, now, 20_000, 0x5a);
    assert_eq!(
        deliver_dropping_range(&mut b, now, &burst, 5, 2),
        0,
        "two lost segments exceed the single XOR parity"
    );
    let newer = seal_payload(&mut a, now, 20_000, 0x5b);
    assert_eq!(deliver(&mut b, now, &newer), 1);
}

#[test]
fn three_lost_segments_lose_the_frame_and_not_the_next_burst() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let burst = seal_giant(&mut a, now, 0x5a);
    let segment_count = segments_of(&burst).len();
    // Three lost data chunks exceed the two EVENODD parities, so the
    // frame is lost. The incomplete window stays open for its grace,
    // and the next burst opens its own window and delivers.
    let start = segment_count / 2;
    assert_eq!(
        deliver_dropping_range(&mut b, now, &burst, start, 3),
        0,
        "three lost segments exceed the two parities"
    );
    let intact = seal_giant(&mut a, now, 0x5b);
    assert_eq!(deliver(&mut b, now, &intact), 1);
}

#[test]
fn a_straggler_tail_completes_the_burst_a_newer_burst_started() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let old = seal_giant(&mut a, now, 0x5a);
    let old_segments = segments_of(&old);
    let cut = old_segments.len() - 3;
    let mut old_prefix = Vec::new();
    for segment in &old_segments[..cut] {
        old_prefix.extend_from_slice(segment);
    }
    assert_eq!(deliver(&mut b, now, &old_prefix), 0);

    let new = seal_giant(&mut a, now, 0x5b);
    let new_segments = segments_of(&new);
    // The newer burst's first segment opens the newer window without
    // closing the older one: a reordering path delivers the older
    // burst's tail after the newer burst's head.
    assert_eq!(deliver(&mut b, now, new_segments[0]), 0);
    let mut old_suffix = Vec::new();
    for segment in &old_segments[cut..] {
        old_suffix.extend_from_slice(segment);
    }
    assert_eq!(
        deliver(&mut b, now, &old_suffix),
        1,
        "the older burst completes from its straggler tail"
    );

    let mut new_rest = Vec::new();
    for segment in &new_segments[1..] {
        new_rest.extend_from_slice(segment);
    }
    assert_eq!(deliver(&mut b, now, &new_rest), 1);
}

/// Seal one small frame from A and return the plain datagram it
/// travels as, the form the mixed-traffic tests interleave with the
/// bursts.
fn seal_plain(a: &mut Engine, now: Instant, fill: u8) -> Vec<u8> {
    let small = frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, &[fill; 100]);
    a.on_tap_frame(now, &small, VnetHeader::ZERO);
    a.drain_actions()
        .find_map(|action| match action {
            Action::SendPacket { bytes, .. } => Some(bytes),
            _ => None,
        })
        .expect("the small frame is sealed")
}

#[test]
fn a_straggled_burst_opens_past_the_plain_traffic_behind_it() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let burst = seal_giant(&mut a, now, 0x5a);
    let segments = segments_of(&burst);
    let cut = segments.len() - 3;
    let mut prefix = Vec::new();
    for segment in &segments[..cut] {
        prefix.extend_from_slice(segment);
    }
    assert_eq!(deliver(&mut b, now, &prefix), 0);
    // Plain packets interleave with the unfinished burst and every one
    // of them opens, pushing the window past the burst's counter by
    // more than the backward span.
    for fill in 0..u8::try_from(mlan_core::session::RECV_WINDOW_BACKWARD + 4).expect("small") {
        let plain = seal_plain(&mut a, now, fill);
        assert_eq!(deliver(&mut b, now, &plain), 1);
    }
    // The straggler tail completes the burst deep behind the highest
    // accepted counter. The id names the sealed packet's counter, so
    // the open takes one attempt at it instead of the window walk,
    // and the frame delivers.
    let mut suffix = Vec::new();
    for segment in &segments[cut..] {
        suffix.extend_from_slice(segment);
    }
    assert_eq!(
        deliver(&mut b, now, &suffix),
        1,
        "the straggled burst opens at the counter its id names"
    );
}

#[test]
fn stragglers_complete_a_burst_across_datagrams() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    // The burst arrives in three pieces, none whole alone: the last
    // three segments, the middle of the burst, and the first three —
    // the parity segments and the first data chunk. The pieces arrive
    // last-first, the way a path that reorders as it splits delivers
    // them.
    let burst = seal_giant(&mut a, now, 0x5a);
    let segments = segments_of(&burst);
    let mut late = Vec::new();
    for segment in &segments[segments.len() - 3..] {
        late.extend_from_slice(segment);
    }
    let mut middle = Vec::new();
    for segment in &segments[3..segments.len() - 3] {
        middle.extend_from_slice(segment);
    }
    let mut early = Vec::new();
    for segment in &segments[..3] {
        early.extend_from_slice(segment);
    }
    assert_eq!(deliver(&mut b, now, &late), 0);
    assert_eq!(deliver(&mut b, now, &middle), 0);
    assert_eq!(deliver(&mut b, now, &early), 1);
}

#[test]
fn each_concurrent_burst_keeps_its_own_window() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let burst_1 = seal_giant(&mut a, now, 0x5a);
    let burst_2 = seal_giant(&mut a, now, 0x5b);
    let burst_3 = seal_giant(&mut a, now, 0x5c);
    let segments_1 = segments_of(&burst_1);
    let segments_2 = segments_of(&burst_2);
    let segments_3 = segments_of(&burst_3);
    let half_1 = segments_1.len() / 2;
    let half_2 = segments_2.len() / 2;
    let half_3 = segments_3.len() / 2;
    let mut prefix_1 = Vec::new();
    for segment in &segments_1[..half_1] {
        prefix_1.extend_from_slice(segment);
    }
    let mut prefix_2 = Vec::new();
    for segment in &segments_2[..half_2] {
        prefix_2.extend_from_slice(segment);
    }
    let mut prefix_3 = Vec::new();
    for segment in &segments_3[..half_3] {
        prefix_3.extend_from_slice(segment);
    }
    let mut suffix_1 = Vec::new();
    for segment in &segments_1[half_1..] {
        suffix_1.extend_from_slice(segment);
    }
    let mut suffix_2 = Vec::new();
    for segment in &segments_2[half_2..] {
        suffix_2.extend_from_slice(segment);
    }
    let mut suffix_3 = Vec::new();
    for segment in &segments_3[half_3..] {
        suffix_3.extend_from_slice(segment);
    }
    // Three prefixes arrive; each burst holds its own window.
    assert_eq!(deliver(&mut b, now, &prefix_1), 0);
    assert_eq!(deliver(&mut b, now, &prefix_2), 0);
    assert_eq!(deliver(&mut b, now, &prefix_3), 0);
    // The straggler tails arrive after newer bursts opened: each
    // completes its own window, so all three frames deliver.
    assert_eq!(deliver(&mut b, now, &suffix_1), 1);
    assert_eq!(deliver(&mut b, now, &suffix_2), 1);
    assert_eq!(deliver(&mut b, now, &suffix_3), 1);
}

#[test]
fn a_straggler_past_the_reassembly_grace_is_dropped() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let old = seal_giant(&mut a, now, 0x5a);
    let old_segments = segments_of(&old);
    let cut = old_segments.len() - 3;
    let mut prefix = Vec::new();
    for segment in &old_segments[..cut] {
        prefix.extend_from_slice(segment);
    }
    assert_eq!(deliver(&mut b, now, &prefix), 0);

    // The window releases once the grace elapses. The straggler tail
    // reopens one — the burst never reassembled — but the tail alone
    // reassembles nothing, so the frame stays lost.
    let later = now + REASSEMBLY_GRACE + Duration::from_millis(1);
    let mut suffix = Vec::new();
    for segment in &old_segments[cut..] {
        suffix.extend_from_slice(segment);
    }
    assert_eq!(deliver(&mut b, later, &suffix), 0);

    // A fresh burst opens its own window and delivers as before.
    let fresh = seal_giant(&mut a, later, 0x5b);
    assert_eq!(deliver(&mut b, later, &fresh), 1);
}

#[test]
fn a_burst_delayed_whole_behind_a_newer_burst_still_delivers() {
    // Reordering can delay a whole burst past its successors: every
    // segment of the older burst arrives behind a newer burst's first
    // segment, so the older id never opened a window while its
    // segments were the newest traffic. The stale distance lets the
    // delayed burst open one late, reassemble, and open its sealed
    // packet at the counter its id names behind the newer burst's.
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let delayed = seal_giant(&mut a, now, 0x5a);
    let successor = seal_giant(&mut a, now, 0x5b);
    // The successor arrives and delivers first; the delayed burst's
    // segments arrive only afterwards, as one merged datagram.
    assert_eq!(deliver(&mut b, now, &successor), 1);
    assert_eq!(deliver(&mut b, now, &delayed), 1);
    // The re-delivered delayed burst stores nothing: it reassembled
    // once and its id is remembered.
    assert_eq!(deliver(&mut b, now, &delayed), 0);
}

#[test]
fn a_burst_whose_segments_trickle_past_the_grace_still_completes() {
    // The grace runs from each arriving segment, so a path that
    // spreads one burst's segments over longer than the grace still
    // reassembles it: each arrival buys the window another grace of
    // silence, and the spread completes the frame long past a grace
    // counted from its first arrival.
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let burst = seal_giant(&mut a, now, 0x5a);
    let segments = segments_of(&burst);
    let quarter = segments.len().div_ceil(4);
    let pieces = segments.len().div_ceil(quarter);
    let mut moment = now;
    for (step, piece) in segments.chunks(quarter).enumerate() {
        let mut datagram = Vec::new();
        for segment in piece {
            datagram.extend_from_slice(segment);
        }
        let closing = step + 1 == pieces;
        assert_eq!(
            deliver(&mut b, moment, &datagram),
            usize::from(closing),
            "only the closing piece completes the burst"
        );
        moment += grace_step();
    }
    // A duplicate of the completed burst delivers nothing.
    assert_eq!(deliver(&mut b, moment, &burst), 0);
}

#[test]
fn the_window_count_bound_evicts_the_oldest_burst() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    // One partial burst more than the ceiling the window count grows
    // to: the bound doubles under the pressure of the first extra
    // windows and sits at its limit when the last one opens, so the
    // opening evicts the oldest window, and the bound — not memory —
    // decides which stragglers still complete.
    let count = MAX_OPEN_BURSTS_LIMIT + 1;
    let mut prefixes = Vec::new();
    let mut suffixes = Vec::new();
    for index in 0..count {
        let burst = seal_giant(
            &mut a,
            now,
            u8::try_from(0x50 + index).expect("a fill fits"),
        );
        let segments = segments_of(&burst);
        let half = segments.len() / 2;
        let mut prefix = Vec::new();
        for segment in &segments[..half] {
            prefix.extend_from_slice(segment);
        }
        let mut suffix = Vec::new();
        for segment in &segments[half..] {
            suffix.extend_from_slice(segment);
        }
        prefixes.push(prefix);
        suffixes.push(suffix);
    }
    for prefix in &prefixes {
        assert_eq!(deliver(&mut b, now, prefix), 0);
    }
    // The windows the ring holds complete from their stragglers.
    assert_eq!(deliver(&mut b, now, &suffixes[1]), 1);
    assert_eq!(deliver(&mut b, now, &suffixes[count - 1]), 1);
    // The first burst left the ring when the last one opened. Its
    // straggler tail reopens a window — an opening like any other, so
    // the oldest window pays its slot — but the eviction released the
    // stored prefix, so the tail alone reassembles nothing.
    assert_eq!(
        deliver(&mut b, now, &suffixes[0]),
        0,
        "the evicted burst's tail reassembles nothing"
    );
    // The re-delivered prefix completes the reopened window: the
    // frame never delivered, so its counter still opens.
    assert_eq!(
        deliver(&mut b, now, &prefixes[0]),
        1,
        "the re-delivered prefix completes the reopened window"
    );
    // A whole duplicate of the reassembled burst delivers nothing.
    let mut whole = Vec::new();
    whole.extend_from_slice(&prefixes[0]);
    whole.extend_from_slice(&suffixes[0]);
    assert_eq!(deliver(&mut b, now, &whole), 0);
}

#[test]
fn a_completed_burst_does_not_reopen_for_duplicates() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let burst = seal_giant(&mut a, now, 0x5a);
    assert_eq!(deliver(&mut b, now, &burst), 1);
    // Duplicates of the completed burst neither deliver again nor
    // count as data failures toward the penalty window.
    for _ in 0..40 {
        assert_eq!(deliver(&mut b, now, &burst), 0);
    }
    let fresh = seal_giant(&mut a, now, 0x5b);
    assert_eq!(
        deliver(&mut b, now, &fresh),
        1,
        "duplicates leave no failure penalty behind"
    );
}

#[test]
fn a_new_session_opens_a_fresh_burst_lane() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let old = seal_giant(&mut a, now, 0x5a);
    let old_id = burst_id(&old);
    let old_segments = segments_of(&old);
    let mut prefix = Vec::new();
    for segment in &old_segments[..old_segments.len() / 2] {
        prefix.extend_from_slice(segment);
    }
    assert_eq!(deliver(&mut b, now, &prefix), 0);

    // Re-handshake until the new session's burst id is numerically
    // older than the old lane's newest id: the fresh lane holds no
    // newest id of its own, so it accepts the older id as its first
    // burst — the two eras order their ids apart. The probability of
    // missing that ordering in 64 fresh sessions is negligible.
    let mut delivered = false;
    for attempt in 0..64u8 {
        let new_mac: Mac = [0x02, 0x11, 0x22, 0x33, 0x55, attempt];
        a.on_mac_change(now, new_mac);
        pump(&mut a, &mut b, now);
        for _ in a.drain_actions() {}
        for _ in b.drain_actions() {}
        let fresh = seal_giant(&mut a, now, 0x5b);
        let fresh_id = burst_id(&fresh);
        let backwards = fresh_id.wrapping_sub(old_id) >= 1 << 31;
        if fresh_id != old_id && backwards {
            assert_eq!(
                deliver(&mut b, now, &fresh),
                1,
                "the fresh session's burst opens despite an older id"
            );
            delivered = true;
            break;
        }
    }
    assert!(
        delivered,
        "a fresh burst id older than the old one appeared"
    );
}

#[test]
fn striped_bursts_recover_four_contiguous_losses_and_fail_five() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair_with_mtu(now, STRIPED_UNDERLAY_MTU);
    let burst = seal_giant(&mut a, now, 0x5a);
    assert_eq!(burst[1], 4, "a long burst uses the striped scheme");
    let segment_count = segments_of(&burst).len();
    assert_eq!(
        segment_count, 63,
        "fifty-nine data chunks and four parities"
    );
    let starts = [0, 1, 2, 3, 10, segment_count / 2, segment_count - 4];
    for start in starts {
        let burst = seal_giant(&mut a, now, 0x5a);
        assert_eq!(
            deliver_dropping_range(&mut b, now, &burst, start, 4),
            1,
            "the striped burst recovers the contiguous four-block at {start}"
        );
    }
    for start in [0, segment_count / 2, segment_count - 5] {
        let burst = seal_giant(&mut a, now, 0x5a);
        assert_eq!(
            deliver_dropping_range(&mut b, now, &burst, start, 5),
            0,
            "five contiguous losses exceed the striped parity at {start}"
        );
    }
    let intact = seal_giant(&mut a, now, 0x5b);
    assert_eq!(deliver(&mut b, now, &intact), 1);
}

#[test]
fn forged_segments_hold_no_place_and_pay_the_failure_count() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let burst = seal_giant(&mut a, now, 0x5a);
    // A segment whose header fails the session's segment key parses
    // as no burst, decrypts as no data, and counts as one failure of
    // the endpoint: thirty-two of them engage the penalty.
    let mut forged = burst[..WIRE_BUDGET].to_vec();
    forged[4] ^= 1;
    for _ in 0..32 {
        assert!(!delivers(&mut b, now, &forged));
    }
    // The penalty window: a burst datagram from the endpoint is
    // skipped like a data packet, and the tick ends the penalty.
    let burst = seal_giant(&mut a, now, 0x5a);
    assert!(!delivers(&mut b, now, &burst));
    b.on_tick(now + Duration::from_secs(2));
    let burst = seal_giant(&mut a, now + Duration::from_secs(2), 0x5a);
    assert!(delivers(&mut b, now + Duration::from_secs(2), &burst));
}

#[test]
fn a_burst_without_parity_carries_the_frame_and_loses_to_one_segment() {
    // The none profile spends the wire the plain packet pays: the
    // sixty-kilobyte frame rides as forty-two data segments with no
    // parity behind them, delivers whole merged and segment by
    // segment, and one lost segment costs the frame outright.
    let now = Instant::now();
    let (mut a, mut b) = warm_pair_under(now, 1500, mlan_core::burst::ParityProfile::None);
    let burst = seal_giant(&mut a, now, 0x5a);
    assert_eq!(burst[1], 0, "the burst carries no parity scheme");
    let segments = segments_of(&burst);
    assert_eq!(segments.len(), 42, "the data chunks travel alone");
    // One merged datagram, then every segment its own.
    assert_eq!(deliver(&mut b, now, &burst), 1);
    let burst = seal_giant(&mut a, now, 0x5b);
    let mut delivered = 0;
    for segment in segments_of(&burst) {
        delivered += deliver(&mut b, now, segment);
    }
    assert_eq!(delivered, 1, "the segment-a-piece burst delivers its frame");

    // No parity exists to rebuild a hole: one lost segment loses the
    // frame, and the next burst delivers untouched.
    let burst = seal_giant(&mut a, now, 0x5c);
    assert_eq!(
        deliver_dropping(&mut b, now, &burst, &[20]),
        0,
        "a single hole costs the frame without parity"
    );
    let intact = seal_giant(&mut a, now, 0x5d);
    assert_eq!(deliver(&mut b, now, &intact), 1);
}

#[test]
fn the_resilient_profile_takes_the_striped_form_at_every_size() {
    // The resilient profile trades wire for cover: the same sixty-
    // kilobyte frame that the adaptive mapping covers with two EVENODD
    // parities travels with four striped ones, and a short frame —
    // one the adaptive mapping gives a single XOR parity — takes the
    // striped form too. A contiguous block of four lost segments
    // recovers at either size; five exceed it.
    let now = Instant::now();
    let (mut a, mut b) = warm_pair_under(now, 1500, mlan_core::burst::ParityProfile::Resilient);
    // Fifty kilobytes: the largest payload whose four-parity burst
    // still fits the datagram budget at a 1500-byte underlay.
    let burst = seal_payload(&mut a, now, 50_000, 0x5a);
    assert_eq!(
        burst[1], 4,
        "the resilient burst carries the striped scheme"
    );
    let segment_count = segments_of(&burst).len();
    assert!(
        segment_count > 4,
        "the burst spans its parity and data segments"
    );
    for start in [0, 1, 2, segment_count / 2, segment_count - 4] {
        let burst = seal_payload(&mut a, now, 50_000, 0x5a);
        assert_eq!(
            deliver_dropping_range(&mut b, now, &burst, start, 4),
            1,
            "the resilient burst recovers the four-block at {start}"
        );
    }
    let burst = seal_payload(&mut a, now, 50_000, 0x5a);
    assert_eq!(
        deliver_dropping_range(&mut b, now, &burst, segment_count / 2, 5),
        0,
        "five contiguous losses exceed the striped parity"
    );
    // The short frame takes the striped form as well.
    let short = seal_payload(&mut a, now, 20_000, 0x5b);
    assert_eq!(
        short[1], 4,
        "the resilient profile stripses the short burst too"
    );
    assert_eq!(deliver(&mut b, now, &short), 1);
    let short = seal_payload(&mut a, now, 20_000, 0x5b);
    assert_eq!(
        deliver_dropping_range(&mut b, now, &short, 4, 4),
        1,
        "a four-block of the short resilient burst recovers"
    );
    let intact = seal_payload(&mut a, now, 50_000, 0x5c);
    assert_eq!(deliver(&mut b, now, &intact), 1);
}

#[test]
fn bursts_in_flight_survive_the_rekey_that_supersedes_them() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);

    // One burst under the established session, held in flight across
    // the rekey the way a lossy or reordering path holds it.
    let old_burst = seal_giant(&mut a, now, 0x5b);
    // The rekey timer of the session's initiator fires and the
    // handshake completes: B installs the fresh session as the
    // responder, and the burst lane of the replaced session rotates
    // with it.
    let later = now + Duration::from_secs(3601);
    a.on_tick(later);
    pump(&mut a, &mut b, later);
    // The held burst arrives behind the fresh session: its runs
    // verify under the replaced session's segment key, reassemble
    // through its lane, and open at the counter its id names there.
    assert!(
        delivers(&mut b, later, &old_burst),
        "the burst of the replaced session reassembles through its lane"
    );
    // A burst the fresh session seals crosses through the fresh lane.
    let fresh_burst = seal_giant(&mut a, later, 0x5c);
    assert!(delivers(&mut b, later, &fresh_burst));
}

#[test]
fn one_datagram_holds_runs_of_both_sessions_of_a_rekey() {
    // The no-parity profile: nothing rebuilds a silently dropped
    // chunk, so the run disambiguation alone carries both frames.
    let now = Instant::now();
    let (mut a, mut b) = warm_pair_under(now, 1500, mlan_core::burst::ParityProfile::None);
    let old_burst = seal_giant(&mut a, now, 0x5b);
    let later = now + Duration::from_secs(3601);
    a.on_tick(later);
    pump(&mut a, &mut b, later);
    let fresh_burst = seal_giant(&mut a, later, 0x5c);

    // A datagram the receive offload merges across the switch: the
    // tail run of the replaced session's burst and the head run of
    // the fresh one, concatenated. Each run stores under the key that
    // verified it, and neither run completes a burst yet.
    let old_segments = segments_of(&old_burst);
    let fresh_segments = segments_of(&fresh_burst);
    let mut merged = old_segments[old_segments.len() - 1].to_vec();
    merged.extend_from_slice(fresh_segments[0]);
    assert_eq!(deliver(&mut b, later, &merged), 0);

    // The rest of each burst completes its own window in its own
    // lane, and both frames cross.
    let mut old_rest = Vec::new();
    for segment in &old_segments[..old_segments.len() - 1] {
        old_rest.extend_from_slice(segment);
    }
    assert_eq!(deliver(&mut b, later, &old_rest), 1);
    let mut fresh_rest = Vec::new();
    for segment in &fresh_segments[1..] {
        fresh_rest.extend_from_slice(segment);
    }
    assert_eq!(deliver(&mut b, later, &fresh_rest), 1);
}

#[test]
fn the_metrics_snapshot_states_the_reassembly_counters() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    // One burst whole, one the parity rebuilds, and one segment of
    // the completed burst again: the snapshot states each cause.
    let whole = seal_giant(&mut a, now, 0x5a);
    assert_eq!(deliver(&mut b, now, &whole), 1);
    let recovered = seal_giant(&mut a, now, 0x5b);
    assert_eq!(deliver_dropping(&mut b, now, &recovered, &[2]), 1);
    let duplicate = segments_of(&whole)[0].to_vec();
    assert_eq!(deliver(&mut b, now, &duplicate), 0);

    let metrics = b.reassembly_counters();
    assert_eq!(metrics.len(), 1, "one configured peer");
    assert_eq!(metrics[0].0, a.identity());
    let counters = metrics[0].1;
    assert_eq!(counters.reassembled, 2);
    assert_eq!(counters.recovered, 1);
    assert_eq!(counters.duplicates, 1);
    assert_eq!(counters.open, 0, "both windows completed");
}
