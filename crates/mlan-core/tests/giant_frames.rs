//! Giant-path loss behaviour: a sealed giant frame travels as one
//! segmented burst, so the receiver reassembles it from whatever runs
//! of segments arrive and recovers any single lost segment through
//! the parity.
//!
//! The tests simulate the receiver's UDP-GRO view: consecutive
//! surviving segments arrive merged into one datagram each, the loss
//! splitting the burst into a prefix run and a suffix run, and a
//! path that merges nothing delivers every segment as its own
//! datagram.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use mlan_core::crypto::NodeSecrets;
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

fn node_config(port: u16, address: Ipv4Addr, peer: PeerConfig) -> NodeConfig {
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
            mtu: 1500,
            giant: true,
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

/// Two engines with established sessions in both directions.
fn warm_pair(now: Instant) -> (Engine, Engine) {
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
        node_config(ADDR_A.port(), V4_A, peer_of_a),
        secrets_a,
        MAC_A,
    )
    .expect("engine A");
    let mut b = Engine::new(
        node_config(ADDR_B.port(), V4_B, peer_of_b),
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

/// Seal one giant Ethernet frame from A and return the burst the
/// underlay socket would segment. Every burst carries its own payload
/// so the tests tell their deliveries apart.
fn seal_giant(a: &mut Engine, now: Instant, fill: u8) -> Vec<u8> {
    let giant = frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, &vec![fill; 60_000]);
    a.on_tap_frame(now, &giant, VnetHeader::ZERO);
    a.drain_actions()
        .find_map(|action| match action {
            Action::SendPacket { bytes, .. } => Some(bytes),
            _ => None,
        })
        .expect("the giant frame is sealed")
}

/// The wire segments of one burst: the stride-sized pieces the
/// kernel's UDP-GSO split builds, the last one short.
fn segments_of(burst: &[u8]) -> Vec<&[u8]> {
    burst.chunks(WIRE_BUDGET).collect()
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
fn any_single_lost_segment_is_recovered() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    // Lose one segment at a time — the parity at the head, the first
    // and last data segments, and the middle — and feed what the
    // receive offload would hand over: the prefix run and the suffix
    // run of the surviving segments, each merged into one datagram.
    let burst = seal_giant(&mut a, now, 0x5a);
    let segments = segments_of(&burst);
    let drops = [
        0,
        1,
        segments.len() / 2,
        segments.len() - 2,
        segments.len() - 1,
    ];
    for &drop in &drops {
        let burst = seal_giant(&mut a, now, 0x5a);
        let segments = segments_of(&burst);
        let mut prefix = Vec::new();
        for segment in &segments[..drop] {
            prefix.extend_from_slice(segment);
        }
        let mut suffix = Vec::new();
        for segment in &segments[drop + 1..] {
            suffix.extend_from_slice(segment);
        }
        let mut delivered = deliver(&mut b, now, &suffix);
        delivered += deliver(&mut b, now, &prefix);
        assert_eq!(
            delivered,
            1,
            "the burst survives the loss of segment {drop} of {}",
            segments.len()
        );
    }

    // The loss of the parity segment alone costs nothing: every data
    // segment is there.
    let burst = seal_giant(&mut a, now, 0x5a);
    let mut without_parity = Vec::new();
    for segment in &segments_of(&burst)[1..] {
        without_parity.extend_from_slice(segment);
    }
    assert_eq!(deliver(&mut b, now, &without_parity), 1);
}

#[test]
fn two_lost_segments_lose_the_frame_and_leave_no_state_behind() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let burst = seal_giant(&mut a, now, 0x5a);
    let segments = segments_of(&burst);
    // The first two segments — the parity and the first data chunk —
    // are lost; the rest arrives as one suffix run.
    let mut suffix = Vec::new();
    for segment in &segments[2..] {
        suffix.extend_from_slice(segment);
    }
    assert!(!delivers(&mut b, now, &suffix));
    // The reassembly waits for the missing chunks until the tick
    // drops it; nothing it holds keeps a later burst from landing.
    b.on_tick(now + Duration::from_secs(3));
    let intact = seal_giant(&mut a, now + Duration::from_secs(3), 0x5b);
    assert!(delivers(&mut b, now + Duration::from_secs(3), &intact));
}

#[test]
fn stragglers_complete_a_burst_across_datagrams() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    // The burst arrives in three pieces, none whole alone: the last
    // three segments, the middle of the burst, and the first three —
    // the parity and the first two data chunks. The pieces arrive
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
fn the_reassembly_holds_a_bounded_number_of_bursts() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    // Four bursts wait incomplete — only their prefixes arrive — and
    // a fifth completes on arrival, evicting the oldest waiter.
    let mut prefixes = Vec::new();
    for fill in 0x5a..=0x5d {
        let burst = seal_giant(&mut a, now, fill);
        let segments = segments_of(&burst);
        let mut prefix = Vec::new();
        for segment in &segments[..segments.len() / 2] {
            prefix.extend_from_slice(segment);
        }
        prefixes.push((burst, prefix));
    }
    for (_, prefix) in &prefixes {
        assert!(!delivers(&mut b, now, prefix));
    }
    let fifth = seal_giant(&mut a, now, 0x64);
    assert!(delivers(&mut b, now, &fifth));
    // The completions of the waiting bursts: the oldest was evicted
    // by the fifth, so its stragglers rebuild only a partial
    // assembly and deliver nothing; the other three complete.
    for (position, (burst, prefix)) in prefixes.iter().enumerate() {
        let segments = segments_of(burst);
        let mut suffix = Vec::new();
        for segment in &segments[segments.len() / 2..] {
            suffix.extend_from_slice(segment);
        }
        let _ = prefix;
        let delivered = delivers(&mut b, now, &suffix);
        assert_eq!(
            delivered,
            position != 0,
            "only the evicted oldest fails to complete"
        );
    }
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
