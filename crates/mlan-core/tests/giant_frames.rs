//! Giant-path loss behaviour: one sealed giant frame travels as one
//! UDP-GSO datagram, and losing any of its segments leaves only partial
//! datagrams that fail authentication, so the whole frame is lost.
//!
//! The test simulates the receiver's UDP-GRO view: segments before and
//! after a gap arrive as separate partial datagrams, and the original
//! frame only arrives when every segment survives.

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

/// Seal one giant Ethernet frame from A and return the data packet the
/// underlay would segment.
fn seal_giant(a: &mut Engine, now: Instant) -> Vec<u8> {
    let giant = frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, &vec![0x5au8; 60_000]);
    a.on_tap_frame(now, &giant, VnetHeader::ZERO);
    a.drain_actions()
        .find_map(|action| match action {
            Action::SendPacket { bytes, .. } => Some(bytes),
            _ => None,
        })
        .expect("the giant frame is sealed")
}

/// Feed one datagram to B and report whether it wrote a frame.
fn delivers(b: &mut Engine, now: Instant, bytes: &[u8]) -> bool {
    let mut buffer = bytes.to_vec();
    b.on_udp_packet(now, ADDR_A, &mut buffer);
    b.drain_actions()
        .any(|action| matches!(action, Action::WriteFrame { .. }))
}

#[test]
fn a_giant_frame_needs_every_udp_gso_segment() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let sealed = seal_giant(&mut a, now);
    let segments: Vec<&[u8]> = sealed.chunks(WIRE_BUDGET).collect();
    assert!(
        segments.len() > 2,
        "the giant frame spans many wire segments: {}",
        segments.len()
    );

    // Every segment present: one datagram, one delivered frame.
    assert!(delivers(&mut b, now, &sealed));

    // Drop one segment at the start, the middle and the end: the
    // surviving bytes arrive as partial datagrams (the prefix and the
    // suffix of what UDP-GRO would have merged), and neither opens.
    let drops = [
        0,
        1,
        segments.len() / 2,
        segments.len() - 2,
        segments.len() - 1,
    ];
    for &drop in &drops {
        let sealed = seal_giant(&mut a, now);
        let segments: Vec<&[u8]> = sealed.chunks(WIRE_BUDGET).collect();
        let mut prefix = Vec::new();
        for segment in &segments[..drop] {
            prefix.extend_from_slice(segment);
        }
        let mut suffix = Vec::new();
        for segment in &segments[drop + 1..] {
            suffix.extend_from_slice(segment);
        }
        if !prefix.is_empty() {
            assert!(
                !delivers(&mut b, now, &prefix),
                "a prefix missing segment {drop} opens"
            );
        }
        if !suffix.is_empty() {
            assert!(
                !delivers(&mut b, now, &suffix),
                "a suffix missing segment {drop} opens"
            );
        }
    }

    // The next intact giant frame still arrives: a loss leaves no
    // session state behind, only the lost frame.
    let intact = seal_giant(&mut a, now);
    assert!(delivers(&mut b, now, &intact));
}

#[test]
fn two_lost_segments_leave_only_an_unopenable_middle() {
    let now = Instant::now();
    let (mut a, mut b) = warm_pair(now);
    let sealed = seal_giant(&mut a, now);
    let segments: Vec<&[u8]> = sealed.chunks(WIRE_BUDGET).collect();
    let mut middle = Vec::new();
    for segment in &segments[2..segments.len() - 2] {
        middle.extend_from_slice(segment);
    }
    assert!(!middle.is_empty());
    assert!(!delivers(&mut b, now, &middle));
}
