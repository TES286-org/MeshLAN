//! Protocol tests that drive two engines against each other.
//!
//! Each test builds two nodes with key material, wires their actions
//! together as if a UDP socket delivered every packet, and asserts the
//! protocol behaviour specified in `docs/PROTOCOL.md`: lazy sessions,
//! frame exchange, roaming, replay suppression, crossed initiations,
//! and neighbour discovery replacement.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use mlan_core::crypto::NodeSecrets;
use mlan_core::frame::{
    self, VnetHeader, ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_IPV6, VNET_F_NEEDS_CSUM,
};
use mlan_core::{
    Action, Engine, InterfaceConfig, IpNet, Mac, NodeConfig, PeerConfig, SessionConfig,
    UnderlayConfig,
};

const MAC_A: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
const MAC_B: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
const MAC_C: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x03];
const VNET_ZERO: VnetHeader = VnetHeader::ZERO;
const ADDR_A: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4700);
const ADDR_B: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4701);
const ADDR_A_V6: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 4700);
const ADDR_C: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4702);
const ADDR_B_V6: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 4701);
const V4_A: Ipv4Addr = Ipv4Addr::new(192, 168, 77, 1);
const V4_B: Ipv4Addr = Ipv4Addr::new(192, 168, 77, 2);
const V4_C: Ipv4Addr = Ipv4Addr::new(192, 168, 77, 3);
const V6_A: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
const V6_B: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);

fn node_config(
    binds: Vec<IpAddr>,
    addresses: Vec<IpNet>,
    port: u16,
    peers: Vec<PeerConfig>,
) -> NodeConfig {
    NodeConfig {
        interface: InterfaceConfig {
            name: "mlan0".into(),
            mac: None,
            mtu: 0,
            offload: false,
            addresses,
        },
        underlay: UnderlayConfig {
            bind: binds,
            port,
            mtu: 1500,
            giant: false,
            parity: mlan_core::burst::ParityProfile::Adaptive,
        },
        session: SessionConfig {
            handshake_period: Duration::from_secs(30),
            retry_period: Duration::from_secs(5),
            retry_max: 4,
        },
        peers,
    }
}

fn peer_config(id: [u8; 32], kem: Vec<u8>, endpoint: Option<SocketAddr>) -> PeerConfig {
    PeerConfig { id, kem, endpoint }
}

fn v4_net(addr: Ipv4Addr) -> IpNet {
    IpNet {
        addr: IpAddr::V4(addr),
        prefix: 24,
    }
}

fn v6_net(addr: Ipv6Addr) -> IpNet {
    IpNet {
        addr: IpAddr::V6(addr),
        prefix: 64,
    }
}

/// Two engines wired as if one UDP socket pair delivered every packet.
///
/// `frames_to_a` collects the frames A writes to its own TAP device,
/// and `frames_to_b` the frames B writes to its own.
struct Pair {
    a: Engine,
    b: Engine,
    /// The underlay address A's packets arrive from, as B sees them.
    from_a: SocketAddr,
    /// The underlay address B's packets arrive from, as A sees them.
    from_b: SocketAddr,
    frames_to_a: Vec<Vec<u8>>,
    frames_to_b: Vec<Vec<u8>>,
    neighbors_a: Vec<(IpAddr, Mac)>,
    neighbors_b: Vec<(IpAddr, Mac)>,
    now: Instant,
}

impl Pair {
    /// A pair that runs over the IPv4 loopback underlay.
    fn build() -> Pair {
        Pair::build_over(ADDR_A, ADDR_B)
    }

    /// A pair whose engines send from `from_a` and `from_b`, over
    /// either underlay family.
    fn build_over(from_a: SocketAddr, from_b: SocketAddr) -> Pair {
        let binds = match from_a.ip() {
            IpAddr::V4(_) => vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            IpAddr::V6(_) => vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
        };
        let secrets_a = NodeSecrets::generate();
        let secrets_b = NodeSecrets::generate();
        let id_a = secrets_a.identity();
        let kem_a = secrets_a.kem_public().to_vec();
        let id_b = secrets_b.identity();
        let kem_b = secrets_b.kem_public().to_vec();
        let config_a = node_config(
            binds.clone(),
            vec![v4_net(V4_A), v6_net(V6_A)],
            from_a.port(),
            vec![peer_config(id_b, kem_b, Some(from_b))],
        );
        let config_b = node_config(
            binds,
            vec![v4_net(V4_B), v6_net(V6_B)],
            from_b.port(),
            vec![peer_config(id_a, kem_a, None)],
        );
        let a = Engine::new(config_a, secrets_a, MAC_A).expect("engine A");
        let b = Engine::new(config_b, secrets_b, MAC_B).expect("engine B");
        Pair {
            a,
            b,
            from_a,
            from_b,
            frames_to_a: Vec::new(),
            frames_to_b: Vec::new(),
            neighbors_a: Vec::new(),
            neighbors_b: Vec::new(),
            now: Instant::now(),
        }
    }

    /// Drain A's buffered actions: packets go to B, frames land on A's
    /// own TAP device, neighbour entries land in A's own kernel.
    fn drain_a(&mut self) {
        for action in self.a.take_actions() {
            match action {
                Action::SendPacket { mut bytes, .. } => {
                    self.b.on_udp_packet(self.now, self.from_a, &mut bytes);
                }
                Action::WriteFrame { frame, .. } => self.frames_to_a.push(frame),
                Action::InstallNeighbor { ip, mac } => self.neighbors_a.push((ip, mac)),
                Action::RemoveNeighbor { .. } => {}
            }
        }
    }

    /// Drain B's buffered actions: packets go to A, frames land on B's
    /// own TAP device, neighbour entries land in B's own kernel.
    fn drain_b(&mut self) {
        for action in self.b.take_actions() {
            match action {
                Action::SendPacket { mut bytes, .. } => {
                    self.a.on_udp_packet(self.now, self.from_b, &mut bytes);
                }
                Action::WriteFrame { frame, .. } => self.frames_to_b.push(frame),
                Action::InstallNeighbor { ip, mac } => self.neighbors_b.push((ip, mac)),
                Action::RemoveNeighbor { .. } => {}
            }
        }
    }

    /// Drain B's buffered actions the way `drain_b` does, except the
    /// underlay packets stay undelivered: the caller collects them, as
    /// a lossy path would hold them, and replays them when it chooses.
    fn drain_b_holding(&mut self) -> Vec<Vec<u8>> {
        let mut held = Vec::new();
        for action in self.b.take_actions() {
            match action {
                Action::SendPacket { bytes, .. } => held.push(bytes),
                Action::WriteFrame { frame, .. } => self.frames_to_b.push(frame),
                Action::InstallNeighbor { ip, mac } => self.neighbors_b.push((ip, mac)),
                Action::RemoveNeighbor { .. } => {}
            }
        }
        held
    }

    /// Run both engines until neither buffers anything.
    fn pump(&mut self) {
        for _ in 0..16 {
            self.now += Duration::from_millis(1);
            self.a.on_tick(self.now);
            self.b.on_tick(self.now);
            self.drain_a();
            self.drain_b();
        }
    }

    /// Inject a frame onto A's TAP device.
    fn tap_a(&mut self, frame_bytes: &[u8]) {
        self.a.on_tap_frame(self.now, frame_bytes, VNET_ZERO);
    }

    /// Inject a frame onto B's TAP device.
    fn tap_b(&mut self, frame_bytes: &[u8]) {
        self.b.on_tap_frame(self.now, frame_bytes, VNET_ZERO);
    }

    /// Inject a frame with offload metadata onto A's TAP device.
    fn tap_a_vnet(&mut self, frame_bytes: &[u8], vnet: VnetHeader) {
        self.a.on_tap_frame(self.now, frame_bytes, vnet);
    }

    /// Extract the packets A would send, in order.
    fn outbound_a(&mut self) -> Vec<(SocketAddr, Vec<u8>)> {
        self.a
            .take_actions()
            .into_iter()
            .filter_map(|action| match action {
                Action::SendPacket { to, bytes } => Some((to, bytes)),
                _ => None,
            })
            .collect()
    }
}

fn data_frame(dst: Mac, src: Mac, payload: &[u8]) -> Vec<u8> {
    frame::build(dst, src, ETHERTYPE_IPV4, payload)
}

/// Assert that a written frame carries `payload` followed by zero
/// padding up to the 60-byte minimum Ethernet frame size.
fn assert_frame_payload(frame_bytes: &[u8], payload: &[u8]) {
    let view = frame::parse(frame_bytes).expect("a well-formed frame");
    let min_payload = frame::MIN_FRAME_LEN - frame::ETH_HEADER_LEN;
    assert_eq!(view.payload.len(), payload.len().max(min_payload));
    assert_eq!(&view.payload[..payload.len()], payload);
    assert!(view.payload[payload.len()..].iter().all(|&b| b == 0));
}

fn establish_session(pair: &mut Pair) {
    // A frame from the kernel pushes A to initiate lazily.
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"hello"));
    pair.pump();
    assert!(
        pair.a.session_established(&pair.b.identity()),
        "A should hold a session with B"
    );
    assert!(
        pair.b.session_established(&pair.a.identity()),
        "B should hold a session with A"
    );
}

#[test]
fn idle_engines_stay_silent() {
    let mut pair = Pair::build();
    pair.pump();
    assert!(pair.a.take_actions().is_empty());
    assert!(pair.b.take_actions().is_empty());
}

#[test]
fn lazy_establishment_and_frame_exchange() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // The frame that started the exchange was dropped: only the
    // handshake happened, and the kernel retransmission model says the
    // caller sends again.
    assert_eq!(pair.frames_to_b.len(), 0, "no frame crossed yet");

    // Neighbour facts crossed in both directions.
    assert_eq!(
        pair.a.neighbor_of(&pair.b.identity()),
        Some((Some(MAC_B), vec![IpAddr::V4(V4_B), IpAddr::V6(V6_B)]))
    );
    assert_eq!(
        pair.b.neighbor_of(&pair.a.identity()),
        Some((Some(MAC_A), vec![IpAddr::V4(V4_A), IpAddr::V6(V6_A)]))
    );
    assert!(pair.neighbors_a.contains(&(IpAddr::V6(V6_B), MAC_B)));
    assert!(pair.neighbors_b.contains(&(IpAddr::V6(V6_A), MAC_A)));

    // Now the frame goes through.
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"hello"));
    let packets = pair.outbound_a();
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].0, ADDR_B);
    let (_, mut packet) = packets.into_iter().next().unwrap();
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut packet);
    pair.drain_b();

    assert_eq!(pair.frames_to_b.len(), 1);
    let view = frame::parse(&pair.frames_to_b[0]).unwrap();
    assert_eq!(view.dst, MAC_B);
    assert_eq!(view.src, MAC_A);
    assert_eq!(view.ethertype, ETHERTYPE_IPV4);
    assert_frame_payload(&pair.frames_to_b[0], b"hello");

    // And back.
    pair.b
        .on_tap_frame(pair.now, &data_frame(MAC_A, MAC_B, b"reply"), VNET_ZERO);
    pair.drain_b();
    pair.drain_a();
    assert_eq!(pair.frames_to_a.len(), 1);
    let view = frame::parse(&pair.frames_to_a[0]).unwrap();
    assert_eq!(view.src, MAC_B);
    assert_frame_payload(&pair.frames_to_a[0], b"reply");
}

#[test]
fn ethernet_padding_and_fcs_do_not_cross_the_underlay() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // A valid IPv4 packet of total length 28: 20 header bytes and 8
    // data bytes. The kernel's frame pads it to 60 bytes and an
    // interface may append a trailing FCS.
    let mut ip_packet = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0];
    ip_packet.extend_from_slice(&V4_A.octets());
    ip_packet.extend_from_slice(&V4_B.octets());
    ip_packet.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let mut padded = data_frame(MAC_B, MAC_A, &ip_packet);
    padded.resize(frame::MIN_FRAME_LEN, 0);
    padded.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

    pair.tap_a(&padded);
    let packets = pair.outbound_a();
    assert_eq!(packets.len(), 1);
    let (_, mut packet) = packets.into_iter().next().unwrap();
    // The sealed packet carries only the EtherType, the 28-byte IPv4
    // packet, and the GCM tag: no Ethernet padding or FCS.
    assert_eq!(packet.len(), 2 + ip_packet.len() + 16);

    pair.b.on_udp_packet(pair.now, ADDR_A, &mut packet);
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), 1);
    let written = &pair.frames_to_b[0];
    assert_eq!(written.len(), frame::MIN_FRAME_LEN);
    let view = frame::parse(written).expect("a well-formed frame");
    assert_eq!(view.dst, MAC_B);
    assert_eq!(view.src, MAC_A);
    assert_eq!(&view.payload[..ip_packet.len()], ip_packet);
    assert!(view.payload[ip_packet.len()..].iter().all(|&b| b == 0));
}

#[test]
fn tampered_and_foreign_packets_are_dropped() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    pair.tap_a(&data_frame(MAC_B, MAC_A, b"hello"));
    let packets = pair.outbound_a();
    let (_, mut packet) = packets.into_iter().next().unwrap();

    // Flip one payload byte: the tag rejects it, nothing is written.
    let mut corrupted = packet.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0x01;
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut corrupted);
    pair.drain_b();
    assert!(pair.b.take_actions().is_empty());
    assert_eq!(pair.frames_to_b.len(), 0, "no frame crossed yet");

    // The intact packet still delivers.
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut packet);
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), 1);
}

#[test]
fn reordered_packets_arrive_and_replays_are_dropped() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // Collect three packets from A, counters 0, 1, 2.
    let mut packets = Vec::new();
    for i in 0..3 {
        let message = format!("message {i}");
        pair.tap_a(&data_frame(MAC_B, MAC_A, message.as_bytes()));
        packets.push(pair.outbound_a().remove(0).1);
    }

    // Deliver them in the order 1, 0, 2. The in-place decrypt
    // consumes the buffer it accepts: keep a pristine copy of the
    // ciphertext for the replay below, the way the wire delivers a
    // duplicate.
    let mut replay = packets[0].clone();
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut packets[1]);
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut packets[0]);
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut packets[2]);
    pair.drain_b();

    let expected: [&[u8]; 3] = [b"message 1", b"message 0", b"message 2"];
    for (frame_bytes, payload) in pair.frames_to_b.iter().zip(expected) {
        assert_frame_payload(frame_bytes, payload);
    }

    // A replayed packet is dropped: the counter window marked the
    // counter its first delivery accepted, and no candidate names it
    // again. The replay writes no frame and costs one window walk.
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut replay);
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), 3);
}

#[test]
fn a_gap_beyond_the_window_drops_the_packet() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // A sends 70 packets; only the first and the last are delivered.
    let mut first = None;
    let mut last = None;
    for i in 0..70 {
        let message = format!("packet {i}");
        pair.tap_a(&data_frame(MAC_B, MAC_A, message.as_bytes()));
        let packet = pair.outbound_a().remove(0).1;
        if i == 0 {
            first = Some(packet);
        } else if i == 69 {
            last = Some(packet);
        }
    }
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut first.unwrap());
    pair.drain_b();
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut last.unwrap());
    pair.drain_b();
    // The last packet is 69 counters ahead: beyond the forward window.
    assert_eq!(pair.frames_to_b.len(), 1);
}

#[test]
fn roaming_updates_the_endpoint_only_via_a_handshake() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // B moves to a new underlay address and re-handshakes from it.
    // A initiated the session, so A rekeys at the period and B at
    // twice it; wait long enough for B's timer.
    let new_b: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5999);
    pair.now += Duration::from_secs(61);
    pair.a.on_tick(pair.now);
    pair.b.on_tick(pair.now);

    // Drain A's rekey initiation first so it does not interfere.
    pair.drain_a();

    let mut initiation = None;
    for action in pair.b.take_actions() {
        if let Action::SendPacket { to, bytes } = action {
            assert_eq!(to, ADDR_A);
            initiation = Some(bytes);
        }
    }
    let mut initiation = initiation.expect("B re-handshakes after its timer");
    // Deliver as if it arrived from B's new address.
    pair.a.on_udp_packet(pair.now, new_b, &mut initiation);
    let mut responses = Vec::new();
    for action in pair.a.take_actions() {
        if let Action::SendPacket { to, bytes } = action {
            assert_eq!(to, new_b, "the response follows the new address");
            responses.push(bytes);
        }
    }
    // Deliver the response to B as if from its new address; B matches
    // it by token.
    for mut bytes in responses {
        pair.b.on_udp_packet(pair.now, new_b, &mut bytes);
    }
    assert!(pair.a.session_established(&pair.b.identity()));
    assert_eq!(pair.a.endpoint_of(&pair.b.identity()), Some(new_b));

    // Data now travels to the new address.
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"after-roam"));
    let packets = pair.outbound_a();
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].0, new_b);
}

#[test]
fn sessions_run_over_an_ipv6_underlay() {
    let mut pair = Pair::build_over(ADDR_A_V6, ADDR_B_V6);
    establish_session(&mut pair);

    pair.tap_a(&data_frame(MAC_B, MAC_A, b"v6 underlay"));
    let packets = pair.outbound_a();
    assert_eq!(packets.len(), 1);
    assert_eq!(
        packets[0].0, ADDR_B_V6,
        "the packet targets the v6 endpoint"
    );
    let (_, mut packet) = packets.into_iter().next().unwrap();
    pair.b.on_udp_packet(pair.now, ADDR_A_V6, &mut packet);
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), 1);
    assert_frame_payload(&pair.frames_to_b[0], b"v6 underlay");
}

#[test]
fn roaming_across_families_moves_the_endpoint() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // B moves to an IPv6 underlay address and re-handshakes from it;
    // A initiated the session, so A rekeys at the period and B at
    // twice it; wait long enough for B's timer.
    let new_b: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5999);
    pair.now += Duration::from_secs(61);
    pair.a.on_tick(pair.now);
    pair.b.on_tick(pair.now);
    pair.drain_a();

    let mut initiation = None;
    for action in pair.b.take_actions() {
        if let Action::SendPacket { to, bytes } = action {
            assert_eq!(to, ADDR_A);
            initiation = Some(bytes);
        }
    }
    let mut initiation = initiation.expect("B re-handshakes after its timer");
    // Deliver as if it arrived from B's new IPv6 address.
    pair.a.on_udp_packet(pair.now, new_b, &mut initiation);
    let mut responses = Vec::new();
    for action in pair.a.take_actions() {
        if let Action::SendPacket { to, bytes } = action {
            assert_eq!(to, new_b, "the response follows the new address");
            responses.push(bytes);
        }
    }
    for mut bytes in responses {
        pair.b.on_udp_packet(pair.now, new_b, &mut bytes);
    }
    assert!(pair.a.session_established(&pair.b.identity()));
    assert_eq!(pair.a.endpoint_of(&pair.b.identity()), Some(new_b));

    // Data now travels to the address of the new family.
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"after-roam"));
    let packets = pair.outbound_a();
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].0, new_b);
}

#[test]
fn a_replayed_initiation_is_suppressed() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // Capture the initiation of a first rekey.
    pair.now += Duration::from_secs(31);
    pair.a.on_tick(pair.now);
    let mut initiation = pair
        .outbound_a()
        .into_iter()
        .find_map(|(_, bytes)| (bytes[0] == 0x01).then_some(bytes))
        .expect("rekey initiation");

    // Deliver it, and let the handshake finish.
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut initiation);
    for action in pair.b.take_actions() {
        if let Action::SendPacket { mut bytes, .. } = action {
            pair.a.on_udp_packet(pair.now, ADDR_B, &mut bytes);
        }
    }
    // The keepalive of the fresh session crosses and consumes.
    pair.drain_a();

    // A second rekey supersedes the first: the token cache holds both
    // tokens, and the current session answers to the second one only.
    pair.now += Duration::from_secs(31);
    pair.a.on_tick(pair.now);
    pair.pump();

    // The replay of the first initiation names a session neither side
    // holds. The token cache drops it, and nothing crosses.
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut initiation);
    assert!(pair.b.take_actions().is_empty());
}

#[test]
fn crossed_initiations_converge_on_the_lower_token() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // Force both sides to initiate at the same moment: A rekeys at
    // the period, B at twice it.
    pair.now += Duration::from_secs(61);
    pair.a.on_tick(pair.now);
    pair.b.on_tick(pair.now);

    let mut init_a = pair
        .outbound_a()
        .into_iter()
        .map(|(_, bytes)| bytes)
        .next()
        .expect("A initiates");
    let mut init_b = pair
        .b
        .take_actions()
        .into_iter()
        .find_map(|action| match action {
            Action::SendPacket { bytes, .. } => Some(bytes),
            _ => None,
        })
        .expect("B initiates");

    // Cross them.
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut init_a);
    pair.a.on_udp_packet(pair.now, ADDR_B, &mut init_b);

    // Deliver whatever responses and follow-ups were produced.
    for _ in 0..4 {
        pair.drain_a();
        pair.drain_b();
    }

    assert!(
        pair.a.session_established(&pair.b.identity()),
        "A converges after crossed initiations"
    );
    assert!(
        pair.b.session_established(&pair.a.identity()),
        "B converges after crossed initiations"
    );

    // Data flows on the surviving session.
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"crossed"));
    let packets = pair.outbound_a();
    assert_eq!(packets.len(), 1);
    let (_, mut packet) = packets.into_iter().next().unwrap();
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut packet);
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), 1);
}

#[test]
fn a_rekey_keeps_delivering_frames_in_flight_under_the_replaced_session() {
    let mut pair = Pair::build();
    establish_session(&mut pair);
    pair.frames_to_b.clear();

    // The rekey timer of the session's initiator fires while B still
    // holds the old session. The initiation and a frame A seals right
    // after it travel together, and B must install the fresh session
    // without losing the frame that follows it under the replaced
    // keys.
    pair.now += Duration::from_secs(31);
    pair.a.on_tick(pair.now);
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"during the switch"));
    pair.drain_a();
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), 1, "the in-flight frame delivers");
    assert_frame_payload(&pair.frames_to_b[0], b"during the switch");

    // The frames after the response travel under the fresh session
    // and deliver as well.
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"after the switch"));
    pair.drain_a();
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), 2);
    assert_frame_payload(&pair.frames_to_b[1], b"after the switch");
}

#[test]
fn a_rekey_at_line_rate_engages_no_failure_penalty() {
    let mut pair = Pair::build();
    establish_session(&mut pair);
    pair.frames_to_b.clear();

    // The frames A seals under the replaced session while the rekey
    // handshake crosses deliver at any rate, so the switch spends
    // none of the endpoint's failure allowance. A penalty window
    // would drop the traffic of the fresh session for a full second
    // after the switch; the frame below crosses well inside that
    // window.
    pair.now += Duration::from_secs(31);
    pair.a.on_tick(pair.now);
    // More frames than the failure allowance holds, every one sealed
    // under the replaced session while the initiation is in flight.
    for _ in 0..48 {
        pair.tap_a(&data_frame(MAC_B, MAC_A, b"line rate"));
    }
    pair.drain_a();
    pair.drain_b();
    assert_eq!(
        pair.frames_to_b.len(),
        48,
        "every frame of the replaced session delivers"
    );

    pair.now += Duration::from_millis(100);
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"fresh keys"));
    pair.drain_a();
    pair.drain_b();
    assert_eq!(
        pair.frames_to_b.len(),
        49,
        "the fresh session crosses inside a penalty window"
    );
    assert_frame_payload(&pair.frames_to_b[48], b"fresh keys");
}

#[test]
fn the_replaced_session_retires_at_the_end_of_the_overlap() {
    let mut pair = Pair::build();
    establish_session(&mut pair);
    pair.frames_to_b.clear();

    // The response of a rekey crosses a path that loses it: A keeps
    // sealing under the replaced session, and B delivers those frames
    // through its copy of the session for as long as the receive
    // overlap holds it.
    pair.now += Duration::from_secs(31);
    pair.a.on_tick(pair.now);
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"inside the overlap"));
    pair.drain_a();
    let held = pair.drain_b_holding();
    assert_eq!(pair.frames_to_b.len(), 1);
    assert_frame_payload(&pair.frames_to_b[0], b"inside the overlap");

    // Past the overlap the replaced session is gone: a frame under it
    // opens nothing at B.
    pair.now += Duration::from_secs(51);
    pair.b.on_tick(pair.now);
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"past the overlap"));
    pair.drain_a();
    pair.drain_b_holding();
    assert_eq!(
        pair.frames_to_b.len(),
        1,
        "the retired session opens nothing"
    );

    // The held response replays, the switch completes, and traffic
    // crosses under the fresh session.
    for mut bytes in held {
        pair.a.on_udp_packet(pair.now, pair.from_b, &mut bytes);
    }
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"after the rekey completes"));
    pair.drain_a();
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), 2);
    assert_frame_payload(&pair.frames_to_b[1], b"after the rekey completes");
}

#[test]
fn the_responder_seals_under_the_replaced_session_until_confirmed() {
    let mut pair = Pair::build();
    establish_session(&mut pair);
    pair.frames_to_a.clear();
    pair.frames_to_b.clear();

    // The rekey fires at A. B installs the fresh session as the
    // responder, which nothing confirmed yet, so the frame B sends
    // right after the switch seals under the replaced session.
    pair.now += Duration::from_secs(31);
    pair.a.on_tick(pair.now);
    pair.drain_a();
    pair.tap_b(&data_frame(MAC_A, MAC_B, b"before the proof"));
    let mut packets = pair.drain_b_holding();
    assert_eq!(packets.len(), 2, "the response and the sealed frame");
    // The frame arrives ahead of the response, the order a reordering
    // path delivers them in: it sealed under the session A still
    // holds as its current one, so it opens; a frame under the fresh
    // keys would die here.
    let mut frame_first = packets.remove(1);
    pair.a
        .on_udp_packet(pair.now, pair.from_b, &mut frame_first);
    pair.drain_a();
    assert_eq!(pair.frames_to_a.len(), 1);
    assert_frame_payload(&pair.frames_to_a[0], b"before the proof");

    // The response lands: A installs the fresh session and confirms
    // it with a keepalive, which opens at B and carries no frame.
    let mut response = packets.remove(0);
    pair.a.on_udp_packet(pair.now, pair.from_b, &mut response);
    pair.drain_a();
    assert_eq!(pair.frames_to_b.len(), 0, "the keepalive carries no frame");

    // The proof landed: B seals under the fresh session now, and the
    // frame opens at A under it.
    pair.tap_b(&data_frame(MAC_A, MAC_B, b"after the proof"));
    pair.drain_b();
    pair.drain_a();
    assert_eq!(pair.frames_to_a.len(), 2);
    assert_frame_payload(&pair.frames_to_a[1], b"after the proof");
}

#[test]
fn a_retried_initiation_gets_the_response_again() {
    let mut pair = Pair::build();
    establish_session(&mut pair);
    pair.frames_to_b.clear();

    // A rekey fires, and the path loses the response: B installed the
    // fresh session, A still holds the replaced one and the pending
    // initiation.
    pair.now += Duration::from_secs(31);
    pair.a.on_tick(pair.now);
    pair.drain_a();
    drop(pair.drain_b_holding());

    // A's retry timer fires the same initiation again — the same token
    // — and B answers with the stored response instead of dropping
    // the retry, so the switch completes without waiting for the next
    // periodic handshake.
    pair.now += Duration::from_secs(6);
    pair.a.on_tick(pair.now);
    pair.drain_a();
    pair.drain_b();
    assert!(
        pair.a.session_established(&pair.b.identity()),
        "the retried handshake completed"
    );

    // Traffic crosses under the fresh session, and the keepalive that
    // confirmed it wrote no frame.
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"after the retry"));
    pair.drain_a();
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), 1);
    assert_frame_payload(&pair.frames_to_b[0], b"after the retry");
}

#[test]
fn a_retried_initiation_from_a_roamed_source_moves_the_endpoint() {
    let mut pair = Pair::build();
    establish_session(&mut pair);
    pair.frames_to_b.clear();

    // A rekey fires and the path loses the response; the initiator
    // roams to a new underlay address before its retry timer fires.
    pair.now += Duration::from_secs(31);
    pair.a.on_tick(pair.now);
    pair.drain_a();
    drop(pair.drain_b_holding());

    // The retry crosses from the roamed address: the stored response
    // answers it there, and the endpoint follows the retry's source
    // the way every answered initiation's does.
    let roamed = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4799);
    pair.now += Duration::from_secs(6);
    pair.a.on_tick(pair.now);
    let mut retry = pair
        .outbound_a()
        .into_iter()
        .find_map(|(_, bytes)| (bytes[0] == 0x01).then_some(bytes))
        .expect("the retried initiation");
    pair.b.on_udp_packet(pair.now, roamed, &mut retry);
    let answered = pair
        .b
        .take_actions()
        .into_iter()
        .filter_map(|action| match action {
            Action::SendPacket { bytes, .. } => Some(bytes),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(answered.len(), 1, "the stored response crossed again");
    assert_eq!(pair.b.endpoint_of(&pair.a.identity()), Some(roamed));

    // The roamed initiator completes the switch, and its traffic from
    // the new address crosses: the dispatch map follows the endpoint.
    for mut bytes in answered {
        pair.a.on_udp_packet(pair.now, pair.from_b, &mut bytes);
    }
    pair.from_a = roamed;
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"after roaming"));
    pair.drain_a();
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), 1);
    assert_frame_payload(&pair.frames_to_b[0], b"after roaming");
}

#[test]
fn a_data_packet_with_a_control_first_byte_still_arrives() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // The ciphertext of a data packet is uniform, so keep sending
    // packets in order until one starts with a control discriminator,
    // keeping the receiver's counter window in step.
    let mut colliding = None;
    let mut sent = 0;
    for i in 0..2000 {
        let message = format!("collide {i}");
        pair.tap_a(&data_frame(MAC_B, MAC_A, message.as_bytes()));
        let mut packet = pair.outbound_a().remove(0).1;
        if packet[0] == 0x01 || packet[0] == 0x02 {
            colliding = Some(packet);
            break;
        }
        pair.b.on_udp_packet(pair.now, ADDR_A, &mut packet);
        pair.drain_b();
        sent += 1;
    }
    let mut packet = colliding.expect("a colliding first byte within two thousand packets");
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut packet);
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), sent + 1, "every packet arrives");
}

#[test]
fn arp_questions_are_answered_from_the_cache() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // The kernel asks for B's IPv4 address.
    let mut payload = Vec::new();
    payload.extend_from_slice(&1u16.to_be_bytes()); // hardware type
    payload.extend_from_slice(&0x0800u16.to_be_bytes()); // protocol type
    payload.push(6);
    payload.push(4);
    payload.extend_from_slice(&1u16.to_be_bytes()); // request
    payload.extend_from_slice(&MAC_A);
    payload.extend_from_slice(&V4_A.octets());
    payload.extend_from_slice(&[0u8; 6]);
    payload.extend_from_slice(&V4_B.octets());
    let request = frame::build([0xff; 6], MAC_A, ETHERTYPE_ARP, &payload);
    pair.tap_a(&request);

    let mut replies = Vec::new();
    for action in pair.a.take_actions() {
        if let Action::WriteFrame { frame, .. } = action {
            replies.push(frame);
        }
    }
    assert_eq!(replies.len(), 1, "one ARP reply is written");
    let reply = frame::parse(&replies[0]).unwrap();
    assert_eq!(reply.dst, MAC_A);
    assert_eq!(reply.src, MAC_B);
    assert_eq!(reply.ethertype, ETHERTYPE_ARP);
    let p = reply.payload;
    assert_eq!(u16::from_be_bytes([p[6], p[7]]), 2); // operation: reply
    assert_eq!(&p[8..14], &MAC_B);
    assert_eq!(&p[14..18], &V4_B.octets());
}

#[test]
fn ndp_questions_are_answered_from_the_cache() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // The kernel solicits B's link-local address on A's interface.
    let ns_frame = solicitation_frame(&V6_A, &V6_B);
    pair.tap_a(&ns_frame);

    let mut replies = Vec::new();
    for action in pair.a.take_actions() {
        if let Action::WriteFrame { frame, .. } = action {
            replies.push(frame);
        }
    }
    assert_eq!(replies.len(), 1, "one neighbour advertisement is written");
    let reply = frame::parse(&replies[0]).unwrap();
    assert_eq!(reply.dst, MAC_A);
    assert_eq!(reply.src, MAC_B);
    assert_eq!(reply.ethertype, ETHERTYPE_IPV6);
    let icmp = &reply.payload[40..];
    assert_eq!(icmp[0], 136);
}

#[test]
fn an_unknown_resolution_target_triggers_discovery() {
    let mut pair = Pair::build();

    // No session yet: an NS for an unknown address starts initiations.
    let unknown = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x99);
    let ns_frame = solicitation_frame(&V6_A, &unknown);
    pair.tap_a(&ns_frame);

    let packets = pair.outbound_a();
    assert!(!packets.is_empty(), "a discovery initiation was started");
    assert!(packets.iter().all(|(_, bytes)| bytes[0] == 0x01));
}

#[test]
fn a_frame_for_an_unknown_mac_triggers_discovery() {
    let mut pair = Pair::build();
    pair.tap_a(&data_frame([0xaa, 0, 0, 0, 0, 1], MAC_A, b"who"));
    let packets = pair.outbound_a();
    assert_eq!(packets.len(), 1);
}

#[test]
fn broadcast_frames_without_resolution_travel_the_group_form() {
    let mut pair = Pair::build();
    establish_session(&mut pair);
    pair.tap_a(&data_frame([0xff; 6], MAC_A, b"multicast-ish"));
    let packets = pair.outbound_a();
    assert_eq!(packets.len(), 1, "one group packet per session");
    let (_, mut packet) = packets.into_iter().next().unwrap();
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut packet);
    pair.drain_b();
    // The destination MAC survived the crossing, and the source is
    // the MAC the peer declared.
    assert_eq!(pair.frames_to_b.len(), 1);
    let view = frame::parse(&pair.frames_to_b[0]).unwrap();
    assert_eq!(view.dst, [0xff; 6]);
    assert_eq!(view.src, MAC_A);
    assert_eq!(view.ethertype, ETHERTYPE_IPV4);
    assert_frame_payload(&pair.frames_to_b[0], b"multicast-ish");
}

/// A node with sessions to two peers floods one group frame to both of
/// them, and a reflected frame whose source MAC belongs to a remote
/// peer never re-enters the overlay.
#[test]
fn a_group_frame_floods_every_session_and_reflections_die() {
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let secrets_c = NodeSecrets::generate();
    let binds = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let config_a = node_config(
        binds.clone(),
        vec![v4_net(V4_A)],
        ADDR_A.port(),
        vec![
            peer_config(
                secrets_b.identity(),
                secrets_b.kem_public().to_vec(),
                Some(ADDR_B),
            ),
            peer_config(
                secrets_c.identity(),
                secrets_c.kem_public().to_vec(),
                Some(ADDR_C),
            ),
        ],
    );
    let config_b = node_config(
        binds.clone(),
        vec![v4_net(V4_B)],
        ADDR_B.port(),
        vec![peer_config(
            secrets_a.identity(),
            secrets_a.kem_public().to_vec(),
            Some(ADDR_A),
        )],
    );
    let config_c = node_config(
        binds,
        vec![v4_net(V4_C)],
        ADDR_C.port(),
        vec![peer_config(
            secrets_a.identity(),
            secrets_a.kem_public().to_vec(),
            Some(ADDR_A),
        )],
    );
    let mut a = Engine::new(config_a, secrets_a, MAC_A).expect("engine A");
    let mut b = Engine::new(config_b, secrets_b, MAC_B).expect("engine B");
    let mut c = Engine::new(config_c, secrets_c, MAC_C).expect("engine C");
    let now = Instant::now();

    // One frame toward an unknown MAC starts discovery, which
    // initiates toward both sessionless peers.
    a.on_tap_frame(now, &data_frame(MAC_B, MAC_A, b"hello"), VNET_ZERO);
    for _ in 0..16 {
        for action in a.take_actions() {
            if let Action::SendPacket { to, mut bytes } = action {
                match to {
                    ADDR_B => b.on_udp_packet(now, ADDR_A, &mut bytes),
                    ADDR_C => c.on_udp_packet(now, ADDR_A, &mut bytes),
                    other => panic!("unexpected destination {other}"),
                }
            }
        }
        for (engine, from) in [(&mut b, ADDR_B), (&mut c, ADDR_C)] {
            for action in engine.take_actions() {
                if let Action::SendPacket { mut bytes, .. } = action {
                    a.on_udp_packet(now, from, &mut bytes);
                }
            }
        }
    }
    assert!(
        a.session_established(&b.identity()) && a.session_established(&c.identity()),
        "A should hold sessions with B and C"
    );

    // A broadcast frame floods to both peers, one packet each.
    a.on_tap_frame(now, &data_frame([0xff; 6], MAC_A, b"broadcast"), VNET_ZERO);
    let mut destinations = Vec::new();
    for action in a.take_actions() {
        if let Action::SendPacket { to, .. } = action {
            destinations.push(to);
        }
    }
    assert_eq!(destinations, vec![ADDR_B, ADDR_C]);

    // A frame whose source MAC is a peer's — reflected by the local
    // kernel — never leaves the node again.
    a.on_tap_frame(now, &data_frame([0xff; 6], MAC_B, b"reflected"), VNET_ZERO);
    assert!(a.take_actions().is_empty());
}

/// Establish a hub engine A's sessions with its two spokes B and C:
/// one frame toward B's unknown MAC starts discovery toward both
/// sessionless peers, and the responses complete both handshakes.
fn establish_hub_and_spokes(a: &mut Engine, b: &mut Engine, c: &mut Engine, now: Instant) {
    a.on_tap_frame(now, &data_frame(MAC_B, MAC_A, b"hello"), VNET_ZERO);
    for _ in 0..16 {
        for action in a.take_actions() {
            if let Action::SendPacket { to, mut bytes } = action {
                match to {
                    ADDR_B => b.on_udp_packet(now, ADDR_A, &mut bytes),
                    ADDR_C => c.on_udp_packet(now, ADDR_A, &mut bytes),
                    other => panic!("unexpected destination {other}"),
                }
            }
        }
        for (engine, from) in [(&mut *b, ADDR_B), (&mut *c, ADDR_C)] {
            for action in engine.take_actions() {
                if let Action::SendPacket { mut bytes, .. } = action {
                    a.on_udp_packet(now, from, &mut bytes);
                }
            }
        }
    }
}

#[test]
fn asymmetric_peers_reach_the_hub_but_not_each_other() {
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let secrets_c = NodeSecrets::generate();
    let binds = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let id_a = secrets_a.identity();
    let id_b = secrets_b.identity();
    let id_c = secrets_c.identity();

    // The hub lists both spokes; each spoke lists only the hub.
    let config_a = node_config(
        binds.clone(),
        vec![v4_net(V4_A)],
        ADDR_A.port(),
        vec![
            peer_config(id_b, secrets_b.kem_public().to_vec(), Some(ADDR_B)),
            peer_config(id_c, secrets_c.kem_public().to_vec(), Some(ADDR_C)),
        ],
    );
    let config_b = node_config(
        binds.clone(),
        vec![v4_net(V4_B)],
        ADDR_B.port(),
        vec![peer_config(id_a, secrets_a.kem_public().to_vec(), None)],
    );
    let config_c = node_config(
        binds,
        vec![v4_net(V4_C)],
        ADDR_C.port(),
        vec![peer_config(id_a, secrets_a.kem_public().to_vec(), None)],
    );
    let mut a = Engine::new(config_a, secrets_a, MAC_A).expect("engine A");
    let mut b = Engine::new(config_b, secrets_b, MAC_B).expect("engine B");
    let mut c = Engine::new(config_c, secrets_c, MAC_C).expect("engine C");
    let now = Instant::now();
    establish_hub_and_spokes(&mut a, &mut b, &mut c, now);
    assert!(a.session_established(&id_b) && a.session_established(&id_c));
    assert!(b.session_established(&id_a) && c.session_established(&id_a));

    // Each spoke knows only the hub's MAC and addresses; the hub knows
    // both spokes'.
    let hub_facts = Some((Some(MAC_A), vec![IpAddr::V4(V4_A)]));
    assert_eq!(b.neighbor_of(&id_a), hub_facts);
    assert_eq!(c.neighbor_of(&id_a), hub_facts);
    assert_eq!(
        a.neighbor_of(&id_b),
        Some((Some(MAC_B), vec![IpAddr::V4(V4_B)]))
    );
    assert_eq!(
        a.neighbor_of(&id_c),
        Some((Some(MAC_C), vec![IpAddr::V4(V4_C)]))
    );
    assert_eq!(b.neighbor_of(&id_c), None);
    assert_eq!(c.neighbor_of(&id_b), None);

    // The hub reaches both spokes.
    a.on_tap_frame(now, &data_frame(MAC_B, MAC_A, b"to-b"), VNET_ZERO);
    let actions = a.take_actions();
    assert!(matches!(
        actions.as_slice(),
        [Action::SendPacket { to, .. }] if *to == ADDR_B
    ));
    for action in actions {
        if let Action::SendPacket { mut bytes, .. } = action {
            b.on_udp_packet(now, ADDR_A, &mut bytes);
        }
    }
    let written_b: Vec<Vec<u8>> = b
        .take_actions()
        .into_iter()
        .filter_map(|action| match action {
            Action::WriteFrame { frame, .. } => Some(frame),
            _ => None,
        })
        .collect();
    assert_eq!(written_b.len(), 1);
    assert_frame_payload(&written_b[0], b"to-b");

    a.on_tap_frame(now, &data_frame(MAC_C, MAC_A, b"to-c"), VNET_ZERO);
    let actions = a.take_actions();
    assert!(matches!(
        actions.as_slice(),
        [Action::SendPacket { to, .. }] if *to == ADDR_C
    ));
    for action in actions {
        if let Action::SendPacket { mut bytes, .. } = action {
            c.on_udp_packet(now, ADDR_A, &mut bytes);
        }
    }
    let written_c: Vec<Vec<u8>> = c
        .take_actions()
        .into_iter()
        .filter_map(|action| match action {
            Action::WriteFrame { frame, .. } => Some(frame),
            _ => None,
        })
        .collect();
    assert_eq!(written_c.len(), 1);
    assert_frame_payload(&written_c[0], b"to-c");

    // A spoke reaches the hub.
    b.on_tap_frame(now, &data_frame(MAC_A, MAC_B, b"to-a"), VNET_ZERO);
    let actions = b.take_actions();
    assert!(matches!(
        actions.as_slice(),
        [Action::SendPacket { to, .. }] if *to == ADDR_A
    ));
    for action in actions {
        if let Action::SendPacket { mut bytes, .. } = action {
            a.on_udp_packet(now, ADDR_B, &mut bytes);
        }
    }
    let written_a: Vec<Vec<u8>> = a
        .take_actions()
        .into_iter()
        .filter_map(|action| match action {
            Action::WriteFrame { frame, .. } => Some(frame),
            _ => None,
        })
        .collect();
    assert_eq!(written_a.len(), 1);
    assert_frame_payload(&written_a[0], b"to-a");

    // Neither spoke can reach the other: a frame addressed to the
    // other spoke's MAC finds no neighbour and starts no handshake.
    b.on_tap_frame(now, &data_frame(MAC_C, MAC_B, b"to-c"), VNET_ZERO);
    assert!(b.take_actions().is_empty());
    c.on_tap_frame(now, &data_frame(MAC_B, MAC_C, b"to-b"), VNET_ZERO);
    assert!(c.take_actions().is_empty());

    // An ARP request from a spoke for the other spoke's overlay address
    // finds no cache entry and triggers no packet toward the hub.
    let mut arp = Vec::new();
    arp.extend_from_slice(&1u16.to_be_bytes());
    arp.extend_from_slice(&0x0800u16.to_be_bytes());
    arp.push(6);
    arp.push(4);
    arp.extend_from_slice(&1u16.to_be_bytes());
    arp.extend_from_slice(&MAC_B);
    arp.extend_from_slice(&V4_B.octets());
    arp.extend_from_slice(&[0u8; 6]);
    arp.extend_from_slice(&V4_C.octets());
    let request = frame::build([0xff; 6], MAC_B, ETHERTYPE_ARP, &arp);
    b.on_tap_frame(now, &request, VNET_ZERO);
    assert!(b.take_actions().is_empty());

    // A group frame from a spoke reaches only the hub, which writes it
    // to its own interface and never forwards it to the other spoke.
    b.on_tap_frame(now, &data_frame([0xff; 6], MAC_B, b"everyone"), VNET_ZERO);
    let actions = b.take_actions();
    assert!(matches!(
        actions.as_slice(),
        [Action::SendPacket { to, .. }] if *to == ADDR_A
    ));
    for action in actions {
        if let Action::SendPacket { mut bytes, .. } = action {
            a.on_udp_packet(now, ADDR_B, &mut bytes);
        }
    }
    let mut relayed = Vec::new();
    let mut written = Vec::new();
    for action in a.take_actions() {
        match action {
            Action::WriteFrame { frame, .. } => written.push(frame),
            Action::SendPacket { to, .. } => relayed.push(to),
            _ => {}
        }
    }
    assert_eq!(written.len(), 1);
    assert_frame_payload(&written[0], b"everyone");
    assert!(
        relayed.is_empty(),
        "the hub does not re-flood a received group frame"
    );
    assert!(c.take_actions().is_empty());
}

#[test]
fn offload_metadata_round_trips() {
    let mut pair = Pair::build();
    establish_session(&mut pair);
    let vnet = VnetHeader {
        flags: VNET_F_NEEDS_CSUM,
        gso_type: 0,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 20,
        csum_offset: 16,
    };
    pair.tap_a_vnet(&data_frame(MAC_B, MAC_A, b"partial checksum"), vnet);
    let packets = pair.outbound_a();
    assert_eq!(packets.len(), 1);
    let (_, mut packet) = packets.into_iter().next().unwrap();
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut packet);
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), 1);
    assert_frame_payload(&pair.frames_to_b[0], b"partial checksum");
}

/// A GSO super-frame on a path without the giant budget travels as
/// sub-frames that stand on the wire as complete frames.
#[test]
fn a_gso_super_frame_splits_without_the_giant_path() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // One TSO-style super-frame: Ethernet, IPv4, and TCP headers over
    // 4000 body bytes, far beyond the 1500-byte underlay budget.
    let body = vec![0xa5u8; 4000];
    let super_frame = tcp_super_frame(MAC_B, MAC_A, &body);
    let vnet = VnetHeader {
        flags: VNET_F_NEEDS_CSUM,
        gso_type: frame::VNET_GSO_TCPV4,
        hdr_len: 54,
        gso_size: 1460,
        csum_start: 34,
        csum_offset: 16,
    };
    pair.tap_a_vnet(&super_frame, vnet);

    let packets = pair.outbound_a();
    let sub_packet_count = packets.len();
    assert!(sub_packet_count > 1, "the super-frame splits");
    for (_, mut packet) in packets {
        pair.b.on_udp_packet(pair.now, ADDR_A, &mut packet);
    }
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), sub_packet_count);

    // Every sub-frame is a plain frame with the header prefix the
    // kernel GSO segmentation replicates, an IP length of its own,
    // and a TCP checksum of its own; the bodies rebuild the
    // super-frame's.
    let mut rebuilt = Vec::new();
    let mut body_offset = 0usize;
    for (index, sub_frame) in pair.frames_to_b.iter().enumerate() {
        let view = frame::parse(sub_frame).unwrap();
        assert_eq!(view.dst, MAC_B);
        assert_eq!(view.src, MAC_A);
        assert_eq!(view.ethertype, ETHERTYPE_IPV4);
        let total = u16::from_be_bytes([sub_frame[16], sub_frame[17]]);
        assert_eq!(usize::from(total), sub_frame.len() - 14);
        // The sequence number covers the sub-frame's own body, the
        // identification advances one per sub-frame, and every
        // sub-frame but the last clears the FIN and PSH flags.
        let sequence =
            u32::from_be_bytes([sub_frame[38], sub_frame[39], sub_frame[40], sub_frame[41]]);
        assert_eq!(sequence, 1000 + u32::try_from(body_offset).unwrap());
        let identification = u16::from_be_bytes([sub_frame[18], sub_frame[19]]);
        assert_eq!(identification, u16::try_from(1 + index).unwrap());
        if index + 1 < pair.frames_to_b.len() {
            assert_eq!(
                sub_frame[47] & 0x09,
                0,
                "a non-final sub-frame clears PSH and FIN"
            );
        }
        rebuilt.extend_from_slice(&view.payload[40..]);
        body_offset += sub_frame.len() - 54;
    }
    assert_eq!(rebuilt, body);
}

/// Build one TSO-style super-frame: Ethernet, IPv4, and TCP headers
/// over `body` bytes, with the IP and TCP checksums left at the
/// partial-checksum zero a GSO frame carries.
fn tcp_super_frame(dst: Mac, src: Mac, body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(54 + body.len());
    frame.extend_from_slice(&dst);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    // A 20-byte IPv4 header with IHL 5 and protocol 6; the length and
    // checksum fields stay zero, as the split rewrites them.
    frame.extend_from_slice(&[0x45, 0, 0, 0, 0, 1, 0, 0, 64, 6, 0, 0]);
    frame.extend_from_slice(&V4_A.octets());
    frame.extend_from_slice(&V4_B.octets());
    // Source port, destination port, sequence, acknowledgment, data
    // offset 5, flags PSH and ACK, window, checksum, urgent. The
    // kernel never hands a SYN segment over as GSO.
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

/// A frame beyond the path budget without GSO metadata is dropped
/// instead of fragmented.
#[test]
fn a_jumbo_frame_without_gso_is_dropped() {
    let mut pair = Pair::build();
    establish_session(&mut pair);
    let body = vec![0x33u8; 3000];
    pair.tap_a(&data_frame(MAC_B, MAC_A, &body));
    assert!(
        pair.outbound_a().is_empty(),
        "the jumbo frame is dropped, not fragmented"
    );
}

/// The same jumbo frame travels as one packet when the underlay
/// merges segmented datagrams.
#[test]
fn a_giant_frame_travels_whole_on_the_giant_path() {
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let binds = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let mut config_a = node_config(
        binds.clone(),
        vec![v4_net(V4_A)],
        ADDR_A.port(),
        vec![peer_config(
            secrets_b.identity(),
            secrets_b.kem_public().to_vec(),
            Some(ADDR_B),
        )],
    );
    config_a.underlay.giant = true;
    let mut config_b = node_config(
        binds,
        vec![v4_net(V4_B)],
        ADDR_B.port(),
        vec![peer_config(
            secrets_a.identity(),
            secrets_a.kem_public().to_vec(),
            Some(ADDR_A),
        )],
    );
    config_b.underlay.giant = true;
    let mut a = Engine::new(config_a, secrets_a, MAC_A).expect("engine A");
    let mut b = Engine::new(config_b, secrets_b, MAC_B).expect("engine B");
    let now = Instant::now();

    a.on_tap_frame(now, &data_frame(MAC_B, MAC_A, b"hello"), VNET_ZERO);
    let mut frames_to_b = Vec::new();
    for _ in 0..16 {
        for action in a.take_actions() {
            if let Action::SendPacket { to, mut bytes } = action {
                assert_eq!(to, ADDR_B);
                b.on_udp_packet(now, ADDR_A, &mut bytes);
            }
        }
        for action in b.take_actions() {
            if let Action::SendPacket { to, mut bytes } = action {
                assert_eq!(to, ADDR_A);
                a.on_udp_packet(now, ADDR_B, &mut bytes);
            } else if let Action::WriteFrame { frame, .. } = action {
                frames_to_b.push(frame);
            }
        }
    }
    assert!(a.session_established(&b.identity()));

    let body = vec![0x77u8; 3000];
    a.on_tap_frame(now, &data_frame(MAC_B, MAC_A, &body), VNET_ZERO);
    let packets = a
        .take_actions()
        .into_iter()
        .filter_map(|action| match action {
            Action::SendPacket { bytes, .. } => Some(bytes),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(packets.len(), 1, "the jumbo frame travels whole");
    for mut packet in packets {
        b.on_udp_packet(now, ADDR_A, &mut packet);
    }
    let frames = b
        .take_actions()
        .into_iter()
        .filter_map(|action| match action {
            Action::WriteFrame { frame, .. } => Some(frame),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(frames.len(), 1);
    assert_eq!(frame::parse(&frames[0]).unwrap().payload, &body);
}

/// Build an Ethernet frame carrying an `ICMPv6` neighbour solicitation
/// for `target`, sent from `sender`.
fn solicitation_frame(sender: &Ipv6Addr, target: &Ipv6Addr) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[135u8, 0, 0, 0]); // type, code, checksum
    body.extend_from_slice(&[0, 0, 0, 0]); // reserved
    body.extend_from_slice(&target.octets());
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
    frame::build([0xff; 6], MAC_A, ETHERTYPE_IPV6, &packet)
}

#[test]
fn a_changed_mac_is_redeclared_and_traffic_recovers() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // The interface MAC changes under the daemon, as udev's link
    // policy does to a fresh TAP device.
    let new_mac: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x0f];
    pair.a.on_mac_change(pair.now, new_mac);
    assert_eq!(pair.a.our_mac(), new_mac);

    // The engine redeclares by initiating; the peer updates its
    // neighbour facts, and frames reconstruct with the new MAC.
    let mut initiation = pair
        .outbound_a()
        .into_iter()
        .map(|(_, bytes)| bytes)
        .next()
        .expect("a redeclaration initiation");
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut initiation);
    let mut responses = Vec::new();
    for action in pair.b.take_actions() {
        if let Action::SendPacket { bytes, .. } = action {
            responses.push(bytes);
        }
    }
    for mut bytes in responses {
        pair.a.on_udp_packet(pair.now, ADDR_B, &mut bytes);
    }
    // A confirms the fresh session with a keepalive, which opens at B
    // and writes no frame.
    pair.drain_a();
    assert_eq!(pair.frames_to_b.len(), 0, "the keepalive carries no frame");
    assert_eq!(
        pair.b.neighbor_of(&pair.a.identity()),
        Some((Some(new_mac), vec![IpAddr::V4(V4_A), IpAddr::V6(V6_A)]))
    );

    // The frame A's kernel now sends with the new source address, and
    // the frame B writes back, both carry the new MAC.
    pair.tap_a(&frame::build(MAC_B, new_mac, ETHERTYPE_IPV4, b"new mac"));
    let packets = pair.outbound_a();
    assert_eq!(packets.len(), 1);
    let (_, mut packet) = packets.into_iter().next().unwrap();
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut packet);
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), 1);
    let view = frame::parse(&pair.frames_to_b[0]).unwrap();
    assert_eq!(view.dst, MAC_B);
    assert_eq!(view.src, new_mac);
}

#[test]
fn an_unchanged_mac_is_ignored() {
    let mut pair = Pair::build();
    establish_session(&mut pair);
    pair.a.on_mac_change(pair.now, MAC_A);
    assert!(pair.a.take_actions().is_empty());
}

#[test]
fn an_initiation_with_a_wrong_address_tag_is_dropped_silently() {
    let mut pair = Pair::build();
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"hello"));
    let packets = pair.outbound_a();
    assert_eq!(packets.len(), 1);
    let mut intact = packets.into_iter().next().unwrap().1;

    // One flipped body byte leaves the address tag stale, and the
    // responder drops the message before any cryptographic work.
    let mut tampered = intact.clone();
    tampered[5] ^= 1;
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut tampered);
    assert!(pair.b.take_actions().is_empty());
    assert!(!pair.b.session_established(&pair.a.identity()));

    // The intact message still completes the handshake.
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut intact);
    pair.drain_b();
    pair.drain_a();
    assert!(pair.b.session_established(&pair.a.identity()));
}

/// Flood the responder with initiations that carry a fresh token, a
/// valid address tag, and a broken signature: each spends the claimed
/// source's allowance before the signature rejects it.
fn flood_allowance(pair: &mut Pair, sample: &[u8], count: u8) {
    for index in 1..=count {
        let mut bogus = mlan_core::wire::Initiation::decode(sample).expect("the sample decodes");
        bogus.token = [index; 32];
        bogus.signature[0] ^= 1;
        let mut bytes = bogus.encode(&pair.b.identity(), None);
        pair.b.on_udp_packet(pair.now, ADDR_A, &mut bytes);
    }
}

#[test]
fn a_flood_demands_return_routability_and_the_cookie_completes_it() {
    let mut pair = Pair::build();

    // One real initiation, recorded for the flood to mutate.
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"hello"));
    let packets = pair.outbound_a();
    let mut sample = packets.into_iter().next().unwrap().1;
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut sample);
    pair.drain_b();
    pair.drain_a();
    assert!(pair.b.session_established(&pair.a.identity()));

    // The flood: every message decodes, names a whitelisted initiator,
    // and carries a fresh token, so each spends the source's allowance
    // and the rest receive a cookie instead of a handshake.
    flood_allowance(&mut pair, &sample, 200);
    let held_back = pair
        .b
        .take_actions()
        .into_iter()
        .filter_map(|action| match action {
            Action::SendPacket { bytes, .. } => Some(bytes),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(
        held_back.len() > 100,
        "a source past its allowance gets a cookie per initiation"
    );
    for bytes in &held_back {
        assert_eq!(bytes[0], mlan_core::wire::MSG_COOKIE_REPLY);
    }
    assert!(
        pair.b.session_established(&pair.a.identity()),
        "the flood replaces nothing"
    );

    // The real node now redeclares its MAC, and its initiation from the
    // flooded source receives a cookie reply rather than a response.
    let new_mac: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x0f];
    pair.a.on_mac_change(pair.now, new_mac);
    let mut initiation = pair
        .outbound_a()
        .into_iter()
        .map(|(_, bytes)| bytes)
        .next()
        .expect("a redeclaration initiation");
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut initiation);
    let answers = pair
        .b
        .take_actions()
        .into_iter()
        .filter_map(|action| match action {
            Action::SendPacket { bytes, .. } => Some(bytes),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(answers.len(), 1, "one reply, and it is a cookie");
    assert_eq!(answers[0][0], mlan_core::wire::MSG_COOKIE_REPLY);
    assert_eq!(
        pair.b.endpoint_of(&pair.a.identity()),
        Some(ADDR_A),
        "a held-back initiation moves no endpoint"
    );

    // The initiator opens the cookie, fills the cookie tag, and resends
    // the same signed message; the responder verifies the tag, bypasses
    // the allowance, and answers the handshake.
    let mut reply = answers.into_iter().next().unwrap();
    pair.a.on_udp_packet(pair.now, ADDR_B, &mut reply);
    let mut resent = pair
        .outbound_a()
        .into_iter()
        .map(|(_, bytes)| bytes)
        .next()
        .expect("the initiation resent with its cookie tag");
    let decoded = mlan_core::wire::Initiation::decode(&resent).expect("the resend decodes");
    assert_ne!(decoded.mac2, [0u8; mlan_core::sizes::HANDSHAKE_MAC]);
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut resent);
    pair.drain_b();
    pair.drain_a();
    assert!(pair.a.session_established(&pair.b.identity()));
    assert!(pair.b.session_established(&pair.a.identity()));
    assert_eq!(
        pair.b.neighbor_of(&pair.a.identity()),
        Some((Some(new_mac), vec![IpAddr::V4(V4_A), IpAddr::V6(V6_A)]))
    );

    // The cookie survives for the next handshake of the same pair: a
    // fresh initiation carries a valid cookie tag and needs no round.
    let fresh_mac: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x1f];
    pair.a.on_mac_change(pair.now, fresh_mac);
    let mut again = pair
        .outbound_a()
        .into_iter()
        .map(|(_, bytes)| bytes)
        .next()
        .expect("another redeclaration initiation");
    let decoded = mlan_core::wire::Initiation::decode(&again).expect("the initiation decodes");
    assert_ne!(decoded.mac2, [0u8; mlan_core::sizes::HANDSHAKE_MAC]);
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut again);
    pair.drain_b();
    pair.drain_a();
    assert_eq!(
        pair.b.neighbor_of(&pair.a.identity()),
        Some((Some(fresh_mac), vec![IpAddr::V4(V4_A), IpAddr::V6(V6_A)]))
    );
}

#[test]
fn a_cookie_reply_that_matches_no_pending_handshake_is_dropped() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // A cookie reply whose token matches nothing: the engine has no
    // pending initiation, so nothing changes and nothing is sent.
    let reply = mlan_core::wire::CookieReply {
        token: [0x55u8; 32],
        nonce: [0x33u8; 12],
        sealed: [0x11u8; 32],
    };
    let mut reply = reply.encode();
    pair.a.on_udp_packet(pair.now, ADDR_B, &mut reply);
    assert!(pair.a.take_actions().is_empty());
}

#[test]
fn a_forged_cookie_reply_fails_its_tag() {
    let mut pair = Pair::build();
    // A holds a pending initiation toward B with no session yet: the
    // first frame starts the handshake, and the response is withheld.
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"hello"));
    let initiation = pair
        .outbound_a()
        .into_iter()
        .map(|(_, bytes)| bytes)
        .next()
        .expect("an initiation");
    // A party that never saw the initiation cannot forge the reply's
    // sealed cookie: the pending message's address tag names the key.
    let forged = mlan_core::wire::CookieReply {
        token: mlan_core::wire::Initiation::decode(&initiation)
            .expect("the initiation decodes")
            .token,
        nonce: [0x33u8; 12],
        sealed: [0x11u8; 32],
    };
    let mut forged = forged.encode();
    pair.a.on_udp_packet(pair.now, ADDR_B, &mut forged);
    assert!(pair.a.take_actions().is_empty());
}

#[test]
fn a_withdrawn_address_leaves_the_kernel_cache() {
    // A pair built by hand: B's key material stays in the test's
    // hands, so B redeclares a shorter address list in a later
    // handshake than in the first.
    let binds = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let id_a = secrets_a.identity();
    let kem_a = secrets_a.kem_public().to_vec();
    let id_b = secrets_b.identity();
    let kem_b = secrets_b.kem_public().to_vec();
    let b_seeds = (
        secrets_b.signing_seed().to_vec(),
        secrets_b.kem_seed().to_vec(),
    );

    // First round: B declares both its addresses.
    let config_a = node_config(
        binds.clone(),
        vec![v4_net(V4_A)],
        ADDR_A.port(),
        vec![peer_config(id_b, kem_b, Some(ADDR_B))],
    );
    let config_b = node_config(
        binds,
        vec![v4_net(V4_B), v6_net(V6_B)],
        ADDR_B.port(),
        vec![peer_config(id_a, kem_a.clone(), None)],
    );
    let mut a = Engine::new(config_a, secrets_a, MAC_A).expect("engine A");
    let mut b = Engine::new(config_b, secrets_b, MAC_B).expect("engine B");

    // The handshake: A initiates, B answers with both addresses.
    let now = Instant::now();
    a.on_tap_frame(now, &data_frame(MAC_B, MAC_A, b"start"), VNET_ZERO);
    let mut installed = Vec::new();
    let mut removed = Vec::new();
    drain_pair(&mut a, &mut b, now, &mut installed, &mut removed);
    assert!(a.session_established(&id_b));
    assert!(installed.contains(&(IpAddr::V4(V4_B), MAC_B)));
    assert!(installed.contains(&(IpAddr::V6(V6_B), MAC_B)));
    assert_eq!(removed, Vec::<IpAddr>::new());

    // Second round: B restarts with only the IPv4 address, A's MAC
    // change starts the re-handshake, and B's shorter list withdraws
    // the IPv6 one.
    let secrets_b = NodeSecrets::from_seeds(&b_seeds.0, &b_seeds.1).expect("B's key material");
    let config_b = node_config(
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        vec![v4_net(V4_B)],
        ADDR_B.port(),
        vec![peer_config(id_a, kem_a, None)],
    );
    let mut b = Engine::new(config_b, secrets_b, MAC_B).expect("engine B restarted");
    let now = now + Duration::from_secs(1);
    a.on_mac_change(now, [0x02, 0x11, 0x22, 0x33, 0x44, 0x0f]);
    drain_pair(&mut a, &mut b, now, &mut installed, &mut removed);
    assert!(a.session_established(&id_b));

    assert_eq!(
        removed,
        vec![IpAddr::V6(V6_B)],
        "the withdrawn address leaves the kernel cache"
    );
    assert!(installed.contains(&(IpAddr::V4(V4_B), MAC_B)));
    assert_eq!(
        a.neighbor_of(&id_b),
        Some((Some(MAC_B), vec![IpAddr::V4(V4_B)]))
    );
}

/// Wire two engines together until neither buffers anything more,
/// collecting the neighbour commands A issues.
fn drain_pair(
    a: &mut Engine,
    b: &mut Engine,
    now: Instant,
    installed: &mut Vec<(IpAddr, Mac)>,
    removed: &mut Vec<IpAddr>,
) {
    for _ in 0..4 {
        for action in a.take_actions() {
            match action {
                Action::SendPacket { to, mut bytes } => {
                    assert_eq!(to, ADDR_B);
                    b.on_udp_packet(now, ADDR_A, &mut bytes);
                }
                Action::InstallNeighbor { ip, mac } => installed.push((ip, mac)),
                Action::RemoveNeighbor { ip } => removed.push(ip),
                Action::WriteFrame { .. } => {}
            }
        }
        for action in b.take_actions() {
            if let Action::SendPacket { mut bytes, .. } = action {
                a.on_udp_packet(now, ADDR_B, &mut bytes);
            }
        }
    }
}

#[test]
fn failed_data_attempts_engage_a_penalty_on_their_endpoint() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // A real frame crosses to advance the counters.
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"hello"));
    let (_, mut packet) = pair.outbound_a().into_iter().next().expect("a data packet");
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut packet);
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), 1);

    // Spoofed-source garbage from the session's endpoint: no candidate
    // counter opens it and no control message parses from it.
    let mut garbage = [0x04u8; 64];
    for _ in 0..64 {
        pair.b.on_udp_packet(pair.now, ADDR_A, &mut garbage);
    }

    // The endpoint sits out its penalty window: even the session's real
    // traffic drops without an attempt.
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"real"));
    let (_, mut packet) = pair.outbound_a().into_iter().next().expect("a data packet");
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut packet);
    assert_eq!(
        pair.frames_to_b.len(),
        1,
        "the real frame drops while the penalty holds"
    );

    // The window passes and the traffic flows again.
    pair.now += Duration::from_secs(2);
    pair.tap_a(&data_frame(MAC_B, MAC_A, b"after"));
    let (_, mut packet) = pair.outbound_a().into_iter().next().expect("a data packet");
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut packet);
    pair.drain_b();
    assert_eq!(pair.frames_to_b.len(), 2);
}

#[test]
fn a_fresh_handshake_clears_the_penalty_at_once() {
    let mut pair = Pair::build();
    establish_session(&mut pair);

    // Engage the penalty on the endpoint.
    let mut garbage = [0x04u8; 64];
    for _ in 0..64 {
        pair.b.on_udp_packet(pair.now, ADDR_A, &mut garbage);
    }

    // A redeclaration handshake lands while the penalty holds: the
    // control parse runs despite it, the session replaces, and the
    // penalty clears with the fresh counters — no window to wait out.
    let new_mac: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x0f];
    pair.a.on_mac_change(pair.now, new_mac);
    let mut initiation = pair
        .outbound_a()
        .into_iter()
        .map(|(_, bytes)| bytes)
        .next()
        .expect("a redeclaration initiation");
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut initiation);
    pair.drain_b();
    pair.drain_a();
    assert_eq!(
        pair.b.neighbor_of(&pair.a.identity()),
        Some((Some(new_mac), vec![IpAddr::V4(V4_A), IpAddr::V6(V6_A)]))
    );

    // The same instant, the real traffic crosses.
    pair.tap_a(&frame::build(MAC_B, new_mac, ETHERTYPE_IPV4, b"after"));
    let (_, mut packet) = pair.outbound_a().into_iter().next().expect("a data packet");
    pair.b.on_udp_packet(pair.now, ADDR_A, &mut packet);
    pair.drain_b();
    assert_eq!(
        pair.frames_to_b.len(),
        1,
        "the fresh session carries traffic"
    );
}
