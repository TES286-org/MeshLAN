//! Daemon integration test: two full daemon loops, mock interfaces,
//! real UDP sockets.
//!
//! This exercises everything except the kernel TAP device and the
//! netlink neighbour entries: configuration, the engine, the channel
//! plumbing, the underlay socket, and the timer. The kernel-level
//! counterpart runs in CI as `scripts/e2e-tap.sh`.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use mlan::daemon;
use mlan::platform::{self, FrameBatch, InterfaceFrame, InterfaceIo, MockKernel, NeighborCommand};
use mlan::transport::SocketSet;
use mlan_core::crypto::NodeSecrets;
use mlan_core::frame::{self, VnetHeader, ETHERTYPE_IPV4};
use mlan_core::{
    InterfaceConfig, IpNet, Mac, NodeConfig, PeerConfig, SessionConfig, UnderlayConfig,
};

const MAC_A: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
const MAC_B: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
const MAC_C: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x03];
const MAC_D: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x04];
const ADDR_B: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24701);
const V4_A: Ipv4Addr = Ipv4Addr::new(192, 168, 88, 1);
const V4_B: Ipv4Addr = Ipv4Addr::new(192, 168, 88, 2);
const VNET_ZERO: VnetHeader = VnetHeader::ZERO;

/// Assert that a frame written to the interface carries `payload`,
/// zero-padded to the 60-byte minimum Ethernet frame.
fn assert_frame_payload(frame: &[u8], payload: &[u8]) {
    let view = frame::parse(frame).expect("a well-formed frame");
    let min_payload = frame::MIN_FRAME_LEN - frame::ETH_HEADER_LEN;
    assert_eq!(view.payload.len(), payload.len().max(min_payload));
    assert_eq!(&view.payload[..payload.len()], payload);
    assert!(view.payload[payload.len()..].iter().all(|&b| b == 0));
}

fn node_config(binds: Vec<IpAddr>, port: u16, address: Ipv4Addr, peer: PeerConfig) -> NodeConfig {
    node_config_with_peers(binds, port, address, vec![peer])
}

fn node_config_with_peers(
    binds: Vec<IpAddr>,
    port: u16,
    address: Ipv4Addr,
    peers: Vec<PeerConfig>,
) -> NodeConfig {
    node_config_with_period(binds, port, address, peers, Duration::from_secs(30))
}

/// A node configuration whose sessions re-handshake every
/// `handshake_period`, for the tests that drive a stream across
/// several rekeys without waiting out the default period.
fn node_config_with_period(
    binds: Vec<IpAddr>,
    port: u16,
    address: Ipv4Addr,
    peers: Vec<PeerConfig>,
    handshake_period: Duration,
) -> NodeConfig {
    NodeConfig {
        interface: InterfaceConfig {
            name: "mlan0".into(),
            mac: None,
            mtu: 0,
            offload: false,
            addresses: vec![IpNet {
                addr: IpAddr::V4(address),
                prefix: 24,
            }],
        },
        underlay: UnderlayConfig {
            bind: binds,
            port,
            mtu: 1500,
            giant: false,
            parity: mlan_core::burst::ParityProfile::Adaptive,
        },
        session: SessionConfig {
            handshake_period,
            retry_period: Duration::from_secs(5),
            retry_max: 4,
        },
        peers,
    }
}

/// A started node: the daemon task and the mock interface ends.
struct Node {
    kernel_tx: tokio::sync::mpsc::Sender<FrameBatch>,
    kernel_rx: tokio::sync::mpsc::Receiver<FrameBatch>,
    written: VecDeque<InterfaceFrame>,
    neighbors: tokio::sync::mpsc::Receiver<NeighborCommand>,
    mac_tx: tokio::sync::mpsc::Sender<Mac>,
    handle: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Node {
    /// Feed one frame into the node's interface, as the kernel would.
    async fn feed(&self, frame: Vec<u8>, vnet: VnetHeader) {
        self.kernel_tx
            .send(vec![(frame, vnet)])
            .await
            .expect("feed the interface");
    }

    /// Receive the next frame written to the interface, across batch
    /// boundaries.
    async fn recv_written(&mut self) -> Option<InterfaceFrame> {
        if self.written.is_empty() {
            let batch = self.kernel_rx.recv().await?;
            self.written.extend(batch);
        }
        self.written.pop_front()
    }

    /// Return the next written frame when one is already queued.
    fn try_recv_written(&mut self) -> Option<InterfaceFrame> {
        if self.written.is_empty() {
            if let Ok(batch) = self.kernel_rx.try_recv() {
                self.written.extend(batch);
            }
        }
        self.written.pop_front()
    }
}

/// Build a mock interface with this node's MAC.
fn mock_interface(mac: Mac) -> (InterfaceIo, MockKernel) {
    let (mut io, kernel) = platform::mock();
    io.mac = mac;
    (io, kernel)
}

/// Start one daemon on the loopback underlay with a mock interface.
fn start_node(
    binds: &[IpAddr],
    port: u16,
    address: Ipv4Addr,
    mac: Mac,
    secrets: NodeSecrets,
    peer: PeerConfig,
) -> Node {
    start_node_with_peers(binds, port, address, mac, secrets, vec![peer])
}

fn start_node_with_peers(
    binds: &[IpAddr],
    port: u16,
    address: Ipv4Addr,
    mac: Mac,
    secrets: NodeSecrets,
    peers: Vec<PeerConfig>,
) -> Node {
    start_node_with_period(
        binds,
        port,
        address,
        mac,
        secrets,
        peers,
        Duration::from_secs(30),
    )
}

/// Start one daemon whose sessions re-handshake every
/// `handshake_period`.
fn start_node_with_period(
    binds: &[IpAddr],
    port: u16,
    address: Ipv4Addr,
    mac: Mac,
    secrets: NodeSecrets,
    peers: Vec<PeerConfig>,
    handshake_period: Duration,
) -> Node {
    let config = node_config_with_period(binds.to_vec(), port, address, peers, handshake_period);
    let (io, kernel) = mock_interface(mac);
    let sockets = SocketSet::bind(binds, port, 1500).expect("bind the underlay sockets");
    let handle = tokio::spawn(daemon::drive(config, secrets, io, sockets));
    Node {
        kernel_tx: kernel.frames_tx,
        kernel_rx: kernel.written,
        written: VecDeque::new(),
        neighbors: kernel.neighbors_rx,
        mac_tx: kernel.mac_tx,
        handle,
    }
}

async fn installed_ips(node: &mut Node) -> Vec<IpAddr> {
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut installed = Vec::new();
    while let Ok(NeighborCommand::Install { ip, .. }) = node.neighbors.try_recv() {
        installed.push(ip);
    }
    installed
}

fn stop(node: &Node) {
    node.handle.abort();
}

#[tokio::test]
async fn two_daemons_exchange_frames_over_udp() {
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let peer_of_b = PeerConfig {
        id: secrets_b.identity(),
        kem: secrets_b.kem_public().to_vec(),
        endpoint: Some(ADDR_B),
    };
    let peer_of_a = PeerConfig {
        id: secrets_a.identity(),
        kem: secrets_a.kem_public().to_vec(),
        endpoint: None,
    };

    let v4 = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let mut a = start_node(&v4, 24700, V4_A, MAC_A, secrets_a, peer_of_b);
    let mut b = start_node(&v4, 24701, V4_B, MAC_B, secrets_b, peer_of_a);

    // The kernel sends frames from A toward B's MAC. The first one
    // triggers the lazy handshake and is dropped; the kernel's retry
    // interval model says it keeps trying, and the session comes up
    // before the deadline.
    let payload = b"hello over the daemon";
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = None;
    while Instant::now() < deadline {
        a.feed(
            frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, payload),
            VNET_ZERO,
        )
        .await;
        if let Ok(Some((frame, _))) =
            tokio::time::timeout(Duration::from_millis(50), b.recv_written()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    let frame = delivered.expect("the frame arrives at B's interface");
    let view = frame::parse(&frame).expect("a well-formed frame");
    assert_eq!(view.dst, MAC_B);
    assert_eq!(view.src, MAC_A);
    assert_frame_payload(&frame, payload);

    // The handshake declared B's address to A: a neighbour entry
    // install reached the platform layer.
    let neighbor = tokio::time::timeout(Duration::from_secs(1), a.neighbors.recv())
        .await
        .expect("neighbour entry within the deadline")
        .expect("a neighbour entry was installed");
    assert_eq!(
        neighbor,
        NeighborCommand::Install {
            ip: IpAddr::V4(V4_B),
            mac: MAC_B,
        }
    );

    // And the reply travels back through the real socket.
    b.feed(
        frame::build(MAC_A, MAC_B, ETHERTYPE_IPV4, b"reply"),
        VNET_ZERO,
    )
    .await;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut reply = None;
    while Instant::now() < deadline {
        if let Ok(Some((frame, _))) =
            tokio::time::timeout(Duration::from_millis(50), a.recv_written()).await
        {
            reply = Some(frame);
            break;
        }
    }
    let reply = reply.expect("the reply arrives at A's interface");
    let view = frame::parse(&reply).expect("a well-formed frame");
    assert_eq!(view.dst, MAC_A);
    assert_frame_payload(&reply, b"reply");

    stop(&a);
    stop(&b);
}

#[tokio::test]
async fn a_dual_stack_node_reaches_an_ipv6_only_peer() {
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let endpoint_b = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 24711);
    let peer_of_b = PeerConfig {
        id: secrets_b.identity(),
        kem: secrets_b.kem_public().to_vec(),
        endpoint: Some(endpoint_b),
    };
    let peer_of_a = PeerConfig {
        id: secrets_a.identity(),
        kem: secrets_a.kem_public().to_vec(),
        endpoint: None,
    };

    // The IPv6 family in use sets the overlay MTU for the dual-stack
    // node, even though it also binds an IPv4 address.
    let dual = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];
    let v6_only = [IpAddr::V6(Ipv6Addr::LOCALHOST)];
    let config = node_config(dual.to_vec(), 24710, V4_A, peer_of_b.clone());
    assert_eq!(config.overlay_mtu(), 1500 - 66);

    let mut a = start_node(&dual, 24710, V4_A, MAC_A, secrets_a, peer_of_b);
    let mut b = start_node(&v6_only, 24711, V4_B, MAC_B, secrets_b, peer_of_a);

    // A's frames reach B over the IPv6 socket, and B's replies come
    // back the same way.
    let payload = b"v6 only underlay";
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = None;
    while Instant::now() < deadline {
        a.feed(
            frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, payload),
            VNET_ZERO,
        )
        .await;
        if let Ok(Some((frame, _))) =
            tokio::time::timeout(Duration::from_millis(50), b.recv_written()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    let frame = delivered.expect("the frame arrives at B's interface");
    assert_frame_payload(&frame, payload);

    b.feed(
        frame::build(MAC_A, MAC_B, ETHERTYPE_IPV4, b"reply"),
        VNET_ZERO,
    )
    .await;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut reply = None;
    while Instant::now() < deadline {
        if let Ok(Some((frame, _))) =
            tokio::time::timeout(Duration::from_millis(50), a.recv_written()).await
        {
            reply = Some(frame);
            break;
        }
    }
    let reply = reply.expect("the reply arrives at A's interface");
    assert_frame_payload(&reply, b"reply");

    stop(&a);
    stop(&b);
}

#[tokio::test]
async fn two_networks_run_independently_in_one_process() {
    // The A side runs two networks as one daemon process would: two
    // drive loops in the same runtime, as `daemon::run` spawns them.
    // The B side does the same with two matching networks.
    // Network one: A (24740) and B (24741).
    let node_a = NodeSecrets::generate();
    let node_b = NodeSecrets::generate();
    // Network two: C (24742) and D (24743).
    let node_c = NodeSecrets::generate();
    let node_d = NodeSecrets::generate();

    let peer_of_b = PeerConfig {
        id: node_b.identity(),
        kem: node_b.kem_public().to_vec(),
        endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24741)),
    };
    let peer_of_a = PeerConfig {
        id: node_a.identity(),
        kem: node_a.kem_public().to_vec(),
        endpoint: None,
    };
    let peer_of_d = PeerConfig {
        id: node_d.identity(),
        kem: node_d.kem_public().to_vec(),
        endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24743)),
    };
    let peer_of_c = PeerConfig {
        id: node_c.identity(),
        kem: node_c.kem_public().to_vec(),
        endpoint: None,
    };

    let v4 = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let v4_c = Ipv4Addr::new(192, 168, 90, 1);
    let v4_d = Ipv4Addr::new(192, 168, 90, 2);
    let a1 = start_node(&v4, 24740, V4_A, MAC_A, node_a, peer_of_b);
    let mut b1 = start_node(&v4, 24741, V4_B, MAC_B, node_b, peer_of_a);
    let a2 = start_node(&v4, 24742, v4_c, MAC_C, node_c, peer_of_d);
    let mut b2 = start_node(&v4, 24743, v4_d, MAC_D, node_d, peer_of_c);

    // Frames flow on both networks.
    let payload = b"net one";
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = None;
    while Instant::now() < deadline {
        a1.feed(
            frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, payload),
            VNET_ZERO,
        )
        .await;
        if let Ok(Some((frame, _))) =
            tokio::time::timeout(Duration::from_millis(50), b1.recv_written()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    assert_frame_payload(&delivered.expect("network one delivers"), payload);

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = None;
    while Instant::now() < deadline {
        a2.feed(
            frame::build(MAC_D, MAC_C, ETHERTYPE_IPV4, b"net two"),
            VNET_ZERO,
        )
        .await;
        if let Ok(Some((frame, _))) =
            tokio::time::timeout(Duration::from_millis(50), b2.recv_written()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    assert_frame_payload(&delivered.expect("network two delivers"), b"net two");

    // A frame for network one's B MAC fed into network two never
    // arrives there: the networks share nothing but the process.
    for _ in 0..3 {
        a2.feed(
            frame::build(MAC_B, MAC_C, ETHERTYPE_IPV4, b"wrong net"),
            VNET_ZERO,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        b2.try_recv_written().is_none(),
        "no frame crossed into network two"
    );

    stop(&a1);
    stop(&b1);
    stop(&a2);
    stop(&b2);
}

#[tokio::test]
async fn broadcast_frames_cross_the_overlay() {
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let peer_of_b = PeerConfig {
        id: secrets_b.identity(),
        kem: secrets_b.kem_public().to_vec(),
        endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24771)),
    };
    let peer_of_a = PeerConfig {
        id: secrets_a.identity(),
        kem: secrets_a.kem_public().to_vec(),
        endpoint: None,
    };

    let v4 = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let a = start_node(&v4, 24770, V4_A, MAC_A, secrets_a, peer_of_b);
    let mut b = start_node(&v4, 24771, V4_B, MAC_B, secrets_b, peer_of_a);

    // Bring the session up with unicast traffic first.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        a.feed(
            frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, b"first"),
            VNET_ZERO,
        )
        .await;
        if let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(50), b.recv_written()).await
        {
            break;
        }
    }

    // A broadcast frame reaches B with its destination and source
    // addresses intact: the group form carries the destination MAC
    // inside the encrypted packet.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = None;
    while Instant::now() < deadline {
        a.feed(
            frame::build([0xff; 6], MAC_A, ETHERTYPE_IPV4, b"to everyone"),
            VNET_ZERO,
        )
        .await;
        if let Ok(Some((frame, _))) =
            tokio::time::timeout(Duration::from_millis(50), b.recv_written()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    let frame = delivered.expect("the broadcast arrives at B's interface");
    let view = frame::parse(&frame).expect("a well-formed frame");
    assert_eq!(view.dst, [0xff; 6]);
    assert_eq!(view.src, MAC_A);
    assert_frame_payload(&frame, b"to everyone");

    stop(&a);
    stop(&b);
}

#[tokio::test]
async fn the_first_broadcast_starts_the_lazy_handshake() {
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let peer_of_b = PeerConfig {
        id: secrets_b.identity(),
        kem: secrets_b.kem_public().to_vec(),
        endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24781)),
    };
    let peer_of_a = PeerConfig {
        id: secrets_a.identity(),
        kem: secrets_a.kem_public().to_vec(),
        endpoint: None,
    };

    let v4 = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let a = start_node(&v4, 24780, V4_A, MAC_A, secrets_a, peer_of_b);
    let mut b = start_node(&v4, 24781, V4_B, MAC_B, secrets_b, peer_of_a);

    // The first broadcast is dropped while the handshake it triggered
    // runs; the kernel's retransmission model says the caller sends
    // again, and the second broadcast crosses.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = None;
    while Instant::now() < deadline {
        a.feed(
            frame::build([0xff; 6], MAC_A, ETHERTYPE_IPV4, b"first"),
            VNET_ZERO,
        )
        .await;
        if let Ok(Some((frame, _))) =
            tokio::time::timeout(Duration::from_millis(50), b.recv_written()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    let frame = delivered.expect("a later broadcast arrives at B's interface");
    let view = frame::parse(&frame).expect("a well-formed frame");
    assert_eq!(view.dst, [0xff; 6]);
    assert_eq!(view.src, MAC_A);

    stop(&a);
    stop(&b);
}

#[tokio::test]
async fn a_gso_frame_splits_and_crosses_the_daemon() {
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let peer_of_b = PeerConfig {
        id: secrets_b.identity(),
        kem: secrets_b.kem_public().to_vec(),
        endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24791)),
    };
    let peer_of_a = PeerConfig {
        id: secrets_a.identity(),
        kem: secrets_a.kem_public().to_vec(),
        endpoint: None,
    };

    let v4 = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let a = start_node(&v4, 24790, V4_A, MAC_A, secrets_a, peer_of_b);
    let mut b = start_node(&v4, 24791, V4_B, MAC_B, secrets_b, peer_of_a);

    // Bring the session up with unicast traffic first.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        a.feed(
            frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, b"first"),
            VNET_ZERO,
        )
        .await;
        if let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(50), b.recv_written()).await
        {
            break;
        }
    }

    // One GSO super-frame from A's kernel: Ethernet, IPv4, and TCP
    // headers over 4000 body bytes, split by the engine into
    // sub-frames that stand alone on the wire. B's interface receives
    // each sub-frame as one plain frame.
    let body = vec![0xa9u8; 4000];
    let super_frame = tcp_super_frame(MAC_B, MAC_A, &body);
    let vnet = VnetHeader {
        flags: 1,
        gso_type: frame::VNET_GSO_TCPV4,
        hdr_len: 54,
        gso_size: 1460,
        csum_start: 34,
        csum_offset: 16,
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut sub_frames = Vec::new();
    while Instant::now() < deadline {
        a.feed(super_frame.clone(), vnet).await;
        sub_frames.clear();
        tokio::time::sleep(Duration::from_millis(300)).await;
        while let Some((frame, _)) = b.try_recv_written() {
            sub_frames.push(frame);
            if sub_frames.len() >= 3 {
                break;
            }
        }
        if sub_frames.len() >= 3 {
            break;
        }
    }
    assert!(
        sub_frames.len() >= 3,
        "the super-frame crossed as several sub-frames, got {}",
        sub_frames.len()
    );

    // Every sub-frame is a plain frame with an IP length of its own,
    // and the bodies rebuild the super-frame's.
    let mut rebuilt = Vec::new();
    let mut body_offset = 0usize;
    for (index, sub) in sub_frames.iter().enumerate() {
        let view = frame::parse(sub).expect("a well-formed sub-frame");
        assert_eq!(view.dst, MAC_B);
        assert_eq!(view.src, MAC_A);
        let total = u16::from_be_bytes([sub[16], sub[17]]);
        assert_eq!(usize::from(total), sub.len() - 14);
        // The sequence number of every sub-frame covers its own body:
        // the base advanced past the bodies the earlier sub-frames
        // took, and the identification advances one per sub-frame.
        let sequence = u32::from_be_bytes([sub[38], sub[39], sub[40], sub[41]]);
        assert_eq!(sequence, 1000 + u32::try_from(body_offset).unwrap());
        let identification = u16::from_be_bytes([sub[18], sub[19]]);
        assert_eq!(identification, u16::try_from(1 + index).unwrap());
        // Every sub-frame but the last clears the PSH and FIN flags,
        // the way the kernel's own segmentation does.
        if index + 1 < sub_frames.len() {
            assert_eq!(
                sub[47] & 0x09,
                0,
                "a non-final sub-frame clears PSH and FIN"
            );
        }
        rebuilt.extend_from_slice(&view.payload[40..]);
        // The next sub-frame's sequence number advanced past this
        // one's body: the frame length minus its Ethernet, IP, and
        // TCP headers.
        body_offset += sub.len() - 54;
    }
    assert_eq!(rebuilt, body);

    stop(&a);
    stop(&b);
}

/// Build one TSO-style super-frame: Ethernet, IPv4, and TCP headers
/// over `body` bytes, with the IP and TCP checksums left at the
/// partial-checksum zero a GSO frame carries.
fn tcp_super_frame(dst: Mac, src: Mac, body: &[u8]) -> Vec<u8> {
    let mut super_frame = Vec::with_capacity(54 + body.len());
    super_frame.extend_from_slice(&dst);
    super_frame.extend_from_slice(&src);
    super_frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    // A 20-byte IPv4 header with IHL 5 and protocol 6; the length and
    // checksum fields stay zero, as the split rewrites them.
    super_frame.extend_from_slice(&[0x45, 0, 0, 0, 0, 1, 0, 0, 64, 6, 0, 0]);
    super_frame.extend_from_slice(&V4_A.octets());
    super_frame.extend_from_slice(&V4_B.octets());
    // Source port, destination port, sequence, acknowledgment, data
    // offset 5, flags PSH and ACK, window, checksum, urgent. The
    // kernel never hands a SYN segment over as GSO.
    super_frame.extend_from_slice(&1234u16.to_be_bytes());
    super_frame.extend_from_slice(&80u16.to_be_bytes());
    super_frame.extend_from_slice(&1000u32.to_be_bytes());
    super_frame.extend_from_slice(&2000u32.to_be_bytes());
    super_frame.push(5 << 4);
    super_frame.push(0x18);
    super_frame.extend_from_slice(&1024u16.to_be_bytes());
    super_frame.extend_from_slice(&[0, 0]);
    super_frame.extend_from_slice(&[0, 0]);
    super_frame.extend_from_slice(body);
    super_frame
}

/// One daemon configuration with the giant path on: an overlay MTU far
/// beyond the derived one and the underlay flag the engine's giant
/// form follows.
#[cfg(target_os = "linux")]
fn giant_node_config(port: u16, address: Ipv4Addr, peer: PeerConfig) -> NodeConfig {
    let mut config = node_config(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], port, address, peer);
    config.interface.mtu = 60_500;
    config.underlay.giant = true;
    config
}

/// Start one daemon of the giant configuration on the loopback
/// underlay with a mock interface.
#[cfg(target_os = "linux")]
fn start_giant_node(
    port: u16,
    address: Ipv4Addr,
    mac: Mac,
    secrets: NodeSecrets,
    peer: PeerConfig,
) -> Node {
    let config = giant_node_config(port, address, peer);
    let (io, kernel) = mock_interface(mac);
    let sockets = SocketSet::bind(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], port, 1500)
        .expect("bind the underlay sockets");
    let handle = tokio::spawn(daemon::drive(config, secrets, io, sockets));
    Node {
        kernel_tx: kernel.frames_tx,
        kernel_rx: kernel.written,
        written: VecDeque::new(),
        neighbors: kernel.neighbors_rx,
        mac_tx: kernel.mac_tx,
        handle,
    }
}

/// A giant frame crosses the real socket path: the sender's burst
/// leaves as one UDP-GSO datagram the kernel splits into wire-sized
/// segments, and the receiver reassembles them — merged by the
/// receive offload or one datagram each — into the one frame.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_giant_frame_crosses_as_a_burst_of_segments() {
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let peer_of_b = PeerConfig {
        id: secrets_b.identity(),
        kem: secrets_b.kem_public().to_vec(),
        endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24796)),
    };
    let peer_of_a = PeerConfig {
        id: secrets_a.identity(),
        kem: secrets_a.kem_public().to_vec(),
        endpoint: None,
    };

    let a = start_giant_node(24795, V4_A, MAC_A, secrets_a, peer_of_b);
    let mut b = start_giant_node(24796, V4_B, MAC_B, secrets_b, peer_of_a);

    // Bring the session up with unicast traffic first.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        a.feed(
            frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, b"first"),
            VNET_ZERO,
        )
        .await;
        if let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(50), b.recv_written()).await
        {
            break;
        }
    }

    // One giant frame: 60 KB of body, far beyond the wire budget,
    // sealed whole and reassembled at the far side.
    let body = vec![0xc3u8; 60_000];
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = None;
    while Instant::now() < deadline {
        a.feed(frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, &body), VNET_ZERO)
            .await;
        if let Ok(Some((frame, _))) =
            tokio::time::timeout(Duration::from_millis(50), b.recv_written()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    let frame = delivered.expect("the giant frame arrives at B's interface");
    assert_frame_payload(&frame, &body);

    stop(&a);
    stop(&b);
}

#[tokio::test]
async fn a_daemon_survives_an_interface_mac_change() {
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let peer_of_b = PeerConfig {
        id: secrets_b.identity(),
        kem: secrets_b.kem_public().to_vec(),
        endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24761)),
    };
    let peer_of_a = PeerConfig {
        id: secrets_a.identity(),
        kem: secrets_a.kem_public().to_vec(),
        endpoint: None,
    };

    let v4 = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let a = start_node(&v4, 24760, V4_A, MAC_A, secrets_a, peer_of_b);
    let mut b = start_node(&v4, 24761, V4_B, MAC_B, secrets_b, peer_of_a);

    // Bring the session up the way the kernel would: frames toward
    // B's declared MAC.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = None;
    while Instant::now() < deadline {
        a.feed(
            frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, b"first"),
            VNET_ZERO,
        )
        .await;
        if let Ok(Some((frame, _))) =
            tokio::time::timeout(Duration::from_millis(50), b.recv_written()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    assert_frame_payload(&delivered.expect("the session came up"), b"first");

    // The interface MAC of B changes under the daemon, as udev's link
    // policy rewrites a fresh TAP address.
    let new_mac_b: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x77];
    b.mac_tx.send(new_mac_b).await.expect("feed B's MAC change");

    // The daemon redeclares the new MAC with a handshake, and frames
    // the kernel now sends to the new address are delivered.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = None;
    while Instant::now() < deadline {
        a.feed(
            frame::build(new_mac_b, MAC_A, ETHERTYPE_IPV4, b"after change"),
            VNET_ZERO,
        )
        .await;
        if let Ok(Some((frame, _))) =
            tokio::time::timeout(Duration::from_millis(50), b.recv_written()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    let frame = delivered.expect("the frame arrives after the redeclaration");
    let view = frame::parse(&frame).expect("a well-formed frame");
    assert_eq!(view.dst, new_mac_b);
    assert_eq!(view.src, MAC_A);
    assert_frame_payload(&frame, b"after change");

    stop(&a);
    stop(&b);
}

#[tokio::test]
async fn asymmetric_peers_see_only_the_hub() {
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let secrets_c = NodeSecrets::generate();
    let port_a = 24800;
    let port_b = 24801;
    let port_c = 24802;
    let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b);
    let addr_c = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_c);
    let v4_a = Ipv4Addr::new(192, 168, 92, 1);
    let v4_b = Ipv4Addr::new(192, 168, 92, 2);
    let v4_c = Ipv4Addr::new(192, 168, 92, 3);

    let peer_of_b = PeerConfig {
        id: secrets_b.identity(),
        kem: secrets_b.kem_public().to_vec(),
        endpoint: Some(addr_b),
    };
    let peer_of_c = PeerConfig {
        id: secrets_c.identity(),
        kem: secrets_c.kem_public().to_vec(),
        endpoint: Some(addr_c),
    };
    let peer_of_a = PeerConfig {
        id: secrets_a.identity(),
        kem: secrets_a.kem_public().to_vec(),
        endpoint: None,
    };

    let v4 = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let mut hub = start_node_with_peers(
        &v4,
        port_a,
        v4_a,
        MAC_A,
        secrets_a,
        vec![peer_of_b, peer_of_c],
    );
    let mut spoke_b = start_node(&v4, port_b, v4_b, MAC_B, secrets_b, peer_of_a.clone());
    let mut spoke_c = start_node(&v4, port_c, v4_c, MAC_C, secrets_c, peer_of_a);

    // The hub reaches spoke B.
    let payload = b"hub to b";
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = None;
    while Instant::now() < deadline {
        hub.feed(
            frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, payload),
            VNET_ZERO,
        )
        .await;
        if let Ok(Some((frame, _))) =
            tokio::time::timeout(Duration::from_millis(50), spoke_b.recv_written()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    assert_frame_payload(&delivered.expect("spoke B receives from the hub"), payload);

    // The hub reaches spoke C.
    let payload = b"hub to c";
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = None;
    while Instant::now() < deadline {
        hub.feed(
            frame::build(MAC_C, MAC_A, ETHERTYPE_IPV4, payload),
            VNET_ZERO,
        )
        .await;
        if let Ok(Some((frame, _))) =
            tokio::time::timeout(Duration::from_millis(50), spoke_c.recv_written()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    assert_frame_payload(&delivered.expect("spoke C receives from the hub"), payload);

    // A spoke reaches the hub.
    spoke_b
        .feed(
            frame::build(MAC_A, MAC_B, ETHERTYPE_IPV4, b"b to hub"),
            VNET_ZERO,
        )
        .await;
    let (frame, _) = tokio::time::timeout(Duration::from_secs(1), hub.recv_written())
        .await
        .expect("the hub receives within the deadline")
        .expect("a frame arrived");
    assert_frame_payload(&frame, b"b to hub");

    // Each spoke's neighbour table carries the hub and never the other
    // spoke; the hub carries both spokes.
    let hub_seen_by_b = installed_ips(&mut spoke_b).await;
    assert_eq!(hub_seen_by_b, vec![IpAddr::V4(v4_a)]);
    let hub_seen_by_c = installed_ips(&mut spoke_c).await;
    assert_eq!(hub_seen_by_c, vec![IpAddr::V4(v4_a)]);
    let seen_by_hub = installed_ips(&mut hub).await;
    assert!(seen_by_hub.contains(&IpAddr::V4(v4_b)));
    assert!(seen_by_hub.contains(&IpAddr::V4(v4_c)));
    assert!(!seen_by_hub.contains(&IpAddr::V4(v4_a)));

    // A unicast frame from spoke B toward spoke C's MAC does not
    // cross the hub or reach spoke C.
    spoke_b
        .feed(
            frame::build(MAC_C, MAC_B, ETHERTYPE_IPV4, b"b to c"),
            VNET_ZERO,
        )
        .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(spoke_c.try_recv_written().is_none());
    assert!(hub.try_recv_written().is_none());

    // A broadcast from spoke B reaches the hub but is never re-flooded
    // to spoke C.
    spoke_b
        .feed(
            frame::build([0xff; 6], MAC_B, ETHERTYPE_IPV4, b"b broadcast"),
            VNET_ZERO,
        )
        .await;
    let (frame, _) = tokio::time::timeout(Duration::from_secs(1), hub.recv_written())
        .await
        .expect("the hub receives the broadcast")
        .expect("a frame arrived");
    assert_frame_payload(&frame, b"b broadcast");
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        spoke_c.try_recv_written().is_none(),
        "the hub never forwards a received group frame"
    );

    stop(&hub);
    stop(&spoke_b);
    stop(&spoke_c);
}

/// A numbered stream of frames crosses several rekeys of a short
/// period over the real sockets: every frame of the stream arrives,
/// exactly once and in order, whatever each switch of the session did
/// underneath. The keepalives that confirm each fresh session carry no
/// frame, so the stream the interface writes holds nothing but the
/// frames the kernel fed.
#[tokio::test]
async fn a_frame_stream_crosses_rekeys_without_loss() {
    // The numbered stream: six hundred frames at a ten-millisecond
    // cadence, six seconds of traffic across three rekeys.
    const COUNT: usize = 600;
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let peer_of_b = PeerConfig {
        id: secrets_b.identity(),
        kem: secrets_b.kem_public().to_vec(),
        endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24_811)),
    };
    let peer_of_a = PeerConfig {
        id: secrets_a.identity(),
        kem: secrets_a.kem_public().to_vec(),
        endpoint: None,
    };

    // A two-second rekey period turns the session over three times
    // while the stream runs.
    let period = Duration::from_secs(2);
    let v4 = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let a = start_node_with_period(&v4, 24_810, V4_A, MAC_A, secrets_a, vec![peer_of_b], period);
    let mut b =
        start_node_with_period(&v4, 24_811, V4_B, MAC_B, secrets_b, vec![peer_of_a], period);

    // Bring the session up.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        a.feed(
            frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, b"warm"),
            VNET_ZERO,
        )
        .await;
        if let Ok(Some((frame, _))) =
            tokio::time::timeout(Duration::from_millis(50), b.recv_written()).await
        {
            assert_frame_payload(&frame, b"warm");
            break;
        }
    }

    let mut received: Vec<u64> = Vec::new();
    for number in 0..COUNT {
        a.feed(
            frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, &(number as u64).to_be_bytes()),
            VNET_ZERO,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        while let Some((frame, _)) = b.try_recv_written() {
            let view = frame::parse(&frame).expect("a well-formed frame");
            received.push(u64::from_be_bytes(
                view.payload[..8].try_into().expect("the number arrived"),
            ));
        }
    }

    // The tail of the stream drains within the same cadence.
    let deadline = Instant::now() + Duration::from_secs(2);
    while received.len() < COUNT && Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(50), b.recv_written()).await {
            Ok(Some((frame, _))) => {
                let view = frame::parse(&frame).expect("a well-formed frame");
                received.push(u64::from_be_bytes(
                    view.payload[..8].try_into().expect("the number arrived"),
                ));
            }
            Ok(None) => break,
            Err(_) => {}
        }
    }

    assert_eq!(
        received.len(),
        COUNT,
        "the stream lost frames across the rekeys"
    );
    for (index, number) in received.iter().enumerate() {
        assert_eq!(
            *number, index as u64,
            "the stream arrived out of order or duplicated"
        );
    }

    stop(&a);
    stop(&b);
}

/// The metrics endpoint serves the reassembly counters of the daemon's
/// networks in the Prometheus text format: a scrape answers with the
/// metric lines of every configured peer, labeled by network and peer,
/// and the keepalives and plain frames the traffic carries move no
/// reassembly counter.
#[tokio::test]
async fn the_metrics_endpoint_serves_the_counters() {
    use mlan::metrics::{self, NetworkMetrics};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let peer_of_b = PeerConfig {
        id: secrets_b.identity(),
        kem: secrets_b.kem_public().to_vec(),
        endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24_821)),
    };
    let peer_of_a = PeerConfig {
        id: secrets_a.identity(),
        kem: secrets_a.kem_public().to_vec(),
        endpoint: None,
    };

    let v4 = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let config = node_config(v4.to_vec(), 24_820, V4_A, peer_of_b);
    let (io, kernel) = mock_interface(MAC_A);
    // The metrics label names the interface the daemon drives, which
    // the platform layer reports.
    let interface = io.name.clone();
    let sockets = SocketSet::bind(&v4, 24_820, 1500).expect("bind the underlay sockets");
    let (metrics_tx, metrics_rx) = tokio::sync::watch::channel(NetworkMetrics::empty(&interface));
    let a = Node {
        kernel_tx: kernel.frames_tx,
        kernel_rx: kernel.written,
        written: VecDeque::new(),
        neighbors: kernel.neighbors_rx,
        mac_tx: kernel.mac_tx,
        handle: tokio::spawn(daemon::drive_with_metrics(
            config,
            secrets_a,
            io,
            sockets,
            Some(metrics_tx),
        )),
    };
    let mut b = start_node(&v4, 24_821, V4_B, MAC_B, secrets_b, peer_of_a);

    // The endpoint listens on an ephemeral loopback port.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the metrics endpoint");
    let endpoint = listener.local_addr().expect("the ephemeral address");
    let server = tokio::spawn(metrics::serve(listener, vec![metrics_rx]));

    // Bring the session up and cross a frame.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        a.feed(
            frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, b"warm"),
            VNET_ZERO,
        )
        .await;
        if let Ok(Some((frame, _))) =
            tokio::time::timeout(Duration::from_millis(50), b.recv_written()).await
        {
            assert_frame_payload(&frame, b"warm");
            break;
        }
    }
    // One tick publishes the counters; the session traffic crosses
    // none of them.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Scrape.
    let mut stream = tokio::net::TcpStream::connect(endpoint)
        .await
        .expect("connect to the endpoint");
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: scraper\r\nConnection: close\r\n\r\n")
        .await
        .expect("send the scrape");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .await
        .expect("read the answer");
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.contains("text/plain; version=0.0.4"));
    let label = format!("mlan_burst_reassembled_total{{network=\"{interface}\",peer=\"");
    assert!(response.contains(&label));
    assert!(response.contains(&format!(
        "mlan_burst_open_windows{{network=\"{interface}\",peer=\""
    )));

    // A path the endpoint does not serve answers its error.
    let mut missing = tokio::net::TcpStream::connect(endpoint)
        .await
        .expect("connect to the endpoint");
    missing
        .write_all(b"GET /nope HTTP/1.1\r\nHost: scraper\r\nConnection: close\r\n\r\n")
        .await
        .expect("send the scrape");
    let mut answer = String::new();
    missing
        .read_to_string(&mut answer)
        .await
        .expect("read the answer");
    assert!(answer.starts_with("HTTP/1.1 404 Not Found\r\n"));

    a.handle.abort();
    b.handle.abort();
    server.abort();
}
