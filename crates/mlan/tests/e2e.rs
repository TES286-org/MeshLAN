//! Daemon integration test: two full daemon loops, mock interfaces,
//! real UDP sockets.
//!
//! This exercises everything except the kernel TAP device and the
//! netlink neighbour entries: configuration, the engine, the channel
//! plumbing, the underlay socket, and the timer. The kernel-level
//! counterpart runs in CI as `scripts/e2e-tap.sh`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use mlan::daemon;
use mlan::platform::{self, InterfaceIo, MockKernel, NeighborCommand};
use mlan::transport::SocketSet;
use mlan_core::crypto::NodeSecrets;
use mlan_core::frame::{self, ETHERTYPE_IPV4};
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

fn node_config(binds: Vec<IpAddr>, port: u16, address: Ipv4Addr, peer: PeerConfig) -> NodeConfig {
    NodeConfig {
        interface: InterfaceConfig {
            name: "mlan0".into(),
            mac: None,
            mtu: 0,
            addresses: vec![IpNet {
                addr: IpAddr::V4(address),
                prefix: 24,
            }],
        },
        underlay: UnderlayConfig {
            bind: binds,
            port,
            mtu: 1500,
        },
        session: SessionConfig {
            handshake_period: Duration::from_secs(30),
            retry_period: Duration::from_secs(5),
            retry_max: 4,
        },
        peers: vec![peer],
    }
}

/// A started node: the daemon task and the mock interface ends.
struct Node {
    kernel_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    kernel_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    neighbors: tokio::sync::mpsc::Receiver<NeighborCommand>,
    mac_tx: tokio::sync::mpsc::Sender<Mac>,
    handle: tokio::task::JoinHandle<anyhow::Result<()>>,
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
    let config = node_config(binds.to_vec(), port, address, peer);
    let (io, kernel) = mock_interface(mac);
    let sockets = SocketSet::bind(binds, port).expect("bind the underlay sockets");
    let handle = tokio::spawn(daemon::drive(config, secrets, io, sockets));
    Node {
        kernel_tx: kernel.frames_tx,
        kernel_rx: kernel.written,
        neighbors: kernel.neighbors_rx,
        mac_tx: kernel.mac_tx,
        handle,
    }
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
        a.kernel_tx
            .send(frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, payload))
            .await
            .expect("feed A's interface");
        if let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(50), b.kernel_rx.recv()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    let frame = delivered.expect("the frame arrives at B's interface");
    let view = frame::parse(&frame).expect("a well-formed frame");
    assert_eq!(view.dst, MAC_B);
    assert_eq!(view.src, MAC_A);
    assert_eq!(view.payload, payload);

    // The handshake declared B's address to A: a neighbour entry
    // install reached the platform layer.
    let neighbor = tokio::time::timeout(Duration::from_secs(1), a.neighbors.recv())
        .await
        .expect("neighbour entry within the deadline")
        .expect("a neighbour entry was installed");
    assert_eq!(neighbor.ip, IpAddr::V4(V4_B));
    assert_eq!(neighbor.mac, MAC_B);

    // And the reply travels back through the real socket.
    b.kernel_tx
        .send(frame::build(MAC_A, MAC_B, ETHERTYPE_IPV4, b"reply"))
        .await
        .expect("feed B's interface");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut reply = None;
    while Instant::now() < deadline {
        if let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(50), a.kernel_rx.recv()).await
        {
            reply = Some(frame);
            break;
        }
    }
    let reply = reply.expect("the reply arrives at A's interface");
    let view = frame::parse(&reply).expect("a well-formed frame");
    assert_eq!(view.dst, MAC_A);
    assert_eq!(view.payload, b"reply");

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
        a.kernel_tx
            .send(frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, payload))
            .await
            .expect("feed A's interface");
        if let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(50), b.kernel_rx.recv()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    let frame = delivered.expect("the frame arrives at B's interface");
    let view = frame::parse(&frame).expect("a well-formed frame");
    assert_eq!(view.payload, payload);

    b.kernel_tx
        .send(frame::build(MAC_A, MAC_B, ETHERTYPE_IPV4, b"reply"))
        .await
        .expect("feed B's interface");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut reply = None;
    while Instant::now() < deadline {
        if let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(50), a.kernel_rx.recv()).await
        {
            reply = Some(frame);
            break;
        }
    }
    let reply = reply.expect("the reply arrives at A's interface");
    assert_eq!(
        frame::parse(&reply).expect("a well-formed frame").payload,
        b"reply"
    );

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
        a1.kernel_tx
            .send(frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, payload))
            .await
            .expect("feed network one on the A side");
        if let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(50), b1.kernel_rx.recv()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    assert_eq!(
        frame::parse(&delivered.expect("network one delivers"))
            .unwrap()
            .payload,
        payload
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = None;
    while Instant::now() < deadline {
        a2.kernel_tx
            .send(frame::build(MAC_D, MAC_C, ETHERTYPE_IPV4, b"net two"))
            .await
            .expect("feed network two on the A side");
        if let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(50), b2.kernel_rx.recv()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    assert_eq!(
        frame::parse(&delivered.expect("network two delivers"))
            .unwrap()
            .payload,
        b"net two"
    );

    // A frame for network one's B MAC fed into network two never
    // arrives there: the networks share nothing but the process.
    for _ in 0..3 {
        a2.kernel_tx
            .send(frame::build(MAC_B, MAC_C, ETHERTYPE_IPV4, b"wrong net"))
            .await
            .expect("feed network two with network one's destination");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        b2.kernel_rx.try_recv().is_err(),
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
        a.kernel_tx
            .send(frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, b"first"))
            .await
            .expect("feed A's interface");
        if let Ok(Some(_)) =
            tokio::time::timeout(Duration::from_millis(50), b.kernel_rx.recv()).await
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
        a.kernel_tx
            .send(frame::build(
                [0xff; 6],
                MAC_A,
                ETHERTYPE_IPV4,
                b"to everyone",
            ))
            .await
            .expect("feed A's interface with a broadcast");
        if let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(50), b.kernel_rx.recv()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    let frame = delivered.expect("the broadcast arrives at B's interface");
    let view = frame::parse(&frame).expect("a well-formed frame");
    assert_eq!(view.dst, [0xff; 6]);
    assert_eq!(view.src, MAC_A);
    assert_eq!(view.payload, b"to everyone");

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
        a.kernel_tx
            .send(frame::build([0xff; 6], MAC_A, ETHERTYPE_IPV4, b"first"))
            .await
            .expect("feed A's interface with a broadcast");
        if let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(50), b.kernel_rx.recv()).await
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
        a.kernel_tx
            .send(frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, b"first"))
            .await
            .expect("feed A's interface");
        if let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(50), b.kernel_rx.recv()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    assert_eq!(
        frame::parse(&delivered.expect("the session came up"))
            .unwrap()
            .payload,
        b"first"
    );

    // The interface MAC of B changes under the daemon, as udev's link
    // policy rewrites a fresh TAP address.
    let new_mac_b: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x77];
    b.mac_tx.send(new_mac_b).await.expect("feed B's MAC change");

    // The daemon redeclares the new MAC with a handshake, and frames
    // the kernel now sends to the new address are delivered.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = None;
    while Instant::now() < deadline {
        a.kernel_tx
            .send(frame::build(
                new_mac_b,
                MAC_A,
                ETHERTYPE_IPV4,
                b"after change",
            ))
            .await
            .expect("feed A's interface with the new destination");
        if let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(50), b.kernel_rx.recv()).await
        {
            delivered = Some(frame);
            break;
        }
    }
    let frame = delivered.expect("the frame arrives after the redeclaration");
    let view = frame::parse(&frame).expect("a well-formed frame");
    assert_eq!(view.dst, new_mac_b);
    assert_eq!(view.src, MAC_A);
    assert_eq!(view.payload, b"after change");

    stop(&a);
    stop(&b);
}
