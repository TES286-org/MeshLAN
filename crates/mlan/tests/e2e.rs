//! Daemon integration test: two full daemon loops, mock interfaces,
//! real UDP sockets.
//!
//! This exercises everything except the kernel TAP device and the
//! netlink neighbour entries: configuration, the engine, the channel
//! plumbing, the underlay socket, and the timer. The kernel-level
//! counterpart runs in CI as `scripts/e2e-tap.sh`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use mlan::daemon;
use mlan::platform::{self, InterfaceIo, MockKernel, NeighborCommand};
use mlan_core::crypto::NodeSecrets;
use mlan_core::frame::{self, ETHERTYPE_IPV4};
use mlan_core::{
    InterfaceConfig, IpNet, Mac, NodeConfig, PeerConfig, SessionConfig, UnderlayConfig,
};

const MAC_A: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
const MAC_B: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
const ADDR_B: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24701);
const V4_A: Ipv4Addr = Ipv4Addr::new(192, 168, 88, 1);
const V4_B: Ipv4Addr = Ipv4Addr::new(192, 168, 88, 2);

fn node_config(port: u16, address: Ipv4Addr, peer: PeerConfig) -> NodeConfig {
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
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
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
    handle: tokio::task::JoinHandle<anyhow::Result<()>>,
}

/// Build a mock interface with this node's MAC.
fn mock_interface(mac: Mac) -> (InterfaceIo, MockKernel) {
    let (mut io, kernel) = platform::mock();
    io.mac = mac;
    (io, kernel)
}

/// Start one daemon on the loopback underlay with a mock interface.
async fn start_node(
    port: u16,
    address: Ipv4Addr,
    mac: Mac,
    secrets: NodeSecrets,
    peer: PeerConfig,
) -> Node {
    let config = node_config(port, address, peer);
    let (io, kernel) = mock_interface(mac);
    let bind = SocketAddr::new(config.underlay.bind, config.underlay.port);
    let socket = tokio::net::UdpSocket::bind(bind)
        .await
        .expect("bind the underlay socket");
    let handle = tokio::spawn(daemon::drive(config, secrets, io, socket));
    Node {
        kernel_tx: kernel.frames_tx,
        kernel_rx: kernel.written,
        neighbors: kernel.neighbors_rx,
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

    let mut a = start_node(24700, V4_A, MAC_A, secrets_a, peer_of_b).await;
    let mut b = start_node(24701, V4_B, MAC_B, secrets_b, peer_of_a).await;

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
