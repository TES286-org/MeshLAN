//! Throughput benchmark of the whole daemon path minus the interface:
//! two `daemon::drive` loops over real loopback UDP sockets and mock
//! interfaces, with a full-MTU frame stream in one direction. Run with
//! `cargo bench` — see `docs/BENCHMARKS.md`.

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use criterion::{criterion_group, criterion_main, Criterion, Throughput};

use mlan::daemon;
use mlan::platform::{self, MockKernel};
use mlan::transport::SocketSet;
use mlan_core::crypto::NodeSecrets;
use mlan_core::frame::{self, VnetHeader};
use mlan_core::{
    InterfaceConfig, IpNet, Mac, NodeConfig, PeerConfig, SessionConfig, UnderlayConfig,
};

/// The overlay addresses of the two nodes.
const V4_A: Ipv4Addr = Ipv4Addr::new(192, 168, 90, 1);
const V4_B: Ipv4Addr = Ipv4Addr::new(192, 168, 90, 2);
const MAC_A: Mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const MAC_B: Mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

/// The payload of one frame: a full derived overlay MTU minus the
/// Ethernet and IPv4 headers.
const PAYLOAD: usize = 1454 - 14 - 20;

/// One node of the benchmark: the drive task, its handle, and the
/// mock kernel on its other end.
struct Node {
    handle: tokio::task::JoinHandle<anyhow::Result<()>>,
    kernel: MockKernel,
}

/// Start one node: the drive loop over a mock interface and real
/// loopback UDP sockets.
fn start_node(
    port: u16,
    address: Ipv4Addr,
    mac: Mac,
    secrets: NodeSecrets,
    peer: PeerConfig,
) -> anyhow::Result<Node> {
    let (mut io, kernel) = platform::mock();
    io.mac = mac;
    let sockets = SocketSet::bind(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], port, 1500)?;
    let config = NodeConfig {
        interface: InterfaceConfig {
            name: "bench0".into(),
            mac: None,
            mtu: 0,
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
            giant: false,
            parity: mlan_core::burst::ParityProfile::Adaptive,
        },
        session: SessionConfig {
            handshake_period: Duration::from_secs(3600),
            retry_period: Duration::from_secs(5),
            retry_max: 4,
        },
        peers: vec![peer],
    };
    let handle = tokio::spawn(daemon::drive(config, secrets, io, sockets));
    Ok(Node { handle, kernel })
}

/// How long a delivered stream may stay silent before the measurement
/// calls it the end: a run that loses datagrams — the kernel drops
/// what an exhausted receive buffer cannot hold — reports the frames
/// that crossed instead of waiting out the watchdog on the rest.
const IDLE_GRACE: Duration = Duration::from_millis(500);

/// The measurement: `frames` full-MTU frames from A's kernel to
/// B's, and the payload bytes per second the path delivered.
async fn run_once(port_a: u16, port_b: u16, frames: usize, frame: &[u8]) -> f64 {
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let peer_of_b = PeerConfig {
        id: secrets_b.identity(),
        kem: secrets_b.kem_public().to_vec(),
        endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b)),
    };
    let peer_of_a = PeerConfig {
        id: secrets_a.identity(),
        kem: secrets_a.kem_public().to_vec(),
        endpoint: None,
    };
    let a = start_node(port_a, V4_A, MAC_A, secrets_a, peer_of_b).expect("node A starts");
    let mut b = start_node(port_b, V4_B, MAC_B, secrets_b, peer_of_a).expect("node B starts");

    // Bring the lazy session up with unicast traffic.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        a.kernel
            .frames_tx
            .send(vec![(
                frame::build(MAC_B, MAC_A, frame::ETHERTYPE_IPV4, b"warm"),
                VnetHeader::ZERO,
            )])
            .await
            .expect("feed A's interface");
        if let Ok(Some(_)) =
            tokio::time::timeout(Duration::from_millis(50), b.kernel.written.recv()).await
        {
            break;
        }
    }

    // The measurement: a feeder task pushes the frames as fast as the
    // channel takes them, and the measurement counts the frames that
    // arrive at B's interface — a plain receive per frame, so the
    // harness adds no per-frame timer of its own. A silence longer
    // than the grace period ends the count: the frames still missing
    // crossed into a receive buffer that had no room, and waiting
    // them out reports the delivery, not the stall.
    let start = Instant::now();
    let feeder = {
        let frames_tx = a.kernel.frames_tx.clone();
        let frame = frame.to_vec();
        tokio::spawn(async move {
            for _ in 0..frames {
                frames_tx
                    .send(vec![(frame.clone(), VnetHeader::ZERO)])
                    .await
                    .expect("feed A's interface");
            }
        })
    };
    let mut delivered = 0;
    let mut last_delivery = Instant::now();
    let watchdog = last_delivery + Duration::from_secs(20);
    while delivered < frames && last_delivery < watchdog {
        match tokio::time::timeout_at(
            tokio::time::Instant::from_std(last_delivery) + IDLE_GRACE,
            b.kernel.written.recv(),
        )
        .await
        {
            Ok(Some(batch)) => {
                delivered += batch.len();
                last_delivery = Instant::now();
            }
            Ok(None) | Err(_) => break,
        }
    }
    feeder.abort();
    let elapsed = last_delivery.duration_since(start);
    a.handle.abort();
    b.handle.abort();
    if elapsed.as_secs_f64() > 0.0 {
        f64::from(u32::try_from(delivered * frame.len()).expect("the bytes fit a u32"))
            / elapsed.as_secs_f64()
    } else {
        0.0
    }
}

/// The daemon path benchmark: two nodes, one frame direction, full-MTU
/// frames.
fn bench_daemon(c: &mut Criterion) {
    let mut group = c.benchmark_group("daemon");
    group.throughput(Throughput::Bytes(PAYLOAD as u64));
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(10));
    let frame = frame::build(MAC_B, MAC_A, frame::ETHERTYPE_IPV4, &vec![0x5au8; PAYLOAD]);
    group.bench_function("loopback-udp", |b| {
        // The bench mirrors the daemon runtime: one worker carries
        // both drive loops and every task they spawn.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("the benchmark runtime");
        let mut ports = (25900u16..).step_by(2);
        b.iter_custom(|iters| {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                let port_a = ports.next().expect("ports remain");
                let port_b = port_a + 1;
                let frame = frame.clone();
                let start = Instant::now();
                let rate = rt.block_on(run_once(port_a, port_b, 2000, &frame));
                total += start.elapsed();
                println!("daemon path: {:.3} Gbit/s of payload", rate * 8.0 / 1e9);
                black_box(rate);
            }
            total
        });
    });
    group.finish();
}

criterion_group!(benches, bench_daemon);
criterion_main!(benches);
