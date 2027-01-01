//! Kernel-path tests under a reordering underlay: the loopback itself
//! carries the burst traffic of two daemons while `tc netem` delays
//! and reorders it, which exercises the paths a reordering network
//! shows the daemon — whole bursts arriving behind their successors,
//! a frame losing no segment to the reorder. The tests need the
//! rights `tc` needs on the loopback's network namespace; without
//! them — the plain test job runs unprivileged — each test prints a
//! line and returns. Run them inside a user network namespace:
//!
//! ```sh
//! unshare -Urnm sh -c 'ip link set lo up; cargo test -p mlan --test netem'
//! ```

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::time::{Duration, Instant};

use mlan::daemon;
use mlan::platform::{self, FrameBatch, InterfaceFrame};
use mlan::transport::SocketSet;
use mlan_core::crypto::NodeSecrets;
use mlan_core::frame::{self, VnetHeader, ETHERTYPE_IPV4};
use mlan_core::{
    InterfaceConfig, IpNet, Mac, NodeConfig, PeerConfig, SessionConfig, UnderlayConfig,
};

const MAC_A: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
const MAC_B: Mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
const V4_A: Ipv4Addr = Ipv4Addr::new(192, 168, 89, 1);
const V4_B: Ipv4Addr = Ipv4Addr::new(192, 168, 89, 2);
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

/// The qdisc of the loopback is one shared resource, so the tests that
/// shape it run one at a time, whatever threads the harness hands
/// them. The lock is async-aware because each test holds it across its
/// awaits.
static QDISC_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Hold the qdisc for one test.
async fn hold_qdisc() -> tokio::sync::MutexGuard<'static, ()> {
    QDISC_LOCK.lock().await
}

/// Run `tc` with `arguments`, whether it succeeded.
fn tc(arguments: &[&str]) -> bool {
    Command::new("tc")
        .args(arguments)
        .status()
        .is_ok_and(|status| status.success())
}

/// The netem qdisc the loopback carries while a test runs, restored
/// when it ends.
struct Qdisc {
    applied: bool,
}

impl Qdisc {
    /// Install netem on the loopback. Returns `None` — and prints why
    /// — when this process lacks the rights the qdisc needs, so the
    /// unprivileged test job skips the tests.
    fn install() -> Option<Qdisc> {
        // The limit holds a full stream of bursts: netem splits each
        // UDP-GSO burst into wire-sized packets at enqueue, and its
        // default thousand-packet queue tail-drops a back-to-back
        // stream before the reorder machinery ever sees it.
        let configured = tc(&[
            "qdisc", "replace", "dev", "lo", "root", "netem", "limit", "100000", "delay", "1ms",
        ]);
        if !configured {
            eprintln!("skipped: no netem on the loopback; run inside a network namespace");
            return None;
        }
        Some(Qdisc { applied: true })
    }

    /// Point the installed qdisc at `arguments`.
    fn change(&self, arguments: &[&str]) {
        assert!(self.applied, "the qdisc must still be installed");
        let mut command = [
            "qdisc", "change", "dev", "lo", "root", "netem", "limit", "100000",
        ]
        .to_vec();
        command.extend_from_slice(arguments);
        assert!(tc(&command), "the qdisc change must hold");
    }
}

impl Drop for Qdisc {
    fn drop(&mut self) {
        if self.applied {
            tc(&["qdisc", "del", "dev", "lo", "root"]);
        }
    }
}

/// A started daemon: the task handle and the mock interface ends.
struct Node {
    kernel_tx: tokio::sync::mpsc::Sender<FrameBatch>,
    written: VecDeque<InterfaceFrame>,
    written_rx: tokio::sync::mpsc::Receiver<FrameBatch>,
    handle: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Node {
    /// Feed one frame into the interface, as the local kernel would.
    async fn feed(&self, frame: Vec<u8>) {
        self.kernel_tx
            .send(vec![(frame, VNET_ZERO)])
            .await
            .expect("feed the interface");
    }

    /// Take the next written frame when one already arrived.
    fn try_written(&mut self) -> Option<InterfaceFrame> {
        while self.written.is_empty() {
            match self.written_rx.try_recv() {
                Ok(batch) => self.written.extend(batch),
                Err(_) => break,
            }
        }
        self.written.pop_front()
    }

    /// Stop the daemon task.
    fn stop(self) {
        self.handle.abort();
    }
}

/// Start one daemon of the giant configuration on the loopback
/// underlay with a mock interface.
fn start_giant_node(
    port: u16,
    address: Ipv4Addr,
    mac: Mac,
    secrets: NodeSecrets,
    peer: PeerConfig,
) -> Node {
    start_giant_node_with_period(port, address, mac, secrets, peer, Duration::from_secs(30))
}

/// Start one giant-configuration daemon whose sessions re-handshake
/// every `handshake_period`, for the tests that drive a stream across
/// several rekeys.
fn start_giant_node_with_period(
    port: u16,
    address: Ipv4Addr,
    mac: Mac,
    secrets: NodeSecrets,
    peer: PeerConfig,
    handshake_period: Duration,
) -> Node {
    let config = NodeConfig {
        interface: InterfaceConfig {
            name: "mock0".into(),
            mac: None,
            mtu: 60_500,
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
            parity: mlan_core::burst::ParityProfile::Adaptive,
        },
        session: SessionConfig {
            handshake_period,
            retry_period: Duration::from_secs(5),
            retry_max: 4,
        },
        peers: vec![peer],
    };
    let (mut io, kernel) = platform::mock();
    io.mac = mac;
    let sockets = SocketSet::bind(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], port, 1500)
        .expect("bind the underlay sockets");
    let handle = tokio::spawn(daemon::drive(config, secrets, io, sockets));
    Node {
        kernel_tx: kernel.frames_tx,
        written: VecDeque::new(),
        written_rx: kernel.written,
        handle,
    }
}

/// The peer record of `secrets` as its partner's configuration
/// names it, reachable at `endpoint` or left for discovery.
fn peer_of(secrets: &NodeSecrets, endpoint: Option<SocketAddr>) -> PeerConfig {
    PeerConfig {
        id: secrets.identity(),
        kem: secrets.kem_public().to_vec(),
        endpoint,
    }
}

/// Bring the session up with small frames until one delivers, under
/// whatever the qdisc currently does.
async fn warm_session(a: &Node, b: &mut Node) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        a.feed(frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, b"warm"))
            .await;
        if let Some((frame, _)) = b.try_written() {
            assert_frame_payload(&frame, b"warm");
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the session never came up under the qdisc");
}

/// Feed `count` giant frames of `fill` back to back and return the
/// frames the far side wrote within a generous span.
async fn giant_stream(a: &Node, b: &mut Node, count: usize, fill: u8) -> Vec<Vec<u8>> {
    let body = vec![fill; 60_000];
    for _ in 0..count {
        a.feed(frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, &body))
            .await;
        // One burst a few milliseconds apart: the pacing keeps each
        // wave the reorder releases inside the receive buffer the
        // kernel clamps an unprivileged socket to, while the delay
        // still interleaves the streams a couple of bursts deep.
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut delivered = Vec::new();
    while delivered.len() < count && Instant::now() < deadline {
        if let Some((frame, _)) = b.try_written() {
            delivered.push(frame);
        } else {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    if delivered.len() < count {
        let stats = Command::new("tc")
            .args(["-s", "qdisc", "show", "dev", "lo"])
            .output()
            .expect("read the qdisc statistics");
        eprintln!("{}", String::from_utf8_lossy(&stats.stdout));
    }
    delivered
}

/// A reordering underlay at a delay past the old grace must not lose a
/// giant frame: whole bursts arrive behind their successors — the
/// underlay hands a share of them straight through — and the reassembly
/// ring reopens a window for the delayed ones instead of dropping
/// them as stale. The reorder at a five-millisecond delay sits where
/// the fixed grace from a window's opening once expired the window
/// under its own stragglers.
#[tokio::test]
async fn reordered_giant_bursts_deliver_whole_behind_their_successors() {
    let _serialized = hold_qdisc().await;
    let Some(qdisc) = Qdisc::install() else {
        return;
    };

    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let peer_of_b = peer_of(
        &secrets_b,
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24_851)),
    );
    let peer_of_a = peer_of(&secrets_a, None);
    let a = start_giant_node(24_850, V4_A, MAC_A, secrets_a, peer_of_b);
    let mut b = start_giant_node(24_851, V4_B, MAC_B, secrets_b, peer_of_a);

    warm_session(&a, &mut b).await;
    // Drain the warm frames still in flight, so only the giant frames
    // the stream feeds reach the collection.
    tokio::time::sleep(Duration::from_millis(50)).await;
    while let Some((_frame, _)) = b.try_written() {}
    qdisc.change(&["delay", "5ms", "reorder", "25%", "50%"]);

    // Whole bursts reordered behind their successors deliver whole.
    let delivered = giant_stream(&a, &mut b, 128, 0x5a).await;
    assert_eq!(delivered.len(), 128, "the reordered stream lost nothing");
    for frame in &delivered {
        assert_frame_payload(frame, &vec![0x5a; 60_000]);
    }

    // A heavier reorder holds too: half the bursts jump ahead.
    qdisc.change(&["delay", "5ms", "reorder", "50%", "50%"]);
    let delivered = giant_stream(&a, &mut b, 128, 0x5b).await;
    assert_eq!(delivered.len(), 128, "the heavier reorder lost nothing");
    for frame in &delivered {
        assert_frame_payload(frame, &vec![0x5b; 60_000]);
    }

    a.stop();
    b.stop();
    drop(qdisc);
}

/// A rekey that fires mid-stream under a reordering underlay loses no
/// giant frame: the bursts the replaced session sealed reassemble
/// through its own lane — kept for the receive overlap — and the fresh
/// session's bursts through the fresh one, behind whatever the reorder
/// does to either. The keepalives that confirm each fresh session
/// carry no frame, so every frame the far side writes is one of the
/// stream.
#[tokio::test]
async fn a_rekey_under_reorder_loses_no_giant_frame() {
    const COUNT: usize = 128;
    let _serialized = hold_qdisc().await;
    let Some(qdisc) = Qdisc::install() else {
        return;
    };

    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let peer_of_b = peer_of(
        &secrets_b,
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24_861)),
    );
    let peer_of_a = peer_of(&secrets_a, None);
    // A one-second rekey period turns the session over several times
    // while the stream runs.
    let period = Duration::from_secs(1);
    let a = start_giant_node_with_period(24_860, V4_A, MAC_A, secrets_a, peer_of_b, period);
    let mut b = start_giant_node_with_period(24_861, V4_B, MAC_B, secrets_b, peer_of_a, period);

    warm_session(&a, &mut b).await;
    // Drain the warm frames still in flight.
    tokio::time::sleep(Duration::from_millis(50)).await;
    while let Some((_frame, _)) = b.try_written() {}
    qdisc.change(&["delay", "5ms", "reorder", "25%", "50%"]);

    // A paced stream of giant frames — thirty milliseconds apart, four
    // seconds of traffic — while the short rekey period switches the
    // session underneath it. The pacing keeps each burst separate from
    // its neighbours, so the rekeys land between bursts and mid-burst
    // alike.
    let body = vec![0x5cu8; 60_000];
    for _ in 0..COUNT {
        a.feed(frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, &body))
            .await;
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut delivered = 0;
    while delivered < COUNT && Instant::now() < deadline {
        if let Some((frame, _)) = b.try_written() {
            assert_frame_payload(&frame, &body);
            delivered += 1;
        } else {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    assert_eq!(
        delivered, COUNT,
        "the stream lost giant frames across the rekeys"
    );

    a.stop();
    b.stop();
    drop(qdisc);
}
