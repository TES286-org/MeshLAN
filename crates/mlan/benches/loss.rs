//! The loss-path benchmark: two complete daemon loops over loopback
//! UDP sockets, with a userspace lossy wire between them. It measures
//! what the burst parity buys on a path that loses segments — the
//! numbers `docs/BENCHMARKS.md` records and the scheme thresholds of
//! `docs/PROTOCOL.md` rest on.
//!
//! The wire sits on the underlay path the way `tc netem` would, but
//! in userspace and seeded, so every cell reproduces on any host and
//! without privileges. The nodes bind their underlay sockets at the
//! loopback's own MTU, so the kernel segments nothing and every
//! datagram leaves whole; the wire takes each burst-form datagram,
//! splits it at the segment boundaries its headers name, and drops
//! each segment under the cell's loss model, forwarding everything
//! else untouched. The handshake crosses whole for the same reason —
//! the initiation of the hybrid key agreement is larger than a
//! 1280-byte path budget, and a path without the receive offload
//! would otherwise deliver it in halves no parser accepts; the split
//! a real kernel makes of it is the merge's to undo, which the
//! roadmap records. The models cover the two shapes a real path shows:
//! independent per-segment loss, and loss with memory — the drop
//! decision repeats with a probability, or loss comes in contiguous
//! runs the way queue drops and link flaps make it.
//!
//! The measurement feeds frames into A's interface at a pace the
//! loopback buffers hold, and counts the frames B's interface
//! receives. The delivery ratio is the number the parity thresholds
//! answer to; the throughput of a lossless loopback is the daemon
//! benchmark's question, not this one's.
//!
//! Run it with `cargo bench -p mlan --bench loss -- [--frames N]
//! [--seed S]`; it prints one row per cell of the matrix.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mlan::daemon;
use mlan::platform::{self, FrameBatch};
use mlan::transport::SocketSet;
use mlan_core::burst::{self, ParityProfile};
use mlan_core::crypto::NodeSecrets;
use mlan_core::frame::{self, VnetHeader, ETHERTYPE_IPV4};
use mlan_core::{
    InterfaceConfig, IpNet, Mac, NodeConfig, PeerConfig, SessionConfig, UnderlayConfig,
};

const MAC_A: Mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const MAC_B: Mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const V4_A: Ipv4Addr = Ipv4Addr::new(192, 168, 91, 1);
const V4_B: Ipv4Addr = Ipv4Addr::new(192, 168, 91, 2);

/// The pace one frame leaves A's interface at: slow enough that the
/// loopback's socket buffers hold the traffic without the kernel
/// dropping what the loss model did not name, fast enough that a
/// cell of thousands of frames finishes in seconds.
const FEED_PERIOD: Duration = Duration::from_millis(1);

/// The MTU the underlay sockets bind at: the loopback's own, so the
/// kernel segments no datagram and the wire's split is the only one.
/// The cell's MTU lives in the node configuration, which sizes the
/// burst stride; the sockets only carry what the engine sealed.
const BIND_MTU: u16 = 65_535;

/// How long a delivered stream may stay silent before the measurement
/// calls the run over: the frames still missing crossed into a loss
/// the parity could not recover, and waiting reports the drop, not
/// the path.
const IDLE_GRACE: Duration = Duration::from_millis(500);

/// The longest a cell may run: the whole matrix has to finish.
const CELL_DEADLINE: Duration = Duration::from_secs(120);

/// The deterministic generator of the wire: `SplitMix64`, seeded per
/// cell from the cell's own facts, so a row reproduces byte for byte.
#[derive(Debug)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        SplitMix64(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    /// A uniform draw from `[0, 1)`.
    fn unit(&mut self) -> f64 {
        f64::from_bits(0x3ff0_0000_0000_0000 | (self.next_u64() >> 12)) - 1.0
    }

    fn bernoulli(&mut self, p: f64) -> bool {
        self.unit() < p
    }
}

/// The per-segment loss a cell's wire applies.
#[derive(Clone, Copy, Debug)]
enum LossModel {
    /// Each segment drops independently with probability `p`, the
    /// assumption the scheme thresholds of `docs/PROTOCOL.md` state.
    Independent(f64),
    /// The drop decision has memory, the way `tc netem`'s loss
    /// correlation models it: with probability `repeat` the wire
    /// repeats the previous decision, otherwise it draws a fresh
    /// Bernoulli(`p`). The marginal rate stays `p`; the drops cluster.
    Correlated { p: f64, repeat: f64 },
    /// Loss comes in contiguous runs — a Gilbert-Elliott chain: the
    /// wire enters the bad state with probability `enter` per segment
    /// and leaves it with probability `leave`, and every segment of a
    /// bad-state run drops, the way a queue overflow or a link flap
    /// takes a block of segments together.
    Runs { enter: f64, leave: f64 },
}

impl LossModel {
    /// The name the row prints.
    fn name(&self) -> String {
        match *self {
            LossModel::Independent(p) => format!("iid-{p:.3}"),
            LossModel::Correlated { p, repeat } => format!("corr-{p:.3}-{repeat:.2}"),
            LossModel::Runs { enter, leave } => {
                let mean_run = 1.0 / leave;
                let fraction = enter / (enter + leave);
                format!("runs-{fraction:.3}-{mean_run:.1}")
            }
        }
    }

    /// A discriminant with the model's parameters, for the cell seed.
    fn parts(&self) -> [u64; 3] {
        match *self {
            LossModel::Independent(p) => [0, p.to_bits(), 0],
            LossModel::Correlated { p, repeat } => [1, p.to_bits(), repeat.to_bits()],
            LossModel::Runs { enter, leave } => [2, enter.to_bits(), leave.to_bits()],
        }
    }
}

/// The state of one cell's lossy wire: the model, its generator, and
/// the statistics of what it dropped. The wire task owns it behind a
/// lock the measurement reads the statistics through.
#[derive(Debug)]
struct WireState {
    rng: SplitMix64,
    model: LossModel,
    /// The previous drop decision, the memory of the correlated form.
    last_dropped: bool,
    /// Whether the wire sits in the bad state of the run form.
    bad: bool,
    seen: u64,
    lost: u64,
    /// The length of the drop run in progress.
    run: u64,
    run_total: u64,
    run_count: u64,
    longest_run: u64,
}

impl WireState {
    /// Whether one segment crosses, and the statistics of the ones
    /// that did not.
    fn survives(&mut self) -> bool {
        self.seen += 1;
        let drops = match self.model {
            LossModel::Independent(p) => self.rng.bernoulli(p),
            LossModel::Correlated { p, repeat } => {
                if self.rng.bernoulli(repeat) {
                    self.last_dropped
                } else {
                    self.rng.bernoulli(p)
                }
            }
            LossModel::Runs { enter, leave } => {
                if self.bad {
                    if self.rng.bernoulli(leave) {
                        self.bad = false;
                    }
                } else if self.rng.bernoulli(enter) {
                    self.bad = true;
                }
                self.bad
            }
        };
        if let LossModel::Correlated { .. } = self.model {
            self.last_dropped = drops;
        }
        if drops {
            self.lost += 1;
            self.run += 1;
            self.longest_run = self.longest_run.max(self.run);
            return false;
        }
        if self.run > 0 {
            self.run_total += self.run;
            self.run_count += 1;
            self.run = 0;
        }
        true
    }
}

/// The statistics of one wire, a snapshot the measurement reads.
#[derive(Clone, Copy, Debug)]
struct WireStats {
    segments: u64,
    lost: u64,
    loss_rate: f64,
    mean_run: f64,
    longest_run: u64,
}

/// One cell of the matrix: the underlay MTU, the parity profile, the
/// frame payload, and the loss model the wire applies.
struct Cell {
    mtu: u16,
    profile: ParityProfile,
    payload: usize,
    model: LossModel,
}

impl Cell {
    /// The name the row prints.
    fn name(&self) -> String {
        let profile = match self.profile {
            ParityProfile::Adaptive => "adaptive",
            ParityProfile::None => "none",
            ParityProfile::Resilient => "resilient",
        };
        format!(
            "mtu{}-{profile}-{}k-{}",
            self.mtu,
            self.payload / 1000,
            self.model.name()
        )
    }

    /// The seed of the cell's wire: the base seed folded with the
    /// cell's own facts, so every row reproduces.
    fn seed(&self, base: u64) -> u64 {
        let mut seed = base;
        for part in [
            u64::from(self.mtu),
            match self.profile {
                ParityProfile::Adaptive => 1,
                ParityProfile::None => 2,
                ParityProfile::Resilient => 3,
            },
            self.payload as u64,
            self.model.parts()[0],
            self.model.parts()[1],
            self.model.parts()[2],
        ] {
            seed = (seed << 8 | part).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
        seed
    }
}

/// The node configuration of one end: the interface carries the giant
/// MTU the profile and the underlay MTU derive, so every frame of the
/// cell's size rides the giant path.
fn node_config(
    port: u16,
    address: Ipv4Addr,
    peer: PeerConfig,
    underlay_mtu: u16,
    profile: ParityProfile,
) -> NodeConfig {
    let mut config = NodeConfig {
        interface: InterfaceConfig {
            name: "loss0".into(),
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
            mtu: underlay_mtu,
            giant: true,
            parity: profile,
        },
        session: SessionConfig {
            handshake_period: Duration::from_secs(3600),
            retry_period: Duration::from_millis(200),
            retry_max: 20,
        },
        peers: vec![peer],
    };
    config.interface.mtu = config.giant_overlay_mtu();
    config
}

/// The lossy wire between the two nodes: one UDP socket every
/// datagram crosses, routing by source. A datagram from A that names
/// the burst form drops each of its segments under the cell's model —
/// the sender's UDP-GSO path leaves one segment per datagram on a
/// socket without the receive offload, and a datagram longer than its
/// stride carries several segments, so the wire splits it first — and
/// everything else, from either side, crosses untouched: the
/// handshake rides the wire lossless, and the numbers read the
/// parity, not the session layer's retries.
///
/// The task runs until the measurement aborts it; the statistics live
/// behind the lock it shares with the measurement, which snapshots
/// them when the run ends.
fn lossy_wire(
    port_a: u16,
    port_b: u16,
    model: LossModel,
    seed: u64,
) -> std::io::Result<(tokio::task::JoinHandle<()>, Arc<Mutex<WireState>>, u16)> {
    let wire = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    wire.set_nonblocking(true)?;
    wire.bind(&socket2::SockAddr::from(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        0,
    )))?;
    let port = wire
        .local_addr()?
        .as_socket()
        .expect("an IPv4 address")
        .port();
    let wire = tokio::net::UdpSocket::from_std(wire.into())?;
    let state = Arc::new(Mutex::new(WireState {
        rng: SplitMix64::new(seed),
        model,
        last_dropped: false,
        bad: false,
        seen: 0,
        lost: 0,
        run: 0,
        run_total: 0,
        run_count: 0,
        longest_run: 0,
    }));
    let task_state = Arc::clone(&state);
    let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_a);
    let b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b);
    let handle = tokio::spawn(async move {
        let mut buffer = vec![0u8; 70_000];
        loop {
            let Ok((size, from)) = wire.recv_from(&mut buffer).await else {
                break;
            };
            let to = if from == a { b } else { a };
            if from != a || !burst::looks_like_segment(&buffer[..size]) {
                // Everything but A's bursts crosses untouched: the
                // handshake, the retries, and B's replies. A plain
                // data packet whose ciphertext starts with the magic
                // byte passes the look once per 256 packets and pays
                // the loss roll as one segment; the frames of a cell
                // all ride the burst form, so the rows never read it.
                let _ = wire.send_to(&buffer[..size], to).await;
                continue;
            }
            let stride =
                usize::from(u16::from_be_bytes([buffer[2], buffer[3]])).max(burst::HEADER_LEN + 1);
            let segments: Vec<&[u8]> = if size <= stride {
                vec![&buffer[..size]]
            } else {
                // A datagram longer than its stride carries the whole
                // burst — the sockets bound at the loopback's MTU, so
                // the kernel segments nothing — and the wire walks it
                // at the stride its header names, the tail last, the
                // same cut the kernel's UDP-GSO split makes.
                buffer[..size].chunks(stride).collect()
            };
            for segment in segments {
                // The lock covers the decision alone; the send waits
                // outside it.
                let survives = task_state.lock().expect("the wire lock").survives();
                if survives {
                    let _ = wire.send_to(segment, to).await;
                }
            }
        }
    });
    Ok((handle, state, port))
}

/// The statistics of one wire as a snapshot. The counts stay far
/// below the precision a `f64` mantissa holds; the casts read the
/// ratios.
#[allow(clippy::cast_precision_loss)]
fn stats_of(state: &Arc<Mutex<WireState>>) -> WireStats {
    let state = state.lock().expect("the wire lock");
    WireStats {
        segments: state.seen,
        lost: state.lost,
        loss_rate: if state.seen == 0 {
            0.0
        } else {
            state.lost as f64 / state.seen as f64
        },
        mean_run: if state.run_count == 0 {
            0.0
        } else {
            state.run_total as f64 / state.run_count as f64
        },
        longest_run: state.longest_run,
    }
}

/// Run one cell: the delivery ratio of `frames` bursts of the cell's
/// payload through the cell's loss model. Returns the row and the
/// observed wire statistics.
async fn run_cell(cell: &Cell, frames: usize, ports: (u16, u16), seed: u64) {
    let (port_a, port_b) = ports;
    let secrets_a = NodeSecrets::generate();
    let secrets_b = NodeSecrets::generate();
    let (wire_handle, wire_state, wire_port) =
        lossy_wire(port_a, port_b, cell.model, seed).expect("the wire binds");
    let peer_of_b = PeerConfig {
        id: secrets_b.identity(),
        kem: secrets_b.kem_public().to_vec(),
        endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), wire_port)),
    };
    let peer_of_a = PeerConfig {
        id: secrets_a.identity(),
        kem: secrets_a.kem_public().to_vec(),
        endpoint: None,
    };
    let (mut io_a, kernel_a) = platform::mock();
    io_a.mac = MAC_A;
    let sockets_a =
        SocketSet::bind(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], port_a, BIND_MTU).expect("A binds");
    let handle_a = tokio::spawn(daemon::drive(
        node_config(port_a, V4_A, peer_of_b, cell.mtu, cell.profile),
        secrets_a,
        io_a,
        sockets_a,
    ));
    let (mut io_b, mut kernel_b) = platform::mock();
    io_b.mac = MAC_B;
    let sockets_b =
        SocketSet::bind(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], port_b, BIND_MTU).expect("B binds");
    let handle_b = tokio::spawn(daemon::drive(
        node_config(port_b, V4_B, peer_of_a, cell.mtu, cell.profile),
        secrets_b,
        io_b,
        sockets_b,
    ));

    // Bring the lazy session up: small frames through the wire until
    // B writes one back.
    let warm = frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, b"warm");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut warmed = false;
    while tokio::time::Instant::now() < deadline {
        kernel_a
            .frames_tx
            .send(vec![(warm.clone(), VnetHeader::ZERO)])
            .await
            .expect("feed A's interface");
        match tokio::time::timeout(Duration::from_millis(100), kernel_b.written.recv()).await {
            Ok(Some(_)) => {
                warmed = true;
                break;
            }
            Ok(None) => panic!("B's interface closed"),
            Err(_) => {}
        }
    }
    assert!(
        warmed,
        "the session never came up; a cell that measures nothing is a bug"
    );

    // The measurement: frames of the cell's payload at the feed pace,
    // and the count of the ones B's interface received. The feed and
    // the count run together — the receiver's channel drains while
    // the frames cross — and the run ends when every frame delivered
    // or the delivered stream falls silent past the grace.
    let measurement = frame::build(MAC_B, MAC_A, ETHERTYPE_IPV4, &vec![0x5au8; cell.payload]);
    let frame_len = measurement.len();
    let one_frame = vec![(measurement, VnetHeader::ZERO)];
    let mut fed = 0usize;
    let mut delivered = 0usize;
    let started = tokio::time::Instant::now();
    let mut last_delivery = started;
    let mut pace = tokio::time::interval(FEED_PERIOD);
    pace.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    while delivered < frames && started.elapsed() < CELL_DEADLINE {
        if fed >= frames && last_delivery.elapsed() >= IDLE_GRACE {
            break;
        }
        // While frames remain, the pace wakes the loop; once they are
        // all fed, the silence deadline does.
        let wake = if fed < frames {
            started + CELL_DEADLINE
        } else {
            last_delivery + IDLE_GRACE
        };
        tokio::select! {
            _ = pace.tick(), if fed < frames => {
                match kernel_a.frames_tx.try_send(one_frame.clone()) {
                    Ok(()) => fed += 1,
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {}
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                        panic!("A's interface channel closed")
                    }
                }
            }
            () = tokio::time::sleep_until(wake) => {}
            received = kernel_b.written.recv() => {
                match received {
                    Some(batch) => {
                        delivered += count_measurement(batch, frame_len);
                        last_delivery = tokio::time::Instant::now();
                    }
                    None => panic!("B's interface closed"),
                }
            }
        }
    }

    handle_a.abort();
    handle_b.abort();
    wire_handle.abort();
    let stats = stats_of(&wire_state);
    #[allow(clippy::cast_precision_loss)]
    let ratio = delivered as f64 / frames as f64;
    println!(
        "{:<30} frames={:<6} delivered={:<6} ratio={:<8.5} segments={:<7} lost={:<7} loss={:.5} mean-run={:.2} longest-run={}",
        cell.name(),
        frames,
        delivered,
        ratio,
        stats.segments,
        stats.lost,
        stats.loss_rate,
        stats.mean_run,
        stats.longest_run,
    );
}

/// Count the frames of the measurement's size in one written batch:
/// the warmup frames and nothing else carry a different length.
fn count_measurement(batch: FrameBatch, frame_len: usize) -> usize {
    batch
        .into_iter()
        .filter(|(frame, _): &(Vec<u8>, VnetHeader)| frame.len() == frame_len)
        .count()
}

/// The matrix: every underlay MTU, every parity profile, every frame
/// size, under every loss model. The independent rows stand next to
/// the correlated ones at the same marginal rate, which is the
/// comparison the thresholds answer to.
fn cells() -> Vec<Cell> {
    let mut matrix = Vec::new();
    for mtu in [1500u16, 1400, 1280] {
        for profile in [
            ParityProfile::Adaptive,
            ParityProfile::None,
            ParityProfile::Resilient,
        ] {
            for payload in [2000usize, 10_000, 55_000] {
                for model in [
                    LossModel::Independent(0.005),
                    LossModel::Independent(0.01),
                    LossModel::Independent(0.02),
                    LossModel::Correlated {
                        p: 0.01,
                        repeat: 0.5,
                    },
                    LossModel::Correlated {
                        p: 0.02,
                        repeat: 0.5,
                    },
                    LossModel::Runs {
                        enter: 0.002_500,
                        leave: 0.25,
                    },
                    LossModel::Runs {
                        enter: 0.002_551,
                        leave: 0.125,
                    },
                ] {
                    matrix.push(Cell {
                        mtu,
                        profile,
                        payload,
                        model,
                    });
                }
            }
        }
    }
    matrix
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut frames = 3000usize;
    let mut seed = 0x5eed_u64;
    let mut mtu_filter: Option<u16> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--frames" => {
                frames = args
                    .next()
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(frames);
            }
            "--seed" => {
                seed = args
                    .next()
                    .and_then(|value| u64::from_str_radix(&value, 16).ok())
                    .unwrap_or(seed);
            }
            "--mtu" => {
                mtu_filter = args
                    .next()
                    .and_then(|value| value.parse().ok())
                    .or(mtu_filter);
            }
            // `cargo bench` passes its own flag through; take it and
            // anything like it without a quarrel.
            _ => {}
        }
    }
    println!("loss bench: {frames} frames per cell, wire seed {seed:#x}");
    println!("one row per cell: the delivery ratio of the burst form under the cell's loss");
    let mut ports = (28100u16, 28101u16);
    for cell in cells() {
        if mtu_filter.is_some_and(|mtu| cell.mtu != mtu) {
            continue;
        }
        run_cell(&cell, frames, ports, cell.seed(seed)).await;
        ports.0 += 2;
        ports.1 += 2;
    }
}
