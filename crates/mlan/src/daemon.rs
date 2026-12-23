//! Daemon assembly: the tokio tasks that feed the engine.
//!
//! One UDP socket carries the whole overlay; one TAP device carries
//! the local kernel; one timer drives the handshake schedule. The
//! engine sits behind a channel multiplexer and never takes a lock.
//! See `docs/ARCHITECTURE.md`.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{info, warn};

use mlan_core::crypto::NodeSecrets;
use mlan_core::NodeConfig;

use crate::platform::{self, InterfaceIo, NeighborCommand};

/// The events the engine loop consumes.
enum Event {
    /// One datagram from the underlay.
    Udp(SocketAddr, Vec<u8>),
    /// One Ethernet frame from the local kernel.
    Tap(Vec<u8>),
    /// The clock tick.
    Tick(Instant),
}

/// How often the timer drives `Engine::on_tick`.
const TICK_PERIOD: Duration = Duration::from_millis(250);

/// The read buffer for underlay datagrams: the largest initiation plus
/// margin.
const UDP_BUFFER: usize = 65535;

/// Run the daemon: open the interface, bind the socket, and drive the
/// engine until the process is stopped.
pub async fn run(config: NodeConfig, secrets: NodeSecrets) -> anyhow::Result<()> {
    let mtu = if config.interface.mtu > 0 {
        config.interface.mtu
    } else {
        config.underlay.overlay_mtu()
    };
    let io = platform::open_interface(
        &config.interface.name,
        config.interface.mac,
        mtu,
        &config.interface.addresses,
    )
    .await?;
    info!(
        interface = %io.name,
        mac = %mlan_core::frame::format_mac(&io.mac),
        mtu,
        "overlay interface ready"
    );

    let bind = SocketAddr::new(config.underlay.bind, config.underlay.port);
    let socket = UdpSocket::bind(bind).await?;
    info!(%bind, "underlay socket bound");

    drive(config, secrets, io, socket).await
}

/// Drive the engine with the interface plumbing and socket already in
/// place. The integration test calls this with a mock interface.
pub async fn drive(
    config: NodeConfig,
    secrets: NodeSecrets,
    io: InterfaceIo,
    socket: UdpSocket,
) -> anyhow::Result<()> {
    let mac = io.mac;
    let mut engine = mlan_core::Engine::new(config, secrets, mac)?;

    let (events_tx, mut events_rx) = mpsc::channel::<Event>(1024);

    // Underlay receive task.
    let socket = std::sync::Arc::new(socket);
    let recv_socket = socket.clone();
    let udp_events = events_tx.clone();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; UDP_BUFFER];
        loop {
            match recv_socket.recv_from(&mut buffer).await {
                Ok((count, from)) => {
                    if udp_events
                        .send(Event::Udp(from, buffer[..count].to_vec()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(error) => {
                    warn!(%error, "underlay receive failed");
                    break;
                }
            }
        }
    });

    // Interface frame forwarder.
    let mut frames = io.frames;
    let tap_events = events_tx.clone();
    tokio::spawn(async move {
        while let Some(frame) = frames.recv().await {
            if tap_events.send(Event::Tap(frame)).await.is_err() {
                break;
            }
        }
    });

    // Timer task.
    let timer_events = events_tx;
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(TICK_PERIOD).await;
            if timer_events
                .send(Event::Tick(Instant::now()))
                .await
                .is_err()
            {
                break;
            }
        }
    });

    // Engine loop.
    let writer = io.writer;
    let neighbors = io.neighbors;
    while let Some(event) = events_rx.recv().await {
        let now = Instant::now();
        match event {
            Event::Udp(from, bytes) => engine.on_udp_packet(now, from, &bytes),
            Event::Tap(frame) => engine.on_tap_frame(now, &frame),
            Event::Tick(tick) => engine.on_tick(tick),
        }
        for action in engine.take_actions() {
            match action {
                mlan_core::Action::SendPacket { to, bytes } => {
                    if let Err(error) = socket.send_to(&bytes, to).await {
                        warn!(%error, to = %to, "underlay send failed");
                    }
                }
                mlan_core::Action::WriteFrame { frame } => {
                    platform::write_frame(&writer, frame).await;
                }
                mlan_core::Action::InstallNeighbor { ip, mac } => {
                    platform::install_neighbor(&neighbors, NeighborCommand { ip, mac }).await;
                }
            }
        }
    }

    Ok(())
}
