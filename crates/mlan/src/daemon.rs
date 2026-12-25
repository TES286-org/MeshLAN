//! Daemon assembly: the tokio tasks that feed the engine.
//!
//! One UDP socket per underlay family carries the whole overlay; one
//! TAP device carries the local kernel; one timer drives the handshake
//! schedule. The engine sits behind a channel multiplexer and never
//! takes a lock. See `docs/ARCHITECTURE.md`.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tracing::{info, warn, Instrument};

use mlan_core::crypto::NodeSecrets;
use mlan_core::{Mac, NodeConfig};

use crate::config::Network;
use crate::platform::{self, InterfaceIo, NeighborCommand};
use crate::transport::{datagram_pool, ReceiveBatch, SocketSet};

/// The events the engine loop consumes.
///
/// The underlay datagrams of one receive burst and the interface
/// frames of one drain arrive as batches, so one channel hop carries
/// a whole burst and one clock reading serves every packet of it.
enum Event {
    /// One burst of datagrams from the underlay.
    Udp(Vec<(SocketAddr, Vec<u8>)>),
    /// One drain of Ethernet frames from the local kernel, with the
    /// offload metadata the platform layer read alongside each.
    Tap(Vec<(Vec<u8>, mlan_core::frame::VnetHeader)>),
    /// The interface MAC changed under the daemon.
    Mac(Mac),
    /// The clock tick.
    Tick(Instant),
}

/// How often the timer drives `Engine::on_tick`.
const TICK_PERIOD: Duration = Duration::from_millis(250);

/// How many queued interface frames one engine event carries. The
/// platform readers drain a burst of frames per readiness, and this
/// bound lets the forwarder carry what they queued without waiting
/// for frames that have not arrived yet.
const TAP_EVENT_BUDGET: usize = 64;

/// Run every network of the configuration.
///
/// Each network gets its own interface, its own socket set, and its own
/// engine; the daemon opens all of them before any traffic flows, so a
/// network that fails to start fails the whole start instead of
/// leaving part of the set running. The daemon stays up while the
/// network tasks run and ends with the first one that fails.
pub async fn run(networks: Vec<Network>) -> anyhow::Result<()> {
    // One network, wired and ready for its drive loop.
    struct Instance {
        network: Network,
        io: InterfaceIo,
        sockets: SocketSet,
    }

    let mut instances = Vec::with_capacity(networks.len());
    for mut network in networks {
        // The sockets bind before the interface: the giant probe over
        // them decides whether the network's oversized frames can
        // travel as merged datagrams, which the interface MTU and the
        // engine configuration record.
        let derived = network.config.overlay_mtu();
        let mut mtu = if network.config.interface.mtu > 0 {
            network.config.interface.mtu
        } else {
            derived
        };
        let giant_cap = network.config.giant_overlay_mtu();
        if mtu > giant_cap {
            warn!(
                requested = mtu,
                cap = giant_cap,
                "clamping the overlay MTU to the giant cap"
            );
            mtu = giant_cap;
        }
        let wants_giant = mtu > derived;

        let port = network.config.underlay.port;
        let sockets = SocketSet::bind(
            &network.config.underlay.bind,
            port,
            network.config.underlay.mtu,
        )?;
        if wants_giant {
            let merged = sockets.giant_supported();
            if merged {
                network.config.underlay.giant = true;
            } else {
                warn!(
                    "the underlay merges no segmented datagrams;                      jumbo frames beyond the path budget will be dropped"
                );
            }
        }
        for socket in sockets.sockets() {
            if let Ok(local) = socket.local_addr() {
                info!(%local, "underlay socket bound");
            }
        }

        // With the giant path on, cap the super-frames the kernel may
        // build to the largest frame one giant data packet carries, so
        // a super-frame never needs the split. A kernel that refuses
        // the cap leaves the split to carry the rest.
        let gso_cap = (network.config.interface.offload && network.config.underlay.giant)
            .then(|| u32::from(network.config.giant_overlay_mtu()));

        let io = platform::open_interface(
            &network.config.interface.name,
            network.config.interface.mac,
            mtu,
            network.config.interface.offload,
            gso_cap,
            &network.config.interface.addresses,
        )
        .await?;
        info!(
            interface = %io.name,
            mac = %mlan_core::frame::format_mac(&io.mac),
            mtu,
            giant = network.config.underlay.giant,
            offload = network.config.interface.offload,
            "overlay interface ready"
        );
        instances.push(Instance {
            network,
            io,
            sockets,
        });
    }

    // One drive task per network, each tagged with its interface so
    // the log lines of parallel networks stay distinguishable.
    let mut tasks = tokio::task::JoinSet::new();
    for instance in instances {
        let span = tracing::info_span!("network", interface = %instance.io.name);
        tasks.spawn(async move {
            drive(
                instance.network.config,
                instance.network.secrets,
                instance.io,
                instance.sockets,
            )
            .instrument(span)
            .await
        });
    }

    // The daemon ends with the first failed task; the others are
    // aborted, the process exits, and the interfaces disappear with it.
    while let Some(joined) = tasks.join_next().await {
        let result: anyhow::Result<()> = joined
            .map_err(|error| anyhow::anyhow!(error))
            .and_then(|inner| inner);
        if let Err(error) = result {
            tasks.abort_all();
            return Err(error);
        }
    }
    Ok(())
}

/// Drive the engine with the interface plumbing and sockets already in
/// place. The integration test calls this with a mock interface.
pub async fn drive(
    config: NodeConfig,
    secrets: NodeSecrets,
    io: InterfaceIo,
    sockets: SocketSet,
) -> anyhow::Result<()> {
    let mut sockets = sockets;
    let mac = io.mac;
    let mut engine = mlan_core::Engine::new(config, secrets, mac)?;

    let (events_tx, mut events_rx) = mpsc::channel::<Event>(1024);

    // Underlay receive task, one per bound socket. Each task keeps
    // one receive batch, so a burst of datagrams costs one batched
    // call and one event to the engine loop; the slots a burst hands
    // over come back through the pool once the engine has processed
    // the event.
    let slot_pool = datagram_pool();
    let frame_pool = io.frame_pool;
    for socket in sockets.sockets() {
        let socket = std::sync::Arc::clone(socket);
        let udp_events = events_tx.clone();
        let pool = slot_pool.clone();
        tokio::spawn(async move {
            let mut batch = ReceiveBatch::new(pool);
            loop {
                match socket.receive_burst(&mut batch).await {
                    Ok(items) => {
                        if udp_events.send(Event::Udp(items)).await.is_err() {
                            return;
                        }
                    }
                    Err(error) => {
                        warn!(%error, "underlay receive failed");
                        return;
                    }
                }
            }
        });
    }

    // Interface frame forwarder. The frames the reader queued cross
    // as one event, so a burst costs one channel hop and one clock
    // reading instead of one per frame.
    let mut frames = io.frames;
    let tap_events = events_tx.clone();
    tokio::spawn(async move {
        while let Some(frame) = frames.recv().await {
            let mut batch = vec![frame];
            while batch.len() < TAP_EVENT_BUDGET {
                match frames.try_recv() {
                    Ok(frame) => batch.push(frame),
                    Err(_) => break,
                }
            }
            if tap_events.send(Event::Tap(batch)).await.is_err() {
                break;
            }
        }
    });

    // Interface MAC change forwarder.
    let mut mac_changes = io.mac_changes;
    let mac_events = events_tx.clone();
    tokio::spawn(async move {
        while let Some(mac) = mac_changes.recv().await {
            if mac_events.send(Event::Mac(mac)).await.is_err() {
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

    // Engine loop. The actions of one event leave in batches: the
    // datagrams of a flood or a burst cross in one group per family,
    // and the outgoing group survives across events.
    let writer = io.writer;
    let neighbors = io.neighbors;
    let mut packets = Vec::new();
    while let Some(event) = events_rx.recv().await {
        let now = Instant::now();
        match event {
            Event::Udp(mut datagrams) => {
                for (from, bytes) in &mut datagrams {
                    engine.on_udp_packet(now, *from, bytes);
                }
                // The datagrams are consumed: their buffers go back
                // to the pool the next burst fills from, one wake for
                // the whole burst.
                slot_pool.return_buffers(datagrams.into_iter().map(|(_, bytes)| bytes));
            }
            Event::Tap(frames) => {
                for (frame, vnet) in &frames {
                    engine.on_tap_frame(now, frame, *vnet);
                }
                // The frames are consumed: their buffers go back to
                // the platform's read pool, one wake for the whole
                // burst, when the platform pools them.
                if let Some(pool) = &frame_pool {
                    pool.return_buffers(frames.into_iter().map(|(frame, _)| frame));
                }
            }
            Event::Mac(mac) => engine.on_mac_change(now, mac),
            Event::Tick(tick) => engine.on_tick(tick),
        }
        for action in engine.drain_actions() {
            match action {
                mlan_core::Action::SendPacket { to, bytes } => packets.push((to, bytes)),
                mlan_core::Action::WriteFrame { frame, vnet } => {
                    platform::write_frame(&writer, frame, vnet).await;
                }
                mlan_core::Action::InstallNeighbor { ip, mac } => {
                    platform::send_neighbor(&neighbors, NeighborCommand::Install { ip, mac }).await;
                }
                mlan_core::Action::RemoveNeighbor { ip } => {
                    platform::send_neighbor(&neighbors, NeighborCommand::Remove { ip }).await;
                }
            }
        }
        if !packets.is_empty() {
            if let Err(error) = sockets.send_batch(&packets).await {
                warn!(%error, "underlay send failed");
            }
            packets.clear();
        }
    }

    Ok(())
}
