//! Daemon assembly: the tokio tasks that feed the engine.
//!
//! One UDP socket per underlay family carries the whole overlay; one
//! TAP device carries the local kernel; one timer drives the handshake
//! schedule. The engine sits behind a channel multiplexer and never
//! takes a lock. See `docs/ARCHITECTURE.md`.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::Context;
use tokio::sync::{mpsc, watch};
use tracing::{info, warn, Instrument};

use mlan_core::crypto::NodeSecrets;
use mlan_core::{Mac, NodeConfig};

use crate::config::Network;
use crate::metrics::NetworkMetrics;
use crate::platform::{self, FrameBatch, InterfaceIo, NeighborCommand};
use crate::transport::{datagram_pool, ReceiveBatch, SocketSet};

/// The events the engine loop consumes.
///
/// The underlay datagrams of one receive burst and the interface
/// frames of one drain arrive as batches, so one channel hop carries
/// a whole burst and one clock reading serves every packet of it.
enum Event {
    /// One burst of datagrams from the underlay.
    Udp(Vec<(SocketAddr, Vec<u8>)>),
    /// Bursts of Ethernet frames from the local kernel, with the
    /// offload metadata the platform layer read alongside each.
    Tap(FrameBatch),
    /// The interface MAC changed under the daemon.
    Mac(Mac),
    /// The clock tick.
    Tick(Instant),
}

/// How often the timer drives `Engine::on_tick`.
const TICK_PERIOD: Duration = Duration::from_millis(250);

/// Run every network of the configuration, and the metrics endpoint
/// when the configuration names one.
///
/// Each network gets its own interface, its own socket set, and its own
/// engine; the daemon opens all of them before any traffic flows, so a
/// network that fails to start fails the whole start instead of
/// leaving part of the set running. The daemon stays up while the
/// network tasks run and ends with the first one that fails.
pub async fn run(networks: Vec<Network>, metrics: Option<SocketAddr>) -> anyhow::Result<()> {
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
        let merged = sockets.giant_supported();
        if giant_path_enabled(wants_giant, network.config.interface.offload, merged) {
            network.config.underlay.giant = true;
            info!(
                "the giant path seals each super-frame as one segmented burst; \
                 adaptive parity recovers contiguous lost blocks up to its parity count"
            );
        } else if wants_giant {
            warn!(
                "the underlay merges no segmented datagrams; jumbo frames beyond the path budget will be dropped"
            );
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

    // One metrics watch per network, feeding the endpoint the latest
    // counters of each engine loop, and the endpoint itself when the
    // configuration names an address.
    let mut senders = Vec::new();
    let mut metrics_task = None;
    if let Some(bind) = metrics {
        let listener = tokio::net::TcpListener::bind(bind)
            .await
            .with_context(|| format!("binding the metrics endpoint on {bind}"))?;
        info!(bind = %bind, "metrics endpoint listening");
        let receivers = instances
            .iter()
            .map(|instance| {
                let (sender, receiver) = watch::channel(NetworkMetrics::empty(&instance.io.name));
                senders.push(sender);
                receiver
            })
            .collect::<Vec<_>>();
        metrics_task = Some(crate::metrics::serve(listener, receivers));
    }

    // One drive task per network, each tagged with its interface so
    // the log lines of parallel networks stay distinguishable.
    let mut tasks = tokio::task::JoinSet::new();
    let mut senders = senders.into_iter();
    for instance in instances {
        let span = tracing::info_span!("network", interface = %instance.io.name);
        let metrics = senders.next();
        tasks.spawn(async move {
            drive_with_metrics(
                instance.network.config,
                instance.network.secrets,
                instance.io,
                instance.sockets,
                metrics,
            )
            .instrument(span)
            .await
        });
    }
    if let Some(task) = metrics_task {
        tasks.spawn(task);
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
    drive_with_metrics(config, secrets, io, sockets, None).await
}

/// Drive the engine as `drive` does, publishing the network's metrics
/// to `metrics` on every tick that moved them. `None` publishes
/// nothing.
pub async fn drive_with_metrics(
    config: NodeConfig,
    secrets: NodeSecrets,
    io: InterfaceIo,
    sockets: SocketSet,
    metrics: Option<watch::Sender<NetworkMetrics>>,
) -> anyhow::Result<()> {
    let mut sockets = sockets;
    let mac = io.mac;
    let interface = std::sync::Arc::from(io.name.as_str());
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

    // Interface frame bursts and MAC changes cross to the engine loop
    // directly, so a burst costs one wake and no forwarder task.
    let mut frames = io.frames;
    let mut mac_changes = io.mac_changes;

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
    // the frames to the interface cross as one batch, and the outgoing
    // groups survive across events.
    let writer = io.writer;
    let neighbors = io.neighbors;
    let mut packets = Vec::new();
    let mut outbound = FrameBatch::new();
    // The metrics of the network as of the last statement, so the
    // watch speaks only when a counter moved.
    let mut stated = NetworkMetrics::empty(&interface);
    if let Some(sender) = &metrics {
        publish_metrics(&engine, &mut stated, sender);
    }
    loop {
        let event = tokio::select! {
            Some(event) = events_rx.recv() => event,
            Some(batch) = frames.recv() => Event::Tap(batch),
            Some(mac) = mac_changes.recv() => Event::Mac(mac),
            else => break,
        };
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
            Event::Tick(tick) => {
                engine.on_tick(tick);
                if let Some(sender) = &metrics {
                    publish_metrics(&engine, &mut stated, sender);
                }
            }
        }
        for action in engine.drain_actions() {
            match action {
                mlan_core::Action::SendPacket { to, bytes } => packets.push((to, bytes)),
                mlan_core::Action::WriteFrame { frame, vnet } => outbound.push((frame, vnet)),
                mlan_core::Action::InstallNeighbor { ip, mac } => {
                    flush_writes(&writer, &mut outbound).await;
                    platform::send_neighbor(&neighbors, NeighborCommand::Install { ip, mac }).await;
                }
                mlan_core::Action::RemoveNeighbor { ip } => {
                    flush_writes(&writer, &mut outbound).await;
                    platform::send_neighbor(&neighbors, NeighborCommand::Remove { ip }).await;
                }
            }
        }
        flush_writes(&writer, &mut outbound).await;
        if !packets.is_empty() {
            if let Err(error) = sockets.send_batch(&packets).await {
                warn!(%error, "underlay send failed");
            }
            packets.clear();
        }
    }

    Ok(())
}

/// Hand the frames one engine turn wrote to the interface writer as one
/// channel item.
async fn flush_writes(writer: &mpsc::Sender<FrameBatch>, outbound: &mut FrameBatch) {
    if outbound.is_empty() {
        return;
    }
    platform::write_frames(writer, std::mem::take(outbound)).await;
}

/// State the network's metrics on the watch when a counter or an open
/// window moved since the last statement. The snapshot a scrape reads
/// lags the engine by at most one tick.
fn publish_metrics(
    engine: &mlan_core::Engine,
    stated: &mut NetworkMetrics,
    sender: &watch::Sender<NetworkMetrics>,
) {
    let peers = engine.reassembly_counters();
    if stated.peers == peers {
        return;
    }
    stated.peers = peers;
    let _ = sender.send(stated.clone());
}

/// Whether the engine takes the giant path: the underlay must merge
/// segmented datagrams, and either the operator asked for a jumbo MTU
/// or the interface offloads let the kernel hand over TSO super-frames
/// that travel whole as one giant data packet.
fn giant_path_enabled(wants_giant: bool, offload: bool, merged: bool) -> bool {
    merged && (wants_giant || offload)
}

#[cfg(test)]
mod tests {
    use super::giant_path_enabled;

    #[test]
    fn the_giant_path_needs_a_merging_underlay_and_a_reason() {
        assert!(!giant_path_enabled(false, false, false));
        assert!(!giant_path_enabled(false, false, true));
        assert!(!giant_path_enabled(false, true, false));
        assert!(!giant_path_enabled(true, false, false));
        assert!(giant_path_enabled(true, false, true));
        assert!(giant_path_enabled(false, true, true));
        assert!(giant_path_enabled(true, true, true));
    }
}
