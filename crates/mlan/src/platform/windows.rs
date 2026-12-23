//! The Windows platform layer.
//!
//! A Wintun adapter — the layer-3 tunnel device of the `WireGuard`
//! project — gives one IP packet per receive and takes one per send,
//! with no prefix and no offloads. The driver arrives as the
//! `wintun.dll` library, which the daemon loads from the directory of
//! its own executable, from the `MLAN_WINTUN_DLL` path, or from the
//! process's library search path; the platform synthesizes the
//! Ethernet frame around every packet through
//! [`super::packet_device`]. The interface MAC is synthetic and never
//! changes, so the MAC watch of the Linux layer has no counterpart
//! here. See `docs/ARCHITECTURE.md`.

use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{anyhow, Context};
use tokio::sync::mpsc;
use tracing::{debug, warn};
use wintun::Session;

use mlan_core::frame::VnetHeader;
use mlan_core::{IpNet, Mac};

use super::capacity;
use super::packet_device::{self, NeighborIndex};
use super::{InterfaceIo, NeighborCommand};

/// Create the Wintun adapter and run the interface plumbing. Every
/// call is synchronous; the signature the platforms share keeps the
/// daemon's start-up sequence uniform.
pub fn open(
    name: &str,
    mac: Option<Mac>,
    mtu: u16,
    _offload: bool,
    _gso_cap: Option<u32>,
    addresses: &[IpNet],
) -> anyhow::Result<InterfaceIo> {
    let wintun = load_library()?;

    // The adapter name doubles as the interface name the operator
    // sees; the tunnel type names the driver entry.
    let adapter = match wintun::Adapter::open(&wintun, name) {
        Ok(adapter) => adapter,
        Err(_) => wintun::Adapter::create(&wintun, name, "MeshLAN", None)
            .context("creating the Wintun adapter; the daemon needs administrator rights")?,
    };
    if mtu > 0 {
        adapter
            .set_mtu(usize::from(mtu))
            .context("setting the Wintun MTU")?;
    }
    for net in addresses {
        match net.addr {
            IpAddr::V4(address) => adapter
                .set_address(address)
                .with_context(|| format!("assigning {address}")),
            IpAddr::V6(_) => {
                warn!("the Wintun layer assigns IPv4 addresses only; skipping {net:?}");
                Ok(())
            }
        }?;
    }

    let session = Arc::new(
        adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .context("starting the Wintun session")?,
    );

    let name = adapter
        .get_name()
        .context("reading the Wintun adapter name")?;
    let mac = mac.unwrap_or_else(|| packet_device::synthetic_mac(&name, addresses));
    let index = NeighborIndex::new();
    let io = spawn_wintun_tasks(session, name, mac, index.clone())?;

    debug!(
        name = %io.name,
        mac = mlan_core::frame::format_mac(&io.mac),
        mtu,
        "overlay interface up"
    );
    Ok(io)
}

/// Load the Wintun library: the `MLAN_WINTUN_DLL` path, then the
/// directory of the daemon's executable, then the library search
/// path.
fn load_library() -> anyhow::Result<wintun::Wintun> {
    if let Ok(path) = std::env::var("MLAN_WINTUN_DLL") {
        // SAFETY: the path names the Wintun library the operator
        // placed.
        return unsafe { wintun::load_from_path(&path) }
            .map_err(|error| anyhow!("loading {path} failed: {error:?}"));
    }
    let beside_exe = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("wintun.dll")));
    if let Some(path) = beside_exe {
        if path.exists() {
            // SAFETY: the path names the Wintun library the operator
            // placed beside the daemon.
            return unsafe { wintun::load_from_path(path.to_string_lossy().as_ref()) }
                .map_err(|error| anyhow!("loading {} failed: {error:?}", path.display()));
        }
    }
    // SAFETY: the library is resolved from the process search path,
    // which the operator prepared.
    unsafe { wintun::load() }
        .map_err(|error| anyhow!("no wintun.dll was found; see docs/STATUS.md: {error:?}"))
}

/// Wire the Wintun session into the daemon's channel plumbing.
fn spawn_wintun_tasks(
    session: Arc<Session>,
    name: String,
    mac: Mac,
    index: Arc<NeighborIndex>,
) -> anyhow::Result<InterfaceIo> {
    let (frames_tx, frames) = mpsc::channel::<(Vec<u8>, VnetHeader)>(capacity::FRAMES);
    let (writer, mut writer_rx) = mpsc::channel::<(Vec<u8>, VnetHeader)>(capacity::WRITER);
    let (neighbors, mut neighbors_rx) = mpsc::channel::<NeighborCommand>(capacity::NEIGHBORS);
    // A layer-3 interface has no hardware address to watch: the MAC is
    // synthetic, so no sender ever reports a change.
    let (_mac_tx, mac_changes) = mpsc::channel::<Mac>(capacity::MAC_CHANGES);

    // The receive side blocks in the driver; a dedicated thread owns
    // it and hands every packet to the engine's frame channel.
    let reader_session = Arc::clone(&session);
    let reader_index = Arc::clone(&index);
    let reader_mac = mac;
    let reader = std::thread::Builder::new()
        .name("mlan-wintun-read".into())
        .spawn(move || loop {
            match reader_session.receive_blocking() {
                Ok(packet) => {
                    let packet = packet.bytes();
                    let Some((frame, _)) =
                        packet_device::synthesize_frame(&reader_index, packet, reader_mac)
                    else {
                        continue;
                    };
                    if frames_tx.blocking_send((frame, VnetHeader::ZERO)).is_err() {
                        return;
                    }
                }
                Err(wintun::Error::ShuttingDown) => return,
                Err(error) => {
                    warn!(?error, "the Wintun receive failed");
                    return;
                }
            }
        })
        .context("spawning the Wintun reader thread")?;

    tokio::spawn(async move {
        let _reader = reader;
        while let Some((frame, _vnet)) = writer_rx.recv().await {
            let Some(packet) = packet_device::strip_frame(&frame) else {
                debug!("drop: a frame the layer-3 device cannot carry");
                continue;
            };
            let Ok(mut outbound) =
                session.allocate_send_packet(u16::try_from(packet.len()).unwrap_or(u16::MAX))
            else {
                debug!("drop: the Wintun ring refused a packet");
                continue;
            };
            outbound.bytes_mut().copy_from_slice(packet);
            session.send_packet(outbound);
        }
        // The writer channel closed, so the network is shutting down:
        // stop the session, which ends the blocking receive of the
        // reader thread.
        if let Err(error) = session.shutdown() {
            debug!(?error, "the Wintun session shutdown failed");
        }
    });

    tokio::spawn(async move {
        while let Some(command) = neighbors_rx.recv().await {
            index.insert(command.ip, command.mac);
        }
    });

    Ok(InterfaceIo {
        name,
        mac,
        frames,
        writer,
        neighbors,
        mac_changes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Wintun library is absent from a stock machine; the layer
    /// reports where it looked instead of an opaque load failure.
    #[test]
    fn the_missing_wintun_library_names_the_search() {
        let Err(error) = load_library() else {
            panic!("no wintun.dll sits beside the test binary")
        };
        let text = format!("{error:#}");
        assert!(
            text.contains("wintun.dll") || text.contains("MLAN_WINTUN_DLL"),
            "the error names the library: {text}"
        );
    }

    /// The synthetic MAC of the layer-3 platforms is locally
    /// administered and stable.
    #[test]
    fn the_synthetic_mac_is_locally_administered() {
        let addresses = vec![IpNet {
            addr: IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            prefix: 24,
        }];
        let mac = packet_device::synthetic_mac("mlan0", &addresses);
        assert_eq!(mac[0] & 0x03, 0x02);
        assert_eq!(mac, packet_device::synthetic_mac("mlan0", &addresses));
    }
}
