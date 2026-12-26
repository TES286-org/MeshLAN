//! The Windows platform layer.
//!
//! The layer-2 path opens the TAP adapter of the `tap-windows6`
//! driver — a real Ethernet device — through
//! [`super::tap_win`]. When the driver is not installed, the layer
//! falls back to the Wintun adapter — the layer-3 tunnel device of
//! the `WireGuard` project — which gives one IP packet per receive
//! and takes one per send, with no prefix and no offloads; the
//! fallback synthesizes the Ethernet frame around every packet
//! through [`super::packet_device`], with the frame's destination
//! resolved from the next hop of the routes that point at the
//! adapter — a watcher thread re-reads them from the IP Helper
//! table every second. The driver arrives with the `OpenVPN`
//! installer; the fallback needs the `wintun.dll` library, which the
//! daemon loads from the directory of its own executable, from the
//! `MLAN_WINTUN_DLL` path, or from the process's library search
//! path. See `docs/CONFIGURATION.md`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context};
use tokio::sync::mpsc;
use tracing::{debug, warn};
use wintun::Session;

use mlan_core::frame::VnetHeader;
use mlan_core::{IpNet, Mac};

use super::capacity;
use super::packet_device::{self, NeighborIndex, Route, RouteTable, Routes};
use super::tap_win;
use super::{FrameBatch, InterfaceIo, NeighborCommand};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

/// How often the route watcher re-reads the IP Helper table.
const ROUTE_REFRESH: Duration = Duration::from_secs(1);

/// Create the overlay interface: the TAP adapter of the tap-windows6
/// driver, or the Wintun fallback when the driver is absent. Every
/// call is synchronous; the signature the platforms share keeps the
/// daemon's start-up sequence uniform.
pub fn open(
    name: &str,
    mac: Option<Mac>,
    mtu: u16,
    offload: bool,
    gso_cap: Option<u32>,
    addresses: &[IpNet],
) -> anyhow::Result<InterfaceIo> {
    match tap_win::open(name, mac, mtu, addresses) {
        Ok(io) => Ok(io),
        Err(error) if error.downcast_ref::<tap_win::DriverMissing>().is_some() => {
            warn!(
                %error,
                "the tap-windows6 driver is not installed; the Wintun layer-3 fallback carries this interface"
            );
            open_wintun(name, mac, mtu, offload, gso_cap, addresses)
        }
        Err(error) => Err(error),
    }
}

/// Open the Wintun adapter and run the interface plumbing of the
/// layer-3 fallback.
fn open_wintun(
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
    let ifindex = adapter
        .get_adapter_index()
        .context("reading the Wintun adapter index")?;
    let io = spawn_wintun_tasks(session, name, mac, index.clone(), ifindex)?;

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
        return load_library_from(Path::new(&path));
    }
    let beside_exe = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("wintun.dll")));
    if let Some(path) = beside_exe {
        if path.exists() {
            return load_library_from(&path);
        }
    }
    // SAFETY: the library is resolved from the process search path,
    // which the operator prepared.
    unsafe { wintun::load() }
        .map_err(|error| anyhow!("no wintun.dll was found; see docs/STATUS.md: {error:?}"))
}

/// Load the Wintun library from one explicit path, naming the path in
/// the error when the load fails.
fn load_library_from(path: &Path) -> anyhow::Result<wintun::Wintun> {
    // SAFETY: the path names the Wintun library the operator placed.
    unsafe { wintun::load_from_path(path.to_string_lossy().as_ref()) }
        .map_err(|error| anyhow!("loading {} failed: {error:?}", path.display()))
}

/// Wire the Wintun session into the daemon's channel plumbing.
fn spawn_wintun_tasks(
    session: Arc<Session>,
    name: String,
    mac: Mac,
    index: Arc<NeighborIndex>,
    ifindex: u32,
) -> anyhow::Result<InterfaceIo> {
    let (frames_tx, frames) = mpsc::channel::<FrameBatch>(capacity::FRAMES);
    let (writer, mut writer_rx) = mpsc::channel::<FrameBatch>(capacity::WRITER);
    let (neighbors, mut neighbors_rx) = mpsc::channel::<NeighborCommand>(capacity::NEIGHBORS);
    // A layer-3 interface has no hardware address to watch: the MAC is
    // synthetic, so no sender ever reports a change.
    let (_mac_tx, mac_changes) = mpsc::channel::<Mac>(capacity::MAC_CHANGES);

    // The routes of the adapter, refreshed in the background: the
    // reader resolves every packet's next hop from them.
    let routes = Routes::shared();
    let watcher_routes = Arc::clone(&routes);
    std::thread::Builder::new()
        .name("mlan-route-watch".into())
        .spawn(move || watch_routes(ifindex, &watcher_routes))
        .context("spawning the route watcher")?;

    // The receive side blocks in the driver; a dedicated thread owns
    // it and hands every packet to the engine's frame channel.
    let reader_session = Arc::clone(&session);
    let reader_index = Arc::clone(&index);
    let reader_routes = Arc::clone(&routes);
    let reader_mac = mac;
    let reader = std::thread::Builder::new()
        .name("mlan-wintun-read".into())
        .spawn(move || loop {
            match reader_session.receive_blocking() {
                Ok(packet) => {
                    let packet = packet.bytes();
                    let Some((frame, _)) = packet_device::synthesize_frame(
                        &reader_routes,
                        &reader_index,
                        packet,
                        reader_mac,
                    ) else {
                        continue;
                    };
                    if frames_tx
                        .blocking_send(vec![(frame, VnetHeader::ZERO)])
                        .is_err()
                    {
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
        while let Some(batch) = writer_rx.recv().await {
            for (frame, _vnet) in batch {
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
            index.apply(command);
        }
    });

    Ok(InterfaceIo {
        name,
        mac,
        frames,
        frame_pool: None,
        writer,
        neighbors,
        mac_changes,
    })
}

/// The routes of the local kernel that point at the packet device.
///
/// Keep the shared route table current: read the IP Helper table for
/// `ifindex`, replace the table, sleep, and repeat. A read that fails
/// keeps the previous table and logs.
fn watch_routes(ifindex: u32, routes: &Routes) {
    loop {
        match dump_routes(ifindex) {
            Ok(table) => routes.replace(table),
            Err(error) => debug!(%error, "the route read failed; keeping the last table"),
        }
        std::thread::sleep(ROUTE_REFRESH);
    }
}

/// Read the kernel routes that point at `ifindex`, over the IP Helper
/// `GetIpForwardTable2` table of each address family.
///
/// A row names its destination prefix, its prefix length, and its next
/// hop; a row of the adapter is a route the kernel installed for it,
/// and the next hop of an on-link row is the unspecified address, which
/// carries nothing a peer could declare.
fn dump_routes(ifindex: u32) -> anyhow::Result<RouteTable> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    };

    let mut routes = Vec::new();
    for family in [AF_INET, AF_INET6] {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
        // SAFETY: the table pointer outlives the call, and the function
        // fills it with rows the caller frees.
        let status = unsafe { GetIpForwardTable2(family, std::ptr::from_mut(&mut table)) };
        if status != 0 {
            let code = status;
            anyhow::bail!("the IP Helper route table read failed: {code}");
        }
        // SAFETY: the pointer the API produced is valid until the free
        // call at the end of this block.
        let (entries, first) = unsafe {
            let entries = (*table).NumEntries;
            let first = ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>();
            (entries, first)
        };
        for index in 0..entries {
            // SAFETY: the row array holds `NumEntries` rows.
            let row = unsafe { ptr::read_unaligned(first.add(index as usize)) };
            if row.InterfaceIndex != ifindex {
                continue;
            }
            let Some(dst) = inet_address(&row.DestinationPrefix.Prefix) else {
                continue;
            };
            let prefix = row.DestinationPrefix.PrefixLength;
            let gateway = inet_address(&row.NextHop).filter(|hop| !hop.is_unspecified());
            routes.push(Route {
                net: IpNet { addr: dst, prefix },
                gateway,
            });
        }
        // SAFETY: the pointer names the table the API allocated.
        unsafe { FreeMibTable(table.cast()) };
    }
    Ok(RouteTable::new(routes))
}

/// The address one IP Helper `SOCKADDR_INET` carries, by its family.
/// The family sits first in either variant; the address follows at the
/// variant's own offset — the IPv4 address after the port, the IPv6
/// address after the flow label, so the reads stay clear of the union.
fn inet_address(
    sockaddr: &windows_sys::Win32::Networking::WinSock::SOCKADDR_INET,
) -> Option<IpAddr> {
    let bytes = ptr::from_ref(sockaddr).cast::<u8>();
    // SAFETY: the sockaddr is a 28-byte struct the caller owns, and the
    // reads stay inside it.
    let family = unsafe { ptr::read_unaligned(bytes.cast::<u16>()) };
    if family == AF_INET {
        let octets: [u8; 4] = unsafe { ptr::read_unaligned(bytes.add(4).cast()) };
        Some(IpAddr::V4(Ipv4Addr::from(octets)))
    } else if family == AF_INET6 {
        let octets: [u8; 16] = unsafe { ptr::read_unaligned(bytes.add(8).cast()) };
        Some(IpAddr::V6(Ipv6Addr::from(octets)))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A missing Wintun library names the path it tried instead of an
    /// opaque load failure, independent of what the host search path
    /// happens to hold.
    #[test]
    fn the_missing_wintun_library_names_the_search() {
        let Err(error) = load_library_from(Path::new(r"C:\no-such-dir\wintun.dll")) else {
            panic!("a missing library cannot load");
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
