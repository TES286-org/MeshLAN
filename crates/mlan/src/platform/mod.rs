//! Platform layer: the overlay interface and the neighbour control.
//!
//! Every platform turns its virtual Ethernet device into the same
//! channel plumbing: a receiver that yields frames the local kernel
//! sent, a sender that writes frames back onto the device, and a
//! sender that installs permanent neighbour entries. Linux has its
//! TAP device; macOS crosses a pair of the kernel's fake Ethernet
//! interfaces; Windows opens the TAP adapter of the tap-windows6
//! driver, and without the driver it adapts the Wintun packet device
//! through `platform::packet_device`. See
//! `docs/ARCHITECTURE.md`.

use std::net::IpAddr;
use std::time::Duration;

use tokio::sync::mpsc;

use mlan_core::{IpNet, Mac};

/// One interface frame and the offload metadata the device read or
/// write carries alongside it.
pub type InterfaceFrame = (Vec<u8>, mlan_core::frame::VnetHeader);

/// The frames one read drain or one engine turn carries across a
/// channel.
pub type FrameBatch = Vec<InterfaceFrame>;

/// The overlay interface as the daemon sees it.
#[derive(Debug)]
pub struct InterfaceIo {
    /// The device name on the system.
    pub name: String,
    /// The device's MAC address.
    pub mac: Mac,
    /// Bursts of frames the local kernel sends onto the overlay, with
    /// the offload metadata the device handed over alongside each.
    pub frames: mpsc::Receiver<FrameBatch>,
    /// The read-buffer pool the platform hands frames over in, when it
    /// pools them. The daemon returns each consumed event's buffers to
    /// the pool; a platform that allocates per frame leaves this as
    /// `None`.
    pub(crate) frame_pool: Option<crate::pool::BufferPool>,
    /// Batches of frames to write back onto the device, with the
    /// offload metadata each carries.
    pub writer: mpsc::Sender<FrameBatch>,
    /// Permanent neighbour entries to install on the device.
    pub neighbors: mpsc::Sender<NeighborCommand>,
    /// New MAC addresses the platform layer reports for the device.
    pub mac_changes: mpsc::Receiver<Mac>,
}

/// A neighbour entry the engine wants the kernel cache to hold or
/// drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeighborCommand {
    /// Install or replace a permanent entry: the overlay address
    /// resolves to the MAC.
    Install { ip: IpAddr, mac: Mac },
    /// Remove the entry an address carried, after the peer that
    /// declared it withdrew the address.
    Remove { ip: IpAddr },
}

/// Channel capacities for the interface plumbing.
mod capacity {
    /// Frames from the kernel.
    pub const FRAMES: usize = 1024;
    /// Frames to the kernel.
    pub const WRITER: usize = 1024;
    /// Neighbour entries.
    pub const NEIGHBORS: usize = 256;
    /// MAC address changes.
    pub const MAC_CHANGES: usize = 8;
}

/// How long a channel send may wait before the daemon gives up and
/// drops the packet.
const SEND_TIMEOUT: Duration = Duration::from_millis(100);

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod tap_win;
#[cfg(target_os = "windows")]
mod windows;

pub mod packet_device;

/// The other end of a mock interface: what a test plays the local
/// kernel with.
#[derive(Debug)]
pub struct MockKernel {
    /// Feed batches of frames as if the local kernel emitted them,
    /// with their offload metadata.
    pub frames_tx: mpsc::Sender<FrameBatch>,
    /// Collect the batches of frames the daemon writes onto the
    /// device, with their offload metadata.
    pub written: mpsc::Receiver<FrameBatch>,
    /// Collect the neighbour entries the daemon installs.
    pub neighbors_rx: mpsc::Receiver<NeighborCommand>,
    /// Feed MAC changes as if the device's address changed.
    pub mac_tx: mpsc::Sender<Mac>,
}

/// Build a mock interface: the channels the daemon uses, with the
/// test on the other end.
pub fn mock() -> (InterfaceIo, MockKernel) {
    let (frames_tx, frames) = mpsc::channel(capacity::FRAMES);
    let (writer, written) = mpsc::channel(capacity::WRITER);
    let (neighbors, neighbors_rx) = mpsc::channel(capacity::NEIGHBORS);
    let (mac_tx, mac_changes) = mpsc::channel(capacity::MAC_CHANGES);
    let io = InterfaceIo {
        name: "mock0".into(),
        mac: [0x02, 0x99, 0x99, 0x99, 0x99, 0x01],
        frames,
        frame_pool: None,
        writer,
        neighbors,
        mac_changes,
    };
    (
        io,
        MockKernel {
            frames_tx,
            written,
            neighbors_rx,
            mac_tx,
        },
    )
}

/// Open the overlay interface on this platform.
///
/// The daemon calls this once at startup; the returned channels stay
/// alive as long as the returned [`InterfaceIo`] does. `gso_cap` asks
/// the platform to keep the offloaded super-frames the local kernel
/// builds within the largest frame one giant data packet carries; a
/// platform without the control ignores it and relies on splitting.
#[cfg(target_os = "linux")]
pub async fn open_interface(
    name: &str,
    mac: Option<Mac>,
    mtu: u16,
    offload: bool,
    gso_cap: Option<u32>,
    addresses: &[IpNet],
) -> anyhow::Result<InterfaceIo> {
    crate::platform::linux::open(name, mac, mtu, offload, gso_cap, addresses).await
}

#[cfg(target_os = "macos")]
pub async fn open_interface(
    name: &str,
    mac: Option<Mac>,
    mtu: u16,
    offload: bool,
    gso_cap: Option<u32>,
    addresses: &[IpNet],
) -> anyhow::Result<InterfaceIo> {
    if offload {
        anyhow::bail!("the feth interface of this platform carries no offloads");
    }
    crate::platform::macos::open(name, mac, mtu, offload, gso_cap, addresses).await
}

/// The Windows layer opens synchronously; the `async` signature keeps
/// the daemon's start-up sequence uniform across the platforms.
#[cfg(target_os = "windows")]
#[allow(clippy::unused_async)]
pub async fn open_interface(
    name: &str,
    mac: Option<Mac>,
    mtu: u16,
    offload: bool,
    gso_cap: Option<u32>,
    addresses: &[IpNet],
) -> anyhow::Result<InterfaceIo> {
    if offload {
        anyhow::bail!("the layer-3 interface of this platform has no offloads");
    }
    crate::platform::windows::open(name, mac, mtu, offload, gso_cap, addresses)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub async fn open_interface(
    _name: &str,
    _mac: Option<Mac>,
    _mtu: u16,
    _offload: bool,
    _gso_cap: Option<u32>,
    _addresses: &[IpNet],
) -> anyhow::Result<InterfaceIo> {
    anyhow::bail!(
        "this platform has no interface support; \
         see docs/STATUS.md and docs/ROADMAP.md"
    )
}

/// Send a batch of frames, with their offload metadata, to the
/// interface writer.
///
/// A writer with room takes the batch without a wait; one that fell
/// behind gets a bounded wait, and a timeout drops the batch rather
/// than block the engine loop.
pub async fn write_frames(writer: &mpsc::Sender<FrameBatch>, frames: FrameBatch) {
    use tokio::sync::mpsc::error::TrySendError;
    use tokio::time::timeout;
    if frames.is_empty() {
        return;
    }
    let sent = match writer.try_send(frames) {
        Err(TrySendError::Full(item)) => item,
        // A writer with room takes the batch, and a writer that is
        // gone means the network is shutting down: nothing to wait
        // for either way.
        Ok(()) | Err(TrySendError::Closed(_)) => return,
    };
    if timeout(SEND_TIMEOUT, writer.send(sent)).await.is_err() {
        tracing::debug!("drop: the interface writer fell behind");
    }
}

/// Send one neighbour command with a bound wait.
pub async fn send_neighbor(neighbors: &mpsc::Sender<NeighborCommand>, command: NeighborCommand) {
    use tokio::time::timeout;
    if timeout(SEND_TIMEOUT, neighbors.send(command))
        .await
        .is_err()
    {
        tracing::debug!("drop: the neighbour worker fell behind");
    }
}
