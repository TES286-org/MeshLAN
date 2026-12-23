//! The Linux platform layer.
//!
//! A TAP device created with the `TUNSETIFF` ioctl gives one Ethernet
//! frame per read and one frame per write. The daemon then brings the
//! link up, sets its MTU and hardware address, assigns the overlay
//! addresses, and installs permanent neighbour entries, all over
//! netlink. See `docs/ARCHITECTURE.md`.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tracing::debug;

use mlan_core::frame::VnetHeader;
use mlan_core::{frame, IpNet, Mac};

use super::capacity;
use super::{InterfaceIo, NeighborCommand};

/// Register a TAP file descriptor with the tokio reactor.
///
/// `AsyncFd::new` is deprecated for its I/O-safety review; this use is
/// sound because the descriptor is exclusively owned here.
fn register_fd(file: File) -> anyhow::Result<AsyncFd<File>> {
    #[allow(deprecated)]
    AsyncFd::new(file).context("registering the TAP fd")
}

/// Create the TAP device and run the interface plumbing.
pub async fn open(
    name: &str,
    mac: Option<Mac>,
    mtu: u16,
    addresses: &[IpNet],
) -> anyhow::Result<InterfaceIo> {
    if name.len() >= 15 {
        bail!("interface names are limited to 15 characters on Linux");
    }
    if !name.is_ascii() {
        bail!("interface names must be ASCII on Linux");
    }
    let owned_name = name.to_string();
    let device = tokio::task::spawn_blocking(move || create_tap(&owned_name))
        .await
        .context("the TAP creation task failed")??;

    let (conn, handle, _) = rtnetlink::new_connection().context("netlink connection")?;
    tokio::spawn(conn);

    let ifindex = link_index(&handle, &device.name)
        .await
        .with_context(|| format!("no link named {} appeared", device.name))?;

    let mut set = handle.link().set(ifindex);
    set = set.up();
    if mtu > 0 {
        set = set.mtu(u32::from(mtu));
    }
    if let Some(mac) = mac {
        set = set.address(mac.to_vec());
    }
    set.execute().await.context("link configuration failed")?;

    for net in addresses {
        handle
            .address()
            .add(ifindex, net.addr, net.prefix)
            .execute()
            .await
            .with_context(|| format!("assigning {}", net.addr))?;
    }

    let actual_mac = mac.unwrap_or(device.mac);
    let io = spawn_tap_tasks(device, actual_mac, ifindex, handle)?;

    debug!(
        name = %io.name,
        mac = frame::format_mac(&io.mac),
        mtu,
        "overlay interface up"
    );
    Ok(io)
}

struct TapDevice {
    name: String,
    mac: Mac,
    file: File,
}

/// Open `/dev/net/tun` and attach a TAP interface with `TUNSETIFF`.
// The name byte casts below are sound: interface names are validated
// ASCII before this point.
#[allow(clippy::cast_possible_wrap, clippy::cast_sign_loss)]
fn create_tap(name: &str) -> anyhow::Result<TapDevice> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/net/tun")
        .context("opening /dev/net/tun; the daemon needs CAP_NET_ADMIN")?;

    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(name.as_bytes()) {
        *slot = *byte as std::os::raw::c_char;
    }
    request.ifr_ifru.ifru_flags =
        i16::try_from(libc::IFF_TAP | libc::IFF_NO_PI).expect("the TAP flags fit a short");
    let result = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) };
    if result < 0 {
        return Err(anyhow!(
            "TUNSETIFF failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let name = read_back_name(&request.ifr_name);
    let mac = hardware_address(&name)?;
    Ok(TapDevice { name, mac, file })
}

/// The kernel may assign a different name when the requested one is
/// taken; read the effective one back out of the request.
#[allow(clippy::cast_sign_loss)]
fn read_back_name(raw: &[std::os::raw::c_char; 16]) -> String {
    let bytes: Vec<u8> = raw
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Read a link's hardware address with `SIOCGIFHWADDR`.
// The name byte casts below are sound: interface names are validated
// ASCII before this point.
#[allow(clippy::cast_possible_wrap, clippy::cast_sign_loss)]
fn hardware_address(name: &str) -> anyhow::Result<Mac> {
    let socket = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if socket < 0 {
        return Err(anyhow!(
            "control socket failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(name.as_bytes()) {
        *slot = *byte as std::os::raw::c_char;
    }
    let result = unsafe { libc::ioctl(socket, libc::SIOCGIFHWADDR, &mut request) };
    let error = std::io::Error::last_os_error();
    unsafe { libc::close(socket) };
    if result < 0 {
        return Err(anyhow!("SIOCGIFHWADDR failed: {error}"));
    }
    let data = unsafe { request.ifr_ifru.ifru_hwaddr.sa_data };
    let mut mac = Mac::default();
    for (slot, byte) in mac.iter_mut().zip(data.iter().take(6)) {
        *slot = *byte as u8;
    }
    Ok(mac)
}

/// Look up a link's index by name.
async fn link_index(handle: &rtnetlink::Handle, name: &str) -> anyhow::Result<u32> {
    use futures::TryStreamExt;
    let mut stream = handle.link().get().match_name(name.to_string()).execute();
    match stream.try_next().await? {
        Some(message) => Ok(message.header.index),
        None => bail!("no link named {name}"),
    }
}

/// Wire the TAP device file into the daemon's channel plumbing and
/// keep a netlink worker for neighbour entries.
fn spawn_tap_tasks(
    device: TapDevice,
    mac: Mac,
    ifindex: u32,
    handle: rtnetlink::Handle,
) -> anyhow::Result<InterfaceIo> {
    let (frames_tx, frames) =
        mpsc::channel::<(Vec<u8>, mlan_core::frame::VnetHeader)>(capacity::FRAMES);
    let (writer, mut writer_rx) =
        mpsc::channel::<(Vec<u8>, mlan_core::frame::VnetHeader)>(capacity::WRITER);
    let (neighbors, mut neighbors_rx) = mpsc::channel::<NeighborCommand>(capacity::NEIGHBORS);
    let (mac_tx, mac_changes) = mpsc::channel::<Mac>(capacity::MAC_CHANGES);

    // The interface MAC can change under the daemon: udev's link
    // policy rewrites the address of a freshly created TAP device,
    // and an operator may set one at any time. A dedicated thread
    // reads the address and reports each change; the daemon feeds it
    // to the engine, which declares it again to its peers.
    let watch_name = device.name.clone();
    std::thread::Builder::new()
        .name("mlan-mac-watch".into())
        .spawn(move || watch_mac_address(&watch_name, mac, &mac_tx))
        .context("spawning the MAC watch thread")?;

    let reader_file = device.file.try_clone().context("duplicating the TAP fd")?;
    let async_reader = register_fd(reader_file)?;
    tokio::spawn(async move {
        let reader = async_reader;
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let mut guard = match reader.readable().await {
                Ok(guard) => guard,
                Err(error) => {
                    debug!(%error, "TAP read readiness closed");
                    break;
                }
            };
            // Drain the device: one readiness wait covers every frame
            // the kernel queued, up to the read budget that keeps one
            // task from monopolising the runtime between awaits.
            let mut drained = 0;
            loop {
                let read = guard
                    .try_io(|inner| inner.get_ref().read(&mut buffer))
                    .map(|result| match result {
                        Ok(count) => Ok(count),
                        Err(error) => Err(error),
                    });
                match read {
                    Ok(Ok(count)) if count > 0 => {
                        // The plain device hands frames over with no
                        // offload metadata; the virtio mode the
                        // platform layer gains parses the header here.
                        let frame = (buffer[..count].to_vec(), VnetHeader::ZERO);
                        if frames_tx.send(frame).await.is_err() {
                            return;
                        }
                        drained += 1;
                        if drained >= TAP_READ_BUDGET {
                            break;
                        }
                    }
                    Ok(Ok(_)) => return,
                    Ok(Err(error)) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Ok(Err(error)) => {
                        debug!(%error, "TAP read failed");
                        return;
                    }
                    Err(_would_block) => break,
                }
            }
        }
    });

    let writer_file = device.file;
    let name = device.name;
    tokio::spawn(async move {
        let async_writer = match register_fd(writer_file) {
            Ok(writer) => writer,
            Err(error) => {
                debug!(%error, "registering the TAP writer fd failed");
                return;
            }
        };
        // Drain the channel: every frame already queued crosses in
        // one pass, and the writer re-awaits writability only when the
        // device actually refuses.
        while let Some((frame, vnet)) = writer_rx.recv().await {
            let mut queue = VecDeque::from([(frame, vnet)]);
            while queue.len() < TAP_WRITE_BUDGET {
                match writer_rx.try_recv() {
                    Ok(frame) => queue.push_back(frame),
                    Err(_) => break,
                }
            }
            for (frame, vnet) in queue {
                'frame: loop {
                    let mut guard = match async_writer.writable().await {
                        Ok(guard) => guard,
                        Err(error) => {
                            debug!(%error, "TAP write readiness closed");
                            return;
                        }
                    };
                    // The offload metadata rides with the frame until
                    // the virtio mode lands; the plain device writes
                    // the frame as-is.
                    let _ = vnet;
                    let written =
                        guard
                            .try_io(|inner| inner.get_ref().write(&frame))
                            .map(|result| match result {
                                Ok(count) => Ok(count),
                                Err(error) => Err(error),
                            });
                    match written {
                        Ok(Ok(count)) if count == frame.len() => break 'frame,
                        Ok(Ok(_)) => {
                            debug!("drop: partial TAP write");
                            break 'frame;
                        }
                        Ok(Err(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                        Ok(Err(error)) => {
                            debug!(%error, "TAP write failed");
                            break 'frame;
                        }
                        Err(_would_block) => {}
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        while let Some(command) = neighbors_rx.recv().await {
            if let Err(error) = install_neighbor(&handle, ifindex, command).await {
                debug!(%error, ip = %command.ip, "neighbour entry rejected");
            }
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

/// How often the MAC watch thread reads the interface address.
const MAC_WATCH_PERIOD: Duration = Duration::from_millis(500);

/// How many frames one readiness wait drains from the TAP device
/// before the reader re-awaits, so one burst cannot monopolise the
/// task between channel sends.
const TAP_READ_BUDGET: usize = 64;

/// How many queued frames one writer pass drains from the channel.
const TAP_WRITE_BUDGET: usize = 256;

/// Read the interface MAC until the channel closes, reporting each
/// change to the daemon.
fn watch_mac_address(name: &str, mut last: Mac, mac_tx: &mpsc::Sender<Mac>) {
    loop {
        std::thread::sleep(MAC_WATCH_PERIOD);
        let Ok(current) = hardware_address(name) else {
            // The device disappeared; the reader of the TAP file
            // notices too and ends the network.
            return;
        };
        if current != last {
            last = current;
            if mac_tx.blocking_send(current).is_err() {
                return;
            }
        }
    }
}

/// Install or replace one permanent neighbour entry over netlink.
async fn install_neighbor(
    handle: &rtnetlink::Handle,
    ifindex: u32,
    command: NeighborCommand,
) -> anyhow::Result<()> {
    handle
        .neighbours()
        .add(ifindex, command.ip)
        .link_local_address(&command.mac)
        .replace()
        .execute()
        .await
        .map_err(|error| anyhow!("netlink neighbour replacement failed: {error}"))
}
