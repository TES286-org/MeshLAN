//! The Linux platform layer.
//!
//! A TAP device created with the `TUNSETIFF` ioctl gives one Ethernet
//! frame per read and one frame per write. The daemon then brings the
//! link up, sets its MTU and hardware address, caps the size of the
//! GSO super-frames the kernel may build, assigns the overlay
//! addresses, and installs permanent neighbour entries, all over
//! netlink. With the interface offloads on, the device carries a
//! virtio net header in front of every frame — checksum and TSO
//! offloads the kernel negotiates with `TUNSETOFFLOAD` — which the
//! reader strips and the writer prepends. See
//! `docs/ARCHITECTURE.md`.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use netlink_packet_route::link::LinkAttribute;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tracing::{debug, trace, warn};

use mlan_core::frame::{VnetHeader, VNET_HEADER_LEN};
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
    offload: bool,
    gso_cap: Option<u32>,
    addresses: &[IpNet],
) -> anyhow::Result<InterfaceIo> {
    if name.len() >= 15 {
        bail!("interface names are limited to 15 characters on Linux");
    }
    if !name.is_ascii() {
        bail!("interface names must be ASCII on Linux");
    }
    let owned_name = name.to_string();
    let device = tokio::task::spawn_blocking(move || create_tap(&owned_name, offload))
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

    // The kernel builds TSO super-frames up to the device's GSO
    // maximum, which the daemon cannot carry when it exceeds what one
    // giant data packet fits. A cap the kernel refuses — an older one
    // ignores the attribute — reads back above the request, and the
    // daemon then disables TSO so every frame the kernel hands over
    // stays within the interface MTU.
    if let Some(cap) = gso_cap {
        let capped = set_gso_max_size(&handle, ifindex, cap).await;
        if capped.is_err() {
            warn!(
                requested = cap,
                "the kernel refused the GSO size cap; disabling TSO"
            );
            disable_tso(&device.file)?;
        }
    }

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
    /// Whether the device runs with a virtio net header in front of
    /// every frame.
    vnet_hdr: bool,
}

/// Open `/dev/net/tun` and attach a TAP interface with `TUNSETIFF`.
/// With `offload`, the device negotiates the virtio net header and the
/// offloads that build on it.
// The name byte casts below are sound: interface names are validated
// ASCII before this point.
#[allow(clippy::cast_possible_wrap, clippy::cast_sign_loss)]
fn create_tap(name: &str, offload: bool) -> anyhow::Result<TapDevice> {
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
    let mut flags = libc::IFF_TAP | libc::IFF_NO_PI;
    if offload {
        flags |= IFF_VNET_HDR;
    }
    request.ifr_ifru.ifru_flags = i16::try_from(flags).expect("the TAP flags fit a short");
    let result = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) };
    if result < 0 {
        return Err(anyhow!(
            "TUNSETIFF failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    if offload {
        // The header is little-endian regardless of the host, and the
        // offloads follow: the checksums the kernel marks partial, and
        // the TSO super-frames the device accepts. `TUNSETVNETLE`
        // reads its argument through a pointer to the value;
        // `TUNSETOFFLOAD` reads the feature bits of
        // `include/uapi/linux/if_tun.h` directly.
        let little_endian: libc::c_int = 1;
        // SAFETY: the value outlives the call.
        let result = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                TUNSETVNETLE,
                std::ptr::from_ref(&little_endian),
            )
        };
        if result < 0 {
            return Err(anyhow!(
                "TUNSETVNETLE failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let features = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN;
        // SAFETY: the features are a value the kernel reads directly.
        let result = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETOFFLOAD, features) };
        if result < 0 {
            return Err(anyhow!(
                "TUNSETOFFLOAD failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }

    let name = read_back_name(&request.ifr_name);
    let mac = hardware_address(&name)?;
    Ok(TapDevice {
        name,
        mac,
        file,
        vnet_hdr: offload,
    })
}

/// `IFF_VNET_HDR`: the device frames carry a virtio net header.
const IFF_VNET_HDR: libc::c_int = 0x4000;

/// `TUNSETVNETLE`, `TUNSETOFFLOAD`: the header-endianness and
/// offload-feature ioctls of `include/uapi/linux/if_tun.h`, which the
/// libc crate does not define.
const TUNSETVNETLE: libc::c_ulong = 0x4004_54DC;
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54D0;

/// `TUN_F_CSUM`, `TUN_F_TSO4`, `TUN_F_TSO6`, `TUN_F_TSO_ECN`: the
/// feature bits `TUNSETOFFLOAD` accepts.
const TUN_F_CSUM: libc::c_int = 0x01;
const TUN_F_TSO4: libc::c_int = 0x02;
const TUN_F_TSO6: libc::c_int = 0x04;
const TUN_F_TSO_ECN: libc::c_int = 0x08;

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

/// Cap the GSO super-frame size of the link at `cap`, and verify the
/// cap took hold by reading the size back.
///
/// `IFLA_GSO_MAX_SIZE` of `RTM_SETLINK` sets the limit; the readback
/// covers the kernels that silently ignore the attribute, where the
/// reported size stays above the request. Returns `Err` when the
/// kernel did not apply the cap.
async fn set_gso_max_size(
    handle: &rtnetlink::Handle,
    ifindex: u32,
    cap: u32,
) -> anyhow::Result<()> {
    use futures::TryStreamExt;
    let mut request = handle.link().set(ifindex);
    request
        .message_mut()
        .attributes
        .push(LinkAttribute::GsoMaxSize(cap));
    request
        .execute()
        .await
        .context("the GSO size cap was rejected")?;

    let mut stream = handle.link().get().match_index(ifindex).execute();
    let message = stream
        .try_next()
        .await
        .context("reading the GSO size back")?
        .ok_or_else(|| anyhow!("the link {ifindex} disappeared"))?;
    let reported = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            LinkAttribute::GsoMaxSize(size) => Some(*size),
            _ => None,
        });
    if reported.is_some_and(|size| size <= cap) {
        debug!(cap, "the kernel capped the GSO super-frame size");
        Ok(())
    } else {
        bail!("the kernel reports the GSO size above the cap: {reported:?}")
    }
}

/// Turn TSO off on the device, leaving the checksum offload on, so
/// the kernel hands no super-frame larger than the interface MTU
/// over. Used when the GSO size cap fails.
fn disable_tso(file: &File) -> anyhow::Result<()> {
    let features = TUN_F_CSUM;
    // SAFETY: the features are a value the kernel reads directly.
    let result = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETOFFLOAD, features) };
    if result < 0 {
        return Err(anyhow!(
            "TUNSETOFFLOAD failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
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
    let vnet_hdr = device.vnet_hdr;
    tokio::spawn(async move {
        let reader = async_reader;
        let mut buffer = vec![0u8; TAP_READ_BUFFER];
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
                        // The virtio mode prefixes every frame with the
                        // header; the plain device hands frames over
                        // with no metadata.
                        let (vnet, frame) = if vnet_hdr {
                            if count <= VNET_HEADER_LEN {
                                trace!("drop: TAP read shorter than a virtio header");
                                continue;
                            }
                            let header = VnetHeader::parse(&buffer[..VNET_HEADER_LEN]);
                            (header, &buffer[VNET_HEADER_LEN..count])
                        } else {
                            (VnetHeader::ZERO, &buffer[..count])
                        };
                        if frames_tx.send((frame.to_vec(), vnet)).await.is_err() {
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
    let vnet_hdr = device.vnet_hdr;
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
        // device actually refuses. The queue lives across passes, so
        // a burst costs no allocation.
        let mut queue: Vec<(Vec<u8>, VnetHeader)> = Vec::with_capacity(TAP_WRITE_BUDGET);
        while let Some(frame) = writer_rx.recv().await {
            queue.push(frame);
            while queue.len() < TAP_WRITE_BUDGET {
                match writer_rx.try_recv() {
                    Ok(frame) => queue.push(frame),
                    Err(_) => break,
                }
            }
            for (frame, vnet) in queue.drain(..) {
                // The virtio mode takes the header in front of the
                // frame bytes; the plain device takes the frame alone.
                let header = [vnet.serialize()];
                let (header_ref, frame_ref): (&[u8], &[u8]) = if vnet_hdr {
                    (&header[0], &frame)
                } else {
                    (&[], &frame)
                };
                'frame: loop {
                    let mut guard = match async_writer.writable().await {
                        Ok(guard) => guard,
                        Err(error) => {
                            debug!(%error, "TAP write readiness closed");
                            return;
                        }
                    };
                    let written = guard
                        .try_io(|inner| {
                            write_frame_with_header(inner.get_ref(), header_ref, frame_ref)
                        })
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
            let result = match command {
                NeighborCommand::Install { ip, mac } => {
                    install_neighbor(&handle, ifindex, ip, mac).await
                }
                NeighborCommand::Remove { ip } => remove_neighbor(&handle, ifindex, ip).await,
            };
            if let Err(error) = result {
                debug!(%error, command = ?command, "neighbour entry rejected");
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

/// The largest read the TAP device can hand the daemon: a GSO
/// super-frame is bounded by the device GSO maximum —
/// `GSO_MAX_SIZE`, 65536 in `include/linux/netdevice.h` — and the
/// virtio mode prefixes the virtio net header to it.
const TAP_READ_BUFFER: usize = 64 * 1024 + VNET_HEADER_LEN;

/// How many frames one readiness wait drains from the TAP device
/// before the reader re-awaits, so one burst cannot monopolise the
/// task between channel sends.
const TAP_READ_BUDGET: usize = 64;

/// How many queued frames one writer pass drains from the channel.
const TAP_WRITE_BUDGET: usize = 256;

/// Write one frame, with its virtio net header when the device runs in
/// the virtio mode, in one `writev` call. Returns the frame bytes
/// written: the header rides in the same call and never lands half.
fn write_frame_with_header(file: &File, header: &[u8], frame: &[u8]) -> std::io::Result<usize> {
    if header.is_empty() {
        // SAFETY: the buffers outlive the call.
        let written = unsafe { libc::write(file.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
        if written < 0 {
            return Err(std::io::Error::last_os_error());
        }
        return Ok(usize::try_from(written).unwrap_or(0));
    }
    let iovecs = [
        libc::iovec {
            iov_base: std::ptr::from_ref(header).cast_mut().cast::<libc::c_void>(),
            iov_len: header.len(),
        },
        libc::iovec {
            iov_base: std::ptr::from_ref(frame).cast_mut().cast::<libc::c_void>(),
            iov_len: frame.len(),
        },
    ];
    // SAFETY: the iovecs borrow the buffers, which outlive the call.
    let written = unsafe { libc::writev(file.as_raw_fd(), iovecs.as_ptr(), 2) };
    if written < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // The virtio header is 10 bytes of the count; the frame that
    // follows it is what the caller accounts for.
    let count = usize::try_from(written).unwrap_or(0);
    Ok(count.saturating_sub(VNET_HEADER_LEN))
}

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
    ip: IpAddr,
    mac: Mac,
) -> anyhow::Result<()> {
    handle
        .neighbours()
        .add(ifindex, ip)
        .link_local_address(&mac)
        .replace()
        .execute()
        .await
        .map_err(|error| anyhow!("netlink neighbour replacement failed: {error}"))
}

/// Remove one neighbour entry over netlink. An entry the daemon never
/// installed is gone either way, and the kernel answers `ENOENT` with
/// no other effect, so the error is only logged.
async fn remove_neighbor(
    handle: &rtnetlink::Handle,
    ifindex: u32,
    ip: IpAddr,
) -> anyhow::Result<()> {
    use netlink_packet_route::neighbour::{NeighbourAddress, NeighbourAttribute, NeighbourMessage};
    use netlink_packet_route::AddressFamily;
    let mut message = NeighbourMessage::default();
    message.header.family = match ip {
        IpAddr::V4(_) => AddressFamily::Inet,
        IpAddr::V6(_) => AddressFamily::Inet6,
    };
    message.header.ifindex = ifindex;
    message
        .attributes
        .push(NeighbourAttribute::Destination(match ip {
            IpAddr::V4(v4) => NeighbourAddress::Inet(v4),
            IpAddr::V6(v6) => NeighbourAddress::Inet6(v6),
        }));
    handle
        .neighbours()
        .del(message)
        .execute()
        .await
        .map_err(|error| anyhow!("netlink neighbour removal failed: {error}"))
}
