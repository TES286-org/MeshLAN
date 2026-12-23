//! The macOS platform layer.
//!
//! A `utun` kernel-control socket gives one IP packet per read and
//! takes one per write, each prefixed with a four-byte address family
//! — the layer-3 shape. The daemon opens the control socket, brings
//! the interface up over its control ioctls, and synthesizes the
//! Ethernet frame around every packet through
//! [`super::packet_device`]. The interface MAC is synthetic and never
//! changes, so the MAC watch of the Linux layer has no counterpart
//! here. See `docs/ARCHITECTURE.md`.

use std::collections::VecDeque;
use std::io::Read;
use std::os::fd::AsRawFd;

use anyhow::{anyhow, Context};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use mlan_core::frame::VnetHeader;
use mlan_core::{IpNet, Mac};

use super::capacity;
use super::packet_device::{self, NeighborIndex};
use super::{InterfaceIo, NeighborCommand};

/// The kernel-control name of the utun driver.
const UTUN_CONTROL_NAME: &str = "com.apple.net.utun_control";

/// `UTUN_OPT_IFNAME`: the socket option that reads the interface name
/// back, of `net/if_utun.h`, which the libc crate does not define.
const UTUN_OPT_IFNAME: libc::c_int = 2;

/// How many packets one readiness wait drains from the device before
/// the reader re-awaits.
const UTUN_READ_BUDGET: usize = 64;

/// The largest packet the device hands the reader, with the family
/// prefix: an IP packet is bounded by the interface MTU, which the
/// daemon clamps to the giant budget.
const UTUN_READ_BUFFER: usize = 64 * 1024 + 4;

/// The address family prefix the device puts in front of every
/// packet.
struct FamilyPrefix([u8; 4]);

impl FamilyPrefix {
    fn new(family: libc::c_int) -> FamilyPrefix {
        FamilyPrefix(
            u32::try_from(family)
                .expect("an address family is positive")
                .to_ne_bytes(),
        )
    }
}

/// Create the utun device and run the interface plumbing.
pub async fn open(
    name: &str,
    mac: Option<Mac>,
    mtu: u16,
    _offload: bool,
    _gso_cap: Option<u32>,
    addresses: &[IpNet],
) -> anyhow::Result<InterfaceIo> {
    // The interface name the configuration asks for is a request the
    // platform cannot honour: the kernel numbers utun devices on its
    // own, so the daemon uses the synthetic identity of the
    // configuration to derive the MAC and ignores the name.
    let _ = name;
    let device = tokio::task::spawn_blocking(create_utun)
        .await
        .context("the utun creation task failed")??;

    let control = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .context("the interface control socket")?;
    set_mtu(&control, &device.name, mtu)?;
    set_up(&control, &device.name)?;
    for net in addresses {
        assign_address(&control, &device.name, net)?;
    }

    let name = device.name.clone();
    let mac = mac.unwrap_or_else(|| packet_device::synthetic_mac(&name, addresses));
    let index = NeighborIndex::new();
    let io = spawn_utun_tasks(device, name, mac, index.clone())?;

    debug!(
        name = %io.name,
        mac = mlan_core::frame::format_mac(&io.mac),
        mtu,
        "overlay interface up"
    );
    let _ = index;
    Ok(io)
}

/// The connected utun control socket and the interface the kernel
/// named for it.
struct UtunDevice {
    name: String,
    socket: Socket,
}

/// Open the utun control socket: a `PF_SYSTEM` socket, the control
/// info of the utun driver, and a connect that makes the kernel create
/// the interface.
fn create_utun() -> anyhow::Result<UtunDevice> {
    let socket = Socket::new(
        Domain::from(libc::AF_SYSTEM),
        Type::DGRAM,
        Some(Protocol::from(libc::SYSPROTO_CONTROL)),
    )
    .context("the utun control socket")?;
    let mut info: libc::ctl_info = unsafe { std::mem::zeroed() };
    // The name byte cast below is sound: the control name is ASCII.
    #[allow(clippy::cast_possible_wrap)]
    for (slot, byte) in info.ctl_name.iter_mut().zip(UTUN_CONTROL_NAME.as_bytes()) {
        *slot = *byte as std::os::raw::c_char;
    }
    // SAFETY: the info outlives the call and the kernel fills it.
    let result = unsafe { libc::ioctl(socket.as_raw_fd(), libc::CTLIOCGINFO, &mut info) };
    if result < 0 {
        return Err(anyhow!(
            "CTLIOCGINFO failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let address = libc::sockaddr_ctl {
        sc_len: u8::try_from(std::mem::size_of::<libc::sockaddr_ctl>())
            .expect("the sockaddr_ctl size fits a u8"),
        sc_family: u8::try_from(libc::AF_SYSTEM).expect("AF_SYSTEM fits a u8"),
        ss_sysaddr: libc::c_ushort::try_from(libc::AF_SYS_CONTROL)
            .expect("AF_SYS_CONTROL fits a c_ushort"),
        sc_id: info.ctl_id,
        sc_unit: 0,
        sc_reserved: [0; 5],
    };
    // SAFETY: the address outlives the call.
    let result = unsafe {
        libc::connect(
            socket.as_raw_fd(),
            std::ptr::from_ref(&address).cast(),
            libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_ctl>())
                .expect("the sockaddr_ctl size fits a socklen_t"),
        )
    };
    if result < 0 {
        return Err(anyhow!(
            "the utun connect failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let name = interface_name(&socket)?;
    Ok(UtunDevice { name, socket })
}

/// Read the interface name of a connected utun socket from
/// `UTUN_OPT_IFNAME`.
fn interface_name(socket: &Socket) -> anyhow::Result<String> {
    let mut name = [0u8; libc::IFNAMSIZ];
    let mut length = libc::socklen_t::try_from(name.len()).expect("the name fits a socklen_t");
    // SAFETY: the name buffer outlives the call.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            name.as_mut_ptr().cast(),
            std::ptr::addr_of_mut!(length),
        )
    };
    if result < 0 {
        return Err(anyhow!(
            "reading the utun interface name failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let end = name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name.len());
    String::from_utf8(name[..end].to_vec()).context("the interface name is not UTF-8")
}

/// Set the interface MTU over the `SIOCSIFMTU` ioctl.
fn set_mtu(control: &Socket, name: &str, mtu: u16) -> anyhow::Result<()> {
    let mut request: libc::ifreq = ifreq_of(name);
    if mtu > 0 {
        request.ifr_ifru.ifru_mtu = libc::c_int::from(i32::from(mtu));
        // SAFETY: the request outlives the call.
        let result = unsafe { libc::ioctl(control.as_raw_fd(), libc::SIOCSIFMTU, &mut request) };
        if result < 0 {
            return Err(anyhow!(
                "SIOCSIFMTU failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// Bring the interface up over the `SIOCSIFFLAGS` ioctl.
fn set_up(control: &Socket, name: &str) -> anyhow::Result<()> {
    let mut request: libc::ifreq = ifreq_of(name);
    request.ifr_ifru.ifru_flags = i16::try_from(libc::IFF_UP).expect("IFF_UP fits an i16");
    // SAFETY: the request outlives the call.
    let result = unsafe { libc::ioctl(control.as_raw_fd(), libc::SIOCSIFFLAGS, &mut request) };
    if result < 0 {
        return Err(anyhow!(
            "SIOCSIFFLAGS failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Assign one overlay address over the alias ioctls: `SIOCAIFADDR`
/// for IPv4 and `SIOCAIFADDR_IN6` for IPv6.
fn assign_address(control: &Socket, name: &str, net: &IpNet) -> anyhow::Result<()> {
    match net.addr {
        std::net::IpAddr::V4(address) => {
            let mut request: libc::ifaliasreq = unsafe { std::mem::zeroed() };
            copy_name(&mut request.ifra_name, name);
            request.ifra_addr = sockaddr_of_v4(address);
            request.ifra_mask = sockaddr_mask_v4(net.prefix);
            // SAFETY: the request outlives the call.
            let result =
                unsafe { libc::ioctl(control.as_raw_fd(), libc::SIOCAIFADDR, &mut request) };
            if result < 0 {
                return Err(anyhow!(
                    "assigning {address} failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        std::net::IpAddr::V6(address) => {
            let mut request: libc::in6_aliasreq = unsafe { std::mem::zeroed() };
            copy_name(&mut request.ifra_name, name);
            request.ifra_addr = sockaddr_of_v6(address);
            request.ifra_prefixmask = sockaddr_mask_v6(net.prefix);
            request.ifra_flags = libc::IN6_IFF_NODAD;
            // SAFETY: the request outlives the call.
            let result =
                unsafe { libc::ioctl(control.as_raw_fd(), libc::SIOCAIFADDR_IN6, &mut request) };
            if result < 0 {
                return Err(anyhow!(
                    "assigning {address} failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
    }
    Ok(())
}

/// Build an `ifreq` that names one interface.
fn ifreq_of(name: &str) -> libc::ifreq {
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    copy_name(&mut request.ifr_name, name);
    request
}

/// Copy an interface name into a fixed `ifra_name` field.
// The name byte cast below is sound: the interface names of this
// layer come from the kernel, which assigns ASCII.
#[allow(clippy::cast_possible_wrap)]
fn copy_name(field: &mut [std::os::raw::c_char; libc::IFNAMSIZ], name: &str) {
    for (slot, byte) in field.iter_mut().zip(name.as_bytes()) {
        *slot = *byte as std::os::raw::c_char;
    }
}

/// The `sockaddr` of one IPv4 address.
fn sockaddr_of_v4(address: std::net::Ipv4Addr) -> libc::sockaddr {
    let inner = libc::sockaddr_in {
        sin_len: u8::try_from(std::mem::size_of::<libc::sockaddr_in>())
            .expect("the sockaddr_in size fits a u8"),
        sin_family: u8::try_from(libc::AF_INET).expect("AF_INET fits a u8"),
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(address.octets()),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: both structs are plain data and the sockaddr is at
    // least as large.
    unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(inner) }
}

/// The `sockaddr` of one IPv4 netmask of `prefix` bits.
fn sockaddr_mask_v4(prefix: u8) -> libc::sockaddr {
    let value = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - u32::from(prefix))
    };
    sockaddr_of_v4(std::net::Ipv4Addr::from(value.to_ne_bytes()))
}

/// The `sockaddr_in6` of one IPv6 address.
fn sockaddr_of_v6(address: std::net::Ipv6Addr) -> libc::sockaddr_in6 {
    let mut inner: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    inner.sin6_len = u8::try_from(std::mem::size_of::<libc::sockaddr_in6>())
        .expect("the sockaddr_in6 size fits a u8");
    inner.sin6_family = u8::try_from(libc::AF_INET6).expect("AF_INET6 fits a u8");
    inner.sin6_addr = libc::in6_addr {
        s6_addr: address.octets(),
    };
    inner
}

/// The `sockaddr_in6` of one IPv6 prefix mask of `prefix` bits.
fn sockaddr_mask_v6(prefix: u8) -> libc::sockaddr_in6 {
    let mut mask = [0u8; 16];
    for (index, slot) in mask.iter_mut().enumerate() {
        let remaining = u32::from(prefix)
            .saturating_sub(u32::try_from(index).expect("an index fits a u32") * 8)
            .min(8);
        *slot = if remaining == 0 {
            0
        } else {
            !(0xffu8 >> remaining)
        };
    }
    let mut inner = sockaddr_of_v6(std::net::Ipv6Addr::from(mask));
    inner.sin6_addr = libc::in6_addr { s6_addr: mask };
    inner
}

/// Wire the utun device into the daemon's channel plumbing.
fn spawn_utun_tasks(
    device: UtunDevice,
    name: String,
    mac: Mac,
    index: std::sync::Arc<NeighborIndex>,
) -> anyhow::Result<InterfaceIo> {
    let (frames_tx, frames) = mpsc::channel::<(Vec<u8>, VnetHeader)>(capacity::FRAMES);
    let (writer, mut writer_rx) = mpsc::channel::<(Vec<u8>, VnetHeader)>(capacity::WRITER);
    let (neighbors, mut neighbors_rx) = mpsc::channel::<NeighborCommand>(capacity::NEIGHBORS);
    // A layer-3 interface has no hardware address to watch: the MAC is
    // synthetic, so no sender ever reports a change.
    let (_mac_tx, mac_changes) = mpsc::channel::<Mac>(capacity::MAC_CHANGES);

    let reader_file = device
        .socket
        .try_clone()
        .context("duplicating the utun socket")?;
    let reader_mac = mac;
    let reader_index = std::sync::Arc::clone(&index);
    tokio::spawn(async move {
        let reader = match register_fd(reader_file) {
            Ok(reader) => reader,
            Err(error) => {
                warn!(%error, "registering the utun reader failed");
                return;
            }
        };
        let mut buffer = vec![0u8; UTUN_READ_BUFFER];
        loop {
            let mut guard = match reader.readable().await {
                Ok(guard) => guard,
                Err(error) => {
                    debug!(%error, "utun read readiness closed");
                    break;
                }
            };
            let mut drained = 0;
            loop {
                let read = guard
                    .try_io(|inner| inner.get_ref().read(&mut buffer))
                    .map(|result| match result {
                        Ok(count) => Ok(count),
                        Err(error) => Err(error),
                    });
                match read {
                    Ok(Ok(count)) if count > 4 => {
                        let family =
                            u32::from_ne_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]);
                        let packet = &buffer[4..count];
                        if family != libc::AF_INET as u32 && family != libc::AF_INET6 as u32 {
                            debug!("drop: a utun packet of an unsupported family");
                            continue;
                        }
                        let Some((frame, _)) =
                            packet_device::synthesize_frame(&reader_index, packet, reader_mac)
                        else {
                            continue;
                        };
                        if frames_tx.send((frame, VnetHeader::ZERO)).await.is_err() {
                            return;
                        }
                        drained += 1;
                        if drained >= UTUN_READ_BUDGET {
                            break;
                        }
                    }
                    Ok(Ok(_)) => return,
                    Ok(Err(error)) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Ok(Err(error)) => {
                        debug!(%error, "utun read failed");
                        return;
                    }
                    Err(_would_block) => break,
                }
            }
        }
    });

    let writer_socket = device.socket;
    tokio::spawn(async move {
        while let Some(frame) = writer_rx.recv().await {
            let mut queue = VecDeque::from([frame]);
            while queue.len() < capacity::WRITER {
                match writer_rx.try_recv() {
                    Ok(frame) => queue.push_back(frame),
                    Err(_) => break,
                }
            }
            for (frame, _vnet) in queue {
                let Some(packet) = packet_device::strip_frame(&frame) else {
                    debug!("drop: a frame the layer-3 device cannot carry");
                    continue;
                };
                let version = u8::from(packet.first().is_some_and(|byte| byte >> 4 == 4));
                let family = if version == 1 {
                    libc::AF_INET
                } else {
                    libc::AF_INET6
                };
                let prefix = FamilyPrefix::new(family);
                let mut datagram = Vec::with_capacity(4 + packet.len());
                datagram.extend_from_slice(&prefix.0);
                datagram.extend_from_slice(packet);
                // SAFETY: the datagram outlives the call.
                let result = unsafe {
                    libc::send(
                        writer_socket.as_raw_fd(),
                        datagram.as_ptr().cast(),
                        datagram.len(),
                        0,
                    )
                };
                if result < 0 {
                    debug!(
                        error = %std::io::Error::last_os_error(),
                        "utun write failed"
                    );
                }
            }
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

/// Register a utun socket with the tokio reactor.
///
/// `AsyncFd::new` is deprecated for its I/O-safety review; this use is
/// sound because the descriptor is exclusively owned here.
fn register_fd(socket: Socket) -> anyhow::Result<AsyncFd<Socket>> {
    #[allow(deprecated)]
    AsyncFd::new(socket).context("registering the utun socket")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The utun control socket opens on this account or names the
    /// privilege it lacks. The kernel numbers the interface on its
    /// own, and the option reads the name back.
    #[test]
    fn the_utun_control_socket_opens_and_names_itself() {
        let device = match create_utun() {
            Ok(device) => device,
            Err(error) => {
                // The runner may deny the kernel-control socket; the
                // layer reports that plainly.
                let text = format!("{error:#}");
                assert!(
                    text.contains("the utun control socket")
                        || text.contains("CTLIOCGINFO")
                        || text.contains("the utun connect"),
                    "unexpected failure: {text}"
                );
                return;
            }
        };
        assert!(
            device.name.starts_with("utun"),
            "the name is {}",
            device.name
        );
    }

    /// The synthetic MAC of the layer-3 platforms is locally
    /// administered and stable.
    #[test]
    fn the_synthetic_mac_is_locally_administered() {
        let addresses = vec![IpNet {
            addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            prefix: 24,
        }];
        let mac = packet_device::synthetic_mac("utun9", &addresses);
        assert_eq!(mac[0] & 0x03, 0x02);
        assert_eq!(mac, packet_device::synthetic_mac("utun9", &addresses));
    }
}
