//! The macOS platform layer.
//!
//! XNU's fake Ethernet driver gives macOS the layer-2 device: a
//! `feth` interface is an `IFT_ETHER` clone, and the driver-specific
//! peer command crosses two of them, so a frame one end transmits
//! enters the other as input with its Ethernet header intact
//! (`bsd/net/if_fake.c` of XNU). The daemon owns such a pair: the
//! public end carries the overlay's MAC, addresses, and routes, and
//! the service end stays address-less and carries the daemon's I/O.
//! Frames the kernel sends arrive on the service end through a BPF
//! file, and frames the daemon writes into an `AF_NDRV` socket attached
//! to the service end enter the kernel through the public end.
//!
//! The public end is a real Ethernet interface, so the kernel
//! resolves the next hop itself: ARP and NDP requests for the
//! peer-declared addresses reach the daemon over the device, the
//! engine answers them from the neighbour facts the handshakes
//! declared, and broadcast and multicast frames cross as frames. The
//! macOS layer installs no permanent neighbour entries — no macOS
//! interface offers them — and the kernel cache holds what the
//! answers leave there. See `docs/ARCHITECTURE.md`.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;

use anyhow::{anyhow, bail, Context};
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::sync::mpsc;
use tracing::{debug, trace, warn};

use mlan_core::frame::VnetHeader;
use mlan_core::{IpNet, Mac};

use super::capacity;
use super::packet_device;
use super::{FrameBatch, InterfaceIo, NeighborCommand};

/// The unit range the daemon's public feth interfaces occupy. The
/// configured name maps to one unit of the range; the service end
/// sits 5000 units above it, so the pair covers units 100 through
/// 9999 and never meets the low units a hand-built `feth0` pair of a
/// test script takes.
const UNIT_BASE: u32 = 100;
const UNIT_SPAN: u32 = 4900;
const SERVICE_OFFSET: u32 = 5000;

/// `IF_FAKE_S_CMD_SET_PEER` of `bsd/net/if_fake_var.h`: the driver
/// command that crosses two feth interfaces.
const IF_FAKE_S_CMD_SET_PEER: libc::c_ulong = 1;

/// The largest MTU a feth interface accepts: `FETH_MAX_MTU_MAX` of
/// `bsd/net/if_fake.c`, 16 KiB minus the Ethernet header.
const FETH_MAX_MTU: u32 = 16 * 1024 - 14;

/// The BPF read buffer. One read drains every frame the store holds,
/// so the size pays for the batching: 128 KiB holds dozens of
/// full-size frames per call.
const BPF_BUFFER: usize = 128 * 1024;

/// How many frames one readiness wait hands to the engine before the
/// reader re-awaits, keeping one task from monopolising the runtime.
const READ_BUDGET: usize = 64;

/// How many queued frames one writer pass takes from the channel.
const WRITE_BUDGET: usize = 256;

/// How many BPF devices the open loop tries before it gives up.
const BPF_DEVICES: u32 = 256;

/// `struct if_fake_request` of `bsd/net/if_fake_var.h`: four reserved
/// words that must be zero and a 128-byte union that carries the
/// peer's name. The kernel copies all 160 bytes in, so the buffer
/// keeps the union's full size.
#[repr(C)]
#[derive(Debug)]
struct IfFakeRequest {
    iffr_reserved: [u64; 4],
    iffr_u: [u8; 128],
}

/// `struct ifdrv` of `sys/sockio.h`: the `SIOCSDRVSPEC` carrier.
/// The field names follow the kernel's spelling.
#[repr(C)]
#[allow(clippy::struct_field_names)]
struct IfDrv {
    ifd_name: [std::os::raw::c_char; libc::IFNAMSIZ],
    ifd_cmd: libc::c_ulong,
    ifd_len: usize,
    ifd_data: *mut IfFakeRequest,
}

/// Create the feth pair and run the interface plumbing.
pub async fn open(
    name: &str,
    mac: Option<Mac>,
    mtu: u16,
    _offload: bool,
    _gso_cap: Option<u32>,
    addresses: &[IpNet],
) -> anyhow::Result<InterfaceIo> {
    // The kernel numbers feth interfaces itself; the configured name
    // names the pair instead. The daemon maps it to a unit of its own
    // range — the public end `feth<unit>`, the service end
    // `feth<unit + 5000>` — so an unchanged configuration owns the
    // same pair across restarts, and distinct names own distinct
    // pairs.
    let unit = unit_of(name);
    let public = format!("feth{unit}");
    let service = format!("feth{}", unit + SERVICE_OFFSET);

    // The feth driver caps the interface MTU at 16 KiB minus the
    // header; a configuration that asks for more runs clamped, and
    // the frames beyond the cap would not cross the overlay anyway
    // without the Linux offload path.
    let mtu = if u32::from(mtu) > FETH_MAX_MTU {
        warn!(
            requested = mtu,
            cap = FETH_MAX_MTU,
            "clamping the overlay MTU to the feth cap"
        );
        u16::try_from(FETH_MAX_MTU).expect("the feth cap fits a u16")
    } else {
        mtu
    };

    let chosen_mac = mac.unwrap_or_else(|| packet_device::synthetic_mac(name, addresses));
    let setup_public = public.clone();
    let setup_service = service.clone();
    let setup_addresses = addresses.to_vec();
    tokio::task::spawn_blocking(move || {
        create_pair(
            &setup_public,
            &setup_service,
            chosen_mac,
            mtu,
            &setup_addresses,
        )
    })
    .await
    .context("the feth pair creation task failed")??;

    let bpf = open_bpf(&service)?;
    let ndrv = open_ndrv(&service)?;
    let io = spawn_tasks(bpf, ndrv, public.clone(), &service, chosen_mac)?;

    debug!(
        name = %io.name,
        mac = mlan_core::frame::format_mac(&io.mac),
        mtu,
        "overlay interface up"
    );
    Ok(io)
}

/// The feth unit a configured name maps to: the name hashes into the
/// daemon's range, the same name lands on the same unit, and two
/// names land apart with overwhelming probability.
fn unit_of(name: &str) -> u32 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in name.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    UNIT_BASE + u32::try_from(hash % u64::from(UNIT_SPAN)).expect("the unit fits a u32")
}

/// Create the pair, configure the public end, and bring both ends up.
fn create_pair(
    public: &str,
    service: &str,
    mac: Mac,
    mtu: u16,
    addresses: &[IpNet],
) -> anyhow::Result<()> {
    let control = control_socket()?;
    // The pair captures the driver's MTU ceiling at creation, so the
    // sysctl that carries the ceiling rises first.
    raise_max_mtu(u32::from(mtu))?;
    // A unit the daemon used before a crash stays behind as a stale
    // pair; the daemon owns this range, so it clears both ends before
    // it creates them again.
    destroy_interface(&control, service);
    destroy_interface(&control, public);
    create_interface(&control, service)?;
    create_interface(&control, public)?;
    set_lladdr(&control, public, mac)?;
    set_peer(&control, service, public)?;
    set_mtu(&control, public, mtu)?;
    set_mtu(&control, service, mtu)?;
    for net in addresses {
        assign_address(&control, public, net)?;
    }
    set_up(&control, public)?;
    set_up(&control, service)?;
    Ok(())
}

/// The `AF_INET` datagram socket that carries the interface ioctls.
fn control_socket() -> anyhow::Result<socket2::Socket> {
    socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .context("the interface control socket")
}

/// Raise the feth driver's global MTU ceiling when the overlay MTU
/// needs more than it holds, over the `net.link.fake.max_mtu`
/// sysctl. The ceiling caps at `FETH_MAX_MTU` in the kernel, and the
/// call needs the privileges the feth creation needs anyway.
fn raise_max_mtu(mtu: u32) -> anyhow::Result<()> {
    let name = b"net.link.fake.max_mtu\0";
    let mut current: libc::c_uint = 0;
    let mut length = std::mem::size_of::<libc::c_uint>();
    // SAFETY: the name is NUL-terminated, and the value buffer
    // outlives the call.
    let result = unsafe {
        libc::sysctlbyname(
            name.as_ptr().cast(),
            std::ptr::from_mut(&mut current).cast(),
            std::ptr::from_mut(&mut length),
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return Err(anyhow!(
            "reading net.link.fake.max_mtu failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let needed = mtu.min(FETH_MAX_MTU);
    if u64::from(current) >= u64::from(needed) {
        return Ok(());
    }
    let mut new: libc::c_uint = needed;
    // SAFETY: the name is NUL-terminated, and the new value buffer
    // outlives the call.
    let result = unsafe {
        libc::sysctlbyname(
            name.as_ptr().cast(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::from_mut(&mut new).cast(),
            std::mem::size_of::<libc::c_uint>(),
        )
    };
    if result != 0 {
        return Err(anyhow!(
            "raising net.link.fake.max_mtu failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Create one feth interface by name, over `SIOCIFCREATE`.
fn create_interface(control: &socket2::Socket, name: &str) -> anyhow::Result<()> {
    let mut request: libc::ifreq = ifreq_of(name);
    // SAFETY: the request outlives the call.
    let result = unsafe { libc::ioctl(control.as_raw_fd(), libc::SIOCIFCREATE, &mut request) };
    if result < 0 {
        return Err(anyhow!(
            "creating {name} failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Destroy one feth interface by name, over `SIOCIFDESTROY`. A stale
/// end is the normal leftover of a crashed daemon; anything else
/// logs and moves on, because the creation that follows reports the
/// state that matters.
fn destroy_interface(control: &socket2::Socket, name: &str) {
    let mut request: libc::ifreq = ifreq_of(name);
    // SAFETY: the request outlives the call.
    let result = unsafe { libc::ioctl(control.as_raw_fd(), libc::SIOCIFDESTROY, &mut request) };
    if result < 0 {
        debug!(
            error = %std::io::Error::last_os_error(),
            "destroying {name} left nothing; it was already gone"
        );
    }
}

/// Set the public end's MAC over `SIOCSIFLLADDR`.
fn set_lladdr(control: &socket2::Socket, name: &str, mac: Mac) -> anyhow::Result<()> {
    let mut request: libc::ifreq = ifreq_of(name);
    let mut address: libc::sockaddr = unsafe { std::mem::zeroed() };
    // The kernel reads the link-layer address from `sa_data` and its
    // length from `sa_len`; the family fills the shape. A MAC octet
    // above 127 wraps negative in the signed `sa_data` field, which
    // is the field's own encoding.
    address.sa_len = 6;
    address.sa_family = u8::try_from(libc::AF_LINK).expect("AF_LINK fits a u8");
    #[allow(clippy::cast_possible_wrap)]
    {
        for (slot, byte) in address.sa_data.iter_mut().zip(mac.iter()) {
            *slot = *byte as std::os::raw::c_char;
        }
    }
    request.ifr_ifru.ifru_addr = address;
    // SAFETY: the request outlives the call.
    let result = unsafe { libc::ioctl(control.as_raw_fd(), libc::SIOCSIFLLADDR, &mut request) };
    if result < 0 {
        return Err(anyhow!(
            "SIOCSIFLLADDR failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Cross the service end with the public end, over the
/// `SIOCSDRVSPEC` driver-specific ioctl: the command takes the peer's
/// name in a `struct if_fake_request`, and the driver peers both ends
/// symmetrically.
fn set_peer(control: &socket2::Socket, service: &str, public: &str) -> anyhow::Result<()> {
    let mut request = IfFakeRequest {
        iffr_reserved: [0; 4],
        iffr_u: [0; 128],
    };
    for (slot, byte) in request.iffr_u.iter_mut().zip(public.as_bytes()) {
        *slot = *byte;
    }
    let mut driver = IfDrv {
        ifd_name: [0; libc::IFNAMSIZ],
        ifd_cmd: IF_FAKE_S_CMD_SET_PEER,
        ifd_len: std::mem::size_of::<IfFakeRequest>(),
        ifd_data: std::ptr::from_mut(&mut request),
    };
    // The name byte cast below is sound: the interface names of this
    // layer are `feth` plus digits.
    #[allow(clippy::cast_possible_wrap)]
    for (slot, byte) in driver.ifd_name.iter_mut().zip(service.as_bytes()) {
        *slot = *byte as std::os::raw::c_char;
    }
    // SAFETY: the driver request outlives the call.
    let result = unsafe { libc::ioctl(control.as_raw_fd(), libc::SIOCSDRVSPEC, &mut driver) };
    if result < 0 {
        return Err(anyhow!(
            "peering {service} with {public} failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Set the interface MTU over the `SIOCSIFMTU` ioctl.
fn set_mtu(control: &socket2::Socket, name: &str, mtu: u16) -> anyhow::Result<()> {
    if mtu == 0 {
        return Ok(());
    }
    let mut request: libc::ifreq = ifreq_of(name);
    request.ifr_ifru.ifru_mtu = libc::c_int::from(i32::from(mtu));
    // SAFETY: the request outlives the call.
    let result = unsafe { libc::ioctl(control.as_raw_fd(), libc::SIOCSIFMTU, &mut request) };
    if result < 0 {
        return Err(anyhow!(
            "SIOCSIFMTU failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Bring the interface up over the `SIOCSIFFLAGS` ioctl.
fn set_up(control: &socket2::Socket, name: &str) -> anyhow::Result<()> {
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
fn assign_address(control: &socket2::Socket, name: &str, net: &IpNet) -> anyhow::Result<()> {
    match net.addr {
        IpAddr::V4(address) => {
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
        IpAddr::V6(address) => {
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

/// Open a free BPF device and attach it to the service end.
///
/// A BPF file is exclusive while open, so the loop takes the first
/// free device. The store buffer covers a batch of frames, immediate
/// mode wakes the reader per arrival, the interface filter names the
/// service end, and promiscuous mode captures the frames the public
/// end sends toward the peers: they are addressed to the peers'
/// MACs, which the address-less service end would otherwise drop.
/// `BIOCSSEESENT` with zero keeps the frames the daemon itself
/// injects from echoing back through the capture.
fn open_bpf(service: &str) -> anyhow::Result<File> {
    for index in 0..BPF_DEVICES {
        let path = format!("/dev/bpf{index}");
        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => file,
            Err(error)
                if error.raw_os_error() == Some(libc::EBUSY)
                    || error.raw_os_error() == Some(libc::ENOENT) =>
            {
                // The device another capture holds, or one the system
                // did not create: try the next.
                continue;
            }
            Err(error) => {
                return Err(anyhow!("opening {path} failed: {error}"));
            }
        };
        configure_bpf(&file, service)?;
        return Ok(file);
    }
    bail!("no free BPF device was found for {service}")
}

/// Configure one BPF file for the service end.
fn configure_bpf(file: &File, service: &str) -> anyhow::Result<()> {
    let fd = file.as_raw_fd();
    // SAFETY: every value buffer outlives its call.
    unsafe {
        let store = u32::try_from(BPF_BUFFER).expect("the BPF buffer size fits a u32");
        if libc::ioctl(
            fd,
            libc::BIOCSBLEN,
            std::ptr::from_ref(&store).cast::<libc::c_void>(),
        ) < 0
        {
            return Err(anyhow!(
                "BIOCSBLEN failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let immediate: libc::c_uint = 1;
        if libc::ioctl(
            fd,
            libc::BIOCIMMEDIATE,
            std::ptr::from_ref(&immediate).cast::<libc::c_void>(),
        ) < 0
        {
            return Err(anyhow!(
                "BIOCIMMEDIATE failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let seen_sent: libc::c_uint = 0;
        if libc::ioctl(
            fd,
            libc::BIOCSSEESENT,
            std::ptr::from_ref(&seen_sent).cast::<libc::c_void>(),
        ) < 0
        {
            return Err(anyhow!(
                "BIOCSSEESENT failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut request: libc::ifreq = ifreq_of(service);
        if libc::ioctl(fd, libc::BIOCSETIF, &mut request) < 0 {
            return Err(anyhow!(
                "attaching the BPF capture to {service} failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let promiscuous: libc::c_uint = 1;
        if libc::ioctl(
            fd,
            libc::c_ulong::from(libc::BIOCPROMISC),
            std::ptr::from_ref(&promiscuous).cast::<libc::c_void>(),
        ) < 0
        {
            return Err(anyhow!(
                "BIOCPROMISC failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// The `AF_NDRV` socket that injects frames into the service end.
///
/// The NDRV socket takes the raw frame per write — no size cap the
/// BPF write path carries — and binds to the service end both ways,
/// so a write transmits on the service end and crosses to the public
/// end as input.
fn open_ndrv(service: &str) -> anyhow::Result<OwnedFd> {
    // SAFETY: the socket descriptor is owned from creation.
    let fd = unsafe { libc::socket(libc::AF_NDRV, libc::SOCK_RAW, 0) };
    if fd < 0 {
        return Err(anyhow!(
            "the AF_NDRV socket failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let address = sockaddr_ndrv_of(service);
    // SAFETY: the address outlives each call.
    let bind = unsafe {
        libc::bind(
            fd,
            std::ptr::from_ref(&address).cast(),
            libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_ndrv>())
                .expect("the sockaddr_ndrv size fits a socklen_t"),
        )
    };
    if bind < 0 {
        let error = std::io::Error::last_os_error();
        // SAFETY: the descriptor the failed setup leaves is closed.
        unsafe { libc::close(fd) };
        return Err(anyhow!(
            "binding the AF_NDRV socket to {service} failed: {error}"
        ));
    }
    // SAFETY: the address outlives the call.
    let connect = unsafe {
        libc::connect(
            fd,
            std::ptr::from_ref(&address).cast(),
            libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_ndrv>())
                .expect("the sockaddr_ndrv size fits a socklen_t"),
        )
    };
    if connect < 0 {
        let error = std::io::Error::last_os_error();
        // SAFETY: the descriptor the failed setup leaves is closed.
        unsafe { libc::close(fd) };
        return Err(anyhow!(
            "connecting the AF_NDRV socket to {service} failed: {error}"
        ));
    }
    // SAFETY: the descriptor moves into the owner that closes it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The `sockaddr_ndrv` that names the service end.
fn sockaddr_ndrv_of(name: &str) -> libc::sockaddr_ndrv {
    let mut address: libc::sockaddr_ndrv = unsafe { std::mem::zeroed() };
    address.snd_len = u8::try_from(std::mem::size_of::<libc::sockaddr_ndrv>())
        .expect("the sockaddr_ndrv size fits a u8");
    address.snd_family = u8::try_from(libc::AF_NDRV).expect("AF_NDRV fits a u8");
    for (slot, byte) in address.snd_name.iter_mut().zip(name.as_bytes()) {
        *slot = *byte;
    }
    address
}

/// Wire the BPF and NDRV files into the daemon's channel plumbing.
fn spawn_tasks(
    bpf: File,
    ndrv: OwnedFd,
    public: String,
    service: &str,
    mac: Mac,
) -> anyhow::Result<InterfaceIo> {
    let (frames_tx, frames) = mpsc::channel::<FrameBatch>(capacity::FRAMES);
    let (writer, mut writer_rx) = mpsc::channel::<FrameBatch>(capacity::WRITER);
    let (neighbors, mut neighbors_rx) = mpsc::channel::<NeighborCommand>(capacity::NEIGHBORS);
    // The pair's MAC is one the daemon itself set, so no sender ever
    // reports a change.
    let (_mac_tx, mac_changes) = mpsc::channel::<Mac>(capacity::MAC_CHANGES);

    let async_reader = register_fd(bpf)?;
    tokio::spawn(async move {
        let reader = async_reader;
        let mut buffer = vec![0u8; BPF_BUFFER];
        loop {
            let mut guard = match reader.readable().await {
                Ok(guard) => guard,
                Err(error) => {
                    debug!(%error, "the BPF read readiness closed");
                    return;
                }
            };
            // One readiness wait covers every frame the store holds:
            // each read carries a batch of frames, and the budget
            // counts frames so one task cannot monopolise the runtime
            // between awaits. The drained frames cross as one batch,
            // with every frame moved out of the parse without a copy.
            let mut drained = 0;
            let mut batch = FrameBatch::new();
            let mut closed = false;
            loop {
                let read = guard
                    .try_io(|inner| inner.get_ref().read(&mut buffer))
                    .map(|result| match result {
                        Ok(count) => Ok(count),
                        Err(error) => Err(error),
                    });
                match read {
                    Ok(Ok(count)) if count > 0 => {
                        let frames = parse_bpf_frames(&buffer[..count]);
                        drained += frames.len();
                        batch.extend(frames.into_iter().map(|frame| (frame, VnetHeader::ZERO)));
                        if drained >= READ_BUDGET {
                            break;
                        }
                    }
                    Ok(Ok(_)) => {
                        closed = true;
                        break;
                    }
                    Ok(Err(error)) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Ok(Err(error)) => {
                        debug!(%error, "the BPF read failed");
                        closed = true;
                        break;
                    }
                    Err(_would_block) => break,
                }
            }
            if !batch.is_empty() && frames_tx.send(batch).await.is_err() {
                return;
            }
            if closed {
                return;
            }
        }
    });

    let async_writer = register_fd(ndrv)?;
    let destroy_public = public.clone();
    let destroy_service = service.to_string();
    tokio::spawn(async move {
        let writer = async_writer;
        // Drain the channel: every frame already queued crosses in one
        // pass, and the writer re-awaits writability only when the
        // device actually refuses. The queue lives across passes, so a
        // burst costs no allocation.
        let mut queue: Vec<Vec<u8>> = Vec::with_capacity(WRITE_BUDGET);
        while let Some(batch) = writer_rx.recv().await {
            queue.extend(batch.into_iter().map(|(frame, _)| frame));
            while queue.len() < WRITE_BUDGET {
                match writer_rx.try_recv() {
                    Ok(batch) => queue.extend(batch.into_iter().map(|(frame, _)| frame)),
                    Err(_) => break,
                }
            }
            for frame in queue.drain(..) {
                'frame: loop {
                    // SAFETY: the frame outlives the call.
                    let written = writer.try_io(Interest::WRITABLE, |inner| unsafe {
                        let count =
                            libc::write(inner.as_raw_fd(), frame.as_ptr().cast(), frame.len());
                        if count < 0 {
                            Err(std::io::Error::last_os_error())
                        } else {
                            Ok(usize::try_from(count).expect("the write count fits a usize"))
                        }
                    });
                    match written {
                        Ok(count) if count == frame.len() => break 'frame,
                        Ok(_) => {
                            debug!("drop: a partial NDRV write");
                            break 'frame;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            if let Err(error) = writer.writable().await {
                                debug!(%error, "the NDRV write readiness closed");
                                return;
                            }
                        }
                        Err(error) => {
                            debug!(%error, "the NDRV write failed");
                            return;
                        }
                    }
                }
            }
        }
        // The writer channel closed, so the network is shutting down:
        // take the pair with it, so the units are free for the next
        // start.
        if let Ok(control) = control_socket() {
            destroy_interface(&control, &destroy_service);
            destroy_interface(&control, &destroy_public);
        }
    });

    tokio::spawn(async move {
        // The kernel resolves the next hop itself over the public end:
        // it asks, the engine's ARP and NDP answers reply, and the
        // kernel cache keeps what the answers left. No macOS interface
        // offers a permanent entry the daemon could install, so the
        // commands close the channel without touching the kernel.
        while let Some(command) = neighbors_rx.recv().await {
            trace!(
                ?command,
                "the kernel cache needs no entry; the answers hold it"
            );
        }
    });

    Ok(InterfaceIo {
        name: public,
        mac,
        frames,
        frame_pool: None,
        writer,
        neighbors,
        mac_changes,
    })
}

/// The frames one BPF read carried: each sits behind a
/// `struct bpf_hdr`, the next frame starts at the next four-byte
/// boundary, and a frame the store truncated — its capture length
/// fell short of its data length — is skipped while the walk goes on.
fn parse_bpf_frames(buffer: &[u8]) -> Vec<Vec<u8>> {
    let align = |value: usize| (value + 3) & !3;
    let mut frames = Vec::new();
    let mut offset = 0;
    while let Some(rest) = buffer.get(offset..) {
        // The record header: the timestamp, the capture length, the
        // data length, and the header's own size, in that order of
        // `struct bpf_hdr` of `net/bpf.h`.
        let Some(caplen) = rest
            .get(8..12)
            .map(|field| u32::from_ne_bytes(field.try_into().expect("four bytes")))
        else {
            break;
        };
        let Some(datalen) = rest
            .get(12..16)
            .map(|field| u32::from_ne_bytes(field.try_into().expect("four bytes")))
        else {
            break;
        };
        let Some(hdrlen) = rest
            .get(16..18)
            .map(|field| u16::from_ne_bytes(field.try_into().expect("two bytes")))
        else {
            break;
        };
        let (caplen, datalen, hdrlen) = (
            usize::try_from(caplen).expect("the capture length fits a usize"),
            usize::try_from(datalen).expect("the data length fits a usize"),
            usize::from(hdrlen),
        );
        // A header that names less than the fixed fields cannot hold
        // a record; the walk refuses it rather than spin in place.
        if hdrlen < 18 {
            trace!(hdrlen, "drop: a BPF header shorter than its own fields");
            break;
        }
        let start = offset + hdrlen;
        if start + caplen > buffer.len() {
            // The record ends past the read: the rest is not a frame.
            break;
        }
        if caplen == datalen && caplen > 0 {
            frames.push(buffer[start..start + caplen].to_vec());
        } else {
            trace!(caplen, datalen, "drop: a frame the BPF store truncated");
        }
        offset = align(offset + hdrlen + caplen);
    }
    frames
}

/// Register a file descriptor with the tokio reactor.
///
/// `AsyncFd::new` is deprecated for its I/O-safety review; this use is
/// sound because the descriptor is exclusively owned here.
fn register_fd<F: AsRawFd>(fd: F) -> anyhow::Result<AsyncFd<F>> {
    #[allow(deprecated)]
    AsyncFd::new(fd).context("registering a descriptor with the reactor")
}

/// Build an `ifreq` that names one interface.
fn ifreq_of(name: &str) -> libc::ifreq {
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    copy_name(&mut request.ifr_name, name);
    request
}

/// Copy an interface name into a fixed `ifra_name` field.
// The name byte cast below is sound: the interface names of this
// layer are `feth` plus digits.
#[allow(clippy::cast_possible_wrap)]
fn copy_name(field: &mut [std::os::raw::c_char; libc::IFNAMSIZ], name: &str) {
    for (slot, byte) in field.iter_mut().zip(name.as_bytes()) {
        *slot = *byte as std::os::raw::c_char;
    }
}

/// The `sockaddr` of one IPv4 address.
fn sockaddr_of_v4(address: Ipv4Addr) -> libc::sockaddr {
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
    sockaddr_of_v4(Ipv4Addr::from(value.to_ne_bytes()))
}

/// The `sockaddr_in6` of one IPv6 address.
fn sockaddr_of_v6(address: Ipv6Addr) -> libc::sockaddr_in6 {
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
    let mut inner = sockaddr_of_v6(Ipv6Addr::from(mask));
    inner.sin6_addr = libc::in6_addr { s6_addr: mask };
    inner
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The request the peer command carries matches the kernel's
    /// layout: 160 bytes for the request, 40 for the `ifdrv` that
    /// names it.
    #[test]
    fn the_ioctl_layouts_match_the_kernel() {
        assert_eq!(std::mem::size_of::<IfFakeRequest>(), 160);
        assert_eq!(std::mem::size_of::<IfDrv>(), 40);
    }

    /// The configured name lands on one unit of the daemon's range,
    /// the same name on the same unit, and the service end sits 5000
    /// units above it.
    #[test]
    fn the_name_maps_to_a_stable_pair() {
        for name in ["mlan0", "net1", "backbone"] {
            let unit = unit_of(name);
            assert!((UNIT_BASE..UNIT_BASE + UNIT_SPAN).contains(&unit));
            assert_eq!(unit_of(name), unit);
            assert!(unit + SERVICE_OFFSET < 10_000);
        }
        assert_ne!(unit_of("mlan0"), unit_of("mlan1"));
        assert_ne!(unit_of("mlan0"), unit_of("mlan00"));
    }

    /// The capture record the kernel writes: the timestamp, the
    /// capture length, the data length, the header's own length, the
    /// two bytes that round the header to the boundary, the frame, and
    /// padding to the next four-byte boundary; one read walks the
    /// whole store.
    fn bpf_read(frames: &[&[u8]]) -> Vec<u8> {
        let mut buffer = Vec::new();
        for frame in frames {
            buffer.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
            buffer.extend_from_slice(&u32::try_from(frame.len()).unwrap().to_ne_bytes());
            buffer.extend_from_slice(&u32::try_from(frame.len()).unwrap().to_ne_bytes());
            buffer.extend_from_slice(&20u16.to_ne_bytes());
            buffer.extend_from_slice(&[0, 0]);
            buffer.extend_from_slice(frame);
            while buffer.len() % 4 != 0 {
                buffer.push(0);
            }
        }
        buffer
    }

    #[test]
    fn one_read_yields_every_frame() {
        let one: Vec<u8> = vec![0x02, 0, 0, 0, 0, 1, 0x08, 0, 0x45, 0, 0];
        let two: Vec<u8> = vec![0xff; 70];
        let buffer = bpf_read(&[&one, &two]);
        assert_eq!(parse_bpf_frames(&buffer), vec![one.clone(), two]);
    }

    #[test]
    fn a_truncated_tail_ends_the_walk() {
        let frame: Vec<u8> = vec![0x02, 0, 0, 0, 0, 2, 0x86, 0xdd];
        let mut buffer = bpf_read(&[&frame]);
        // A header that promises more than the read carried.
        buffer.extend_from_slice(&[0u8; 16]);
        assert_eq!(parse_bpf_frames(&buffer), vec![frame]);
    }

    #[test]
    fn a_truncated_frame_is_skipped_not_parsed() {
        // The capture length falls short of the data length: the
        // frame is corrupt, the walk skips it, and an intact record
        // still parses.
        let whole: Vec<u8> = vec![0x33; 30];
        let mut buffer = bpf_read(&[&whole]);
        let short = bpf_read(&[&whole]);
        // Rewrite the first record's capture length to 10.
        buffer[8..12].copy_from_slice(&10u32.to_ne_bytes());
        assert_eq!(parse_bpf_frames(&buffer).len(), 0);
        assert_eq!(parse_bpf_frames(&short).len(), 1);
    }

    #[test]
    fn an_empty_read_yields_no_frames() {
        assert_eq!(parse_bpf_frames(&[]).len(), 0);
        assert_eq!(parse_bpf_frames(&[0u8; 10]).len(), 0);
    }

    /// The NDRV address names the service end: the length covers the
    /// struct, the family is `AF_NDRV`, and the name fills the field.
    #[test]
    fn the_ndrv_address_names_the_service_end() {
        let address = sockaddr_ndrv_of("feth5100");
        assert_eq!(
            u16::from(address.snd_len),
            u16::try_from(std::mem::size_of::<libc::sockaddr_ndrv>()).unwrap()
        );
        assert_eq!(
            u16::from(address.snd_family),
            u16::try_from(libc::AF_NDRV).unwrap()
        );
        let name: Vec<u8> = address
            .snd_name
            .iter()
            .take_while(|byte| **byte != 0)
            .copied()
            .collect();
        assert_eq!(name, b"feth5100".to_vec());
    }
}
