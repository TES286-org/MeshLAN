//! The underlay socket set: one UDP socket per address family.
//!
//! A network binds one socket per address family named in
//! `underlay.bind`, all on the network's single port. The IPv6 socket
//! is IPv6-only, so it can share the port with the IPv4 socket on
//! every supported platform. A datagram leaves on the socket of its
//! destination's family. See `docs/ARCHITECTURE.md`.
//!
//! On Linux the sockets send and receive in batches: one `sendmmsg`
//! carries a whole group of datagrams and one `recvmmsg` fills a
//! receive batch, so a burst of traffic costs a constant number of
//! syscalls instead of one per datagram. The other platforms send and
//! receive one datagram per call behind the same interface.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use socket2::{Domain, Protocol, Socket, Type};

/// How many datagrams one send or receive batch carries at most.
/// Linux caps one scatter-gather list at `UIO_MAXIOV`, and the
/// engine buffers far fewer actions per event than that.
pub const DATAGRAM_BATCH: usize = 32;

/// The sockets of one network, by address family.
#[derive(Debug, Clone)]
pub struct SocketSet {
    /// The IPv4 socket, when the network binds an IPv4 address.
    v4: Option<Arc<FamilySocket>>,
    /// The IPv6 socket, when the network binds an IPv6 address.
    v6: Option<Arc<FamilySocket>>,
}

impl SocketSet {
    /// Bind one socket per address of `binds`, all on `port`.
    ///
    /// The call fails when an address is already in use; a network
    /// that cannot reach its peers over the bound families should not
    /// start.
    pub fn bind(binds: &[IpAddr], port: u16) -> anyhow::Result<SocketSet> {
        let mut v4 = None;
        let mut v6 = None;
        for addr in binds {
            let socket = FamilySocket::bind(SocketAddr::new(*addr, port), addr.is_ipv6())?;
            match addr {
                IpAddr::V4(_) => v4 = Some(Arc::new(socket)),
                IpAddr::V6(_) => v6 = Some(Arc::new(socket)),
            }
        }
        Ok(SocketSet { v4, v6 })
    }

    /// The sockets of both families, to spawn receive tasks on.
    pub fn sockets(&self) -> impl Iterator<Item = &Arc<FamilySocket>> {
        self.v4.iter().chain(self.v6.iter())
    }

    /// Send a batch of datagrams, grouped by family.
    ///
    /// Each group leaves in as few calls as the platform provides;
    /// the order within a family is preserved. A batch naming a
    /// family no socket serves is one error for the whole call, which
    /// the configuration validation makes unreachable for peer
    /// endpoints.
    pub async fn send_batch(&self, packets: &[(SocketAddr, Vec<u8>)]) -> io::Result<()> {
        let mut v4: Vec<(SocketAddr, &Vec<u8>)> = Vec::new();
        let mut v6: Vec<(SocketAddr, &Vec<u8>)> = Vec::new();
        for (to, bytes) in packets {
            match to.ip() {
                IpAddr::V4(_) => v4.push((*to, bytes)),
                IpAddr::V6(_) => v6.push((*to, bytes)),
            }
        }
        for (family, group) in [(self.v4.as_ref(), &v4), (self.v6.as_ref(), &v6)] {
            if group.is_empty() {
                continue;
            }
            let socket = family.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "no socket of the destination's family is bound",
                )
            })?;
            socket.send_many(group).await?;
        }
        Ok(())
    }
}

/// The reusable receive state of one socket: the buffers a batched
/// receive fills. Build one per receive task and pass it to every
/// [`FamilySocket::receive_burst`] call.
pub struct ReceiveBatch {
    /// The Linux batch: buffers, headers, and address slots.
    #[cfg(target_os = "linux")]
    linux: LinuxBatch,
    /// The single buffer the one-datagram platforms use.
    #[cfg(not(target_os = "linux"))]
    buffer: Vec<u8>,
}

impl ReceiveBatch {
    /// Build the receive state of one socket.
    pub fn new() -> ReceiveBatch {
        #[cfg(target_os = "linux")]
        {
            ReceiveBatch {
                linux: LinuxBatch::new(),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            ReceiveBatch {
                buffer: vec![0u8; 64 * 1024],
            }
        }
    }
}

impl std::fmt::Debug for ReceiveBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiveBatch").finish_non_exhaustive()
    }
}

impl Default for ReceiveBatch {
    fn default() -> Self {
        Self::new()
    }
}

/// One bound UDP socket of one family.
pub struct FamilySocket {
    io: SocketIo,
}

impl std::fmt::Debug for FamilySocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FamilySocket").finish_non_exhaustive()
    }
}

/// The platform wrapper of one bound socket. Linux drives the raw
/// descriptor through the tokio reactor to reach the batched calls;
/// the other platforms use the tokio UDP wrapper.
enum SocketIo {
    #[cfg(target_os = "linux")]
    Linux(tokio::io::unix::AsyncFd<Socket>),
    #[cfg(not(target_os = "linux"))]
    Other(tokio::net::UdpSocket),
}

impl FamilySocket {
    /// Bind one UDP socket, IPv6-only when the family asks for it.
    fn bind(address: SocketAddr, only_v6: bool) -> anyhow::Result<FamilySocket> {
        let domain = match address.ip() {
            IpAddr::V4(_) => Domain::IPV4,
            IpAddr::V6(_) => Domain::IPV6,
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_nonblocking(true)?;
        if only_v6 {
            // Sharing the port with the IPv4 socket of the same network
            // requires this socket to refuse IPv4-mapped traffic.
            socket.set_only_v6(true)?;
        }
        socket.bind(&address.into())?;
        let io = {
            #[cfg(target_os = "linux")]
            {
                // `AsyncFd::new` is deprecated for its I/O-safety review;
                // this use is sound because the descriptor is exclusively
                // owned here.
                #[allow(deprecated)]
                SocketIo::Linux(
                    tokio::io::unix::AsyncFd::new(socket)
                        .map_err(|error| anyhow::anyhow!("registering the socket: {error}"))?,
                )
            }
            #[cfg(not(target_os = "linux"))]
            {
                let std_socket: std::net::UdpSocket = socket.into();
                SocketIo::Other(
                    tokio::net::UdpSocket::from_std(std_socket)
                        .map_err(|error| anyhow::anyhow!("registering the socket: {error}"))?,
                )
            }
        };
        Ok(FamilySocket { io })
    }

    /// Send a group of datagrams of one family in as few calls as the
    /// platform provides.
    async fn send_many(&self, packets: &[(SocketAddr, &Vec<u8>)]) -> io::Result<()> {
        if packets.is_empty() {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        match &self.io {
            SocketIo::Linux(fd) => {
                let mut sent = 0;
                while sent < packets.len() {
                    let take = (packets.len() - sent).min(DATAGRAM_BATCH);
                    let slice = &packets[sent..sent + take];
                    let mut guard = fd.writable().await?;
                    let advanced = loop {
                        match guard.try_io(|inner| {
                            // SAFETY: the batch lives for the duration of the
                            // call and the kernel reads its lists in place.
                            unsafe { sendmmsg_batch(inner.get_ref().as_raw_fd(), slice) }
                        }) {
                            Ok(result) => match result {
                                Ok(count) => break count,
                                Err(error) => return Err(error),
                            },
                            Err(_would_block) => {
                                guard = fd.writable().await?;
                            }
                        }
                    };
                    if advanced == 0 {
                        return Err(io::Error::other("sendmmsg made no progress"));
                    }
                    sent += advanced;
                }
                Ok(())
            }
        }
        #[cfg(not(target_os = "linux"))]
        match &self.io {
            SocketIo::Other(socket) => {
                for (to, bytes) in packets {
                    socket.send_to(bytes, *to).await?;
                }
                Ok(())
            }
        }
    }

    /// The local address the socket is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match &self.io {
            #[cfg(target_os = "linux")]
            SocketIo::Linux(fd) => fd.get_ref().local_addr().and_then(|addr| {
                addr.as_socket()
                    .ok_or_else(|| io::Error::other("unknown local address family"))
            }),
            #[cfg(not(target_os = "linux"))]
            SocketIo::Other(socket) => socket.local_addr(),
        }
    }

    /// Receive the next burst of datagrams: one batched call on
    /// Linux, one datagram elsewhere. Each item is the sender address
    /// and the datagram bytes.
    pub async fn receive_burst(
        &self,
        batch: &mut ReceiveBatch,
    ) -> io::Result<Vec<(SocketAddr, Vec<u8>)>> {
        #[cfg(target_os = "linux")]
        match &self.io {
            SocketIo::Linux(fd) => {
                let mut guard = fd.readable().await?;
                loop {
                    match guard.try_io(|inner| {
                        // SAFETY: the batch lives for the duration of the
                        // call and the kernel fills its slots in place.
                        unsafe { recvmmsg_batch(inner.get_ref().as_raw_fd(), &mut batch.linux) }
                    }) {
                        Ok(result) => {
                            let filled = result?;
                            return Ok(batch.linux.received(filled));
                        }
                        Err(_would_block) => {
                            guard = fd.readable().await?;
                        }
                    }
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        match &self.io {
            SocketIo::Other(socket) => {
                let (count, from) = socket.recv_from(&mut batch.buffer).await?;
                let bytes = batch.buffer[..count].to_vec();
                Ok(vec![(from, bytes)])
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_io {
    use super::{IpAddr, SocketAddr, DATAGRAM_BATCH};
    use std::io;
    /// Read one socket address out of the address slot `recvmmsg` filled.
    /// Returns `None` for a family the underlay never carries.
    fn sockaddr_as_socket_addr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
        // The casts below read the storage as the sockaddr its family
        // names; `sockaddr_storage` is aligned for every sockaddr layout.
        #[allow(clippy::cast_possible_truncation)]
        let v4_family = libc::AF_INET as libc::sa_family_t;
        #[allow(clippy::cast_possible_truncation)]
        let v6_family = libc::AF_INET6 as libc::sa_family_t;
        if storage.ss_family == v4_family {
            // SAFETY: the family names an IPv4 sockaddr the kernel wrote.
            let sin: &libc::sockaddr_in =
                unsafe { &*std::ptr::from_ref(storage).cast::<libc::sockaddr_in>() };
            let octets = sin.sin_addr.s_addr.to_ne_bytes();
            return Some(SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::new(
                    octets[0], octets[1], octets[2], octets[3],
                )),
                u16::from_be(sin.sin_port),
            ));
        }
        if storage.ss_family == v6_family {
            // SAFETY: the family names an IPv6 sockaddr the kernel wrote.
            let sin6: &libc::sockaddr_in6 =
                unsafe { &*std::ptr::from_ref(storage).cast::<libc::sockaddr_in6>() };
            let octets = sin6.sin6_addr.s6_addr;
            return Some(SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::from(octets)),
                u16::from_be(sin6.sin6_port),
            ));
        }
        None
    }

    /// Write one socket address into the address slot `sendmmsg` reads.
    /// Returns the storage and the address length the family uses.
    fn socket_addr_as_sockaddr(to: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let len = match to {
            SocketAddr::V4(v4) => {
                // SAFETY: the storage is one the sockaddr_in below fits in.
                let sin = libc::sockaddr_in {
                    sin_family: u16::try_from(libc::AF_INET).expect("AF_INET fits a family"),
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        std::ptr::from_ref(&sin).cast::<u8>(),
                        std::ptr::from_mut(&mut storage).cast::<u8>(),
                        std::mem::size_of::<libc::sockaddr_in>(),
                    );
                }
                u32::try_from(std::mem::size_of::<libc::sockaddr_in>())
                    .expect("the sockaddr_in size fits a socklen_t")
            }
            SocketAddr::V6(v6) => {
                // SAFETY: the storage is one the sockaddr_in6 below fits in.
                let sin6 = libc::sockaddr_in6 {
                    sin6_family: u16::try_from(libc::AF_INET6).expect("AF_INET6 fits a family"),
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: v6.scope_id(),
                };
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        std::ptr::from_ref(&sin6).cast::<u8>(),
                        std::ptr::from_mut(&mut storage).cast::<u8>(),
                        std::mem::size_of::<libc::sockaddr_in6>(),
                    );
                }
                u32::try_from(std::mem::size_of::<libc::sockaddr_in6>())
                    .expect("the sockaddr_in6 size fits a socklen_t")
            }
        };
        (storage, len)
    }

    /// The Linux receive batch: buffers, scatter-gather headers, and
    /// address slots one `recvmmsg` call fills.
    pub(super) struct LinuxBatch {
        buffers: Vec<Vec<u8>>,
        headers: Vec<libc::mmsghdr>,
        iovecs: Vec<libc::iovec>,
        names: Vec<libc::sockaddr_storage>,
    }

    // The batch holds raw pointers the kernel writes through, which
    // makes it not `Send` by default. Moving the batch between calls
    // is sound, because every `recvmmsg` call re-points the message
    // headers at the current buffers and address slots before the
    // kernel sees them, and no pointer is read after the call returns.
    unsafe impl Send for LinuxBatch {}

    impl LinuxBatch {
        /// Build the batch: one buffer per slot, sized for the
        /// largest datagram, with every header pointed at its slot.
        pub(super) fn new() -> LinuxBatch {
            let size = 64 * 1024;
            let mut buffers = vec![vec![0u8; size]; DATAGRAM_BATCH];
            let mut iovecs = Vec::with_capacity(DATAGRAM_BATCH);
            let mut headers = Vec::with_capacity(DATAGRAM_BATCH);
            for buffer in &mut buffers {
                iovecs.push(libc::iovec {
                    iov_base: buffer.as_mut_ptr().cast::<libc::c_void>(),
                    iov_len: size,
                });
                headers.push(libc::mmsghdr {
                    msg_hdr: libc::msghdr {
                        msg_name: std::ptr::null_mut(),
                        msg_namelen: 0,
                        msg_iov: std::ptr::null_mut(),
                        msg_iovlen: 0,
                        msg_control: std::ptr::null_mut(),
                        msg_controllen: 0,
                        msg_flags: 0,
                    },
                    msg_len: 0,
                });
            }
            let names = vec![unsafe { std::mem::zeroed() }; DATAGRAM_BATCH];
            LinuxBatch {
                buffers,
                headers,
                iovecs,
                names,
            }
        }

        /// The datagrams `filled` describes, as the items to deliver:
        /// the sender address and the datagram bytes.
        pub(super) fn received(&mut self, filled: usize) -> Vec<(SocketAddr, Vec<u8>)> {
            let mut items = Vec::with_capacity(filled);
            for index in 0..filled {
                let Some(from) = sockaddr_as_socket_addr(&self.names[index]) else {
                    continue;
                };
                let len = usize::try_from(self.headers[index].msg_len)
                    .expect("a message length fits a usize");
                let bytes = self.buffers[index][..len].to_vec();
                items.push((from, bytes));
            }
            items
        }
    }

    /// Fill the batch with up to one batch of datagrams, without
    /// blocking. Returns how many datagrams arrived.
    ///
    /// # Safety
    ///
    /// The message headers point into the batch, so the batch must
    /// not move or be dropped while the call runs. The call returns
    /// before any reference escapes it.
    pub(super) unsafe fn recvmmsg_batch(
        fd: std::os::fd::RawFd,
        batch: &mut LinuxBatch,
    ) -> io::Result<usize> {
        for index in 0..batch.headers.len() {
            let header = &mut batch.headers[index];
            header.msg_hdr.msg_name =
                std::ptr::from_mut(&mut batch.names[index]).cast::<libc::c_void>();
            header.msg_hdr.msg_namelen =
                u32::try_from(std::mem::size_of::<libc::sockaddr_storage>())
                    .expect("the sockaddr storage size fits a socklen_t");
            header.msg_hdr.msg_iov = std::ptr::from_mut(&mut batch.iovecs[index]);
            header.msg_hdr.msg_iovlen = 1;
        }
        let vlen = u32::try_from(batch.headers.len()).expect("the batch fits a c_uint");
        let filled = libc::recvmmsg(
            fd,
            batch.headers.as_mut_ptr(),
            vlen,
            libc::MSG_DONTWAIT,
            std::ptr::null_mut(),
        );
        if filled < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(usize::try_from(filled).expect("a filled count fits a usize"))
    }

    /// Send one group of datagrams with `sendmmsg`, without blocking.
    /// Returns how many datagrams the call sent, so the caller resumes
    /// the group from there.
    ///
    /// # Safety
    ///
    /// The scatter-gather lists borrow `packets` and the address
    /// slots live for the duration of the call, which returns before
    /// any reference escapes it.
    pub(super) unsafe fn sendmmsg_batch(
        fd: std::os::fd::RawFd,
        packets: &[(SocketAddr, &Vec<u8>)],
    ) -> io::Result<usize> {
        let mut headers = Vec::with_capacity(packets.len());
        let mut iovecs = Vec::with_capacity(packets.len());
        let mut names = Vec::with_capacity(packets.len());
        for (to, bytes) in packets {
            let (storage, namelen) = socket_addr_as_sockaddr(*to);
            names.push(storage);
            iovecs.push(libc::iovec {
                iov_base: bytes.as_ptr().cast_mut().cast::<libc::c_void>(),
                iov_len: bytes.len(),
            });
            let name_slot = names.len() - 1;
            let iov_slot = iovecs.len() - 1;
            headers.push(libc::mmsghdr {
                msg_hdr: libc::msghdr {
                    msg_name: std::ptr::from_mut(&mut names[name_slot]).cast::<libc::c_void>(),
                    msg_namelen: namelen,
                    msg_iov: std::ptr::from_mut(&mut iovecs[iov_slot]),
                    msg_iovlen: 1,
                    msg_control: std::ptr::null_mut(),
                    msg_controllen: 0,
                    msg_flags: 0,
                },
                msg_len: 0,
            });
        }
        let vlen = u32::try_from(headers.len()).expect("the group fits a c_uint");
        let sent = libc::sendmmsg(fd, headers.as_mut_ptr(), vlen, libc::MSG_DONTWAIT);
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(usize::try_from(sent).expect("a sent count fits a usize"))
    }
}

#[cfg(target_os = "linux")]
use linux_io::{recvmmsg_batch, sendmmsg_batch, LinuxBatch};

#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;

#[cfg(test)]
mod tests {
    use super::{FamilySocket, ReceiveBatch, SocketSet, DATAGRAM_BATCH};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::Arc;

    /// Collect `want` items from a socket, across as many bursts as
    /// the socket needs, before the deadline.
    async fn collect_bursts(socket: &FamilySocket, want: usize) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut batch = ReceiveBatch::new();
        let mut collected = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while collected.len() < want {
            let remaining = deadline
                .duration_since(std::time::Instant::now())
                .max(std::time::Duration::from_millis(1));
            let burst = tokio::time::timeout(remaining, socket.receive_burst(&mut batch))
                .await
                .expect("receive before the deadline")
                .expect("receive succeeds");
            collected.extend(burst);
        }
        collected
    }

    /// Send one datagram from `sender` to `receiver`'s socket of the
    /// family `to` names, and return the address the datagram arrived
    /// from.
    async fn round_trip(sender: &SocketSet, receiver: &SocketSet, to: SocketAddr) -> SocketAddr {
        let bytes = vec![0x5a; 64];
        sender
            .send_batch(&[(to, bytes.clone())])
            .await
            .expect("the batch sends");
        let socket = match to.ip() {
            IpAddr::V4(_) => receiver.sockets().next().expect("the v4 socket"),
            IpAddr::V6(_) => receiver.sockets().nth(1).expect("the v6 socket"),
        };
        let collected = collect_bursts(socket, 1).await;
        assert_eq!(collected[0].1, bytes);
        collected[0].0
    }

    #[tokio::test]
    async fn one_datagram_crosses_each_family() {
        let binds = vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ];
        let sender = SocketSet::bind(&binds, 24901).expect("bind the sender set");
        let receiver = SocketSet::bind(&binds, 24900).expect("bind the receiver set");
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24900);
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 24900);
        let from_v4 = round_trip(&sender, &receiver, v4).await;
        assert_eq!(from_v4.port(), 24901);
        assert!(from_v4.ip().is_ipv4());
        let from_v6 = round_trip(&sender, &receiver, v6).await;
        assert_eq!(from_v6.port(), 24901);
        assert!(from_v6.ip().is_ipv6());
        assert_eq!(receiver.sockets().count(), 2);
    }

    #[tokio::test]
    async fn a_batch_larger_than_one_call_crosses() {
        let binds = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let sender = SocketSet::bind(&binds, 24910).expect("bind the sender set");
        let receiver = SocketSet::bind(&binds, 24911).expect("bind the receiver set");
        let to = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24911);
        // More datagrams than one batched call carries, so the sender
        // chunks the group and the receiver drains every burst.
        let packets: Vec<(SocketAddr, Vec<u8>)> = (0..(DATAGRAM_BATCH + 17))
            .map(|index| (to, vec![u8::try_from(index).expect("index fits a u8"); 128]))
            .collect();
        sender
            .send_batch(&packets)
            .await
            .expect("the batched group sends");
        let socket = receiver.sockets().next().expect("the v4 socket");
        let collected = collect_bursts(socket, packets.len()).await;
        assert_eq!(collected.len(), packets.len());
        let mut bodies: Vec<u8> = collected.iter().map(|(_, bytes)| bytes[0]).collect();
        bodies.sort_unstable();
        let expected: Vec<u8> = (0..packets.len())
            .map(|index| u8::try_from(index).expect("index fits a u8"))
            .collect();
        assert_eq!(bodies, expected);
    }

    #[tokio::test]
    async fn a_batch_of_both_families_leaves_in_groups() {
        let binds = vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ];
        let sender = SocketSet::bind(&binds, 24920).expect("bind the sender set");
        let receiver = SocketSet::bind(&binds, 24921).expect("bind the receiver set");
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24921);
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 24921);
        let mut packets = Vec::new();
        for index in 0..9u8 {
            packets.push((v4, vec![index; 40]));
            packets.push((v6, vec![index; 40]));
        }
        sender
            .send_batch(&packets)
            .await
            .expect("the mixed batch sends");
        let sockets: Vec<&Arc<FamilySocket>> = receiver.sockets().collect();
        let v4_socket = sockets[0];
        let v6_socket = sockets[1];
        let v4_items = collect_bursts(v4_socket, 9).await;
        let v6_items = collect_bursts(v6_socket, 9).await;
        assert_eq!(v4_items.len(), 9);
        assert_eq!(v6_items.len(), 9);
        for (_, bytes) in &v4_items {
            assert_eq!(bytes.len(), 40);
        }
        for (_, bytes) in &v6_items {
            assert_eq!(bytes.len(), 40);
        }
    }

    #[tokio::test]
    async fn an_empty_batch_is_a_no_op() {
        let binds = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let sender = SocketSet::bind(&binds, 24930).expect("bind the sender set");
        sender.send_batch(&[]).await.expect("the empty batch sends");
    }

    #[tokio::test]
    async fn a_family_no_socket_serves_is_an_error() {
        let binds = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let sender = SocketSet::bind(&binds, 24931).expect("bind the sender set");
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 24930);
        let error = sender.send_batch(&[(v6, vec![0; 8])]).await;
        assert!(error.is_err());
    }
}
