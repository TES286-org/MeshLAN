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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use socket2::{Domain, Protocol, Socket, Type};

/// How many datagrams one send or receive batch carries at most.
/// Linux caps one scatter-gather list at `UIO_MAXIOV`, and the
/// engine buffers far fewer actions per event than that.
pub const DATAGRAM_BATCH: usize = 32;

/// The requested depth of one underlay socket's buffers, in bytes.
const SOCKET_BUFFER: usize = 4 * 1024 * 1024;

/// The capacity of one receive slot, in bytes: the largest datagram
/// the underlay carries, which is one IP datagram with its IP and UDP
/// headers left off.
#[cfg(target_os = "linux")]
const RECEIVE_SLOT_BYTES: usize = 64 * 1024;

/// How many receive slots exist at most, across every receive task of
/// one network. The pool bounds the memory a queue backlog can hold:
/// a receive task that finds no free slot and the cap reached waits
/// for the engine loop to return one, the events queue fills, and the
/// kernel drops what the socket buffer cannot hold — the counter
/// window covers the loss — instead of the buffers in flight growing
/// with the queue.
const RECEIVE_SLOT_POOL: usize = 128;

/// The recycle pool of the receive slots.
///
/// On Linux, `recvmmsg` fills whole slots and the slot a datagram
/// landed in crosses to the engine loop as the datagram's own
/// storage: no copy and no allocation per datagram. The engine loop
/// returns the buffers of one event in a batch, and the receive tasks
/// take them back. The other platforms receive one datagram per call
/// into a single buffer and copy it out, so they hand the pool nothing
/// and the daemon loop keeps one shape across the platforms.
#[derive(Clone)]
pub struct DatagramPool {
    /// The free list and the count of slots the pool owns.
    state: Arc<Mutex<PoolState>>,
    /// Wakes a taker that waits at the cap for a returned slot. The
    /// takers enable the notification before checking the list, so a
    /// return that lands between the check and the wait still wakes
    /// them.
    available: Arc<tokio::sync::Notify>,
}

/// The free slots and how many slots the pool owns.
struct PoolState {
    /// Slots returned and ready for a receive batch.
    free: Vec<Vec<u8>>,
    /// How many slots have been allocated and not dropped. A fresh
    /// allocation needs this below the pool cap; a slot the free
    /// list cannot take back is dropped and releases its count.
    outstanding: usize,
}

impl DatagramPool {
    /// Build an empty pool.
    pub fn new() -> DatagramPool {
        DatagramPool {
            state: Arc::new(Mutex::new(PoolState {
                free: Vec::with_capacity(RECEIVE_SLOT_POOL),
                outstanding: 0,
            })),
            available: Arc::new(tokio::sync::Notify::new()),
        }
    }
}

impl std::fmt::Debug for DatagramPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("DatagramPool")
            .field("outstanding", &state.outstanding)
            .finish_non_exhaustive()
    }
}

impl Default for DatagramPool {
    fn default() -> Self {
        Self::new()
    }
}

impl DatagramPool {
    /// Lock the pool once and fill the empty receive slots: a
    /// returned buffer when the free list holds one, a fresh
    /// allocation while the pool is below its cap. Returns whether
    /// any slot still waits because the cap holds and no buffer is
    /// free.
    #[cfg(target_os = "linux")]
    fn fill_some(&self, slots: &mut [Option<Vec<u8>>]) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for slot in slots.iter_mut() {
            if slot.is_some() {
                continue;
            }
            if let Some(buffer) = state.free.pop() {
                *slot = Some(buffer);
            } else if state.outstanding < RECEIVE_SLOT_POOL {
                state.outstanding += 1;
                *slot = Some(Vec::with_capacity(RECEIVE_SLOT_BYTES));
            } else {
                return true;
            }
        }
        false
    }

    /// Fill every empty slot of one receive batch: returned buffers
    /// first, fresh allocations while the pool is below its cap, and
    /// otherwise a wait on the returned slots, which the engine
    /// loop's returns wake. One lock covers a whole batch.
    #[cfg(target_os = "linux")]
    pub(super) async fn fill(&self, slots: &mut [Option<Vec<u8>>]) {
        if !self.fill_some(slots) {
            return;
        }
        loop {
            // Enable the wait before checking the slots: a return that
            // lands between the check and the await then still wakes
            // this task.
            let notified = self.available.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            if !self.fill_some(slots) {
                return;
            }
            // The cap holds: the engine loop holds the slots in its
            // queue. The kernel drops what the socket buffer cannot
            // hold in the meantime, as it would under any saturation.
            notified.await;
        }
    }

    /// Take one slot for a receive batch, used by the tests.
    #[cfg(all(target_os = "linux", test))]
    async fn take(&self) -> Vec<u8> {
        let mut slots = [None];
        self.fill(&mut slots).await;
        slots[0].take().expect("the pool filled the slot")
    }

    /// Return one buffer the engine loop has consumed.
    pub fn return_buffer(&self, buffer: Vec<u8>) {
        self.return_buffers(std::iter::once(buffer));
    }

    /// Return a batch of buffers the engine loop has consumed. The
    /// buffers keep their capacity and lose their bytes; a buffer the
    /// free list cannot take back is dropped and frees its place under
    /// the cap. One wake serves the whole batch.
    pub fn return_buffers(&self, buffers: impl IntoIterator<Item = Vec<u8>>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stored = false;
        for mut buffer in buffers {
            buffer.clear();
            if state.free.len() < RECEIVE_SLOT_POOL {
                state.free.push(buffer);
                stored = true;
            } else {
                state.outstanding = state.outstanding.saturating_sub(1);
            }
        }
        if stored {
            drop(state);
            self.available.notify_waiters();
        }
    }
}

/// How many times one send group retries after the output queue
/// refuses it before the group is dropped.
#[cfg(target_os = "linux")]
const SEND_RETRIES: usize = 8;

/// Whether an underlay send error is transient: the queue refused the
/// group and a retry can carry it. `EAGAIN` covers a full send buffer
/// and `ENOBUFS` a full output queue — the loopback path reports the
/// second under saturation.
#[cfg(target_os = "linux")]
fn is_transient(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock || error.raw_os_error() == Some(libc::ENOBUFS)
}

/// Raise one socket's buffers past the kernel's per-socket clamp,
/// Linux only.
///
/// `net.core.rmem_max` caps `SO_RCVBUF` and `net.core.wmem_max` caps
/// `SO_SNDBUF` — 208KB each on a default system, a fraction of the
/// depth a batched receive needs, and the kernel clamps the plain
/// requests above without a word. The force variants skip the clamp
/// and require `CAP_NET_ADMIN`, which the daemon holds on Linux for
/// the interface anyway. A process without the capability — one that
/// runs only the socket tests — keeps the clamped sizes.
#[cfg(target_os = "linux")]
fn force_deep_buffers(socket: &Socket) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();
    for option in [libc::SO_RCVBUFFORCE, libc::SO_SNDBUFFORCE] {
        let size: libc::c_int =
            i32::try_from(SOCKET_BUFFER).expect("the socket buffer size fits an int");
        // SAFETY: the value outlives the call.
        let result = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                option,
                std::ptr::from_ref(&size).cast(),
                u32::try_from(std::mem::size_of_val(&size)).expect("a socklen_t"),
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            // Without `CAP_NET_ADMIN` the force variants refuse; the
            // clamped sizes the plain requests left stay in place.
            if error.raw_os_error() != Some(libc::EPERM) {
                return Err(error);
            }
        }
    }
    Ok(())
}

/// The sockets of one network, by address family.
#[derive(Debug, Clone)]
pub struct SocketSet {
    /// The IPv4 socket, when the network binds an IPv4 address.
    v4: Option<Arc<FamilySocket>>,
    /// The IPv6 socket, when the network binds an IPv6 address.
    v6: Option<Arc<FamilySocket>>,
    /// Whether every bound socket proved the underlay path merges the
    /// segments of a UDP-GSO datagram back into one.
    giant: bool,
    /// The reusable scatter-gather structures of the Linux send
    /// groups.
    #[cfg(target_os = "linux")]
    send: linux_io::LinuxSendBatch,
}

impl SocketSet {
    /// Bind one socket per address of `binds`, all on `port`, with
    /// the underlay MTU the segmentation sizes follow.
    ///
    /// The call fails when an address is already in use; a network
    /// that cannot reach its peers over the bound families should not
    /// start. On Linux the sockets take the receive offload and probe
    /// whether the underlay merges the segments of one UDP-GSO
    /// datagram, which decides the giant path; elsewhere the merge is
    /// never claimed.
    pub fn bind(binds: &[IpAddr], port: u16, underlay_mtu: u16) -> anyhow::Result<SocketSet> {
        let mut v4 = None;
        let mut v6 = None;
        let mut giant = true;
        for addr in binds {
            let socket =
                FamilySocket::bind(SocketAddr::new(*addr, port), addr.is_ipv6(), underlay_mtu)?;
            giant &= socket.merges_gso_segments;
            match addr {
                IpAddr::V4(_) => v4 = Some(Arc::new(socket)),
                IpAddr::V6(_) => v6 = Some(Arc::new(socket)),
            }
        }
        Ok(SocketSet {
            v4,
            v6,
            giant,
            #[cfg(target_os = "linux")]
            send: linux_io::LinuxSendBatch::new(),
        })
    }

    /// Whether the underlay proved it merges the segments of one
    /// UDP-GSO datagram back into one.
    pub fn giant_supported(&self) -> bool {
        self.giant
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
    /// endpoints. The send structures live in the set and refill per
    /// group, so a group costs no scatter-gather allocation.
    pub async fn send_batch(&mut self, packets: &[(SocketAddr, Vec<u8>)]) -> io::Result<()> {
        let mut has_v4 = false;
        let mut has_v6 = false;
        for (to, _) in packets {
            if to.is_ipv4() {
                has_v4 = true;
            } else {
                has_v6 = true;
            }
        }
        #[cfg(target_os = "linux")]
        for (family, present, v6) in [
            (self.v4.as_ref(), has_v4, false),
            (self.v6.as_ref(), has_v6, true),
        ] {
            if !present {
                continue;
            }
            let socket = family.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "no socket of the destination's family is bound",
                )
            })?;
            socket.send_many(packets, v6, &mut self.send).await?;
        }
        #[cfg(not(target_os = "linux"))]
        for (family, present, v6) in [
            (self.v4.as_ref(), has_v4, false),
            (self.v6.as_ref(), has_v6, true),
        ] {
            if !present {
                continue;
            }
            let socket = family.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "no socket of the destination's family is bound",
                )
            })?;
            socket.send_many(packets, v6).await?;
        }
        Ok(())
    }
}

/// The reusable receive state of one socket: the buffers a batched
/// receive fills. Build one per receive task and pass it to every
/// [`FamilySocket::receive_burst`] call; the slots cross to the
/// engine loop as the datagrams' own storage and come back through
/// the pool.
pub struct ReceiveBatch {
    /// The Linux batch: slots, scatter-gather headers, and address
    /// slots.
    #[cfg(target_os = "linux")]
    linux: LinuxBatch,
    /// The single buffer the one-datagram platforms use.
    #[cfg(not(target_os = "linux"))]
    buffer: Vec<u8>,
    /// The pool the Linux slots return through. The other platforms
    /// hand the pool nothing.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pool: DatagramPool,
}

impl ReceiveBatch {
    /// Build the receive state of one socket.
    pub fn new(pool: DatagramPool) -> ReceiveBatch {
        #[cfg(target_os = "linux")]
        {
            ReceiveBatch {
                linux: LinuxBatch::new(),
                pool,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            ReceiveBatch {
                buffer: vec![0u8; 64 * 1024],
                pool,
            }
        }
    }

    /// Fill every empty slot from the pool, so one `recvmmsg` call
    /// has a buffer behind every header. A pool at its cap waits for
    /// the engine loop to return a slot.
    #[cfg(target_os = "linux")]
    async fn fill(&mut self) {
        self.linux.fill(&self.pool).await;
    }
}

impl std::fmt::Debug for ReceiveBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiveBatch").finish_non_exhaustive()
    }
}

/// One bound UDP socket of one family.
pub struct FamilySocket {
    io: SocketIo,
    /// The largest datagram payload this socket sends as one datagram
    /// on the path; larger ones segment with UDP GSO. The send path
    /// of the platforms without the batched calls reads it not.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    wire_budget: usize,
    /// Whether the probe at bind time proved the path merges the
    /// segments of a UDP-GSO datagram back into one.
    merges_gso_segments: bool,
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
    /// Bind one UDP socket, IPv6-only when the family asks for it,
    /// with the wire budget of its family and the giant probe.
    fn bind(address: SocketAddr, only_v6: bool, underlay_mtu: u16) -> anyhow::Result<FamilySocket> {
        let domain = match address.ip() {
            IpAddr::V4(_) => Domain::IPV4,
            IpAddr::V6(_) => Domain::IPV6,
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_nonblocking(true)?;
        // Deep socket buffers keep a burst from costing the receiver a
        // gap wider than the counter window. The kernel clamps each
        // request to the system maximum; on Linux, the force variants
        // raise the clamp under the daemon's capability.
        socket.set_recv_buffer_size(SOCKET_BUFFER)?;
        socket.set_send_buffer_size(SOCKET_BUFFER)?;
        #[cfg(target_os = "linux")]
        force_deep_buffers(&socket)?;
        if only_v6 {
            // Sharing the port with the IPv4 socket of the same network
            // requires this socket to refuse IPv4-mapped traffic.
            socket.set_only_v6(true)?;
        }
        socket.bind(&address.into())?;

        let headers = match address.ip() {
            IpAddr::V4(_) => 20 + 8,
            IpAddr::V6(_) => 40 + 8,
        };
        let wire_budget = usize::from(underlay_mtu)
            .checked_sub(headers)
            .filter(|budget| *budget >= 8)
            .ok_or_else(|| {
                anyhow::anyhow!("the underlay MTU of {underlay_mtu} leaves no wire budget")
            })?;
        // The probe destination: a socket bound to the unspecified
        // address cannot send to it, so the probe walks the loopback
        // of its family instead.
        let probe_target = match address.ip() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED) => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
            }
            IpAddr::V6(Ipv6Addr::UNSPECIFIED) => {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), address.port())
            }
            bound => SocketAddr::new(bound, address.port()),
        };
        let merges = {
            #[cfg(target_os = "linux")]
            {
                linux_io::probe_gso_merge(&socket, probe_target, wire_budget)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = probe_target;
                false
            }
        };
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
        Ok(FamilySocket {
            io,
            wire_budget,
            merges_gso_segments: merges,
        })
    }

    /// Send a group of datagrams of one family in as few calls as the
    /// platform provides. A datagram larger than the wire budget
    /// segments with UDP GSO on Linux: the kernel splits it into
    /// path-sized datagrams the receiving offload merges back.
    #[cfg(target_os = "linux")]
    async fn send_many(
        &self,
        packets: &[(SocketAddr, Vec<u8>)],
        v6: bool,
        batch: &mut linux_io::LinuxSendBatch,
    ) -> io::Result<()> {
        match &self.io {
            SocketIo::Linux(fd) => {
                let budget = self.wire_budget;
                let mut family = packets.iter().filter(|(to, _)| to.is_ipv6() == v6);
                loop {
                    // Fill the next chunk of the family in the reusable
                    // message structures, then wait for writability.
                    let prepared = batch.prepare(&mut family, budget);
                    if prepared == 0 {
                        return Ok(());
                    }
                    let mut start = 0;
                    while start < prepared {
                        let mut guard = fd.writable().await?;
                        let mut transient = 0;
                        let advanced = loop {
                            match guard.try_io(|inner| {
                                // SAFETY: the family iterator and the
                                // prepared batch stay alive and unchanged
                                // while the kernel reads their lists.
                                unsafe {
                                    sendmmsg_prepared(inner.get_ref().as_raw_fd(), batch, start)
                                }
                            }) {
                                Ok(result) => match result {
                                    Ok(count) => break count,
                                    // A full output queue refused the group: the
                                    // queue drains on its own, so a yield and a
                                    // retry let the group through instead of
                                    // dropping it. A group the queue keeps
                                    // refusing is dropped after a bounded number
                                    // of retries — a gap the counter window
                                    // covers, not a lost batch.
                                    Err(error)
                                        if is_transient(&error) && transient < SEND_RETRIES =>
                                    {
                                        transient += 1;
                                        tokio::task::yield_now().await;
                                    }
                                    Err(error) => {
                                        if is_transient(&error) {
                                            tracing::debug!(
                                                %error,
                                                "drop: the underlay queue stayed full"
                                            );
                                            break prepared - start;
                                        }
                                        return Err(error);
                                    }
                                },
                                Err(_would_block) => {
                                    guard = fd.writable().await?;
                                }
                            }
                        };
                        if advanced == 0 {
                            return Err(io::Error::other("sendmmsg made no progress"));
                        }
                        start += advanced;
                    }
                }
            }
        }
    }

    /// Send the datagrams of one family, one call per datagram: the
    /// platform's send path.
    #[cfg(not(target_os = "linux"))]
    async fn send_many(&self, packets: &[(SocketAddr, Vec<u8>)], v6: bool) -> io::Result<()> {
        if !packets.iter().any(|(to, _)| to.is_ipv6() == v6) {
            return Ok(());
        }
        match &self.io {
            SocketIo::Other(socket) => {
                for (to, bytes) in packets {
                    if to.is_ipv6() != v6 {
                        continue;
                    }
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
    /// and the datagram bytes in a buffer the pool owns; the caller
    /// returns the buffers through [`DatagramPool::return_buffer`]
    /// once it has processed them.
    pub async fn receive_burst(
        &self,
        batch: &mut ReceiveBatch,
    ) -> io::Result<Vec<(SocketAddr, Vec<u8>)>> {
        #[cfg(target_os = "linux")]
        match &self.io {
            SocketIo::Linux(fd) => {
                // The slots fill before the readiness wait, so the
                // pool — and its backpressure — never holds the
                // socket's registration.
                batch.fill().await;
                let mut guard = fd.readable().await?;
                loop {
                    match guard.try_io(|inner| {
                        // SAFETY: the batch lives for the duration of the
                        // call and the kernel fills its slots in place.
                        unsafe { recvmmsg_batch(inner.get_ref().as_raw_fd(), &mut batch.linux) }
                    }) {
                        Ok(result) => {
                            let filled = result?;
                            return Ok(batch.linux.received(filled, &batch.pool));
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
    use super::{DatagramPool, IpAddr, SocketAddr, DATAGRAM_BATCH};
    use socket2::Socket;
    use std::io;
    use std::os::fd::AsRawFd;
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

    /// The Linux receive batch: the slots one `recvmmsg` call fills,
    /// the scatter-gather headers, and the address slots. A slot the
    /// kernel filled leaves with its datagram, and the next fill
    /// takes a replacement from the pool.
    pub(super) struct LinuxBatch {
        slots: Vec<Option<Vec<u8>>>,
        headers: Vec<libc::mmsghdr>,
        iovecs: Vec<libc::iovec>,
        names: Vec<libc::sockaddr_storage>,
    }

    // The batch holds raw pointers the kernel writes through, which
    // makes it not `Send` by default. Moving the batch between calls
    // is sound, because every `recvmmsg` call re-points the message
    // headers at the current slots and address slots before the
    // kernel sees them, and no pointer is read after the call returns.
    unsafe impl Send for LinuxBatch {}

    impl LinuxBatch {
        /// Fill every empty slot from the pool, so one `recvmmsg`
        /// call has a buffer behind every header. A pool at its cap
        /// waits for the engine loop to return a slot.
        pub(super) async fn fill(&mut self, pool: &DatagramPool) {
            pool.fill(&mut self.slots).await;
        }

        /// Build the batch: one empty slot per header, filled from
        /// the pool before each call.
        pub(super) fn new() -> LinuxBatch {
            let mut headers = Vec::with_capacity(DATAGRAM_BATCH);
            for _ in 0..DATAGRAM_BATCH {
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
                slots: (0..DATAGRAM_BATCH).map(|_| None).collect(),
                headers,
                iovecs: vec![
                    libc::iovec {
                        iov_base: std::ptr::null_mut(),
                        iov_len: 0,
                    };
                    DATAGRAM_BATCH
                ],
                names,
            }
        }

        /// The datagrams `filled` describes, as the items to deliver:
        /// the sender address and the datagram bytes in the slot the
        /// kernel wrote them into. Each filled slot leaves with its
        /// datagram and comes back to the pool through the engine
        /// loop.
        pub(super) fn received(
            &mut self,
            filled: usize,
            pool: &DatagramPool,
        ) -> Vec<(SocketAddr, Vec<u8>)> {
            let mut items = Vec::with_capacity(filled);
            for index in 0..filled {
                let Some(from) = sockaddr_as_socket_addr(&self.names[index]) else {
                    // A family the underlay never carries: the slot
                    // returns without a datagram to carry.
                    if let Some(buffer) = self.slots[index].take() {
                        pool.return_buffer(buffer);
                    }
                    continue;
                };
                let len = usize::try_from(self.headers[index].msg_len)
                    .expect("a message length fits a usize");
                let mut buffer = self.slots[index]
                    .take()
                    .expect("a filled slot holds a buffer");
                // SAFETY: the kernel wrote the datagram into the
                // slot's spare capacity, which the length covers.
                unsafe { buffer.set_len(len) };
                items.push((from, buffer));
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
            let buffer = batch.slots[index]
                .as_ref()
                .expect("every slot holds a buffer during the call");
            batch.iovecs[index] = libc::iovec {
                iov_base: buffer.as_ptr().cast_mut().cast::<libc::c_void>(),
                iov_len: buffer.capacity(),
            };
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

    /// The reusable message structures of one `sendmmsg` group: the
    /// scatter-gather headers, the address slots, and the
    /// segmentation controls. Every group clears and refills them,
    /// so the scatter-gather setup of a group costs no allocation
    /// once the first group sized the structures.
    ///
    /// The structures hold raw pointers and plain values only — the
    /// borrows they encode live within one `sendmmsg` call — so the
    /// batch keeps its allocation across calls.
    #[derive(Clone)]
    pub(super) struct LinuxSendBatch {
        headers: Vec<libc::mmsghdr>,
        iovecs: Vec<libc::iovec>,
        names: Vec<libc::sockaddr_storage>,
        controls: Vec<Option<SegmentControl>>,
    }

    // The batch holds raw pointers the kernel reads through, which
    // makes it not `Send` by default. Moving it between calls is
    // sound, because every `sendmmsg` call re-points the scatter-
    // gather lists at the current group before the kernel sees them,
    // and no pointer is read after the call returns.
    unsafe impl Send for LinuxSendBatch {}

    impl std::fmt::Debug for LinuxSendBatch {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("LinuxSendBatch").finish_non_exhaustive()
        }
    }

    impl LinuxSendBatch {
        /// Build the empty structures one group fills.
        pub(super) fn new() -> LinuxSendBatch {
            LinuxSendBatch {
                headers: Vec::with_capacity(DATAGRAM_BATCH),
                iovecs: Vec::with_capacity(DATAGRAM_BATCH),
                names: Vec::with_capacity(DATAGRAM_BATCH),
                controls: Vec::with_capacity(DATAGRAM_BATCH),
            }
        }

        /// Clear the structures and fill them with up to one call's
        /// worth of datagrams, returning how many the batch holds.
        /// The address and control pointers a header carries stay
        /// valid until the next prepare, which clears and refills the
        /// structures in place.
        pub(super) fn prepare<'a>(
            &mut self,
            packets: impl IntoIterator<Item = &'a (SocketAddr, Vec<u8>)>,
            wire_budget: usize,
        ) -> usize {
            let LinuxSendBatch {
                headers,
                iovecs,
                names,
                controls,
            } = self;
            headers.clear();
            iovecs.clear();
            names.clear();
            controls.clear();
            // Keep every entry in place while headers point at them.
            // A fresh batch already reserved the room; the reserve
            // also restores it if a clone lost the capacity.
            headers.reserve(DATAGRAM_BATCH);
            iovecs.reserve(DATAGRAM_BATCH);
            names.reserve(DATAGRAM_BATCH);
            controls.reserve(DATAGRAM_BATCH);
            for (to, bytes) in packets.into_iter().take(DATAGRAM_BATCH) {
                let (storage, namelen) = socket_addr_as_sockaddr(*to);
                names.push(storage);
                iovecs.push(libc::iovec {
                    iov_base: bytes.as_ptr().cast_mut().cast::<libc::c_void>(),
                    iov_len: bytes.len(),
                });
                // A datagram within the budget travels whole; a larger
                // one names the segmentation size in its control
                // message, and the kernel splits it into budget-sized
                // datagrams.
                controls.push(if bytes.len() > wire_budget {
                    Some(SegmentControl::new(
                        u16::try_from(wire_budget).unwrap_or(u16::MAX),
                    ))
                } else {
                    None
                });
                let name_slot = names.len() - 1;
                let iov_slot = iovecs.len() - 1;
                let control_slot = controls.len() - 1;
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
                if let Some(control) = controls[control_slot].as_mut() {
                    let control_ptr = std::ptr::from_mut(control).cast::<libc::c_void>();
                    let control_len = control.space as usize;
                    let header_slot = headers.len() - 1;
                    headers[header_slot].msg_hdr.msg_control = control_ptr;
                    headers[header_slot].msg_hdr.msg_controllen = control_len;
                }
            }
            headers.len()
        }
    }

    /// Send the prepared datagrams from `start` with `sendmmsg`,
    /// without blocking. Returns how many datagrams the call sent, so
    /// the caller resumes the remainder from there.
    ///
    /// # Safety
    ///
    /// The headers borrow the datagram buffers and point into the
    /// batch's address and control slots, which stay valid until the
    /// next [`LinuxSendBatch::prepare`]. The caller keeps every buffer
    /// alive across the call, which returns before any reference
    /// escapes it.
    pub(super) unsafe fn sendmmsg_prepared(
        fd: std::os::fd::RawFd,
        batch: &mut LinuxSendBatch,
        start: usize,
    ) -> io::Result<usize> {
        let remaining = batch
            .headers
            .len()
            .checked_sub(start)
            .expect("the start lies within the prepared batch");
        if remaining == 0 {
            return Ok(0);
        }
        let vlen = u32::try_from(remaining).expect("the group fits a c_uint");
        let sent = libc::sendmmsg(
            fd,
            batch.headers[start..].as_mut_ptr(),
            vlen,
            libc::MSG_DONTWAIT,
        );
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(usize::try_from(sent).expect("a sent count fits a usize"))
    }

    /// One `UDP_SEGMENT` control message: a `cmsghdr`, the segment
    /// size it carries, and the padding to the space the message
    /// needs, aligned the way a `cmsghdr` requires.
    #[repr(C, align(8))]
    #[derive(Clone)]
    struct SegmentControl {
        header: libc::cmsghdr,
        value: libc::c_ushort,
        /// The bytes the control message occupies in the header.
        space: u32,
        pad: [u8; 24],
    }

    impl SegmentControl {
        /// Build the control message for one segment size.
        fn new(value: libc::c_ushort) -> SegmentControl {
            let value_len =
                u32::try_from(std::mem::size_of::<libc::c_ushort>()).expect("fits a c_uint");
            let mut control = SegmentControl {
                header: unsafe { std::mem::zeroed() },
                value,
                space: 0,
                pad: [0; 24],
            };
            control.header.cmsg_level = libc::IPPROTO_UDP;
            control.header.cmsg_type = UDP_SEGMENT;
            // SAFETY: a constant computation.
            control.header.cmsg_len = unsafe { libc::CMSG_LEN(value_len) } as usize;
            // SAFETY: a constant computation.
            control.space = unsafe { libc::CMSG_SPACE(value_len) };
            control
        }
    }

    /// `UDP_SEGMENT` and `UDP_GRO`, from include/uapi/linux/udp.h,
    /// which the libc crate does not define for this target.
    const UDP_SEGMENT: libc::c_int = 103;
    const UDP_GRO: libc::c_int = 104;

    /// Probe whether the path merges the segments of one UDP-GSO
    /// datagram: send a datagram of two segments and a tail to this
    /// socket's own address and read what arrives back.
    ///
    /// A path with the merge delivers one datagram the size of the
    /// whole; without it, the first read returns one segment. The
    /// probe drains everything it sent before returning, so the
    /// receive loop never sees it.
    pub(super) fn probe_gso_merge(
        socket: &Socket,
        address: SocketAddr,
        wire_budget: usize,
    ) -> bool {
        let gso = match u16::try_from(wire_budget) {
            Ok(gso) if wire_budget >= 16 => gso,
            _ => return false,
        };
        // Enable the receive offload; without it the merge never
        // happens, so a failure of the option settles the probe.
        let gro: libc::c_int = 1;
        // SAFETY: the value outlives the call.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_UDP,
                UDP_GRO,
                std::ptr::from_ref(&gro).cast::<libc::c_void>(),
                u32::try_from(std::mem::size_of::<libc::c_int>())
                    .expect("the c_int size fits a socklen_t"),
            )
        };
        if result < 0 {
            return false;
        }
        let payload_len = 2 * wire_budget + 48;
        let payload = vec![0x5au8; payload_len];
        if unsafe { send_one_gso(socket, address, &payload, gso) }.is_err() {
            return false;
        }
        let merged = poll_one_datagram(socket, payload_len);
        let mut scratch = vec![std::mem::MaybeUninit::<u8>::uninit(); payload_len];
        // The socket stays non-blocking: drain until empty.
        while socket.recv(&mut scratch).is_ok() {}
        merged
    }

    /// Send one UDP-GSO datagram: the whole payload with the segment
    /// size in its control message.
    unsafe fn send_one_gso(
        socket: &Socket,
        address: SocketAddr,
        payload: &[u8],
        gso: libc::c_ushort,
    ) -> io::Result<()> {
        let addr = socket2::SockAddr::from(address);
        let control = SegmentControl::new(gso);
        let iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast::<libc::c_void>(),
            iov_len: payload.len(),
        };
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_name = addr.as_ptr() as *mut libc::c_void;
        message.msg_namelen = addr.len();
        message.msg_iov = std::ptr::from_ref(&iov).cast_mut().cast::<libc::iovec>();
        message.msg_iovlen = 1;
        message.msg_control = std::ptr::from_ref(&control)
            .cast_mut()
            .cast::<libc::c_void>();
        message.msg_controllen = control.space as usize;
        let sent = libc::sendmsg(
            socket.as_raw_fd(),
            std::ptr::from_ref(&message),
            libc::MSG_DONTWAIT,
        );
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Read one datagram with a bounded wait and report whether it
    /// carries `len` bytes.
    fn poll_one_datagram(socket: &Socket, len: usize) -> bool {
        let mut fds = [libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        // SAFETY: the pollfd array outlives the call.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 1, 100) };
        if ready <= 0 {
            return false;
        }
        let mut buffer = vec![std::mem::MaybeUninit::<u8>::uninit(); len + 16];
        match socket.recv(&mut buffer) {
            Ok(count) => count == len,
            Err(_) => false,
        }
    }
}

#[cfg(target_os = "linux")]
use linux_io::{recvmmsg_batch, sendmmsg_prepared, LinuxBatch};

#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;

#[cfg(test)]
mod tests {
    use super::{DatagramPool, FamilySocket, ReceiveBatch, SocketSet, DATAGRAM_BATCH};
    #[cfg(target_os = "linux")]
    use super::{RECEIVE_SLOT_BYTES, RECEIVE_SLOT_POOL};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::Arc;

    /// Collect `want` items from a socket, across as many bursts as
    /// the socket needs, before the deadline.
    async fn collect_bursts(socket: &FamilySocket, want: usize) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut batch = ReceiveBatch::new(DatagramPool::new());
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
    async fn round_trip(
        sender: &mut SocketSet,
        receiver: &SocketSet,
        to: SocketAddr,
    ) -> SocketAddr {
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

    /// A returned buffer keeps its capacity and loses its bytes, so
    /// the next burst reuses the same allocation.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_pool_hands_back_what_the_loop_returns() {
        let pool = DatagramPool::new();
        let mut buffer = Vec::with_capacity(RECEIVE_SLOT_BYTES);
        buffer.extend_from_slice(&[1, 2, 3]);
        pool.return_buffer(buffer);
        let taken = pool.take().await;
        assert!(taken.is_empty(), "a returned buffer loses its bytes");
        assert_eq!(taken.capacity(), RECEIVE_SLOT_BYTES);
    }

    /// An empty pool allocates a fresh slot while the cap leaves
    /// room, and holds at the cap until the engine loop returns one.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_pool_waits_at_its_cap_for_a_return() {
        let pool = DatagramPool::new();
        let mut held = Vec::new();
        for _ in 0..RECEIVE_SLOT_POOL {
            let slot = pool.take().await;
            assert_eq!(slot.capacity(), RECEIVE_SLOT_BYTES);
            held.push(slot);
        }
        // The cap holds: the next take waits for a return that a
        // timer makes, the way the engine loop's own processing does.
        let returning = tokio::spawn({
            let pool = pool.clone();
            async move {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                pool.return_buffer(Vec::with_capacity(RECEIVE_SLOT_BYTES));
            }
        });
        let taken = pool.take().await;
        assert!(taken.is_empty(), "the cap waits, not drops");
        returning.await.expect("the returning task ends");
        drop(held);
    }

    /// A returned batch keeps its capacity and loses its bytes, and
    /// refills a whole receive batch without an allocation.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_returned_batch_refills_the_next_batch() {
        let pool = DatagramPool::new();
        let mut slots = [None, None, None];
        pool.fill(&mut slots).await;
        let buffers: Vec<Vec<u8>> = slots.iter_mut().filter_map(Option::take).collect();
        assert_eq!(buffers.len(), 3);
        for buffer in &buffers {
            assert_eq!(buffer.capacity(), RECEIVE_SLOT_BYTES);
        }
        pool.return_buffers(buffers);
        let mut next = [None, None, None];
        pool.fill(&mut next).await;
        assert!(next.iter().all(Option::is_some));
        for slot in &next {
            assert_eq!(slot.as_ref().map(Vec::capacity), Some(RECEIVE_SLOT_BYTES));
        }
    }

    #[tokio::test]
    async fn one_datagram_crosses_each_family() {
        let binds = vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ];
        let mut sender = SocketSet::bind(&binds, 24901, 1500).expect("bind the sender set");
        let receiver = SocketSet::bind(&binds, 24900, 1500).expect("bind the receiver set");
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24900);
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 24900);
        let from_v4 = round_trip(&mut sender, &receiver, v4).await;
        assert_eq!(from_v4.port(), 24901);
        assert!(from_v4.ip().is_ipv4());
        let from_v6 = round_trip(&mut sender, &receiver, v6).await;
        assert_eq!(from_v6.port(), 24901);
        assert!(from_v6.ip().is_ipv6());
        assert_eq!(receiver.sockets().count(), 2);
    }

    #[tokio::test]
    async fn a_batch_larger_than_one_call_crosses() {
        let binds = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let mut sender = SocketSet::bind(&binds, 24910, 1500).expect("bind the sender set");
        let receiver = SocketSet::bind(&binds, 24911, 1500).expect("bind the receiver set");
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
        let mut sender = SocketSet::bind(&binds, 24920, 1500).expect("bind the sender set");
        let receiver = SocketSet::bind(&binds, 24921, 1500).expect("bind the receiver set");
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
    async fn an_oversized_datagram_segments_on_the_wire() {
        let binds = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let mut sender = SocketSet::bind(&binds, 24940, 1500).expect("bind the sender set");
        let receiver = SocketSet::bind(&binds, 24941, 1500).expect("bind the receiver set");
        let to = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24941);
        // Two full segments and a tail beyond the 1472-byte wire
        // budget of a 1500-byte path.
        let payload = vec![0xa7u8; 2 * 1472 + 48];
        sender
            .send_batch(&[(to, payload.clone())])
            .await
            .expect("the oversized batch sends");
        let socket = receiver.sockets().next().expect("the v4 socket");
        let mut total = 0;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while total < payload.len() {
            assert!(
                std::time::Instant::now() < deadline,
                "the segments stopped arriving at {total} bytes"
            );
            let mut batch = ReceiveBatch::new(DatagramPool::new());
            let burst = tokio::time::timeout(
                std::time::Duration::from_millis(500),
                socket.receive_burst(&mut batch),
            )
            .await
            .expect("receive before the timeout")
            .expect("receive succeeds");
            for (_, bytes) in burst {
                // The path may merge the segments back into one
                // datagram the size of the whole payload, deliver them
                // one by one, or land anywhere between.
                assert!(
                    bytes.len() <= payload.len(),
                    "no datagram may exceed the payload"
                );
                total += bytes.len();
            }
        }
        assert_eq!(total, payload.len(), "the payload arrives whole");
    }

    #[tokio::test]
    async fn an_empty_batch_is_a_no_op() {
        let binds = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let mut sender = SocketSet::bind(&binds, 24930, 1500).expect("bind the sender set");
        sender.send_batch(&[]).await.expect("the empty batch sends");
    }

    #[tokio::test]
    async fn a_family_no_socket_serves_is_an_error() {
        let binds = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let mut sender = SocketSet::bind(&binds, 24931, 1500).expect("bind the sender set");
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 24930);
        let error = sender.send_batch(&[(v6, vec![0; 8])]).await;
        assert!(error.is_err());
    }
}
