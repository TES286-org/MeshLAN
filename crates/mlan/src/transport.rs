//! The underlay socket set: one UDP socket per address family.
//!
//! A network binds one socket per address family named in
//! `underlay.bind`, all on the network's single port. The IPv6 socket
//! is IPv6-only, so it can share the port with the IPv4 socket on
//! every supported platform. A datagram leaves on the socket of its
//! destination's family. See `docs/ARCHITECTURE.md`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

/// The sockets of one network, by address family.
#[derive(Debug, Clone)]
pub struct SocketSet {
    /// The IPv4 socket, when the network binds an IPv4 address.
    v4: Option<Arc<UdpSocket>>,
    /// The IPv6 socket, when the network binds an IPv6 address.
    v6: Option<Arc<UdpSocket>>,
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
            let socket = match addr {
                IpAddr::V4(_) => bind_socket(SocketAddr::new(*addr, port), false)?,
                IpAddr::V6(_) => bind_socket(SocketAddr::new(*addr, port), true)?,
            };
            match addr {
                IpAddr::V4(_) => v4 = Some(Arc::new(socket)),
                IpAddr::V6(_) => v6 = Some(Arc::new(socket)),
            }
        }
        Ok(SocketSet { v4, v6 })
    }

    /// The sockets of both families, to spawn receive tasks on.
    pub fn sockets(&self) -> impl Iterator<Item = &Arc<UdpSocket>> {
        self.v4.iter().chain(self.v6.iter())
    }

    /// Send one datagram on the socket of the destination's family.
    ///
    /// Returns an error when this set serves no socket of the family;
    /// the caller logs and drops the packet.
    pub async fn send_to(&self, to: SocketAddr, bytes: &[u8]) -> io::Result<usize> {
        let socket = match to.ip() {
            IpAddr::V4(_) => self.v4.as_ref(),
            IpAddr::V6(_) => self.v6.as_ref(),
        }
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no socket of the destination's family is bound",
            )
        })?;
        socket.send_to(bytes, to).await
    }
}

/// Bind one UDP socket, IPv6-only when the family asks for it.
fn bind_socket(address: SocketAddr, only_v6: bool) -> anyhow::Result<UdpSocket> {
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
    let std_socket: std::net::UdpSocket = socket.into();
    Ok(UdpSocket::from_std(std_socket)?)
}
