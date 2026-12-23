//! Configuration types shared by the engine and the daemon.
//!
//! The daemon parses these from TOML; the engine consumes them
//! directly. See `docs/CONFIGURATION.md` for the file format.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::{Mac, PeerId};

/// Everything the engine needs to know about this node.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// Overlay interface settings.
    pub interface: InterfaceConfig,
    /// Underlay UDP settings.
    pub underlay: UnderlayConfig,
    /// Handshake timing.
    pub session: SessionConfig,
    /// The peer whitelist, keyed by Ed25519 public key.
    pub peers: Vec<PeerConfig>,
}

/// Overlay interface settings.
#[derive(Debug, Clone)]
pub struct InterfaceConfig {
    /// The TAP device name.
    pub name: String,
    /// The overlay MAC; `None` lets the kernel pick one.
    pub mac: Option<Mac>,
    /// The overlay MTU; `0` derives it from the underlay MTU.
    pub mtu: u16,
    /// The overlay addresses this node declares to its peers.
    pub addresses: Vec<IpNet>,
}

impl InterfaceConfig {
    /// The addresses this node declares in handshakes.
    pub fn declared_addresses(&self) -> Vec<IpAddr> {
        self.addresses.iter().map(|net| net.addr).collect()
    }
}

/// Underlay settings.
#[derive(Debug, Clone)]
pub struct UnderlayConfig {
    /// The local address the UDP socket binds.
    pub bind: IpAddr,
    /// The local UDP port.
    pub port: u16,
    /// The MTU of the underlay path.
    pub mtu: u16,
}

impl UnderlayConfig {
    /// The largest Ethernet payload one data packet carries, given the
    /// header budget of the protocol: IP, UDP, EtherType, and the
    /// AES-GCM tag.
    pub fn overlay_mtu(&self) -> u16 {
        let header_budget = (20 + 8 + 2 + crate::sizes::AES_TAG) as u16;
        self.mtu.saturating_sub(header_budget)
    }
}

/// Handshake timing.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// The periodic re-handshake interval.
    pub handshake_period: Duration,
    /// Seconds between retries of a pending handshake.
    pub retry_period: Duration,
    /// Retries before a pending handshake is dropped.
    pub retry_max: u32,
}

impl SessionConfig {
    /// When the responder role re-handshakes: twice the period, which
    /// covers an initiator that died.
    pub fn responder_period(&self) -> Duration {
        self.handshake_period.saturating_mul(2)
    }
}

/// One whitelisted peer.
#[derive(Debug, Clone)]
pub struct PeerConfig {
    /// The peer's Ed25519 public key.
    pub id: PeerId,
    /// The peer's ML-KEM-768 encapsulation key, in wire bytes.
    pub kem: Vec<u8>,
    /// The peer's underlay address, if this node can initiate toward
    /// it.
    pub endpoint: Option<SocketAddr>,
}

/// An address with a prefix length, as written in the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    /// The address.
    pub addr: IpAddr,
    /// The prefix length.
    pub prefix: u8,
}
