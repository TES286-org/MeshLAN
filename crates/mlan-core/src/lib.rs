//! `MeshLAN` protocol library.
//!
//! This crate implements the `MeshLAN` wire protocol: frame compression,
//! the handshake, the data protection, the neighbour cache, and the
//! engine that ties them together. It is pure: sockets, files, and
//! platform devices live in the `mlan` daemon crate.
//!
//! The specification lives in `docs/PROTOCOL.md` in the repository
//! root; the modules here follow it:
//!
//! - [`frame`] parses and builds Ethernet frames and their compressed
//!   form.
//! - [`burst`] segments a giant data packet into runs the underlay
//!   carries and recovers lost chunks from adaptive parity.
//! - [`arp`] and [`ndp`] answer ARP and NDP questions from the
//!   neighbour cache.
//! - [`wire`] encodes and decodes the two handshake messages.
//! - [`crypto`] holds the key material, the key derivation, and the
//!   AES-GCM data protection.
//! - [`session`] tracks the per-session traffic keys and the implicit
//!   nonce counters.
//! - [`engine`] drives everything: it consumes events and produces
//!   [`engine::Action`] values.

pub mod arp;
pub mod burst;
pub mod config;
pub mod crypto;
pub mod engine;
pub mod error;
pub mod frame;
pub mod ndp;
pub mod session;
pub mod wire;

pub use config::{InterfaceConfig, IpNet, NodeConfig, PeerConfig, SessionConfig, UnderlayConfig};
pub use crypto::{NodeSecrets, PeerKeys};
pub use engine::{Action, Engine, ReassemblyCounters};
pub use error::Error;

use std::net::IpAddr;

/// A MAC address on the overlay.
pub type Mac = [u8; 6];

/// A peer identity: an Ed25519 public key.
pub type PeerId = [u8; 32];

/// A handshake token: 32 random bytes that identify one attempt.
pub type Token = [u8; 32];

/// The broadcast MAC address.
pub const BROADCAST_MAC: Mac = [0xff; 6];

/// Bytes every data packet spends on headers over an IPv4 underlay:
/// the IP header, UDP, the `EtherType`, and the AES-GCM tag. See
/// `docs/PROTOCOL.md`.
pub const OVERLAY_HEADER_BUDGET_V4: u16 = 20 + 8 + 2 + 16;

/// Bytes every data packet spends on headers over an IPv6 underlay:
/// the larger IP header, UDP, the `EtherType`, and the AES-GCM tag.
pub const OVERLAY_HEADER_BUDGET_V6: u16 = 40 + 8 + 2 + 16;

/// The header budget of one underlay address: the IP header its family
/// spends, plus UDP, the `EtherType`, and the AES-GCM tag.
pub fn underlay_header_budget(addr: IpAddr) -> u16 {
    match addr {
        IpAddr::V4(_) => OVERLAY_HEADER_BUDGET_V4,
        IpAddr::V6(_) => OVERLAY_HEADER_BUDGET_V6,
    }
}

/// The largest one IP datagram of the underlay can be: the `Total
/// Length` field is 16 bits.
pub const MAX_IP_DATAGRAM: u16 = 65535;

/// Bytes the giant path keeps off the largest IP datagram. Layers
/// between the two ends — veth aggregation, merge offloads, further
/// encapsulation — commonly refuse a datagram that fills the whole
/// 16-bit length, and a refused giant datagram dies silently mid-path
/// where no probe of the two ends sees it. The headroom keeps the
/// giant overlay MTU away from that boundary; it costs a fraction of a
/// percent of super-frame size.
pub const GIANT_PATH_HEADROOM: u16 = 128;

/// The header budget of one underlay address for the offload form: the
/// IP header its family spends, UDP, the `EtherType`, the AES-GCM tag,
/// and the 11 bytes a frame with offload metadata adds to the
/// compressed form: the marker and the virtio net header.
pub const OFFLOAD_OVERLAY_HEADER_BUDGET_V4: u16 = OVERLAY_HEADER_BUDGET_V4 + 11;

/// The IPv6 form of the offload header budget.
pub const OFFLOAD_OVERLAY_HEADER_BUDGET_V6: u16 = OVERLAY_HEADER_BUDGET_V6 + 11;

/// The largest overlay MTU the giant path serves toward one underlay
/// family: the largest IP datagram minus the offload header budget and
/// the giant headroom, which bounds the frame a marked unicast packet
/// of the giant size reconstructs.
pub fn giant_frame_budget(addr: IpAddr) -> u16 {
    match addr {
        IpAddr::V4(_) => {
            MAX_IP_DATAGRAM.saturating_sub(OFFLOAD_OVERLAY_HEADER_BUDGET_V4 + GIANT_PATH_HEADROOM)
        }
        IpAddr::V6(_) => {
            MAX_IP_DATAGRAM.saturating_sub(OFFLOAD_OVERLAY_HEADER_BUDGET_V6 + GIANT_PATH_HEADROOM)
        }
    }
}

/// Sizes of the fixed parts of the wire protocol, in bytes.
pub mod sizes {
    /// Ed25519 public key (RFC 8032).
    pub const ED_PUB: usize = 32;
    /// Ed25519 signature (RFC 8032).
    pub const ED_SIG: usize = 64;
    /// X25519 public key (RFC 7748).
    pub const X25519_PUB: usize = 32;
    /// X25519 shared secret (RFC 7748).
    pub const X25519_SS: usize = 32;
    /// ML-KEM-768 encapsulation key (FIPS 203).
    pub const MLKEM_EK: usize = 1184;
    /// ML-KEM-768 ciphertext (FIPS 203).
    pub const MLKEM_CT: usize = 1088;
    /// ML-KEM-768 shared secret (FIPS 203).
    pub const MLKEM_SS: usize = 32;
    /// ML-KEM-768 decapsulation seed (FIPS 203).
    pub const MLKEM_SEED: usize = 64;
    /// Ed25519 signing seed.
    pub const ED_SEED: usize = 32;
    /// AES-256-GCM key.
    pub const AES_KEY: usize = 32;
    /// AES-256-GCM authentication tag.
    pub const AES_TAG: usize = 16;
    /// Handshake confirmation tag.
    pub const CONFIRM: usize = 16;
    /// Handshake token.
    pub const TOKEN: usize = 32;
    /// One of the two authentication tags an initiation carries: the
    /// address tag and the cookie tag.
    pub const HANDSHAKE_MAC: usize = 16;
    /// The return-routability cookie a responder hands an initiator.
    pub const COOKIE: usize = 16;
    /// The nonce that seals one cookie reply.
    pub const COOKIE_NONCE: usize = 12;
}
