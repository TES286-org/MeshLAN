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
//! - [`resolution`] answers ARP and NDP questions from the neighbour
//!   cache.
//! - [`wire`] encodes and decodes the two handshake messages.
//! - [`crypto`] holds the key material, the key derivation, and the
//!   AES-GCM data protection.
//! - [`session`] tracks the per-session traffic keys and the implicit
//!   nonce counters.
//! - [`engine`] drives everything: it consumes events and produces
//!   [`engine::Action`] values.

pub mod arp;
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
pub use engine::{Action, Engine};
pub use error::Error;

/// A MAC address on the overlay.
pub type Mac = [u8; 6];

/// A peer identity: an Ed25519 public key.
pub type PeerId = [u8; 32];

/// A handshake token: 32 random bytes that identify one attempt.
pub type Token = [u8; 32];

/// The broadcast MAC address.
pub const BROADCAST_MAC: Mac = [0xff; 6];

/// Bytes every data packet spends on headers: IPv4 20, UDP 8, the
/// `EtherType` 2, and the AES-GCM tag 16. See `docs/PROTOCOL.md`.
pub const OVERLAY_HEADER_BUDGET: u16 = 20 + 8 + 2 + 16;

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
}
