//! The `MeshLAN` daemon library.
//!
//! The binary in `main.rs` is a thin wrapper around these modules; the
//! integration tests drive them directly with a mock interface.

pub mod config;
pub mod daemon;
pub mod keys;
pub mod logging;
pub mod metrics;
pub mod platform;
mod pool;
pub mod transport;
