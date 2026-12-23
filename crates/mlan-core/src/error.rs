//! Errors returned by the protocol library.

use thiserror::Error;

/// Every fallible operation of the crate returns this type.
#[derive(Debug, Error)]
pub enum Error {
    /// A byte slice did not hold a well-formed value.
    #[error("malformed value: {0}")]
    Malformed(&'static str),
    /// A cryptographic operation failed verification.
    #[error("crypto verification failed: {0}")]
    Crypto(&'static str),
    /// The configuration is unusable.
    #[error("invalid configuration: {0}")]
    Config(&'static str),
    /// An error surfaced by a cryptographic crate.
    #[error(transparent)]
    CryptoLib(#[from] Box<dyn std::error::Error + Send + Sync>),
}

impl Error {
    /// Build a [`Error::Malformed`].
    pub fn malformed(msg: &'static str) -> Self {
        Error::Malformed(msg)
    }

    /// Build an [`Error::Crypto`].
    pub fn crypto(msg: &'static str) -> Self {
        Error::Crypto(msg)
    }

    /// Build an [`Error::Config`].
    pub fn config(msg: &'static str) -> Self {
        Error::Config(msg)
    }
}
