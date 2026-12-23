//! Logging setup.

use tracing_subscriber::EnvFilter;

/// Install the tracing subscriber: `RUST_LOG` when set, otherwise
/// `info`, or `debug` when the command line asks for verbose output.
///
/// The verbose level covers the engine's per-packet drop reasons, so
/// it must not cap the engine module below `debug`.
pub fn init(verbose: bool) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        let level = if verbose {
            "debug"
        } else {
            "info,mlan_core::engine=info"
        };
        EnvFilter::new(level)
    });
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
}
