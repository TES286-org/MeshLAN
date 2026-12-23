//! The `MeshLAN` daemon.

use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};

use mlan::{config, daemon, keys, logging};

/// Link Ethernet segments on different hosts into one layer-2 network
/// over a single UDP port.
#[derive(Debug, Parser)]
#[command(name = "mlan", version, about)]
struct Cli {
    /// The subcommand to run.
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the daemon with a configuration file.
    Run {
        /// Path to the configuration file.
        #[arg(short, long)]
        config: PathBuf,
        /// Log at debug level, including per-packet drop reasons.
        #[arg(short, long)]
        verbose: bool,
    },
    /// Generate a key file for this node and print the peer stanza.
    #[command(name = "genkey")]
    GenKey {
        /// Path of the key file to write.
        #[arg(short, long)]
        output: PathBuf,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Run { config, verbose } => {
            logging::init(verbose);
            let loaded = config::load(&config)?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("building the async runtime")?;
            runtime.block_on(daemon::run(loaded.config, loaded.secrets))
        }
        Command::GenKey { output } => {
            let parts = keys::generate(&output)?;
            parts.print_peer_stanza()?;
            println!("# key file written to {}", output.display());
            Ok(())
        }
    }
}
