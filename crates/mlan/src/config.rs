//! Configuration file parsing.
//!
//! The file format is documented in `docs/CONFIGURATION.md`. The
//! parser turns TOML into the [`NodeConfig`] the engine consumes.

use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context};
use serde::Deserialize;

use mlan_core::crypto::NodeSecrets;
use mlan_core::frame::parse_mac;
use mlan_core::{
    InterfaceConfig, IpNet, Mac, NodeConfig, PeerConfig, SessionConfig, UnderlayConfig,
};

/// The daemon configuration as it appears in the TOML file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    /// Overlay interface settings.
    pub interface: InterfaceSection,
    /// Underlay UDP settings.
    pub underlay: UnderlaySection,
    /// Key material location.
    pub keys: KeysSection,
    /// Handshake timing.
    #[serde(default)]
    pub session: SessionSection,
    /// The peer whitelist.
    #[serde(default)]
    pub peers: Vec<PeerSection>,
}

/// `[interface]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceSection {
    /// The TAP device name.
    pub name: String,
    /// The overlay MAC; an empty string lets the kernel pick one.
    #[serde(default)]
    pub mac: String,
    /// The overlay MTU; `0` derives it from the underlay MTU.
    #[serde(default)]
    pub mtu: u16,
    /// The overlay addresses, written as `"address/prefix"`.
    #[serde(default)]
    pub addresses: Vec<String>,
}

/// `[underlay]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnderlaySection {
    /// The local address the UDP socket binds.
    pub bind: IpAddr,
    /// The local UDP port.
    pub port: u16,
    /// The MTU of the underlay path.
    pub mtu: u16,
}

/// `[keys]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysSection {
    /// Path to the key file written by `mlan genkey`.
    pub file: PathBuf,
}

/// `[session]`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSection {
    /// The periodic re-handshake interval, in seconds.
    #[serde(default = "default_handshake_period")]
    pub handshake_period_secs: u64,
    /// Seconds between retries of a pending handshake.
    #[serde(default = "default_retry_secs")]
    pub retry_secs: u64,
    /// Retries before a pending handshake is dropped.
    #[serde(default = "default_retry_max")]
    pub retry_max: u32,
}

fn default_handshake_period() -> u64 {
    30
}

fn default_retry_secs() -> u64 {
    5
}

fn default_retry_max() -> u32 {
    4
}

/// `[[peers]]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerSection {
    /// The peer's Ed25519 public key in hex.
    pub id: String,
    /// The peer's ML-KEM-768 encapsulation key in hex.
    pub kem: String,
    /// The peer's underlay address as `ip:port`.
    #[serde(default)]
    pub endpoint: Option<String>,
}

/// The parsed configuration together with the loaded key material.
#[derive(Debug)]
pub struct Loaded {
    /// The engine configuration.
    pub config: NodeConfig,
    /// The node's key material.
    pub secrets: NodeSecrets,
}

/// Load and validate the daemon configuration and its key file.
pub fn load(path: &Path) -> anyhow::Result<Loaded> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let file: FileConfig = toml::from_str(&text).context("parsing the configuration")?;
    let key_path = resolve(path, &file.keys.file);
    let config = build(file, path)?;
    let secrets = load_keys(&key_path)?;
    Ok(Loaded { config, secrets })
}

/// Resolve the key file path against the configuration file's
/// directory when it is relative.
fn resolve(config_path: &Path, key_path: &Path) -> PathBuf {
    if key_path.is_absolute() {
        return key_path.to_path_buf();
    }
    config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(key_path)
}

fn build(file: FileConfig, path: &Path) -> anyhow::Result<NodeConfig> {
    let mac: Option<Mac> = if file.interface.mac.is_empty() {
        None
    } else {
        Some(
            parse_mac(&file.interface.mac)
                .with_context(|| format!("interface.mac in {}", path.display()))?,
        )
    };
    let addresses = file
        .interface
        .addresses
        .iter()
        .map(|text| parse_net(text))
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("interface.addresses in {}", path.display()))?;

    let mut peers = Vec::with_capacity(file.peers.len());
    for peer in &file.peers {
        let id = hex::decode(&peer.id)
            .map_err(|error| anyhow::anyhow!("peer id is not hex: {error}"))?;
        if id.len() != mlan_core::sizes::ED_PUB {
            bail!(
                "peer id must be {} hex characters",
                mlan_core::sizes::ED_PUB * 2
            );
        }
        let mut identity = [0u8; mlan_core::sizes::ED_PUB];
        identity.copy_from_slice(&id);
        let kem = hex::decode(&peer.kem)
            .map_err(|error| anyhow::anyhow!("peer kem is not hex: {error}"))?;
        if kem.len() != mlan_core::sizes::MLKEM_EK {
            bail!(
                "peer kem must be {} hex characters",
                mlan_core::sizes::MLKEM_EK * 2
            );
        }
        let endpoint = match &peer.endpoint {
            None => None,
            Some(text) => Some(text.parse::<SocketAddr>().map_err(|error| {
                anyhow::anyhow!("peer endpoint {text} is not ip:port: {error}")
            })?),
        };
        peers.push(PeerConfig {
            id: identity,
            kem,
            endpoint,
        });
    }

    Ok(NodeConfig {
        interface: InterfaceConfig {
            name: file.interface.name,
            mac,
            mtu: file.interface.mtu,
            addresses,
        },
        underlay: UnderlayConfig {
            bind: file.underlay.bind,
            port: file.underlay.port,
            mtu: file.underlay.mtu,
        },
        session: SessionConfig {
            handshake_period: Duration::from_secs(file.session.handshake_period_secs),
            retry_period: Duration::from_secs(file.session.retry_secs),
            retry_max: file.session.retry_max,
        },
        peers,
    })
}

/// Parse one `address/prefix` entry.
fn parse_net(text: &str) -> anyhow::Result<IpNet> {
    let (address, prefix) = text
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("{text} lacks a prefix length"))?;
    let addr: IpAddr = address
        .parse()
        .with_context(|| format!("{address} is not an IP address"))?;
    let prefix: u8 = prefix
        .parse()
        .with_context(|| format!("{prefix} is not a prefix length"))?;
    Ok(IpNet { addr, prefix })
}

/// The key file as it appears in TOML.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    /// The Ed25519 seed in hex.
    ed25519: String,
    /// The ML-KEM-768 decapsulation seed in hex.
    mlkem: String,
}

/// Load key material from a key file.
fn load_keys(path: &Path) -> anyhow::Result<NodeSecrets> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let file: KeyFile = toml::from_str(&text).context("parsing the key file")?;
    let ed25519 = hex::decode(&file.ed25519)
        .map_err(|error| anyhow::anyhow!("key file ed25519 is not hex: {error}"))?;
    let mlkem = hex::decode(&file.mlkem)
        .map_err(|error| anyhow::anyhow!("key file mlkem is not hex: {error}"))?;
    NodeSecrets::from_seeds(&ed25519, &mlkem)
        .map_err(|error| anyhow::anyhow!("key file: {error}"))
        .with_context(|| format!("key file {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_files(dir: &std::path::Path) -> (PathBuf, PathBuf) {
        let secrets = NodeSecrets::generate();
        let key_path = dir.join("keys.toml");
        std::fs::write(
            &key_path,
            format!(
                "ed25519 = \"{}\"\nmlkem = \"{}\"\n",
                hex::encode(secrets.signing_seed()),
                hex::encode(secrets.kem_seed())
            ),
        )
        .unwrap();
        let config_path = dir.join("mlan.toml");
        std::fs::write(
            &config_path,
            format!(
                "[interface]\nname = \"mlan0\"\naddresses = [\"fe80::1/64\"]\n\
                 [underlay]\nbind = \"0.0.0.0\"\nport = 4700\nmtu = 1500\n\
                 [keys]\nfile = \"keys.toml\"\n\
                 [[peers]]\nid = \"{}\"\nkem = \"{}\"\nendpoint = \"127.0.0.1:4701\"\n",
                hex::encode(secrets.identity()),
                hex::encode(secrets.kem_public())
            ),
        )
        .unwrap();
        (config_path, key_path)
    }

    #[test]
    fn loads_a_full_configuration() {
        let dir = std::env::temp_dir().join(format!("mlan-config-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (config_path, _) = write_files(&dir);
        let loaded = load(&config_path).unwrap();
        assert_eq!(loaded.config.interface.name, "mlan0");
        assert_eq!(loaded.config.underlay.port, 4700);
        assert_eq!(loaded.config.peers.len(), 1);
        assert_eq!(
            loaded.config.peers[0].endpoint,
            Some("127.0.0.1:4701".parse().unwrap())
        );
        assert_eq!(
            loaded.config.interface.addresses,
            vec![IpNet {
                addr: "fe80::1".parse().unwrap(),
                prefix: 64
            }]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_an_unknown_field() {
        let text = "[interface]\nname = \"x\"\n[underlay]\nbind = \"0.0.0.0\"\nport = 1\nmtu = 1500\nunknown = 3\n[keys]\nfile = \"k.toml\"\n";
        let result: Result<FileConfig, _> = toml::from_str(text);
        assert!(result.is_err());
    }
}
