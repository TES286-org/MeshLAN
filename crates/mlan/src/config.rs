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

/// One network as it appears in the TOML file: the sections a
/// `[[network]]` entry holds, or the whole file when it names a
/// single network at the top level.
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
    #[serde(default = "default_session")]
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
    /// The overlay MTU; `0` derives it from the underlay MTU, and a
    /// value above the derived one enables the giant mode.
    #[serde(default)]
    pub mtu: u16,
    /// Whether the interface runs with the virtio net header and its
    /// offloads: a TAP device in the virtio mode, checksum offload,
    /// and TSO super-frames. See `docs/CONFIGURATION.md`.
    #[serde(default)]
    pub offload: bool,
    /// The overlay addresses, written as `"address/prefix"`.
    #[serde(default)]
    pub addresses: Vec<String>,
}

/// `[underlay]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnderlaySection {
    /// The local addresses the sockets bind: one address for a
    /// single-family underlay, or a list with one IPv4 and one IPv6
    /// address for a dual-stack one.
    pub bind: BindInput,
    /// The local UDP port, shared by every socket of this network.
    pub port: u16,
    /// The MTU of the underlay path.
    pub mtu: u16,
    /// The parity profile the giant path seals its bursts under:
    /// `adaptive` by default, `none` for a path whose loss rate never
    /// spends the parity, `resilient` for a lossy one.
    #[serde(default)]
    pub parity: ParityInput,
}

/// The `parity` setting of `[underlay]`: the profile names the
/// configuration file spells.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ParityInput {
    /// The adaptive mapping: one, two, or four parities by burst size.
    #[default]
    Adaptive,
    /// No parity at all.
    None,
    /// The four-parity striped form at every count it covers.
    Resilient,
}

impl From<ParityInput> for mlan_core::burst::ParityProfile {
    fn from(input: ParityInput) -> Self {
        match input {
            ParityInput::Adaptive => mlan_core::burst::ParityProfile::Adaptive,
            ParityInput::None => mlan_core::burst::ParityProfile::None,
            ParityInput::Resilient => mlan_core::burst::ParityProfile::Resilient,
        }
    }
}

/// The `bind` setting accepts one address or a list of them.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum BindInput {
    /// One address: a single-family underlay.
    One(IpAddr),
    /// A list of addresses: one IPv4 and one IPv6 entry at most.
    Many(Vec<IpAddr>),
}

impl BindInput {
    /// The bind addresses in order.
    fn addresses(self) -> Vec<IpAddr> {
        match self {
            BindInput::One(addr) => vec![addr],
            BindInput::Many(addrs) => addrs,
        }
    }
}

/// `[keys]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysSection {
    /// Path to the key file written by `mlan genkey`.
    pub file: PathBuf,
}

/// `[session]`.
#[derive(Debug, Deserialize)]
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

/// The defaults of a missing `[session]` section: the documented
/// values, not the zeroed `Default` of the numeric fields — a zero
/// re-handshake interval would replace every session on every timer
/// tick.
fn default_session() -> SessionSection {
    SessionSection {
        handshake_period_secs: default_handshake_period(),
        retry_secs: default_retry_secs(),
        retry_max: default_retry_max(),
    }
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

/// `[metrics]`, at the top level of the file beside the network or
/// the network array: the address the daemon serves the counters of
/// every network on, in the Prometheus text format. A missing section
/// serves nothing.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsSection {
    /// The address to bind, `ip:port`. The counters name the peers by
    /// their public keys, so an operator binds a loopback address
    /// unless the scrapers sit on another host.
    pub bind: String,
}

/// The parsed configuration together with the loaded key material of
/// every network.
#[derive(Debug)]
pub struct Loaded {
    /// The networks, in file order. Each one is a separate overlay with
    /// its own interface, port, peers, and key material.
    pub networks: Vec<Network>,
    /// The address the daemon serves the metrics of every network on,
    /// from a top-level `[metrics]` section. `None` serves nothing.
    pub metrics: Option<SocketAddr>,
}

/// One network the daemon runs.
#[derive(Debug)]
pub struct Network {
    /// The engine configuration of this network.
    pub config: NodeConfig,
    /// The key material of this network.
    pub secrets: NodeSecrets,
}

/// Load and validate the daemon configuration and the key files of
/// its networks.
///
/// The file names one network at the top level or a `network` array of
/// them; both shapes carry the same sections. A top-level `[metrics]`
/// section belongs to neither shape and serves every network.
pub fn load(path: &Path) -> anyhow::Result<Loaded> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut value: toml::Value = toml::from_str(&text).context("parsing the configuration")?;
    let metrics = match value
        .as_table_mut()
        .and_then(|table| table.remove("metrics"))
    {
        None => None,
        Some(section) => {
            let bind: MetricsSection = section
                .try_into()
                .context("parsing the [metrics] section")?;
            Some(bind.bind.parse::<SocketAddr>().map_err(|error| {
                anyhow::anyhow!("metrics.bind {} is not ip:port: {error}", bind.bind)
            })?)
        }
    };
    let files: Vec<FileConfig> = match value.get("network") {
        Some(list) => {
            // A file that mixes the top-level sections with a network
            // array would silently drop the top-level ones; refuse it.
            if value.get("interface").is_some()
                || value.get("underlay").is_some()
                || value.get("keys").is_some()
            {
                bail!("the file names both top-level sections and a network array");
            }
            list.clone()
                .try_into()
                .context("parsing the network entries")?
        }
        None => vec![value
            .try_into()
            .context("parsing the single network at the top level")?],
    };
    let mut networks = Vec::with_capacity(files.len());
    for file in files {
        let key_path = resolve(path, &file.keys.file);
        let config = build(file, path)?;
        let secrets = load_keys(&key_path)?;
        networks.push(Network { config, secrets });
    }
    validate(&networks)?;
    Ok(Loaded { networks, metrics })
}

/// Check the network set as a whole: interface names and bound
/// sockets must not collide.
fn validate(networks: &[Network]) -> anyhow::Result<()> {
    if networks.is_empty() {
        bail!("the configuration defines no network");
    }
    let mut names = std::collections::HashSet::new();
    let mut sockets = std::collections::HashSet::new();
    for network in networks {
        if !names.insert(network.config.interface.name.clone()) {
            bail!(
                "two networks share the interface name {}",
                network.config.interface.name
            );
        }
        let port = network.config.underlay.port;
        for bind in &network.config.underlay.bind {
            let socket = SocketAddr::new(*bind, port);
            if !sockets.insert(socket) {
                bail!("two networks bind the same address: {socket}");
            }
        }
    }
    Ok(())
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

    let binds = file.underlay.bind.addresses();
    if binds.is_empty() {
        bail!("underlay.bind names no address");
    }
    if binds.iter().filter(|addr| addr.is_ipv4()).count() > 1
        || binds.iter().filter(|addr| addr.is_ipv6()).count() > 1
    {
        bail!("underlay.bind names more than one address of a family");
    }
    if file.session.handshake_period_secs == 0 {
        bail!("session.handshake_period_secs must not be zero");
    }
    if file.session.retry_secs == 0 {
        bail!("session.retry_secs must not be zero");
    }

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
        if let Some(endpoint) = &endpoint {
            let served = binds.iter().any(|bind| same_family(*bind, endpoint.ip()));
            if !served {
                bail!(
                    "peer endpoint {endpoint} needs a bind address of its family \
                     in underlay.bind"
                );
            }
        }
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
            offload: file.interface.offload,
            addresses,
        },
        underlay: UnderlayConfig {
            bind: binds,
            port: file.underlay.port,
            mtu: file.underlay.mtu,
            giant: false,
            parity: file.underlay.parity.into(),
        },
        session: SessionConfig {
            handshake_period: Duration::from_secs(file.session.handshake_period_secs),
            retry_period: Duration::from_secs(file.session.retry_secs),
            retry_max: file.session.retry_max,
        },
        peers,
    })
}

/// Whether two underlay addresses belong to the same family.
fn same_family(one: IpAddr, two: IpAddr) -> bool {
    one.is_ipv4() == two.is_ipv4()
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
    use std::fmt::Write as _;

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
        assert_eq!(loaded.networks.len(), 1);
        let config = &loaded.networks[0].config;
        assert_eq!(config.interface.name, "mlan0");
        assert_eq!(config.underlay.port, 4700);
        assert_eq!(config.peers.len(), 1);
        assert_eq!(
            config.peers[0].endpoint,
            Some("127.0.0.1:4701".parse().unwrap())
        );
        assert_eq!(
            config.interface.addresses,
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

    #[test]
    fn a_bind_list_parses_as_a_dual_stack_underlay() {
        let dir = std::env::temp_dir().join(format!("mlan-bind-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (config_path, _) = write_files(&dir);
        let text = std::fs::read_to_string(&config_path)
            .unwrap()
            .replace("bind = \"0.0.0.0\"", "bind = [\"0.0.0.0\", \"::\"]");
        std::fs::write(&config_path, text).unwrap();
        let loaded = load(&config_path).unwrap();
        let config = &loaded.networks[0].config;
        assert_eq!(
            config.underlay.bind,
            vec![
                "0.0.0.0".parse::<IpAddr>().unwrap(),
                "::".parse::<IpAddr>().unwrap()
            ]
        );
        assert_eq!(config.overlay_mtu(), 1500 - 66);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_parity_profile_parses_and_defaults_to_adaptive() {
        // The `[underlay]` parity setting spells the three profiles;
        // a file without it seals under the adaptive mapping.
        for (spelling, profile) in [
            ("adaptive", ParityInput::Adaptive),
            ("none", ParityInput::None),
            ("resilient", ParityInput::Resilient),
        ] {
            let dir =
                std::env::temp_dir().join(format!("mlan-parity-{spelling}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let (config_path, _) = write_files(&dir);
            let text = std::fs::read_to_string(&config_path).unwrap().replace(
                "mtu = 1500",
                &format!("mtu = 1500\nparity = \"{spelling}\""),
            );
            std::fs::write(&config_path, text).unwrap();
            let loaded = load(&config_path).unwrap();
            let config = &loaded.networks[0].config;
            assert_eq!(
                config.underlay.parity,
                mlan_core::burst::ParityProfile::from(profile)
            );
            std::fs::remove_dir_all(&dir).unwrap();
        }

        let dir = std::env::temp_dir().join(format!("mlan-parity-default-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (config_path, _) = write_files(&dir);
        let loaded = load(&config_path).unwrap();
        assert_eq!(
            loaded.networks[0].config.underlay.parity,
            mlan_core::burst::ParityProfile::Adaptive
        );
        let text = std::fs::read_to_string(&config_path)
            .unwrap()
            .replace("mtu = 1500", "mtu = 1500\nparity = \"turbo\"");
        std::fs::write(&config_path, text).unwrap();
        assert!(load(&config_path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn two_binds_of_one_family_are_rejected() {
        let dir = std::env::temp_dir().join(format!("mlan-bind-dup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (config_path, _) = write_files(&dir);
        let text = std::fs::read_to_string(&config_path)
            .unwrap()
            .replace("bind = \"0.0.0.0\"", "bind = [\"0.0.0.0\", \"127.0.0.1\"]");
        std::fs::write(&config_path, text).unwrap();
        assert!(load(&config_path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_endpoint_of_an_unbound_family_is_rejected() {
        let dir = std::env::temp_dir().join(format!("mlan-bind-fam-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (config_path, _) = write_files(&dir);
        let text = std::fs::read_to_string(&config_path)
            .unwrap()
            .replace("endpoint = \"127.0.0.1:4701\"", "endpoint = \"[::1]:4701\"");
        std::fs::write(&config_path, text).unwrap();
        let error = load(&config_path).unwrap_err();
        assert!(error
            .to_string()
            .contains("needs a bind address of its family"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Write a two-network file with distinct names, ports, and key
    /// files, and return its path.
    fn write_two_networks(dir: &std::path::Path) -> PathBuf {
        let mut text = String::new();
        for index in 1..=2 {
            let secrets = NodeSecrets::generate();
            std::fs::write(
                dir.join(format!("keys-{index}.toml")),
                format!(
                    "ed25519 = \"{}\"\nmlkem = \"{}\"\n",
                    hex::encode(secrets.signing_seed()),
                    hex::encode(secrets.kem_seed())
                ),
            )
            .unwrap();
            write!(
                text,
                "[[network]]\n[network.interface]\nname = \"mlan{index}\"\n\
                 addresses = [\"fe80::{index}/64\"]\n\
                 [network.underlay]\nbind = \"127.0.0.1\"\nport = {port}\nmtu = 1500\n\
                 [network.keys]\nfile = \"keys-{index}.toml\"\n\
                 [[network.peers]]\nid = \"{id}\"\nkem = \"{kem}\"\n\
                 endpoint = \"127.0.0.1:{peer_port}\"\n",
                port = 4700 + index,
                peer_port = 4710 + index,
                id = hex::encode(secrets.identity()),
                kem = hex::encode(secrets.kem_public()),
            )
            .unwrap();
        }
        let config_path = dir.join("mlan.toml");
        std::fs::write(&config_path, text).unwrap();
        config_path
    }

    #[test]
    fn a_network_array_parses_two_networks() {
        let dir = std::env::temp_dir().join(format!("mlan-multi-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = write_two_networks(&dir);
        let loaded = load(&config_path).unwrap();
        assert_eq!(loaded.networks.len(), 2);
        assert_eq!(loaded.networks[0].config.interface.name, "mlan1");
        assert_eq!(loaded.networks[1].config.interface.name, "mlan2");
        assert_eq!(loaded.networks[0].config.underlay.port, 4701);
        assert_eq!(loaded.networks[1].config.underlay.port, 4702);
        assert_ne!(
            loaded.networks[0].secrets.identity(),
            loaded.networks[1].secrets.identity()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn two_networks_sharing_an_interface_name_are_rejected() {
        let dir = std::env::temp_dir().join(format!("mlan-multi-name-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = write_two_networks(&dir);
        let text = std::fs::read_to_string(&config_path)
            .unwrap()
            .replace("name = \"mlan2\"", "name = \"mlan1\"");
        std::fs::write(&config_path, text).unwrap();
        let error = load(&config_path).unwrap_err();
        assert!(error.to_string().contains("share the interface name"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn two_networks_sharing_a_bind_are_rejected() {
        let dir = std::env::temp_dir().join(format!("mlan-multi-bind-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = write_two_networks(&dir);
        let text = std::fs::read_to_string(&config_path)
            .unwrap()
            .replace("port = 4702", "port = 4701");
        std::fs::write(&config_path, text).unwrap();
        let error = load(&config_path).unwrap_err();
        assert!(error.to_string().contains("bind the same address"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_empty_network_array_is_rejected() {
        let dir = std::env::temp_dir().join(format!("mlan-multi-empty-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("mlan.toml");
        std::fs::write(&config_path, "network = []\n").unwrap();
        let error = load(&config_path).unwrap_err();
        assert!(error.to_string().contains("defines no network"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_network_entry_rejects_an_unknown_field() {
        let dir = std::env::temp_dir().join(format!("mlan-multi-unk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = write_two_networks(&dir);
        let text = std::fs::read_to_string(&config_path)
            .unwrap()
            .replace("[network.underlay]", "[network.underlay]\nunknown = 3");
        std::fs::write(&config_path, text).unwrap();
        assert!(load(&config_path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mixing_top_level_sections_with_a_network_array_is_rejected() {
        let dir = std::env::temp_dir().join(format!("mlan-mixed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = write_two_networks(&dir);
        let text = std::fs::read_to_string(&config_path).unwrap().replacen(
            "[[network]]",
            "[interface]\nname = \"mlan0\"\n\n[[network]]",
            1,
        );
        std::fs::write(&config_path, text).unwrap();
        let error = load(&config_path).unwrap_err();
        assert!(error
            .to_string()
            .contains("names both top-level sections and a network array"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_session_section_takes_the_documented_defaults() {
        let dir = std::env::temp_dir().join(format!("mlan-sess-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (config_path, _) = write_files(&dir);
        let loaded = load(&config_path).unwrap();
        assert_eq!(
            loaded.networks[0].config.session.handshake_period,
            Duration::from_secs(30)
        );
        assert_eq!(
            loaded.networks[0].config.session.retry_period,
            Duration::from_secs(5)
        );
        assert_eq!(loaded.networks[0].config.session.retry_max, 4);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_zero_re_handshake_interval_is_rejected() {
        let dir = std::env::temp_dir().join(format!("mlan-sess-zero-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (config_path, _) = write_files(&dir);
        let text = std::fs::read_to_string(&config_path).unwrap().replacen(
            "[keys]",
            "[session]\nhandshake_period_secs = 0\n\n[keys]",
            1,
        );
        std::fs::write(&config_path, text).unwrap();
        let error = load(&config_path).unwrap_err();
        assert!(error.to_string().contains("must not be zero"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_metrics_section_serves_nothing() {
        let dir = std::env::temp_dir().join(format!("mlan-metrics-off-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (config_path, _) = write_files(&dir);
        let loaded = load(&config_path).unwrap();
        assert_eq!(loaded.metrics, None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_metrics_section_names_the_endpoint_address() {
        let dir = std::env::temp_dir().join(format!("mlan-metrics-on-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (config_path, _) = write_files(&dir);
        let text = std::fs::read_to_string(&config_path).unwrap()
            + "[metrics]\nbind = \"127.0.0.1:9130\"\n";
        std::fs::write(&config_path, text).unwrap();
        let loaded = load(&config_path).unwrap();
        assert_eq!(
            loaded.metrics,
            Some("127.0.0.1:9130".parse::<SocketAddr>().unwrap())
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_metrics_bind_that_is_no_address_is_rejected() {
        let dir = std::env::temp_dir().join(format!("mlan-metrics-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (config_path, _) = write_files(&dir);
        let text = std::fs::read_to_string(&config_path).unwrap() + "[metrics]\nbind = \"here\"\n";
        std::fs::write(&config_path, text).unwrap();
        let error = load(&config_path).unwrap_err();
        assert!(error.to_string().contains("metrics.bind"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_metrics_section_sits_beside_a_network_array() {
        let dir = std::env::temp_dir().join(format!("mlan-metrics-two-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = write_two_networks(&dir);
        let text = std::fs::read_to_string(&config_path).unwrap()
            + "[metrics]\nbind = \"127.0.0.1:9130\"\n";
        std::fs::write(&config_path, text).unwrap();
        let loaded = load(&config_path).unwrap();
        assert_eq!(loaded.networks.len(), 2);
        assert_eq!(
            loaded.metrics,
            Some("127.0.0.1:9130".parse::<SocketAddr>().unwrap())
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
