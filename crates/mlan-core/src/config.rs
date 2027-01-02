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
    /// The overlay MTU; `0` derives it from the underlay MTU, and a
    /// value above the derived one enables the giant mode.
    pub mtu: u16,
    /// Whether the interface runs with the virtio net header and the
    /// offloads it enables; see `docs/CONFIGURATION.md`.
    pub offload: bool,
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
    /// The local addresses the UDP sockets bind, one per address family
    /// at most: an IPv4 entry and an IPv6 entry name a dual-stack
    /// underlay. See `docs/CONFIGURATION.md`.
    pub bind: Vec<IpAddr>,
    /// The local UDP port, shared by every socket of this network.
    pub port: u16,
    /// The MTU of the underlay path toward the peers.
    pub mtu: u16,
    /// Whether the underlay path merges the segments of a UDP-GSO
    /// datagram back into one, which the daemon's start-up probe
    /// decides. Giant frames travel only when it holds.
    pub giant: bool,
    /// The parity profile the giant path seals its bursts under: the
    /// adaptive mapping, no parity for a path whose loss rate never
    /// spends it, or the four-parity striped form for a lossy one.
    /// See `burst::ParityProfile` and `docs/CONFIGURATION.md`.
    pub parity: crate::burst::ParityProfile,
}

impl NodeConfig {
    /// The overlay interface MTU: the underlay MTU minus the largest
    /// header budget over the underlay addresses this node uses.
    ///
    /// The addresses in use are the bind addresses and the configured
    /// peer endpoints; one interface serves every peer, so the family
    /// with the largest budget sets the MTU for all of them. With the
    /// interface offloads on, the budget grows by the marker and the
    /// virtio net header a marked packet carries. When
    /// `interface.mtu` is set, it overrides this value instead.
    pub fn overlay_mtu(&self) -> u16 {
        let budget = self
            .header_budget_in_use()
            .unwrap_or(crate::OVERLAY_HEADER_BUDGET_V4);
        self.underlay.mtu.saturating_sub(budget)
    }

    /// The largest overlay MTU the giant path serves: the largest
    /// sealed burst one underlay family in use accepts, minus what
    /// the frame's own header spends. A giant packet travels as a
    /// segmented burst — see `burst` — whose parity segments under the
    /// configured profile and per-segment headers shrink the budget
    /// the frame payload fills; the stride the underlay MTU leaves
    /// sets how much they cost. A path without parity serves the
    /// widest cap; the four-parity profile the narrowest.
    /// The giant headroom keeps the largest merged datagram below the
    /// 16-bit length boundary, where aggregation layers between the
    /// two ends refuse datagrams silently. See `GIANT_PATH_HEADROOM`
    /// and `burst::layout`.
    pub fn giant_overlay_mtu(&self) -> u16 {
        let datagram_budget = usize::from(crate::MAX_IP_DATAGRAM - crate::GIANT_PATH_HEADROOM);
        let mut cap = None;
        for addr in self.underlay_addresses() {
            let headers: u16 = match addr {
                IpAddr::V4(_) => 20 + 8,
                IpAddr::V6(_) => 40 + 8,
            };
            let stride = self.underlay.mtu.saturating_sub(headers);
            let budget = crate::burst::sealed_budget(
                stride,
                datagram_budget.saturating_sub(usize::from(headers)),
                self.underlay.parity,
            );
            // The offload form spends the most over the frame payload:
            // the marker, the virtio net header, the `EtherType`, and
            // the tag.
            let family_cap = u16::try_from(budget.saturating_sub(29)).unwrap_or(0);
            cap = Some(cap.map_or(family_cap, |cap: u16| cap.min(family_cap)));
        }
        cap.unwrap_or(0)
    }

    /// The largest header budget over the underlay addresses this node
    /// uses, with the interface offloads adding the marker and the
    /// virtio net header to it.
    fn header_budget_in_use(&self) -> Option<u16> {
        self.underlay_addresses()
            .map(|addr| self.header_budget(addr))
            .max()
    }

    /// The header budget of one underlay address under this
    /// configuration's offload setting.
    fn header_budget(&self, addr: IpAddr) -> u16 {
        if self.interface.offload {
            match addr {
                IpAddr::V4(_) => crate::OFFLOAD_OVERLAY_HEADER_BUDGET_V4,
                IpAddr::V6(_) => crate::OFFLOAD_OVERLAY_HEADER_BUDGET_V6,
            }
        } else {
            crate::underlay_header_budget(addr)
        }
    }

    /// The underlay addresses this node uses: its bind addresses plus
    /// the configured peer endpoints.
    fn underlay_addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.underlay.bind.iter().copied().chain(
            self.peers
                .iter()
                .filter_map(|peer| peer.endpoint.map(|endpoint| endpoint.ip())),
        )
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

    /// How long a session stays valid for receive after the handshake
    /// that replaced it: the peer's full retry budget plus the span to
    /// its next periodic handshake, so a rekey whose responses all
    /// crossed a lossy path keeps the replaced keys delivering until a
    /// later handshake lands. The engine retires the replaced session
    /// and its burst lane when the overlap elapses.
    pub fn receive_overlap(&self) -> Duration {
        self.handshake_period
            .saturating_add(self.retry_period.saturating_mul(self.retry_max))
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

impl IpNet {
    /// Whether `addr` falls inside the prefix.
    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self.addr, addr) {
            (IpAddr::V4(net), IpAddr::V4(host)) => {
                let a = u32::from(net);
                let b = u32::from(host);
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                a & mask == b & mask
            }
            (IpAddr::V6(net), IpAddr::V6(host)) => {
                let a = u128::from(net);
                let b = u128::from(host);
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                a & mask == b & mask
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn config(binds: Vec<IpAddr>, endpoints: Vec<Option<SocketAddr>>) -> NodeConfig {
        let peers = endpoints
            .into_iter()
            .map(|endpoint| PeerConfig {
                id: PeerId::default(),
                kem: Vec::new(),
                endpoint,
            })
            .collect();
        NodeConfig {
            interface: InterfaceConfig {
                name: "mlan0".into(),
                mac: None,
                mtu: 0,
                offload: false,
                addresses: Vec::new(),
            },
            underlay: UnderlayConfig {
                bind: binds,
                port: 4700,
                mtu: 1500,
                giant: false,
                parity: crate::burst::ParityProfile::Adaptive,
            },
            session: SessionConfig {
                handshake_period: Duration::from_secs(30),
                retry_period: Duration::from_secs(5),
                retry_max: 4,
            },
            peers,
        }
    }

    fn v4_endpoint() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4700)
    }

    fn v6_endpoint() -> SocketAddr {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 4700)
    }

    #[test]
    fn an_ipv4_underlay_budgets_the_v4_headers() {
        let config = config(
            vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)],
            vec![Some(v4_endpoint())],
        );
        assert_eq!(config.overlay_mtu(), 1500 - 46);
    }

    #[test]
    fn a_prefix_covers_only_its_own_family_and_length() {
        let net = |addr: IpAddr, prefix: u8| IpNet { addr, prefix };
        let v4 = |bytes: [u8; 4]| IpAddr::V4(Ipv4Addr::from(bytes));
        let v6 = |bytes: [u16; 8]| IpAddr::V6(Ipv6Addr::from(bytes));
        assert!(net(v4([192, 168, 1, 1]), 24).contains(v4([192, 168, 1, 200])));
        assert!(!net(v4([192, 168, 1, 1]), 24).contains(v4([192, 168, 2, 1])));
        assert!(net(v4([192, 168, 1, 1]), 32).contains(v4([192, 168, 1, 1])));
        assert!(net(v4([192, 168, 1, 1]), 0).contains(v4([203, 0, 113, 9])));
        assert!(!net(v4([192, 168, 1, 1]), 24).contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        let link_local = v6([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
        assert!(net(link_local, 64).contains(v6([0xfe80, 0, 0, 0, 0, 0, 0, 0xdead])));
        assert!(!net(link_local, 64).contains(v6([0xfe81, 0, 0, 0, 0, 0, 0, 1])));
    }

    #[test]
    fn an_ipv6_underlay_budgets_the_larger_headers() {
        let config = config(
            vec![IpAddr::V6(Ipv6Addr::UNSPECIFIED)],
            vec![Some(v6_endpoint())],
        );
        assert_eq!(config.overlay_mtu(), 1500 - 66);
    }

    #[test]
    fn one_ipv6_peer_lowers_the_mtu_for_the_whole_interface() {
        let config = config(
            vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)],
            vec![Some(v4_endpoint()), Some(v6_endpoint())],
        );
        assert_eq!(config.overlay_mtu(), 1500 - 66);
    }

    #[test]
    fn a_dual_stack_bind_lowers_the_mtu() {
        let config = config(
            vec![
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ],
            Vec::new(),
        );
        assert_eq!(config.overlay_mtu(), 1500 - 66);
    }

    #[test]
    fn a_smaller_underlay_mtu_scales_the_result() {
        let mut config = config(vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)], Vec::new());
        config.underlay.mtu = 1400;
        assert_eq!(config.overlay_mtu(), 1400 - 46);
    }

    #[test]
    fn a_tiny_underlay_mtu_saturates_at_zero() {
        let mut config = config(vec![IpAddr::V6(Ipv6Addr::UNSPECIFIED)], Vec::new());
        config.underlay.mtu = 40;
        assert_eq!(config.overlay_mtu(), 0);
    }

    #[test]
    fn the_giant_cap_fits_the_largest_burst_under_the_ip_limit() {
        let mut config = config(
            vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)],
            vec![Some(v4_endpoint())],
        );
        config.interface.offload = true;
        let cap = config.giant_overlay_mtu();
        assert_eq!(cap, 60_955);
        let stride = 1500 - 28;
        // A full-MTU offload frame seals to the cap plus its own
        // header overhead, and the burst it travels as stays below
        // the 16-bit length boundary minus the giant headroom.
        let sealed = usize::from(cap) + 29;
        let layout = crate::burst::layout(sealed, stride, crate::burst::ParityProfile::Adaptive)
            .expect("the cap bursts");
        assert!(
            layout.burst_len + 28
                <= usize::from(crate::MAX_IP_DATAGRAM) - usize::from(crate::GIANT_PATH_HEADROOM)
        );
        // One byte more of MTU crosses the budget.
        let beyond =
            crate::burst::layout(sealed + 1, stride, crate::burst::ParityProfile::Adaptive)
                .expect("one more bursts too");
        assert!(
            beyond.burst_len + 28
                > usize::from(crate::MAX_IP_DATAGRAM) - usize::from(crate::GIANT_PATH_HEADROOM)
        );
    }

    #[test]
    fn the_giant_cap_of_the_v6_family_stays_below_the_ip_limit() {
        let mut v6 = config(
            vec![IpAddr::V6(Ipv6Addr::UNSPECIFIED)],
            vec![Some(v6_endpoint())],
        );
        v6.interface.offload = true;
        let cap = v6.giant_overlay_mtu();
        assert_eq!(cap, 60_115);
        let stride = 1500 - 48;
        let sealed = usize::from(cap) + 29;
        let layout = crate::burst::layout(sealed, stride, crate::burst::ParityProfile::Adaptive)
            .expect("the cap bursts");
        assert!(
            layout.burst_len + 48
                <= usize::from(crate::MAX_IP_DATAGRAM) - usize::from(crate::GIANT_PATH_HEADROOM)
        );
        // The smaller stride of the IPv6 underlay costs more headers,
        // so the v6 cap sits below the v4 one.
        let mut v4 = config(
            vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)],
            vec![Some(v4_endpoint())],
        );
        v4.interface.offload = true;
        assert!(v6.giant_overlay_mtu() < v4.giant_overlay_mtu());
    }

    #[test]
    fn the_parity_profile_moves_the_giant_cap() {
        // The parity the profile spends bounds the sealed packet: no
        // parity at all serves the widest cap, four parities the
        // narrowest, and the adaptive mapping sits between them.
        let mut none = config(
            vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)],
            vec![Some(v4_endpoint())],
        );
        none.interface.offload = true;
        none.underlay.parity = crate::burst::ParityProfile::None;
        let mut resilient = none.clone();
        resilient.underlay.parity = crate::burst::ParityProfile::Resilient;
        let mut adaptive = none.clone();
        adaptive.underlay.parity = crate::burst::ParityProfile::Adaptive;
        assert_eq!(adaptive.giant_overlay_mtu(), 60_955);
        assert!(none.giant_overlay_mtu() > 60_955);
        assert!(resilient.giant_overlay_mtu() < 60_955);
    }
}
