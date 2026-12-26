//! The shared adaptation of the Windows fallback whose tunnel device
//! carries IP packets rather than Ethernet frames.
//!
//! The Windows layer opens the TAP adapter of the tap-windows6
//! driver — a real Ethernet device — and falls back to the Wintun
//! adapter, the layer-3 TUN driver of the `WireGuard` project, when
//! the driver is not installed. The overlay stays layer 2 everywhere
//! either way: the handshakes declare MACs and addresses, the data
//! packets carry Ethernet payloads, and the engine never handles a
//! bare IP packet. The Wintun device, however, hands the daemon bare
//! IP packets, so the fallback bridges the gap at the local edge, and
//! this module holds the shared half of that bridge.
//!
//! The way in, [`synthesize_frame`]: the fallback wraps every packet
//! the local kernel sends into the device with an Ethernet header. A
//! kernel with a layer-2 device would have resolved the next hop
//! first — the gateway of the route that covers the destination, or
//! the destination itself on a direct route — and addressed the frame
//! to that hop's MAC, so the adaptation does the same: the routes of
//! the local kernel that point at the device live in the [`Routes`]
//! this module provides, a platform watcher keeps them current, and
//! the next hop maps through the [`NeighborIndex`] the engine's
//! neighbour commands fill. A hop nothing declared takes the zero
//! MAC, which no peer owns: the engine drops the frame and starts
//! discovery, the documented lazy-establishment behaviour. A routed
//! next hop — `192.168.1.0/24 via fe80::abcd` — therefore reaches the
//! peer that declared `fe80::abcd`, which forwards the packet with
//! its destination intact. The way out, [`strip_frame`]: the fallback
//! removes the header from a frame the engine reconstructed before
//! the write onto the device. The interface MAC is [`synthetic_mac`]:
//! locally administered, stable for an unchanged configuration, and
//! declared in the handshakes. See `docs/ARCHITECTURE.md`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, RwLock};

use mlan_core::frame::{self, EthFrameView};
use mlan_core::{IpNet, Mac};

use super::NeighborCommand;

/// The neighbour facts of a layer-3 platform: the overlay address of
/// every peer, mapped to the MAC the peer declared.
///
/// The engine's neighbour commands keep the map current; the reader
/// consults it once per packet. A plain mutex serves both: the reader
/// holds it for one lookup, and handshakes change it rarely.
#[derive(Debug, Default)]
pub struct NeighborIndex {
    ips: Mutex<HashMap<IpAddr, Mac>>,
}

impl NeighborIndex {
    /// An empty index.
    pub fn new() -> Arc<NeighborIndex> {
        Arc::new(NeighborIndex::default())
    }

    /// Apply one neighbour command: install or replace one fact, or
    /// drop the fact an address carried.
    pub fn apply(&self, command: NeighborCommand) {
        match command {
            NeighborCommand::Install { ip, mac } => {
                self.ips
                    .lock()
                    .expect("the neighbour index")
                    .insert(ip, mac);
            }
            NeighborCommand::Remove { ip } => {
                self.ips.lock().expect("the neighbour index").remove(&ip);
            }
        }
    }

    /// The MAC a destination address resolves to, when the engine
    /// declared one.
    fn mac_of(&self, ip: IpAddr) -> Option<Mac> {
        self.ips
            .lock()
            .expect("the neighbour index")
            .get(&ip)
            .copied()
    }
}

/// One route of the local kernel that points at the packet device:
/// the destination prefix it covers, and the gateway it names when the
/// route is not direct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    /// The destination prefix the route covers.
    pub net: IpNet,
    /// The gateway the route names; `None` on a direct route.
    pub gateway: Option<IpAddr>,
}

/// The routes of the local kernel that point at the packet device.
///
/// A platform watcher reads them from the kernel and swaps a fresh
/// set in; the reader consults the set once per packet.
#[derive(Debug, Default)]
pub struct RouteTable {
    routes: Vec<Route>,
}

impl RouteTable {
    /// A table of the given routes.
    pub fn new(routes: Vec<Route>) -> RouteTable {
        RouteTable { routes }
    }

    /// The next hop toward a destination: the gateway of the most
    /// specific route that covers it, or the destination itself on a
    /// direct route. `None` when no route covers the destination.
    fn next_hop(&self, dst: IpAddr) -> Option<IpAddr> {
        self.routes
            .iter()
            .filter(|route| route.net.contains(dst))
            .max_by_key(|route| route.net.prefix)
            .map(|route| route.gateway.unwrap_or(dst))
    }
}

/// The route table the reader consults and the watcher replaces,
/// shared between the two.
#[derive(Debug, Default)]
pub struct Routes {
    table: RwLock<RouteTable>,
}

impl Routes {
    /// An empty table the watcher fills in.
    pub fn shared() -> Arc<Routes> {
        Arc::new(Routes::default())
    }

    /// Replace the whole table with a fresh dump.
    pub fn replace(&self, table: RouteTable) {
        *self.table.write().expect("the route table") = table;
    }

    /// The next hop toward a destination, in the table or — when the
    /// snapshot covers nothing, as a dump that has not landed yet or a
    /// route the kernel changed under the reader — the destination
    /// itself.
    fn next_hop(&self, dst: IpAddr) -> IpAddr {
        self.table
            .read()
            .expect("the route table")
            .next_hop(dst)
            .unwrap_or(dst)
    }
}

/// Synthesize one Ethernet frame for an IP packet the kernel handed
/// the device over.
///
/// The destination MAC of a unicast packet is the declared MAC of the
/// peer that owns the packet's next hop — the gateway of the route
/// that covers the destination, or the destination itself on a direct
/// route; a hop the engine declared nothing for takes the zero MAC,
/// which the engine routes nowhere and answers with discovery. A
/// multicast or broadcast destination takes the group MAC the address
/// maps to, so the engine carries the packet in its group form. The
/// source MAC is the local one the platform declared in its
/// handshakes.
pub fn synthesize_frame(
    routes: &Routes,
    index: &NeighborIndex,
    packet: &[u8],
    our_mac: Mac,
) -> Option<(Vec<u8>, frame::VnetHeader)> {
    let destination = destination_mac(routes, index, packet)?;
    let ethertype = match packet.first()? >> 4 {
        4 => frame::ETHERTYPE_IPV4,
        _ => frame::ETHERTYPE_IPV6,
    };
    let frame = frame::build(destination, our_mac, ethertype, packet);
    Some((frame, frame::VnetHeader::ZERO))
}

/// The destination MAC of one IP packet.
fn destination_mac(routes: &Routes, index: &NeighborIndex, packet: &[u8]) -> Option<Mac> {
    let version = packet.first()? >> 4;
    if version == 4 {
        let octets: [u8; 4] = packet.get(16..20)?.try_into().expect("four octets");
        let address = Ipv4Addr::from(octets);
        if address.is_broadcast() {
            return Some(mlan_core::BROADCAST_MAC);
        }
        if address.is_multicast() {
            return Some(ipv4_multicast_mac(address));
        }
    } else {
        let octets: [u8; 16] = packet.get(24..40)?.try_into().expect("sixteen octets");
        let address = Ipv6Addr::from(octets);
        if address.is_multicast() {
            return Some(ipv6_multicast_mac(address));
        }
    }
    let hop = routes.next_hop(ip_address(packet)?);
    index.mac_of(hop).or(Some([0, 0, 0, 0, 0, 0]))
}

/// The destination address of one IP packet.
fn ip_address(packet: &[u8]) -> Option<IpAddr> {
    if packet.first()? >> 4 == 4 {
        let octets: [u8; 4] = packet.get(16..20)?.try_into().expect("four octets");
        Some(IpAddr::V4(Ipv4Addr::from(octets)))
    } else {
        let octets: [u8; 16] = packet.get(24..40)?.try_into().expect("sixteen octets");
        Some(IpAddr::V6(Ipv6Addr::from(octets)))
    }
}

/// The multicast MAC of an IPv4 multicast address: `RFC 1112` section
/// 6.4 — `01:00:5e` and the low 23 bits of the address.
fn ipv4_multicast_mac(address: Ipv4Addr) -> Mac {
    let octets = address.octets();
    [0x01, 0x00, 0x5e, octets[1] & 0x7f, octets[2], octets[3]]
}

/// The multicast MAC of an IPv6 multicast address: `RFC 2464` section
/// 7 — `33:33` and the low 32 bits of the address.
fn ipv6_multicast_mac(address: Ipv6Addr) -> Mac {
    let octets = address.octets();
    [0x33, 0x33, octets[12], octets[13], octets[14], octets[15]]
}

/// Strip the Ethernet header from a frame the engine reconstructed,
/// for a write onto a layer-3 device. Returns the IP packet, or `None`
/// for a frame that carries no IP packet: neighbour-discovery replies
/// never leave a layer-3 device, because no request can arrive over
/// one to trigger them.
pub fn strip_frame(frame_bytes: &[u8]) -> Option<&[u8]> {
    let view: EthFrameView<'_> = frame::parse(frame_bytes)?;
    match view.ethertype {
        frame::ETHERTYPE_IPV4 | frame::ETHERTYPE_IPV6 => {
            Some(frame::trim_payload(view.ethertype, view.payload))
        }
        _ => None,
    }
}

/// The MAC a layer-3 platform declares: the configured one, or a
/// locally administered address derived from the interface name and
/// the first declared overlay address, stable across restarts of an
/// unchanged configuration.
pub fn synthetic_mac(name: &str, addresses: &[IpNet]) -> Mac {
    let mut seed: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in name.as_bytes().iter().chain(
        addresses
            .first()
            .map(|net| net.addr)
            .map(|addr| match addr {
                IpAddr::V4(address) => address.octets().to_vec(),
                IpAddr::V6(address) => address.octets().to_vec(),
            })
            .unwrap_or_default()
            .iter(),
    ) {
        seed ^= u64::from(*byte);
        seed = seed.wrapping_mul(0x1000_0000_01b3);
    }
    let bytes = seed.to_be_bytes();
    [0x02, bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index_with(ip: IpAddr, mac: Mac) -> Arc<NeighborIndex> {
        let index = NeighborIndex::new();
        index.apply(NeighborCommand::Install { ip, mac });
        index
    }

    /// The routes of a plain point-to-point device: every destination is
    /// on-link, so the next hop is the destination itself.
    fn direct_routes() -> Arc<Routes> {
        let routes = Routes::shared();
        routes.replace(RouteTable::new(Vec::new()));
        routes
    }

    fn v4_packet(dst: [u8; 4]) -> Vec<u8> {
        let mut packet = vec![0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0];
        packet.extend_from_slice(&[192, 0, 2, 1]);
        packet.extend_from_slice(&dst);
        packet
    }

    fn v6_packet(dst: [u8; 16]) -> Vec<u8> {
        let mut packet = vec![0x60u8, 0, 0, 0, 0, 20, 0, 6];
        packet.extend_from_slice(&[0xfe; 16]);
        packet.extend_from_slice(&dst);
        packet
    }

    const OUR_MAC: Mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const PEER_MAC: Mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

    #[test]
    fn a_known_unicast_destination_takes_the_peers_mac() {
        let index = index_with(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), PEER_MAC);
        let (frame, vnet) = synthesize_frame(
            &direct_routes(),
            &index,
            &v4_packet([192, 0, 2, 2]),
            OUR_MAC,
        )
        .expect("synthesizes");
        let view = frame::parse(&frame).expect("the frame parses");
        assert_eq!(view.dst, PEER_MAC);
        assert_eq!(view.src, OUR_MAC);
        assert_eq!(view.ethertype, frame::ETHERTYPE_IPV4);
        assert_eq!(vnet, frame::VnetHeader::ZERO);
    }

    #[test]
    fn an_unknown_unicast_destination_takes_the_zero_mac() {
        let index = NeighborIndex::new();
        let (frame, _) = synthesize_frame(
            &direct_routes(),
            &index,
            &v4_packet([198, 51, 100, 7]),
            OUR_MAC,
        )
        .expect("synthesizes");
        assert_eq!(
            frame::parse(&frame).expect("parses").dst,
            [0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn an_ipv6_packet_takes_the_v6_ethertype() {
        let index = index_with(
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2)),
            PEER_MAC,
        );
        let mut dst = [0u8; 16];
        dst[0] = 0xfe;
        dst[1] = 0x80;
        dst[15] = 2;
        let (frame, _) = synthesize_frame(&direct_routes(), &index, &v6_packet(dst), OUR_MAC)
            .expect("synthesizes");
        let view = frame::parse(&frame).expect("parses");
        assert_eq!(view.ethertype, frame::ETHERTYPE_IPV6);
        assert_eq!(view.dst, PEER_MAC);
    }

    #[test]
    fn a_v4_broadcast_takes_the_broadcast_mac() {
        let index = NeighborIndex::new();
        let (frame, _) = synthesize_frame(
            &direct_routes(),
            &index,
            &v4_packet([255, 255, 255, 255]),
            OUR_MAC,
        )
        .expect("synthesizes");
        assert!(frame::is_broadcast(
            &frame::parse(&frame).expect("parses").dst
        ));
    }

    #[test]
    fn a_v4_multicast_takes_the_rfc_1112_mac() {
        let index = NeighborIndex::new();
        let (frame, _) = synthesize_frame(
            &direct_routes(),
            &index,
            &v4_packet([224, 0, 0, 251]),
            OUR_MAC,
        )
        .expect("synthesizes");
        assert_eq!(
            frame::parse(&frame).expect("parses").dst,
            [0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]
        );
    }

    #[test]
    fn a_v6_multicast_takes_the_rfc_2464_mac() {
        let index = NeighborIndex::new();
        // A solicited-node address, ff02::1:ff00:2.
        let mut dst = [0u8; 16];
        dst[0] = 0xff;
        dst[1] = 0x02;
        dst[11] = 0x01;
        dst[12] = 0xff;
        dst[15] = 0x02;
        let (frame, _) = synthesize_frame(&direct_routes(), &index, &v6_packet(dst), OUR_MAC)
            .expect("synthesizes");
        assert_eq!(
            frame::parse(&frame).expect("parses").dst,
            [0x33, 0x33, 0xff, 0, 0, 0x02]
        );
    }

    #[test]
    fn a_short_packet_does_not_synthesize() {
        let index = NeighborIndex::new();
        let routes = Routes::shared();
        assert!(synthesize_frame(&routes, &index, &[], OUR_MAC).is_none());
        assert!(synthesize_frame(&routes, &index, &[0x45, 0], OUR_MAC).is_none());
    }

    #[test]
    fn strip_returns_the_ip_packet_of_a_reconstructed_frame() {
        let frame = frame::build(
            OUR_MAC,
            PEER_MAC,
            frame::ETHERTYPE_IPV4,
            &v4_packet([192, 0, 2, 2]),
        );
        assert_eq!(
            strip_frame(&frame),
            Some(v4_packet([192, 0, 2, 2]).as_slice())
        );
    }

    #[test]
    fn strip_rejects_a_non_ip_frame() {
        let frame = frame::build(OUR_MAC, PEER_MAC, frame::ETHERTYPE_ARP, b"arp");
        assert_eq!(strip_frame(&frame), None);
        let frame = frame::build(OUR_MAC, PEER_MAC, 0x1234, b"other");
        assert_eq!(strip_frame(&frame), None);
    }

    #[test]
    fn the_synthetic_mac_is_stable_and_locally_administered() {
        let addresses = vec![IpNet {
            addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            prefix: 24,
        }];
        let mac = synthetic_mac("mlan0", &addresses);
        assert_eq!(mac, synthetic_mac("mlan0", &addresses));
        assert_eq!(mac[0] & 0x03, 0x02);
        assert_ne!(mac, synthetic_mac("mlan1", &addresses));
    }

    #[test]
    fn a_removed_address_leaves_the_index() {
        let index = NeighborIndex::new();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        index.apply(NeighborCommand::Install { ip, mac: PEER_MAC });
        assert_eq!(index.mac_of(ip), Some(PEER_MAC));
        index.apply(NeighborCommand::Remove { ip });
        assert_eq!(index.mac_of(ip), None);
    }

    /// The route the operator wrote for a routed next hop:
    /// `192.168.1.0/24 via fe80::abcd dev mlan0`.
    fn routed_table() -> Arc<Routes> {
        let gateway = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xab, 0xcd));
        let routes = Routes::shared();
        routes.replace(RouteTable::new(vec![
            Route {
                net: IpNet {
                    addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)),
                    prefix: 24,
                },
                gateway: Some(gateway),
            },
            Route {
                net: IpNet {
                    addr: IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)),
                    prefix: 64,
                },
                gateway: None,
            },
        ]));
        routes
    }

    #[test]
    fn a_routed_destination_takes_the_gateway_peer() {
        // The peer declared the gateway's link-local address; the
        // packet's destination is behind the gateway. A kernel with a
        // layer-2 device would have addressed the frame to the
        // gateway's MAC and kept the destination in the payload.
        let gateway = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xab, 0xcd));
        let index = index_with(gateway, PEER_MAC);
        let (frame, _) = synthesize_frame(
            &routed_table(),
            &index,
            &v4_packet([192, 168, 1, 9]),
            OUR_MAC,
        )
        .expect("synthesizes");
        let view = frame::parse(&frame).expect("parses");
        assert_eq!(view.dst, PEER_MAC, "the frame goes to the gateway's peer");
        assert_eq!(view.ethertype, frame::ETHERTYPE_IPV4);
        // The payload keeps its own destination: the far side routes it.
        assert_eq!(view.payload[16..20], [192, 168, 1, 9]);
    }

    #[test]
    fn a_gateway_nobody_declared_takes_the_zero_mac() {
        // The route names a gateway no peer declared: the frame the
        // reader builds carries the zero MAC, and the engine drops it
        // and starts discovery.
        let routes = routed_table();
        let index = NeighborIndex::new();
        let (frame, _) = synthesize_frame(&routes, &index, &v4_packet([192, 168, 1, 9]), OUR_MAC)
            .expect("synthesizes");
        assert_eq!(
            frame::parse(&frame).expect("parses").dst,
            [0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn the_most_specific_route_wins() {
        // A host route over the routed network: the longer prefix names
        // the hop.
        let host_gateway = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
        let routes = Routes::shared();
        routes.replace(RouteTable::new(vec![
            Route {
                net: IpNet {
                    addr: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)),
                    prefix: 16,
                },
                gateway: None,
            },
            Route {
                net: IpNet {
                    addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7)),
                    prefix: 32,
                },
                gateway: Some(host_gateway),
            },
        ]));
        let index = index_with(host_gateway, PEER_MAC);
        let (frame, _) = synthesize_frame(&routes, &index, &v4_packet([192, 168, 1, 7]), OUR_MAC)
            .expect("synthesizes");
        assert_eq!(frame::parse(&frame).expect("parses").dst, PEER_MAC);
    }
}
