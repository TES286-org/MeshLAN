//! The engine: the protocol state machine.
//!
//! The engine owns every byte of protocol state — the peer table, the
//! sessions, the neighbour cache, the pending handshakes, and the
//! timers — and takes events in: underlay datagrams, TAP frames, and
//! clock ticks. It returns [`Action`] values that the daemon turns
//! into a UDP send, a TAP write, or a netlink neighbour replacement.
//! See `docs/ARCHITECTURE.md`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use tracing::{debug, info, trace};

use crate::crypto::{self, InitiatorSecrets, NodeSecrets, PeerKeys, ResponderSecrets, SessionKeys};
use crate::frame::{self, EthFrameView};
use crate::session::{Role, Session};
use crate::wire::{self, AddressList, CookieReply, Initiation, Response, ResponseFields};
use crate::{arp, ndp, sizes, Error, Mac, NodeConfig, PeerId, Token};

/// How many declared addresses a handshake may carry. The initiation
/// ends with its two authentication tags, and more addresses than this
/// would exceed a 1500-byte underlay datagram; see `docs/PROTOCOL.md`.
pub const MAX_DECLARED_ADDRESSES: usize = 10;

/// How long a discovery trigger stays quiet for the same destination,
/// so kernel retries do not cause handshake storms.
const DISCOVERY_LIMIT: Duration = Duration::from_secs(2);

/// How long a cookie serves the initiator that received it. The
/// responder keeps every cookie twice this long, so a cookie the
/// initiator still trusts verifies while it hands it back.
const COOKIE_TTL: Duration = Duration::from_secs(120);

/// How often the responder bakes a fresh cookie, at most. Within the
/// window the replies reuse the current cookie, so concurrent
/// initiators receive one that verifies.
const COOKIE_ROTATION: Duration = Duration::from_secs(60);

/// The most cookies the responder remembers. The rotation cadence and
/// the lifetime bound the ring, and this caps the memory a hostile
/// flood of bakes could reach.
const COOKIE_RING: usize = 4;

/// How many unverified initiations one source address may spend
/// before the responder demands its return routability.
const ALLOWANCE_BURST: u32 = 16;

/// How often one source address regains one spent initiation.
const ALLOWANCE_REFILL: Duration = Duration::from_millis(250);

/// How long a source address stays in the allowance map after its
/// last initiation, before the tick reclaims the entry.
const ALLOWANCE_IDLE: Duration = Duration::from_secs(30);

/// The most source addresses the allowance map holds. A flood of
/// rotating source addresses stops growing the map and falls silent.
const ALLOWANCE_CAP: usize = 4096;

/// The most unverified initiations the engine admits per second
/// across every source. The per-source allowance alone cannot bound a
/// flood that rotates its claimed sources.
const GLOBAL_UNVERIFIED_BUDGET: usize = 64;

/// How many data attempts from one endpoint may fail before the engine
/// stops decrypting from it. A spoofed-source packet that names a real
/// session costs the receiver a window's worth of failed tags per
/// packet; the penalty bounds that burn.
const DATA_FAILURES_BEFORE_PENALTY: u32 = 32;

/// How long an endpoint past its failure count stays penalised. The
/// window is a trade — the session's real traffic drops with the
/// spoofed — and a re-handshake ends it at once.
const DATA_PENALTY_PERIOD: Duration = Duration::from_secs(1);

/// Bytes the sealed unicast packet of one frame with `payload_len`
/// bytes and `vnet` offload metadata spends on the wire: the
/// `EtherType`, the tag, and — for a frame with metadata — the marker
/// and the virtio net header.
fn unicast_packet_len(payload_len: usize, vnet: &frame::VnetHeader) -> usize {
    payload_len
        + 2
        + sizes::AES_TAG
        + usize::from(!vnet.is_trivial()) * (1 + frame::VNET_HEADER_LEN)
}

/// Bytes the sealed group packet of one frame with `payload_len` bytes
/// and `vnet` offload metadata spends on the wire: the marker, the
/// destination MAC, the `EtherType`, the tag, and — for a frame with
/// metadata — the virtio net header.
fn group_packet_len(payload_len: usize, vnet: &frame::VnetHeader) -> usize {
    payload_len
        + 1
        + 6
        + 2
        + sizes::AES_TAG
        + usize::from(!vnet.is_trivial()) * frame::VNET_HEADER_LEN
}

/// Tokens the responder remembers, to suppress duplicate and replayed
/// initiations.
const TOKEN_CACHE_CAPACITY: usize = 512;

/// What the engine asks the daemon to do.
#[derive(Debug)]
pub enum Action {
    /// Send one datagram on the underlay socket.
    SendPacket {
        /// The destination: a peer's current endpoint.
        to: SocketAddr,
        /// The encoded packet.
        bytes: Vec<u8>,
    },
    /// Write one full Ethernet frame to the local TAP device.
    WriteFrame {
        /// The reconstructed frame.
        frame: Vec<u8>,
        /// The frame's offload metadata, for a TAP device in the
        /// virtio-net-header mode.
        vnet: crate::frame::VnetHeader,
    },
    /// Install or replace a permanent kernel neighbour entry.
    InstallNeighbor {
        /// The overlay address.
        ip: IpAddr,
        /// The MAC it resolves to.
        mac: Mac,
    },
    /// Remove the kernel neighbour entry an address carried, after a
    /// peer withdrew it in a later handshake.
    RemoveNeighbor {
        /// The overlay address.
        ip: IpAddr,
    },
}

/// The engine.
pub struct Engine {
    config: NodeConfig,
    secrets: NodeSecrets,
    our_mac: Mac,
    our_addresses: Vec<IpAddr>,
    peers: Vec<Peer>,
    mac_to_peer: HashMap<Mac, usize>,
    ip_to_mac: HashMap<IpAddr, Mac>,
    /// The underlay address of each peer, reversed, for the per-datagram
    /// dispatch. An entry maps to the peer that last roamed onto the
    /// address; the dispatch validates the entry before trusting it.
    endpoint_peers: HashMap<SocketAddr, usize>,
    /// The cookies this node handed out, and when each was baked.
    jar: CookieJar,
    /// The initiation allowance of each source the responder saw.
    allowance: HashMap<SocketAddr, Bucket>,
    /// When the engine last admitted an unverified initiation; the
    /// one-second budget over every source.
    unverified: VecDeque<Instant>,
    token_cache: TokenCache,
    discovery_limiter: HashMap<DiscoveryKey, Instant>,
    actions: Vec<Action>,
}

struct Peer {
    keys: PeerKeys,
    endpoint: Option<SocketAddr>,
    neighbor: Option<NeighborFacts>,
    session: Option<Session>,
    pending: Option<PendingInit>,
    /// The cookie this node holds from the peer, and when it arrived.
    cookie: Option<([u8; sizes::COOKIE], Instant)>,
    /// Consecutive data attempts from the endpoint that failed every
    /// counter candidate and parsed as no control message.
    data_failures: u32,
    /// While set, data attempts from the endpoint are skipped.
    penalty_until: Option<Instant>,
    rekey_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NeighborFacts {
    mac: Option<Mac>,
    addresses: Vec<IpAddr>,
}

struct PendingInit {
    secrets: InitiatorSecrets,
    message: Initiation,
    bytes: Vec<u8>,
    deadline: Instant,
    retries_left: u32,
}

/// The cookies a responder baked, newest last, each with its birth
/// time. A cookie tag verifies against any cookie still young enough,
/// so an initiator that received one just before a rotation finishes
/// its handshake.
#[derive(Debug, Default)]
struct CookieJar {
    cookies: VecDeque<([u8; sizes::COOKIE], Instant)>,
}

impl CookieJar {
    /// The cookie a cookie reply hands out, baking a fresh one when
    /// the current cookie aged past the rotation.
    fn bake(&mut self, identity: &PeerId, now: Instant) -> [u8; sizes::COOKIE] {
        let fresh = self
            .cookies
            .back()
            .is_none_or(|&(_, baked)| now.duration_since(baked) >= COOKIE_ROTATION);
        if fresh {
            let nonce = crypto::fresh_cookie_nonce();
            let cookie = crypto::bake_cookie(identity, &nonce);
            self.cookies.push_back((cookie, now));
            while self.cookies.len() > COOKIE_RING {
                self.cookies.pop_front();
            }
        }
        self.cookies
            .back()
            .map(|&(cookie, _)| cookie)
            .expect("the jar baked or kept a cookie")
    }

    /// Whether the cookie tag of a message carries a cookie this jar
    /// baked: the HMAC of the message under a live cookie. The newest
    /// cookie comes first, and the check stops at the first cookie past
    /// its lifetime — every older one is older still.
    fn verifies(&self, tag: &[u8; sizes::HANDSHAKE_MAC], message: &[u8], now: Instant) -> bool {
        if tag.iter().all(|byte| *byte == 0) {
            return false;
        }
        self.cookies
            .iter()
            .rev()
            .take_while(|entry| now.duration_since(entry.1) < 2 * COOKIE_TTL)
            .any(|entry| crypto::initiation_mac2(&entry.0, message) == *tag)
    }

    /// Drop the cookies an initiator has long forgotten.
    fn prune(&mut self, now: Instant) {
        self.cookies
            .retain(|&(_, baked)| now.duration_since(baked) < 2 * COOKIE_TTL);
    }
}

/// The initiation allowance of one source address: a token bucket.
#[derive(Debug)]
struct Bucket {
    tokens: u32,
    last_refill: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum DiscoveryKey {
    Mac(Mac),
    Ip(IpAddr),
}

struct TokenCache {
    seen: HashSet<Token>,
    order: VecDeque<Token>,
}

impl TokenCache {
    fn new() -> Self {
        TokenCache {
            seen: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn insert(&mut self, token: Token) {
        if self.seen.insert(token) {
            self.order.push_back(token);
            if self.order.len() > TOKEN_CACHE_CAPACITY {
                if let Some(old) = self.order.pop_front() {
                    self.seen.remove(&old);
                }
            }
        }
    }

    fn contains(&self, token: &Token) -> bool {
        self.seen.contains(token)
    }
}

impl Engine {
    /// Build an engine from validated configuration and key material.
    ///
    /// `our_mac` is the MAC of the local overlay interface; the daemon
    /// reads it from the TAP device it created.
    pub fn new(config: NodeConfig, secrets: NodeSecrets, our_mac: Mac) -> Result<Engine, Error> {
        if config.interface.addresses.len() > MAX_DECLARED_ADDRESSES {
            return Err(Error::config(
                "more declared addresses than one handshake can carry",
            ));
        }
        let our_id = secrets.identity();
        let mut peers = Vec::with_capacity(config.peers.len());
        let mut ids = HashSet::new();
        let mut endpoint_peers = HashMap::with_capacity(config.peers.len());
        for (idx, peer) in config.peers.iter().enumerate() {
            if peer.id == our_id {
                return Err(Error::config(
                    "the peer list contains this node's own identity",
                ));
            }
            if !ids.insert(peer.id) {
                return Err(Error::config("duplicate peer identity"));
            }
            let keys = PeerKeys::parse(&peer.id, &peer.kem, peer.endpoint)?;
            if let Some(endpoint) = peer.endpoint {
                endpoint_peers.insert(endpoint, idx);
            }
            peers.push(Peer {
                keys,
                endpoint: peer.endpoint,
                neighbor: None,
                session: None,
                pending: None,
                cookie: None,
                data_failures: 0,
                penalty_until: None,
                rekey_at: Instant::now(),
            });
        }
        Ok(Engine {
            our_addresses: config.interface.declared_addresses(),
            config,
            secrets,
            our_mac,
            peers,
            mac_to_peer: HashMap::new(),
            ip_to_mac: HashMap::new(),
            endpoint_peers,
            jar: CookieJar::default(),
            allowance: HashMap::new(),
            unverified: VecDeque::new(),
            token_cache: TokenCache::new(),
            discovery_limiter: HashMap::new(),
            actions: Vec::new(),
        })
    }

    /// This node's identity key.
    pub fn identity(&self) -> PeerId {
        self.secrets.identity()
    }

    /// This node's declared MAC.
    pub fn our_mac(&self) -> Mac {
        self.our_mac
    }

    /// Whether a session with the given peer is established.
    pub fn session_established(&self, peer: &PeerId) -> bool {
        self.peer(peer).is_some_and(|p| p.session.is_some())
    }

    /// The endpoint this node currently sends to for the given peer.
    pub fn endpoint_of(&self, peer: &PeerId) -> Option<SocketAddr> {
        self.peer(peer).and_then(|p| p.endpoint)
    }

    /// The neighbour facts declared by the given peer.
    pub fn neighbor_of(&self, peer: &PeerId) -> Option<(Option<Mac>, Vec<IpAddr>)> {
        self.peer(peer).map(|p| match &p.neighbor {
            Some(facts) => (facts.mac, facts.addresses.clone()),
            None => (None, Vec::new()),
        })
    }

    fn peer(&self, peer: &PeerId) -> Option<&Peer> {
        self.peers.iter().find(|p| &p.keys.id == peer)
    }

    /// Handle one underlay datagram.
    ///
    /// The datagram decrypts in place: a data packet's bytes hold
    /// the plaintext once its session accepts them, and a control
    /// packet keeps its bytes — every candidate's tag rejected them,
    /// and the cipher touches nothing it rejects. The caller hands
    /// over its buffer for good; nothing reads the datagram after
    /// this.
    pub fn on_udp_packet(&mut self, now: Instant, from: SocketAddr, bytes: &mut [u8]) {
        // The ciphertext of a data packet is uniform, so its first byte
        // can collide with a control discriminator. A packet from the
        // address a session runs with is therefore decrypted as data
        // first; a rekey initiation arrives from that same address,
        // and only a data attempt that fails every counter candidate
        // falls through to control parsing.
        let Some(idx) = self.peer_by_endpoint(from) else {
            self.dispatch_control(now, from, bytes);
            return;
        };
        // An endpoint past its failure count sits out its penalty
        // window: the data attempt is skipped, and the control parse
        // still runs, so a re-handshake still lands and ends the
        // penalty.
        if self.penalty_engaged(idx, now) {
            self.dispatch_control(now, from, bytes);
            return;
        }
        if self.try_deliver_data(idx, bytes) {
            self.clear_data_failures(idx);
            return;
        }
        if is_control_discriminator(bytes) {
            self.dispatch_control(now, from, bytes);
            return;
        }
        self.note_data_failure(idx, now);
    }

    /// The peer a datagram from `from` belongs to, when that peer
    /// holds a session. The endpoint map answers the common case in
    /// one lookup; its entry names the peer that last roamed onto the
    /// address, so a stale entry falls back to the walk.
    fn peer_by_endpoint(&self, from: SocketAddr) -> Option<usize> {
        if let Some(&idx) = self.endpoint_peers.get(&from) {
            let peer = &self.peers[idx];
            if peer.endpoint == Some(from) && peer.session.is_some() {
                return Some(idx);
            }
        }
        self.peers
            .iter()
            .position(|p| p.endpoint == Some(from) && p.session.is_some())
    }

    /// Record a peer's new endpoint in the dispatch map.
    fn set_endpoint(&mut self, idx: usize, from: SocketAddr) {
        if let Some(old) = self.peers[idx].endpoint {
            if self
                .endpoint_peers
                .get(&old)
                .is_some_and(|&mapped| mapped == idx)
            {
                self.endpoint_peers.remove(&old);
            }
        }
        self.peers[idx].endpoint = Some(from);
        self.endpoint_peers.insert(from, idx);
    }

    /// Route a packet by its first byte as a control message.
    fn dispatch_control(&mut self, now: Instant, from: SocketAddr, bytes: &[u8]) {
        match bytes.first() {
            Some(&wire::MSG_INITIATION) => self.on_initiation(now, from, bytes),
            Some(&wire::MSG_RESPONSE) => self.on_response(now, from, bytes),
            Some(&wire::MSG_COOKIE_REPLY) => self.on_cookie_reply(now, from, bytes),
            _ => trace!("drop: neither a parsable control message nor decryptable data"),
        }
    }

    /// Handle one Ethernet frame from the local TAP device, with the
    /// offload metadata the platform layer read alongside it.
    ///
    /// A frame whose data packet fits the underlay path — or the giant
    /// budget when the underlay merges datagrams — travels as one
    /// packet. A GSO super-frame on a path without the giant budget
    /// travels as the sub-frames the splitter builds, which the
    /// receiving kernel merges back with its receive offload. A frame
    /// beyond both budgets and without GSO metadata is dropped: it
    /// would need IP fragmentation on the underlay.
    pub fn on_tap_frame(&mut self, now: Instant, frame_bytes: &[u8], vnet: frame::VnetHeader) {
        let Some(eth) = frame::parse(frame_bytes) else {
            debug!("drop: short frame from the TAP device");
            return;
        };
        if eth.ethertype < frame::MIN_ETHERTYPE {
            debug!("drop: 802.3 length framing never enters the protocol");
            return;
        }
        if eth.dst == self.our_mac {
            trace!("drop: frame addressed to this node's own MAC");
            return;
        }
        if self.mac_to_peer.contains_key(&eth.src) {
            // Split horizon: a frame whose source MAC belongs to a
            // remote peer came back through the local kernel — a
            // bridge the operator built reflects overlay frames onto
            // the device again. Carrying it would loop the flood, so
            // every such frame dies here.
            trace!("drop: frame reflected back by the local kernel");
            return;
        }
        // Ethernet padding and any trailing FCS never cross the
        // underlay when the carried protocol states its length. A GSO
        // super-frame keeps its whole payload: its IP length describes
        // one segment, not the super-frame.
        let payload = if vnet.is_gso() {
            eth.payload
        } else {
            frame::trim_payload(eth.ethertype, eth.payload)
        };
        let eth = EthFrameView { payload, ..eth };
        if frame::is_group_address(&eth.dst) {
            self.on_group_frame(now, &eth, vnet);
            return;
        }
        let Some(&idx) = self.mac_to_peer.get(&eth.dst) else {
            debug!(
                dst = frame::format_mac(&eth.dst),
                "drop: no neighbour owns the destination MAC; starting discovery"
            );
            self.trigger_discovery(now, DiscoveryKey::Mac(eth.dst));
            return;
        };
        if self.peers[idx].session.is_none() {
            debug!(
                peer = hex::encode(self.peers[idx].keys.id),
                "drop: no session yet; initiating"
            );
            self.initiate(idx, now);
            return;
        }
        let Some(to) = self.peers[idx].endpoint else {
            trace!("drop: session without an endpoint");
            return;
        };
        let packet_len = unicast_packet_len(eth.payload.len(), &vnet);
        if self.fits_wire(to, packet_len) {
            let Some(session) = self.peers[idx].session.as_mut() else {
                return;
            };
            let packet = session.seal_frame(eth.ethertype, eth.payload, Some(vnet));
            debug!(
                dst = frame::format_mac(&eth.dst),
                to = %to,
                "data packet sealed for the underlay"
            );
            self.actions.push(Action::SendPacket { to, bytes: packet });
            return;
        }
        if !vnet.is_gso() {
            debug!(
                len = packet_len,
                to = %to,
                "drop: frame beyond the underlay budget without the giant path"
            );
            return;
        }
        // The super-frame cannot travel whole: split it into
        // sub-frames the path budget carries, each one a GSO segment.
        let max_frame = self.gso_sub_frame_len(to);
        let sub_frames = frame::split_gso_frame(frame_bytes, &vnet, max_frame);
        if sub_frames.is_empty() {
            debug!(to = %to, "drop: GSO frame too large for one sub-frame");
            return;
        }
        let Some(session) = self.peers[idx].session.as_mut() else {
            return;
        };
        debug!(
            dst = frame::format_mac(&eth.dst),
            to = %to,
            count = sub_frames.len(),
            "GSO frame split for the underlay"
        );
        for (sub_frame, sub_vnet) in sub_frames {
            let Some(eth) = frame::parse(&sub_frame) else {
                continue;
            };
            let payload = frame::trim_payload(eth.ethertype, eth.payload);
            let packet = session.seal_frame(eth.ethertype, payload, Some(sub_vnet));
            self.actions.push(Action::SendPacket { to, bytes: packet });
        }
    }

    /// The largest sub-frame one GSO split builds toward `to`: the
    /// path budget minus the 15 bytes the marked packet adds over its
    /// frame.
    fn gso_sub_frame_len(&self, to: SocketAddr) -> usize {
        let headers = match to.ip() {
            IpAddr::V4(_) => 20 + 8,
            IpAddr::V6(_) => 40 + 8,
        };
        usize::from(self.config.underlay.mtu)
            .saturating_sub(headers)
            .saturating_sub(15)
    }

    /// Handle a new MAC address on the local interface.
    ///
    /// The platform layer watches the interface and reports a MAC that
    /// changed under the daemon — udev's link policy rewrites the
    /// freshly created address of a TAP device, and an operator may
    /// set one at any time. The new MAC must reach the peers, so the
    /// engine declares it again by starting a handshake with every
    /// peer that holds a session; until that handshake completes, the
    /// peers keep reconstructing frames with the previous MAC.
    pub fn on_mac_change(&mut self, now: Instant, mac: Mac) {
        if mac == self.our_mac {
            return;
        }
        info!(
            old = frame::format_mac(&self.our_mac),
            new = frame::format_mac(&mac),
            "overlay MAC changed; redeclaring to the peers"
        );
        self.our_mac = mac;
        for idx in 0..self.peers.len() {
            if self.peers[idx].session.is_some() {
                self.initiate(idx, now);
            }
        }
    }

    /// Advance timers: pending retries, retry expiry, and the periodic
    /// re-handshake. The tick also reclaims the state the return-routability
    /// machinery tracks: cookies an initiator has forgotten, allowance
    /// entries of sources gone quiet, and the one-second budget window.
    pub fn on_tick(&mut self, now: Instant) {
        for idx in 0..self.peers.len() {
            self.step_pending(idx, now);
            self.step_rekey(idx, now);
        }
        self.jar.prune(now);
        self.allowance
            .retain(|_, bucket| now.duration_since(bucket.last_refill) < ALLOWANCE_IDLE);
        while self
            .unverified
            .front()
            .is_some_and(|admitted| now.duration_since(*admitted) >= Duration::from_secs(1))
        {
            self.unverified.pop_front();
        }
    }

    /// Drain the actions the engine buffered, taking ownership of
    /// them.
    pub fn take_actions(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.actions)
    }

    /// Drain the actions the engine buffered into an iteration that
    /// leaves the buffer's capacity in place, for the daemon loop that
    /// drains after every event.
    pub fn drain_actions(&mut self) -> std::vec::Drain<'_, Action> {
        self.actions.drain(..)
    }

    fn step_pending(&mut self, idx: usize, now: Instant) {
        let mut retry = None;
        let mut expired = false;
        if let Some(pending) = self.peers[idx].pending.as_mut() {
            if now >= pending.deadline {
                if pending.retries_left > 0 {
                    pending.retries_left -= 1;
                    pending.deadline = now + self.config.session.retry_period;
                    retry = Some(pending.bytes.clone());
                } else {
                    expired = true;
                }
            }
        }
        if expired {
            debug!(
                peer = hex::encode(self.peers[idx].keys.id),
                "pending handshake expired; waiting for the next trigger"
            );
            self.peers[idx].pending = None;
        }
        if let Some(bytes) = retry {
            if let Some(to) = self.peers[idx].endpoint {
                self.actions.push(Action::SendPacket { to, bytes });
            }
        }
    }

    fn step_rekey(&mut self, idx: usize, now: Instant) {
        let due = self.peers[idx]
            .session
            .as_ref()
            .is_some_and(|_session| now >= self.peers[idx].rekey_at);
        if !due {
            return;
        }
        let period = match self.peers[idx].session.as_ref().map(|s| s.role) {
            Some(Role::Initiator) => self.config.session.handshake_period,
            _ => self.config.session.responder_period(),
        };
        self.peers[idx].rekey_at = now + period;
        self.initiate(idx, now);
    }

    fn on_group_frame(&mut self, now: Instant, eth: &EthFrameView<'_>, vnet: frame::VnetHeader) {
        // Neighbour discovery stays local: the handshake-declared
        // facts replace ARP and NDP, so those requests are answered
        // from the cache instead of flooding the overlay. Everything
        // else — any broadcast or multicast frame — travels.
        match eth.ethertype {
            frame::ETHERTYPE_ARP => {
                if let Some(request) = arp::parse_request(eth) {
                    let target = IpAddr::V4(request.target_ip);
                    if let Some(&mac) = self.ip_to_mac.get(&target) {
                        info!(ip = %target, "answering ARP from the neighbour cache");
                        self.actions.push(Action::WriteFrame {
                            frame: arp::build_reply(&request, mac),
                            vnet: frame::VnetHeader::ZERO,
                        });
                    } else {
                        debug!(ip = %target, "ARP for an unknown address; starting discovery");
                        self.trigger_discovery(now, DiscoveryKey::Ip(target));
                    }
                    return;
                }
            }
            frame::ETHERTYPE_IPV6 => {
                if let Some(ns) = ndp::parse_solicitation(eth) {
                    let target = IpAddr::V6(ns.target);
                    if let Some(&mac) = self.ip_to_mac.get(&target) {
                        info!(ip = %target, "answering NDP from the neighbour cache");
                        self.actions.push(Action::WriteFrame {
                            frame: ndp::build_advertisement(&ns, mac),
                            vnet: frame::VnetHeader::ZERO,
                        });
                    } else {
                        debug!(ip = %target, "NDP for an unknown address; starting discovery");
                        self.trigger_discovery(now, DiscoveryKey::Ip(target));
                    }
                    return;
                }
            }
            _ => {}
        }
        self.flood_group_frame(now, eth, vnet);
    }

    /// Carry one group frame to every peer the node holds a session
    /// with, in the group form that preserves the destination MAC.
    ///
    /// Peers without a session cost one rate-limited discovery trigger
    /// and no packet: the next frame of the same kind reaches them
    /// once their session and neighbour entry exist. A packet that
    /// would exceed the underlay path budget toward a peer is dropped
    /// instead of fragmented; see `docs/PROTOCOL.md`.
    fn flood_group_frame(&mut self, now: Instant, eth: &EthFrameView<'_>, vnet: frame::VnetHeader) {
        let packet_len = group_packet_len(eth.payload.len(), &vnet);
        let mut without_session = false;
        for idx in 0..self.peers.len() {
            if self.peers[idx].session.is_none() {
                without_session = true;
                continue;
            }
            let Some(to) = self.peers[idx].endpoint else {
                trace!("drop: session without an endpoint");
                continue;
            };
            if !self.fits_wire(to, packet_len) {
                debug!(
                    len = packet_len,
                    to = %to,
                    "drop: group packet exceeds the underlay budget"
                );
                continue;
            }
            let Some(session) = self.peers[idx].session.as_mut() else {
                continue;
            };
            let packet = session.seal_group_frame(eth.dst, eth.ethertype, eth.payload, Some(vnet));
            debug!(
                dst = frame::format_mac(&eth.dst),
                to = %to,
                "group packet sealed for the underlay"
            );
            self.actions.push(Action::SendPacket { to, bytes: packet });
        }
        if without_session {
            debug!(
                dst = frame::format_mac(&eth.dst),
                "group frame with a sessionless peer; starting discovery"
            );
            self.trigger_discovery(now, DiscoveryKey::Mac(eth.dst));
        }
    }

    /// Whether a sealed packet reaches `to` as one datagram.
    ///
    /// A packet within the underlay path budget always fits. A packet
    /// beyond it fits only through the giant path: the underlay
    /// socket segments it with UDP GSO and the path's receive offload
    /// merges the segments back, which the daemon's start-up probe
    /// verified for this node's underlay.
    fn fits_wire(&self, to: SocketAddr, packet_len: usize) -> bool {
        let headers = match to.ip() {
            IpAddr::V4(_) => 20 + 8,
            IpAddr::V6(_) => 40 + 8,
        };
        if packet_len + headers <= usize::from(self.config.underlay.mtu) {
            return true;
        }
        if !self.config.underlay.giant {
            return false;
        }
        let giant_budget = usize::from(crate::MAX_IP_DATAGRAM).saturating_sub(headers);
        packet_len <= giant_budget
    }

    /// Decrypt one data packet under the session of peer `idx` and
    /// write the reconstructed frame. Returns whether the packet was
    /// delivered.
    ///
    /// The decryption runs in place over the datagram's own bytes and
    /// the frame reconstructs straight out of the plaintext it left,
    /// so the delivered frame is the only copy the path makes.
    fn try_deliver_data(&mut self, idx: usize, packet: &mut [u8]) -> bool {
        if packet.len() < 2 + sizes::AES_TAG {
            trace!("drop: data packet shorter than an EtherType and a tag");
            return false;
        }
        let Some(peer_mac) = self.peers[idx].neighbor.as_ref().and_then(|n| n.mac) else {
            trace!("drop: peer declared no MAC to reconstruct the frame with");
            return false;
        };
        let our_mac = self.our_mac;
        let Some(session) = self.peers[idx].session.as_mut() else {
            return false;
        };
        let delivered = session.open_packet(packet, |decompressed| {
            let dst = decompressed.dst.unwrap_or(our_mac);
            let frame =
                frame::reconstruct(decompressed.ethertype, decompressed.payload, dst, peer_mac);
            debug!(
                src = frame::format_mac(&peer_mac),
                "data packet delivered to the interface"
            );
            self.actions.push(Action::WriteFrame {
                frame,
                vnet: decompressed.vnet.unwrap_or_default(),
            });
        });
        if delivered.is_none() {
            debug!(
                peer = hex::encode(self.peers[idx].keys.id),
                "drop: data packet failed every counter candidate"
            );
        }
        delivered.is_some()
    }

    fn on_initiation(&mut self, now: Instant, from: SocketAddr, bytes: &[u8]) {
        let initiation = match Initiation::decode(bytes) {
            Ok(initiation) => initiation,
            Err(error) => {
                debug!(%error, "drop: malformed initiation");
                return;
            }
        };
        // The address tag costs one HMAC, so every message this node
        // did not have in mind dies before any cryptographic work.
        if initiation.mac1 != crypto::initiation_mac1(&self.secrets.identity(), bytes) {
            trace!("drop: initiation address tag rejected");
            return;
        }
        let Some(idx) = self
            .peers
            .iter()
            .position(|p| p.keys.id == initiation.initiator)
        else {
            debug!("drop: initiator is not in the whitelist");
            return;
        };
        if self.token_cache.contains(&initiation.token) {
            trace!("drop: duplicate initiation token");
            return;
        }
        if self.peers[idx]
            .session
            .as_ref()
            .is_some_and(|s| s.token == initiation.token)
        {
            trace!("drop: initiation for the session this token produced");
            return;
        }
        // Crossed initiations: keep the lower token. If our pending
        // token is lower, ignore the incoming one; if it is higher,
        // abandon ours and answer.
        if self.peers[idx]
            .pending
            .as_ref()
            .is_some_and(|pending| pending.message.token < initiation.token)
        {
            trace!("drop: crossed initiation with the higher token");
            return;
        }
        // Return routability: a valid cookie tag proves the claimed
        // source received this node's cookie. Without one, the source
        // spends its initiation allowance; a source past it receives
        // a fresh cookie instead of the handshake.
        let routable = self.jar.verifies(&initiation.mac2, bytes, now);
        if !routable && !self.admit_unverified(from, now) {
            self.answer_with_cookie(idx, from, &initiation, now);
            return;
        }
        let our_id = self.secrets.identity();
        let transcript = initiation.transcript(&our_id);
        if let Err(error) =
            crypto::verify_transcript(&initiation.initiator, &transcript, &initiation.signature)
        {
            debug!(%error, "drop: initiation signature rejected");
            return;
        }
        let kem_shared = match self.secrets.decapsulate(&initiation.kem_ciphertext) {
            Ok(shared) => shared,
            Err(error) => {
                debug!(%error, "drop: malformed ML-KEM ciphertext");
                return;
            }
        };
        let responder_secrets = match ResponderSecrets::generate(&initiation.ephemeral) {
            Ok(secrets) => secrets,
            Err(error) => {
                debug!(%error, "drop: malformed ephemeral key");
                return;
            }
        };
        let addresses = AddressList(self.our_addresses.clone());
        let fields = ResponseFields {
            responder: &our_id,
            ephemeral: &responder_secrets.ephemeral_public,
            mac: Some(self.our_mac),
            addresses: &addresses,
        };
        let transcript = Response::transcript(&initiation, &fields);
        let (keys, confirmation) =
            crypto::derive_session_keys(responder_secrets.x25519_shared, kem_shared, &transcript);
        let signature = self.secrets.sign(&transcript).to_bytes();
        let response = Response {
            token: initiation.token,
            responder: our_id,
            ephemeral: responder_secrets.ephemeral_public,
            mac: Some(self.our_mac),
            addresses,
            signature,
            confirmation,
        };
        if self.peers[idx].pending.is_some() {
            debug!(
                peer = hex::encode(self.peers[idx].keys.id),
                "crossed initiation: answering the lower token"
            );
        }
        self.install_session(idx, keys, Role::Responder, initiation.token, now);
        self.set_endpoint(idx, from);
        self.install_neighbor_facts(idx, initiation.mac, initiation.addresses.addresses());
        self.token_cache.insert(initiation.token);
        self.peers[idx].pending = None;
        info!(
            peer = hex::encode(self.peers[idx].keys.id),
            endpoint = %from,
            "session established as responder"
        );
        self.actions.push(Action::SendPacket {
            to: from,
            bytes: response.encode(),
        });
    }

    fn on_response(&mut self, now: Instant, from: SocketAddr, bytes: &[u8]) {
        let response = match Response::decode(bytes) {
            Ok(response) => response,
            Err(error) => {
                debug!(%error, "drop: malformed response");
                return;
            }
        };
        let Some(idx) = self.peers.iter().position(|p| {
            p.pending
                .as_ref()
                .is_some_and(|pending| pending.message.token == response.token)
        }) else {
            trace!("drop: response matches no pending handshake");
            return;
        };
        if self.peers[idx].keys.id != response.responder {
            trace!("drop: response from an unexpected identity");
            return;
        }
        // Verify and derive with the pending data before installing
        // anything.
        let verification = {
            let pending = self.peers[idx].pending.as_ref().expect("checked above");
            let fields = ResponseFields {
                responder: &response.responder,
                ephemeral: &response.ephemeral,
                mac: response.mac,
                addresses: &response.addresses,
            };
            let transcript = Response::transcript(&pending.message, &fields);
            let x25519_shared =
                match crypto::initiator_shared(&pending.secrets, &response.ephemeral) {
                    Ok(shared) => shared,
                    Err(error) => {
                        debug!(%error, "drop: malformed ephemeral key");
                        return;
                    }
                };
            crypto::verify_transcript(&response.responder, &transcript, &response.signature)
                .is_ok()
                .then(|| {
                    let (keys, confirmation) = crypto::derive_session_keys(
                        x25519_shared,
                        pending.secrets.kem_shared,
                        &transcript,
                    );
                    (keys, confirmation)
                })
        };
        let Some((keys, confirmation)) = verification else {
            debug!("drop: response signature rejected");
            return;
        };
        if confirmation != response.confirmation {
            debug!("drop: response confirmation mismatch");
            return;
        }
        self.install_session(idx, keys, Role::Initiator, response.token, now);
        self.set_endpoint(idx, from);
        self.install_neighbor_facts(idx, response.mac, response.addresses.addresses());
        self.token_cache.insert(response.token);
        self.peers[idx].pending = None;
        info!(
            peer = hex::encode(self.peers[idx].keys.id),
            endpoint = %from,
            "session established as initiator"
        );
    }

    fn initiate(&mut self, idx: usize, now: Instant) {
        if self.peers[idx].pending.is_some() {
            return;
        }
        let Some(to) = self.peers[idx].endpoint else {
            trace!("no endpoint and no session: waiting for the peer to initiate");
            return;
        };
        let secrets = match InitiatorSecrets::generate(&self.peers[idx].keys) {
            Ok(secrets) => secrets,
            Err(error) => {
                debug!(%error, "cannot generate initiation material");
                return;
            }
        };
        // A cookie the peer handed this node rides the new initiation
        // as its cookie tag, so a re-handshake under load crosses the
        // limiter without the extra round.
        let cookie = self.peers[idx]
            .cookie
            .filter(|&(_, received)| now.duration_since(received) < COOKIE_TTL);
        let our_id = self.secrets.identity();
        let mut message = Initiation::build(
            &secrets,
            &our_id,
            Some(self.our_mac),
            AddressList(self.our_addresses.clone()),
        );
        message.sign(&self.secrets, &self.peers[idx].keys.id);
        let bytes = message.encode(
            &self.peers[idx].keys.id,
            cookie.map(|(cookie, _)| cookie).as_ref(),
        );
        self.peers[idx].pending = Some(PendingInit {
            secrets,
            message,
            bytes: bytes.clone(),
            deadline: now + self.config.session.retry_period,
            retries_left: self.config.session.retry_max,
        });
        info!(
            peer = hex::encode(self.peers[idx].keys.id),
            endpoint = %to,
            "initiation sent"
        );
        self.actions.push(Action::SendPacket { to, bytes });
    }

    fn install_session(
        &mut self,
        idx: usize,
        keys: SessionKeys,
        role: Role,
        token: Token,
        now: Instant,
    ) {
        let replaced = self.peers[idx].session.take();
        self.peers[idx].session = Some(Session::new(keys, role, token, now));
        self.peers[idx].rekey_at = now
            + match role {
                Role::Initiator => self.config.session.handshake_period,
                Role::Responder => self.config.session.responder_period(),
            };
        // A fresh session means fresh counters; whatever the old one's
        // endpoint failed belongs to it.
        self.clear_data_failures(idx);
        if replaced.is_some() {
            info!(
                peer = hex::encode(self.peers[idx].keys.id),
                "session replaced"
            );
        }
    }

    fn install_neighbor_facts(&mut self, idx: usize, mac: Option<Mac>, addresses: &[IpAddr]) {
        let old = self.peers[idx].neighbor.clone();
        let same = old
            .as_ref()
            .is_some_and(|old| old.mac == mac && old.addresses == addresses);
        if same {
            return;
        }
        if let Some(old) = &old {
            if let Some(old_mac) = old.mac {
                self.mac_to_peer.remove(&old_mac);
            }
            // A withdrawn address leaves the kernel cache with the
            // entry this peer installed; an address another peer took
            // over keeps its newer entry. A peer that declared no MAC
            // installed no entries, and removes none.
            for ip in &old.addresses {
                if !addresses.contains(ip) && self.ip_to_mac.get(ip) == old.mac.as_ref() {
                    self.ip_to_mac.remove(ip);
                    self.actions.push(Action::RemoveNeighbor { ip: *ip });
                }
            }
        }
        self.peers[idx].neighbor = Some(NeighborFacts {
            mac,
            addresses: addresses.to_vec(),
        });
        if let Some(mac) = mac {
            self.mac_to_peer.insert(mac, idx);
            for ip in addresses {
                self.ip_to_mac.insert(*ip, mac);
                self.actions.push(Action::InstallNeighbor { ip: *ip, mac });
            }
        }
        info!(
            peer = hex::encode(self.peers[idx].keys.id),
            mac = mac.map(|m| frame::format_mac(&m)),
            addresses = ?addresses,
            "neighbour facts updated"
        );
    }

    /// Spend one initiation of `from`'s allowance, and record the
    /// admission against the one-second budget over every source.
    ///
    /// A source past its allowance, a map at capacity, or a global
    /// budget spent returns `false`, and the caller demands return
    /// routability instead of doing the cryptographic work.
    fn admit_unverified(&mut self, from: SocketAddr, now: Instant) -> bool {
        while self
            .unverified
            .front()
            .is_some_and(|admitted| now.duration_since(*admitted) >= Duration::from_secs(1))
        {
            self.unverified.pop_front();
        }
        if self.unverified.len() >= GLOBAL_UNVERIFIED_BUDGET {
            return false;
        }
        if !self.allowance.contains_key(&from) && self.allowance.len() >= ALLOWANCE_CAP {
            return false;
        }
        let bucket = self.allowance.entry(from).or_insert(Bucket {
            tokens: ALLOWANCE_BURST,
            last_refill: now,
        });
        let elapsed = now.saturating_duration_since(bucket.last_refill);
        let gained = u32::try_from(elapsed.as_millis() / ALLOWANCE_REFILL.as_millis())
            .expect("a duration cannot gain more tokens than the bucket holds");
        bucket.tokens = (bucket.tokens + gained).min(ALLOWANCE_BURST);
        bucket.last_refill = now;
        if bucket.tokens == 0 {
            return false;
        }
        bucket.tokens -= 1;
        self.unverified.push_back(now);
        true
    }

    /// Answer an initiation with a cookie: bake one, seal it under the
    /// key the initiation's address tag names, and send the reply to
    /// the claimed source. Only a source that receives the reply — and
    /// therefore speaks from its own address — can hand the cookie back.
    fn answer_with_cookie(
        &mut self,
        idx: usize,
        from: SocketAddr,
        initiation: &Initiation,
        now: Instant,
    ) {
        let identity = self.secrets.identity();
        let cookie = self.jar.bake(&identity, now);
        let (nonce, sealed) = crypto::seal_cookie(&cookie, &initiation.mac1);
        let reply = CookieReply {
            token: initiation.token,
            nonce,
            sealed,
        };
        info!(
            peer = hex::encode(self.peers[idx].keys.id),
            endpoint = %from,
            "initiation held back; the cookie reply asks for return routability"
        );
        self.actions.push(Action::SendPacket {
            to: from,
            bytes: reply.encode(),
        });
    }

    /// Handle one cookie reply: the responder this initiation named
    /// holds it back and demands proof the claimed source receives
    /// traffic there.
    ///
    /// The reply matches the pending initiation by its token. The
    /// pending message's own address tag names the key that opens the
    /// sealed cookie, so a reply a party other than the responder sent
    /// fails the tag. The cookie that survives fills the pending
    /// message's cookie tag, and the message leaves at once rather than
    /// waiting for the retry timer.
    fn on_cookie_reply(&mut self, now: Instant, from: SocketAddr, bytes: &[u8]) {
        let reply = match CookieReply::decode(bytes) {
            Ok(reply) => reply,
            Err(error) => {
                debug!(%error, "drop: malformed cookie reply");
                return;
            }
        };
        let Some(idx) = self.peers.iter().position(|p| {
            p.pending
                .as_ref()
                .is_some_and(|pending| pending.message.token == reply.token)
        }) else {
            trace!("drop: cookie reply matches no pending handshake");
            return;
        };
        let pending = self.peers[idx].pending.as_ref().expect("checked above");
        let tail = pending.bytes.len() - 2 * sizes::HANDSHAKE_MAC;
        let mut address_tag = [0u8; sizes::HANDSHAKE_MAC];
        address_tag.copy_from_slice(&pending.bytes[tail..tail + sizes::HANDSHAKE_MAC]);
        let Some(cookie) = crypto::open_cookie_reply(&address_tag, &reply.nonce, &reply.sealed)
        else {
            debug!(
                peer = hex::encode(self.peers[idx].keys.id),
                from = %from,
                "drop: cookie reply failed its tag"
            );
            return;
        };
        self.peers[idx].cookie = Some((cookie, now));
        let Some(to) = self.peers[idx].endpoint else {
            trace!("drop: cookie with no endpoint to answer");
            return;
        };
        let peer = hex::encode(self.peers[idx].keys.id);
        // Fill the cookie tag of the pending message and send it again.
        let pending = self.peers[idx].pending.as_mut().expect("checked above");
        let tail = pending.bytes.len() - sizes::HANDSHAKE_MAC;
        pending.bytes[tail..].fill(0);
        let mac2 = crypto::initiation_mac2(&cookie, &pending.bytes);
        pending.bytes[tail..].copy_from_slice(&mac2);
        pending.message.mac2 = mac2;
        debug!(
            %peer,
            endpoint = %to,
            "cookie received; initiation resent with its cookie tag"
        );
        self.actions.push(Action::SendPacket {
            to,
            bytes: pending.bytes.clone(),
        });
    }

    /// Count one more data failure from a peer's endpoint and engage
    /// the penalty once the failures pass the threshold.
    fn note_data_failure(&mut self, idx: usize, now: Instant) {
        self.peers[idx].data_failures += 1;
        if self.peers[idx].data_failures >= DATA_FAILURES_BEFORE_PENALTY {
            self.peers[idx].penalty_until = Some(now + DATA_PENALTY_PERIOD);
            debug!(
                peer = hex::encode(self.peers[idx].keys.id),
                "drop: data attempts from the endpoint now skip the decryption"
            );
        }
    }

    /// Whether the endpoint of peer `idx` sits out its penalty window.
    fn penalty_engaged(&self, idx: usize, now: Instant) -> bool {
        self.peers[idx]
            .penalty_until
            .is_some_and(|until| now < until)
    }

    /// Forget the endpoint's failures: one delivered packet or one
    /// fresh session pays for them all.
    fn clear_data_failures(&mut self, idx: usize) {
        self.peers[idx].data_failures = 0;
        self.peers[idx].penalty_until = None;
    }

    fn trigger_discovery(&mut self, now: Instant, key: DiscoveryKey) {
        if let Some(last) = self.discovery_limiter.get(&key) {
            if now.duration_since(*last) < DISCOVERY_LIMIT {
                trace!("discovery already triggered for this destination");
                return;
            }
        }
        self.discovery_limiter.insert(key, now);
        debug!("starting discovery handshakes toward peers without sessions");
        for idx in 0..self.peers.len() {
            if self.peers[idx].session.is_none() {
                self.initiate(idx, now);
            }
        }
    }
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("identity", &hex::encode(self.identity()))
            .field("peers", &self.peers.len())
            .finish_non_exhaustive()
    }
}

/// Whether a packet's first byte names a control message. A packet
/// that decrypts as no data and parses as no control message is the
/// work of nobody the engine knows: its source pays one failure.
fn is_control_discriminator(bytes: &[u8]) -> bool {
    matches!(
        bytes.first(),
        Some(&wire::MSG_INITIATION | &wire::MSG_RESPONSE | &wire::MSG_COOKIE_REPLY)
    )
}
