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

use crate::burst;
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

/// How many unfinished bursts one peer's decode windows hold at once.
///
/// The bound is memory, not the counter window: a burst opens at the
/// counter its id names however far behind the interleaved traffic of
/// its session completes it, so a larger ring would still deliver
/// what it holds. The count covers the reordering delay paths show —
/// a burst every few counters at line rate, a straggler a few
/// milliseconds late — and the oldest window leaves when a newer
/// burst would exceed it.
pub const MAX_OPEN_BURSTS: usize = 16;

/// How long one burst's decode window tolerates silence, from the last
/// segment of the burst that arrived: each arriving segment renews the
/// window, so a reordering path that spreads a burst's segments over
/// longer than the grace still reassembles the burst while the gaps
/// between arriving segments stay below it. Once the path falls silent
/// the window releases its memory and the burst's late segments die as
/// stale. Real paths keep the gaps in the low milliseconds.
pub const REASSEMBLY_GRACE: Duration = Duration::from_millis(20);

/// How long one burst's decode window may stay open in total, from the
/// first segment of the burst that arrived, however often the burst's
/// stragglers renew it. The span bounds a peer that drips segments of a
/// burst it never completes — a leak the per-arrival renewal would
/// otherwise keep alive — while standing far above the delay spread a
/// real path shows between the segments of one burst.
pub const REASSEMBLY_SPAN: Duration = Duration::from_secs(1);

/// The ceiling the adaptive window count grows to. A gigabit path that
/// delays a burst thirty milliseconds behind its successors holds about
/// sixty of them in flight; beyond that, the reordering belongs to a
/// path too broken for the giant form to hide.
pub const MAX_OPEN_BURSTS_LIMIT: usize = 64;

/// The ceiling the adaptive byte budget grows to. The count bound binds
/// first for real traffic — a lawful burst holds far below the default
/// budget — so the bytes grow for the wide shapes only, and the ceiling
/// holds what one lane of one peer may pin at once.
pub const WINDOW_BYTE_BUDGET_LIMIT: usize = 8 * 1024 * 1024;

/// The ceiling the adaptive grace grows to. A path whose queues spread
/// one burst's arrivals further than this reorders more than the giant
/// form promises to hide; the span still bounds every window.
pub const REASSEMBLY_GRACE_LIMIT: Duration = Duration::from_millis(160);

/// How far behind the newest burst id a segment may still open a
/// window. A burst whose every segment arrives behind a newer burst —
/// reordering that delays a whole burst past its successors —
/// reassembles within the distance; a burst further behind belongs to
/// traffic too old for its stragglers to matter. The distance counts
/// the id space a reorder delay can spread traffic over — the burst id
/// names the sealed counter, which advances with every packet the
/// session sends, so a path that delays a burst behind a full rate of
/// plain traffic moves its id one counter per packet. The window count
/// and the byte budget hold the memory whatever the distance.
pub const STALE_REOPEN_DISTANCE: u32 = (1 << 14) - 1;

/// The slots of the direct-mapped memory of reassembled burst ids: one
/// slot per residue of the id modulo the slot count, each holding the
/// id of the last burst that reassembled at that residue. The count is
/// one more than the stale distance, so the ids a segment may still
/// reopen — the stale distance behind the newest, plus the newest
/// itself — map one to one onto the slots, and the slot a completed id
/// holds is overwritten only by a burst at least the count ahead, by
/// which point the completed id sits outside the distance and reopens
/// nothing anyway. A duplicate of a reassembled burst therefore finds
/// its id remembered whatever else completes around it, and the
/// re-delivery the ring refuses covers a completed burst the way the
/// counter window's bitmap covers a plain packet. The relation between
/// the two constants is a test, not a type.
const COMPLETED_SLOTS: usize = 1 << 14;

/// The residue a burst id maps its completed-memory slot to: the stale
/// distance, which masks the id to the slot count.
const COMPLETED_SLOT_MASK: u32 = STALE_REOPEN_DISTANCE;

/// How often the engine states one peer's reassembly counters, when
/// they moved since the last statement. A healthy overlay moves none
/// of them, so the summary stays silent; a reordering or lossy path
/// says what it cost once a minute.
const REASSEMBLY_SUMMARY_PERIOD: Duration = Duration::from_secs(60);

/// The reassembly counters one peer's windows keep: what the giant
/// path of the session delivered and what it dropped, by cause. The
/// counters state a session's whole life, outliving a session
/// replacement — the windows clear, the diagnosis stays.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct BurstCounters {
    /// The bursts a window completed and the sealed packet opened.
    reassembled: u64,
    /// The completed bursts that needed parity to rebuild a chunk.
    recovered: u64,
    /// The windows an id within the stale distance opened behind the
    /// newest — each a burst the reordering delayed past its
    /// successors or whose window the bounds retired early.
    reopened: u64,
    /// The windows the grace released, silent since their last
    /// arriving segment.
    grace_expired: u64,
    /// The windows the span released, however chatty their
    /// stragglers.
    span_expired: u64,
    /// The windows the count or byte bound evicted.
    evicted: u64,
    /// The segments of a burst too far behind the newest to open.
    stale: u64,
    /// The segments of a reassembled burst that arrived again.
    duplicates: u64,
}

impl BurstCounters {
    /// Whether any counter moved past `other`, the last statement.
    fn moved_past(self, other: BurstCounters) -> bool {
        self != other
    }
}

/// The counters of one peer's windows and the moment of their last
/// statement.
#[derive(Debug, Default)]
struct BurstStats {
    counters: BurstCounters,
    /// The counters as of the last statement: the summary waits for a
    /// change between statements, not inside one.
    stated: BurstCounters,
    /// When the summary last spoke, `None` until the first tick.
    stated_at: Option<Instant>,
}

/// The reassembly state of one peer as an operator reads it: the
/// counters the summary states, plus the windows the peer's lanes hold
/// open at the moment of the read. The semantics the counters carry —
/// including what a path that merges nothing counts as recovered and
/// duplicate — are the ones `docs/PERFORMANCE.md` states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReassemblyCounters {
    /// The bursts a window completed and the sealed packet opened.
    pub reassembled: u64,
    /// The completed bursts that needed parity to rebuild a chunk.
    pub recovered: u64,
    /// The windows an id within the stale distance opened behind the
    /// newest.
    pub reopened: u64,
    /// The windows the grace released, silent since their last
    /// arriving segment.
    pub grace_expired: u64,
    /// The windows the span released, however chatty their stragglers.
    pub span_expired: u64,
    /// The windows the count or byte bound evicted.
    pub evicted: u64,
    /// The segments of a burst too far behind the newest to open.
    pub stale: u64,
    /// The segments of a reassembled burst that arrived again.
    pub duplicates: u64,
    /// The windows both lanes of the peer hold open.
    pub open: usize,
}

/// Whether the reassembly summary of one peer is due at `now`: the
/// period elapsed since the last statement and the counters moved
/// since it. The first tick arms the clock; a peer whose counters
/// never move stays silent.
fn reassembly_summary_due(stats: &BurstStats, now: Instant) -> bool {
    let Some(stated_at) = stats.stated_at else {
        return false;
    };
    now.duration_since(stated_at) >= REASSEMBLY_SUMMARY_PERIOD
        && stats.counters.moved_past(stats.stated)
}

/// The most bytes the open windows of one peer hold. Each window is
/// accounted at its worst case — every data chunk and parity segment
/// at the full chunk length — which the layout laws keep under two
/// hundred kilobytes for every burst a lawful sender builds, so the
/// count bound above binds first for real traffic and this budget
/// stops a header that passes the segment tag but names an oversized
/// layout from holding memory.
const WINDOW_BYTE_BUDGET: usize = 2 * 1024 * 1024;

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
    /// The burst state of each peer, parallel to `peers`: the decode
    /// lane of the current session and the reassembly counters of the
    /// peer's whole history. The lane of a replaced session lives with
    /// that session inside `Peer::previous`; this one stays outside
    /// `Peer` so a run's chunks store into a window while the session
    /// the run's headers authenticate against stays borrowed.
    bursts: Vec<PeerBursts>,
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
    /// The session the current one replaced, kept for receive until
    /// the overlap the configuration states elapses. A peer that has
    /// not noticed the rekey keeps sealing under the replaced keys,
    /// and those packets deliver through this session instead of
    /// dying at the fresh ones.
    previous: Option<PreviousSession>,
    pending: Option<PendingInit>,
    /// The cookie this node holds from the peer, and when it arrived.
    cookie: Option<([u8; sizes::COOKIE], Instant)>,
    /// Consecutive data attempts from the endpoint that failed every
    /// counter candidate and parsed as no control message.
    data_failures: u32,
    /// While set, data attempts from the endpoint are skipped.
    penalty_until: Option<Instant>,
    /// The response this node sent for the handshake that produced
    /// the current session, kept until the next install: a retry of
    /// that initiation gets the same bytes again, so a response a
    /// lossy path lost costs one retry period, not the next periodic
    /// handshake.
    last_response: Option<CachedResponse>,
    rekey_at: Instant,
}

/// The stored response of one handshake: the token of the initiation
/// it answered, the bytes as they crossed, and when they crossed.
struct CachedResponse {
    token: Token,
    bytes: Vec<u8>,
    sent_at: Instant,
}

/// The replaced session of one peer: the session itself, the burst
/// lane of its era, and the moment the replacement installed it. Both
/// halves die together when the overlap retires the session, because a
/// burst completes only under the session whose segment key verified
/// its headers.
struct PreviousSession {
    session: Session,
    lane: BurstLane,
    replaced_at: Instant,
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
                previous: None,
                pending: None,
                cookie: None,
                data_failures: 0,
                penalty_until: None,
                last_response: None,
                rekey_at: Instant::now(),
            });
        }
        let burst_queues = config.peers.len();
        Ok(Engine {
            our_addresses: config.interface.declared_addresses(),
            config,
            secrets,
            our_mac,
            peers,
            bursts: std::iter::repeat_with(PeerBursts::default)
                .take(burst_queues)
                .collect(),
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

    /// The reassembly counters of every configured peer, in
    /// configuration order, with the peer's identity. The counters
    /// outlive session replacements; the open windows count both lanes
    /// of a peer mid-rekey.
    pub fn reassembly_counters(&self) -> Vec<(PeerId, ReassemblyCounters)> {
        self.peers
            .iter()
            .enumerate()
            .map(|(idx, peer)| {
                let stats = &self.bursts[idx].stats;
                let counters = stats.counters;
                let open = self.bursts[idx].current.windows.len()
                    + peer
                        .previous
                        .as_ref()
                        .map_or(0, |previous| previous.lane.windows.len());
                (
                    peer.keys.id,
                    ReassemblyCounters {
                        reassembled: counters.reassembled,
                        recovered: counters.recovered,
                        reopened: counters.reopened,
                        grace_expired: counters.grace_expired,
                        span_expired: counters.span_expired,
                        evicted: counters.evicted,
                        stale: counters.stale,
                        duplicates: counters.duplicates,
                        open,
                    },
                )
            })
            .collect()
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
        // The burst form first: a giant packet's segments carry a
        // header a session key authenticates, which names them before
        // any tag attempt — a merged burst never pays the candidate
        // walk a bare datagram would. A datagram that parses as no
        // burst — a data packet whose ciphertext happens to start
        // with the magic byte — falls through to the data attempt.
        if burst::looks_like_segment(bytes) {
            match self.on_burst_datagram(idx, now, bytes) {
                BurstOutcome::Delivered => {
                    self.clear_data_failures(idx);
                    return;
                }
                BurstOutcome::OpenFailed => {
                    self.note_data_failure(idx, now);
                    return;
                }
                BurstOutcome::Pending => return,
                BurstOutcome::NotABurst => {}
            }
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
            let previous = self.seals_under_previous(idx);
            let Some(session) = Self::sealing_session(&mut self.peers, idx, previous) else {
                return;
            };
            let (sealed, counter) = session.seal_frame(eth.ethertype, eth.payload, Some(vnet));
            debug!(
                dst = frame::format_mac(&eth.dst),
                to = %to,
                "data packet sealed for the underlay"
            );
            self.send_sealed(idx, to, sealed, counter, previous);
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
        let previous = self.seals_under_previous(idx);
        let Some(session) = Self::sealing_session(&mut self.peers, idx, previous) else {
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
            let (packet, _) = session.seal_frame(eth.ethertype, payload, Some(sub_vnet));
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
    /// re-handshake. The tick also retires the replaced session of a
    /// peer once the receive overlap elapses, and reclaims the state
    /// the return-routability machinery tracks: cookies an initiator
    /// has forgotten, allowance entries of sources gone quiet, the
    /// one-second budget window, and burst decode windows whose
    /// reassembly grace elapsed. When a peer's reassembly counters
    /// moved since their last statement and the statement's period
    /// elapsed, the tick states them.
    pub fn on_tick(&mut self, now: Instant) {
        let overlap = self.config.session.receive_overlap();
        for idx in 0..self.peers.len() {
            self.step_pending(idx, now);
            self.step_rekey(idx, now);
            if self.peers[idx]
                .previous
                .as_ref()
                .is_some_and(|previous| now.duration_since(previous.replaced_at) >= overlap)
            {
                self.peers[idx].previous = None;
            }
            self.prune_bursts(idx, now);
            self.step_reassembly_summary(idx, now);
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

    /// Release the burst decode windows whose reassembly grace or span
    /// elapsed, in the current lane of peer `idx` and in the lane of
    /// its replaced session. A grace expiry grows the grace bound: the
    /// path spread a burst's arrivals wider than the bound holds.
    fn prune_bursts(&mut self, idx: usize, now: Instant) {
        {
            let PeerBursts {
                current,
                stats,
                bounds,
            } = &mut self.bursts[idx];
            let (grace_expired, _) = current.prune_expired(now, bounds.grace, stats);
            if grace_expired > 0 {
                bounds.grow_grace();
            }
        }
        if let Some(previous) = self.peers[idx].previous.as_mut() {
            let grace = self.bursts[idx].bounds.grace;
            let (grace_expired, _) =
                previous
                    .lane
                    .prune_expired(now, grace, &mut self.bursts[idx].stats);
            if grace_expired > 0 {
                self.bursts[idx].bounds.grow_grace();
            }
        }
    }

    /// State the reassembly counters of peer `idx` when their period
    /// elapsed and they moved since the last statement. The first tick
    /// arms the clock, so a summary lands at most one period after the
    /// counters first moved, and a peer whose giant path stays clean
    /// never speaks.
    fn step_reassembly_summary(&mut self, idx: usize, now: Instant) {
        let stats = &mut self.bursts[idx].stats;
        let due = match stats.stated_at {
            None => {
                stats.stated_at = Some(now);
                false
            }
            Some(_) => reassembly_summary_due(stats, now),
        };
        if !due {
            return;
        }
        let counters = stats.counters;
        stats.stated = counters;
        stats.stated_at = Some(now);
        let peer = hex::encode(self.peers[idx].keys.id);
        let open = self.bursts[idx].current.windows.len()
            + self.peers[idx]
                .previous
                .as_ref()
                .map_or(0, |previous| previous.lane.windows.len());
        info!(
            peer,
            reassembled = counters.reassembled,
            recovered = counters.recovered,
            reopened = counters.reopened,
            grace = counters.grace_expired,
            span = counters.span_expired,
            evicted = counters.evicted,
            stale = counters.stale,
            duplicates = counters.duplicates,
            open,
            "burst reassembly counters"
        );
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
            let previous = self.seals_under_previous(idx);
            let Some(session) = Self::sealing_session(&mut self.peers, idx, previous) else {
                continue;
            };
            let (sealed, counter) =
                session.seal_group_frame(eth.dst, eth.ethertype, eth.payload, Some(vnet));
            debug!(
                dst = frame::format_mac(&eth.dst),
                to = %to,
                "group packet sealed for the underlay"
            );
            self.send_sealed(idx, to, sealed, counter, previous);
        }
        if without_session {
            debug!(
                dst = frame::format_mac(&eth.dst),
                "group frame with a sessionless peer; starting discovery"
            );
            self.trigger_discovery(now, DiscoveryKey::Mac(eth.dst));
        }
    }

    /// Whether a sealed packet reaches `to` as one burst on the
    /// underlay.
    ///
    /// A packet within the underlay path budget always fits. A packet
    /// beyond it fits only through the giant form: the sealed packet
    /// travels as a segmented burst — the underlay socket sends it
    /// with UDP GSO (`UDP_SEGMENT`), which the kernel splits into
    /// path-sized segments — whose merged datagram must stay below
    /// the 16-bit IP length boundary with the giant headroom, and
    /// which may span no more segments than the kernel's UDP-GSO
    /// send accepts. The daemon's start-up probe records whether the
    /// local underlay carries the segmented form at all.
    fn fits_wire(&self, to: SocketAddr, packet_len: usize) -> bool {
        let headers = match to.ip() {
            IpAddr::V4(_) => 20 + 8,
            IpAddr::V6(_) => 40 + 8,
        };
        let path_budget = usize::from(self.config.underlay.mtu).saturating_sub(headers);
        if packet_len <= path_budget {
            return true;
        }
        if !self.config.underlay.giant {
            return false;
        }
        let datagram_budget = usize::from(crate::MAX_IP_DATAGRAM - crate::GIANT_PATH_HEADROOM)
            .saturating_sub(headers);
        let stride = u16::try_from(path_budget).expect("the wire budget fits the field");
        burst::layout(packet_len, stride, self.config.underlay.parity)
            .is_some_and(|layout| layout.burst_len <= datagram_budget)
    }

    /// Whether the frames of peer `idx` seal under the session the
    /// current one replaced. The current session takes the traffic
    /// once the peer proved it holds its keys — the response
    /// confirmed the install, or a packet the session opened — and
    /// until then the replaced one keeps it: the peer demonstrably
    /// holds those keys, and a frame under them crosses the switch
    /// without waiting for the proof. A peer with no replaced session
    /// leaves only the current one, whatever it proved.
    fn seals_under_previous(&self, idx: usize) -> bool {
        !self.peers[idx]
            .session
            .as_ref()
            .is_some_and(Session::confirmed)
            && self.peers[idx].previous.is_some()
    }

    /// The session of peer `idx` that seals outgoing frames: the
    /// current one, or the replaced one when `previous` names it. The
    /// caller passes the same choice to `send_sealed`, so the burst
    /// wrap and the sealed packet belong to one session. An associated
    /// function over the peer table, so the caller keeps the rest of
    /// the engine free while the session stays borrowed.
    fn sealing_session(peers: &mut [Peer], idx: usize, previous: bool) -> Option<&mut Session> {
        if previous {
            peers[idx].previous.as_mut().map(|p| &mut p.session)
        } else {
            peers[idx].session.as_mut()
        }
    }

    /// Queue one sealed data packet for `to`, sealed under `counter`
    /// by the session `previous` names: a packet within the path
    /// budget travels as its own datagram, and an oversized one — the
    /// giant form — travels as the segmented burst the same session
    /// wraps it into, under the id that names `counter`. A packet no
    /// lawful burst holds is dropped, which the `fits_wire` check
    /// upstream makes unreachable for anything that reached this
    /// path.
    fn send_sealed(
        &mut self,
        idx: usize,
        to: SocketAddr,
        sealed: Vec<u8>,
        counter: u64,
        previous: bool,
    ) {
        let headers = match to.ip() {
            IpAddr::V4(_) => 20 + 8,
            IpAddr::V6(_) => 40 + 8,
        };
        let path_budget = usize::from(self.config.underlay.mtu).saturating_sub(headers);
        if sealed.len() <= path_budget {
            self.actions.push(Action::SendPacket { to, bytes: sealed });
            return;
        }
        let stride = u16::try_from(path_budget).expect("the wire budget fits the field");
        let Some(session) = Self::sealing_session(&mut self.peers, idx, previous) else {
            return;
        };
        let Some(burst_bytes) =
            session.wrap_burst(&sealed, counter, stride, self.config.underlay.parity)
        else {
            debug!(to = %to, "drop: no lawful burst holds the sealed packet");
            return;
        };
        self.actions.push(Action::SendPacket {
            to,
            bytes: burst_bytes,
        });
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
        if self.open_data_packet(idx, packet) {
            return true;
        }
        debug!(
            peer = hex::encode(self.peers[idx].keys.id),
            "drop: data packet failed every counter candidate"
        );
        false
    }

    /// Open one sealed data packet of the session of peer `idx` and
    /// write the reconstructed frame to the interface. Returns
    /// whether the packet was delivered; the plain receive path uses
    /// it through the counter-window walk.
    ///
    /// The current session takes the packet first. A packet the
    /// replaced session sealed — a rekey crossed a peer that has not
    /// switched yet — opens under that one for as long as the receive
    /// overlap keeps it, and only a packet neither session opens
    /// returns `false`.
    fn open_data_packet(&mut self, idx: usize, packet: &mut [u8]) -> bool {
        let Some(peer_mac) = self.peers[idx].neighbor.as_ref().and_then(|n| n.mac) else {
            trace!("drop: peer declared no MAC to reconstruct the frame with");
            return false;
        };
        let our_mac = self.our_mac;
        if let Some(session) = self.peers[idx].session.as_mut() {
            let delivered = session.open_packet(packet, |decompressed| {
                Self::deliver_decompressed(&mut self.actions, peer_mac, our_mac, decompressed);
            });
            if delivered.is_some() {
                return true;
            }
        }
        if let Some(PreviousSession { session, .. }) = self.peers[idx].previous.as_mut() {
            let delivered = session.open_packet(packet, |decompressed| {
                Self::deliver_decompressed(&mut self.actions, peer_mac, our_mac, decompressed);
            });
            if delivered.is_some() {
                return true;
            }
        }
        false
    }

    /// Open one reassembled burst of the session of peer `idx`, whose
    /// segments carried the id `id`, and write the reconstructed frame
    /// to the interface. Returns whether the packet was delivered. The
    /// id names the counter the sealed packet carries, so the open
    /// takes one attempt at it instead of the window walk — a burst
    /// that completed far behind the interleaved traffic of its
    /// session still opens.
    fn open_burst_packet(&mut self, idx: usize, id: u32, packet: &mut [u8]) -> bool {
        let Some(peer_mac) = self.peers[idx].neighbor.as_ref().and_then(|n| n.mac) else {
            trace!("drop: peer declared no MAC to reconstruct the frame with");
            return false;
        };
        let our_mac = self.our_mac;
        let Some(session) = self.peers[idx].session.as_mut() else {
            return false;
        };
        Self::open_burst_under(session, &mut self.actions, peer_mac, our_mac, id, packet)
    }

    /// Open one reassembled burst of the replaced session of peer
    /// `idx`, whose lane completed it, at the counter its id names
    /// under that session's keys. Returns whether the packet was
    /// delivered; the replaced session the lane travelled with is the
    /// only one whose token resolves the id.
    fn open_previous_burst_packet(&mut self, idx: usize, id: u32, packet: &mut [u8]) -> bool {
        let Some(peer_mac) = self.peers[idx].neighbor.as_ref().and_then(|n| n.mac) else {
            trace!("drop: peer declared no MAC to reconstruct the frame with");
            return false;
        };
        let our_mac = self.our_mac;
        let Some(PreviousSession { session, .. }) = self.peers[idx].previous.as_mut() else {
            return false;
        };
        Self::open_burst_under(session, &mut self.actions, peer_mac, our_mac, id, packet)
    }

    /// Open one reassembled burst under `session` and write the
    /// reconstructed frame to the interface. An associated function,
    /// so each caller borrows the session and the action list apart
    /// from each other the way the two open paths do.
    fn open_burst_under(
        session: &mut Session,
        actions: &mut Vec<Action>,
        peer_mac: Mac,
        our_mac: Mac,
        id: u32,
        packet: &mut [u8],
    ) -> bool {
        session
            .open_burst_packet(id, packet, |decompressed| {
                Self::deliver_decompressed(actions, peer_mac, our_mac, decompressed);
            })
            .is_some()
    }

    /// Reconstruct the Ethernet frame of one decompressed packet and
    /// queue it for the interface. An associated function, so the
    /// closure an open path hands its session borrows the actions
    /// list apart from the session itself; the view borrows the
    /// plaintext, so the frame copies what it keeps, once. A keepalive
    /// carries no frame: its open is the delivery, so it writes
    /// nothing.
    fn deliver_decompressed(
        actions: &mut Vec<Action>,
        peer_mac: Mac,
        our_mac: Mac,
        decompressed: frame::DecompressedView<'_>,
    ) {
        if frame::is_keepalive(&decompressed) {
            debug!("keepalive opened; the session is confirmed");
            return;
        }
        let dst = decompressed.dst.unwrap_or(our_mac);
        let frame = frame::reconstruct(decompressed.ethertype, decompressed.payload, dst, peer_mac);
        debug!(
            src = frame::format_mac(&peer_mac),
            "data packet delivered to the interface"
        );
        actions.push(Action::WriteFrame {
            frame,
            vnet: decompressed.vnet.unwrap_or_default(),
        });
    }

    /// Handle one datagram of the burst form from peer `idx`: walk
    /// each run of segments it holds — a receive offload may merge the
    /// end of one burst with the start of the next, or segments out of
    /// wire order — verify every header against the session's segment
    /// key, store the chunks in the burst's decode window, and open a
    /// sealed packet as soon as its window holds enough data and
    /// parity to rebuild every chunk.
    ///
    /// A run verifies under the current session's key first; one the
    /// replaced session sealed — a rekey crossed a peer that has not
    /// switched yet — falls through to that session's key and its own
    /// lane, so the two eras reassemble apart and each burst completes
    /// under the session that sealed it, for as long as the receive
    /// overlap keeps the replaced one.
    ///
    /// A datagram whose leading header fails its tag or its fields is
    /// no burst of either session — a data packet whose ciphertext
    /// starts with the magic byte, most likely — and the caller falls
    /// back to the data attempt. A run that stores chunks but
    /// completes nothing stays pending: the window waits for the
    /// other runs the loss split the burst into, for the stragglers a
    /// reordering path delivers late, and for the bounds or the grace
    /// to retire it. A run of an older burst id fills the older
    /// burst's window while it stays open, and reopens one when the id
    /// sits within the stale distance of the newest — a burst
    /// reordering delayed past its successors reassembles through a
    /// window of its own. Only the duplicate of a reassembled burst
    /// and the straggler of a burst too far behind store nothing.
    fn on_burst_datagram(&mut self, idx: usize, now: Instant, bytes: &mut [u8]) -> BurstOutcome {
        if self.peers[idx].session.is_none() {
            return BurstOutcome::NotABurst;
        }
        self.prune_bursts(idx, now);
        let mut completed_current: Vec<BurstAssembly> = Vec::new();
        let mut completed_previous: Vec<BurstAssembly> = Vec::new();
        let mut parsed = false;
        let mut offset = 0;
        'runs: while offset < bytes.len() {
            // The current session's key first; the key borrow ends
            // with the attempt, so the replaced session's lane below
            // borrows nothing it holds. Each walk hands the other
            // session's key along, so a run ends where the other era's
            // segments begin inside a merged datagram, and the walk
            // below picks them up.
            {
                let key = self.peers[idx]
                    .session
                    .as_ref()
                    .expect("the entry check guaranteed a session")
                    .recv_segment_key();
                let other = self.peers[idx]
                    .previous
                    .as_ref()
                    .map(|previous| previous.session.recv_segment_key());
                let PeerBursts {
                    current,
                    stats,
                    bounds,
                } = &mut self.bursts[idx];
                if let Some((facts, consumed)) =
                    burst::absorb_run(&bytes[offset..], key, other, |facts, index, chunk| {
                        current.ingest(facts, index, chunk, now, stats, bounds);
                    })
                {
                    parsed = true;
                    if let Some(assembly) = current.take_complete(&facts, stats) {
                        debug!(
                            id = assembly.facts.id,
                            recovered = assembly.recovered,
                            "burst reassembled"
                        );
                        completed_current.push(assembly);
                    }
                    if consumed == 0 {
                        break 'runs;
                    }
                    offset += consumed;
                    continue 'runs;
                }
            }
            // The run rejected the current key: try the replaced
            // session, whose lane keeps the id space and the completed
            // memory of its own era.
            // The two sessions of the peer sit in different fields of
            // one record, so both keys borrow at once: the run's own
            // and the other era's the walk hands along.
            let Peer {
                session, previous, ..
            } = &mut self.peers[idx];
            let other = session.as_ref().map(Session::recv_segment_key);
            if let Some(PreviousSession { session, lane, .. }) = previous.as_mut() {
                let key = session.recv_segment_key();
                let PeerBursts { stats, bounds, .. } = &mut self.bursts[idx];
                if let Some((facts, consumed)) =
                    burst::absorb_run(&bytes[offset..], key, other, |facts, index, chunk| {
                        lane.ingest(facts, index, chunk, now, stats, bounds);
                    })
                {
                    parsed = true;
                    if let Some(assembly) = lane.take_complete(&facts, stats) {
                        debug!(
                            id = assembly.facts.id,
                            recovered = assembly.recovered,
                            "burst reassembled under the replaced session"
                        );
                        completed_previous.push(assembly);
                    }
                    if consumed == 0 {
                        break 'runs;
                    }
                    offset += consumed;
                    continue 'runs;
                }
            }
            break 'runs;
        }
        // The key borrows end with the walk; the completed bursts open
        // under the sessions whose lanes reassembled them, at the
        // counters their ids name.
        let mut delivered = false;
        let mut open_failed = false;
        for assembly in completed_current {
            let sealed_len = usize::from(assembly.facts.sealed_len);
            let id = assembly.facts.id;
            let mut buffer = assembly.buffer;
            if self.open_burst_packet(idx, id, &mut buffer[..sealed_len]) {
                delivered = true;
            } else {
                debug!(
                    peer = hex::encode(self.peers[idx].keys.id),
                    id, "drop: reassembled burst failed the counter its id names"
                );
                open_failed = true;
            }
        }
        for assembly in completed_previous {
            let sealed_len = usize::from(assembly.facts.sealed_len);
            let id = assembly.facts.id;
            let mut buffer = assembly.buffer;
            if self.open_previous_burst_packet(idx, id, &mut buffer[..sealed_len]) {
                delivered = true;
            } else {
                debug!(
                    peer = hex::encode(self.peers[idx].keys.id),
                    id, "drop: burst of the replaced session failed the counter its id names"
                );
                open_failed = true;
            }
        }
        if !parsed {
            BurstOutcome::NotABurst
        } else if delivered {
            BurstOutcome::Delivered
        } else if open_failed {
            BurstOutcome::OpenFailed
        } else {
            BurstOutcome::Pending
        }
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
        // A retry of the initiation that produced the current session:
        // the response it asked for crossed a lossy path. The stored
        // response answers the retry verbatim, so the switch completes
        // within one retry period instead of the next periodic
        // handshake. The token names a handshake this node verified
        // and answered in full, and the retry carries the same
        // signature: the check re-verifies it, so a forged variant of
        // a captured initiation answers nothing, and the endpoint
        // follows the retry's source the way every answered
        // initiation's does — the initiator may have roamed between
        // the attempt and the retry.
        if self.peers[idx]
            .session
            .as_ref()
            .is_some_and(|s| s.role == Role::Responder && s.token == initiation.token)
        {
            let our_id = self.secrets.identity();
            let transcript = initiation.transcript(&our_id);
            if crypto::verify_transcript(&initiation.initiator, &transcript, &initiation.signature)
                .is_err()
            {
                debug!("drop: retried initiation signature rejected");
                return;
            }
            self.set_endpoint(idx, from);
            if let Some(bytes) = self.retranslatable_response(idx, now) {
                info!(
                    peer = hex::encode(self.peers[idx].keys.id),
                    endpoint = %from,
                    "retry of an answered initiation; the stored response crosses again"
                );
                self.actions.push(Action::SendPacket { to: from, bytes });
            }
            return;
        }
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
        let bytes = response.encode();
        self.peers[idx].last_response = Some(CachedResponse {
            token: initiation.token,
            sent_at: now,
            bytes: bytes.clone(),
        });
        self.actions.push(Action::SendPacket { to: from, bytes });
    }

    /// The stored response of the handshake that produced the current
    /// session, when the token matches that session and the receive
    /// overlap still covers the retries of the initiation it answered.
    fn retranslatable_response(&self, idx: usize, now: Instant) -> Option<Vec<u8>> {
        let cached = self.peers[idx].last_response.as_ref()?;
        let session = self.peers[idx].session.as_ref()?;
        if cached.token != session.token {
            return None;
        }
        let overlap = self.config.session.receive_overlap();
        (now.duration_since(cached.sent_at) < overlap).then(|| cached.bytes.clone())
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
        // The response proved the peer derived the fresh keys; the
        // keepalive proves the same to it at once, so its sender stops
        // preferring the session this one replaced without waiting
        // for data traffic to carry the proof.
        if let Some(session) = self.peers[idx].session.as_mut() {
            self.actions.push(Action::SendPacket {
                to: from,
                bytes: session.seal_keepalive(),
            });
        }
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
        if let Some(session) = replaced {
            // The replaced session stays for receive through the
            // overlap, and its burst lane travels with it: the ids it
            // sealed live in the token of that session, so its bursts
            // reassemble apart from the fresh one's until both retire
            // together.
            self.peers[idx].previous = Some(PreviousSession {
                session,
                lane: std::mem::take(&mut self.bursts[idx].current),
                replaced_at: now,
            });
        }
        self.peers[idx].session = Some(Session::new(keys, role, token, now));
        self.peers[idx].rekey_at = now
            + match role {
                Role::Initiator => self.config.session.handshake_period,
                Role::Responder => self.config.session.responder_period(),
            };
        // The stored response of the replaced session belongs to it;
        // the fresh session has answered nothing yet.
        self.peers[idx].last_response = None;
        // The fresh lane starts empty behind the fresh counters and
        // the fresh segment key; whatever the endpoint failed under
        // either session before belongs to them.
        self.clear_data_failures(idx);
        if self.peers[idx].previous.is_some() {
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

/// What one burst datagram left behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BurstOutcome {
    /// The reassembly completed and the sealed packet opened; the
    /// frame is on its way to the interface.
    Delivered,
    /// The reassembly completed but the sealed packet failed the one
    /// counter its burst id names: the content is nobody's.
    OpenFailed,
    /// Chunks were stored and the reassembly waits for more.
    Pending,
    /// The datagram is no burst of this session; the caller falls
    /// back to the data attempt.
    NotABurst,
}

/// One peer's burst state: the decode lane of the current session,
/// the reassembly counters of the peer's whole history, and the bounds
/// both lanes of the peer run under. The lane of a replaced session
/// travels with that session — `PreviousSession` — so the two eras
/// reassemble apart, each behind its own newest id and completed
/// memory; the counters and the bounds stay, because a path's loss and
/// reordering outlive any one session.
#[derive(Default)]
struct PeerBursts {
    /// The lane of the current session.
    current: BurstLane,
    /// The counters of the peer's reassembly, outliving every session
    /// replacement: the lanes clear with their sessions, the
    /// diagnosis stays.
    stats: BurstStats,
    /// The bounds the peer's lanes run under, grown by the peer's own
    /// reordering and loss.
    bounds: BurstBounds,
}

/// The reassembly bounds one peer's lanes run under, and how they
/// grow. They start at the fixed defaults — the window count, the byte
/// budget, and the reassembly grace the constants name — and each
/// grows when the peer's own traffic says the default is short: an
/// eviction doubles the bound that fired, and a grace expiry doubles
/// the grace, both up to their limits. Growth is sticky and costs
/// nothing while the lanes sit idle, because the bounds only release
/// memory while windows exist. The limits hold the memory one lane of
/// a whitelisted peer — the only sender whose segments pass a lane's
/// tag — can pin, doubled for the duration of a receive overlap while
/// the replaced session's lane lives: the ceiling a broken or hostile
/// peer pays for.
#[derive(Debug, Clone, Copy)]
struct BurstBounds {
    /// How many unfinished bursts the lanes hold at once.
    max_open: usize,
    /// The bytes the open windows hold, each at its worst case.
    byte_budget: usize,
    /// How long one window tolerates silence from its last arriving
    /// segment.
    grace: Duration,
}

impl Default for BurstBounds {
    fn default() -> Self {
        BurstBounds {
            max_open: MAX_OPEN_BURSTS,
            byte_budget: WINDOW_BYTE_BUDGET,
            grace: REASSEMBLY_GRACE,
        }
    }
}

impl BurstBounds {
    /// Double the window count bound, when an eviction found it
    /// binding, up to the limit. Returns whether the bound moved.
    fn grow_open(&mut self) -> bool {
        let grown = self.max_open < MAX_OPEN_BURSTS_LIMIT;
        if grown {
            self.max_open = (self.max_open * 2).min(MAX_OPEN_BURSTS_LIMIT);
            info!(
                bound = self.max_open,
                "reassembly bound grew: the path holds more bursts in flight"
            );
        }
        grown
    }

    /// Double the byte budget bound, when an eviction found it
    /// binding, up to the limit. Returns whether the bound moved.
    fn grow_bytes(&mut self) -> bool {
        let grown = self.byte_budget < WINDOW_BYTE_BUDGET_LIMIT;
        if grown {
            self.byte_budget = (self.byte_budget * 2).min(WINDOW_BYTE_BUDGET_LIMIT);
            info!(
                bound = self.byte_budget,
                "reassembly bound grew: the path holds more window bytes in flight"
            );
        }
        grown
    }

    /// Double the grace bound, when a grace expiry found it binding,
    /// up to the limit. Returns whether the bound moved.
    fn grow_grace(&mut self) -> bool {
        let grown = self.grace < REASSEMBLY_GRACE_LIMIT;
        if grown {
            self.grace = (self.grace * 2).min(REASSEMBLY_GRACE_LIMIT);
            info!(
                grace = ?self.grace,
                "reassembly grace grew: the path spreads a burst wider"
            );
        }
        grown
    }
}

/// The decode windows of one session's bursts: the assemblies of the
/// newest unfinished bursts, keyed by burst id, bounded in count and
/// bytes and released by the reassembly grace.
///
/// A burst id that names no open window still opens one when the id is
/// newer than the newest id seen — the ordinary case — or when it sits
/// within `STALE_REOPEN_DISTANCE` behind the newest: reordering can
/// delay a whole burst past its successors, and a burst whose every
/// segment arrives late reassembles only through a window of its own.
/// Only the duplicate of a reassembled burst — an id the completed
/// memory holds — and the straggler of a burst too far behind store
/// nothing. The ring is bounded either way: the oldest window leaves
/// when the count or the byte budget would overflow, every window
/// leaves once its grace — renewed by each arriving segment — runs
/// out, and no window outlives the span.
struct BurstLane {
    /// The newest burst id of the session seen so far. It stays after
    /// its burst completed, so a duplicate cannot reopen a window.
    newest_id: Option<u32>,
    /// The open windows, oldest opened first. A newer id opens a
    /// window at the back, and a stale id reopens one beside it, so
    /// the front holds the window the bounds evict first.
    windows: VecDeque<OpenBurst>,
    /// The bytes the open windows hold, each at its worst case.
    bytes: usize,
    /// The ids of the bursts this lane reassembled, direct-mapped
    /// by the residue the `COMPLETED_SLOTS` documentation states:
    /// the duplicate of a completed burst finds its id here, whatever
    /// else completes around it, until the id leaves the stale
    /// distance. The slots are one more than the stale distance and
    /// the mask keeps the index inside, and each slot holds the id
    /// plus one, so the zeroed slot holds none.
    completed: Box<[u32]>,
}

impl Default for BurstLane {
    fn default() -> Self {
        BurstLane {
            newest_id: None,
            windows: VecDeque::new(),
            bytes: 0,
            completed: vec![0; COMPLETED_SLOTS].into_boxed_slice(),
        }
    }
}

impl std::fmt::Debug for BurstLane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BurstLane")
            .field("newest_id", &self.newest_id)
            .field("windows", &self.windows.len())
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

/// One unfinished burst under reassembly, with the moments its window
/// opened and its last segment arrived.
#[derive(Debug)]
struct OpenBurst {
    opened: Instant,
    last_arrival: Instant,
    assembly: BurstAssembly,
}

/// The bytes one burst's window holds at the most: every data chunk
/// and parity segment at the full chunk length.
fn window_bytes(facts: &burst::BurstFacts) -> usize {
    let chunk_len = usize::from(facts.stride) - burst::HEADER_LEN;
    let parities = facts.parity_count().unwrap_or(0);
    (usize::from(facts.data_count) + parities) * chunk_len
}

impl BurstLane {
    /// Release the windows the grace or the span retired, and count
    /// each cause. The grace runs from each window's last arriving
    /// segment, so a window the path still feeds stays open however
    /// long the stragglers spread; the span bounds every window from
    /// its opening however chatty its stragglers are. A released
    /// window leaves its bytes behind, and the burst's later segments
    /// answer to the open policy above. The counts feed the grace
    /// growth of the bounds.
    fn prune_expired(
        &mut self,
        now: Instant,
        grace: Duration,
        stats: &mut BurstStats,
    ) -> (usize, usize) {
        let mut grace_expired = 0;
        let mut span_expired = 0;
        let mut index = 0;
        while index < self.windows.len() {
            let expired = {
                let window = &self.windows[index];
                now.duration_since(window.last_arrival) > grace
                    || now.duration_since(window.opened) > REASSEMBLY_SPAN
            };
            if !expired {
                index += 1;
                continue;
            }
            let gone = self.windows.remove(index).expect("the window was checked");
            self.bytes -= window_bytes(&gone.assembly.facts);
            if now.duration_since(gone.opened) > REASSEMBLY_SPAN {
                span_expired += 1;
                stats.counters.span_expired += 1;
                debug!(
                    id = gone.assembly.facts.id,
                    "drop: reassembly span elapsed on an incomplete burst"
                );
            } else {
                grace_expired += 1;
                stats.counters.grace_expired += 1;
                debug!(
                    id = gone.assembly.facts.id,
                    "drop: reassembly grace elapsed on an incomplete burst"
                );
            }
        }
        (grace_expired, span_expired)
    }

    /// Open the window of `facts`, growing the bound that binds up to
    /// its limit before evicting anything, and evicting the oldest
    /// windows only once a bound sits there. One window always fits —
    /// the layout laws keep a single window far below the byte
    /// budget — so opening never fails.
    fn open(
        &mut self,
        facts: &burst::BurstFacts,
        now: Instant,
        stats: &mut BurstStats,
        bounds: &mut BurstBounds,
    ) {
        let budget = window_bytes(facts);
        loop {
            let count_binds = !self.windows.is_empty() && self.windows.len() >= bounds.max_open;
            let bytes_bind = !self.windows.is_empty() && self.bytes + budget > bounds.byte_budget;
            if !count_binds && !bytes_bind {
                break;
            }
            // The bound that binds grows first: the growth makes the
            // room this burst needs, and only a bound at its limit
            // evicts.
            if count_binds && bounds.grow_open() {
                continue;
            }
            if bytes_bind && bounds.grow_bytes() {
                continue;
            }
            let evicted = self.windows.pop_front().expect("the ring holds a window");
            self.bytes -= window_bytes(&evicted.assembly.facts);
            stats.counters.evicted += 1;
            debug!(
                id = evicted.assembly.facts.id,
                "drop: incomplete burst evicted by the window bounds"
            );
        }
        self.bytes += budget;
        self.windows.push_back(OpenBurst {
            opened: now,
            last_arrival: now,
            assembly: BurstAssembly::new(*facts),
        });
    }

    /// Store one verified chunk of a run. A run of a burst an open
    /// window holds joins it and renews it; a run of a newer burst id
    /// opens a fresh window; a run of an older id within the stale
    /// distance — a burst reordering delayed past its successors, or
    /// one whose window the bounds retired before its later segments
    /// arrived — opens one too, without moving the newest id, unless
    /// the id names a reassembled burst. The duplicate of a
    /// completed burst, and anything further behind, stores nothing.
    fn ingest(
        &mut self,
        facts: &burst::BurstFacts,
        index: u8,
        chunk: &[u8],
        now: Instant,
        stats: &mut BurstStats,
        bounds: &mut BurstBounds,
    ) {
        let window = if let Some(window) = self
            .windows
            .iter_mut()
            .find(|window| window.assembly.facts == *facts)
        {
            window.last_arrival = now;
            window
        } else if self
            .newest_id
            .is_none_or(|newest| burst_id_is_newer(facts.id, newest))
        {
            self.newest_id = Some(facts.id);
            self.open(facts, now, stats, bounds);
            self.windows.back_mut().expect("the window just opened")
        } else if self
            .newest_id
            .is_some_and(|newest| newest.wrapping_sub(facts.id) <= STALE_REOPEN_DISTANCE)
        {
            // The completed memory holds every id a segment may still
            // reopen — the slot count and the stale distance agree — so
            // a reassembled burst never reaches the open, whatever else
            // completed around it.
            let slot = (facts.id & COMPLETED_SLOT_MASK) as usize;
            if self.completed[slot] == facts.id.wrapping_add(1) {
                stats.counters.duplicates += 1;
                debug!(
                    id = facts.id,
                    "drop: segment of an already reassembled burst"
                );
                return;
            }
            stats.counters.reopened += 1;
            self.open(facts, now, stats, bounds);
            self.windows.back_mut().expect("the window just opened")
        } else {
            stats.counters.stale += 1;
            debug!(
                id = facts.id,
                "drop: segment of a burst too far behind the newest"
            );
            return;
        };
        window.assembly.store(index, chunk);
    }

    /// Take the window `facts` names when its stored chunks now
    /// complete the sealed packet, remembering the id as reassembled.
    /// A burst that names no window, or one still missing chunks,
    /// returns nothing.
    fn take_complete(
        &mut self,
        facts: &burst::BurstFacts,
        stats: &mut BurstStats,
    ) -> Option<BurstAssembly> {
        let position = self
            .windows
            .iter()
            .position(|window| window.assembly.facts == *facts)?;
        if !self.windows[position].assembly.complete() {
            return None;
        }
        let window = self.windows.remove(position)?;
        self.bytes -= window_bytes(&window.assembly.facts);
        let slot = (window.assembly.facts.id & COMPLETED_SLOT_MASK) as usize;
        self.completed[slot] = window.assembly.facts.id.wrapping_add(1);
        stats.counters.reassembled += 1;
        if window.assembly.recovered {
            stats.counters.recovered += 1;
        }
        Some(window.assembly)
    }
}

/// Whether burst id `candidate` is newer than `current` in the
/// modulo-2^32 serial order. The halfway distance is ambiguous and
/// treated as not newer.
fn burst_id_is_newer(candidate: u32, current: u32) -> bool {
    let distance = candidate.wrapping_sub(current);
    distance != 0 && distance < 1 << 31
}

/// One burst under reassembly: the sealed packet its chunks fill,
/// the parity chunks that arrived, and the data chunks present.
#[derive(Debug)]
struct BurstAssembly {
    /// The facts every segment header of the burst agreed on.
    facts: burst::BurstFacts,
    /// Whether completion needed parity: a recovered chunk arrived
    /// as no segment.
    recovered: bool,
    /// The sealed packet under construction, padded to full chunks:
    /// every data chunk lands at its own offset and the tail's pad
    /// stays zero.
    buffer: Vec<u8>,
    /// The parity payloads that arrived, indexed by parity slot.
    parities: [Option<Vec<u8>>; burst::MAX_PARITY_SEGMENTS],
    /// The data chunks that arrived, one bit each by chunk index.
    present: u64,
}

impl BurstAssembly {
    /// Build the assembly of one burst: an empty sealed packet and
    /// no chunks. The facts come off a verified header, so they
    /// describe a lawful burst.
    fn new(facts: burst::BurstFacts) -> BurstAssembly {
        let chunk_len = usize::from(facts.stride) - burst::HEADER_LEN;
        let data_count = usize::from(facts.data_count);
        BurstAssembly {
            facts,
            recovered: false,
            buffer: vec![0u8; data_count * chunk_len],
            parities: std::array::from_fn(|_| None),
            present: 0,
        }
    }

    /// The bytes one full chunk holds.
    fn chunk_len(&self) -> usize {
        usize::from(self.facts.stride) - burst::HEADER_LEN
    }

    /// Where chunk `index` lands in the sealed packet.
    fn chunk_offset(&self, index: u8) -> usize {
        usize::from(index) * self.chunk_len()
    }

    /// How many bytes of the sealed packet chunk `index` holds: a
    /// full chunk, or the tail's remainder.
    fn chunk_len_of(&self, index: u8) -> usize {
        let sealed_len = usize::from(self.facts.sealed_len);
        (self.chunk_offset(index) + self.chunk_len()).min(sealed_len) - self.chunk_offset(index)
    }

    /// Store one chunk. A chunk the assembly already holds changes
    /// nothing — the first copy stays — and a chunk of the wrong
    /// length holds no place at all.
    fn store(&mut self, index: u8, chunk: &[u8]) {
        let count = self.facts.data_count;
        if index < count {
            if self.present & (1 << index) != 0 || chunk.len() != self.chunk_len_of(index) {
                return;
            }
            let offset = self.chunk_offset(index);
            self.buffer[offset..offset + chunk.len()].copy_from_slice(chunk);
            self.present |= 1 << index;
            return;
        }
        let Some(slot) = index.checked_sub(count).map(usize::from) else {
            return;
        };
        let parities = self.facts.parity_count().unwrap_or(0);
        if slot >= parities
            || slot >= self.parities.len()
            || self.parities[slot].is_some()
            || chunk.len() != self.chunk_len()
        {
            return;
        }
        self.parities[slot] = Some(chunk.to_vec());
    }

    /// Whether the sealed packet is whole: either every data chunk
    /// arrived, or the surviving parity in each group rebuilds the
    /// missing chunks. The recovery marks every chunk it rebuilt in
    /// `present`, so a later call skips the work already done.
    fn complete(&mut self) -> bool {
        let count = usize::from(self.facts.data_count);
        let mask = (1u64 << count) - 1;
        if self.present == mask {
            return true;
        }
        let before = self.present;
        let complete = burst::recover(
            &self.facts,
            &mut self.buffer,
            &mut self.present,
            &self.parities,
        );
        if self.present != before {
            self.recovered = true;
        }
        complete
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

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{
        burst_id_is_newer, reassembly_summary_due, window_bytes, BurstBounds, BurstLane,
        BurstStats, COMPLETED_SLOTS, MAX_OPEN_BURSTS, MAX_OPEN_BURSTS_LIMIT, REASSEMBLY_GRACE,
        REASSEMBLY_GRACE_LIMIT, REASSEMBLY_SPAN, REASSEMBLY_SUMMARY_PERIOD, STALE_REOPEN_DISTANCE,
        WINDOW_BYTE_BUDGET, WINDOW_BYTE_BUDGET_LIMIT,
    };
    use crate::burst::{self, BurstFacts};

    #[test]
    fn burst_ids_order_by_serial_arithmetic() {
        assert!(burst_id_is_newer(2, 1));
        assert!(!burst_id_is_newer(1, 2));
        assert!(!burst_id_is_newer(7, 7));
        // Wrapping past the top of the id space stays ordered.
        assert!(burst_id_is_newer(0, u32::MAX));
        assert!(!burst_id_is_newer(u32::MAX, 0));
        // The halfway distance is ambiguous and treated as stale.
        assert!(burst_id_is_newer((1 << 31) - 1, 0));
        assert!(!burst_id_is_newer(1 << 31, 0));
        assert!(!burst_id_is_newer((1 << 31) + 1, 0));
    }

    /// One millisecond short of the reassembly grace: the renewal
    /// cadence the grace tests use, inside the grace by construction.
    fn grace_step() -> Duration {
        REASSEMBLY_GRACE
            .checked_sub(Duration::from_millis(1))
            .expect("the grace holds more than a millisecond")
    }

    /// The lawful facts of a burst of `sealed_len` bytes at `stride`,
    /// with the id `id`.
    fn facts_of(sealed_len: usize, stride: u16, id: u32) -> BurstFacts {
        let layout = burst::layout(sealed_len, stride, burst::ParityProfile::Adaptive)
            .expect("lawful facts");
        BurstFacts {
            stride: layout.stride,
            scheme: layout.scheme,
            data_count: u8::try_from(layout.data_count).expect("the count fits a byte"),
            sealed_len: u16::try_from(sealed_len).expect("the length fits the field"),
            id,
        }
    }

    /// The bytes chunk `index` of `facts` holds.
    fn chunk_len_of(facts: &BurstFacts, index: u8) -> usize {
        let chunk_len = usize::from(facts.stride) - burst::HEADER_LEN;
        let sealed = usize::from(facts.sealed_len);
        let offset = usize::from(index) * chunk_len;
        (offset + chunk_len).min(sealed) - offset
    }

    /// Ingest one chunk of `index` into the lane at `now`.
    fn ingest(
        lane: &mut BurstLane,
        stats: &mut BurstStats,
        bounds: &mut BurstBounds,
        facts: &BurstFacts,
        index: u8,
        now: Instant,
    ) {
        let chunk = vec![0xa5u8; chunk_len_of(facts, index)];
        lane.ingest(facts, index, &chunk, now, stats, bounds);
    }

    /// Ingest every chunk of `facts` into the lane at `now`.
    fn ingest_all(
        lane: &mut BurstLane,
        stats: &mut BurstStats,
        bounds: &mut BurstBounds,
        facts: &BurstFacts,
        now: Instant,
    ) {
        for index in 0..facts.data_count {
            ingest(lane, stats, bounds, facts, index, now);
        }
    }

    /// The burst ids of the open windows, oldest first.
    fn open_ids(lane: &BurstLane) -> Vec<u32> {
        lane.windows
            .iter()
            .map(|open| open.assembly.facts.id)
            .collect()
    }

    #[test]
    fn stragglers_of_an_older_burst_complete_their_own_window() {
        // Three bursts open windows; the oldest completes from the
        // stragglers that arrive after the newer ones opened.
        let now = Instant::now();
        let mut lane = BurstLane::default();
        let mut stats = BurstStats::default();
        let mut bounds = BurstBounds::default();
        let first = facts_of(400, 100, 7);
        let second = facts_of(400, 100, 8);
        let third = facts_of(400, 100, 9);
        ingest(&mut lane, &mut stats, &mut bounds, &first, 0, now);
        ingest(&mut lane, &mut stats, &mut bounds, &second, 0, now);
        ingest(&mut lane, &mut stats, &mut bounds, &third, 0, now);
        assert_eq!(open_ids(&lane), vec![7, 8, 9]);
        for index in 1..first.data_count {
            ingest(&mut lane, &mut stats, &mut bounds, &first, index, now);
        }
        let completed = lane
            .take_complete(&first, &mut stats)
            .expect("the oldest completes");
        assert_eq!(completed.facts, first);
        assert_eq!(open_ids(&lane), vec![8, 9]);
    }

    #[test]
    fn the_count_bound_grows_before_it_evicts() {
        // One window more than the default bound opens: the bound
        // doubles to hold it, nothing leaves, and the path that needs
        // the extra window keeps every burst.
        let now = Instant::now();
        let mut lane = BurstLane::default();
        let mut stats = BurstStats::default();
        let mut bounds = BurstBounds::default();
        for id in 1..=u32::try_from(MAX_OPEN_BURSTS).expect("the bound fits an id") + 1 {
            let facts = facts_of(400, 100, id);
            ingest(&mut lane, &mut stats, &mut bounds, &facts, 0, now);
        }
        assert_eq!(lane.windows.len(), MAX_OPEN_BURSTS + 1);
        assert_eq!(bounds.max_open, 2 * MAX_OPEN_BURSTS);
        assert_eq!(stats.counters.evicted, 0);
        assert_eq!(open_ids(&lane).first(), Some(&1));

        // A path deeper than the limit holds no more than the limit:
        // past the ceiling the oldest burst leaves, and its
        // re-delivered segments reopen a window within the stale
        // distance, but the eviction released the first copies, so
        // only what re-arrives reassembles — a straggler tail alone
        // never completes the burst.
        bounds.max_open = MAX_OPEN_BURSTS_LIMIT;
        for id in 1..=u32::try_from(MAX_OPEN_BURSTS_LIMIT).expect("the limit fits an id") + 1 {
            let facts = facts_of(400, 100, id);
            ingest(&mut lane, &mut stats, &mut bounds, &facts, 0, now);
        }
        assert_eq!(lane.windows.len(), MAX_OPEN_BURSTS_LIMIT);
        assert_eq!(
            open_ids(&lane).first(),
            Some(&2),
            "the oldest burst left the ring"
        );
        assert_eq!(stats.counters.evicted, 1);
        let evicted = facts_of(400, 100, 1);
        ingest(&mut lane, &mut stats, &mut bounds, &evicted, 1, now);
        assert!(lane.take_complete(&evicted, &mut stats).is_none());
        assert_eq!(lane.windows.len(), MAX_OPEN_BURSTS_LIMIT);
        // A whole re-delivered burst reopens and reassembles from the
        // re-arrived segments alone.
        ingest_all(&mut lane, &mut stats, &mut bounds, &evicted, now);
        assert!(lane.take_complete(&evicted, &mut stats).is_some());
        // The newest window still completes from its stragglers.
        let newest = facts_of(
            400,
            100,
            u32::try_from(MAX_OPEN_BURSTS_LIMIT).expect("the limit fits") + 1,
        );
        ingest_all(&mut lane, &mut stats, &mut bounds, &newest, now);
        assert!(lane.take_complete(&newest, &mut stats).is_some());
    }

    #[test]
    fn the_byte_bound_grows_before_it_evicts() {
        // A stride near the header field's top makes one window hold
        // about 192 KB — the default budget holds ten of those, far
        // below the count bound — so the bytes bind first, and the
        // budget doubles to hold the eleventh.
        let now = Instant::now();
        let mut lane = BurstLane::default();
        let mut stats = BurstStats::default();
        let mut bounds = BurstBounds::default();
        let stride = u16::MAX;
        let sealed_len = usize::from(stride) - burst::HEADER_LEN + 1;
        for id in 1..=11 {
            let facts = facts_of(sealed_len, stride, id);
            ingest(&mut lane, &mut stats, &mut bounds, &facts, 0, now);
        }
        assert_eq!(lane.windows.len(), 11, "the grown budget held the ring");
        assert_eq!(bounds.byte_budget, 2 * WINDOW_BYTE_BUDGET);
        assert_eq!(stats.counters.evicted, 0);

        // Past the byte ceiling the bound no longer makes room: the
        // oldest windows leave instead, and the bytes the ring holds
        // stay under the ceiling.
        bounds.byte_budget = WINDOW_BYTE_BUDGET_LIMIT;
        for id in 12..=43 {
            let facts = facts_of(sealed_len, stride, id);
            ingest(&mut lane, &mut stats, &mut bounds, &facts, 0, now);
        }
        assert!(
            stats.counters.evicted >= 1,
            "the ceiling evicted the oldest windows"
        );
        assert!(lane.bytes <= bounds.byte_budget);
    }

    #[test]
    fn the_grace_grows_when_a_window_expires_by_it() {
        // A path that spreads one burst's arrivals wider than the
        // grace loses the window to the expiry, and the grace doubles:
        // the spread that follows lands inside the grown bound and the
        // burst completes.
        let now = Instant::now();
        let mut lane = BurstLane::default();
        let mut stats = BurstStats::default();
        let mut bounds = BurstBounds::default();
        let first = facts_of(400, 100, 7);
        ingest(&mut lane, &mut stats, &mut bounds, &first, 0, now);
        let (grace_expired, _) = lane.prune_expired(
            now + REASSEMBLY_GRACE + Duration::from_millis(1),
            bounds.grace,
            &mut stats,
        );
        assert_eq!(grace_expired, 1);
        assert!(bounds.grow_grace());
        assert_eq!(bounds.grace, 2 * REASSEMBLY_GRACE);
        // The reopened window survives a spread one step short of the
        // grown grace between arrivals and completes: the release
        // dropped the first copy's chunks, so the re-delivery carries
        // every chunk again.
        let mut arrival = now + REASSEMBLY_GRACE + Duration::from_millis(1);
        for index in 0..first.data_count {
            arrival += bounds
                .grace
                .checked_sub(Duration::from_millis(1))
                .expect("the grown grace holds more than a millisecond");
            lane.prune_expired(arrival, bounds.grace, &mut stats);
            ingest(&mut lane, &mut stats, &mut bounds, &first, index, arrival);
        }
        assert!(lane.take_complete(&first, &mut stats).is_some());
        // The grace grows no further while no window expires by it,
        // and never past its limit.
        assert_eq!(bounds.grace, 2 * REASSEMBLY_GRACE);
        bounds.grace = REASSEMBLY_GRACE_LIMIT;
        assert!(!bounds.grow_grace());
    }

    #[test]
    fn the_grace_releases_idle_windows_and_their_bytes() {
        let now = Instant::now();
        let mut lane = BurstLane::default();
        let mut stats = BurstStats::default();
        let mut bounds = BurstBounds::default();
        let first = facts_of(400, 100, 7);
        let second = facts_of(400, 100, 8);
        ingest(&mut lane, &mut stats, &mut bounds, &first, 0, now);
        ingest(&mut lane, &mut stats, &mut bounds, &second, 0, now);
        let held = lane.bytes;
        assert!(held > 0);
        // At the grace edge the windows stay; one moment past it,
        // every idle window releases.
        lane.prune_expired(now + REASSEMBLY_GRACE, bounds.grace, &mut stats);
        assert_eq!(lane.windows.len(), 2);
        lane.prune_expired(
            now + REASSEMBLY_GRACE + Duration::from_millis(1),
            bounds.grace,
            &mut stats,
        );
        assert!(lane.windows.is_empty());
        assert_eq!(lane.bytes, 0);
        assert_eq!(stats.counters.grace_expired, 2);
        // The straggler of a released window reopens one — the burst
        // never reassembled, so a whole re-delivery would — and the
        // reopened window idles out by the grace like any other. The
        // newest id stays untouched by the reopen.
        let later = now + REASSEMBLY_GRACE + Duration::from_millis(1);
        ingest(&mut lane, &mut stats, &mut bounds, &first, 1, later);
        assert_eq!(open_ids(&lane), vec![7]);
        assert_eq!(lane.newest_id, Some(8));
        lane.prune_expired(
            later + REASSEMBLY_GRACE + Duration::from_millis(1),
            bounds.grace,
            &mut stats,
        );
        assert!(lane.windows.is_empty());
        assert_eq!(lane.bytes, 0);
    }

    #[test]
    fn each_arriving_segment_renews_the_grace_of_its_window() {
        // A path that spreads one burst's segments over longer than
        // the grace still reassembles the burst: each arrival resets
        // the idle clock, so the window outlives the spread as long as
        // the gaps between arrivals stay inside the grace.
        let now = Instant::now();
        let mut lane = BurstLane::default();
        let mut stats = BurstStats::default();
        let mut bounds = BurstBounds::default();
        let first = facts_of(400, 100, 7);
        let second = facts_of(400, 100, 8);
        ingest(&mut lane, &mut stats, &mut bounds, &first, 0, now);
        ingest(&mut lane, &mut stats, &mut bounds, &second, 0, now);
        // Six arrivals one step short of the grace apart keep the
        // windows alive six graces past their opening; a duplicate
        // segment renews the window as well as a fresh one, while the
        // window nothing renews releases by the grace.
        let mut arrival = now;
        for _ in 0..6 {
            arrival += grace_step();
            lane.prune_expired(arrival, bounds.grace, &mut stats);
            ingest(&mut lane, &mut stats, &mut bounds, &first, 0, arrival);
            ingest(&mut lane, &mut stats, &mut bounds, &second, 0, arrival);
        }
        assert_eq!(open_ids(&lane), vec![7, 8]);
        // The spread burst completes from its later chunks long past
        // the grace its window opened under.
        for index in 1..first.data_count {
            ingest(&mut lane, &mut stats, &mut bounds, &first, index, arrival);
        }
        assert!(lane.take_complete(&first, &mut stats).is_some());
        assert_eq!(lane.newest_id, Some(8));
    }

    #[test]
    fn the_span_releases_a_window_the_arrivals_keep_alive() {
        // The grace renews with each arrival, so a burst that never
        // completes could hold its window forever; the span bounds
        // every window from its opening, however chatty its
        // stragglers.
        let now = Instant::now();
        let mut lane = BurstLane::default();
        let mut stats = BurstStats::default();
        let mut bounds = BurstBounds::default();
        let first = facts_of(400, 100, 7);
        ingest(&mut lane, &mut stats, &mut bounds, &first, 0, now);
        // Renewals one step short of the grace apart: the loop stops
        // before the span, and the last renewal lands inside the grace
        // of the span edge, so only the span can release the window
        // at the edge.
        let mut arrival = now;
        while arrival + grace_step() < now + REASSEMBLY_SPAN {
            arrival += grace_step();
            lane.prune_expired(arrival, bounds.grace, &mut stats);
            ingest(&mut lane, &mut stats, &mut bounds, &first, 0, arrival);
        }
        assert_eq!(open_ids(&lane), vec![7]);
        lane.prune_expired(
            now + REASSEMBLY_SPAN + Duration::from_millis(1),
            bounds.grace,
            &mut stats,
        );
        assert!(lane.windows.is_empty(), "the span released the window");
        assert_eq!(lane.bytes, 0);
        assert_eq!(stats.counters.span_expired, 1);
        assert_eq!(stats.counters.grace_expired, 0);
    }

    #[test]
    fn a_burst_superseded_before_any_segment_arrives_reopens_a_window() {
        // Reordering can delay a whole burst past its successors:
        // every segment of the older burst arrives behind a newer
        // burst's first segment, so the older id never opened a
        // window while it was the newest traffic. The stale distance
        // lets it open one late and reassemble.
        let now = Instant::now();
        let mut lane = BurstLane::default();
        let mut stats = BurstStats::default();
        let mut bounds = BurstBounds::default();
        let older = facts_of(400, 100, 7);
        let newer = facts_of(400, 100, 8);
        ingest_all(&mut lane, &mut stats, &mut bounds, &newer, now);
        assert_eq!(lane.newest_id, Some(8));
        // The whole older burst arrives behind the newer one and
        // reassembles through a reopened window; the newest id
        // stands.
        ingest_all(&mut lane, &mut stats, &mut bounds, &older, now);
        assert_eq!(open_ids(&lane), vec![8, 7]);
        assert_eq!(lane.newest_id, Some(8));
        assert!(lane.take_complete(&older, &mut stats).is_some());
        assert_eq!(open_ids(&lane), vec![8]);
        // The reassembled id is remembered: a duplicate stores
        // nothing.
        ingest(&mut lane, &mut stats, &mut bounds, &older, 0, now);
        assert_eq!(open_ids(&lane), vec![8]);
    }

    #[test]
    fn a_burst_far_behind_the_newest_opens_no_window() {
        let now = Instant::now();
        let mut lane = BurstLane::default();
        let mut stats = BurstStats::default();
        let mut bounds = BurstBounds::default();
        let fresh = facts_of(400, 100, 1_000_000);
        ingest(&mut lane, &mut stats, &mut bounds, &fresh, 0, now);
        // One id inside the stale distance reopens a window; one past
        // it names traffic too old for its stragglers to matter.
        let edge = facts_of(400, 100, 1_000_000 - STALE_REOPEN_DISTANCE);
        ingest(&mut lane, &mut stats, &mut bounds, &edge, 0, now);
        assert_eq!(
            open_ids(&lane),
            vec![1_000_000, 1_000_000 - STALE_REOPEN_DISTANCE]
        );
        let ancient = facts_of(400, 100, 1_000_000 - STALE_REOPEN_DISTANCE - 1);
        ingest_all(&mut lane, &mut stats, &mut bounds, &ancient, now);
        assert_eq!(
            open_ids(&lane),
            vec![1_000_000, 1_000_000 - STALE_REOPEN_DISTANCE],
            "the ancient burst opened nothing"
        );
        assert_eq!(lane.newest_id, Some(1_000_000));
    }

    #[test]
    fn the_completed_memory_covers_every_reopenable_id() {
        // The completed memory is direct-mapped over the ids a segment
        // may still reopen: one more slot than the stale distance, so
        // no two reopenable ids share a slot.
        assert_eq!(STALE_REOPEN_DISTANCE as usize + 1, COMPLETED_SLOTS);
    }

    #[test]
    fn the_completed_memory_holds_an_id_however_much_completes_around_it() {
        // A duplicating path may re-deliver a reassembled burst long
        // after it completed, behind thousands of bursts that completed
        // since. The memory is direct-mapped, so the id stays remembered
        // for exactly as long as its segments may still reopen a
        // window, whatever else completes around it, and a burst the
        // path delayed whole reopens one as soon as it never completed.
        let now = Instant::now();
        let mut lane = BurstLane::default();
        let mut stats = BurstStats::default();
        let mut bounds = BurstBounds::default();
        let newest = 5000u32;
        for id in 1..=newest {
            if id == 3 {
                // The one burst the path delayed whole.
                continue;
            }
            let facts = facts_of(400, 100, id);
            ingest_all(&mut lane, &mut stats, &mut bounds, &facts, now);
            assert!(lane.take_complete(&facts, &mut stats).is_some());
        }
        assert_eq!(lane.newest_id, Some(newest));
        // The oldest completed burst still sits within the stale
        // distance: its duplicate finds its slot and stores nothing.
        let oldest = facts_of(400, 100, 1);
        ingest_all(&mut lane, &mut stats, &mut bounds, &oldest, now);
        assert!(lane.windows.is_empty(), "the duplicate reopened nothing");
        // The delayed burst, older than every completion since, opens
        // its own window and reassembles.
        let delayed = facts_of(400, 100, 3);
        ingest_all(&mut lane, &mut stats, &mut bounds, &delayed, now);
        assert!(lane.take_complete(&delayed, &mut stats).is_some());
        assert_eq!(
            lane.newest_id,
            Some(newest),
            "the reopen moved no newest id"
        );
    }

    #[test]
    fn the_reassembly_counters_name_each_cause() {
        let now = Instant::now();
        let mut lane = BurstLane::default();
        let mut stats = BurstStats::default();
        let mut bounds = BurstBounds::default();
        let first = facts_of(400, 100, 7);

        // An ordinary reassembly counts alone.
        ingest_all(&mut lane, &mut stats, &mut bounds, &first, now);
        assert!(lane.take_complete(&first, &mut stats).is_some());
        assert_eq!(stats.counters.reassembled, 1);
        assert_eq!(stats.counters.recovered, 0);

        // A reassembly the parity rebuilt counts its recovery.
        let parity = facts_of(400, 100, 8);
        for index in 0..parity.data_count {
            if index != 2 {
                ingest(&mut lane, &mut stats, &mut bounds, &parity, index, now);
            }
        }
        let chunk_len = usize::from(parity.stride) - burst::HEADER_LEN;
        let parity_chunk = vec![0xa5; chunk_len];
        lane.ingest(
            &parity,
            parity.data_count,
            &parity_chunk,
            now,
            &mut stats,
            &mut bounds,
        );
        assert!(lane.take_complete(&parity, &mut stats).is_some());
        assert_eq!(stats.counters.reassembled, 2);
        assert_eq!(stats.counters.recovered, 1);

        // A duplicate of a reassembled burst counts.
        ingest(&mut lane, &mut stats, &mut bounds, &first, 0, now);
        assert_eq!(stats.counters.duplicates, 1);

        // A whole burst behind the newest reopens a window.
        let older = facts_of(400, 100, 6);
        ingest(&mut lane, &mut stats, &mut bounds, &older, 0, now);
        assert_eq!(stats.counters.reopened, 1);

        // A burst too far behind the newest counts as stale.
        let fresh = facts_of(400, 100, 100_000);
        ingest(&mut lane, &mut stats, &mut bounds, &fresh, 0, now);
        let ancient = facts_of(400, 100, 1_000);
        ingest(&mut lane, &mut stats, &mut bounds, &ancient, 0, now);
        assert_eq!(stats.counters.stale, 1);

        // The silent windows the grace releases count, two at once.
        lane.prune_expired(
            now + REASSEMBLY_GRACE + Duration::from_millis(1),
            bounds.grace,
            &mut stats,
        );
        assert_eq!(stats.counters.grace_expired, 2);
    }

    #[test]
    fn the_reassembly_summary_waits_for_the_period_and_a_change() {
        // The summary states a peer's counters only once its period
        // elapsed and the counters moved since the last statement, so
        // a clean giant path stays silent and a reordering one speaks
        // once a minute.
        let now = Instant::now();
        let mut stats = BurstStats::default();
        assert!(!reassembly_summary_due(&stats, now));
        stats.stated_at = Some(now);
        assert!(!reassembly_summary_due(
            &stats,
            (now + REASSEMBLY_SUMMARY_PERIOD)
                .checked_sub(Duration::from_millis(1))
                .expect("the period holds more than a millisecond")
        ));
        assert!(
            !reassembly_summary_due(&stats, now + REASSEMBLY_SUMMARY_PERIOD),
            "the period elapsed but nothing moved"
        );
        stats.counters.reopened += 1;
        assert!(reassembly_summary_due(
            &stats,
            now + REASSEMBLY_SUMMARY_PERIOD
        ));
        // A statement resets the comparison: the summary goes quiet
        // until the counters move again.
        stats.stated = stats.counters;
        assert!(
            !reassembly_summary_due(&stats, now + 2 * REASSEMBLY_SUMMARY_PERIOD),
            "the counters stand since the statement"
        );
    }

    #[test]
    fn a_completed_burst_does_not_reopen_for_duplicates() {
        let now = Instant::now();
        let mut lane = BurstLane::default();
        let mut stats = BurstStats::default();
        let mut bounds = BurstBounds::default();
        let first = facts_of(400, 100, 7);
        ingest_all(&mut lane, &mut stats, &mut bounds, &first, now);
        assert!(lane.take_complete(&first, &mut stats).is_some());
        assert!(lane.windows.is_empty());
        assert_eq!(lane.bytes, 0);
        for index in 0..first.data_count {
            ingest(&mut lane, &mut stats, &mut bounds, &first, index, now);
        }
        assert!(lane.windows.is_empty(), "the duplicate reopened nothing");
        assert_eq!(lane.bytes, 0);
        // The completed memory holds the id while later bursts pass
        // through it.
        let second = facts_of(400, 100, 8);
        ingest_all(&mut lane, &mut stats, &mut bounds, &second, now);
        assert!(lane.take_complete(&second, &mut stats).is_some());
        ingest(&mut lane, &mut stats, &mut bounds, &first, 0, now);
        assert!(
            lane.windows.is_empty(),
            "the completed id still reopens nothing"
        );
        // The completed memory belongs to the one session that filled
        // it: a fresh lane starts empty behind a fresh session, and
        // the id it never saw opens a window of its own.
        let mut fresh = BurstLane::default();
        let mut fresh_stats = BurstStats::default();
        let mut fresh_bounds = BurstBounds::default();
        ingest(
            &mut fresh,
            &mut fresh_stats,
            &mut fresh_bounds,
            &first,
            0,
            now,
        );
        assert_eq!(open_ids(&fresh), vec![7], "the fresh lane accepts the id");
    }

    #[test]
    fn the_open_windows_account_their_worst_case_bytes() {
        // The accounting holds the worst case — every data chunk and
        // parity at the full chunk length — so a window that stored
        // nothing yet already holds its whole budget.
        let now = Instant::now();
        let mut lane = BurstLane::default();
        let mut stats = BurstStats::default();
        let mut bounds = BurstBounds::default();
        let first = facts_of(400, 100, 7);
        ingest(&mut lane, &mut stats, &mut bounds, &first, 0, now);
        assert_eq!(lane.bytes, window_bytes(&first));
        ingest_all(&mut lane, &mut stats, &mut bounds, &first, now);
        assert_eq!(lane.bytes, window_bytes(&first));
        assert!(lane.take_complete(&first, &mut stats).is_some());
        assert_eq!(lane.bytes, 0);
    }

    /// The layout laws keep one window far below the byte budget, so
    /// opening a window never fails: the widest burst the header
    /// fields can name — two data chunks and one XOR parity at the
    /// widest stride — holds about 192 KB, and no other lawful shape
    /// holds more, because a third chunk needs a sealed length the
    /// 16-bit field cannot carry at that stride.
    #[test]
    fn one_window_always_fits_the_byte_budget() {
        let stride = u16::MAX;
        let chunk_len = usize::from(stride) - burst::HEADER_LEN;
        let widest = facts_of(chunk_len + 1, stride, 7);
        assert_eq!(usize::from(widest.data_count), 2, "two chunks at the top");
        assert!(window_bytes(&widest) < WINDOW_BYTE_BUDGET);
        // A window of the most data chunks at a normal stride —
        // forty-five plus four striped parities — holds less still.
        let many = facts_of(45 * 1452, 1472, 7);
        assert_eq!(usize::from(many.data_count), 45);
        assert!(window_bytes(&many) < window_bytes(&widest));
    }
}
