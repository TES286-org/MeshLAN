//! Cryptography: node key material, the handshake key agreement, the
//! key derivation, and the AES-GCM data protection.
//!
//! Every choice here is specified in `docs/PROTOCOL.md`:
//!
//! - identity and signatures: Ed25519 (RFC 8032);
//! - classical key agreement: X25519 (RFC 7748);
//! - post-quantum key agreement: ML-KEM-768 (FIPS 203);
//! - key derivation: HKDF-SHA-256 (RFC 5869) and HMAC-SHA-256;
//! - data protection: AES-256-GCM (NIST SP 800-38D).

use std::net::SocketAddr;

use aes::cipher::block::BlockCipherEncrypt;
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::aead::{AeadInOut, KeyInit, Tag};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};
use ml_kem::ml_kem_768::{DecapsulationKey as KemDk, EncapsulationKey as KemEk};
use ml_kem::MlKem768;
use rand_core::{OsRng, TryRngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XSecret};

use crate::frame::{self, DecompressedView};
use crate::{sizes, Error, Mac, PeerId, Token};

/// Labels used in the HKDF expansion and the confirmation MAC.
mod labels {
    /// Traffic key of the initiator's direction.
    pub const INITIATE: &[u8] = b"MeshLAN-v1 initiate traffic";
    /// Traffic key of the responder's direction.
    pub const RESPOND: &[u8] = b"MeshLAN-v1 respond traffic";
    /// Segment-header key of the initiator's direction.
    pub const INITIATE_SEGMENT: &[u8] = b"MeshLAN-v1 initiate segment";
    /// Segment-header key of the responder's direction.
    pub const RESPOND_SEGMENT: &[u8] = b"MeshLAN-v1 respond segment";
    /// Confirmation MAC key.
    pub const CONFIRM: &[u8] = b"MeshLAN-v1 confirmation";
    /// The key of the address tag of an initiation.
    pub const MAC: &[u8] = b"MeshLAN-v1 initiation mac key";
    /// The cookie a responder bakes.
    pub const COOKIE: &[u8] = b"MeshLAN-v1 cookie";
    /// The key that seals one cookie reply.
    pub const COOKIE_REPLY: &[u8] = b"MeshLAN-v1 cookie reply key";
}

/// The long-term key material of one node.
pub struct NodeSecrets {
    signing: SigningKey,
    signing_seed: [u8; sizes::ED_SEED],
    kem: KemDk,
    kem_seed: [u8; sizes::MLKEM_SEED],
}

impl NodeSecrets {
    /// Generate fresh key material with the operating system RNG.
    pub fn generate() -> Self {
        let mut signing_seed = [0u8; sizes::ED_SEED];
        OsRng.try_fill_bytes(&mut signing_seed).expect("system rng");
        let (kem, _) = MlKem768::generate_keypair();
        let seed = kem.to_seed().expect("fresh key material has a seed");
        let mut kem_seed = [0u8; sizes::MLKEM_SEED];
        kem_seed.copy_from_slice(&seed[..]);
        NodeSecrets {
            signing: SigningKey::from_bytes(&signing_seed),
            signing_seed,
            kem,
            kem_seed,
        }
    }

    /// Restore key material from the two seeds written by the daemon.
    pub fn from_seeds(signing_seed: &[u8], kem_seed: &[u8]) -> Result<Self, Error> {
        if signing_seed.len() != sizes::ED_SEED || kem_seed.len() != sizes::MLKEM_SEED {
            return Err(Error::config(
                "key file seed lengths do not match the protocol",
            ));
        }
        let mut ed = [0u8; sizes::ED_SEED];
        ed.copy_from_slice(signing_seed);
        let mut kem = [0u8; sizes::MLKEM_SEED];
        kem.copy_from_slice(kem_seed);
        Ok(NodeSecrets {
            signing: SigningKey::from_bytes(&ed),
            signing_seed: ed,
            kem: KemDk::from_seed(kem.into()),
            kem_seed: kem,
        })
    }

    /// The Ed25519 seed, for the key file.
    pub fn signing_seed(&self) -> &[u8] {
        &self.signing_seed
    }

    /// The ML-KEM decapsulation seed, for the key file.
    pub fn kem_seed(&self) -> &[u8] {
        &self.kem_seed
    }

    /// This node's Ed25519 public key: its identity.
    pub fn identity(&self) -> PeerId {
        *self.signing.verifying_key().as_bytes()
    }

    /// The ML-KEM encapsulation key peers address material to.
    pub fn kem_public(&self) -> [u8; sizes::MLKEM_EK] {
        let ek = self.kem.encapsulation_key().to_bytes();
        let mut out = [0u8; sizes::MLKEM_EK];
        out.copy_from_slice(&ek[..]);
        out
    }

    /// Sign a transcript.
    pub(crate) fn sign(&self, message: &[u8]) -> Signature {
        self.signing.sign(message)
    }

    /// The ML-KEM shared secret an initiation's ciphertext holds.
    ///
    /// FIPS 203 defines decapsulation of a modified ciphertext to
    /// yield a pseudorandom secret, so a tampered ciphertext fails the
    /// confirmation check later instead of leaking an oracle here.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; sizes::MLKEM_SS], Error> {
        if ciphertext.len() != sizes::MLKEM_CT {
            return Err(Error::malformed("initiation ML-KEM ciphertext length"));
        }
        let mut ct = [0u8; sizes::MLKEM_CT];
        ct.copy_from_slice(ciphertext);
        let shared = self.kem.decapsulate(&ct.into());
        let mut out = [0u8; sizes::MLKEM_SS];
        out.copy_from_slice(&shared);
        Ok(out)
    }
}

impl std::fmt::Debug for NodeSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeSecrets")
            .field("identity", &hex::encode(self.identity()))
            .finish_non_exhaustive()
    }
}

/// The public key material of one peer, as configured.
pub struct PeerKeys {
    /// The peer's Ed25519 public key: its identity and whitelist entry.
    pub id: PeerId,
    /// The peer's ML-KEM-768 encapsulation key.
    pub kem: KemEk,
    /// The configured endpoint, if this node can initiate toward the
    /// peer.
    pub endpoint: Option<SocketAddr>,
}

impl PeerKeys {
    /// Parse a peer's public material.
    pub fn parse(id: &PeerId, kem: &[u8], endpoint: Option<SocketAddr>) -> Result<Self, Error> {
        let kem = <KemEk as TryKeyInit>::new_from_slice(kem)
            .map_err(|_| Error::config("peer ML-KEM encapsulation key is not valid"))?;
        Ok(PeerKeys {
            id: *id,
            kem,
            endpoint,
        })
    }
}

impl std::fmt::Debug for PeerKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerKeys")
            .field("id", &hex::encode(self.id))
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

/// The ephemeral material an initiator holds during a handshake.
pub struct InitiatorSecrets {
    /// The X25519 ephemeral secret.
    pub x25519: XSecret,
    /// The shared secret inside the ML-KEM encapsulation.
    pub kem_shared: [u8; sizes::MLKEM_SS],
    /// The ML-KEM ciphertext to send in the initiation.
    pub kem_ct: [u8; sizes::MLKEM_CT],
}

impl InitiatorSecrets {
    /// Generate fresh ephemeral material for an initiation toward
    /// `peer`.
    pub fn generate(peer: &PeerKeys) -> Result<Self, Error> {
        let mut seed = [0u8; sizes::X25519_PUB];
        OsRng.try_fill_bytes(&mut seed).expect("system rng");
        let (ct, shared) = peer.kem.encapsulate();
        let mut kem_shared = [0u8; sizes::MLKEM_SS];
        kem_shared.copy_from_slice(&shared);
        let mut kem_ct = [0u8; sizes::MLKEM_CT];
        kem_ct.copy_from_slice(&ct[..]);
        Ok(InitiatorSecrets {
            x25519: XSecret::from(seed),
            kem_shared,
            kem_ct,
        })
    }
}

/// The public half of the initiator's ephemeral material.
pub fn initiator_ephemeral_public(secrets: &InitiatorSecrets) -> [u8; sizes::X25519_PUB] {
    *XPublicKey::from(&secrets.x25519).as_bytes()
}

/// The ephemeral material a responder holds while answering.
pub struct ResponderSecrets {
    /// The X25519 ephemeral secret.
    pub x25519: XSecret,
    /// Its public half, for the response.
    pub ephemeral_public: [u8; sizes::X25519_PUB],
    /// The X25519 shared secret.
    pub x25519_shared: [u8; sizes::X25519_SS],
}

impl ResponderSecrets {
    /// Generate fresh ephemeral material against an initiator's
    /// ephemeral public key.
    pub fn generate(initiator_ephemeral: &[u8]) -> Result<Self, Error> {
        let mut seed = [0u8; sizes::X25519_PUB];
        OsRng.try_fill_bytes(&mut seed).expect("system rng");
        let x25519 = XSecret::from(seed);
        let public = XPublicKey::from(&x25519);
        if initiator_ephemeral.len() != sizes::X25519_PUB {
            return Err(Error::malformed("initiation ephemeral key length"));
        }
        let mut peer_public = [0u8; sizes::X25519_PUB];
        peer_public.copy_from_slice(initiator_ephemeral);
        let shared = x25519.diffie_hellman(&XPublicKey::from(peer_public));
        Ok(ResponderSecrets {
            x25519,
            ephemeral_public: *public.as_bytes(),
            x25519_shared: shared.to_bytes(),
        })
    }
}

/// Verify an Ed25519 signature over a transcript.
pub fn verify_transcript(peer_id: &PeerId, message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let verifying = VerifyingKey::from_bytes(peer_id)
        .map_err(|_| Error::crypto("peer identity is not a valid Ed25519 key"))?;
    if signature.len() != sizes::ED_SIG {
        return Err(Error::malformed("signature length"));
    }
    let mut sig = [0u8; sizes::ED_SIG];
    sig.copy_from_slice(signature);
    verifying
        .verify_strict(message, &Signature::from_bytes(&sig))
        .map_err(|_| Error::crypto("handshake signature rejected"))
}

/// The session keys derived from one handshake.
#[derive(Clone)]
pub struct SessionKeys {
    /// The key this node encrypts with, when it was the initiator.
    pub initiate: TrafficKey,
    /// The key this node encrypts with, when it was the responder.
    pub respond: TrafficKey,
    /// The key that authenticates the burst segment headers this node
    /// seals as the initiator; see [`burst`](crate::burst).
    pub initiate_segments: SegmentKey,
    /// The key that authenticates the burst segment headers this node
    /// seals as the responder.
    pub respond_segments: SegmentKey,
}

impl std::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKeys").finish_non_exhaustive()
    }
}

/// A 256-bit AES key that authenticates the segment headers of a
/// burst: one block encryption per header, the cheapest primitive
/// the traffic key already pays for. The cipher never touches the
/// segment payloads — the AES-GCM tag of the sealed packet the burst
/// carries remains the only authenticator of the content — it covers
/// the header fields alone, which makes a forged header as hard as
/// guessing 64 bits of an AES output.
#[derive(Clone)]
pub struct SegmentKey {
    cipher: aes::Aes256,
}

impl SegmentKey {
    /// Build the key, and its key schedule, from raw bytes.
    pub fn new(key: &[u8; sizes::AES_KEY]) -> SegmentKey {
        SegmentKey {
            cipher: aes::Aes256::new_from_slice(key).expect("the segment key length"),
        }
    }

    /// The 8-byte tag of one burst segment header: the first block of
    /// the header fields, zero-padded to the block size. The fields
    /// of every segment of a burst are unique — the burst id alone
    /// rules out repeats — so the block encryption is a function on
    /// fresh inputs, and predicting its output on a new one is as
    /// hard as AES itself.
    pub fn header_tag(
        &self,
        fields: &[u8; crate::burst::FIELDS_LEN],
    ) -> [u8; crate::burst::TAG_LEN] {
        let mut block: aes::cipher::Block<aes::Aes256> = [0u8; 16].into();
        block[..crate::burst::FIELDS_LEN].copy_from_slice(fields);
        self.cipher.encrypt_block(&mut block);
        let mut tag = [0u8; crate::burst::TAG_LEN];
        tag.copy_from_slice(&block[..crate::burst::TAG_LEN]);
        tag
    }
}

impl std::fmt::Debug for SegmentKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegmentKey").finish_non_exhaustive()
    }
}

/// A 256-bit AES-GCM traffic key, with the key schedule built once.
///
/// The schedule of AES-256 costs the same order as one packet's
/// encryption, so the data path keeps it attached to the key and the
/// handshake is the only place that builds one.
#[derive(Clone)]
pub struct TrafficKey {
    cipher: Aes256Gcm,
}

impl TrafficKey {
    /// Build the key, and its cipher, from raw bytes.
    pub fn new(key: &[u8; sizes::AES_KEY]) -> TrafficKey {
        TrafficKey {
            cipher: Aes256Gcm::new_from_slice(key).expect("the traffic key length"),
        }
    }
}

impl std::fmt::Debug for TrafficKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficKey").finish_non_exhaustive()
    }
}

/// Derive the session keys and the confirmation tag from the two
/// shared secrets and the response transcript `T2`.
///
/// The salt of the HKDF extraction is SHA-256 of `T2`, and the
/// confirmation is HMAC-SHA-256 over the same hash truncated to 16
/// bytes; see `docs/PROTOCOL.md`.
pub fn derive_session_keys(
    x25519_shared: [u8; sizes::X25519_SS],
    kem_shared: [u8; sizes::MLKEM_SS],
    transcript: &[u8],
) -> (SessionKeys, [u8; sizes::CONFIRM]) {
    let mut ikm = Vec::with_capacity(sizes::X25519_SS + sizes::MLKEM_SS);
    ikm.extend_from_slice(&x25519_shared);
    ikm.extend_from_slice(&kem_shared);
    let salt = Sha256::digest(transcript);

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut initiate = [0u8; sizes::AES_KEY];
    hk.expand(labels::INITIATE, &mut initiate).expect("hkdf");
    let mut respond = [0u8; sizes::AES_KEY];
    hk.expand(labels::RESPOND, &mut respond).expect("hkdf");
    let initiate = TrafficKey::new(&initiate);
    let respond = TrafficKey::new(&respond);
    let mut initiate_segments = [0u8; sizes::AES_KEY];
    hk.expand(labels::INITIATE_SEGMENT, &mut initiate_segments)
        .expect("hkdf");
    let initiate_segments = SegmentKey::new(&initiate_segments);
    let mut respond_segments = [0u8; sizes::AES_KEY];
    hk.expand(labels::RESPOND_SEGMENT, &mut respond_segments)
        .expect("hkdf");
    let respond_segments = SegmentKey::new(&respond_segments);

    let mut confirm_key = [0u8; sizes::AES_KEY];
    hk.expand(labels::CONFIRM, &mut confirm_key).expect("hkdf");
    let mut mac = <Hmac<Sha256>>::new_from_slice(&confirm_key).expect("hmac");
    mac.update(&salt);
    let tag = mac.finalize().into_bytes();
    let mut confirm = [0u8; sizes::CONFIRM];
    confirm.copy_from_slice(&tag[..sizes::CONFIRM]);

    (
        SessionKeys {
            initiate,
            respond,
            initiate_segments,
            respond_segments,
        },
        confirm,
    )
}

/// The X25519 shared secret of an initiator completing a handshake.
pub fn initiator_shared(
    secrets: &InitiatorSecrets,
    responder_ephemeral: &[u8],
) -> Result<[u8; sizes::X25519_SS], Error> {
    if responder_ephemeral.len() != sizes::X25519_PUB {
        return Err(Error::malformed("response ephemeral key length"));
    }
    let mut public = [0u8; sizes::X25519_PUB];
    public.copy_from_slice(responder_ephemeral);
    Ok(secrets
        .x25519
        .diffie_hellman(&XPublicKey::from(public))
        .to_bytes())
}

/// The GCM nonce of a data packet: the 96-bit big-endian of the
/// counter, zero-padded on the left.
fn nonce_of(counter: u64) -> Nonce<U12> {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_be_bytes());
    Nonce::from(nonce)
}

/// Encrypt one data packet: the compressed form of the frame in
/// place, the tag appended. Returns the packet to put on the wire.
///
/// `vnet` is the frame's offload metadata: present in the compressed
/// form when it is non-trivial, absent when the frame carries none.
pub(crate) fn seal_data(
    key: &TrafficKey,
    counter: u64,
    ethertype: u16,
    payload: &[u8],
    vnet: Option<frame::VnetHeader>,
) -> Vec<u8> {
    let compressed = match vnet.filter(|header| !header.is_trivial()) {
        None => {
            let mut out = Vec::with_capacity(2 + payload.len() + sizes::AES_TAG);
            out.extend_from_slice(&ethertype.to_be_bytes());
            out.extend_from_slice(payload);
            out
        }
        Some(header) => frame::compress_vnet(ethertype, payload, header),
    };
    seal(key, counter, compressed)
}

/// Encrypt one group data packet: the group form of the compressed
/// frame, encrypted the same way. See `docs/PROTOCOL.md`.
pub(crate) fn seal_group_data(
    key: &TrafficKey,
    counter: u64,
    dst: Mac,
    ethertype: u16,
    payload: &[u8],
    vnet: Option<frame::VnetHeader>,
) -> Vec<u8> {
    let compressed = frame::compress_group(dst, ethertype, payload, vnet);
    seal(key, counter, compressed)
}

/// Seal one session keepalive: the bare-marker form of
/// `frame::compress_keepalive`, encrypted as a data packet. The
/// packet carries no frame; it carries the authentication of the
/// session's keys under the counter it names.
pub(crate) fn seal_keepalive(key: &TrafficKey, counter: u64) -> Vec<u8> {
    seal(key, counter, frame::compress_keepalive())
}

/// Seal one compressed form: the keystream applies in place and the
/// tag lands in the tail, so the packet crosses with no copy beyond
/// the compression itself when the builder reserved room for the tag.
fn seal(key: &TrafficKey, counter: u64, mut buffer: Vec<u8>) -> Vec<u8> {
    let message_len = buffer.len();
    buffer.reserve(sizes::AES_TAG);
    let tag = key
        .cipher
        .encrypt_inout_detached(
            &nonce_of(counter),
            b"",
            InOutBuf::from(&mut buffer[..message_len]),
        )
        .expect("aes-gcm encryption cannot fail with a valid key and nonce");
    buffer.extend_from_slice(tag.as_slice());
    buffer
}

/// Decrypt one data packet in place over the candidate counter: the
/// message part of `buffer` holds the plaintext when the tag of the
/// candidate accepts it, and the whole buffer stays untouched when
/// the tag rejects it, so the caller can try the next candidate over
/// the same bytes. Returns the decompressed packet as a view that
/// borrows the plaintext, or `None` when the tag rejects it.
///
/// The cipher verifies the tag over the ciphertext before it applies
/// the keystream — the aes-gcm construction computes the tag first
/// and decrypts only on a match — so a rejected candidate costs one
/// authentication pass and no keystream over the message.
pub(crate) fn open_data<'b>(
    key: &TrafficKey,
    counter: u64,
    buffer: &'b mut [u8],
) -> Option<DecompressedView<'b>> {
    if buffer.len() < 2 + sizes::AES_TAG {
        return None;
    }
    let message_len = buffer.len() - sizes::AES_TAG;
    let (message, tag) = buffer.split_at_mut(message_len);
    let mut expected = [0u8; sizes::AES_TAG];
    expected.copy_from_slice(tag);
    let tag = Tag::<Aes256Gcm>::from(expected);
    key.cipher
        .decrypt_inout_detached(&nonce_of(counter), b"", InOutBuf::from(&mut *message), &tag)
        .ok()?;
    frame::parse_decompressed(message)
}

/// The MAC a node declares in a handshake, when the interface has one.
pub type DeclaredMac = Option<Mac>;

/// Generate a fresh handshake token.
pub fn fresh_token() -> Token {
    let mut token = [0u8; sizes::TOKEN];
    OsRng.try_fill_bytes(&mut token).expect("system rng");
    token
}

/// Generate a fresh cookie-reply nonce.
pub fn fresh_cookie_nonce() -> [u8; sizes::COOKIE_NONCE] {
    let mut nonce = [0u8; sizes::COOKIE_NONCE];
    OsRng.try_fill_bytes(&mut nonce).expect("system rng");
    nonce
}

/// The address tag of an initiation: the first 16 bytes of
/// HMAC-SHA-256 keyed by the responder's identity, over the whole
/// message with both authentication tags zeroed.
///
/// The key depends only on public material, so anyone can compute the
/// tag; what it proves is that the message names this responder and
/// reaches it unmodified. The message ends with the two tag fields, so
/// the MAC streams the bytes before them and feeds the zeroed tail
/// without copying the message.
pub fn initiation_mac1(responder: &PeerId, message: &[u8]) -> [u8; sizes::HANDSHAKE_MAC] {
    let tail = sizes::HANDSHAKE_MAC * 2;
    let mut mac = <Hmac<Sha256>>::new_from_slice(&mac_key(responder)).expect("hmac");
    mac.update(&message[..message.len() - tail]);
    mac.update(&[0u8; 2 * sizes::HANDSHAKE_MAC]);
    truncated(mac)
}

/// The cookie tag of an initiation: the first 16 bytes of
/// HMAC-SHA-256 keyed by the cookie, over the whole message with the
/// cookie tag zeroed — the address tag stands filled.
///
/// The tag proves the source of the message received the cookie from
/// the responder; see `docs/PROTOCOL.md`.
pub fn initiation_mac2(cookie: &[u8; sizes::COOKIE], message: &[u8]) -> [u8; sizes::HANDSHAKE_MAC] {
    let tail = sizes::HANDSHAKE_MAC;
    let mut mac = <Hmac<Sha256>>::new_from_slice(cookie).expect("hmac");
    mac.update(&message[..message.len() - tail]);
    mac.update(&[0u8; sizes::HANDSHAKE_MAC]);
    truncated(mac)
}

/// The key of the address tag: SHA-256 of the label and the
/// responder's identity.
fn mac_key(responder: &PeerId) -> [u8; sizes::AES_KEY] {
    let mut hash = Sha256::new();
    hash.update(labels::MAC);
    hash.update(responder);
    let mut key = [0u8; sizes::AES_KEY];
    key.copy_from_slice(&hash.finalize());
    key
}

/// Bake one cookie: SHA-256 of the label, this node's identity, and
/// the reply nonce, truncated to 16 bytes.
///
/// The identity and the nonce bind the cookie to this responder and
/// this one reply, so a cookie of another node serves nowhere else.
pub fn bake_cookie(identity: &PeerId, nonce: &[u8; sizes::COOKIE_NONCE]) -> [u8; sizes::COOKIE] {
    let mut hash = Sha256::new();
    hash.update(labels::COOKIE);
    hash.update(identity);
    hash.update(nonce);
    let mut cookie = [0u8; sizes::COOKIE];
    cookie.copy_from_slice(&hash.finalize()[..sizes::COOKIE]);
    cookie
}

/// The AES-256 key that seals one cookie reply: SHA-256 of the label
/// and the address tag of the initiation the reply answers.
///
/// The initiator that computed that address tag knows it, so it
/// derives the same key; a party that never saw the initiation cannot
/// open the reply.
fn cookie_reply_key(address_tag: &[u8; sizes::HANDSHAKE_MAC]) -> [u8; sizes::AES_KEY] {
    let mut hash = Sha256::new();
    hash.update(labels::COOKIE_REPLY);
    hash.update(address_tag);
    let mut key = [0u8; sizes::AES_KEY];
    key.copy_from_slice(&hash.finalize());
    key
}

/// Seal one cookie under AES-256-GCM for a cookie reply: the reply
/// nonce, and the 32-byte ciphertext of the cookie plus its tag. The
/// key is the address tag of the answered initiation; see
/// `cookie_reply_key`.
pub fn seal_cookie(
    cookie: &[u8; sizes::COOKIE],
    address_tag: &[u8; sizes::HANDSHAKE_MAC],
) -> (
    [u8; sizes::COOKIE_NONCE],
    [u8; sizes::COOKIE + sizes::AES_TAG],
) {
    let nonce = fresh_cookie_nonce();
    let key = cookie_reply_key(address_tag);
    let cipher = Aes256Gcm::new_from_slice(&key).expect("the cookie reply key length");
    let mut sealed = [0u8; sizes::COOKIE + sizes::AES_TAG];
    sealed[..sizes::COOKIE].copy_from_slice(cookie);
    let tag = cipher
        .encrypt_inout_detached(
            &Nonce::from(nonce),
            b"",
            InOutBuf::from(&mut sealed[..sizes::COOKIE]),
        )
        .expect("aes-gcm encryption cannot fail with a valid key and nonce");
    sealed[sizes::COOKIE..].copy_from_slice(tag.as_slice());
    (nonce, sealed)
}

/// Open one cookie reply: the cookie under the key the address tag of
/// the sent initiation names. Returns `None` when the reply's tag
/// rejects it.
pub fn open_cookie_reply(
    address_tag: &[u8; sizes::HANDSHAKE_MAC],
    nonce: &[u8; sizes::COOKIE_NONCE],
    sealed: &[u8],
) -> Option<[u8; sizes::COOKIE]> {
    if sealed.len() != sizes::COOKIE + sizes::AES_TAG {
        return None;
    }
    let key = cookie_reply_key(address_tag);
    let cipher = Aes256Gcm::new_from_slice(&key).expect("the cookie reply key length");
    let mut buffer = [0u8; sizes::COOKIE + sizes::AES_TAG];
    buffer.copy_from_slice(sealed);
    let (message, tag) = buffer.split_at_mut(sizes::COOKIE);
    let mut expected = [0u8; sizes::AES_TAG];
    expected.copy_from_slice(tag);
    cipher
        .decrypt_inout_detached(
            &Nonce::from(*nonce),
            b"",
            InOutBuf::from(&mut *message),
            &Tag::<Aes256Gcm>::from(expected),
        )
        .ok()?;
    let mut cookie = [0u8; sizes::COOKIE];
    cookie.copy_from_slice(message);
    Some(cookie)
}

/// The first 16 bytes of an HMAC-SHA-256 result.
fn truncated(mac: Hmac<Sha256>) -> [u8; sizes::HANDSHAKE_MAC] {
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; sizes::HANDSHAKE_MAC];
    out.copy_from_slice(&bytes[..sizes::HANDSHAKE_MAC]);
    out
}

impl std::fmt::Debug for InitiatorSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitiatorSecrets").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ResponderSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponderSecrets").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cookie_reply_round_trips_for_the_addressed_initiator() {
        let identity = NodeSecrets::generate().identity();
        let cookie = bake_cookie(&identity, &[7u8; sizes::COOKIE_NONCE]);
        let tag = [0x42u8; sizes::HANDSHAKE_MAC];
        let (nonce, sealed) = seal_cookie(&cookie, &tag);
        assert_eq!(open_cookie_reply(&tag, &nonce, &sealed), Some(cookie));
    }

    #[test]
    fn a_cookie_reply_for_another_address_tag_stays_closed() {
        let identity = NodeSecrets::generate().identity();
        let cookie = bake_cookie(&identity, &[7u8; sizes::COOKIE_NONCE]);
        let (nonce, sealed) = seal_cookie(&cookie, &[0x42u8; sizes::HANDSHAKE_MAC]);
        assert!(open_cookie_reply(&[0x00u8; sizes::HANDSHAKE_MAC], &nonce, &sealed).is_none());
    }

    #[test]
    fn a_tampered_cookie_reply_stays_closed() {
        let identity = NodeSecrets::generate().identity();
        let cookie = bake_cookie(&identity, &[7u8; sizes::COOKIE_NONCE]);
        let tag = [0x42u8; sizes::HANDSHAKE_MAC];
        let (nonce, mut sealed) = seal_cookie(&cookie, &tag);
        sealed[0] ^= 1;
        assert!(open_cookie_reply(&tag, &nonce, &sealed).is_none());
    }

    #[test]
    fn a_short_cookie_reply_is_rejected() {
        let identity = NodeSecrets::generate().identity();
        let cookie = bake_cookie(&identity, &[7u8; sizes::COOKIE_NONCE]);
        let (_, sealed) = seal_cookie(&cookie, &[0x42u8; sizes::HANDSHAKE_MAC]);
        assert!(open_cookie_reply(
            &[0x42u8; sizes::HANDSHAKE_MAC],
            &[0u8; sizes::COOKIE_NONCE],
            &sealed[..sizes::COOKIE],
        )
        .is_none());
    }

    #[test]
    fn the_address_tag_rejects_another_responder() {
        let one = [1u8; sizes::ED_PUB];
        let two = [2u8; sizes::ED_PUB];
        let message = b"a message that is long enough to matter".to_vec();
        let tag = initiation_mac1(&one, &message);
        let other = initiation_mac1(&two, &message);
        assert_ne!(tag, other);
    }

    #[test]
    fn the_address_tag_ignores_the_two_tag_fields() {
        let responder = [1u8; sizes::ED_PUB];
        let message = vec![7u8; 100];
        // A filled tail and a zeroed one give the same tag, because the
        // MAC reads the message with both tag fields zeroed.
        let zeroed = initiation_mac1(&responder, &message);
        let mut filled = message.clone();
        filled[message.len() - 32..].fill(0xff);
        assert_eq!(zeroed, initiation_mac1(&responder, &filled));
    }

    #[test]
    fn the_cookie_tag_ignores_only_the_cookie_field() {
        let cookie = [0x42u8; sizes::COOKIE];
        let mut message = vec![7u8; 100];
        let one = initiation_mac2(&cookie, &message);
        // Changing the address-tag half of the tail changes the
        // cookie tag, which MACs everything but the cookie field.
        let start = message.len() - 32;
        let end = message.len() - 16;
        message[start..end].fill(0xff);
        assert_ne!(one, initiation_mac2(&cookie, &message));
    }
}
