//! The wire format of the two handshake messages.
//!
//! Both messages and the transcripts they sign are specified in
//! `docs/PROTOCOL.md`. All integers are big-endian, and the signature
//! covers a transcript that includes fields implied by context, such
//! as the responder's identity in an initiation.

use std::net::IpAddr;

use crate::crypto::{self, InitiatorSecrets, NodeSecrets};
use crate::{sizes, Error, Mac, PeerId, Token};

/// Message discriminator: handshake initiation.
pub const MSG_INITIATION: u8 = 0x01;

/// Message discriminator: handshake response.
pub const MSG_RESPONSE: u8 = 0x02;

/// The protocol version of this implementation.
///
/// Version 2 added the marker-prefixed data forms: the group form
/// and the offload form. A handshake of one version refuses the
/// other, so no session mixes them.
pub const PROTOCOL_VERSION: u16 = 2;

/// The address list of one side of a handshake.
///
/// An empty list is valid: the sender accepts traffic but declares no
/// neighbour facts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AddressList(pub Vec<IpAddr>);

impl AddressList {
    /// The declared addresses.
    pub fn addresses(&self) -> &[IpAddr] {
        &self.0
    }

    /// Encode the list: a count byte, then each address as a family
    /// byte plus its 4 or 16 bytes.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(
            u8::try_from(self.0.len()).expect("an address list longer than 255 cannot be encoded"),
        );
        for addr in &self.0 {
            match addr {
                IpAddr::V4(v4) => {
                    out.push(4);
                    out.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    out.push(6);
                    out.extend_from_slice(&v6.octets());
                }
            }
        }
    }
}

/// An initiation: the first message of a handshake.
#[derive(Debug, Clone)]
pub struct Initiation {
    /// The random token that identifies this attempt.
    pub token: Token,
    /// The initiator's Ed25519 public key.
    pub initiator: PeerId,
    /// The initiator's ephemeral X25519 public key.
    pub ephemeral: [u8; sizes::X25519_PUB],
    /// The ML-KEM-768 encapsulation to the responder's key.
    pub kem_ciphertext: [u8; sizes::MLKEM_CT],
    /// The MAC of the initiator's overlay interface.
    pub mac: Option<Mac>,
    /// The addresses of the initiator's overlay interface.
    pub addresses: AddressList,
    /// The signature over the initiation transcript.
    pub signature: [u8; sizes::ED_SIG],
}

impl Initiation {
    /// Build an initiation to sign and send.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        secrets: &InitiatorSecrets,
        identity: &PeerId,
        mac: Option<Mac>,
        addresses: AddressList,
    ) -> Self {
        Initiation {
            token: crypto::fresh_token(),
            initiator: *identity,
            ephemeral: crypto::initiator_ephemeral_public(secrets),
            kem_ciphertext: secrets.kem_ct,
            mac,
            addresses,
            signature: [0u8; sizes::ED_SIG],
        }
    }

    /// The transcript bytes that the signature covers: the wire fields
    /// plus the responder's identity key.
    ///
    /// The responder's identity is implied by the ML-KEM ciphertext;
    /// binding it into the transcript makes an initiation addressed to
    /// one peer unusable against another.
    pub fn transcript(&self, responder: &PeerId) -> Vec<u8> {
        let mut out = Vec::with_capacity(80 + sizes::MLKEM_CT);
        out.extend_from_slice(b"MeshLAN-v1 initiation");
        out.push(MSG_INITIATION);
        out.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        out.extend_from_slice(&self.token);
        out.extend_from_slice(&self.initiator);
        out.extend_from_slice(responder);
        out.extend_from_slice(&self.ephemeral);
        out.extend_from_slice(&self.kem_ciphertext);
        encode_mac(&mut out, self.mac);
        self.addresses.encode(&mut out);
        out
    }

    /// Sign the transcript and finish the message.
    pub fn sign(&mut self, secrets: &NodeSecrets, responder: &PeerId) {
        let transcript = self.transcript(responder);
        self.signature = secrets.sign(&transcript).to_bytes();
    }

    /// Encode the message for the wire.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(sizes::MLKEM_CT + 64 + self.addresses.0.len() * 17);
        out.push(MSG_INITIATION);
        out.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        out.extend_from_slice(&self.token);
        out.extend_from_slice(&self.initiator);
        out.extend_from_slice(&self.ephemeral);
        out.extend_from_slice(&self.kem_ciphertext);
        encode_mac(&mut out, self.mac);
        self.addresses.encode(&mut out);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Decode an initiation from the wire.
    pub fn decode(bytes: &[u8]) -> Result<Initiation, Error> {
        let mut cursor = Cursor::new(bytes);
        cursor.expect_u8(MSG_INITIATION, "message discriminator")?;
        let version = cursor.u16("version")?;
        if version != PROTOCOL_VERSION {
            return Err(Error::malformed("protocol version"));
        }
        let token = cursor.token("token")?;
        let initiator = cursor.peer_id("initiator identity")?;
        let ephemeral = cursor.x25519("ephemeral key")?;
        let kem_ciphertext = cursor.kem_ct("ML-KEM ciphertext")?;
        let mac = cursor.opt_mac("MAC")?;
        let addresses = cursor.addresses("address list")?;
        let signature = cursor.signature("signature")?;
        cursor.expect_end()?;
        Ok(Initiation {
            token,
            initiator,
            ephemeral,
            kem_ciphertext,
            mac,
            addresses,
            signature,
        })
    }
}

/// A response: the second message of a handshake.
#[derive(Debug, Clone)]
pub struct Response {
    /// The token echoed from the initiation.
    pub token: Token,
    /// The responder's Ed25519 public key.
    pub responder: PeerId,
    /// The responder's ephemeral X25519 public key.
    pub ephemeral: [u8; sizes::X25519_PUB],
    /// The MAC of the responder's overlay interface.
    pub mac: Option<Mac>,
    /// The addresses of the responder's overlay interface.
    pub addresses: AddressList,
    /// The signature over the response transcript.
    pub signature: [u8; sizes::ED_SIG],
    /// The key-confirmation tag.
    pub confirmation: [u8; sizes::CONFIRM],
}

impl Response {
    /// The transcript bytes that cover both messages: every field of
    /// the initiation, then every field of the response except its
    /// signature and confirmation.
    pub fn transcript(initiation: &Initiation, response_fields: &ResponseFields<'_>) -> Vec<u8> {
        let mut out = Vec::with_capacity(160 + sizes::MLKEM_CT);
        out.extend_from_slice(b"MeshLAN-v1 response");
        out.push(MSG_RESPONSE);
        out.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        out.extend_from_slice(&initiation.token);
        out.extend_from_slice(&initiation.initiator);
        out.extend_from_slice(response_fields.responder);
        out.extend_from_slice(&initiation.ephemeral);
        out.extend_from_slice(&initiation.kem_ciphertext);
        encode_mac(&mut out, initiation.mac);
        initiation.addresses.encode(&mut out);
        out.extend_from_slice(response_fields.ephemeral);
        encode_mac(&mut out, response_fields.mac);
        response_fields.addresses.encode(&mut out);
        out
    }

    /// Encode the message for the wire.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160 + self.addresses.0.len() * 17);
        out.push(MSG_RESPONSE);
        out.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        out.extend_from_slice(&self.token);
        out.extend_from_slice(&self.responder);
        out.extend_from_slice(&self.ephemeral);
        encode_mac(&mut out, self.mac);
        self.addresses.encode(&mut out);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.confirmation);
        out
    }

    /// Decode a response from the wire.
    pub fn decode(bytes: &[u8]) -> Result<Response, Error> {
        let mut cursor = Cursor::new(bytes);
        cursor.expect_u8(MSG_RESPONSE, "message discriminator")?;
        let version = cursor.u16("version")?;
        if version != PROTOCOL_VERSION {
            return Err(Error::malformed("protocol version"));
        }
        let token = cursor.token("token")?;
        let responder = cursor.peer_id("responder identity")?;
        let ephemeral = cursor.x25519("ephemeral key")?;
        let mac = cursor.opt_mac("MAC")?;
        let addresses = cursor.addresses("address list")?;
        let signature = cursor.signature("signature")?;
        let confirmation = cursor.confirmation("confirmation")?;
        cursor.expect_end()?;
        Ok(Response {
            token,
            responder,
            ephemeral,
            mac,
            addresses,
            signature,
            confirmation,
        })
    }
}

/// The fields of a response the transcript needs, before they are
/// signed or confirmed.
pub struct ResponseFields<'a> {
    /// The responder's identity key.
    pub responder: &'a PeerId,
    /// The responder's ephemeral public key.
    pub ephemeral: &'a [u8; sizes::X25519_PUB],
    /// The responder's declared MAC.
    pub mac: Option<Mac>,
    /// The responder's declared addresses.
    pub addresses: &'a AddressList,
}

/// The MAC encoding: one presence byte, then the six bytes.
fn encode_mac(out: &mut Vec<u8>, mac: Option<Mac>) {
    match mac {
        Some(mac) => {
            out.push(1);
            out.extend_from_slice(&mac);
        }
        None => out.push(0),
    }
}

/// A cursor over a control message.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Cursor { data, pos: 0 }
    }

    fn take(&mut self, len: usize, what: &'static str) -> Result<&'a [u8], Error> {
        if self.data.len() - self.pos < len {
            return Err(Error::malformed(what));
        }
        let slice = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn expect_u8(&mut self, want: u8, what: &'static str) -> Result<(), Error> {
        let byte = self.take(1, what)?[0];
        if byte != want {
            return Err(Error::malformed(what));
        }
        Ok(())
    }

    fn u16(&mut self, what: &'static str) -> Result<u16, Error> {
        let slice = self.take(2, what)?;
        Ok(u16::from_be_bytes([slice[0], slice[1]]))
    }

    fn token(&mut self, what: &'static str) -> Result<Token, Error> {
        let slice = self.take(sizes::TOKEN, what)?;
        let mut token = [0u8; sizes::TOKEN];
        token.copy_from_slice(slice);
        Ok(token)
    }

    fn peer_id(&mut self, what: &'static str) -> Result<PeerId, Error> {
        let slice = self.take(sizes::ED_PUB, what)?;
        let mut id = [0u8; sizes::ED_PUB];
        id.copy_from_slice(slice);
        Ok(id)
    }

    fn x25519(&mut self, what: &'static str) -> Result<[u8; sizes::X25519_PUB], Error> {
        let slice = self.take(sizes::X25519_PUB, what)?;
        let mut key = [0u8; sizes::X25519_PUB];
        key.copy_from_slice(slice);
        Ok(key)
    }

    fn kem_ct(&mut self, what: &'static str) -> Result<[u8; sizes::MLKEM_CT], Error> {
        let slice = self.take(sizes::MLKEM_CT, what)?;
        let mut ct = [0u8; sizes::MLKEM_CT];
        ct.copy_from_slice(slice);
        Ok(ct)
    }

    fn signature(&mut self, what: &'static str) -> Result<[u8; sizes::ED_SIG], Error> {
        let slice = self.take(sizes::ED_SIG, what)?;
        let mut sig = [0u8; sizes::ED_SIG];
        sig.copy_from_slice(slice);
        Ok(sig)
    }

    fn confirmation(&mut self, what: &'static str) -> Result<[u8; sizes::CONFIRM], Error> {
        let slice = self.take(sizes::CONFIRM, what)?;
        let mut out = [0u8; sizes::CONFIRM];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn opt_mac(&mut self, what: &'static str) -> Result<Option<Mac>, Error> {
        let present = self.take(1, what)?[0];
        match present {
            0 => Ok(None),
            1 => {
                let slice = self.take(6, what)?;
                let mut mac = Mac::default();
                mac.copy_from_slice(slice);
                Ok(Some(mac))
            }
            _ => Err(Error::malformed(what)),
        }
    }

    fn addresses(&mut self, what: &'static str) -> Result<AddressList, Error> {
        let count = self.take(1, what)?[0] as usize;
        let mut addresses = Vec::with_capacity(count);
        for _ in 0..count {
            let family = self.take(1, what)?[0];
            match family {
                4 => {
                    let slice = self.take(4, what)?;
                    let mut octets = [0u8; 4];
                    octets.copy_from_slice(slice);
                    addresses.push(IpAddr::from(octets));
                }
                6 => {
                    let slice = self.take(16, what)?;
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(slice);
                    addresses.push(IpAddr::from(octets));
                }
                _ => return Err(Error::malformed(what)),
            }
        }
        Ok(AddressList(addresses))
    }

    fn expect_end(&self) -> Result<(), Error> {
        if self.pos != self.data.len() {
            return Err(Error::malformed("trailing bytes"));
        }
        Ok(())
    }
}

impl std::fmt::Debug for ResponseFields<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseFields").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_initiation() -> Initiation {
        Initiation {
            token: [7u8; sizes::TOKEN],
            initiator: [9u8; sizes::ED_PUB],
            ephemeral: [3u8; sizes::X25519_PUB],
            kem_ciphertext: [5u8; sizes::MLKEM_CT],
            mac: Some([0x02, 1, 2, 3, 4, 5]),
            addresses: AddressList(vec![
                IpAddr::from([10, 1, 2, 3]),
                IpAddr::from([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            ]),
            signature: [1u8; sizes::ED_SIG],
        }
    }

    #[test]
    fn initiation_round_trips() {
        let initiation = sample_initiation();
        let bytes = initiation.encode();
        let decoded = Initiation::decode(&bytes).unwrap();
        assert_eq!(decoded.token, initiation.token);
        assert_eq!(decoded.initiator, initiation.initiator);
        assert_eq!(decoded.kem_ciphertext, initiation.kem_ciphertext);
        assert_eq!(decoded.mac, initiation.mac);
        assert_eq!(decoded.addresses, initiation.addresses);
        assert_eq!(decoded.signature, initiation.signature);
    }

    #[test]
    fn initiation_rejects_trailing_bytes() {
        let mut bytes = sample_initiation().encode();
        bytes.push(0);
        assert!(Initiation::decode(&bytes).is_err());
    }

    #[test]
    fn response_round_trips_without_mac() {
        let response = Response {
            token: [7u8; sizes::TOKEN],
            responder: [9u8; sizes::ED_PUB],
            ephemeral: [3u8; sizes::X25519_PUB],
            mac: None,
            addresses: AddressList(vec![]),
            signature: [1u8; sizes::ED_SIG],
            confirmation: [4u8; sizes::CONFIRM],
        };
        let bytes = response.encode();
        let decoded = Response::decode(&bytes).unwrap();
        assert_eq!(decoded.mac, None);
        assert_eq!(decoded.token, response.token);
        assert_eq!(decoded.confirmation, response.confirmation);
    }

    #[test]
    fn transcripts_bind_the_responder_identity() {
        let initiation = sample_initiation();
        let one = initiation.transcript(&[1u8; sizes::ED_PUB]);
        let two = initiation.transcript(&[2u8; sizes::ED_PUB]);
        assert_ne!(one, two);
    }
}
