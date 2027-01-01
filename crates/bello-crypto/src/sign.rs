// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ed25519 signatures with mandatory contexts.
//!
//! Every signature is over `context || 0x00 || payload`, where the context is
//! one of the design's signature contexts and the payload is fixed-length.
//! The only way to sign or verify is through a [`SignedPayload`], so no
//! signature can be made without a context or replayed in another one.
//!
//! Verification always uses `verify_strict`, which rejects small-order keys
//! and non-canonical encodings. [`VerifyingKey::from_bytes`] also rejects
//! small-order ("weak") keys up front.

use ed25519_dalek::Signer;
use zeroize::Zeroizing;

use crate::{Error, SpaceId};

/// Length of an Ed25519 public key.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

/// What a signature covers: one of the design's signature contexts and its
/// fixed-length payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignedPayload {
    /// `bello/envelope/v1`: `SHA-256(header_bytes) || SHA-256(ciphertext)`,
    /// signed by the sender's content signing key.
    Envelope {
        /// SHA-256 of the envelope's `header_bytes`.
        header_hash: [u8; 32],
        /// SHA-256 of the envelope's ciphertext.
        ciphertext_hash: [u8; 32],
    },
    /// `bello/log/v1`: `SHA-256(header_bytes)`, signed by the signer's log
    /// signing key or the recovery key.
    Log {
        /// SHA-256 of the log entry's `header_bytes`.
        header_hash: [u8; 32],
    },
    /// `bello/conn/v1`: `SHA-256(server origin) || space id || challenge ||
    /// TLS exporter value`, signed by a content signing key or the recovery
    /// key.
    Connection {
        /// SHA-256 of the server origin.
        origin_hash: [u8; 32],
        /// The space the connection is for.
        space_id: SpaceId,
        /// The server's 32-byte random challenge.
        challenge: [u8; 32],
        /// The RFC 9266 `tls-exporter` value.
        tls_exporter: [u8; 32],
    },
    /// `bello/pairing/v1`: the pairing transcript hash, signed by each new
    /// per-space key as proof of possession.
    Pairing {
        /// The pairing transcript hash.
        transcript_hash: [u8; 32],
    },
    /// `bello/invite/v1`: the invitation transcript hash, signed by each
    /// invitee per-space key as proof of possession.
    Invitation {
        /// The invitation transcript hash.
        transcript_hash: [u8; 32],
    },
}

impl SignedPayload {
    /// The signature context label.
    pub fn context(&self) -> &'static str {
        match self {
            SignedPayload::Envelope { .. } => "bello/envelope/v1",
            SignedPayload::Log { .. } => "bello/log/v1",
            SignedPayload::Connection { .. } => "bello/conn/v1",
            SignedPayload::Pairing { .. } => "bello/pairing/v1",
            SignedPayload::Invitation { .. } => "bello/invite/v1",
        }
    }

    /// The exact bytes signed: `context || 0x00 || payload`.
    pub fn message(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(self.context().len() + 1 + 112);
        m.extend_from_slice(self.context().as_bytes());
        m.push(0x00);
        match self {
            SignedPayload::Envelope {
                header_hash,
                ciphertext_hash,
            } => {
                m.extend_from_slice(header_hash);
                m.extend_from_slice(ciphertext_hash);
            }
            SignedPayload::Log { header_hash } => m.extend_from_slice(header_hash),
            SignedPayload::Connection {
                origin_hash,
                space_id,
                challenge,
                tls_exporter,
            } => {
                m.extend_from_slice(origin_hash);
                m.extend_from_slice(&space_id.0);
                m.extend_from_slice(challenge);
                m.extend_from_slice(tls_exporter);
            }
            SignedPayload::Pairing { transcript_hash }
            | SignedPayload::Invitation { transcript_hash } => m.extend_from_slice(transcript_hash),
        }
        m
    }
}

/// An Ed25519 signing key. Zeroizes on drop.
pub struct SigningKey(ed25519_dalek::SigningKey);

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("SigningKey")
            .field(&self.verifying_key())
            .finish()
    }
}

impl SigningKey {
    /// Generates a new signing key from the operating system's random number
    /// generator.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        crate::rng::fill(seed.as_mut())?;
        Ok(Self::from_seed(&seed))
    }

    /// Rebuilds a key from its 32-byte seed, for loading it from protected
    /// storage. The caller should zeroize its own copy.
    pub fn from_secret_bytes(seed: &[u8; 32]) -> Self {
        Self::from_seed(seed)
    }

    /// The key's 32-byte seed, for protected storage only. Never pass it
    /// across the UniFFI boundary.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    /// The matching public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.verifying_key())
    }

    /// Signs `context || 0x00 || payload`.
    pub fn sign(&self, payload: &SignedPayload) -> Signature {
        self.sign_raw(&payload.message())
    }

    fn sign_raw(&self, message: &[u8]) -> Signature {
        Signature(self.0.sign(message).to_bytes())
    }
}

/// An Ed25519 public key that is not of small order.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifyingKey(ed25519_dalek::VerifyingKey);

impl core::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "VerifyingKey(")?;
        for b in self.0.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

impl VerifyingKey {
    /// Parses a public key, rejecting encodings that don't decompress and
    /// small-order keys.
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<Self, Error> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| Error::InvalidKey)?;
        if key.is_weak() {
            return Err(Error::InvalidKey);
        }
        Ok(Self(key))
    }

    /// The key's 32-byte encoding.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.to_bytes()
    }

    /// Verifies `signature` over `context || 0x00 || payload` with
    /// `verify_strict`.
    pub fn verify(&self, payload: &SignedPayload, signature: &Signature) -> Result<(), Error> {
        self.verify_raw(&payload.message(), signature)
    }

    fn verify_raw(&self, message: &[u8], signature: &Signature) -> Result<(), Error> {
        let signature = ed25519_dalek::Signature::from_bytes(&signature.0);
        self.0
            .verify_strict(message, &signature)
            .map_err(|_| Error::InvalidSignature)
    }
}

/// An Ed25519 signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature([u8; SIGNATURE_LEN]);

impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Signature(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

impl Signature {
    /// Wraps a 64-byte signature. Its encoding is checked when it is
    /// verified.
    pub fn from_bytes(bytes: &[u8; SIGNATURE_LEN]) -> Self {
        Self(*bytes)
    }

    /// The signature's 64 bytes.
    pub fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{hex, hex_array, load};

    #[test]
    fn rfc8032_known_answer() {
        let file = load(include_str!("../tests/vectors/rfc8032-ed25519.json"));
        let vectors = file["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 5);
        for v in vectors {
            let key = SigningKey::from_secret_bytes(&hex_array(&v["secret_key"]));
            let public = VerifyingKey::from_bytes(&hex_array(&v["public_key"])).unwrap();
            assert_eq!(key.verifying_key(), public, "{}", v["name"]);
            let message = hex(&v["message"]);
            let signature = key.sign_raw(&message);
            assert_eq!(
                signature.to_bytes().to_vec(),
                hex(&v["signature"]),
                "{}",
                v["name"]
            );
            public.verify_raw(&message, &signature).unwrap();
        }
    }

    #[test]
    fn context_messages_match_independent_implementation() {
        let file = load(include_str!("../tests/vectors/bello-labels.json"));
        let s = &file["signature_messages"];
        let key = SigningKey::from_secret_bytes(&hex_array(&s["signing_seed"]));
        let cases = [
            (
                SignedPayload::Envelope {
                    header_hash: hex_array(&s["envelope"]["header_hash"]),
                    ciphertext_hash: hex_array(&s["envelope"]["ciphertext_hash"]),
                },
                &s["envelope"],
            ),
            (
                SignedPayload::Log {
                    header_hash: hex_array(&s["log"]["header_hash"]),
                },
                &s["log"],
            ),
            (
                SignedPayload::Connection {
                    origin_hash: hex_array(&s["connection"]["origin_hash"]),
                    space_id: SpaceId(hex_array(&s["connection"]["space_id"])),
                    challenge: hex_array(&s["connection"]["challenge"]),
                    tls_exporter: hex_array(&s["connection"]["tls_exporter"]),
                },
                &s["connection"],
            ),
            (
                SignedPayload::Pairing {
                    transcript_hash: hex_array(&s["pairing"]["transcript_hash"]),
                },
                &s["pairing"],
            ),
            (
                SignedPayload::Invitation {
                    transcript_hash: hex_array(&s["invitation"]["transcript_hash"]),
                },
                &s["invitation"],
            ),
        ];
        for (payload, expected) in cases {
            let message = hex(&expected["message"]);
            assert_eq!(payload.message(), message, "{}", payload.context());
            // The public API signs exactly those bytes.
            assert_eq!(key.sign(&payload), key.sign_raw(&message));
        }
    }
}
