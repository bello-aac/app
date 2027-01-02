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
//! Verification always uses `verify_strict`, which rejects non-canonical
//! `S`, small-order `R` and small-order keys. [`VerifyingKey::from_bytes`]
//! is stricter still: it accepts only the canonical encoding of a point in
//! the prime-order subgroup, so each key has exactly one encoding (and one
//! key id) and keys with a small-order component are refused.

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
    /// `bello/pairing/v1`: `pairing transcript hash || space id` (48
    /// bytes), signed by each new per-space signing key as proof of
    /// possession (wire format section 8.6).
    Pairing {
        /// The pairing transcript hash.
        transcript_hash: [u8; 32],
        /// The space the new keys are for.
        space_id: SpaceId,
    },
    /// `bello/invite/v1`: `SHA-256(M1) || SHA-256(DeviceRecord)` (64 bytes),
    /// signed by each invitee per-space signing key as proof of possession
    /// (wire format section 9.5).
    Invitation {
        /// SHA-256 of the plaintext encoding of M1.
        m1_hash: [u8; 32],
        /// SHA-256 of the exact `DeviceRecord` bytes inside M2 (M2 field 1).
        device_record_hash: [u8; 32],
    },
    /// `bello/up-to-date/v1`: `SHA-256(body_bytes)` of a "check this device
    /// is up to date" QR code (32 bytes), signed by the displaying device's
    /// content signing key (wire format section 8.1).
    UpToDate {
        /// SHA-256 of the exact `UpToDateBody` bytes in the QR code.
        body_hash: [u8; 32],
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
            SignedPayload::UpToDate { .. } => "bello/up-to-date/v1",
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
            SignedPayload::Pairing {
                transcript_hash,
                space_id,
            } => {
                m.extend_from_slice(transcript_hash);
                m.extend_from_slice(&space_id.0);
            }
            SignedPayload::Invitation {
                m1_hash,
                device_record_hash,
            } => {
                m.extend_from_slice(m1_hash);
                m.extend_from_slice(device_record_hash);
            }
            SignedPayload::UpToDate { body_hash } => m.extend_from_slice(body_hash),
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

    /// The key's 32-byte seed, for protected storage only. It crosses the
    /// UniFFI boundary only as part of a `KeyWrapper` plaintext in
    /// `bello-core`, for the length of that call, and never otherwise.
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

/// Why a public key was refused. Internal, so tests can check which rule
/// fired; callers only ever see [`Error::InvalidKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyRejection {
    /// The encoding doesn't decompress to a curve point.
    Decompression,
    /// The point is wholly of small order (order 1, 2, 4 or 8).
    SmallOrder,
    /// The encoding is not the canonical one for its point (y >= p, or the
    /// sign bit set for x = 0).
    NonCanonical,
    /// The point has a small-order component (it is not in the prime-order
    /// subgroup).
    Torsion,
}

fn parse_key(bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<ed25519_dalek::VerifyingKey, KeyRejection> {
    let key =
        ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| KeyRejection::Decompression)?;
    if key.is_weak() {
        return Err(KeyRejection::SmallOrder);
    }
    let point = key.to_edwards();
    if point.compress().to_bytes() != *bytes {
        return Err(KeyRejection::NonCanonical);
    }
    if !point.is_torsion_free() {
        return Err(KeyRejection::Torsion);
    }
    Ok(key)
}

/// An Ed25519 public key: the canonical encoding of a point in the
/// prime-order subgroup.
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
    /// Parses a public key. Rejects encodings that don't decompress,
    /// non-canonical encodings, small-order points and points with a
    /// small-order component.
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<Self, Error> {
        parse_key(bytes).map(Self).map_err(|_| Error::InvalidKey)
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
                    space_id: SpaceId(hex_array(&s["pairing"]["space_id"])),
                },
                &s["pairing"],
            ),
            (
                SignedPayload::Invitation {
                    m1_hash: hex_array(&s["invitation"]["m1_hash"]),
                    device_record_hash: hex_array(&s["invitation"]["device_record_hash"]),
                },
                &s["invitation"],
            ),
            (
                SignedPayload::UpToDate {
                    body_hash: hex_array(&s["up_to_date"]["body_hash"]),
                },
                &s["up_to_date"],
            ),
        ];
        for (payload, expected) in cases {
            let message = hex(&expected["message"]);
            assert_eq!(payload.message(), message, "{}", payload.context());
            // The public API signs exactly those bytes.
            assert_eq!(key.sign(&payload), key.sign_raw(&message));
        }
    }

    /// The 12 ed25519-speccheck cases ("Taming the many EdDSAs"). `ed25519-dalek`'s
    /// `verify_strict` alone gives the results in the speccheck README (it accepts
    /// only case 3); Bello's key parsing also refuses case 3's mixed-order key, so
    /// every case is rejected, at the stage the key's order predicts.
    #[test]
    fn speccheck_cases_are_all_rejected() {
        let file = load(include_str!("../tests/vectors/ed25519-speccheck.json"));
        let vectors = file["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 12);
        for v in vectors {
            let case = v["case"].as_u64().unwrap();
            let key_bytes: [u8; 32] = hex_array(&v["pub_key"]);
            let message = hex(&v["message"]);
            let signature = Signature::from_bytes(&hex_array(&v["signature"]));

            let dalek_strict = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes)
                .map(|k| {
                    k.verify_strict(
                        &message,
                        &ed25519_dalek::Signature::from_bytes(&signature.0),
                    )
                    .is_ok()
                })
                .unwrap_or(false);
            assert_eq!(
                dalek_strict,
                v["dalek_verify_strict"].as_bool().unwrap(),
                "case {case}"
            );

            let expected = match v["public_key_order"].as_str().unwrap() {
                "small" | "small, non-canonical" => Some(KeyRejection::SmallOrder),
                "mixed" => Some(KeyRejection::Torsion),
                "full" => None,
                other => panic!("unexpected order {other}"),
            };
            match (parse_key(&key_bytes), expected) {
                (Err(reason), Some(want)) => assert_eq!(reason, want, "case {case}"),
                (Ok(key), None) => assert_eq!(
                    VerifyingKey(key).verify_raw(&message, &signature),
                    Err(Error::InvalidSignature),
                    "case {case}"
                ),
                (got, want) => panic!(
                    "case {case}: parsed {:?}, expected {want:?}",
                    got.map(|_| ())
                ),
            }
        }
    }

    /// Points of order 1, 2, 4 and 8 are refused as small-order, not merely
    /// because they fail to decompress.
    #[test]
    fn small_order_keys_are_refused_as_small_order() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut order_two = [0xffu8; 32];
        order_two[0] = 0xec;
        order_two[31] = 0x7f;
        let order_four = [0u8; 32];
        let order_eight = [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x05,
        ];
        for key in [identity, order_two, order_four, order_eight] {
            assert_eq!(
                parse_key(&key).map(|_| ()),
                Err(KeyRejection::SmallOrder),
                "{key:02x?}"
            );
        }
    }

    /// `y = p + k` (k = 0 to 18) is a non-canonical encoding of the point with
    /// `y = k`. `ed25519-dalek` decompresses some of these to valid, non-weak
    /// keys; Bello must refuse every one, so no key has two encodings.
    #[test]
    fn non_canonical_y_is_refused() {
        // p = 2^255 - 19, little-endian.
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        let mut dalek_accepted = 0;
        for k in 0u8..19 {
            for sign in [0u8, 0x80] {
                let mut bytes = p;
                bytes[0] += k;
                bytes[31] |= sign;
                if let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
                    && !key.is_weak()
                {
                    dalek_accepted += 1;
                    assert_eq!(
                        parse_key(&bytes).map(|_| ()),
                        Err(KeyRejection::NonCanonical),
                        "y = p + {k}"
                    );
                }
                assert!(VerifyingKey::from_bytes(&bytes).is_err(), "y = p + {k}");
            }
        }
        assert!(dalek_accepted > 0, "the test exercises the canonical check");
    }

    /// `x = 0` with the sign bit set is also non-canonical; both such points
    /// are small-order.
    #[test]
    fn negative_zero_x_is_refused() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        identity[31] = 0x80;
        assert!(VerifyingKey::from_bytes(&identity).is_err());
    }

    fn rejection_code(r: KeyRejection) -> &'static str {
        match r {
            KeyRejection::Decompression => "not-a-point",
            KeyRejection::SmallOrder => "small-order",
            KeyRejection::NonCanonical => "non-canonical",
            KeyRejection::Torsion => "mixed-order",
        }
    }

    /// Writes `docs/design/vectors/ed25519-keys.json` (with
    /// `BELLO_WRITE_VECTORS=1`) or checks it is current: which Ed25519 public
    /// key encodings are accepted (wire format sections 2.1 and 3), with the
    /// first rule each rejected key breaks.
    #[test]
    fn ed25519_key_vectors() {
        use serde_json::json;

        let mut keys: Vec<(String, [u8; 32])> = Vec::new();
        let rfc8032 = load(include_str!("../tests/vectors/rfc8032-ed25519.json"));
        for v in rfc8032["vectors"].as_array().unwrap().iter().take(3) {
            keys.push((
                v["name"].as_str().unwrap().into(),
                hex_array(&v["public_key"]),
            ));
        }
        let speccheck = load(include_str!("../tests/vectors/ed25519-speccheck.json"));
        for v in speccheck["vectors"].as_array().unwrap() {
            let key: [u8; 32] = hex_array(&v["pub_key"]);
            if !keys.iter().any(|(_, k)| *k == key) {
                keys.push((
                    format!("ed25519-speccheck case {} public key", v["case"]),
                    key,
                ));
            }
        }
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut order_two = [0xffu8; 32];
        order_two[0] = 0xec;
        order_two[31] = 0x7f;
        let order_eight = [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x05,
        ];
        for (name, key) in [
            ("identity (order 1)", identity),
            ("order 2", order_two),
            ("order 4 (y = 0)", [0u8; 32]),
            ("order 8", order_eight),
        ] {
            for sign in [0u8, 0x80] {
                let mut k = key;
                k[31] |= sign;
                let name = if sign == 0 {
                    name.to_string()
                } else {
                    format!("{name}, sign bit set")
                };
                if !keys.iter().any(|(_, existing)| *existing == k) {
                    keys.push((name, k));
                }
            }
        }
        // y = p + k, a non-canonical encoding of the point with y = k.
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        for k in 0u8..19 {
            for sign in [0u8, 0x80] {
                let mut bytes = p;
                bytes[0] += k;
                bytes[31] |= sign;
                let s = if sign == 0 { "" } else { ", sign bit set" };
                if !keys.iter().any(|(_, existing)| *existing == bytes) {
                    keys.push((format!("y = p + {k}{s}"), bytes));
                }
            }
        }

        let mut cases = Vec::new();
        for (name, key) in keys {
            let case = match parse_key(&key) {
                Ok(_) => {
                    json!({"name": name, "valid": true, "inputs": {"key_hex": ::hex::encode(key)}})
                }
                Err(r) => json!({
                    "name": name,
                    "valid": false,
                    "inputs": {"key_hex": ::hex::encode(key)},
                    "error": "bad-key",
                    "rule": rejection_code(r),
                }),
            };
            assert_eq!(
                VerifyingKey::from_bytes(&key).is_ok(),
                case["valid"].as_bool().unwrap()
            );
            cases.push(case);
        }
        let file = json!({
            "spec": "encryption-wire-format",
            "file_format": 1,
            "name": "ed25519-keys",
            "description": concat!(
                "Ed25519 public keys (sections 2.1 and 3): a key is accepted only if it is the canonical ",
                "encoding (y < p, sign bit clear when x = 0) of a point in the prime-order subgroup. Rejected ",
                "keys give error bad-key. 'rule' names the first rule broken, checked in this order: ",
                "not-a-point (no curve point has that y, reduced mod p), small-order (the point's order ",
                "divides 8), non-canonical (y >= p, or x = 0 with the sign bit set), mixed-order (the point ",
                "has a small-order component)."
            ),
            "source": "Generated by crates/bello-crypto/src/sign.rs from the RFC 8032 and ed25519-speccheck public keys, small-order points and the encodings y = p + k; checked independently by docs/design/vectors/check_vectors.py.",
            "cases": cases,
        });
        let path = format!(
            "{}/../../docs/design/vectors/ed25519-keys.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = serde_json::to_string_pretty(&file).unwrap() + "\n";
        if std::env::var_os("BELLO_WRITE_VECTORS").is_some() {
            std::fs::write(&path, text).unwrap();
        } else {
            assert!(
                std::fs::read_to_string(&path).unwrap() == text,
                "ed25519-keys.json is out of date; run BELLO_WRITE_VECTORS=1 cargo test -p bello-crypto"
            );
        }
    }
}
