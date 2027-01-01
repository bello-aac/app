// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! HPKE (RFC 9180) for suite 1: KEM X-Wing, KDF HKDF-SHA256, AEAD
//! ChaCha20-Poly1305.
//!
//! X-Wing is pinned to draft-connolly-cfrg-xwing-kem-11 with HPKE KEM
//! identifier `0x647a`. The implementation is `hpke-rs` with the `libcrux`
//! backend; its `XWingDraft06` KEM is algorithmically identical to draft -11
//! (the changes since draft -06 are editorial) and passes the draft -11 test
//! vectors, which this crate's tests check.
//!
//! Base mode is used for epoch-key wraps and PSK mode for pairing. The `info`
//! string is always built from one of the design's labels with
//! [`HpkeInfo`]; the PSK id is always `bello/pairing/psk/v1`; exporter
//! contexts are the labels in [`ExportLabel`]. Callers never pass label
//! strings.

use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::libcrux::HpkeLibcrux;
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_crypto::HpkeCrypto;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::kdf::EpochKeyId;
use crate::secret::secret_type;
use crate::{Error, SpaceId};

/// The HPKE KEM identifier of X-Wing.
pub const KEM_ID: u16 = 0x647a;
/// The HPKE KDF identifier of HKDF-SHA256.
pub const KDF_ID: u16 = 0x0001;
/// The HPKE AEAD identifier of ChaCha20-Poly1305.
pub const AEAD_ID: u16 = 0x0003;

/// Length of an X-Wing public (encapsulation) key.
pub const PUBLIC_KEY_LEN: usize = 1216;
/// Length of an X-Wing private (decapsulation) key: a 32-byte seed.
pub const PRIVATE_KEY_LEN: usize = 32;
/// Length of an X-Wing encapsulation (ciphertext).
pub const ENCAPSULATION_LEN: usize = 1120;
/// Length of an exported channel key.
pub const CHANNEL_KEY_LEN: usize = 32;

const XWING: KemAlgorithm = KemAlgorithm::XWingDraft06;
const KDF: KdfAlgorithm = KdfAlgorithm::HkdfSha256;
const AEAD: AeadAlgorithm = AeadAlgorithm::ChaCha20Poly1305;

const PAIRING_PSK_ID: &[u8] = b"bello/pairing/psk/v1";

type Crypto = HpkeLibcrux;

secret_type!(
    /// An X-Wing private key: the 32-byte draft -11 decapsulation key seed.
    KemPrivateKey
);

impl KemPrivateKey {
    /// Rebuilds a key from its 32-byte seed, for loading it from protected
    /// storage. The caller should zeroize its own copy.
    pub fn from_secret_bytes(seed: &[u8; PRIVATE_KEY_LEN]) -> Self {
        Self(*seed)
    }

    /// The key's 32-byte seed, for protected storage only. Never pass it
    /// across the UniFFI boundary.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; PRIVATE_KEY_LEN]> {
        Zeroizing::new(self.0)
    }

    pub(crate) fn from_derived(seed: Zeroizing<[u8; 32]>) -> Self {
        Self(*seed)
    }

    /// The matching public key, computed with draft -11's
    /// `GenerateKeyPairDerand`.
    pub fn public_key(&self) -> Result<KemPublicKey, Error> {
        let (pk, sk) = Crypto::kem_key_gen_derand(XWING, &self.0).map_err(|_| Error::Hpke)?;
        drop(Zeroizing::new(sk));
        KemPublicKey::from_bytes(&pk)
    }

    fn hpke_key(&self) -> HpkePrivateKey {
        HpkePrivateKey::new(self.0.to_vec())
    }
}

/// An X-Wing public (encapsulation) key.
#[derive(Clone, PartialEq, Eq)]
pub struct KemPublicKey(Box<[u8; PUBLIC_KEY_LEN]>);

impl core::fmt::Debug for KemPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KemPublicKey(")?;
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

impl KemPublicKey {
    /// Parses a 1216-byte X-Wing public key. The ML-KEM encapsulation key
    /// check runs when the key is used.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let key: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| Error::InvalidKey)?;
        Ok(Self(Box::new(key)))
    }

    /// The key's 1216 bytes.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }
}

/// Generates a fresh X-Wing key pair.
pub fn generate_key_pair() -> Result<(KemPrivateKey, KemPublicKey), Error> {
    let sk = KemPrivateKey::generate()?;
    let pk = sk.public_key()?;
    Ok((sk, pk))
}

/// An HPKE encapsulation: the X-Wing ciphertext sent to the receiver.
#[derive(Clone, PartialEq, Eq)]
pub struct Encapsulation(Box<[u8; ENCAPSULATION_LEN]>);

impl core::fmt::Debug for Encapsulation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Encapsulation(")?;
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

impl Encapsulation {
    /// Parses a 1120-byte encapsulation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let enc: [u8; ENCAPSULATION_LEN] = bytes.try_into().map_err(|_| Error::InvalidInput)?;
        Ok(Self(Box::new(enc)))
    }

    /// The encapsulation's 1120 bytes.
    pub fn as_bytes(&self) -> &[u8; ENCAPSULATION_LEN] {
        &self.0
    }
}

secret_type!(
    /// A 32-byte HPKE pre-shared key for pairing: the pairing secret from a
    /// QR code, or derived from a PAKE run with
    /// [`kdf::pairing_psk`](crate::kdf::pairing_psk).
    HpkePsk,
    storable
);

impl HpkePsk {
    pub(crate) fn from_derived(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(*bytes)
    }
}

/// The HPKE mode.
#[derive(Clone, Copy, Debug)]
pub enum HpkeMode<'a> {
    /// Base mode, for epoch-key wraps.
    Base,
    /// PSK mode, for pairing. The PSK id is always `bello/pairing/psk/v1`.
    Psk(&'a HpkePsk),
}

/// An HPKE `info` string, built only from the design's labels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HpkeInfo(Vec<u8>);

impl HpkeInfo {
    /// `bello/wrap/v1`: base-mode `info` for an epoch-key wrap,
    /// `label || 0x00 || space id || log seq (u64) || prev hash (32) ||
    /// epoch (u64) || epoch_key_id (32) || recipient key id (16)`.
    pub fn epoch_key_wrap(
        space_id: &SpaceId,
        log_seq: u64,
        prev_hash: &[u8; 32],
        epoch: u64,
        epoch_key_id: &EpochKeyId,
        recipient_key_id: &[u8; 16],
    ) -> Self {
        Self::build(
            "bello/wrap/v1",
            &[
                &space_id.0,
                &log_seq.to_be_bytes(),
                prev_hash,
                &epoch.to_be_bytes(),
                &epoch_key_id.0,
                recipient_key_id,
            ],
        )
    }

    /// `bello/pairing/v1`: PSK-mode `info` for pairing,
    /// `label || 0x00 || rendezvous id (16)`.
    pub fn pairing(rendezvous_id: &[u8; 16]) -> Self {
        Self::build("bello/pairing/v1", &[rendezvous_id])
    }

    fn build(label: &str, fields: &[&[u8]]) -> Self {
        let mut info =
            Vec::with_capacity(label.len() + 1 + fields.iter().map(|f| f.len()).sum::<usize>());
        info.extend_from_slice(label.as_bytes());
        info.push(0x00);
        for field in fields {
            info.extend_from_slice(field);
        }
        Self(info)
    }

    /// The exact `info` bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A label for the HPKE exporter. Each exports a 32-byte [`ChannelKey`]; the
/// exporter context is the label alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportLabel {
    /// `bello/pairing/s2d/v1`: channel key from the scanning device to the
    /// displaying device.
    PairingScannerToDisplayer,
    /// `bello/pairing/reply/v1`: channel key from the displaying device to
    /// the scanning device.
    PairingReply,
}

impl ExportLabel {
    fn as_bytes(self) -> &'static [u8] {
        match self {
            ExportLabel::PairingScannerToDisplayer => b"bello/pairing/s2d/v1",
            ExportLabel::PairingReply => b"bello/pairing/reply/v1",
        }
    }
}

/// A 32-byte key exported from an HPKE context. How it is used is defined by
/// the pairing chunk; it can be compared in constant time but not exported.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct ChannelKey([u8; CHANNEL_KEY_LEN]);

impl core::fmt::Debug for ChannelKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ChannelKey(redacted)")
    }
}

impl PartialEq for ChannelKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for ChannelKey {}

/// A PSK and its PSK id, for PSK mode.
type PskInput<'a> = Option<(&'a [u8], &'a [u8])>;

fn to_mode(mode: HpkeMode<'_>) -> (Mode, PskInput<'_>) {
    match mode {
        HpkeMode::Base => (Mode::Base, None),
        HpkeMode::Psk(psk) => (
            Mode::Psk,
            Some((psk.secret_bytes().as_slice(), PAIRING_PSK_ID)),
        ),
    }
}

/// The sending side of an HPKE context.
pub struct SenderContext(hpke_rs::Context<Crypto>);

impl core::fmt::Debug for SenderContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SenderContext(redacted)")
    }
}

impl SenderContext {
    /// Seals the next message in this context.
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.seal(aad, plaintext).map_err(|_| Error::Hpke)
    }

    /// Exports a channel key.
    pub fn export(&self, label: ExportLabel) -> Result<ChannelKey, Error> {
        export(&self.0, label)
    }
}

/// The receiving side of an HPKE context.
pub struct ReceiverContext(hpke_rs::Context<Crypto>);

impl core::fmt::Debug for ReceiverContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReceiverContext(redacted)")
    }
}

impl ReceiverContext {
    /// Opens the next message in this context.
    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.0
            .open(aad, ciphertext)
            .map(Zeroizing::new)
            .map_err(|_| Error::Decryption)
    }

    /// Exports a channel key.
    pub fn export(&self, label: ExportLabel) -> Result<ChannelKey, Error> {
        export(&self.0, label)
    }
}

fn export(context: &hpke_rs::Context<Crypto>, label: ExportLabel) -> Result<ChannelKey, Error> {
    let exported = Zeroizing::new(
        context
            .export(label.as_bytes(), CHANNEL_KEY_LEN)
            .map_err(|_| Error::Hpke)?,
    );
    let mut key = ChannelKey([0u8; CHANNEL_KEY_LEN]);
    key.0.copy_from_slice(&exported);
    Ok(key)
}

fn setup_sender_raw(
    kem: KemAlgorithm,
    public_key: &[u8],
    info: &[u8],
    mode: Mode,
    psk: PskInput<'_>,
) -> Result<(Vec<u8>, hpke_rs::Context<Crypto>), Error> {
    let mut hpke = Hpke::<Crypto>::try_new(mode, kem, KDF, AEAD).map_err(|_| Error::Rng)?;
    hpke.setup_sender(
        &HpkePublicKey::new(public_key.to_vec()),
        info,
        psk.map(|p| p.0),
        psk.map(|p| p.1),
        None,
    )
    .map_err(|_| Error::Hpke)
}

fn setup_receiver_raw(
    kem: KemAlgorithm,
    enc: &[u8],
    private_key: &HpkePrivateKey,
    info: &[u8],
    mode: Mode,
    psk: PskInput<'_>,
) -> Result<hpke_rs::Context<Crypto>, Error> {
    let hpke = Hpke::<Crypto>::try_new(mode, kem, KDF, AEAD).map_err(|_| Error::Rng)?;
    hpke.setup_receiver(
        enc,
        private_key,
        info,
        psk.map(|p| p.0),
        psk.map(|p| p.1),
        None,
    )
    .map_err(|_| Error::Decryption)
}

/// Sets up a sending context to `public_key`.
pub fn setup_sender(
    public_key: &KemPublicKey,
    info: &HpkeInfo,
    mode: HpkeMode<'_>,
) -> Result<(Encapsulation, SenderContext), Error> {
    let (mode, psk) = to_mode(mode);
    let (enc, context) =
        setup_sender_raw(XWING, public_key.as_bytes(), info.as_bytes(), mode, psk)?;
    Ok((
        Encapsulation::from_bytes(&enc).map_err(|_| Error::Hpke)?,
        SenderContext(context),
    ))
}

/// Sets up a receiving context for `enc` with `private_key`.
///
/// Fails with [`Error::Decryption`] on any mismatch the key schedule can
/// detect; a wrong PSK or `info` shows up when the first message is opened.
pub fn setup_receiver(
    private_key: &KemPrivateKey,
    enc: &Encapsulation,
    info: &HpkeInfo,
    mode: HpkeMode<'_>,
) -> Result<ReceiverContext, Error> {
    let (mode, psk) = to_mode(mode);
    let context = setup_receiver_raw(
        XWING,
        enc.as_bytes(),
        &private_key.hpke_key(),
        info.as_bytes(),
        mode,
        psk,
    )?;
    Ok(ReceiverContext(context))
}

/// Single-shot seal: sets up a sending context and seals one message.
pub fn seal(
    public_key: &KemPublicKey,
    info: &HpkeInfo,
    mode: HpkeMode<'_>,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Encapsulation, Vec<u8>), Error> {
    let (enc, mut context) = setup_sender(public_key, info, mode)?;
    Ok((enc, context.seal(aad, plaintext)?))
}

/// Single-shot open: sets up a receiving context and opens one message.
pub fn open(
    private_key: &KemPrivateKey,
    enc: &Encapsulation,
    info: &HpkeInfo,
    mode: HpkeMode<'_>,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    setup_receiver(private_key, enc, info, mode)?.open(aad, ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{hex, hex_array, load};
    use serde_json::Value;

    /// Opens every encryption and checks every export of a vector, with the
    /// same receiver path the public API uses.
    fn check_receiver(v: &Value, kem: KemAlgorithm) {
        let mode = match v["mode"].as_u64().unwrap() {
            0 => Mode::Base,
            1 => Mode::Psk,
            m => panic!("unexpected mode {m}"),
        };
        let psk_bytes = v.get("psk").map(hex);
        let psk_id = v.get("psk_id").map(hex);
        let psk = match (&psk_bytes, &psk_id) {
            (Some(p), Some(i)) => Some((p.as_slice(), i.as_slice())),
            _ => None,
        };
        let sk = HpkePrivateKey::new(hex(&v["skRm"]));
        let mut context =
            setup_receiver_raw(kem, &hex(&v["enc"]), &sk, &hex(&v["info"]), mode, psk).unwrap();
        for e in v["encryptions"].as_array().unwrap() {
            let pt = context.open(&hex(&e["aad"]), &hex(&e["ct"])).unwrap();
            assert_eq!(pt, hex(&e["pt"]));
        }
        for x in v["exports"].as_array().unwrap() {
            let len = x["L"].as_u64().unwrap() as usize;
            let out = context.export(&hex(&x["exporter_context"]), len).unwrap();
            assert_eq!(out, hex(&x["exported_value"]));
        }
    }

    /// RFC 9180 appendix A.2, DHKEM(X25519, HKDF-SHA256) with HKDF-SHA256
    /// and ChaCha20-Poly1305, base and PSK modes: checks the key schedule,
    /// nonce sequence and exporter shared with suite 1.
    #[test]
    fn rfc9180_known_answer() {
        let file = load(include_str!(
            "../tests/vectors/rfc9180-hpke-x25519-sha256-chacha20poly1305.json"
        ));
        let vectors = file["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 2);
        for v in vectors {
            assert_eq!(v["kdf_id"].as_u64(), Some(u64::from(KDF_ID)));
            assert_eq!(v["aead_id"].as_u64(), Some(u64::from(AEAD_ID)));
            check_receiver(v, KemAlgorithm::DhKem25519);
        }
    }

    /// draft-connolly-cfrg-xwing-kem-11 appendix C, through the same libcrux
    /// X-Wing code that HPKE uses: key generation from the seed,
    /// derandomized encapsulation and decapsulation.
    #[test]
    fn xwing_draft11_known_answer() {
        let file = load(include_str!("../tests/vectors/xwing-draft-11.json"));
        let vectors = file["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 3);
        for v in vectors {
            let seed: [u8; 32] = hex_array(&v["seed"]);
            let sk = KemPrivateKey::from_secret_bytes(&seed);
            assert_eq!(sk.to_secret_bytes().to_vec(), hex(&v["sk"]));
            let pk = sk.public_key().unwrap();
            assert_eq!(pk.as_bytes().to_vec(), hex(&v["pk"]));

            let (ss, ct) =
                Crypto::kem_encaps_derand(XWING, pk.as_bytes(), &hex(&v["eseed"])).unwrap();
            assert_eq!(ct, hex(&v["ct"]));
            assert_eq!(ss, hex(&v["ss"]));

            let ss = Crypto::kem_decaps(XWING, &hex(&v["ct"]), &seed).unwrap();
            assert_eq!(ss, hex(&v["ss"]));
        }
    }

    /// draft-ietf-hpke-pq vector for X-Wing (0x647a) with HKDF-SHA256 and
    /// ChaCha20-Poly1305 in base mode: exactly suite 1. Checked through the
    /// public API.
    #[test]
    fn xwing_hpke_known_answer() {
        let file = load(include_str!(
            "../tests/vectors/hpke-pq-xwing-sha256-chacha20poly1305.json"
        ));
        let v = &file["vectors"][0];
        assert_eq!(v["kem_id"].as_u64(), Some(u64::from(KEM_ID)));
        assert_eq!(v["kdf_id"].as_u64(), Some(u64::from(KDF_ID)));
        assert_eq!(v["aead_id"].as_u64(), Some(u64::from(AEAD_ID)));
        assert_eq!(v["mode"].as_u64(), Some(0));
        check_receiver(v, XWING);

        let sk = KemPrivateKey::from_secret_bytes(&hex_array(&v["skRm"]));
        assert_eq!(
            sk.public_key().unwrap().as_bytes().to_vec(),
            hex(&v["pkRm"])
        );
        let enc = Encapsulation::from_bytes(&hex(&v["enc"])).unwrap();
        let info = HpkeInfo(hex(&v["info"]));
        let mut context = setup_receiver(&sk, &enc, &info, HpkeMode::Base).unwrap();
        for e in v["encryptions"].as_array().unwrap() {
            let pt = context.open(&hex(&e["aad"]), &hex(&e["ct"])).unwrap();
            assert_eq!(pt.as_slice(), hex(&e["pt"]).as_slice());
        }
    }

    #[test]
    fn info_and_label_encodings_match_independent_implementation() {
        let file = load(include_str!("../tests/vectors/bello-labels.json"));
        let h = &file["hpke"];
        let w = &h["wrap_info"];
        let info = HpkeInfo::epoch_key_wrap(
            &SpaceId(hex_array(&w["space_id"])),
            w["log_seq"].as_u64().unwrap(),
            &hex_array(&w["prev_hash"]),
            w["epoch"].as_u64().unwrap(),
            &EpochKeyId(hex_array(&w["epoch_key_id"])),
            &hex_array(&w["recipient_key_id"]),
        );
        assert_eq!(info.as_bytes(), hex(&w["info"]).as_slice());

        let p = &h["pairing_info"];
        assert_eq!(
            HpkeInfo::pairing(&hex_array(&p["rendezvous_id"])).as_bytes(),
            hex(&p["info"]).as_slice()
        );
        assert_eq!(PAIRING_PSK_ID, hex(&h["pairing_psk_id"]).as_slice());
        assert_eq!(
            ExportLabel::PairingScannerToDisplayer.as_bytes(),
            hex(&h["export_contexts"]["scanner_to_displayer"]).as_slice()
        );
        assert_eq!(
            ExportLabel::PairingReply.as_bytes(),
            hex(&h["export_contexts"]["reply"]).as_slice()
        );
    }

    #[test]
    fn suite_identifiers() {
        assert_eq!(XWING as u16, KEM_ID);
        assert_eq!(KDF as u16, KDF_ID);
        assert_eq!(AEAD as u16, AEAD_ID);
    }
}
