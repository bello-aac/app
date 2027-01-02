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
//! The API is shaped by the two uses in the design, so the mode, `info`,
//! PSK id, associated data and exporter contexts can't be mixed up:
//!
//! - **Epoch-key wraps** use base mode: [`wrap_epoch_key`] and
//!   [`unwrap_epoch_key`] take a [`WrapInfo`] (`bello/wrap/v1`), use empty
//!   associated data, and carry exactly one 32-byte [`EpochKey`]. The
//!   encapsulation is derandomized: its seed is derived from the epoch key
//!   (`bello/wrap-seed/v1`), so a wrap is a function of the key, the entry's
//!   position and the recipient's public key, and [`wrap_matches`] lets any
//!   holder of the key check a wrap addressed to someone else.
//! - **Pairing** uses PSK mode: [`pairing_seal`] and [`pairing_open`] take a
//!   [`PairingInfo`] (`bello/pairing/hpke/v1`) and an [`HpkePsk`], use the PSK
//!   id `bello/pairing/psk/v1` and empty associated data, seal exactly one
//!   first message, and return the two exported channel keys
//!   (`bello/pairing/s2d/v1` and `bello/pairing/reply/v1`). The PSK id and
//!   exporter contexts are the label only, with no separator (wire format
//!   D12).
//!
//! All HPKE use is single-shot, as the wire format requires.

use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::libcrux::HpkeLibcrux;
use hpke_rs::{Hpke, HpkePrivateKey, Mode};
use hpke_rs_crypto::HpkeCrypto;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::kdf::{EpochKey, EpochKeyId};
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
/// Length of the ML-KEM-768 part at the start of an X-Wing public key.
const ML_KEM_PUBLIC_KEY_LEN: usize = 1184;
/// Length of the randomness of a derandomized X-Wing encapsulation (draft
/// -11 `eseed`).
pub const ENCAPSULATION_SEED_LEN: usize = 64;
/// Length of a wrapped epoch key: 32 bytes of key and a 16-byte tag.
pub const WRAPPED_KEY_LEN: usize = 48;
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

    /// The key's 32-byte seed, for protected storage only. It crosses the
    /// UniFFI boundary only as part of a `KeyWrapper` plaintext in
    /// `bello-core`, for the length of that call, and never otherwise.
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
    /// Parses a 1216-byte X-Wing public key and runs the ML-KEM-768
    /// encapsulation key check (FIPS 203 section 7.2, the modulus check) on
    /// its first 1184 bytes. Checking here, when a key is registered, means a
    /// member can't plant a key that makes every later wrap to it fail. The
    /// last 32 bytes are an X25519 public key, for which every value is
    /// allowed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let key: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| Error::InvalidKey)?;
        let ml_kem =
            libcrux_ml_kem::mlkem768::MlKem768PublicKey::try_from(&key[..ML_KEM_PUBLIC_KEY_LEN])
                .map_err(|_| Error::InvalidKey)?;
        if !libcrux_ml_kem::mlkem768::validate_public_key(&ml_kem) {
            return Err(Error::InvalidKey);
        }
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

/// Every HPKE label (wire format section 4.3), for the crate's label
/// uniqueness test. The two `info` labels are read back from the `info`
/// builders, so the test covers the strings actually used.
#[cfg(test)]
pub(crate) fn registry_labels() -> Vec<String> {
    fn label_of(info: &[u8]) -> String {
        let end = info.iter().position(|&b| b == 0).expect("label || 0x00");
        String::from_utf8(info[..end].to_vec()).unwrap()
    }
    let wrap = WrapInfo::new(
        &SpaceId([0; 16]),
        0,
        &[0; 32],
        0,
        &EpochKeyId([0; 32]),
        &[0; 16],
    );
    let pairing = PairingInfo::new(&[0; 16]);
    vec![
        label_of(wrap.as_bytes()),
        label_of(pairing.as_bytes()),
        String::from_utf8(PAIRING_PSK_ID.to_vec()).unwrap(),
        String::from_utf8(EXPORT_SCANNER_TO_DISPLAYER.to_vec()).unwrap(),
        String::from_utf8(EXPORT_REPLY.to_vec()).unwrap(),
    ]
}

/// The base-mode `info` for an epoch-key wrap (`bello/wrap/v1`), with the
/// fields it was built from (the wrap seed uses them too).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrapInfo {
    bytes: Vec<u8>,
    space_id: SpaceId,
    log_seq: u64,
    prev_hash: [u8; 32],
    epoch: u64,
    recipient_key_id: [u8; 16],
}

impl WrapInfo {
    /// `label || 0x00 || space id || u64(log seq) || prev hash (32) ||
    /// u64(body epoch) || epoch_key_id (32) || recipient key id (16)`, 126
    /// bytes (wire format section 4.3).
    pub fn new(
        space_id: &SpaceId,
        log_seq: u64,
        prev_hash: &[u8; 32],
        epoch: u64,
        epoch_key_id: &EpochKeyId,
        recipient_key_id: &[u8; 16],
    ) -> Self {
        Self {
            bytes: build_info(
                "bello/wrap/v1",
                &[
                    &space_id.0,
                    &log_seq.to_be_bytes(),
                    prev_hash,
                    &epoch.to_be_bytes(),
                    &epoch_key_id.0,
                    recipient_key_id,
                ],
            ),
            space_id: *space_id,
            log_seq,
            prev_hash: *prev_hash,
            epoch,
            recipient_key_id: *recipient_key_id,
        }
    }

    /// The exact `info` bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `bello/wrap-seed/v1` for this wrap: the X-Wing encapsulation seed.
    fn seed(&self, epoch_key: &EpochKey) -> Zeroizing<[u8; ENCAPSULATION_SEED_LEN]> {
        crate::kdf::wrap_seed(
            epoch_key,
            &self.space_id,
            self.log_seq,
            &self.prev_hash,
            self.epoch,
            &self.recipient_key_id,
        )
    }
}

/// The PSK-mode `info` for pairing (`bello/pairing/hpke/v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingInfo(Vec<u8>);

impl PairingInfo {
    /// `label || 0x00 || rendezvous id (16)`, 38 bytes (wire format section
    /// 4.3).
    pub fn new(rendezvous_id: &[u8; 16]) -> Self {
        Self(build_info("bello/pairing/hpke/v1", &[rendezvous_id]))
    }

    /// The exact `info` bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

fn build_info(label: &str, fields: &[&[u8]]) -> Vec<u8> {
    let mut info =
        Vec::with_capacity(label.len() + 1 + fields.iter().map(|f| f.len()).sum::<usize>());
    info.extend_from_slice(label.as_bytes());
    info.push(0x00);
    for field in fields {
        info.extend_from_slice(field);
    }
    info
}

/// Exporter context for the channel key from the scanning device to the
/// displaying device.
const EXPORT_SCANNER_TO_DISPLAYER: &[u8] = b"bello/pairing/s2d/v1";
/// Exporter context for the channel key from the displaying device to the
/// scanning device.
const EXPORT_REPLY: &[u8] = b"bello/pairing/reply/v1";

/// A 32-byte key exported from a pairing HPKE context. How it is used is
/// defined by the pairing chunk; it can be compared in constant time but not
/// exported.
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

impl ChannelKey {
    pub(crate) fn bytes(&self) -> &[u8; CHANNEL_KEY_LEN] {
        &self.0
    }

    #[cfg(test)]
    pub(crate) fn from_bytes_for_tests(bytes: [u8; CHANNEL_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// The key's bytes, only for writing known-answer vectors.
    #[cfg(feature = "known-answer-tests")]
    pub fn bytes_for_known_answer_tests(&self) -> [u8; CHANNEL_KEY_LEN] {
        self.0
    }
}

/// The two channel keys both pairing devices export after the first message.
#[derive(Debug, PartialEq, Eq)]
pub struct PairingChannelKeys {
    /// `bello/pairing/s2d/v1`: from the scanning device to the displaying
    /// device.
    pub scanner_to_displayer: ChannelKey,
    /// `bello/pairing/reply/v1`: from the displaying device to the scanning
    /// device.
    pub reply: ChannelKey,
}

fn export(context: &hpke_rs::Context<Crypto>, label: &[u8]) -> Result<ChannelKey, Error> {
    let exported = Zeroizing::new(
        context
            .export(label, CHANNEL_KEY_LEN)
            .map_err(|_| Error::Hpke)?,
    );
    let mut key = ChannelKey([0u8; CHANNEL_KEY_LEN]);
    key.0.copy_from_slice(&exported);
    Ok(key)
}

fn channel_keys(context: &hpke_rs::Context<Crypto>) -> Result<PairingChannelKeys, Error> {
    Ok(PairingChannelKeys {
        scanner_to_displayer: export(context, EXPORT_SCANNER_TO_DISPLAYER)?,
        reply: export(context, EXPORT_REPLY)?,
    })
}

/// A PSK and its PSK id, for PSK mode.
type PskInput<'a> = Option<(&'a [u8], &'a [u8])>;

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

fn to_encapsulation(enc: &[u8]) -> Result<Encapsulation, Error> {
    Encapsulation::from_bytes(enc).map_err(|_| Error::Hpke)
}

/// Wraps an epoch key to a recipient's KEM key in base mode, with empty
/// associated data.
///
/// The encapsulation is derandomized (draft -11 `EncapsulateDerand`) with the
/// seed `bello/wrap-seed/v1` derives from the epoch key and the wrap's
/// position and recipient, so the same inputs always give the same wrap.
/// The seed is secret (only holders of the epoch key can compute it) and
/// unique to each wrap; this is the encrypt-with-hash construction for a
/// uniformly random plaintext (wire format section 5.3).
pub fn wrap_epoch_key(
    public_key: &KemPublicKey,
    info: &WrapInfo,
    epoch_key: &EpochKey,
) -> Result<(Encapsulation, [u8; WRAPPED_KEY_LEN]), Error> {
    let seed = info.seed(epoch_key);
    let (enc, sealed) = seal_base_derand(
        public_key.as_bytes(),
        info.as_bytes(),
        &[],
        epoch_key.expose_secret(),
        seed.as_slice(),
    )?;
    let wrapped: [u8; WRAPPED_KEY_LEN] = sealed.try_into().map_err(|_| Error::Hpke)?;
    Ok((to_encapsulation(&enc)?, wrapped))
}

/// Whether `(enc, wrapped)` is exactly the wrap [`wrap_epoch_key`] makes of
/// `epoch_key` for `public_key` and `info`. Any holder of the epoch key can
/// check a wrap addressed to someone else this way. Compared in constant
/// time.
pub fn wrap_matches(
    public_key: &KemPublicKey,
    info: &WrapInfo,
    epoch_key: &EpochKey,
    enc: &Encapsulation,
    wrapped: &[u8; WRAPPED_KEY_LEN],
) -> Result<bool, Error> {
    let (expected_enc, expected_wrapped) = wrap_epoch_key(public_key, info, epoch_key)?;
    let same_enc = expected_enc.as_bytes().ct_eq(enc.as_bytes());
    let same_wrapped = expected_wrapped.ct_eq(wrapped);
    Ok((same_enc & same_wrapped).into())
}

/// The wrap seed of `info` for `epoch_key`, for known-answer vectors only.
#[cfg(feature = "known-answer-tests")]
pub fn wrap_seed_for_known_answer_tests(
    info: &WrapInfo,
    epoch_key: &EpochKey,
) -> [u8; ENCAPSULATION_SEED_LEN] {
    *info.seed(epoch_key)
}

/// A wrap of `epoch_key` made with an arbitrary encapsulation seed instead
/// of the derived one, for known-answer vectors of wraps that open but don't
/// match their derivation.
#[cfg(feature = "known-answer-tests")]
pub fn wrap_with_seed_for_known_answer_tests(
    public_key: &KemPublicKey,
    info: &WrapInfo,
    epoch_key: &EpochKey,
    seed: &[u8; ENCAPSULATION_SEED_LEN],
) -> Result<(Encapsulation, [u8; WRAPPED_KEY_LEN]), Error> {
    let (enc, sealed) = seal_base_derand(
        public_key.as_bytes(),
        info.as_bytes(),
        &[],
        epoch_key.expose_secret(),
        seed,
    )?;
    let wrapped: [u8; WRAPPED_KEY_LEN] = sealed.try_into().map_err(|_| Error::Hpke)?;
    Ok((to_encapsulation(&enc)?, wrapped))
}

/// Single-shot base-mode seal with derandomized X-Wing encapsulation:
/// `EncapsulateDerand(pkR, seed)`, then the RFC 9180 key schedule on the
/// shared secret (X-Wing's shared secret is used directly, as in
/// draft-ietf-hpke-pq), then one seal. Returns `(enc, ciphertext)`.
fn seal_base_derand(
    public_key: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    seed: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let (enc, sealed, _) = seal_derand(public_key, info, None, aad, plaintext, seed)?;
    Ok((enc, sealed))
}

/// `(enc, ciphertext, context)` from [`seal_derand`].
type SealedWithContext = (Vec<u8>, Vec<u8>, hpke_rs::Context<Crypto>);

/// Single-shot seal with derandomized X-Wing encapsulation, in base mode
/// (`psk` is `None`) or PSK mode. Returns `(enc, ciphertext, context)`; the
/// context is kept for the exporter.
fn seal_derand(
    public_key: &[u8],
    info: &[u8],
    psk: PskInput<'_>,
    aad: &[u8],
    plaintext: &[u8],
    seed: &[u8],
) -> Result<SealedWithContext, Error> {
    let (shared_secret, enc) =
        Crypto::kem_encaps_derand(XWING, public_key, seed).map_err(|_| Error::Hpke)?;
    let shared_secret = Zeroizing::new(shared_secret);
    let mode = if psk.is_some() { Mode::Psk } else { Mode::Base };
    let hpke = Hpke::<Crypto>::try_new(mode, XWING, KDF, AEAD).map_err(|_| Error::Rng)?;
    let (psk, psk_id) = psk.unwrap_or((&[], &[]));
    let mut context = hpke
        .key_schedule(&shared_secret, info, psk, psk_id)
        .map_err(|_| Error::Hpke)?;
    let sealed = context.seal(aad, plaintext).map_err(|_| Error::Hpke)?;
    Ok((enc, sealed, context))
}

/// Unwraps an epoch key. The caller must still check it against the
/// entry's `epoch_key_id` with [`kdf::epoch_key_id`](crate::kdf::epoch_key_id).
pub fn unwrap_epoch_key(
    private_key: &KemPrivateKey,
    enc: &Encapsulation,
    info: &WrapInfo,
    wrapped: &[u8; WRAPPED_KEY_LEN],
) -> Result<EpochKey, Error> {
    let mut context = setup_receiver_raw(
        XWING,
        enc.as_bytes(),
        &private_key.hpke_key(),
        info.as_bytes(),
        Mode::Base,
        None,
    )?;
    let key = Zeroizing::new(context.open(&[], wrapped).map_err(|_| Error::Decryption)?);
    let key: &[u8; 32] = key.as_slice().try_into().map_err(|_| Error::Decryption)?;
    Ok(EpochKey::from_secret_bytes(key))
}

/// The scanning device's side of pairing: seals the first message to the
/// displaying device's ephemeral KEM key in PSK mode, with empty associated
/// data, and returns the encapsulation, the ciphertext and the channel keys.
///
/// The encapsulation is X-Wing's `EncapsulateDerand` with 64 fresh random
/// bytes, which is exactly draft -11's `Encapsulate`. Going through the
/// derandomized function means the known-answer vectors
/// (`pairing_seal_with_seed_for_known_answer_tests`) run the same code.
pub fn pairing_seal(
    public_key: &KemPublicKey,
    info: &PairingInfo,
    psk: &HpkePsk,
    first_message: &[u8],
) -> Result<(Encapsulation, Vec<u8>, PairingChannelKeys), Error> {
    let mut seed = Zeroizing::new([0u8; ENCAPSULATION_SEED_LEN]);
    crate::rng::fill(seed.as_mut())?;
    pairing_seal_with_seed(public_key, info, psk, first_message, &seed)
}

/// [`pairing_seal`] with a fixed encapsulation seed, only for known-answer
/// vectors.
#[cfg(feature = "known-answer-tests")]
pub fn pairing_seal_with_seed_for_known_answer_tests(
    public_key: &KemPublicKey,
    info: &PairingInfo,
    psk: &HpkePsk,
    first_message: &[u8],
    seed: &[u8; ENCAPSULATION_SEED_LEN],
) -> Result<(Encapsulation, Vec<u8>, PairingChannelKeys), Error> {
    pairing_seal_with_seed(public_key, info, psk, first_message, seed)
}

fn pairing_seal_with_seed(
    public_key: &KemPublicKey,
    info: &PairingInfo,
    psk: &HpkePsk,
    first_message: &[u8],
    seed: &[u8; ENCAPSULATION_SEED_LEN],
) -> Result<(Encapsulation, Vec<u8>, PairingChannelKeys), Error> {
    let (enc, ciphertext, context) = seal_derand(
        public_key.as_bytes(),
        info.as_bytes(),
        Some((psk.secret_bytes().as_slice(), PAIRING_PSK_ID)),
        &[],
        first_message,
        seed,
    )?;
    Ok((to_encapsulation(&enc)?, ciphertext, channel_keys(&context)?))
}

/// The displaying device's side of pairing: opens the first message and
/// returns it with the channel keys. Fails with [`Error::Decryption`] if the
/// PSK, `info` or ciphertext is wrong.
pub fn pairing_open(
    private_key: &KemPrivateKey,
    enc: &Encapsulation,
    info: &PairingInfo,
    psk: &HpkePsk,
    ciphertext: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, PairingChannelKeys), Error> {
    let mut context = setup_receiver_raw(
        XWING,
        enc.as_bytes(),
        &private_key.hpke_key(),
        info.as_bytes(),
        Mode::Psk,
        Some((psk.secret_bytes().as_slice(), PAIRING_PSK_ID)),
    )?;
    let first_message = Zeroizing::new(
        context
            .open(&[], ciphertext)
            .map_err(|_| Error::Decryption)?,
    );
    Ok((first_message, channel_keys(&context)?))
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
    /// ChaCha20-Poly1305 in base mode: exactly suite 1. The receiver runs
    /// through the same internal path as the public API (its `info` and
    /// associated data aren't Bello's, so the typed API can't take them), and
    /// the public key is derived from the seed with the public API.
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
    }

    /// The derandomized seal behind every wrap reproduces the
    /// draft-ietf-hpke-pq X-Wing vector's `enc` and first ciphertext from its
    /// encapsulation randomness `ikmE`, so the sender side runs the standard
    /// key schedule, not only the receiver side.
    #[test]
    fn derandomized_seal_matches_the_xwing_hpke_vector() {
        let file = load(include_str!(
            "../tests/vectors/hpke-pq-xwing-sha256-chacha20poly1305.json"
        ));
        let v = &file["vectors"][0];
        let e = &v["encryptions"][0];
        let (enc, ct) = seal_base_derand(
            &hex(&v["pkRm"]),
            &hex(&v["info"]),
            &hex(&e["aad"]),
            &hex(&e["pt"]),
            &hex(&v["ikmE"]),
        )
        .unwrap();
        assert_eq!(enc, hex(&v["enc"]));
        assert_eq!(ct, hex(&e["ct"]));
    }

    fn wrap_info(seq: u64, recipient: [u8; 16]) -> WrapInfo {
        WrapInfo::new(
            &SpaceId([7; 16]),
            seq,
            &[9; 32],
            3,
            &EpochKeyId([5; 32]),
            &recipient,
        )
    }

    #[test]
    fn wraps_are_a_function_of_key_position_and_recipient() {
        let (sk, pk) = generate_key_pair().unwrap();
        let key = EpochKey::generate().unwrap();
        let info = wrap_info(4, [1; 16]);
        let (enc, ct) = wrap_epoch_key(&pk, &info, &key).unwrap();
        let (enc2, ct2) = wrap_epoch_key(&pk, &info, &key).unwrap();
        assert_eq!((enc.clone(), ct), (enc2, ct2));
        assert!(wrap_matches(&pk, &info, &key, &enc, &ct).unwrap());
        let opened = unwrap_epoch_key(&sk, &enc, &info, &ct).unwrap();
        assert_eq!(opened.expose_secret(), key.expose_secret());

        // Another position, recipient or key gives another encapsulation.
        for other in [wrap_info(5, [1; 16]), wrap_info(4, [2; 16])] {
            let (e, _) = wrap_epoch_key(&pk, &other, &key).unwrap();
            assert_ne!(e, enc);
            assert!(!wrap_matches(&pk, &other, &key, &enc, &ct).unwrap());
        }
        let other_key = EpochKey::generate().unwrap();
        assert!(!wrap_matches(&pk, &info, &other_key, &enc, &ct).unwrap());
    }

    #[test]
    fn a_changed_wrap_no_longer_matches_or_opens() {
        let (sk, pk) = generate_key_pair().unwrap();
        let key = EpochKey::generate().unwrap();
        let info = wrap_info(4, [1; 16]);
        let (enc, ct) = wrap_epoch_key(&pk, &info, &key).unwrap();
        let mut bad_ct = ct;
        bad_ct[0] ^= 1;
        assert!(!wrap_matches(&pk, &info, &key, &enc, &bad_ct).unwrap());
        assert_eq!(
            unwrap_epoch_key(&sk, &enc, &info, &bad_ct).err(),
            Some(Error::Decryption)
        );
        let mut bad_enc = *enc.as_bytes();
        bad_enc[0] ^= 1;
        let bad_enc = Encapsulation::from_bytes(&bad_enc).unwrap();
        assert!(!wrap_matches(&pk, &info, &key, &bad_enc, &ct).unwrap());
        assert!(unwrap_epoch_key(&sk, &bad_enc, &info, &ct).is_err());
        // The right wrap under another position's info doesn't open.
        assert!(unwrap_epoch_key(&sk, &enc, &wrap_info(5, [1; 16]), &ct).is_err());
    }

    #[test]
    fn info_and_label_encodings_match_independent_implementation() {
        let file = load(include_str!("../tests/vectors/bello-labels.json"));
        let h = &file["hpke"];
        let w = &h["wrap_info"];
        let info = WrapInfo::new(
            &SpaceId(hex_array(&w["space_id"])),
            w["log_seq"].as_u64().unwrap(),
            &hex_array(&w["prev_hash"]),
            w["epoch"].as_u64().unwrap(),
            &EpochKeyId(hex_array(&w["epoch_key_id"])),
            &hex_array(&w["recipient_key_id"]),
        );
        assert_eq!(info.as_bytes(), hex(&w["info"]).as_slice());
        assert_eq!(info.as_bytes().len(), 126);

        let p = &h["pairing_info"];
        assert_eq!(
            PairingInfo::new(&hex_array(&p["rendezvous_id"])).as_bytes(),
            hex(&p["info"]).as_slice()
        );
        assert_eq!(PAIRING_PSK_ID, hex(&h["pairing_psk_id"]).as_slice());
        assert_eq!(
            EXPORT_SCANNER_TO_DISPLAYER,
            hex(&h["export_contexts"]["scanner_to_displayer"]).as_slice()
        );
        assert_eq!(EXPORT_REPLY, hex(&h["export_contexts"]["reply"]).as_slice());
    }

    #[test]
    fn suite_identifiers() {
        assert_eq!(XWING as u16, KEM_ID);
        assert_eq!(KDF as u16, KDF_ID);
        assert_eq!(AEAD as u16, AEAD_ID);
    }
}
