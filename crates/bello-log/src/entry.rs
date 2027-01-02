// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Building and opening log entries: body encryption, the signature, and
//! the wraps section (wire format sections 5.1, 5.3 and 5.5).
//!
//! A wrap is the HPKE encryption of the body epoch key to one recipient,
//! derandomized from the key (`bello/wrap-seed/v1`), so [`build_wraps`] and
//! [`wraps_match`] agree byte for byte: every holder of the key can check
//! every wrap.

use bello_cbor::{Decoder, Writer};
use bello_crypto::aead::FreshNonce;
use bello_crypto::hpke::{self, Encapsulation, KemPublicKey, WrapInfo};
use bello_crypto::kdf::{self, EpochKey, EpochKeyId};
use bello_crypto::sign::{SignedPayload, SigningKey};
use bello_crypto::{SpaceId as CryptoSpaceId, Zeroizing, padding};

use crate::body::LogBody;
use crate::wire::{
    AccessOp, Hash32, KeyId, LogEntry, LogHeader, MAX_LOG_ENTRY, MAX_WRAPS, SpaceId, WRAP_CT_LEN,
    WRAP_ENC_LEN, WireError, check_wraps, ed25519_key_id, sha256, wraps_hash,
};

/// The AEAD associated data of a log body (wire format section 4.5):
/// `space id || u64(seq) || prev hash || signer key id`, 72 bytes.
pub fn body_aad(space_id: &SpaceId, seq: u64, prev_hash: &Hash32, signer: &KeyId) -> [u8; 72] {
    let mut aad = [0u8; 72];
    aad[..16].copy_from_slice(space_id);
    aad[16..24].copy_from_slice(&seq.to_be_bytes());
    aad[24..56].copy_from_slice(prev_hash);
    aad[56..].copy_from_slice(signer);
    aad
}

/// Decrypts and unpads an entry's body with the key of its body epoch. The
/// caller has checked the key against header field 7. `None` if the body
/// doesn't decrypt or isn't canonically padded.
pub fn open_body(entry: &LogEntry, epoch_key: &EpochKey) -> Option<Zeroizing<Vec<u8>>> {
    let h = &entry.header;
    let key = kdf::log_body_key(epoch_key, &CryptoSpaceId(h.space_id), h.body_epoch);
    let aad = body_aad(&h.space_id, h.seq, &h.prev_hash, &h.signer);
    let mut padded = key.open(&h.body_nonce, &aad, &entry.body).ok()?;
    let len = padding::unpad(&padded).ok()?.len();
    padded.truncate(len);
    Some(padded)
}

/// One wrap: an epoch key encrypted to a recipient's KEM key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wrap {
    /// The recipient's KEM key id.
    pub recipient: KeyId,
    /// HPKE `enc`.
    pub enc: Vec<u8>,
    /// HPKE ciphertext of the epoch key.
    pub ct: [u8; WRAP_CT_LEN],
}

/// Encodes a wraps section: sorted by recipient, no duplicates, 1 to 200
/// wraps, each `enc` 1120 bytes.
pub fn encode_wraps(mut wraps: Vec<Wrap>) -> Result<Vec<u8>, WireError> {
    wraps.sort_by_key(|a| a.recipient);
    if wraps.iter().any(|w| w.enc.len() != WRAP_ENC_LEN) {
        return Err(bello_cbor::ShapeError::WrongLength.into());
    }
    let mut w = Writer::new();
    w.array(wraps.len());
    for wrap in &wraps {
        w.map(3)
            .uint(1)
            .bytes(&wrap.recipient)
            .uint(2)
            .bytes(&wrap.enc)
            .uint(3)
            .bytes(&wrap.ct);
    }
    let bytes = w.into_bytes();
    check_wraps(&bytes)?;
    Ok(bytes)
}

/// The recipients of a wraps section, in order. The section's shape is
/// checked first.
pub fn wrap_recipients(wraps_bytes: &[u8]) -> Result<Vec<KeyId>, WireError> {
    check_wraps(wraps_bytes)?;
    let mut d = Decoder::new(wraps_bytes);
    let count = d.array_len()?;
    let mut out = Vec::with_capacity(count.min(MAX_WRAPS));
    for _ in 0..count {
        d.map_len()?;
        d.map_key(None)?;
        out.push(d.bytes()?.try_into().map_err(|_| WireError::TooLarge)?);
        d.map_key(Some(1))?;
        d.bytes()?;
        d.map_key(Some(2))?;
        d.bytes()?;
    }
    Ok(out)
}

/// The wraps of a section, in order. The section's shape is checked first.
pub fn decode_wraps(wraps_bytes: &[u8]) -> Result<Vec<Wrap>, WireError> {
    check_wraps(wraps_bytes)?;
    let mut d = Decoder::new(wraps_bytes);
    let count = d.array_len()?;
    let mut out = Vec::with_capacity(count.min(MAX_WRAPS));
    for _ in 0..count {
        d.map_len()?;
        d.map_key(None)?;
        let recipient = d.bytes()?.try_into().map_err(|_| WireError::TooLarge)?;
        d.map_key(Some(1))?;
        let enc = d.bytes()?.to_vec();
        d.map_key(Some(2))?;
        let ct = d.bytes()?.try_into().map_err(|_| WireError::TooLarge)?;
        out.push(Wrap { recipient, enc, ct });
    }
    Ok(out)
}

/// The `bello/wrap/v1` info of the wrap to `recipient` in the entry at
/// `seq` with previous hash `prev_hash`, for the body epoch key committed
/// to by `epoch_key_id`.
pub fn wrap_info(
    space_id: &SpaceId,
    seq: u64,
    prev_hash: &Hash32,
    epoch: u64,
    epoch_key_id: &Hash32,
    recipient: &KeyId,
) -> WrapInfo {
    WrapInfo::new(
        &CryptoSpaceId(*space_id),
        seq,
        prev_hash,
        epoch,
        &EpochKeyId(*epoch_key_id),
        recipient,
    )
}

/// Builds the wraps section of the entry at `seq` (previous hash
/// `prev_hash`, body epoch `epoch`): `epoch_key` wrapped to each recipient,
/// derandomized from the key (wire format section 5.3).
pub fn build_wraps(
    space_id: &SpaceId,
    seq: u64,
    prev_hash: &Hash32,
    epoch: u64,
    epoch_key: &EpochKey,
    recipients: &[(KeyId, &KemPublicKey)],
) -> Result<Vec<u8>, BuildError> {
    let commitment = kdf::epoch_key_id(epoch_key, &CryptoSpaceId(*space_id), epoch).0;
    let wraps = recipients
        .iter()
        .map(|(recipient, public)| {
            let info = wrap_info(space_id, seq, prev_hash, epoch, &commitment, recipient);
            let (enc, ct) =
                hpke::wrap_epoch_key(public, &info, epoch_key).map_err(BuildError::Crypto)?;
            Ok(Wrap {
                recipient: *recipient,
                enc: enc.as_bytes().to_vec(),
                ct,
            })
        })
        .collect::<Result<Vec<_>, BuildError>>()?;
    encode_wraps(wraps).map_err(BuildError::Body)
}

/// Whether every wrap in `entry` is exactly its derivation from
/// `epoch_key`, which the caller has checked against header field 7, with
/// the recipient's public key from `keys`. A wrap to a recipient missing from
/// `keys` doesn't match. The recipient set itself is checked by the
/// validation of the entry.
pub fn wraps_match(
    entry: &LogEntry,
    epoch_key: &EpochKey,
    keys: &[(KeyId, std::sync::Arc<KemPublicKey>)],
) -> bool {
    let h = &entry.header;
    let Some(bytes) = &entry.wraps_bytes else {
        return true;
    };
    let Ok(wraps) = decode_wraps(bytes) else {
        return false;
    };
    wraps.iter().all(|w| {
        let Some((_, public)) = keys.iter().find(|(id, _)| *id == w.recipient) else {
            return false;
        };
        let Ok(enc) = Encapsulation::from_bytes(&w.enc) else {
            return false;
        };
        let info = wrap_info(
            &h.space_id,
            h.seq,
            &h.prev_hash,
            h.body_epoch,
            &h.epoch_key_id,
            &w.recipient,
        );
        hpke::wrap_matches(public, &info, epoch_key, &enc, &w.ct).unwrap_or(false)
    })
}

/// Why an entry couldn't be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildError {
    /// The body doesn't encode (an unsorted or empty list).
    Body(WireError),
    /// The entry would be larger than 256 KiB.
    TooLarge,
    /// A primitive failed (the operating system's random number generator).
    Crypto(bello_crypto::Error),
}

impl core::fmt::Display for BuildError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BuildError::Body(e) => write!(f, "body: {e}"),
            BuildError::TooLarge => f.write_str("entry larger than 256 KiB"),
            BuildError::Crypto(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for BuildError {}

/// Everything in an entry but the keys: the header fields a device chooses,
/// the body and the wraps.
#[derive(Clone, Debug)]
pub struct EntryDraft {
    /// Header field 2.
    pub space_id: SpaceId,
    /// Header field 3: the head seq plus one.
    pub seq: u64,
    /// Header field 4: the head's entry hash.
    pub prev_hash: Hash32,
    /// Header field 6.
    pub body_epoch: u64,
    /// Header field 8.
    pub new_epoch: bool,
    /// Header field 12.
    pub ops: Vec<AccessOp>,
    /// The body.
    pub body: LogBody,
    /// `enc(Wraps)`, or `None`.
    pub wraps: Option<Vec<u8>>,
}

impl EntryDraft {
    /// Encrypts the body under `epoch_key` (the body epoch's key) with a
    /// fresh random nonce, commits to it and the wraps in the header, and
    /// signs the header with `signer`, the device's log signing key (or the
    /// recovery key).
    pub fn seal(&self, epoch_key: &EpochKey, signer: &SigningKey) -> Result<LogEntry, BuildError> {
        let nonce = FreshNonce::generate().map_err(BuildError::Crypto)?;
        self.seal_with_nonce(epoch_key, signer, nonce)
    }

    /// As [`EntryDraft::seal`] with a given nonce, for known-answer vectors
    /// (which need `bello-crypto`'s `known-answer-tests` feature to make
    /// one).
    pub fn seal_with_nonce(
        &self,
        epoch_key: &EpochKey,
        signer: &SigningKey,
        nonce: FreshNonce,
    ) -> Result<LogEntry, BuildError> {
        let body = self.body.encode().map_err(BuildError::Body)?;
        self.seal_plaintext(&body, epoch_key, signer, nonce)
    }

    /// As [`EntryDraft::seal_with_nonce`], with a body plaintext given as
    /// bytes instead of [`EntryDraft::body`]. Tests use it to build entries
    /// whose body doesn't decode.
    pub fn seal_plaintext(
        &self,
        plaintext: &[u8],
        epoch_key: &EpochKey,
        signer: &SigningKey,
        nonce: FreshNonce,
    ) -> Result<LogEntry, BuildError> {
        let signer_id = ed25519_key_id(&signer.verifying_key().to_bytes());
        let space = CryptoSpaceId(self.space_id);
        let body_nonce = *nonce.as_bytes();
        let padded = padding::pad(plaintext).map_err(BuildError::Crypto)?;
        let aad = body_aad(&self.space_id, self.seq, &self.prev_hash, &signer_id);
        let body = kdf::log_body_key(epoch_key, &space, self.body_epoch)
            .seal(nonce, &aad, &padded)
            .map_err(BuildError::Crypto)?;
        let header = LogHeader {
            space_id: self.space_id,
            seq: self.seq,
            prev_hash: self.prev_hash,
            signer: signer_id,
            body_epoch: self.body_epoch,
            epoch_key_id: kdf::epoch_key_id(epoch_key, &space, self.body_epoch).0,
            new_epoch: self.new_epoch,
            body_nonce,
            body_hash: sha256(&body),
            wraps_hash: self.wraps.as_deref().map(wraps_hash),
            ops: self.ops.clone(),
        };
        sign_entry(header, body, self.wraps.clone(), signer)
    }
}

/// Signs `header` and assembles the entry, checking the 256 KiB limit.
pub fn sign_entry(
    header: LogHeader,
    body: Vec<u8>,
    wraps_bytes: Option<Vec<u8>>,
    signer: &SigningKey,
) -> Result<LogEntry, BuildError> {
    let header_bytes = header.encode();
    let signature = signer
        .sign(&SignedPayload::Log {
            header_hash: sha256(&header_bytes),
        })
        .to_bytes();
    let entry = LogEntry {
        header_bytes,
        header,
        signature,
        body,
        wraps_bytes,
    };
    if entry.encode().len() > MAX_LOG_ENTRY {
        return Err(BuildError::TooLarge);
    }
    Ok(entry)
}
