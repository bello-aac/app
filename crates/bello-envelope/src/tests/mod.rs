// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Unit tests. They live inside the crate so they can seal with fixed nonces
//! and assemble envelopes with valid signatures over invalid contents.

mod decode;
mod open_checks;
mod vectors;

use bello_crypto::aead::FreshNonce;
use bello_crypto::kdf::{self, EpochKey};
use bello_crypto::sign::{SignedPayload, SigningKey};
use bello_crypto::{DocumentId, EntryHash, EnvelopeKind, KeyId, SpaceId, hash};

use crate::envelope::Envelope;
use crate::header::{EnvelopeHeader, Kind, LogPosition};
use crate::memory::{MemoryDeviceSeqs, MemoryEpochKeys, MemoryLog, MemoryMember};
use crate::open::OpenContext;
use crate::seal::{SealParams, seal_with_nonce};

pub(crate) const SPACE: SpaceId = SpaceId([
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
]);
pub(crate) const DOCUMENT: DocumentId =
    DocumentId([0xd0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
pub(crate) const EPOCH_KEY: [u8; 32] = [0x42; 32];
/// RFC 8032 section 7.1 TEST 1: its public key is the wire format's section
/// 16.2 example, so the sender key id is `82905c22...`.
pub(crate) const SIGNING_SEED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
pub(crate) const NONCE: [u8; 24] = [0x24; 24];

pub(crate) fn entry_hash(seq: u64) -> EntryHash {
    let mut h = [0xe0; 32];
    h[24..].copy_from_slice(&seq.to_be_bytes());
    EntryHash(h)
}

pub(crate) fn signer() -> SigningKey {
    SigningKey::from_secret_bytes(&SIGNING_SEED)
}

pub(crate) fn sender_id() -> KeyId {
    hash::key_id_ed25519(&signer().verifying_key())
}

pub(crate) fn epoch_key() -> EpochKey {
    EpochKey::from_secret_bytes(&EPOCH_KEY)
}

/// A space with log entries 0 to 5, one epoch (0) started at genesis, and
/// the fixed signer as an admin device (every kind allowed).
pub(crate) struct Fixture {
    pub log: MemoryLog,
    pub keys: MemoryEpochKeys,
    pub seqs: MemoryDeviceSeqs,
}

impl Fixture {
    pub fn new() -> Self {
        let mut log = MemoryLog::new();
        for seq in 0..=5 {
            log.push_entry(entry_hash(seq));
        }
        log.start_epoch(0, 0, Some(kdf::epoch_key_id(&epoch_key(), &SPACE, 0)));
        log.set_member(
            sender_id(),
            MemoryMember {
                key: signer().verifying_key(),
                added_at: 0,
                removed_at: None,
                cut: None,
                kinds: vec![
                    EnvelopeKind::Change,
                    EnvelopeKind::Snapshot,
                    EnvelopeKind::Publish,
                ],
            },
        );
        let mut keys = MemoryEpochKeys::new();
        keys.insert(0, epoch_key());
        Self {
            log,
            keys,
            seqs: MemoryDeviceSeqs::new(),
        }
    }

    pub fn ctx(&self) -> OpenContext<'_> {
        OpenContext {
            space_id: SPACE,
            log: &self.log,
            keys: &self.keys,
            seqs: &self.seqs,
        }
    }
}

pub(crate) fn params(kind: Kind) -> SealParams {
    SealParams {
        kind,
        space_id: SPACE,
        document_id: DOCUMENT,
        epoch: 0,
        device_seq: 1,
        log_position: LogPosition {
            seq: 5,
            entry_hash: entry_hash(5),
        },
    }
}

pub(crate) fn seal_fixed(params: &SealParams, key: &EpochKey, plaintext: &[u8]) -> Envelope {
    seal_with_nonce(
        params,
        key,
        &signer(),
        plaintext,
        FreshNonce::fixed_for_known_answer_tests(NONCE),
    )
    .unwrap()
}

/// A publish with counter 1 from the fixed signer, sealed with the fixed
/// nonce.
pub(crate) fn sample() -> Envelope {
    seal_fixed(
        &params(Kind::Publish { counter: 1 }),
        &epoch_key(),
        b"sample plaintext",
    )
}

/// Signs `header_bytes` and `ciphertext` as given with the fixed signer: an
/// envelope a member could produce, whatever it contains.
pub(crate) fn assemble(header_bytes: Vec<u8>, ciphertext: Vec<u8>) -> Vec<u8> {
    let signature = signer().sign(&SignedPayload::Envelope {
        header_hash: hash::sha256(&header_bytes),
        ciphertext_hash: hash::sha256(&ciphertext),
    });
    bello_cbor::encode(&bello_cbor::Value::Array(vec![
        bello_cbor::Value::Bytes(header_bytes),
        bello_cbor::Value::Bytes(ciphertext),
        bello_cbor::Value::Bytes(signature.to_bytes().to_vec()),
    ]))
    .unwrap()
}

/// Re-encodes `envelope` with the header changed by `change` and the
/// ciphertext kept, re-signed by the fixed signer.
pub(crate) fn resigned(envelope: &Envelope, change: impl FnOnce(&mut EnvelopeHeader)) -> Vec<u8> {
    let mut header = *envelope.header();
    change(&mut header);
    assemble(header.encode().unwrap(), envelope.ciphertext().to_vec())
}

/// Replaces one part of the envelope's outer array, keeping the other two
/// parts (and so the original signature).
pub(crate) fn with_parts(
    envelope: &Envelope,
    header_bytes: Option<Vec<u8>>,
    ciphertext: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
) -> Vec<u8> {
    bello_cbor::encode(&bello_cbor::Value::Array(vec![
        bello_cbor::Value::Bytes(header_bytes.unwrap_or_else(|| envelope.header_bytes().to_vec())),
        bello_cbor::Value::Bytes(ciphertext.unwrap_or_else(|| envelope.ciphertext().to_vec())),
        bello_cbor::Value::Bytes(
            signature.unwrap_or_else(|| envelope.signature().to_bytes().to_vec()),
        ),
    ]))
    .unwrap()
}
