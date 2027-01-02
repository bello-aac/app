// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Property tests through the public API: round trips, and mutations that
//! must never open.

use bello_crypto::kdf::{self, EpochKey};
use bello_crypto::sign::SigningKey;
use bello_crypto::{DocumentId, EntryHash, EnvelopeKind, SpaceId, hash};
use bello_envelope::memory::{MemoryDeviceSeqs, MemoryEpochKeys, MemoryLog, MemoryMember};
use bello_envelope::{
    Envelope, Kind, LogPosition, MAX_PUBLISH_COUNTER, OpenContext, SealParams, open, seal,
};
use proptest::prelude::*;

const SPACE: SpaceId = SpaceId([3; 16]);
const HEAD: u64 = 5;

fn entry_hash(seq: u64) -> EntryHash {
    let mut h = [0x5e; 32];
    h[24..].copy_from_slice(&seq.to_be_bytes());
    EntryHash(h)
}

struct World {
    signer: SigningKey,
    log: MemoryLog,
    keys: MemoryEpochKeys,
    seqs: MemoryDeviceSeqs,
}

impl World {
    fn new() -> Self {
        let signer = SigningKey::from_secret_bytes(&[0x11; 32]);
        let epoch_key = EpochKey::from_secret_bytes(&[0x22; 32]);
        let mut log = MemoryLog::new();
        for seq in 0..=HEAD {
            log.push_entry(entry_hash(seq));
        }
        log.start_epoch(0, 0, Some(kdf::epoch_key_id(&epoch_key, &SPACE, 0)));
        log.set_member(
            hash::key_id_ed25519(&signer.verifying_key()),
            MemoryMember {
                key: signer.verifying_key(),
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
        keys.insert(0, epoch_key);
        Self {
            signer,
            log,
            keys,
            seqs: MemoryDeviceSeqs::new(),
        }
    }

    fn ctx(&self) -> OpenContext<'_> {
        OpenContext {
            space_id: SPACE,
            log: &self.log,
            keys: &self.keys,
            seqs: &self.seqs,
        }
    }

    fn seal(&self, params: &SealParams, plaintext: &[u8]) -> Envelope {
        let key = EpochKey::from_secret_bytes(&[0x22; 32]);
        seal(params, &key, &self.signer, plaintext).unwrap()
    }
}

fn kind() -> impl Strategy<Value = Kind> {
    prop_oneof![
        Just(Kind::Change),
        Just(Kind::Snapshot),
        (1..=MAX_PUBLISH_COUNTER).prop_map(|counter| Kind::Publish { counter }),
    ]
}

fn params() -> impl Strategy<Value = SealParams> {
    (kind(), any::<[u8; 16]>(), 1..u64::MAX, 0..=HEAD).prop_map(
        |(kind, document, device_seq, log_seq)| SealParams {
            kind,
            space_id: SPACE,
            document_id: DocumentId(document),
            epoch: 0,
            device_seq,
            log_position: LogPosition {
                seq: log_seq,
                entry_hash: entry_hash(log_seq),
            },
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Whatever is sealed opens to the same plaintext and header.
    #[test]
    fn seal_then_open(p in params(), plaintext in proptest::collection::vec(any::<u8>(), 0..1500)) {
        let world = World::new();
        let envelope = world.seal(&p, &plaintext);
        let bytes = envelope.to_bytes();
        prop_assert!(bytes.len() <= bello_envelope::MAX_ENVELOPE_LEN);
        let opened = open(&bytes, &world.ctx()).unwrap();
        prop_assert_eq!(opened.plaintext.as_slice(), plaintext.as_slice());
        prop_assert_eq!(opened.header(), envelope.header());
        prop_assert_eq!(opened.envelope_hash, envelope.hash());
        prop_assert_eq!(Envelope::decode(&bytes).unwrap().to_bytes(), bytes);
    }

    /// Changing any one byte of an envelope, anywhere, means it doesn't open.
    #[test]
    fn any_single_byte_change_is_refused(
        p in params(),
        plaintext in proptest::collection::vec(any::<u8>(), 0..300),
        index in any::<prop::sample::Index>(),
        delta in 1u8..=255,
    ) {
        let world = World::new();
        let mut bytes = world.seal(&p, &plaintext).to_bytes();
        let i = index.index(bytes.len());
        bytes[i] = bytes[i].wrapping_add(delta);
        prop_assert!(open(&bytes, &world.ctx()).is_err(), "byte {} changed", i);
    }

    /// Truncating or extending an envelope means it doesn't open.
    #[test]
    fn truncation_and_extension_are_refused(
        p in params(),
        cut in any::<prop::sample::Index>(),
        extra in proptest::collection::vec(any::<u8>(), 1..8),
    ) {
        let world = World::new();
        let bytes = world.seal(&p, b"truncate me").to_bytes();
        let n = cut.index(bytes.len());
        prop_assert!(open(&bytes[..n], &world.ctx()).is_err());
        let mut longer = bytes.clone();
        longer.extend(extra);
        prop_assert!(open(&longer, &world.ctx()).is_err());
    }

    /// Arbitrary bytes never panic the decoder or the opener, and anything
    /// that decodes re-encodes to exactly the same bytes.
    #[test]
    fn arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        let world = World::new();
        if let Ok(envelope) = Envelope::decode(&bytes) {
            prop_assert_eq!(envelope.to_bytes(), bytes.clone());
        }
        let _ = open(&bytes, &world.ctx());
    }

    /// Arbitrary bytes inside a well-formed outer array and a valid header
    /// never open, even with a valid signature from a member.
    #[test]
    fn arbitrary_ciphertext_never_opens(ciphertext in proptest::collection::vec(any::<u8>(), 0..600)) {
        let world = World::new();
        let sealed = world.seal(&SealParams {
            kind: Kind::Change,
            space_id: SPACE,
            document_id: DocumentId([1; 16]),
            epoch: 0,
            device_seq: 1,
            log_position: LogPosition { seq: HEAD, entry_hash: entry_hash(HEAD) },
        }, b"x");
        prop_assume!(ciphertext != sealed.ciphertext());
        let signature = world.signer.sign(&bello_crypto::sign::SignedPayload::Envelope {
            header_hash: hash::sha256(sealed.header_bytes()),
            ciphertext_hash: hash::sha256(&ciphertext),
        });
        let mut bytes = vec![0x83];
        for part in [sealed.header_bytes(), &ciphertext, &signature.to_bytes()] {
            bytes.extend(cbor_bstr_head(part.len()));
            bytes.extend_from_slice(part);
        }
        let err = open(&bytes, &world.ctx()).unwrap_err();
        prop_assert!(
            matches!(err, bello_envelope::OpenError::Decryption),
            "{:?}", err
        );
    }
}

fn cbor_bstr_head(len: usize) -> Vec<u8> {
    match len {
        0..=23 => vec![0x40 | len as u8],
        24..=0xff => vec![0x58, len as u8],
        _ => {
            let mut v = vec![0x59];
            v.extend_from_slice(&(len as u16).to_be_bytes());
            v
        }
    }
}
