// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sealing and opening: every error path in the check order, tampering of
//! each field, epochs, spaces, replay-relevant fields and padding.

use bello_crypto::aead::FreshNonce;
use bello_crypto::kdf::{self, EpochKey, EpochKeyId};
use bello_crypto::padding::{self, padded_len};
use bello_crypto::sign::SigningKey;
use bello_crypto::{DocumentId, EnvelopeKind, KeyId, SpaceId, hash};

use super::*;
use crate::error::{DecodeError, HeaderError, OpenError, SealError};
use crate::open::{PublishOrder, SeqStatus, open};
use crate::{MAX_ENVELOPE_LEN, MAX_PUBLISH_COUNTER};

fn open_bytes(fixture: &Fixture, bytes: &[u8]) -> Result<crate::Opened, OpenError> {
    open(bytes, &fixture.ctx())
}

fn err(fixture: &Fixture, bytes: &[u8]) -> OpenError {
    open_bytes(fixture, bytes).expect_err("must not open")
}

// Round trips.

#[test]
fn every_kind_round_trips() {
    let f = Fixture::new();
    for kind in [
        Kind::Change,
        Kind::Snapshot,
        Kind::Publish { counter: 1 },
        Kind::Publish {
            counter: MAX_PUBLISH_COUNTER,
        },
    ] {
        let envelope = seal_fixed(&params(kind), &epoch_key(), b"hello");
        let opened = open_bytes(&f, &envelope.to_bytes()).unwrap();
        assert_eq!(opened.plaintext.as_slice(), b"hello");
        assert_eq!(opened.header().kind, kind);
        assert_eq!(opened.header().sender, sender_id());
        assert_eq!(opened.seq_status, SeqStatus::New);
        assert_eq!(opened.envelope_hash, envelope.hash());
        assert_eq!(
            opened.publish_order.is_some(),
            matches!(kind, Kind::Publish { .. })
        );
    }
}

#[test]
fn opened_debug_leaves_the_plaintext_out() {
    let f = Fixture::new();
    let envelope = seal_fixed(&params(Kind::Change), &epoch_key(), b"secret words");
    let opened = open_bytes(&f, &envelope.to_bytes()).unwrap();
    let debug = format!("{opened:?}");
    assert!(debug.contains("plaintext_len: 12"), "{debug}");
    assert!(!debug.contains(&format!("{:?}", b"secret words".to_vec())));
}

#[test]
fn public_seal_uses_fresh_nonces() {
    let f = Fixture::new();
    let p = params(Kind::Change);
    let a = crate::seal(&p, &epoch_key(), &signer(), b"same").unwrap();
    let b = crate::seal(&p, &epoch_key(), &signer(), b"same").unwrap();
    assert_ne!(a.header().nonce, b.header().nonce);
    assert_ne!(a.ciphertext(), b.ciphertext());
    for e in [a, b] {
        assert_eq!(
            open_bytes(&f, &e.to_bytes()).unwrap().plaintext.as_slice(),
            b"same"
        );
    }
}

#[test]
fn sealed_header_derives_commitment_and_sender() {
    let envelope = sample();
    let h = envelope.header();
    assert_eq!(h.epoch_key_id, kdf::epoch_key_id(&epoch_key(), &SPACE, 0));
    assert_eq!(
        h.sender.0.to_vec(),
        hex::decode("82905c226dba1e5a368688bbbee13f32").unwrap()
    );
    assert_eq!(h.nonce, NONCE);
}

#[test]
fn seal_refuses_invalid_headers() {
    let mut p = params(Kind::Change);
    p.device_seq = 0;
    assert_eq!(
        crate::seal(&p, &epoch_key(), &signer(), b""),
        Err(SealError::Header(HeaderError::DeviceSeqZero))
    );
    for counter in [0, MAX_PUBLISH_COUNTER + 1, u64::MAX] {
        let p = params(Kind::Publish { counter });
        assert_eq!(
            crate::seal(&p, &epoch_key(), &signer(), b""),
            Err(SealError::Header(HeaderError::PublishCounterOutOfRange))
        );
    }
}

// Check 1.

#[test]
fn check_1_wrong_space() {
    let f = Fixture::new();
    let mut p = params(Kind::Change);
    p.space_id = SpaceId([0xff; 16]);
    let envelope = seal_fixed(&p, &epoch_key(), b"x");
    assert_eq!(err(&f, &envelope.to_bytes()), OpenError::WrongSpace);
}

#[test]
fn check_1_decode_failures_come_first() {
    let f = Fixture::new();
    assert!(matches!(err(&f, &[0x83, 0x40]), OpenError::Decode(_)));
    let too_big = vec![0u8; MAX_ENVELOPE_LEN + 1];
    assert_eq!(err(&f, &too_big), OpenError::Decode(DecodeError::TooLarge));
}

#[test]
fn check_1_unsupported_suite_is_reported_as_such() {
    let f = Fixture::new();
    let envelope = sample();
    let mut map = match bello_cbor::decode(envelope.header_bytes()).unwrap() {
        bello_cbor::Value::Map(m) => m,
        _ => unreachable!(),
    };
    map[0].1 = bello_cbor::Value::Uint(2);
    let header = bello_cbor::encode(&bello_cbor::Value::Map(map)).unwrap();
    let bytes = assemble(header, envelope.ciphertext().to_vec());
    assert_eq!(
        err(&f, &bytes),
        OpenError::Decode(DecodeError::UnsupportedSuite(2))
    );
}

// Check 2.

#[test]
fn check_2_hold_when_position_is_beyond_the_head() {
    let f = Fixture::new();
    let mut p = params(Kind::Change);
    p.log_position = LogPosition {
        seq: 6,
        entry_hash: entry_hash(6),
    };
    let envelope = seal_fixed(&p, &epoch_key(), b"x");
    assert_eq!(
        err(&f, &envelope.to_bytes()),
        OpenError::HoldForLog { log_seq: 6 }
    );

    // Once the log catches up, it opens.
    let mut f = f;
    f.log.push_entry(entry_hash(6));
    assert!(open_bytes(&f, &envelope.to_bytes()).is_ok());
}

#[test]
fn check_2_fork_when_the_hash_differs() {
    let f = Fixture::new();
    let mut p = params(Kind::Change);
    p.log_position.entry_hash = entry_hash(99);
    let envelope = seal_fixed(&p, &epoch_key(), b"x");
    assert_eq!(
        err(&f, &envelope.to_bytes()),
        OpenError::Fork { log_seq: 5 }
    );
}

// Check 3.

#[test]
fn check_3_unknown_sender() {
    let f = Fixture::new();
    let stranger = SigningKey::from_secret_bytes(&[9; 32]);
    let envelope = seal_with_nonce(
        &params(Kind::Change),
        &epoch_key(),
        &stranger,
        b"x",
        FreshNonce::fixed_for_known_answer_tests(NONCE),
    )
    .unwrap();
    assert_eq!(err(&f, &envelope.to_bytes()), OpenError::UnknownSender);
}

#[test]
fn check_3_sender_must_be_a_member_at_the_named_position() {
    let mut f = Fixture::new();
    // Added at seq 3: not a member at seq 2, a member at 3 to 4, removed at 5.
    let m = f.log.member_mut(&sender_id()).unwrap();
    m.added_at = 3;
    m.removed_at = Some(5);
    for (seq, ok) in [(2, false), (3, true), (4, true), (5, false)] {
        let mut p = params(Kind::Change);
        p.log_position = LogPosition {
            seq,
            entry_hash: entry_hash(seq),
        };
        let bytes = seal_fixed(&p, &epoch_key(), b"x").to_bytes();
        match open_bytes(&f, &bytes) {
            Ok(_) => assert!(ok, "seq {seq}"),
            Err(e) => {
                assert!(!ok, "seq {seq}");
                assert_eq!(e, OpenError::UnknownSender);
            }
        }
    }
}

#[test]
fn check_3_a_key_registered_under_another_id_is_unknown() {
    // The sender id names a member, but the header was signed by a different
    // key: the log returns the member's key and the signature fails.
    let mut f = Fixture::new();
    let other = SigningKey::from_secret_bytes(&[7; 32]);
    let other_id = hash::key_id_ed25519(&other.verifying_key());
    f.log.set_member(
        other_id,
        crate::memory::MemoryMember {
            key: other.verifying_key(),
            added_at: 0,
            removed_at: None,
            cut: None,
            kinds: vec![EnvelopeKind::Change],
        },
    );
    let bytes = resigned(&sample(), |h| h.sender = other_id);
    assert_eq!(err(&f, &bytes), OpenError::BadSignature);
}

// Check 4.

#[test]
fn check_4_tampered_ciphertext_signature_or_header() {
    let f = Fixture::new();
    let envelope = sample();

    let mut ct = envelope.ciphertext().to_vec();
    ct[0] ^= 1;
    assert_eq!(
        err(&f, &with_parts(&envelope, None, Some(ct), None)),
        OpenError::BadSignature
    );

    let mut sig = envelope.signature().to_bytes().to_vec();
    sig[10] ^= 1;
    assert_eq!(
        err(&f, &with_parts(&envelope, None, None, Some(sig))),
        OpenError::BadSignature
    );

    // Non-canonical S: S + L. verify_strict rejects it.
    let mut sig = envelope.signature().to_bytes();
    add_group_order(&mut sig[32..]);
    assert_eq!(
        err(&f, &with_parts(&envelope, None, None, Some(sig.to_vec()))),
        OpenError::BadSignature
    );
}

/// Adds the Ed25519 group order L to a little-endian scalar.
fn add_group_order(s: &mut [u8]) {
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut carry = 0u16;
    for (b, l) in s.iter_mut().zip(L) {
        let sum = u16::from(*b) + u16::from(l) + carry;
        *b = sum as u8;
        carry = sum >> 8;
    }
}

/// Changing any header field without re-signing fails at the first check
/// that looks at that field, and otherwise at the signature.
#[test]
fn tampering_each_header_field_without_the_signing_key() {
    let mut f = Fixture::new();
    // A second epoch, so a changed epoch still resolves.
    f.log.push_entry(entry_hash(6));
    let envelope = sample();
    let h = *envelope.header();
    let cases: Vec<(&str, EnvelopeHeader, OpenError)> = vec![
        (
            "kind",
            EnvelopeHeader {
                kind: Kind::Change,
                ..h
            },
            OpenError::BadSignature,
        ),
        (
            "publish counter",
            EnvelopeHeader {
                kind: Kind::Publish { counter: 2 },
                ..h
            },
            OpenError::BadSignature,
        ),
        (
            "space",
            EnvelopeHeader {
                space_id: SpaceId([0xff; 16]),
                ..h
            },
            OpenError::WrongSpace,
        ),
        (
            "document",
            EnvelopeHeader {
                document_id: DocumentId([0xff; 16]),
                ..h
            },
            OpenError::BadSignature,
        ),
        (
            "epoch",
            EnvelopeHeader { epoch: 1, ..h },
            OpenError::BadSignature,
        ),
        (
            "epoch key id",
            EnvelopeHeader {
                epoch_key_id: EpochKeyId([0; 32]),
                ..h
            },
            OpenError::BadSignature,
        ),
        (
            "sender",
            EnvelopeHeader {
                sender: KeyId([0xff; 16]),
                ..h
            },
            OpenError::UnknownSender,
        ),
        (
            "device seq",
            EnvelopeHeader { device_seq: 2, ..h },
            OpenError::BadSignature,
        ),
        (
            "log seq",
            EnvelopeHeader {
                log_position: LogPosition {
                    seq: 6,
                    entry_hash: entry_hash(6),
                },
                ..h
            },
            OpenError::BadSignature,
        ),
        (
            "log hash",
            EnvelopeHeader {
                log_position: LogPosition {
                    seq: 5,
                    entry_hash: entry_hash(50),
                },
                ..h
            },
            OpenError::Fork { log_seq: 5 },
        ),
        (
            "nonce",
            EnvelopeHeader {
                nonce: [0; 24],
                ..h
            },
            OpenError::BadSignature,
        ),
    ];
    for (name, header, expected) in cases {
        let bytes = with_parts(&envelope, Some(header.encode().unwrap()), None, None);
        assert_eq!(err(&f, &bytes), expected, "{name}");
    }
}

/// A member holding the signing key can re-sign a changed header, but the
/// AEAD still binds every header byte and the content key binds kind,
/// document, epoch and space.
#[test]
fn tampering_with_a_valid_signature_fails_decryption() {
    let f = Fixture::new();
    let envelope = sample();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("kind", resigned(&envelope, |h| h.kind = Kind::Change)),
        (
            "publish counter",
            resigned(&envelope, |h| h.kind = Kind::Publish { counter: 2 }),
        ),
        (
            "document",
            resigned(&envelope, |h| h.document_id = DocumentId([0xff; 16])),
        ),
        ("device seq", resigned(&envelope, |h| h.device_seq = 9)),
        (
            "log position",
            resigned(&envelope, |h| {
                h.log_position = LogPosition {
                    seq: 4,
                    entry_hash: entry_hash(4),
                }
            }),
        ),
        ("nonce", resigned(&envelope, |h| h.nonce = [0; 24])),
    ];
    for (name, bytes) in cases {
        assert_eq!(err(&f, &bytes), OpenError::Decryption, "{name}");
    }
    // A re-encrypted replacement ciphertext under the right key passes, as
    // it should: a member can write.
}

// Check 5.

#[test]
fn check_5_above_cut() {
    let mut f = Fixture::new();
    f.log.member_mut(&sender_id()).unwrap().cut = Some(3);
    let mut p = params(Kind::Change);
    for (seq, ok) in [(3, true), (4, false)] {
        p.device_seq = seq;
        let bytes = seal_fixed(&p, &epoch_key(), b"x").to_bytes();
        match open_bytes(&f, &bytes) {
            Ok(_) => assert!(ok),
            Err(e) => {
                assert!(!ok);
                assert_eq!(e, OpenError::AboveCut);
            }
        }
    }
}

#[test]
fn check_5_kind_not_permitted() {
    let mut f = Fixture::new();
    // A viewer or device-only member: may not write at all.
    f.log.member_mut(&sender_id()).unwrap().kinds = vec![];
    for kind in [Kind::Change, Kind::Snapshot, Kind::Publish { counter: 1 }] {
        let bytes = seal_fixed(&params(kind), &epoch_key(), b"x").to_bytes();
        assert_eq!(err(&f, &bytes), OpenError::KindNotPermitted);
    }
    // An editor who can't publish.
    f.log.member_mut(&sender_id()).unwrap().kinds =
        vec![EnvelopeKind::Change, EnvelopeKind::Snapshot];
    assert!(
        open_bytes(
            &f,
            &seal_fixed(&params(Kind::Change), &epoch_key(), b"x").to_bytes()
        )
        .is_ok()
    );
    assert_eq!(err(&f, &sample().to_bytes()), OpenError::KindNotPermitted);
}

// Check 6.

#[test]
fn check_6_wrong_epoch() {
    let mut f = Fixture::new();
    let key1 = EpochKey::from_secret_bytes(&[0x43; 32]);
    f.log
        .start_epoch(4, 1, Some(kdf::epoch_key_id(&key1, &SPACE, 1)));
    f.keys.insert(1, key1);

    // Sealed under epoch 0 but naming seq 5, where epoch 1 is in effect.
    let bytes = sample().to_bytes();
    assert_eq!(err(&f, &bytes), OpenError::WrongEpoch);

    // Sealed under epoch 1 but naming seq 3, where epoch 0 is in effect.
    let mut p = params(Kind::Change);
    p.epoch = 1;
    p.log_position = LogPosition {
        seq: 3,
        entry_hash: entry_hash(3),
    };
    let bytes = seal_fixed(&p, &EpochKey::from_secret_bytes(&[0x43; 32]), b"x").to_bytes();
    assert_eq!(err(&f, &bytes), OpenError::WrongEpoch);

    // Epoch 0 at seq 3, epoch 1 at seq 5: both open.
    let mut p0 = params(Kind::Change);
    p0.log_position = LogPosition {
        seq: 3,
        entry_hash: entry_hash(3),
    };
    assert!(open_bytes(&f, &seal_fixed(&p0, &epoch_key(), b"x").to_bytes()).is_ok());
    let mut p1 = params(Kind::Change);
    p1.epoch = 1;
    let bytes = seal_fixed(&p1, &EpochKey::from_secret_bytes(&[0x43; 32]), b"x").to_bytes();
    assert!(open_bytes(&f, &bytes).is_ok());
}

#[test]
fn check_6_epoch_key_id_mismatch() {
    let f = Fixture::new();
    // Sealed under a different key for epoch 0: the commitment in the header
    // is not the log's.
    let other = EpochKey::from_secret_bytes(&[0x99; 32]);
    let bytes = seal_fixed(&params(Kind::Change), &other, b"x").to_bytes();
    assert_eq!(err(&f, &bytes), OpenError::EpochKeyIdMismatch);
}

#[test]
fn check_6_untrusted_epoch() {
    let mut f = Fixture::new();
    f.log.start_epoch(5, 1, None);
    let mut p = params(Kind::Change);
    p.epoch = 1;
    let bytes = seal_fixed(&p, &epoch_key(), b"x").to_bytes();
    assert_eq!(err(&f, &bytes), OpenError::UntrustedEpoch);
}

/// Invariant 5: after a self-removal at seq 4, no content is sealed until
/// the next entry starts a new epoch, so envelopes naming seq 4 are refused
/// even though they claim the epoch that was current before it.
#[test]
fn check_6_no_trusted_epoch_after_a_removal_until_the_new_epoch() {
    let mut f = Fixture::new();
    f.log.removal_pending_new_epoch(4);
    let key1 = EpochKey::from_secret_bytes(&[0x43; 32]);
    f.log
        .start_epoch(5, 1, Some(kdf::epoch_key_id(&key1, &SPACE, 1)));
    f.keys.insert(1, key1);

    let at = |seq: u64, epoch: u64, key: &EpochKey| {
        let mut p = params(Kind::Change);
        p.epoch = epoch;
        p.log_position = LogPosition {
            seq,
            entry_hash: entry_hash(seq),
        };
        seal_fixed(&p, key, b"x").to_bytes()
    };
    // Before the removal, epoch 0 is in effect.
    assert!(open_bytes(&f, &at(3, 0, &epoch_key())).is_ok());
    // Just after it, nothing is.
    assert_eq!(err(&f, &at(4, 0, &epoch_key())), OpenError::UntrustedEpoch);
    // Once the next entry starts epoch 1, it is in effect.
    let key1 = EpochKey::from_secret_bytes(&[0x43; 32]);
    assert!(open_bytes(&f, &at(5, 1, &key1)).is_ok());
    assert_eq!(err(&f, &at(5, 0, &epoch_key())), OpenError::WrongEpoch);
}

// Check 7.

#[test]
fn check_7_duplicates_are_dropped_and_reuse_is_reported() {
    let mut f = Fixture::new();
    let envelope = sample();
    let opened = open_bytes(&f, &envelope.to_bytes()).unwrap();
    f.seqs.record(
        sender_id(),
        envelope.header().device_seq,
        opened.envelope_hash,
    );

    assert_eq!(err(&f, &envelope.to_bytes()), OpenError::Duplicate);

    // Same device seq, different content: opened, flagged for the caller's
    // re-seal or equivocation decision.
    let other = seal_fixed(
        &params(Kind::Publish { counter: 1 }),
        &epoch_key(),
        b"other",
    );
    let opened = open_bytes(&f, &other.to_bytes()).unwrap();
    assert_eq!(
        opened.seq_status,
        SeqStatus::Reused {
            accepted: envelope.hash()
        }
    );
    assert_eq!(opened.plaintext.as_slice(), b"other");
}

#[test]
fn check_7_honest_reseal_under_a_new_epoch_is_reported_as_reuse() {
    let mut f = Fixture::new();
    let key1 = EpochKey::from_secret_bytes(&[0x43; 32]);
    f.log.push_entry(entry_hash(6));
    f.log
        .start_epoch(6, 1, Some(kdf::epoch_key_id(&key1, &SPACE, 1)));
    f.keys.insert(1, key1);

    // First seal (at seq 5, epoch 0), accepted.
    let first = seal_fixed(&params(Kind::Change), &epoch_key(), b"edit");
    let opened = open_bytes(&f, &first.to_bytes()).unwrap();
    f.seqs.record(sender_id(), 1, opened.envelope_hash);

    // Re-seal of the same plaintext and seq under epoch 1 at seq 6.
    let mut p = params(Kind::Change);
    p.epoch = 1;
    p.log_position = LogPosition {
        seq: 6,
        entry_hash: entry_hash(6),
    };
    let second = seal_fixed(&p, &EpochKey::from_secret_bytes(&[0x43; 32]), b"edit");
    let opened = open_bytes(&f, &second.to_bytes()).unwrap();
    assert_eq!(
        opened.seq_status,
        SeqStatus::Reused {
            accepted: first.hash()
        }
    );
    assert_eq!(opened.plaintext.as_slice(), b"edit");
}

// Check 8.

#[test]
fn check_8_publish_order_key() {
    let f = Fixture::new();
    let envelope = sample();
    let opened = open_bytes(&f, &envelope.to_bytes()).unwrap();
    assert_eq!(
        opened.publish_order,
        Some(PublishOrder {
            log_seq: 5,
            counter: 1,
            sender: sender_id(),
            envelope_hash: envelope.hash(),
        })
    );
}

#[test]
fn publish_order_compares_left_to_right() {
    let key = |log_seq, counter, sender: u8, hash: u8| PublishOrder {
        log_seq,
        counter,
        sender: KeyId([sender; 16]),
        envelope_hash: bello_crypto::EnvelopeHash([hash; 32]),
    };
    // A later log position wins over any counter.
    assert!(key(5, MAX_PUBLISH_COUNTER, 9, 9) < key(6, 1, 0, 0));
    // Then the counter.
    assert!(key(5, 1, 9, 9) < key(5, 2, 0, 0));
    // Then the sender, bytewise.
    assert!(key(5, 1, 1, 9) < key(5, 1, 2, 0));
    // Then the envelope hash, bytewise.
    assert!(key(5, 1, 1, 1) < key(5, 1, 1, 2));
    let mut sender_a = [0u8; 16];
    sender_a[15] = 0xff;
    let mut sender_b = [0u8; 16];
    sender_b[0] = 0x01;
    assert!(
        PublishOrder {
            sender: KeyId(sender_a),
            ..key(1, 1, 0, 0)
        } < PublishOrder {
            sender: KeyId(sender_b),
            ..key(1, 1, 0, 0)
        }
    );
}

// Check 9.

#[test]
fn check_9_missing_epoch_key() {
    let mut f = Fixture::new();
    f.keys = crate::memory::MemoryEpochKeys::new();
    assert_eq!(err(&f, &sample().to_bytes()), OpenError::MissingEpochKey);
}

#[test]
fn check_9_held_key_that_does_not_match_the_commitment() {
    let mut f = Fixture::new();
    f.keys = crate::memory::MemoryEpochKeys::new();
    f.keys.insert(0, EpochKey::from_secret_bytes(&[0x01; 32]));
    assert_eq!(err(&f, &sample().to_bytes()), OpenError::EpochKeyMismatch);
}

#[test]
fn check_9_decryption() {
    let f = Fixture::new();
    let envelope = sample();
    let mut ct = envelope.ciphertext().to_vec();
    ct[3] ^= 0x80;
    // Re-signed, so the signature passes and decryption fails.
    let bytes = assemble(envelope.header_bytes().to_vec(), ct);
    assert_eq!(err(&f, &bytes), OpenError::Decryption);
    // Too short to hold a tag.
    let bytes = assemble(envelope.header_bytes().to_vec(), vec![0; 15]);
    assert_eq!(err(&f, &bytes), OpenError::Decryption);
}

/// Encrypts `padded` under the content key of the sample header, with a
/// valid signature, so only the padding is wrong.
fn with_padded_plaintext(padded: &[u8]) -> Vec<u8> {
    let envelope = sample();
    let h = envelope.header();
    let key = kdf::content_key(&epoch_key(), &SPACE, &DOCUMENT, h.kind.envelope_kind(), 0);
    let ct = key
        .seal(
            FreshNonce::fixed_for_known_answer_tests(h.nonce),
            envelope.header_bytes(),
            padded,
        )
        .unwrap();
    assemble(envelope.header_bytes().to_vec(), ct)
}

#[test]
fn check_9_bad_padding() {
    let f = Fixture::new();
    let good = padding::pad(b"ok").unwrap();
    assert!(open_bytes(&f, &with_padded_plaintext(&good)).is_ok());

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("unpadded", b"no padding here".to_vec()),
        ("all zero", vec![0; 256]),
        ("empty", vec![]),
        ("marker not 0x80", {
            let mut p = good.to_vec();
            p[2] = 0x81;
            p
        }),
        ("one byte short", good[..255].to_vec()),
        ("extra block of zeros", {
            let mut p = good.to_vec();
            p.extend([0; 256]);
            p
        }),
        ("next padded length", {
            let mut p = good.to_vec();
            p.resize(272, 0);
            p
        }),
    ];
    for (name, padded) in cases {
        assert_eq!(
            err(&f, &with_padded_plaintext(&padded)),
            OpenError::BadPadding,
            "{name}"
        );
    }
}

// Padding boundaries through seal and open.

#[test]
fn padding_boundaries() {
    let f = Fixture::new();
    for len in [
        0usize, 1, 254, 255, 256, 257, 271, 272, 1000, 1023, 1024, 4095, 65_535, 65_536,
    ] {
        let plaintext: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let envelope = seal_fixed(&params(Kind::Change), &epoch_key(), &plaintext);
        assert_eq!(
            envelope.ciphertext().len() as u64,
            padded_len(len as u64).unwrap() + 16,
            "len {len}"
        );
        let opened = open_bytes(&f, &envelope.to_bytes()).unwrap();
        assert_eq!(
            opened.plaintext.as_slice(),
            plaintext.as_slice(),
            "len {len}"
        );
    }
    // Plaintexts with trailing zeros and trailing 0x80 survive.
    for plaintext in [&[0u8; 10][..], &[0x80; 10][..], &[0x80, 0][..]] {
        let envelope = seal_fixed(&params(Kind::Change), &epoch_key(), plaintext);
        assert_eq!(
            open_bytes(&f, &envelope.to_bytes())
                .unwrap()
                .plaintext
                .as_slice(),
            plaintext
        );
    }
}

// Size limit.

/// The largest plaintext whose envelope fits in 4 MiB. Padmé rounds the
/// largest lengths coarsely, so this is well below 4 MiB.
fn largest_fitting_plaintext() -> usize {
    let overhead = sample().to_bytes().len() - sample().ciphertext().len();
    let limit = (MAX_ENVELOPE_LEN - overhead - 16) as u64;
    let mut best = 0u64;
    let (mut lo, mut hi) = (0u64, limit);
    while lo <= hi {
        let mid = (lo + hi) / 2;
        if padded_len(mid).unwrap() <= limit {
            best = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    best as usize
}

#[test]
fn seal_refuses_envelopes_over_the_limit() {
    let f = Fixture::new();
    let n = largest_fitting_plaintext();
    let fits = seal_fixed(&params(Kind::Change), &epoch_key(), &vec![7u8; n]);
    let bytes = fits.to_bytes();
    assert!(bytes.len() <= MAX_ENVELOPE_LEN);
    assert_eq!(open_bytes(&f, &bytes).unwrap().plaintext.len(), n);

    let too_big = vec![7u8; n + 1];
    assert_eq!(
        crate::seal(&params(Kind::Change), &epoch_key(), &signer(), &too_big),
        Err(SealError::TooLarge)
    );
    let way_too_big = vec![0u8; MAX_ENVELOPE_LEN];
    assert_eq!(
        crate::seal(&params(Kind::Change), &epoch_key(), &signer(), &way_too_big),
        Err(SealError::TooLarge)
    );
}

// Check order: when two checks would fail, the earlier one is reported.

#[test]
fn earlier_checks_win() {
    // Wrong space and unknown sender: check 1.
    let f = Fixture::new();
    let stranger = SigningKey::from_secret_bytes(&[9; 32]);
    let mut p = params(Kind::Change);
    p.space_id = SpaceId([0xff; 16]);
    let e = seal_with_nonce(
        &p,
        &epoch_key(),
        &stranger,
        b"x",
        FreshNonce::fixed_for_known_answer_tests(NONCE),
    )
    .unwrap();
    assert_eq!(err(&f, &e.to_bytes()), OpenError::WrongSpace);

    // Hold and unknown sender: check 2.
    let mut p = params(Kind::Change);
    p.log_position = LogPosition {
        seq: 9,
        entry_hash: entry_hash(9),
    };
    let e = seal_with_nonce(
        &p,
        &epoch_key(),
        &stranger,
        b"x",
        FreshNonce::fixed_for_known_answer_tests(NONCE),
    )
    .unwrap();
    assert_eq!(err(&f, &e.to_bytes()), OpenError::HoldForLog { log_seq: 9 });

    // Bad signature and not permitted: check 4.
    let mut f = Fixture::new();
    f.log.member_mut(&sender_id()).unwrap().kinds = vec![];
    let envelope = sample();
    let mut ct = envelope.ciphertext().to_vec();
    ct[0] ^= 1;
    assert_eq!(
        err(&f, &with_parts(&envelope, None, Some(ct), None)),
        OpenError::BadSignature
    );

    // Above the cut and wrong epoch: check 5.
    let mut f = Fixture::new();
    f.log.member_mut(&sender_id()).unwrap().cut = Some(0);
    f.log.start_epoch(5, 1, Some(EpochKeyId([1; 32])));
    assert_eq!(err(&f, &sample().to_bytes()), OpenError::AboveCut);

    // Wrong epoch and duplicate: check 6.
    let mut f = Fixture::new();
    f.seqs.record(sender_id(), 1, sample().hash());
    f.log.start_epoch(5, 1, Some(EpochKeyId([1; 32])));
    assert_eq!(err(&f, &sample().to_bytes()), OpenError::WrongEpoch);

    // Duplicate and missing key: check 7.
    let mut f = Fixture::new();
    f.seqs.record(sender_id(), 1, sample().hash());
    f.keys = crate::memory::MemoryEpochKeys::new();
    assert_eq!(err(&f, &sample().to_bytes()), OpenError::Duplicate);
}

/// The signature is checked before anything is decrypted: an envelope whose
/// signature fails is refused even when the device holds no key at all.
#[test]
fn signature_is_checked_before_decryption() {
    let mut f = Fixture::new();
    f.keys = crate::memory::MemoryEpochKeys::new();
    let envelope = sample();
    let mut sig = envelope.signature().to_bytes().to_vec();
    sig[0] ^= 1;
    assert_eq!(
        err(&f, &with_parts(&envelope, None, None, Some(sig))),
        OpenError::BadSignature
    );
}

#[test]
fn dispositions_follow_the_design() {
    use crate::Disposition::*;
    let cases = [
        (
            OpenError::Decode(DecodeError::UnsupportedSuite(2)),
            UpdateNotice,
        ),
        (OpenError::Decode(DecodeError::TooLarge), Drop),
        (
            OpenError::Decode(DecodeError::Cbor(bello_cbor::Error::Tag)),
            Drop,
        ),
        (OpenError::Decode(DecodeError::InvalidField(8)), Drop),
        (OpenError::WrongSpace, Drop),
        (OpenError::HoldForLog { log_seq: 9 }, Hold),
        (OpenError::Fork { log_seq: 5 }, ForkAlertCandidate),
        (OpenError::UnknownSender, Drop),
        (OpenError::BadSignature, Drop),
        (OpenError::AboveCut, Quarantine),
        (OpenError::KindNotPermitted, Quarantine),
        (OpenError::UntrustedEpoch, Quarantine),
        (OpenError::WrongEpoch, Quarantine),
        (OpenError::EpochKeyIdMismatch, Quarantine),
        (OpenError::Duplicate, Drop),
        (OpenError::MissingEpochKey, Hold),
        (OpenError::EpochKeyMismatch, Hold),
        (OpenError::Decryption, Quarantine),
        (OpenError::BadPadding, Quarantine),
    ];
    for (e, d) in cases {
        assert_eq!(e.disposition(), d, "{e:?}");
        // Only failures after the signature check are quarantined.
        if d == Quarantine {
            assert!(e.check() >= 5, "{e:?}");
        }
    }
}

#[test]
fn error_checks_and_codes_are_stable() {
    let all = [
        (OpenError::Decode(DecodeError::TooLarge), 1, "too-large"),
        (OpenError::WrongSpace, 1, "wrong-space"),
        (OpenError::HoldForLog { log_seq: 0 }, 2, "hold-for-log"),
        (OpenError::Fork { log_seq: 0 }, 2, "fork"),
        (OpenError::UnknownSender, 3, "unknown-sender"),
        (OpenError::BadSignature, 4, "bad-signature"),
        (OpenError::AboveCut, 5, "above-cut"),
        (OpenError::KindNotPermitted, 5, "kind-not-permitted"),
        (OpenError::UntrustedEpoch, 6, "untrusted-epoch"),
        (OpenError::WrongEpoch, 6, "wrong-epoch"),
        (OpenError::EpochKeyIdMismatch, 6, "epoch-key-id-mismatch"),
        (OpenError::Duplicate, 7, "duplicate"),
        (OpenError::MissingEpochKey, 9, "missing-epoch-key"),
        (OpenError::EpochKeyMismatch, 9, "epoch-key-mismatch"),
        (OpenError::Decryption, 9, "decryption"),
        (OpenError::BadPadding, 9, "bad-padding"),
    ];
    for (e, check, code) in all {
        assert_eq!(e.check(), check, "{e:?}");
        assert_eq!(e.code(), code, "{e:?}");
        assert!(!e.to_string().is_empty());
    }
}
