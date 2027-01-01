// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! XChaCha20-Poly1305 through the public API.

use bello_crypto::aead::{AeadKey, FreshNonce, TAG_LEN};
use bello_crypto::kdf::{self, EpochKey};
use bello_crypto::{DocumentId, EnvelopeKind, Error, SpaceId};
use proptest::prelude::*;

#[test]
fn round_trip() {
    let key = AeadKey::generate().unwrap();
    let nonce = FreshNonce::generate().unwrap();
    let n = *nonce.as_bytes();
    let ct = key.seal(nonce, b"header", b"hello").unwrap();
    assert_eq!(ct.len(), 5 + TAG_LEN);
    assert_eq!(key.open(&n, b"header", &ct).unwrap().as_slice(), b"hello");
}

#[test]
fn empty_plaintext_round_trip() {
    let key = AeadKey::generate().unwrap();
    let nonce = FreshNonce::generate().unwrap();
    let n = *nonce.as_bytes();
    let ct = key.seal(nonce, b"", b"").unwrap();
    assert_eq!(ct.len(), TAG_LEN);
    assert!(key.open(&n, b"", &ct).unwrap().is_empty());
}

#[test]
fn tampering_is_detected() {
    let key = AeadKey::generate().unwrap();
    let nonce = FreshNonce::generate().unwrap();
    let n = *nonce.as_bytes();
    let ct = key.seal(nonce, b"aad", b"some plaintext").unwrap();

    for i in 0..ct.len() {
        let mut bad = ct.clone();
        bad[i] ^= 0x80;
        assert_eq!(
            key.open(&n, b"aad", &bad),
            Err(Error::Decryption),
            "byte {i}"
        );
    }
    let mut bad_nonce = n;
    bad_nonce[23] ^= 1;
    assert_eq!(key.open(&bad_nonce, b"aad", &ct), Err(Error::Decryption));
    assert_eq!(key.open(&n, b"aaD", &ct), Err(Error::Decryption));
    assert_eq!(
        key.open(&n, b"aad", &ct[..ct.len() - 1]),
        Err(Error::Decryption)
    );
    assert_eq!(
        key.open(&n, b"aad", &ct[..TAG_LEN - 1]),
        Err(Error::Decryption)
    );
    assert_eq!(key.open(&n, b"aad", &[]), Err(Error::Decryption));
    assert_eq!(
        AeadKey::generate().unwrap().open(&n, b"aad", &ct),
        Err(Error::Decryption)
    );
}

#[test]
fn fresh_nonces_differ() {
    let a = FreshNonce::generate().unwrap();
    let b = FreshNonce::generate().unwrap();
    assert_ne!(a.as_bytes(), b.as_bytes());
}

/// The kind is an input to the content key, so a change can't be opened as
/// a publish, and keys differ between documents and epochs.
#[test]
fn content_keys_are_separated_by_kind_document_and_epoch() {
    let epoch_key = EpochKey::generate().unwrap();
    let space = SpaceId([1; 16]);
    let doc = DocumentId([2; 16]);
    let change = kdf::content_key(&epoch_key, &space, &doc, EnvelopeKind::Change, 0);
    let nonce = FreshNonce::generate().unwrap();
    let n = *nonce.as_bytes();
    let ct = change.seal(nonce, b"header", b"draft change").unwrap();

    let others = [
        kdf::content_key(&epoch_key, &space, &doc, EnvelopeKind::Publish, 0),
        kdf::content_key(&epoch_key, &space, &doc, EnvelopeKind::Snapshot, 0),
        kdf::content_key(
            &epoch_key,
            &space,
            &DocumentId([3; 16]),
            EnvelopeKind::Change,
            0,
        ),
        kdf::content_key(&epoch_key, &space, &doc, EnvelopeKind::Change, 1),
        kdf::content_key(&epoch_key, &SpaceId([9; 16]), &doc, EnvelopeKind::Change, 0),
        kdf::log_body_key(&epoch_key, &space, 0),
    ];
    for other in &others {
        assert_eq!(other.open(&n, b"header", &ct), Err(Error::Decryption));
    }
    let same = kdf::content_key(&epoch_key, &space, &doc, EnvelopeKind::Change, 0);
    assert_eq!(
        same.open(&n, b"header", &ct).unwrap().as_slice(),
        b"draft change"
    );
}

#[test]
fn invitation_directions_use_different_keys() {
    let secret = kdf::InvitationSecret::generate().unwrap();
    let a2t = kdf::invitation_admin_to_invitee_key(&secret);
    let t2a = kdf::invitation_invitee_to_admin_key(&secret);
    let nonce = FreshNonce::generate().unwrap();
    let n = *nonce.as_bytes();
    let ct = a2t.seal(nonce, b"m1", b"anchor").unwrap();
    assert_eq!(t2a.open(&n, b"m1", &ct), Err(Error::Decryption));
    assert_eq!(a2t.open(&n, b"m1", &ct).unwrap().as_slice(), b"anchor");
}

#[test]
fn key_debug_is_redacted() {
    let s = format!("{:?}", AeadKey::generate().unwrap());
    assert_eq!(s, "AeadKey(redacted)");
}

proptest! {
    #[test]
    fn round_trip_any(plaintext in proptest::collection::vec(any::<u8>(), 0..4096),
                      aad in proptest::collection::vec(any::<u8>(), 0..64)) {
        let key = AeadKey::generate().unwrap();
        let nonce = FreshNonce::generate().unwrap();
        let n = *nonce.as_bytes();
        let ct = key.seal(nonce, &aad, &plaintext).unwrap();
        prop_assert_eq!(ct.len(), plaintext.len() + TAG_LEN);
        let opened = key.open(&n, &aad, &ct).unwrap();
        prop_assert_eq!(opened.as_slice(), plaintext.as_slice());
    }
}
