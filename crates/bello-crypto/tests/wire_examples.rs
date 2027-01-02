// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The worked examples in section 16 of docs/design/encryption-wire-format.md,
//! computed there with an independent script: a second source beside
//! `tests/vectors/bello-labels.json`. Section 16.4 (header encoding) and the
//! `enc(TypedKey)` half of 16.2 are checked in `bello-envelope`, which has the
//! CBOR encoder.

use bello_crypto::hash;
use bello_crypto::kdf::{self, EpochKey, InvitationSecret};
use bello_crypto::padding::padded_len;
use bello_crypto::sign::VerifyingKey;
use bello_crypto::{DocumentId, SpaceId};

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

#[test]
fn section_16_1_padding_lengths() {
    for (n, padded) in [
        (0, 256),
        (255, 256),
        (256, 272),
        (300, 304),
        (1000, 1024),
        (4095, 4096),
        (65_536, 67_584),
        (1_000_000, 1_015_808),
    ] {
        assert_eq!(padded_len(n), Some(padded), "{n}");
    }
}

#[test]
fn section_16_2_key_id() {
    let bytes = hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let key = VerifyingKey::from_bytes(&bytes).unwrap();
    let expected = hex::decode("82905c226dba1e5a368688bbbee13f32").unwrap();
    assert_eq!(hash::key_id_ed25519(&key).0.to_vec(), expected);
    assert_eq!(hash::key_id_ed25519_bytes(&bytes).0.to_vec(), expected);
}

#[test]
fn section_16_3_epoch_derivations() {
    let epoch_key = EpochKey::from_secret_bytes(&[0x42; 32]);
    let space = SpaceId(
        hex::decode("000102030405060708090a0b0c0d0e0f")
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        kdf::epoch_key_id(&epoch_key, &space, 0).0,
        hex32("d5fc84dfb71b76d92ec85c16174b458e78ec5ca4c360fe7c9dbfd3dd3f840e36")
    );

    // The log body and content keys can't be exported, so check them by
    // opening a ciphertext made under the expected key bytes.
    let mut doc = [0u8; 16];
    doc[0] = 0xd0;
    let expected = [
        (
            kdf::log_body_key(&epoch_key, &space, 0),
            "bee5a4fe75257c5e84b9839beb64db70ea0aa01bc6bb49c21024d6d8872b08cc",
        ),
        (
            kdf::content_key(
                &epoch_key,
                &space,
                &DocumentId(doc),
                bello_crypto::EnvelopeKind::Publish,
                0,
            ),
            "3dd46277892d40b2be3ce3aa5d5d5d5be2348171cf97292043e0b37250491192",
        ),
    ];
    for (key, hex_key) in expected {
        // A ciphertext sealed under the expected key with a fixed nonce,
        // produced with the expected key bytes by the same library.
        let reference = reference_seal(&hex32(hex_key));
        assert_eq!(
            key.open(&[0u8; 24], b"", &reference).unwrap().as_slice(),
            b"wire example"
        );
    }
}

/// Seals "wire example" under raw key bytes with XChaCha20-Poly1305 and an
/// all-zero nonce, using the AEAD crate directly.
fn reference_seal(key: &[u8; 32]) -> Vec<u8> {
    use chacha20poly1305::XChaCha20Poly1305;
    use chacha20poly1305::aead::{Aead, KeyInit};
    XChaCha20Poly1305::new(key.into())
        .encrypt((&[0u8; 24]).into(), &b"wire example"[..])
        .unwrap()
}

#[test]
fn section_16_5_invitation_derivations() {
    let k: [u8; 32] = core::array::from_fn(|i| i as u8);
    let secret = InvitationSecret::from_secret_bytes(&k);
    assert_eq!(
        kdf::invitation_mailbox_id(&secret).0.to_vec(),
        hex::decode("b418b2cd520fad742595919a79981591").unwrap()
    );
    for (key, hex_key) in [
        (
            kdf::invitation_admin_to_invitee_key(&secret),
            "4332bf8e6b9364548ce8dae15f27f7e29df81ecb3f27a72278d145fc86e15eb0",
        ),
        (
            kdf::invitation_invitee_to_admin_key(&secret),
            "f9ce03ae90282666edcf09f99c63cc68e090a3ab62f7ea652470e491fa67d2d0",
        ),
    ] {
        let reference = reference_seal(&hex32(hex_key));
        assert_eq!(
            key.open(&[0u8; 24], b"", &reference).unwrap().as_slice(),
            b"wire example"
        );
    }

    let code = kdf::safety_code(&[0x11; 32]);
    assert_eq!(code.value(), 747_998);
    assert_eq!(code.to_string(), "747998");
}
