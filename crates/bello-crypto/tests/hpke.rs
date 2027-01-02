// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! HPKE with X-Wing through the public API: epoch-key wraps (base mode) and
//! pairing (PSK mode), round trips, tampering and separation.

use bello_crypto::hpke::{
    self, ENCAPSULATION_LEN, Encapsulation, HpkePsk, KemPrivateKey, KemPublicKey, PUBLIC_KEY_LEN,
    PairingInfo, WRAPPED_KEY_LEN, WrapInfo,
};
use bello_crypto::kdf::{self, EpochKey, RecoverySeed};
use bello_crypto::{Error, SpaceId};

fn wrap_info(seq: u64) -> WrapInfo {
    let space = SpaceId([0xa0; 16]);
    let epoch_key = EpochKey::from_secret_bytes(&[0x01; 32]);
    let commitment = kdf::epoch_key_id(&epoch_key, &space, 3);
    WrapInfo::new(&space, seq, &[0x11; 32], 3, &commitment, &[0x22; 16])
}

fn pairing_info() -> PairingInfo {
    PairingInfo::new(&[0x33; 16])
}

#[test]
fn sizes_match_the_design() {
    let (sk, pk) = hpke::generate_key_pair().unwrap();
    assert_eq!(sk.to_secret_bytes().len(), 32);
    assert_eq!(pk.as_bytes().len(), 1216);
    let (enc, wrapped) =
        hpke::wrap_epoch_key(&pk, &wrap_info(1), &EpochKey::generate().unwrap()).unwrap();
    assert_eq!(enc.as_bytes().len(), 1120);
    assert_eq!(wrapped.len(), 48);
    assert_eq!(wrap_info(1).as_bytes().len(), 126);
    assert_eq!(pairing_info().as_bytes().len(), 38);
}

#[test]
fn wrap_round_trip() {
    let (sk, pk) = hpke::generate_key_pair().unwrap();
    let epoch_key = EpochKey::generate().unwrap();
    let info = wrap_info(5);
    let (enc, wrapped) = hpke::wrap_epoch_key(&pk, &info, &epoch_key).unwrap();
    let unwrapped = hpke::unwrap_epoch_key(&sk, &enc, &info, &wrapped).unwrap();
    assert_eq!(unwrapped.expose_secret(), epoch_key.expose_secret());
}

#[test]
fn unwrap_rejects_wrong_info_key_and_tampering() {
    let (sk, pk) = hpke::generate_key_pair().unwrap();
    let info = wrap_info(5);
    let (enc, wrapped) = hpke::wrap_epoch_key(&pk, &info, &EpochKey::generate().unwrap()).unwrap();

    // Another log position.
    assert_eq!(
        hpke::unwrap_epoch_key(&sk, &enc, &wrap_info(6), &wrapped).unwrap_err(),
        Error::Decryption
    );
    // Another recipient.
    let (other_sk, _) = hpke::generate_key_pair().unwrap();
    assert_eq!(
        hpke::unwrap_epoch_key(&other_sk, &enc, &info, &wrapped).unwrap_err(),
        Error::Decryption
    );
    // Any flipped ciphertext bit.
    for i in 0..WRAPPED_KEY_LEN {
        let mut bad = wrapped;
        bad[i] ^= 0x01;
        assert!(
            hpke::unwrap_epoch_key(&sk, &enc, &info, &bad).is_err(),
            "byte {i}"
        );
    }
    // Flipped bits in both halves of the encapsulation (ML-KEM and X25519).
    for i in [0, 500, 1087, 1088, 1119] {
        let mut bad = *enc.as_bytes();
        bad[i] ^= 0x01;
        let bad = Encapsulation::from_bytes(&bad).unwrap();
        assert!(
            hpke::unwrap_epoch_key(&sk, &bad, &info, &wrapped).is_err(),
            "enc byte {i}"
        );
    }
}

#[test]
fn pairing_round_trip_and_channel_key_agreement() {
    let (sk, pk) = hpke::generate_key_pair().unwrap();
    let psk = HpkePsk::generate().unwrap();
    let info = pairing_info();

    let (enc, ct, sender_keys) =
        hpke::pairing_seal(&pk, &info, &psk, b"hello from the scanner").unwrap();
    let (first, receiver_keys) = hpke::pairing_open(&sk, &enc, &info, &psk, &ct).unwrap();
    assert_eq!(first.as_slice(), b"hello from the scanner");
    assert_eq!(sender_keys, receiver_keys);
    assert_ne!(sender_keys.scanner_to_displayer, sender_keys.reply);
}

#[test]
fn pairing_rejects_wrong_psk_info_and_tampering() {
    let (sk, pk) = hpke::generate_key_pair().unwrap();
    let psk = HpkePsk::generate().unwrap();
    let wrong = HpkePsk::generate().unwrap();
    let info = pairing_info();
    let (enc, ct, _) = hpke::pairing_seal(&pk, &info, &psk, b"hello").unwrap();

    assert_eq!(
        hpke::pairing_open(&sk, &enc, &info, &wrong, &ct).unwrap_err(),
        Error::Decryption
    );
    assert_eq!(
        hpke::pairing_open(&sk, &enc, &PairingInfo::new(&[0x34; 16]), &psk, &ct).unwrap_err(),
        Error::Decryption
    );
    let (other_sk, _) = hpke::generate_key_pair().unwrap();
    assert_eq!(
        hpke::pairing_open(&other_sk, &enc, &info, &psk, &ct).unwrap_err(),
        Error::Decryption
    );
    for i in 0..ct.len() {
        let mut bad = ct.clone();
        bad[i] ^= 0x01;
        assert!(
            hpke::pairing_open(&sk, &enc, &info, &psk, &bad).is_err(),
            "byte {i}"
        );
    }
}

/// A wrap and a pairing message are in different modes with different
/// `info` labels, and the typed API gives no way to open one as the other.
/// The closest a caller can get, opening a wrap's ciphertext through the
/// pairing API, fails.
#[test]
fn wraps_and_pairing_do_not_mix() {
    let (sk, pk) = hpke::generate_key_pair().unwrap();
    let (enc, wrapped) =
        hpke::wrap_epoch_key(&pk, &wrap_info(1), &EpochKey::generate().unwrap()).unwrap();
    let psk = HpkePsk::generate().unwrap();
    assert!(hpke::pairing_open(&sk, &enc, &pairing_info(), &psk, &wrapped).is_err());
}

/// Wraps are derandomized from the epoch key (`bello/wrap-seed/v1`): the
/// same key, position and recipient give the same wrap, and every wrap of a
/// key in a space gets its own encapsulation because the position or the
/// recipient differs.
#[test]
fn wraps_are_deterministic_and_each_gets_its_own_encapsulation() {
    let (_, pk) = hpke::generate_key_pair().unwrap();
    let key = EpochKey::generate().unwrap();
    let (enc1, w1) = hpke::wrap_epoch_key(&pk, &wrap_info(1), &key).unwrap();
    let (enc2, w2) = hpke::wrap_epoch_key(&pk, &wrap_info(1), &key).unwrap();
    assert_eq!(enc1, enc2);
    assert_eq!(w1, w2);
    let (enc3, w3) = hpke::wrap_epoch_key(&pk, &wrap_info(2), &key).unwrap();
    assert_ne!(enc1, enc3);
    assert_ne!(w1, w3);
    let other = EpochKey::generate().unwrap();
    let (enc4, _) = hpke::wrap_epoch_key(&pk, &wrap_info(1), &other).unwrap();
    assert_ne!(enc1, enc4);
}

#[test]
fn malformed_inputs_are_rejected() {
    assert_eq!(
        KemPublicKey::from_bytes(&[0u8; PUBLIC_KEY_LEN - 1]).unwrap_err(),
        Error::InvalidKey
    );
    assert_eq!(
        KemPublicKey::from_bytes(&[0u8; PUBLIC_KEY_LEN + 1]).unwrap_err(),
        Error::InvalidKey
    );
    assert_eq!(
        Encapsulation::from_bytes(&[0u8; ENCAPSULATION_LEN - 1]).unwrap_err(),
        Error::InvalidInput
    );
}

/// An encapsulation key whose ML-KEM part fails the FIPS 203 modulus check
/// is refused when it is parsed, so it can never be registered and make
/// later wraps fail.
#[test]
fn encapsulation_key_check_runs_at_parse() {
    // Every coefficient 0xfff, above q = 3329.
    assert_eq!(
        KemPublicKey::from_bytes(&[0xff; PUBLIC_KEY_LEN]).unwrap_err(),
        Error::InvalidKey
    );
    // A valid key with one ML-KEM coefficient pushed out of range: the first
    // 12-bit coefficient is bytes 0 and the low half of byte 1.
    let (_, pk) = hpke::generate_key_pair().unwrap();
    let mut bad = *pk.as_bytes();
    bad[0] = 0xff;
    bad[1] |= 0x0f;
    assert_eq!(
        KemPublicKey::from_bytes(&bad).unwrap_err(),
        Error::InvalidKey
    );
    // The X25519 part accepts any 32 bytes.
    let mut x25519_changed = *pk.as_bytes();
    x25519_changed[1184..].fill(0xff);
    assert!(KemPublicKey::from_bytes(&x25519_changed).is_ok());
}

#[test]
fn private_key_storage_round_trip() {
    let (sk, pk) = hpke::generate_key_pair().unwrap();
    let restored = KemPrivateKey::from_secret_bytes(&sk.to_secret_bytes());
    assert_eq!(restored.public_key().unwrap(), pk);
    assert_eq!(KemPublicKey::from_bytes(pk.as_bytes()).unwrap(), pk);
}

#[test]
fn recovery_kem_key_is_per_space_and_deterministic() {
    let seed = RecoverySeed::generate().unwrap();
    let space_a = SpaceId([1; 16]);
    let space_b = SpaceId([2; 16]);
    let a1 = kdf::recovery_kem_key(&seed, &space_a).public_key().unwrap();
    let a2 = kdf::recovery_kem_key(&seed, &space_a).public_key().unwrap();
    let b = kdf::recovery_kem_key(&seed, &space_b).public_key().unwrap();
    assert_eq!(a1, a2);
    assert_ne!(a1, b);

    let sk = kdf::recovery_kem_key(&seed, &space_a);
    let info = wrap_info(9);
    let epoch_key = EpochKey::generate().unwrap();
    let (enc, wrapped) = hpke::wrap_epoch_key(&a1, &info, &epoch_key).unwrap();
    let unwrapped = hpke::unwrap_epoch_key(&sk, &enc, &info, &wrapped).unwrap();
    assert_eq!(unwrapped.expose_secret(), epoch_key.expose_secret());
}

#[test]
fn secrets_are_redacted_in_debug() {
    let sk = KemPrivateKey::from_secret_bytes(&[0xab; 32]);
    let psk = HpkePsk::from_secret_bytes(&[0xab; 32]);
    for s in [format!("{sk:?}"), format!("{psk:?}")] {
        assert!(s.contains("redacted"), "{s}");
        assert!(!s.contains("ab"), "{s}");
    }
}
