// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! HPKE with X-Wing through the public API: round trips, tampering and
//! separation between modes, infos, PSKs and keys.

use bello_crypto::hpke::{
    self, ENCAPSULATION_LEN, Encapsulation, ExportLabel, HpkeInfo, HpkeMode, HpkePsk,
    KemPrivateKey, KemPublicKey, PUBLIC_KEY_LEN,
};
use bello_crypto::kdf::{self, EpochKey, RecoverySeed};
use bello_crypto::{Error, SpaceId};

fn wrap_info(seq: u64) -> HpkeInfo {
    let space = SpaceId([0xa0; 16]);
    let epoch_key = EpochKey::from_secret_bytes(&[0x01; 32]);
    let commitment = kdf::epoch_key_id(&epoch_key, &space, 3);
    HpkeInfo::epoch_key_wrap(&space, seq, &[0x11; 32], 3, &commitment, &[0x22; 16])
}

#[test]
fn sizes_match_the_design() {
    let (sk, pk) = hpke::generate_key_pair().unwrap();
    assert_eq!(sk.to_secret_bytes().len(), 32);
    assert_eq!(pk.as_bytes().len(), 1216);
    let (enc, ct) = hpke::seal(&pk, &wrap_info(1), HpkeMode::Base, b"", &[7u8; 32]).unwrap();
    assert_eq!(enc.as_bytes().len(), 1120);
    // A wrap's ciphertext: the 32-byte epoch key plus a 16-byte tag.
    assert_eq!(ct.len(), 48);
}

#[test]
fn base_mode_round_trip() {
    let (sk, pk) = hpke::generate_key_pair().unwrap();
    let info = wrap_info(5);
    let (enc, ct) = hpke::seal(&pk, &info, HpkeMode::Base, b"", b"epoch key bytes").unwrap();
    let pt = hpke::open(&sk, &enc, &info, HpkeMode::Base, b"", &ct).unwrap();
    assert_eq!(pt.as_slice(), b"epoch key bytes");
}

#[test]
fn base_mode_rejects_wrong_info_aad_key_and_tampering() {
    let (sk, pk) = hpke::generate_key_pair().unwrap();
    let info = wrap_info(5);
    let (enc, ct) = hpke::seal(&pk, &info, HpkeMode::Base, b"aad", b"secret").unwrap();

    // Another log position.
    assert_eq!(
        hpke::open(&sk, &enc, &wrap_info(6), HpkeMode::Base, b"aad", &ct),
        Err(Error::Decryption)
    );
    // Other associated data.
    assert_eq!(
        hpke::open(&sk, &enc, &info, HpkeMode::Base, b"other", &ct),
        Err(Error::Decryption)
    );
    // Another recipient.
    let (other_sk, _) = hpke::generate_key_pair().unwrap();
    assert_eq!(
        hpke::open(&other_sk, &enc, &info, HpkeMode::Base, b"aad", &ct),
        Err(Error::Decryption)
    );

    // Any flipped ciphertext bit.
    for i in 0..ct.len() {
        let mut bad = ct.clone();
        bad[i] ^= 0x01;
        assert!(
            hpke::open(&sk, &enc, &info, HpkeMode::Base, b"aad", &bad).is_err(),
            "byte {i}"
        );
    }
    // Flipped bits in both halves of the encapsulation (ML-KEM and X25519).
    for i in [0, 500, 1087, 1088, 1119] {
        let mut bad = *enc.as_bytes();
        bad[i] ^= 0x01;
        let bad = Encapsulation::from_bytes(&bad).unwrap();
        assert!(
            hpke::open(&sk, &bad, &info, HpkeMode::Base, b"aad", &ct).is_err(),
            "enc byte {i}"
        );
    }
    // Truncated ciphertext.
    assert!(
        hpke::open(
            &sk,
            &enc,
            &info,
            HpkeMode::Base,
            b"aad",
            &ct[..ct.len() - 1]
        )
        .is_err()
    );
}

#[test]
fn psk_mode_round_trip_and_exporter_agreement() {
    let (sk, pk) = hpke::generate_key_pair().unwrap();
    let psk = HpkePsk::generate().unwrap();
    let info = HpkeInfo::pairing(&[0x33; 16]);

    let (enc, mut sender) = hpke::setup_sender(&pk, &info, HpkeMode::Psk(&psk)).unwrap();
    let mut receiver = hpke::setup_receiver(&sk, &enc, &info, HpkeMode::Psk(&psk)).unwrap();

    // Several messages in sequence.
    for i in 0u8..4 {
        let ct = sender.seal(&[i], &[i; 10]).unwrap();
        assert_eq!(receiver.open(&[i], &ct).unwrap().as_slice(), &[i; 10]);
    }

    for label in [
        ExportLabel::PairingScannerToDisplayer,
        ExportLabel::PairingReply,
    ] {
        assert_eq!(
            sender.export(label).unwrap(),
            receiver.export(label).unwrap()
        );
    }
    assert_ne!(
        sender
            .export(ExportLabel::PairingScannerToDisplayer)
            .unwrap(),
        sender.export(ExportLabel::PairingReply).unwrap()
    );
}

#[test]
fn messages_must_be_opened_in_order() {
    let (sk, pk) = hpke::generate_key_pair().unwrap();
    let info = HpkeInfo::pairing(&[0x33; 16]);
    let (enc, mut sender) = hpke::setup_sender(&pk, &info, HpkeMode::Base).unwrap();
    let first = sender.seal(b"", b"first").unwrap();
    let second = sender.seal(b"", b"second").unwrap();
    let mut receiver = hpke::setup_receiver(&sk, &enc, &info, HpkeMode::Base).unwrap();
    assert_eq!(receiver.open(b"", &second), Err(Error::Decryption));
    // A failed open doesn't advance the sequence.
    assert_eq!(receiver.open(b"", &first).unwrap().as_slice(), b"first");
    assert_eq!(receiver.open(b"", &second).unwrap().as_slice(), b"second");
}

#[test]
fn psk_mode_rejects_wrong_psk_and_mode_mismatch() {
    let (sk, pk) = hpke::generate_key_pair().unwrap();
    let psk = HpkePsk::generate().unwrap();
    let wrong = HpkePsk::generate().unwrap();
    let info = HpkeInfo::pairing(&[0x33; 16]);
    let (enc, ct) = hpke::seal(&pk, &info, HpkeMode::Psk(&psk), b"", b"hello").unwrap();

    assert!(hpke::open(&sk, &enc, &info, HpkeMode::Psk(&wrong), b"", &ct).is_err());
    assert!(hpke::open(&sk, &enc, &info, HpkeMode::Base, b"", &ct).is_err());
    assert!(
        hpke::open(
            &sk,
            &enc,
            &HpkeInfo::pairing(&[0x34; 16]),
            HpkeMode::Psk(&psk),
            b"",
            &ct
        )
        .is_err()
    );

    let (enc, ct) = hpke::seal(&pk, &info, HpkeMode::Base, b"", b"hello").unwrap();
    assert!(hpke::open(&sk, &enc, &info, HpkeMode::Psk(&psk), b"", &ct).is_err());

    // Exported keys differ between PSKs, so a device without the PSK derives
    // different channel keys.
    let (enc, sender) = hpke::setup_sender(&pk, &info, HpkeMode::Psk(&psk)).unwrap();
    let receiver = hpke::setup_receiver(&sk, &enc, &info, HpkeMode::Psk(&wrong)).unwrap();
    assert_ne!(
        sender.export(ExportLabel::PairingReply).unwrap(),
        receiver.export(ExportLabel::PairingReply).unwrap()
    );
}

#[test]
fn each_seal_uses_a_fresh_encapsulation() {
    let (_, pk) = hpke::generate_key_pair().unwrap();
    let info = wrap_info(1);
    let (enc1, ct1) = hpke::seal(&pk, &info, HpkeMode::Base, b"", b"same").unwrap();
    let (enc2, ct2) = hpke::seal(&pk, &info, HpkeMode::Base, b"", b"same").unwrap();
    assert_ne!(enc1, enc2);
    assert_ne!(ct1, ct2);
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
/// (coefficients of 0xfff are above q) is refused, as draft -11 requires.
#[test]
fn encapsulation_key_check_is_enforced() {
    let bad = KemPublicKey::from_bytes(&[0xff; PUBLIC_KEY_LEN]).unwrap();
    assert_eq!(
        hpke::seal(&bad, &wrap_info(1), HpkeMode::Base, b"", b"x").unwrap_err(),
        Error::Hpke
    );
}

#[test]
fn private_key_storage_round_trip() {
    let (sk, pk) = hpke::generate_key_pair().unwrap();
    let restored = KemPrivateKey::from_secret_bytes(&sk.to_secret_bytes());
    assert_eq!(restored.public_key().unwrap(), pk);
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
    let (enc, ct) = hpke::seal(&a1, &info, HpkeMode::Base, b"", b"epoch key").unwrap();
    assert_eq!(
        hpke::open(&sk, &enc, &info, HpkeMode::Base, b"", &ct)
            .unwrap()
            .as_slice(),
        b"epoch key"
    );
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
