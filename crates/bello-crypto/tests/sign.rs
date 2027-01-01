// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ed25519 with signature contexts through the public API.

use bello_crypto::kdf::{self, RecoverySeed};
use bello_crypto::sign::{Signature, SignedPayload, SigningKey, VerifyingKey};
use bello_crypto::{Error, SpaceId};

/// One payload per context. Envelope and Invitation have identical payload
/// bytes, and Log's payload is a prefix of both, so only the context tells
/// them apart.
fn payloads() -> Vec<SignedPayload> {
    let h = [0x5a; 32];
    vec![
        SignedPayload::Envelope {
            header_hash: h,
            ciphertext_hash: [0x6b; 32],
        },
        SignedPayload::Log { header_hash: h },
        SignedPayload::Connection {
            origin_hash: h,
            space_id: SpaceId([1; 16]),
            challenge: [2; 32],
            tls_exporter: [3; 32],
        },
        SignedPayload::Pairing {
            transcript_hash: h,
            space_id: SpaceId([1; 16]),
        },
        SignedPayload::Invitation {
            m1_hash: h,
            device_record_hash: [0x6b; 32],
        },
    ]
}

#[test]
fn round_trip_in_every_context() {
    let key = SigningKey::generate().unwrap();
    let public = key.verifying_key();
    for payload in payloads() {
        let sig = key.sign(&payload);
        public.verify(&payload, &sig).unwrap();
    }
}

#[test]
fn a_signature_under_one_context_fails_under_every_other() {
    let key = SigningKey::generate().unwrap();
    let public = key.verifying_key();
    let all = payloads();
    for (i, signed) in all.iter().enumerate() {
        let sig = key.sign(signed);
        for (j, other) in all.iter().enumerate() {
            if i != j {
                assert_eq!(
                    public.verify(other, &sig),
                    Err(Error::InvalidSignature),
                    "{} accepted as {}",
                    signed.context(),
                    other.context()
                );
            }
        }
    }
}

#[test]
fn messages_are_context_nul_payload() {
    let m = SignedPayload::Pairing {
        transcript_hash: [0xee; 32],
        space_id: SpaceId([0x0f; 16]),
    }
    .message();
    assert_eq!(&m[..16], b"bello/pairing/v1");
    assert_eq!(m[16], 0x00);
    assert_eq!(&m[17..49], &[0xee; 32]);
    assert_eq!(&m[49..], &[0x0f; 16]);
    let lengths: Vec<usize> = payloads()
        .iter()
        .map(|p| p.message().len() - p.context().len() - 1)
        .collect();
    assert_eq!(lengths, vec![64, 32, 112, 48, 64]);
}

#[test]
fn wrong_key_payload_or_signature_fails() {
    let key = SigningKey::generate().unwrap();
    let payload = SignedPayload::Log {
        header_hash: [9; 32],
    };
    let sig = key.sign(&payload);

    let other = SigningKey::generate().unwrap().verifying_key();
    assert_eq!(other.verify(&payload, &sig), Err(Error::InvalidSignature));
    assert_eq!(
        key.verifying_key().verify(
            &SignedPayload::Log {
                header_hash: [8; 32]
            },
            &sig
        ),
        Err(Error::InvalidSignature)
    );
    for i in 0..64 {
        let mut bad = sig.to_bytes();
        bad[i] ^= 0x01;
        assert_eq!(
            key.verifying_key()
                .verify(&payload, &Signature::from_bytes(&bad)),
            Err(Error::InvalidSignature),
            "byte {i}"
        );
    }
}

/// The order of the Ed25519 group, little-endian.
const L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// `S + L` is the same scalar mod L but a non-canonical encoding; strict
/// verification must reject it, so signatures are not malleable.
#[test]
fn non_canonical_s_is_rejected() {
    let key = SigningKey::generate().unwrap();
    let payload = SignedPayload::Log {
        header_hash: [4; 32],
    };
    let sig = key.sign(&payload).to_bytes();
    let mut malleated = sig;
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(sig[32 + i]) + u16::from(L[i]) + carry;
        malleated[32 + i] = sum as u8;
        carry = sum >> 8;
    }
    // S < L < 2^253, so S + L fits in 32 bytes.
    assert_eq!(carry, 0);
    assert_eq!(
        key.verifying_key()
            .verify(&payload, &Signature::from_bytes(&malleated)),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn small_order_public_keys_are_rejected() {
    // The identity point, and the point of order 2 (y = -1).
    let identity = {
        let mut k = [0u8; 32];
        k[0] = 1;
        k
    };
    let order_two = {
        let mut k = [0xffu8; 32];
        k[0] = 0xec;
        k[31] = 0x7f;
        k
    };
    // Points of order 4 (y = 0 with either sign of x) and order 8.
    let order_four = [0u8; 32];
    let order_eight = [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ];
    for key in [identity, order_two, order_four, order_eight] {
        assert_eq!(
            VerifyingKey::from_bytes(&key),
            Err(Error::InvalidKey),
            "{key:02x?}"
        );
    }
}

#[test]
fn storage_round_trip_and_recovery_derivation() {
    let key = SigningKey::generate().unwrap();
    let restored = SigningKey::from_secret_bytes(&key.to_secret_bytes());
    assert_eq!(restored.verifying_key(), key.verifying_key());
    let public = VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap();
    assert_eq!(public, key.verifying_key());

    let seed = RecoverySeed::generate().unwrap();
    let a = kdf::recovery_signing_key(&seed, &SpaceId([1; 16]));
    let b = kdf::recovery_signing_key(&seed, &SpaceId([2; 16]));
    assert_eq!(
        a.verifying_key(),
        kdf::recovery_signing_key(&seed, &SpaceId([1; 16])).verifying_key()
    );
    assert_ne!(a.verifying_key(), b.verifying_key());
}

#[test]
fn debug_never_prints_the_seed() {
    let seed = [0xcd; 32];
    let key = SigningKey::from_secret_bytes(&seed);
    let s = format!("{key:?}");
    assert!(!s.contains("cdcdcdcd"), "{s}");
}

#[test]
fn pairing_signature_is_bound_to_its_space() {
    let key = SigningKey::generate().unwrap();
    let transcript_hash = [0x77; 32];
    let for_a = SignedPayload::Pairing {
        transcript_hash,
        space_id: SpaceId([0xa; 16]),
    };
    let for_b = SignedPayload::Pairing {
        transcript_hash,
        space_id: SpaceId([0xb; 16]),
    };
    let sig = key.sign(&for_a);
    key.verifying_key().verify(&for_a, &sig).unwrap();
    assert_eq!(
        key.verifying_key().verify(&for_b, &sig),
        Err(Error::InvalidSignature)
    );
}
