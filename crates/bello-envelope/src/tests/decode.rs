// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Strict decoding (check 1) and the header encoding example of wire format
//! section 16.4.

use bello_cbor::Value;
use bello_crypto::kdf::EpochKeyId;
use bello_crypto::{EntryHash, KeyId};

use super::*;
use crate::error::DecodeError;
use crate::{MAX_ENVELOPE_LEN, MAX_PUBLISH_COUNTER};

fn header_map(envelope: &Envelope) -> Vec<(u64, Value)> {
    match bello_cbor::decode(envelope.header_bytes()).unwrap() {
        Value::Map(m) => m,
        _ => unreachable!(),
    }
}

/// Re-encodes the sample with its header map changed by `change`.
fn with_header_map(change: impl FnOnce(&mut Vec<(u64, Value)>)) -> Vec<u8> {
    let envelope = sample();
    let mut map = header_map(&envelope);
    change(&mut map);
    assemble(
        bello_cbor::encode(&Value::Map(map)).unwrap(),
        envelope.ciphertext().to_vec(),
    )
}

fn set(map: &mut [(u64, Value)], key: u64, value: Value) {
    map.iter_mut().find(|(k, _)| *k == key).unwrap().1 = value;
}

/// The error from [`Envelope::decode`], checking that
/// [`Envelope::decode_vec`] gives the same one.
fn decode_err(bytes: &[u8]) -> DecodeError {
    let e = Envelope::decode(bytes).expect_err("must not decode");
    assert_eq!(Envelope::decode_vec(bytes.to_vec()), Err(e));
    e
}

/// Wire format section 16.4: a publish header with suite 1, kind 3, the
/// section 16.3 space and document ids, epoch 0, a zero `epoch_key_id`, the
/// section 16.2 sender key id, device seq 1, log seq 5, a zero head hash, a
/// zero nonce and publish counter 1 encodes to 164 bytes.
#[test]
fn section_16_4_header_encoding() {
    let mut sender = [0u8; 16];
    sender.copy_from_slice(&hex::decode("82905c226dba1e5a368688bbbee13f32").unwrap());
    let header = EnvelopeHeader {
        kind: Kind::Publish { counter: 1 },
        space_id: SPACE,
        document_id: DOCUMENT,
        epoch: 0,
        epoch_key_id: EpochKeyId([0; 32]),
        sender: KeyId(sender),
        device_seq: 1,
        log_position: LogPosition {
            seq: 5,
            entry_hash: EntryHash([0; 32]),
        },
        nonce: [0; 24],
    };
    let expected = [
        "ac",
        "0101",
        "0203",
        "0350000102030405060708090a0b0c0d0e0f",
        "0450d0000000000000000000000000000000",
        "0500",
        &format!("065820{}", "00".repeat(32)),
        "075082905c226dba1e5a368688bbbee13f32",
        "0801",
        "0905",
        &format!("0a5820{}", "00".repeat(32)),
        &format!("0b5818{}", "00".repeat(24)),
        "0c01",
    ]
    .concat();
    let bytes = header.encode().unwrap();
    assert_eq!(bytes.len(), 164);
    assert_eq!(hex::encode(&bytes), expected);
    assert_eq!(EnvelopeHeader::decode(&bytes).unwrap(), header);
}

/// Wire format section 16.2: `enc(TypedKey)` for the RFC 8032 TEST 1 key.
#[test]
fn section_16_2_typed_key_encoding() {
    let key = signer().verifying_key().to_bytes();
    let typed = bello_cbor::encode(&Value::Array(vec![
        Value::Uint(1),
        Value::Bytes(key.to_vec()),
    ]))
    .unwrap();
    assert_eq!(
        hex::encode(typed),
        "82015820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
}

#[test]
fn decode_round_trips_exact_bytes() {
    let envelope = sample();
    let bytes = envelope.to_bytes();
    let decoded = Envelope::decode(&bytes).unwrap();
    assert_eq!(decoded, envelope);
    assert_eq!(decoded.to_bytes(), bytes);
}

#[test]
fn decode_vec_keeps_the_callers_bytes() {
    let bytes = sample().to_bytes();
    let pointer = bytes.as_ptr();
    let decoded = Envelope::decode_vec(bytes.clone()).unwrap();
    assert_eq!(decoded, Envelope::decode(&bytes).unwrap());
    let owned = bytes;
    let decoded = Envelope::decode_vec(owned).unwrap();
    assert!(core::ptr::eq(decoded.as_bytes().as_ptr(), pointer));
}

#[test]
fn size_limit() {
    assert_eq!(
        decode_err(&vec![0u8; MAX_ENVELOPE_LEN + 1]),
        DecodeError::TooLarge
    );
    // At the limit, size is fine and decoding proceeds to the structure.
    let mut at_limit = vec![0x83, 0x5a];
    let len = MAX_ENVELOPE_LEN - 6 - 2;
    at_limit.extend_from_slice(&(len as u32).to_be_bytes());
    at_limit.resize(MAX_ENVELOPE_LEN - 2, 0);
    at_limit.extend([0x40, 0x40]);
    assert_eq!(at_limit.len(), MAX_ENVELOPE_LEN);
    assert_eq!(decode_err(&at_limit), DecodeError::NotAnEnvelope);
}

#[test]
fn outer_structure() {
    let envelope = sample();
    let h = Value::Bytes(envelope.header_bytes().to_vec());
    let c = Value::Bytes(envelope.ciphertext().to_vec());
    let s = Value::Bytes(envelope.signature().to_bytes().to_vec());
    let cases: Vec<(&str, Value)> = vec![
        ("two elements", Value::Array(vec![h.clone(), c.clone()])),
        (
            "four elements",
            Value::Array(vec![h.clone(), c.clone(), s.clone(), s.clone()]),
        ),
        ("a map", Value::Map(vec![(0, h.clone())])),
        (
            "header as text",
            Value::Array(vec![Value::Text("x".into()), c.clone(), s.clone()]),
        ),
        (
            "ciphertext as array",
            Value::Array(vec![h.clone(), Value::Array(vec![]), s.clone()]),
        ),
        (
            "signature of 63 bytes",
            Value::Array(vec![h.clone(), c.clone(), Value::Bytes(vec![0; 63])]),
        ),
        (
            "signature of 65 bytes",
            Value::Array(vec![h.clone(), c.clone(), Value::Bytes(vec![0; 65])]),
        ),
        (
            "signature as null",
            Value::Array(vec![h.clone(), c.clone(), Value::Null]),
        ),
        (
            "header bytes hold an array",
            Value::Array(vec![
                Value::Bytes(bello_cbor::encode(&Value::Array(vec![])).unwrap()),
                c.clone(),
                s.clone(),
            ]),
        ),
    ];
    for (name, value) in cases {
        let bytes = bello_cbor::encode(&value).unwrap();
        let e = decode_err(&bytes);
        assert!(
            matches!(e, DecodeError::NotAnEnvelope | DecodeError::HeaderNotAMap),
            "{name}: {e:?}"
        );
        assert_eq!(e.code(), "bad-envelope", "{name}");
    }
}

#[test]
fn non_canonical_envelopes_are_refused() {
    let good = sample().to_bytes();
    // Trailing byte.
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(
        decode_err(&trailing),
        DecodeError::Cbor(bello_cbor::Error::TrailingBytes)
    );
    // Indefinite outer array.
    let mut indefinite = good.clone();
    indefinite[0] = 0x9f;
    indefinite.push(0xff);
    assert_eq!(
        decode_err(&indefinite),
        DecodeError::Cbor(bello_cbor::Error::Indefinite)
    );
    // Truncated.
    assert_eq!(
        decode_err(&good[..good.len() - 1]),
        DecodeError::Cbor(bello_cbor::Error::Truncated)
    );
    // Header length in a non-shortest form: 0x58 nn becomes 0x59 00 nn.
    let envelope = sample();
    let hb = envelope.header_bytes();
    let mut long_form = vec![0x83, 0x59];
    long_form.extend_from_slice(&(hb.len() as u16).to_be_bytes());
    long_form.extend_from_slice(hb);
    long_form.extend_from_slice(&good[2 + hb.len()..]);
    assert_eq!(
        decode_err(&long_form),
        DecodeError::Cbor(bello_cbor::Error::NonShortest)
    );
}

#[test]
fn non_canonical_headers_are_refused() {
    let envelope = sample();
    let hb = envelope.header_bytes();
    assert_eq!(&hb[..3], &[0xac, 0x01, 0x01]);

    // Suite as 0x18 0x01.
    let mut long_suite = vec![0xac, 0x01, 0x18, 0x01];
    long_suite.extend_from_slice(&hb[3..]);
    let bytes = assemble(long_suite, envelope.ciphertext().to_vec());
    assert_eq!(
        decode_err(&bytes),
        DecodeError::Cbor(bello_cbor::Error::NonShortest)
    );

    // Fields 1 and 2 swapped.
    let mut swapped = vec![0xac, 0x02, 0x03, 0x01, 0x01];
    swapped.extend_from_slice(&hb[5..]);
    let bytes = assemble(swapped, envelope.ciphertext().to_vec());
    assert_eq!(
        decode_err(&bytes),
        DecodeError::Cbor(bello_cbor::Error::UnsortedKeys)
    );

    // Trailing byte inside header_bytes.
    let mut trailing = hb.to_vec();
    trailing.push(0xf6);
    let bytes = assemble(trailing, envelope.ciphertext().to_vec());
    assert_eq!(
        decode_err(&bytes),
        DecodeError::Cbor(bello_cbor::Error::TrailingBytes)
    );
}

#[test]
fn suite_is_checked_before_the_rest_of_the_header() {
    for suite in [0, 2, 255, u64::MAX] {
        let bytes = with_header_map(|m| set(m, 1, Value::Uint(suite)));
        assert_eq!(decode_err(&bytes), DecodeError::UnsupportedSuite(suite));
    }
    // A later suite may define other fields: still reported as the suite.
    let bytes = with_header_map(|m| {
        set(m, 1, Value::Uint(2));
        m.push((13, Value::Null));
        m.remove(1);
    });
    assert_eq!(decode_err(&bytes), DecodeError::UnsupportedSuite(2));
    // A missing or mistyped suite is malformed, not unsupported.
    let bytes = with_header_map(|m| {
        m.remove(0);
    });
    assert_eq!(decode_err(&bytes), DecodeError::MissingField(1));
    let bytes = with_header_map(|m| set(m, 1, Value::Bool(true)));
    assert_eq!(decode_err(&bytes), DecodeError::InvalidField(1));
}

#[test]
fn header_shape_and_item_budget() {
    let envelope = sample();
    let ct = envelope.ciphertext().to_vec();
    // Not a map: an empty array, a byte string, an integer.
    for header in [vec![0x80], vec![0x40], vec![0x01]] {
        assert_eq!(
            decode_err(&assemble(header, ct.clone())),
            DecodeError::HeaderNotAMap
        );
    }
    // A forbidden type is a profile error, not a shape error.
    assert_eq!(
        decode_err(&assemble(vec![0x20], ct.clone())),
        DecodeError::Cbor(bello_cbor::Error::NegativeInteger)
    );
    // A map claiming far more entries than a header holds fails at its
    // head, before anything is decoded or allocated.
    let mut many = vec![0xb8, 0x40];
    for k in 0..0x40u8 {
        many.extend([0x18, 0x20 + k, 0x00]);
    }
    assert_eq!(
        decode_err(&assemble(many, ct.clone())),
        DecodeError::Cbor(bello_cbor::Error::TooManyItems)
    );
    // A suite-1 header with a huge array in a field fails on the budget.
    let bytes = with_header_map(|m| set(m, 5, Value::Array(vec![Value::Uint(0); 100])));
    assert_eq!(
        decode_err(&bytes),
        DecodeError::Cbor(bello_cbor::Error::TooManyItems)
    );
    // An empty map is a map, with every field missing.
    assert_eq!(
        decode_err(&assemble(vec![0xa0], ct)),
        DecodeError::MissingField(1)
    );
}

#[test]
fn unknown_and_missing_fields() {
    let bytes = with_header_map(|m| m.push((13, Value::Uint(0))));
    assert_eq!(decode_err(&bytes), DecodeError::UnknownField(13));
    let bytes = with_header_map(|m| m.insert(0, (0, Value::Uint(0))));
    assert_eq!(decode_err(&bytes), DecodeError::UnknownField(0));
    for key in 2..=11 {
        let bytes = with_header_map(|m| m.retain(|(k, _)| *k != key));
        assert_eq!(decode_err(&bytes), DecodeError::MissingField(key), "{key}");
    }
}

#[test]
fn field_types_and_sizes() {
    let wrong: Vec<(u64, Value)> = vec![
        (2, Value::Uint(0)),
        (2, Value::Uint(4)),
        (2, Value::Bytes(vec![3])),
        (3, Value::Bytes(vec![0; 15])),
        (3, Value::Bytes(vec![0; 17])),
        (3, Value::Text("0123456789abcdef".into())),
        (4, Value::Bytes(vec![0; 15])),
        (5, Value::Bytes(vec![0])),
        (5, Value::Null),
        (6, Value::Bytes(vec![0; 31])),
        (6, Value::Bytes(vec![0; 33])),
        (7, Value::Bytes(vec![0; 32])),
        (8, Value::Uint(0)),
        (8, Value::Bool(true)),
        (9, Value::Text("5".into())),
        (10, Value::Bytes(vec![0; 16])),
        (11, Value::Bytes(vec![0; 12])),
        (11, Value::Bytes(vec![0; 32])),
        (12, Value::Uint(0)),
        (12, Value::Uint(MAX_PUBLISH_COUNTER + 1)),
        (12, Value::Uint(u64::MAX)),
        (12, Value::Bytes(vec![1])),
    ];
    for (key, value) in wrong {
        let bytes = with_header_map(|m| set(m, key, value.clone()));
        assert_eq!(
            decode_err(&bytes),
            DecodeError::InvalidField(key),
            "field {key} = {value:?}"
        );
    }
}

#[test]
fn publish_counter_presence_follows_the_kind() {
    // A publish without a counter.
    let bytes = with_header_map(|m| {
        m.pop();
    });
    assert_eq!(decode_err(&bytes), DecodeError::MissingField(12));
    // A change or snapshot with a counter.
    for kind in [1, 2] {
        let bytes = with_header_map(|m| set(m, 2, Value::Uint(kind)));
        assert_eq!(decode_err(&bytes), DecodeError::InvalidField(12), "{kind}");
    }
    // The boundaries of the counter.
    for counter in [1, MAX_PUBLISH_COUNTER] {
        let bytes = with_header_map(|m| set(m, 12, Value::Uint(counter)));
        assert_eq!(
            Envelope::decode(&bytes).unwrap().header().kind,
            Kind::Publish { counter }
        );
    }
}

#[test]
fn extreme_integers_decode() {
    let bytes = with_header_map(|m| {
        set(m, 5, Value::Uint(u64::MAX));
        set(m, 8, Value::Uint(u64::MAX));
        set(m, 9, Value::Uint(u64::MAX));
    });
    let h = *Envelope::decode(&bytes).unwrap().header();
    assert_eq!(
        (h.epoch, h.device_seq, h.log_position.seq),
        (u64::MAX, u64::MAX, u64::MAX)
    );
}

#[test]
fn decode_error_codes() {
    assert_eq!(DecodeError::TooLarge.code(), "too-large");
    assert_eq!(DecodeError::Cbor(bello_cbor::Error::Tag).code(), "bad-cbor");
    assert_eq!(DecodeError::UnsupportedSuite(2).code(), "unsupported-suite");
    for e in [
        DecodeError::NotAnEnvelope,
        DecodeError::HeaderNotAMap,
        DecodeError::UnknownField(13),
        DecodeError::MissingField(1),
        DecodeError::InvalidField(2),
    ] {
        assert_eq!(e.code(), "bad-envelope");
        assert!(!e.to_string().is_empty());
    }
}
