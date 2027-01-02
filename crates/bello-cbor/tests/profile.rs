// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The profile's accept and reject cases, written to
//! `docs/design/vectors/cbor.json` (set `BELLO_WRITE_VECTORS=1` to
//! regenerate), plus property tests.

use bello_cbor::{Error, MAX_DEPTH, Value, Writer, decode, encode, encoded_len};
use proptest::prelude::*;
use serde_json::{Value as Json, json};

fn nested(depth: usize, open: u8) -> Vec<u8> {
    let mut b = vec![open; depth];
    b.push(0x00);
    b
}

fn cases() -> Vec<(&'static str, Vec<u8>, Result<(), Error>)> {
    let h = |s: &str| hex::decode(s).unwrap();
    let mut long_text = vec![0x78, 0x18];
    long_text.extend([b'a'; 24]);
    vec![
        // Accepted.
        ("uint 0", h("00"), Ok(())),
        ("uint 23", h("17"), Ok(())),
        ("uint 24", h("1818"), Ok(())),
        ("uint 255", h("18ff"), Ok(())),
        ("uint 256", h("190100"), Ok(())),
        ("uint 65535", h("19ffff"), Ok(())),
        ("uint 65536", h("1a00010000"), Ok(())),
        ("uint 2^32 - 1", h("1affffffff"), Ok(())),
        ("uint 2^32", h("1b0000000100000000"), Ok(())),
        ("uint 2^64 - 1", h("1bffffffffffffffff"), Ok(())),
        ("empty byte string", h("40"), Ok(())),
        ("byte string", h("43010203"), Ok(())),
        ("empty text string", h("60"), Ok(())),
        ("text string", h("6449455446"), Ok(())),
        ("24-byte text string", long_text, Ok(())),
        ("text with a 2-byte UTF-8 character", h("62c3bc"), Ok(())),
        ("false, true, null", h("83f4f5f6"), Ok(())),
        ("empty array", h("80"), Ok(())),
        ("empty map", h("a0"), Ok(())),
        ("map with sorted keys", h("a3000001011818f6"), Ok(())),
        ("map with keys 23 and 24", h("a217001818f5"), Ok(())),
        ("16 levels of arrays", nested(16, 0x81), Ok(())),
        // Rejected: the encoding rules.
        (
            "uint 0 in one extra byte",
            h("1800"),
            Err(Error::NonShortest),
        ),
        (
            "uint 23 in one extra byte",
            h("1817"),
            Err(Error::NonShortest),
        ),
        (
            "uint 255 in two extra bytes",
            h("1900ff"),
            Err(Error::NonShortest),
        ),
        (
            "uint 65535 in four extra bytes",
            h("1a0000ffff"),
            Err(Error::NonShortest),
        ),
        (
            "uint 2^32 - 1 in eight extra bytes",
            h("1b00000000ffffffff"),
            Err(Error::NonShortest),
        ),
        (
            "byte string length in a long form",
            h("580101"),
            Err(Error::NonShortest),
        ),
        (
            "array length in a long form",
            h("980100"),
            Err(Error::NonShortest),
        ),
        (
            "map key in a long form",
            h("a1180100"),
            Err(Error::NonShortest),
        ),
        (
            "indefinite byte string",
            h("5f4101ff"),
            Err(Error::Indefinite),
        ),
        (
            "indefinite text string",
            h("7f6161ff"),
            Err(Error::Indefinite),
        ),
        ("indefinite array", h("9f00ff"), Err(Error::Indefinite)),
        ("indefinite map", h("bf0000ff"), Err(Error::Indefinite)),
        ("break byte", h("ff"), Err(Error::Indefinite)),
        (
            "reserved additional information 28",
            h("1c"),
            Err(Error::Reserved),
        ),
        (
            "reserved additional information 30",
            h("5e"),
            Err(Error::Reserved),
        ),
        ("negative integer", h("20"), Err(Error::NegativeInteger)),
        ("tag", h("c000"), Err(Error::Tag)),
        ("half float", h("f90000"), Err(Error::Float)),
        ("single float", h("fa00000000"), Err(Error::Float)),
        ("double float", h("fb0000000000000000"), Err(Error::Float)),
        (
            "reserved additional information 28 in major type 7",
            h("fc"),
            Err(Error::Reserved),
        ),
        (
            "reserved additional information 30 in major type 7",
            h("fe"),
            Err(Error::Reserved),
        ),
        ("undefined", h("f7"), Err(Error::SimpleValue)),
        ("simple value 0", h("e0"), Err(Error::SimpleValue)),
        ("simple value 32", h("f820"), Err(Error::SimpleValue)),
        ("text map key", h("a1616100"), Err(Error::NonIntegerKey)),
        (
            "byte string map key",
            h("a1410000"),
            Err(Error::NonIntegerKey),
        ),
        (
            "unsorted map keys",
            h("a202000100"),
            Err(Error::UnsortedKeys),
        ),
        (
            "duplicate map keys",
            h("a201000100"),
            Err(Error::DuplicateKey),
        ),
        ("17 levels of arrays", nested(17, 0x81), Err(Error::TooDeep)),
        (
            "17 levels of maps",
            {
                let mut b = Vec::new();
                for _ in 0..17 {
                    b.extend([0xa1, 0x00]);
                }
                b.push(0x00);
                b
            },
            Err(Error::TooDeep),
        ),
        ("invalid UTF-8", h("62c328"), Err(Error::InvalidUtf8)),
        ("UTF-8 surrogate", h("63eda080"), Err(Error::InvalidUtf8)),
        ("trailing byte", h("0000"), Err(Error::TrailingBytes)),
        ("empty input", h(""), Err(Error::Truncated)),
        ("truncated argument", h("19ff"), Err(Error::Truncated)),
        ("truncated byte string", h("4301"), Err(Error::Truncated)),
        ("truncated array", h("8200"), Err(Error::Truncated)),
        (
            "byte string claiming 2^64 - 1 bytes",
            h("5bffffffffffffffff"),
            Err(Error::Truncated),
        ),
        (
            "array claiming 2^32 elements",
            h("9b0000000100000000"),
            Err(Error::Truncated),
        ),
        // The claimed length is checked against the bytes left before the
        // first element is read, so these are truncated, not simple-value.
        (
            "array claiming more elements than bytes left",
            h("83f7"),
            Err(Error::Truncated),
        ),
        (
            "map claiming more entries than bytes left",
            h("a200f7"),
            Err(Error::Truncated),
        ),
    ]
}

#[test]
fn profile_cases() {
    let mut out = Vec::new();
    for (name, bytes, expected) in cases() {
        let got = decode(&bytes);
        match expected {
            Ok(()) => {
                let value = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
                assert_eq!(encode(&value).unwrap(), bytes, "{name}: re-encodes");
                out.push(json!({"name": name, "valid": true, "inputs": {"cbor_hex": hex::encode(&bytes)}}));
            }
            Err(e) => {
                assert_eq!(got, Err(e), "{name}");
                out.push(json!({
                    "name": name,
                    "valid": false,
                    "inputs": {"cbor_hex": hex::encode(&bytes)},
                    "error": e.code(),
                }));
            }
        }
    }
    let file = json!({
        "spec": "encryption-wire-format",
        "file_format": 1,
        "name": "cbor",
        "description": concat!(
            "The deterministic CBOR profile (sections 1.2 and 1.3): encodings a decoder accepts, which ",
            "re-encode to the same bytes, and encodings it rejects. Error codes: truncated, trailing-bytes, ",
            "non-shortest, indefinite-length, reserved, negative-integer, tag, float, simple-value, ",
            "non-integer-key, duplicate-key, unsorted-keys, too-deep, invalid-utf8. Additional information ",
            "28 to 30 is reserved in every major type, 0xfc to 0xfe included. Where an input breaks ",
            "several rules, the code is for the first one met reading left to right."
        ),
        "source": "Generated by crates/bello-cbor/tests/profile.rs; checked independently by docs/design/vectors/check_vectors.py.",
        "cases": out,
    });
    let path = format!(
        "{}/../../docs/design/vectors/cbor.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = serde_json::to_string_pretty(&file).unwrap() + "\n";
    if std::env::var_os("BELLO_WRITE_VECTORS").is_some() {
        std::fs::write(&path, text).unwrap();
    } else {
        let current: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(
            serde_json::to_string_pretty(&current).unwrap() + "\n" == text,
            "cbor.json is out of date; run BELLO_WRITE_VECTORS=1 cargo test -p bello-cbor"
        );
    }
}

#[test]
fn max_depth_is_sixteen() {
    assert_eq!(MAX_DEPTH, 16);
}

fn value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        any::<u64>().prop_map(Value::Uint),
        proptest::collection::vec(any::<u8>(), 0..40).prop_map(Value::Bytes),
        ".{0,20}".prop_map(Value::Text),
        any::<bool>().prop_map(Value::Bool),
        Just(Value::Null),
    ];
    leaf.prop_recursive(6, 64, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            proptest::collection::btree_map(any::<u64>(), inner, 0..6)
                .prop_map(|m| Value::Map(m.into_iter().collect())),
        ]
    })
}

proptest! {
    /// Every value in the profile encodes, and decodes back to itself.
    #[test]
    fn round_trip(v in value()) {
        let bytes = encode(&v).unwrap();
        prop_assert_eq!(decode(&bytes).unwrap(), v);
    }

    /// Arbitrary bytes never panic the decoder, and whatever it accepts
    /// re-encodes to exactly the same bytes, whose length `encoded_len`
    /// gives.
    #[test]
    fn accepted_bytes_are_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        if let Ok(v) = decode(&bytes) {
            prop_assert_eq!(encoded_len(&v), bytes.len());
            prop_assert_eq!(encode(&v).unwrap(), bytes);
        }
    }

    /// `encoded_len` is the length of the encoding, and a value written
    /// through a `Writer`, whole or as raw parts, encodes as `encode` does.
    #[test]
    fn writer_and_encoded_len_agree_with_encode(v in value(), w in value()) {
        let bytes = encode(&v).unwrap();
        prop_assert_eq!(encoded_len(&v), bytes.len());
        let mut writer = Writer::new();
        writer.value(&v).unwrap();
        prop_assert_eq!(writer.len(), bytes.len());
        prop_assert_eq!(writer.into_bytes(), bytes.clone());
        let mut pair = Writer::new();
        pair.array(2).raw(&bytes).value(&w).unwrap();
        prop_assert_eq!(pair.into_bytes(), encode(&Value::Array(vec![v, w])).unwrap());
    }

    /// Changing one byte of a canonical encoding gives either a rejection or
    /// a different value, never the same value (so the encoding is unique).
    #[test]
    fn single_byte_changes_never_alias(v in value(), index in any::<prop::sample::Index>(), delta in 1u8..=255) {
        let mut bytes = encode(&v).unwrap();
        let i = index.index(bytes.len());
        bytes[i] = bytes[i].wrapping_add(delta);
        if let Ok(w) = decode(&bytes) {
            prop_assert_ne!(w, v);
        }
    }
}
