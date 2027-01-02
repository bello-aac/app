// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Checks bello-model against the vector files in `docs/design/vectors/`:
//! the data model files, which an independent Python implementation
//! generates, and the CBOR profile's file, whose error codes the data model's
//! decoders report unchanged.

use std::collections::BTreeMap;

use bello_cbor::{Limits, MAX_DEPTH};
use bello_model::codec::from_bytes_with_limits;
use bello_model::deep::{self, DeepValue, DocumentRoots, DocumentType};
use bello_model::{
    Area, CivilDate, CivilTime, Colour, Decode, DecodeError, Encode, Fit, Id, ImageRef, Lang,
    Licence, LocalText, Provenance, ProvenanceKind, Rect, from_bytes, state_hash, to_bytes,
};
use serde_json::Value as Json;

const VALUES: &str = include_str!("../../../docs/design/vectors/data-model-values.json");
const STATE_HASH: &str = include_str!("../../../docs/design/vectors/data-model-state-hash.json");
const CBOR: &str = include_str!("../../../docs/design/vectors/cbor.json");

fn load(text: &str) -> Vec<Json> {
    let file: Json = serde_json::from_str(text).expect("vector file is JSON");
    assert_eq!(file["spec"], "data-model-wire-format");
    assert_eq!(file["file_format"], 1);
    file["cases"].as_array().expect("cases").clone()
}

fn hex(value: &Json) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex string")).expect("valid hex")
}

fn id(value: &Json) -> Id {
    Id(hex(value).try_into().expect("16-byte id"))
}

fn u32s(value: &Json) -> [u32; 4] {
    let v: Vec<u32> = value
        .as_array()
        .expect("array")
        .iter()
        .map(|n| u32::try_from(n.as_u64().expect("integer")).expect("u32"))
        .collect();
    v.try_into().expect("four integers")
}

fn opt_string(value: &Json, key: &str) -> Option<String> {
    value.get(key).and_then(Json::as_str).map(str::to_owned)
}

fn local_text(value: &Json) -> LocalText {
    let mut text = LocalText::new();
    for (k, v) in value.as_object().expect("object") {
        text = text.with(
            Lang::parse(k).expect("valid tag"),
            v.as_str().expect("text"),
        );
    }
    text
}

fn rect(value: &Json) -> Rect {
    let [row, col, rows, cols] = u32s(value);
    Rect {
        row,
        col,
        rows,
        cols,
    }
}

fn area(value: &Json) -> Area {
    let [x, y, w, h] = u32s(value);
    Area { x, y, w, h }
}

fn image_ref(value: &Json) -> ImageRef {
    ImageRef {
        media: id(&value["media_hex"]),
        crop: value.get("crop").filter(|v| !v.is_null()).map(area),
        fit: Fit::from_name(value["fit"].as_str().unwrap()).expect("fit"),
        bg: value
            .get("bg")
            .and_then(Json::as_u64)
            .map(|n| Colour(n as u32)),
        pad: value["pad"].as_u64().unwrap() as u16,
        animate: value["animate"].as_bool().unwrap(),
    }
}

fn licence(value: &Json) -> Licence {
    Licence {
        spdx: opt_string(value, "spdx"),
        text: opt_string(value, "text"),
        url: opt_string(value, "url"),
        author: opt_string(value, "author"),
        author_url: opt_string(value, "author_url"),
    }
}

fn provenance(value: &Json) -> Provenance {
    Provenance {
        kind: ProvenanceKind::from_name(value["kind"].as_str().unwrap()).expect("kind"),
        label: value["label"].as_str().unwrap().to_owned(),
        source_id: opt_string(value, "source_id"),
        licence: value.get("licence").map(licence),
        obf_id: opt_string(value, "obf_id"),
    }
}

/// Encodes `value`, checks the bytes, and checks they decode back to it.
fn check_valid<T: Encode + Decode + PartialEq + std::fmt::Debug>(
    name: &str,
    value: T,
    expected: &[u8],
) {
    assert_eq!(to_bytes(&value).unwrap(), expected, "encoding of {name}");
    assert_eq!(
        from_bytes::<T>(expected).as_ref(),
        Ok(&value),
        "decoding of {name}"
    );
}

fn decode_as(type_name: &str, bytes: &[u8]) -> Result<(), DecodeError> {
    match type_name {
        "Id" => from_bytes::<Id>(bytes).map(drop),
        "LocalText" => from_bytes::<LocalText>(bytes).map(drop),
        "Rect" => from_bytes::<Rect>(bytes).map(drop),
        "Area" => from_bytes::<Area>(bytes).map(drop),
        "ImageRef" => from_bytes::<ImageRef>(bytes).map(drop),
        "Licence" => from_bytes::<Licence>(bytes).map(drop),
        "Provenance" => from_bytes::<Provenance>(bytes).map(drop),
        "CivilDate" => from_bytes::<CivilDate>(bytes).map(drop),
        "CivilTime" => from_bytes::<CivilTime>(bytes).map(drop),
        "Colour" => from_bytes::<Colour>(bytes).map(drop),
        "ChangePayload" => bello_model::ChangePayload::decode(bytes).map(drop),
        other => panic!("unknown type {other}"),
    }
}

#[test]
fn value_vectors() {
    let cases = load(VALUES);
    let (mut valid, mut invalid) = (0, 0);
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let type_name = case["type"].as_str().unwrap();
        if case["valid"].as_bool().unwrap() {
            valid += 1;
            let v = &case["inputs"]["value"];
            let expected = hex(&case["outputs"]["encoding_hex"]);
            match type_name {
                "Id" => {
                    let value = id(&case["inputs"]["value_hex"]);
                    assert_eq!(
                        value.to_base32(),
                        case["outputs"]["base32"].as_str().unwrap()
                    );
                    check_valid(name, value, &expected);
                }
                "LocalText" => check_valid(name, local_text(v), &expected),
                "Rect" => check_valid(name, rect(v), &expected),
                "Area" => check_valid(name, area(v), &expected),
                "ImageRef" => check_valid(name, image_ref(v), &expected),
                "Licence" => check_valid(name, licence(v), &expected),
                "Provenance" => {
                    // An unknown Licence is omitted, so it decodes as none.
                    let value = provenance(v);
                    assert_eq!(to_bytes(&value).unwrap(), expected, "encoding of {name}");
                    let mut decoded = value.clone();
                    decoded.licence = decoded.licence.filter(|l| !l.is_unknown());
                    check_valid(name, decoded, &expected);
                }
                "CivilDate" => check_valid(
                    name,
                    CivilDate::parse(v.as_str().unwrap()).unwrap(),
                    &expected,
                ),
                "CivilTime" => check_valid(
                    name,
                    CivilTime::parse(v.as_str().unwrap()).unwrap(),
                    &expected,
                ),
                "Colour" => check_valid(name, Colour(v.as_u64().unwrap() as u32), &expected),
                "ChangePayload" => {
                    let value = bello_model::ChangePayload {
                        doc_type: bello_model::DocumentType::from_code(
                            v["doc_type"].as_u64().unwrap(),
                        )
                        .unwrap(),
                        sessions: v["sessions"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|s| s.as_u64().unwrap())
                            .collect(),
                        updates: hex(&v["updates_hex"]),
                    };
                    assert_eq!(value.encode().unwrap(), expected, "encoding of {name}");
                    assert_eq!(
                        bello_model::ChangePayload::decode(&expected).unwrap(),
                        value,
                        "decoding of {name}"
                    );
                }
                other => panic!("unknown type {other}"),
            }
        } else {
            invalid += 1;
            let bytes = hex(&case["inputs"]["encoding_hex"]);
            let err = decode_as(type_name, &bytes).expect_err(name);
            assert_eq!(err.code(), case["error"].as_str().unwrap(), "{name}");
        }
    }
    assert!(
        valid >= 25 && invalid >= 60,
        "{valid} valid, {invalid} invalid"
    );
}

fn deep_value(value: &Json) -> DeepValue {
    let (kind, v) = value
        .as_object()
        .expect("object")
        .iter()
        .next()
        .expect("one key");
    match kind.as_str() {
        "map" => DeepValue::Map(
            v.as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), deep_value(v)))
                .collect::<BTreeMap<_, _>>(),
        ),
        "list" => DeepValue::List(v.as_array().unwrap().iter().map(deep_value).collect()),
        "string" => DeepValue::String(v.as_str().unwrap().to_owned()),
        "binary_hex" => DeepValue::Binary(hex(v)),
        "bool" => DeepValue::Bool(v.as_bool().unwrap()),
        "null" => DeepValue::Null,
        "i64" => DeepValue::I64(v.as_i64().unwrap()),
        "i64_dec" => DeepValue::I64(v.as_str().unwrap().parse().unwrap()),
        "double" => DeepValue::Double(v.as_f64().unwrap()),
        "container" => DeepValue::UnsupportedContainer,
        other => panic!("unknown deep value kind {other}"),
    }
}

fn document(doc_type: &Json, roots: &Json) -> DocumentRoots {
    DocumentRoots {
        doc_type: DocumentType::from_name(doc_type.as_str().unwrap()).expect("document type"),
        roots: roots
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), deep_value(v)))
            .collect(),
    }
}

#[test]
fn state_hash_vectors() {
    let cases = load(STATE_HASH);
    let (mut valid, mut invalid) = (0, 0);
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let inputs = &case["inputs"];
        if case["valid"].as_bool().unwrap() && inputs.get("document_type").is_some() {
            valid += 1;
            let doc = document(&inputs["document_type"], &inputs["roots"]);
            let expected = deep_value(&case["outputs"]["deep_value"]);
            assert_eq!(
                doc.deep_value().as_ref(),
                Ok(&expected),
                "root map of {name}"
            );
            assert_eq!(
                deep::encode(&expected).unwrap(),
                hex(&case["outputs"]["encoding_hex"]),
                "encoding of {name}"
            );
            assert_eq!(
                doc.state_hash().unwrap().to_string(),
                case["outputs"]["state_hash_hex"].as_str().unwrap(),
                "state hash of {name}"
            );
        } else if case["valid"].as_bool().unwrap() {
            valid += 1;
            let value = deep_value(&inputs["deep_value"]);
            let expected = hex(&case["outputs"]["encoding_hex"]);
            assert_eq!(
                deep::encode(&value).unwrap(),
                expected,
                "encoding of {name}"
            );
            assert_eq!(
                deep::decode(&expected).as_ref(),
                Ok(&value),
                "decoding of {name}"
            );
            assert_eq!(
                value.depth() as u64,
                case["outputs"]["depth"].as_u64().unwrap(),
                "depth of {name}"
            );
            assert_eq!(
                state_hash(&value).unwrap().to_string(),
                case["outputs"]["state_hash_hex"].as_str().unwrap(),
                "state hash of {name}"
            );
        } else if let Some(doc_type) = inputs.get("document_type") {
            invalid += 1;
            let err = document(doc_type, &inputs["roots"])
                .state_hash()
                .expect_err(name);
            assert_eq!(err.code(), case["error"].as_str().unwrap(), "{name}");
        } else if let Some(v) = inputs.get("deep_value") {
            invalid += 1;
            let err = state_hash(&deep_value(v)).expect_err(name);
            assert_eq!(err.code(), case["error"].as_str().unwrap(), "{name}");
        } else {
            invalid += 1;
            let err = deep::decode(&hex(&inputs["encoding_hex"])).expect_err(name);
            assert_eq!(err.code(), case["error"].as_str().unwrap(), "{name}");
        }
    }
    assert!(
        valid >= 11 && invalid >= 19,
        "{valid} valid, {invalid} invalid"
    );
}

/// Every input the profile rejects is rejected by the data model's decoders
/// with the profile's own code, before any structure check: cbor.json is the
/// one source of profile error codes.
#[test]
fn profile_errors_pass_through() {
    let file: Json = serde_json::from_str(CBOR).expect("vector file is JSON");
    assert_eq!(file["name"], "cbor");
    let mut rejected = 0;
    for case in file["cases"].as_array().expect("cases") {
        if case["valid"].as_bool().unwrap() {
            continue;
        }
        rejected += 1;
        let name = case["name"].as_str().unwrap();
        let code = case["error"].as_str().unwrap();
        let bytes = hex(&case["inputs"]["cbor_hex"]);
        for err in [
            from_bytes::<ImageRef>(&bytes).expect_err(name),
            from_bytes::<LocalText>(&bytes).expect_err(name),
            from_bytes::<Colour>(&bytes).expect_err(name),
            deep::decode(&bytes).expect_err(name),
        ] {
            assert!(matches!(err, DecodeError::Cbor(_)), "{name}: {err:?}");
            assert_eq!(err.code(), code, "{name}");
        }
    }
    assert!(rejected >= 30, "{rejected} rejected");
}

#[test]
fn limits_bound_untrusted_input() {
    // A LocalText with one entry: the array, the pair, the tag and the text.
    let bytes = to_bytes(&LocalText::new().with(Lang::parse("en").unwrap(), "more")).unwrap();
    let limits = |max_items| Limits {
        max_items,
        max_depth: MAX_DEPTH,
    };
    assert!(from_bytes_with_limits::<LocalText>(&bytes, limits(4)).is_ok());
    let err = from_bytes_with_limits::<LocalText>(&bytes, limits(3)).unwrap_err();
    assert_eq!(err, DecodeError::Cbor(bello_cbor::Error::TooManyItems));
    assert_eq!(err.code(), "too-many-items");

    // A deep value list [2, [2, null]] is five items, two levels deep.
    let nested = deep::encode(&DeepValue::List(vec![DeepValue::List(vec![
        DeepValue::Null,
    ])]))
    .unwrap();
    assert!(deep::decode_with_limits(&nested, limits(5)).is_ok());
    assert_eq!(
        deep::decode_with_limits(&nested, limits(4))
            .unwrap_err()
            .code(),
        "too-many-items"
    );
    let shallow = Limits {
        max_items: usize::MAX,
        max_depth: 1,
    };
    assert_eq!(
        deep::decode_with_limits(&nested, shallow)
            .unwrap_err()
            .code(),
        "too-deep"
    );
}
