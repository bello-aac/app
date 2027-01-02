// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Property tests: encode and decode are inverse, and every accepted encoding
//! is the one the encoder would write.

use bello_model::cbor::{self, Value};
use bello_model::deep::{self, DeepValue};
use bello_model::{
    Area, CivilDate, CivilTime, Colour, Decode, Encode, Fit, Id, ImageRef, Lang, Licence,
    LocalText, Provenance, ProvenanceKind, Rect, from_bytes, state_hash, to_bytes,
};
use proptest::collection::{btree_map, vec};
use proptest::prelude::*;

fn profile_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        any::<u64>().prop_map(Value::Uint),
        (0u64..30).prop_map(Value::Uint),
        vec(any::<u8>(), 0..20).prop_map(Value::Bytes),
        ".{0,12}".prop_map(Value::Text),
        any::<bool>().prop_map(Value::Bool),
        Just(Value::Null),
    ];
    // Depth 6 with up to 4 children keeps cases small; the 16-level limit is
    // tested directly in tests/depth.rs.
    leaf.prop_recursive(6, 64, 4, |inner| {
        prop_oneof![
            vec(inner.clone(), 0..4).prop_map(Value::Array),
            btree_map(any::<u64>(), inner, 0..4).prop_map(Value::from),
        ]
    })
}

fn deep_value() -> impl Strategy<Value = DeepValue> {
    let leaf = prop_oneof![
        (0..=i64::MAX).prop_map(DeepValue::I64),
        (0i64..30).prop_map(DeepValue::I64),
        vec(any::<u8>(), 0..20).prop_map(DeepValue::Binary),
        ".{0,12}".prop_map(DeepValue::String),
        any::<bool>().prop_map(DeepValue::Bool),
        Just(DeepValue::Null),
    ];
    leaf.prop_recursive(6, 64, 4, |inner| {
        prop_oneof![
            vec(inner.clone(), 0..4).prop_map(DeepValue::List),
            btree_map(".{0,6}", inner, 0..4).prop_map(DeepValue::Map),
        ]
    })
}

fn id() -> impl Strategy<Value = Id> {
    any::<[u8; 16]>().prop_map(Id)
}

fn lang() -> impl Strategy<Value = Lang> {
    let fixed = prop::sample::select(vec!["en", "en-GB", "es", "es-419", "sr-Latn-RS", "x-test"])
        .prop_map(str::to_owned);
    prop_oneof![fixed, "[a-z]{2,3}(-[A-Z]{2})?"]
        .prop_map(|s| Lang::parse(&s).expect("strategy makes valid tags"))
}

fn local_text() -> impl Strategy<Value = LocalText> {
    btree_map(lang(), ".{0,10}", 0..4).prop_map(LocalText)
}

fn area() -> impl Strategy<Value = Area> {
    (0u32..=10_000, 0u32..=10_000, 0u32..=10_000, 0u32..=10_000).prop_map(|(x, y, w, h)| Area {
        x,
        y,
        w,
        h,
    })
}

fn rect() -> impl Strategy<Value = Rect> {
    (any::<u32>(), any::<u32>(), 1..=u32::MAX, 1..=u32::MAX).prop_map(|(row, col, rows, cols)| {
        Rect {
            row,
            col,
            rows,
            cols,
        }
    })
}

fn image_ref() -> impl Strategy<Value = ImageRef> {
    (
        id(),
        proptest::option::of(area()),
        prop::sample::select(Fit::ALL.to_vec()),
        proptest::option::of(any::<u32>().prop_map(Colour)),
        0u16..=200,
        any::<bool>(),
    )
        .prop_map(|(media, crop, fit, bg, pad, animate)| ImageRef {
            media,
            crop,
            fit,
            bg,
            pad,
            animate,
        })
}

fn opt_text() -> impl Strategy<Value = Option<String>> {
    proptest::option::of(".{0,10}")
}

/// A Licence with at least one field: an unknown Licence is never encoded.
fn licence() -> impl Strategy<Value = Licence> {
    (opt_text(), opt_text(), opt_text(), opt_text(), opt_text())
        .prop_map(|(spdx, text, url, author, author_url)| Licence {
            spdx,
            text,
            url,
            author,
            author_url,
        })
        .prop_filter("known licence", |l| !l.is_unknown())
}

fn provenance() -> impl Strategy<Value = Provenance> {
    (
        prop::sample::select(ProvenanceKind::ALL.to_vec()),
        ".{0,10}",
        opt_text(),
        proptest::option::of(licence()),
        opt_text(),
    )
        .prop_map(|(kind, label, source_id, licence, obf_id)| Provenance {
            kind,
            label,
            source_id,
            licence,
            obf_id,
        })
}

fn round_trip<T: Encode + Decode + PartialEq + std::fmt::Debug>(
    value: &T,
) -> Result<(), TestCaseError> {
    let bytes = to_bytes(value).unwrap();
    prop_assert_eq!(&from_bytes::<T>(&bytes).unwrap(), value);
    Ok(())
}

/// If mutated bytes decode at all, they are the canonical encoding of what
/// they decode to: there is never a second encoding of a value.
fn mutations_stay_canonical<T: Encode + Decode>(
    bytes: &[u8],
    index: usize,
    byte: u8,
) -> Result<(), TestCaseError> {
    let mut mutated = bytes.to_vec();
    let i = index % mutated.len();
    mutated[i] = byte;
    if let Ok(value) = from_bytes::<T>(&mutated) {
        prop_assert_eq!(to_bytes(&value).unwrap(), mutated);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn profile_values_round_trip(value in profile_value()) {
        let bytes = cbor::encode(&value).unwrap();
        prop_assert_eq!(cbor::decode(&bytes).unwrap(), value);
    }

    #[test]
    fn accepted_bytes_are_canonical(bytes in vec(any::<u8>(), 0..64)) {
        if let Ok(value) = cbor::decode(&bytes) {
            prop_assert_eq!(cbor::encode(&value).unwrap(), bytes.clone());
        }
        if let Ok(value) = deep::decode(&bytes) {
            prop_assert_eq!(deep::encode(&value).unwrap(), bytes);
        }
    }

    #[test]
    fn deep_values_round_trip(value in deep_value()) {
        let bytes = deep::encode(&value).unwrap();
        prop_assert_eq!(&deep::decode(&bytes).unwrap(), &value);
        prop_assert_eq!(state_hash(&value).unwrap(), deep::state_hash_of_encoding(&bytes));
    }

    #[test]
    fn ids_round_trip(value in id()) {
        round_trip(&value)?;
        prop_assert_eq!(Id::from_base32(&value.to_base32()), Some(value));
    }

    #[test]
    fn local_text_round_trips(value in local_text()) {
        // An empty LocalText is omitted from its map, never encoded alone.
        if !value.is_empty() {
            round_trip(&value)?;
        }
    }

    #[test]
    fn rects_round_trip(value in rect()) { round_trip(&value)?; }

    #[test]
    fn areas_round_trip(value in area()) { round_trip(&value)?; }

    #[test]
    fn image_refs_round_trip(value in image_ref(), index in any::<usize>(), byte in any::<u8>()) {
        round_trip(&value)?;
        mutations_stay_canonical::<ImageRef>(&to_bytes(&value).unwrap(), index, byte)?;
    }

    #[test]
    fn licences_round_trip(value in licence()) { round_trip(&value)?; }

    #[test]
    fn provenance_round_trips(value in provenance(), index in any::<usize>(), byte in any::<u8>()) {
        round_trip(&value)?;
        mutations_stay_canonical::<Provenance>(&to_bytes(&value).unwrap(), index, byte)?;
    }

    #[test]
    fn dates_and_times_round_trip(y in 0u16..=9999, m in 1u8..=12, d in 1u8..=31, h in 0u8..24, min in 0u8..60) {
        if let Some(date) = CivilDate::new(y, m, d) {
            round_trip(&date)?;
            prop_assert_eq!(CivilDate::parse(&date.to_string()), Some(date));
        }
        let time = CivilTime::new(h, min).unwrap();
        round_trip(&time)?;
    }

    #[test]
    fn collections_reject_any_reordering(value in local_text()) {
        prop_assume!(value.0.len() >= 2);
        let Value::Array(mut items) = value.to_value() else { unreachable!() };
        items.swap(0, 1);
        let bytes = cbor::encode(&Value::Array(items)).unwrap();
        prop_assert_eq!(
            from_bytes::<LocalText>(&bytes).unwrap_err().code(),
            "unsorted-collection"
        );
    }
}

#[test]
fn unknown_licence_is_omitted() {
    let mut p = Provenance {
        kind: ProvenanceKind::Import,
        label: "Imported board".into(),
        source_id: None,
        licence: Some(Licence::default()),
        obf_id: None,
    };
    let with_unknown = to_bytes(&p).unwrap();
    p.licence = None;
    assert_eq!(with_unknown, to_bytes(&p).unwrap());
    assert_eq!(from_bytes::<Provenance>(&with_unknown).unwrap(), p);
}

#[test]
fn empty_maps_and_collections_are_omitted() {
    // An ImageRef with every nullable field null has no key 2 or 4.
    let bytes = to_bytes(&ImageRef::new(Id([1; 16]))).unwrap();
    let Value::Map(map) = cbor::decode(&bytes).unwrap() else {
        panic!()
    };
    assert_eq!(
        map.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
        vec![1, 3, 5, 6]
    );
}
