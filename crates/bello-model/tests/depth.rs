// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Nesting depth: the deepest path of every published state in
//! `docs/design/data-model-wire-format.md`, and the 16-level limit itself.
//!
//! The published-state entities arrive in later chunks, so the deepest paths
//! are built here as CBOR items following the CDDL, with the D1 value types
//! at their leaves. The expected depths are the ones the document's
//! "Nesting depth" table gives; if a structure changes, this test and that
//! table change together.

use std::collections::BTreeMap;

use bello_model::cbor::{self, MAX_DEPTH, Value};
use bello_model::deep::{self, DeepValue};
use bello_model::{
    Area, AuthorId, Encode, Fit, Id, ImageRef, Lang, Licence, LocalText, Provenance,
    ProvenanceKind, StateError, state_hash,
};

fn map(entries: Vec<(u64, Value)>) -> Value {
    Value::from(entries.into_iter().collect::<BTreeMap<_, _>>())
}

fn pairs(key: Value, value: Value) -> Value {
    Value::Array(vec![Value::Array(vec![key, value])])
}

fn id(n: u8) -> Id {
    Id([n; 16])
}

fn cropped_image() -> Value {
    ImageRef {
        crop: Some(Area {
            x: 0,
            y: 0,
            w: 5_000,
            h: 5_000,
        }),
        fit: Fit::Cover,
        ..ImageRef::new(id(3))
    }
    .to_value()
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn check(name: &str, state: &Value, expected: usize) {
    assert_eq!(state.depth(), expected, "{name}");
    assert!(expected <= MAX_DEPTH);
    let bytes = cbor::encode(state).expect(name);
    assert_eq!(cbor::decode(&bytes).as_ref(), Ok(state), "{name}");
}

#[test]
fn vocabulary_deepest_paths() {
    let en = Lang::parse("en").unwrap();
    // state.pages[id].cells[id].forms[lang][0] = WordForm
    let word_form = map(vec![(1, text("plural")), (2, text("cats"))]);
    let cell = map(vec![
        (3, Value::Uint(1)),
        (4, Value::Bool(false)),
        (7, pairs(en.to_value(), Value::Array(vec![word_form]))),
    ]);
    let page = map(vec![
        (2, Value::Uint(1)),
        (5, Value::Uint(1)),
        (6, Value::Uint(1)),
        (8, pairs(id(2).to_value(), cell)),
    ]);
    let state = map(vec![
        (
            1,
            map(vec![
                (1, id(1).to_value()),
                (3, Value::Uint(1)),
                (4, Value::Uint(1)),
            ]),
        ),
        (2, pairs(id(1).to_value(), page)),
    ]);
    check("vocabulary: pages, cells, forms", &state, 11);

    // state.zones[id].cells[id].origin.licence and .image.crop: shallower.
    let origin = Provenance {
        kind: ProvenanceKind::Copy,
        label: "Snack time".into(),
        source_id: None,
        licence: Some(Licence {
            spdx: Some("CC0-1.0".into()),
            ..Licence::default()
        }),
        obf_id: None,
    };
    let cell = map(vec![
        (3, Value::Uint(1)),
        (4, Value::Bool(false)),
        (9, cropped_image()),
        (14, origin.to_value()),
    ]);
    let zone = map(vec![
        (2, Value::Uint(1)),
        (3, Value::Array(vec![Value::Uint(2), Value::Uint(2)])),
        (4, pairs(id(2).to_value(), cell)),
    ]);
    let state = map(vec![(3, pairs(id(4).to_value(), zone))]);
    check("vocabulary: zones, cells, image, crop", &state, 9);
}

#[test]
fn calendar_deepest_paths() {
    let en = Lang::parse("en-GB").unwrap();
    // state.templates[id].items[id].words[0].image.crop
    let word = map(vec![
        (3, LocalText::new().with(en.clone(), "swim").to_value()),
        (4, cropped_image()),
    ]);
    let item = map(vec![
        (1, Value::Uint(1)),
        (8, Value::Array(vec![word.clone()])),
    ]);
    let template = map(vec![(2, pairs(id(2).to_value(), item))]);
    let state = map(vec![(2, pairs(id(1).to_value(), template))]);
    check("calendar: templates, items, words, image, crop", &state, 11);

    // state.overrides[key].patch.words[0].image.crop
    let patch = map(vec![(8, Value::Array(vec![word]))]);
    let over = map(vec![(1, Value::Bool(false)), (2, patch)]);
    let key = text(&format!("{}@2027-02-01", id(2)));
    let state = map(vec![(5, pairs(key, over))]);
    check("calendar: overrides, patch, words, image, crop", &state, 9);
}

#[test]
fn settings_and_voice_deepest_paths() {
    // state.team[author].photo.crop
    let member = map(vec![(1, cropped_image())]);
    let state = map(vec![(6, pairs(AuthorId([5; 16]).to_value(), member))]);
    check("settings: team, photo, crop", &state, 6);

    // state.presets[id].name[lang]
    let preset = map(vec![(
        1,
        LocalText::new()
            .with(Lang::parse("en").unwrap(), "School")
            .to_value(),
    )]);
    let state = map(vec![(2, pairs(id(6).to_value(), preset))]);
    check("settings: presets, name", &state, 6);

    // state.voices[lang] = VoiceChoice
    let choice = map(vec![(1, Value::Uint(1)), (2, text("voice-a"))]);
    let state = map(vec![(1, pairs(text("en"), choice))]);
    check("voice: voices", &state, 4);
}

fn nested_arrays(levels: usize) -> Value {
    let mut v = Value::Null;
    for _ in 0..levels {
        v = Value::Array(vec![v]);
    }
    v
}

#[test]
fn profile_limit_and_one_beyond() {
    let at_limit = nested_arrays(MAX_DEPTH);
    let bytes = cbor::encode(&at_limit).unwrap();
    assert_eq!(cbor::decode(&bytes), Ok(at_limit));

    let beyond = nested_arrays(MAX_DEPTH + 1);
    assert!(cbor::encode(&beyond).is_err());
    let mut bytes = vec![0x81; MAX_DEPTH + 1];
    bytes.push(0xf6);
    assert_eq!(
        cbor::decode(&bytes).unwrap_err().code(),
        "too-deep",
        "one level beyond the limit"
    );
}

fn nested_lists(levels: usize) -> DeepValue {
    let mut v = DeepValue::Null;
    for _ in 0..levels {
        v = DeepValue::List(vec![v]);
    }
    v
}

fn nested_maps(levels: usize) -> DeepValue {
    let mut v = DeepValue::Bool(true);
    for _ in 0..levels {
        v = DeepValue::Map([("k".to_string(), v)].into_iter().collect());
    }
    v
}

#[test]
fn state_hash_input_limit_and_one_beyond() {
    for (at, beyond) in [
        (nested_lists(MAX_DEPTH), nested_lists(MAX_DEPTH + 1)),
        (nested_maps(MAX_DEPTH), nested_maps(MAX_DEPTH + 1)),
    ] {
        let bytes = deep::encode(&at).unwrap();
        assert_eq!(deep::decode(&bytes).as_ref(), Ok(&at));
        assert!(state_hash(&at).is_ok());
        assert_eq!(state_hash(&beyond), Err(StateError::TooDeep));
    }
}

#[test]
fn media_library_draft_depth() {
    use bello_model::media::draft::{ImageIds, MediaDetails, MediaLibraryDraft};
    use bello_model::media::model::{ContentAddress, MediaKeyBytes, MediaRef, Source, SourceKind};
    use bello_model::media::seal::{SealedFile, SealedImage, SealedImageFile};
    use bello_model::peer::PeerId;

    // root, items, item, source (or licence, ai, alt): 4 levels.
    let mut d = MediaLibraryDraft::new(PeerId::new(1).unwrap());
    d.create().unwrap();
    let file = SealedImageFile {
        file: SealedFile {
            media_ref: MediaRef {
                key: MediaKeyBytes::new([1; 32]),
                address: ContentAddress([2; 32]),
                padded_len: 256,
            },
            len: 10,
        },
        mime: "image/png".into(),
        width: 4,
        height: 4,
    };
    let image = SealedImage {
        original: file,
        rendition: None,
        thumb: None,
    };
    let details = MediaDetails {
        licence: Some(Licence {
            spdx: Some("CC0-1.0".into()),
            ..Licence::default()
        }),
        ai_model: Some("example-model".into()),
        alt: LocalText::new().with(Lang::parse("en").unwrap(), "a square"),
        ..MediaDetails::new(Source::new(SourceKind::Ai))
    };
    let ids = ImageIds {
        original: id(1),
        rendition: id(2),
        thumb: id(3),
    };
    d.add_image(ids, &image, &details).unwrap();
    let deep = d.document_roots().unwrap().deep_value().unwrap();
    assert_eq!(deep.depth(), 4);
}
