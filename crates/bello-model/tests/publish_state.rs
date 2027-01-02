// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The published vocabulary state at the design's fixture size: it stays
//! well within the bounds every receiver applies, and the compressor's
//! frames always decode within them.

use std::collections::{BTreeMap, BTreeSet};

use bello_model::Encode;
use bello_model::publish::VocabularyState;
use bello_model::publish::compress::{self, MAX_STATE_BYTES, STATE_MAX_ITEMS};
use bello_model::publish::payload::{count_items, decode_state, encode_state};
use bello_model::vocab::fixture;
use bello_model::vocab::model::{AutoReturn, Board, BuiltinScheme, ColourScheme, Vocabulary};

/// The design's fixture (120 pages, 5,000 cells) as a draft model.
pub fn fixture_vocabulary() -> Vocabulary {
    let f = fixture::generate(120, 5_000, 1);
    Vocabulary {
        board: Some(Board {
            home_page: f.home,
            keyboard_page: None,
            colour_scheme: ColourScheme::Builtin(BuiltinScheme::Fitzgerald),
            auto_return: AutoReturn::Home,
            page_order: f.pages.iter().map(|(id, _)| *id).collect(),
            schemes: BTreeMap::new(),
        }),
        pages: f.pages.into_iter().collect(),
        zones: f.zones.into_iter().collect(),
        links: BTreeSet::new(),
    }
}

#[test]
fn fixture_state_is_within_the_bounds() {
    let state = VocabularyState::from_draft(&fixture_vocabulary()).unwrap();
    let value = state.to_value();
    let items = count_items(&value);
    let bytes = bello_model::cbor::encode(&value).unwrap();
    let (z, len) = encode_state(&state).unwrap();
    assert_eq!(len, bytes.len());
    println!(
        "fixture state: {} bytes, {} items, {} bytes compressed",
        bytes.len(),
        items,
        z.len()
    );
    // The design's figures: about 0.5 MiB and 175,000 items (random Ids
    // don't compress, so zstd halves it), with room for about 30,000 cells
    // under the item budget and 80,000 under the size bound.
    assert!(bytes.len() * 15 < MAX_STATE_BYTES, "{}", bytes.len());
    assert!(items * 5 < STATE_MAX_ITEMS, "{items}");
    assert!(z.len() * 3 < bytes.len() * 2, "compressed {}", z.len());
    let back = decode_state(&compress::decompress(&z).unwrap()).unwrap();
    assert_eq!(back, state);
}

#[test]
fn compressor_frames_decode_within_the_bounds() {
    // Close to the bound, with little repetition: the compressor's window
    // must stay within what receivers accept.
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let data: Vec<u8> = (0..MAX_STATE_BYTES)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % 7) as u8
        })
        .collect();
    let z = compress::compress(&data);
    assert_eq!(compress::decompress(&z).unwrap(), data);
}
