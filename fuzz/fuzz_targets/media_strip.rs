// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Image and audio metadata stripping, and SVG cleaning (which `strip`
//! reaches for input that looks like SVG), never panic, and whatever they
//! accept comes out clean: stripping the output again removes nothing and
//! changes nothing.

#![no_main]

use bello_model::media::strip::{strip, strip_audio};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(stripped) = strip(data) {
        let again = strip(&stripped.bytes).expect("stripped output strips");
        assert!(again.removed.is_empty());
        assert_eq!(again.bytes, stripped.bytes);
    }
    if let Ok(stripped) = strip_audio(data) {
        let again = strip_audio(&stripped.bytes).expect("stripped audio strips");
        assert!(again.removed.is_empty());
        assert_eq!(again.bytes, stripped.bytes);
    }
});
