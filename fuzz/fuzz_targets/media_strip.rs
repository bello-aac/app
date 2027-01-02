// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Image metadata stripping never panics, and whatever it accepts comes out
//! clean: stripping the output again removes nothing and changes nothing.

#![no_main]

use bello_model::media::strip::strip;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(stripped) = strip(data) {
        let again = strip(&stripped.bytes).expect("stripped output strips");
        assert!(again.removed.is_empty());
        assert_eq!(again.bytes, stripped.bytes);
    }
});
