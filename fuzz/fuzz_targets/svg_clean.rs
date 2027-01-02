// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The SVG cleaner never panics, whatever it accepts cleans again to the
//! same bytes, and its output holds no script or foreign content (text is
//! escaped, so these can only be elements). The input is
//! also tried inside an `svg` root, so the fuzzer reaches the element,
//! attribute and style rules without first finding a valid root.

#![no_main]

use bello_model::media::strip::strip;
use libfuzzer_sys::fuzz_target;

fn check(input: &[u8]) {
    if let Ok(s) = strip(input) {
        let again = strip(&s.bytes).expect("cleaned output cleans");
        assert!(again.removed.is_empty());
        assert_eq!(again.bytes, s.bytes);
        if s.bytes.starts_with(b"<svg") {
            let text = String::from_utf8_lossy(&s.bytes).to_ascii_lowercase();
            for banned in ["<script", "<foreignobject", "<animate", "<set", "<iframe"] {
                assert!(!text.contains(banned), "{banned} survived");
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    check(data);
    let mut wrapped =
        b"<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:xlink=\"http://www.w3.org/1999/xlink\">"
            .to_vec();
    wrapped.extend_from_slice(data);
    wrapped.extend_from_slice(b"</svg>");
    check(&wrapped);
});
