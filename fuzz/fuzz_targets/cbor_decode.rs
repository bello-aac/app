// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The CBOR profile decoder never panics, and anything it accepts re-encodes
//! to exactly the input.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = bello_cbor::decode(data) {
        assert_eq!(bello_cbor::encode(&value).unwrap(), data);
    }
});
