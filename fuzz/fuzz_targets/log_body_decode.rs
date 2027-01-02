// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Log body decoding never panics, and anything it accepts re-encodes to
//! exactly the input.

#![no_main]

use bello_log::body::LogBody;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(body) = LogBody::decode(data) {
        assert_eq!(&body.encode().unwrap()[..], data);
    }
});
