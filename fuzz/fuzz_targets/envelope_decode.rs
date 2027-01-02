// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Envelope decoding never panics, anything it accepts re-encodes to exactly
//! the input, and a decoded header re-encodes to its `header_bytes`.

#![no_main]

use bello_envelope::Envelope;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(envelope) = Envelope::decode(data) {
        assert_eq!(envelope.to_bytes(), data);
        assert_eq!(envelope.header().encode().unwrap(), envelope.header_bytes());
    }
});
