// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Envelope decoding never panics, anything it accepts re-encodes to exactly
//! the input, a decoded header re-encodes to its `header_bytes`, and
//! `decode_vec` gives the same result as `decode`.

#![no_main]

use bello_envelope::Envelope;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let decoded = Envelope::decode(data);
    assert_eq!(Envelope::decode_vec(data.to_vec()), decoded);
    if let Ok(envelope) = decoded {
        assert_eq!(envelope.to_bytes(), data);
        assert_eq!(envelope.header().encode().unwrap(), envelope.header_bytes());
    }
});
