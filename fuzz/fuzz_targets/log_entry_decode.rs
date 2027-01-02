// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Log entry decoding (the decoder the sync server and clients share) never
//! panics, anything it accepts re-encodes to exactly the input, and a
//! decoded header re-encodes to its `header_bytes`.

#![no_main]

use bello_log::wire::{LogEntry, LogHeader};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(entry) = LogEntry::decode(data) {
        assert_eq!(entry.encode(), data);
        assert_eq!(entry.header.encode(), entry.header_bytes);
    }
    if let Ok(header) = LogHeader::decode(data) {
        assert_eq!(header.encode(), data);
    }
});
