// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Helpers for the known-answer tests in `tests/vectors/`.

use serde_json::Value;

pub(crate) fn load(json: &str) -> Value {
    serde_json::from_str(json).expect("vector file is valid JSON")
}

pub(crate) fn hex(value: &Value) -> Vec<u8> {
    ::hex::decode(value.as_str().expect("hex string")).expect("valid hex")
}

pub(crate) fn hex_array<const N: usize>(value: &Value) -> [u8; N] {
    hex(value)
        .try_into()
        .expect("hex value has the expected length")
}
