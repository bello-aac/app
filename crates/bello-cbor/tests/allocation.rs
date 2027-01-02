// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Hostile inputs can't make the decoder allocate far beyond their size.
//! A counting allocator measures the total allocated during each decode, an
//! upper bound on its peak. One test function, so no other test allocates
//! at the same time.

use std::alloc::System;

use bello_cbor::{Error, Limits, MAX_DEPTH, decode, decode_with_limits};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// The total bytes allocated while `f` runs, an upper bound on its peak.
fn allocated_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let region = Region::new(GLOBAL);
    let out = f();
    (out, region.change().bytes_allocated)
}

/// A 4 MiB array of zeros (one-byte items).
fn zero_array() -> Vec<u8> {
    let n: u32 = 4 * 1024 * 1024 - 5;
    let mut b = vec![0x9a];
    b.extend_from_slice(&n.to_be_bytes());
    b.resize(5 + n as usize, 0);
    b
}

/// 16 nested arrays, each claiming the whole remaining length.
fn nested_claims() -> Vec<u8> {
    let total = 4 * 1024 * 1024;
    let mut b = Vec::with_capacity(total);
    for level in 0..16 {
        let claim = (total - 5 * (level + 1)) as u32;
        b.push(0x9a);
        b.extend_from_slice(&claim.to_be_bytes());
    }
    b.resize(total, 0);
    b
}

#[test]
fn hostile_inputs_stay_within_a_fixed_allocation() {
    let limits = Limits {
        max_items: 10_000,
        max_depth: MAX_DEPTH,
    };
    let zeros = zero_array();
    let nested = nested_claims();

    // With an item budget, both fail at a container head before allocating.
    let (r, peak) = allocated_during(|| decode_with_limits(&zeros, limits));
    assert_eq!(r, Err(Error::TooManyItems));
    assert!(peak < 4096, "zero array with limits: {peak} bytes");
    let (r, peak) = allocated_during(|| decode_with_limits(&nested, limits));
    assert_eq!(r, Err(Error::TooManyItems));
    assert!(peak < 4096, "nested claims with limits: {peak} bytes");

    // Without a budget, a claimed length reserves at most 256 elements, so
    // the 16 claims no longer multiply: the tree costs what the items it
    // actually holds cost (about 32 bytes per one-byte item, plus growth),
    // as for the plain zero array. Before the cap this input reserved about
    // 2 GiB. Untrusted input should use limits or the pull decoder.
    let (r, nested_cost) = allocated_during(|| decode(&nested));
    assert_eq!(r, Err(Error::Truncated));
    let (r, zeros_cost) = allocated_during(|| decode(&zeros));
    assert!(r.is_ok());
    for cost in [nested_cost, zeros_cost] {
        assert!(cost < 48 * zeros.len(), "{cost} bytes for 4 MiB");
    }
}
