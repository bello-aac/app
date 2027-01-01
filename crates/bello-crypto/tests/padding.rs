// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Padmé padding through the public API.

use bello_crypto::Error;
use bello_crypto::padding::{MIN_PADDED_LEN, pad, padded_len, unpad};
use proptest::prelude::*;

#[test]
fn edge_cases_round_trip() {
    for len in [
        0usize, 1, 254, 255, 256, 257, 271, 272, 1023, 1024, 65535, 65536,
    ] {
        let pt: Vec<u8> = (0..len).map(|i| (i % 256) as u8).collect();
        let padded = pad(&pt).unwrap();
        assert_eq!(
            padded.len() as u64,
            padded_len(len as u64).unwrap(),
            "len {len}"
        );
        assert_eq!(padded[len], 0x80);
        assert!(padded[len + 1..].iter().all(|&b| b == 0));
        assert_eq!(unpad(&padded).unwrap(), pt.as_slice(), "len {len}");
    }
}

#[test]
fn plaintext_ending_in_zeros_or_marker_round_trips() {
    for pt in [
        vec![0u8; 10],
        vec![0x80; 10],
        vec![1, 0x80, 0],
        vec![0u8; 255],
        vec![0x80; 300],
    ] {
        let padded = pad(&pt).unwrap();
        assert_eq!(unpad(&padded).unwrap(), pt.as_slice());
    }
}

#[test]
fn malformed_padding_is_rejected() {
    // Empty, or all zeros: no marker.
    assert_eq!(unpad(&[]), Err(Error::InvalidPadding));
    assert_eq!(unpad(&[0u8; 256]), Err(Error::InvalidPadding));
    // Last non-zero byte is not 0x80.
    let mut bad = vec![0u8; 256];
    bad[10] = 0x81;
    assert_eq!(unpad(&bad), Err(Error::InvalidPadding));
    bad[10] = 0x01;
    assert_eq!(unpad(&bad), Err(Error::InvalidPadding));
    // Marker present but the length is not the canonical padded length.
    let mut short = vec![0u8; 255];
    short[3] = 0x80;
    assert_eq!(unpad(&short), Err(Error::InvalidPadding));
    let good = pad(b"hello").unwrap();
    let mut extended = good.to_vec();
    extended.push(0);
    assert_eq!(unpad(&extended), Err(Error::InvalidPadding));
    assert_eq!(unpad(&good[..good.len() - 1]), Err(Error::InvalidPadding));
    // 255 bytes of plaintext fill a 256-byte buffer exactly...
    let mut full = vec![1u8; 256];
    full[255] = 0x80;
    assert_eq!(unpad(&full).unwrap().len(), 255);
    // ...but 256 bytes need 272, so a 257-byte buffer is rejected.
    let mut late = vec![1u8; 257];
    late[256] = 0x80;
    assert_eq!(unpad(&late), Err(Error::InvalidPadding));
}

#[test]
fn minimum_padded_length() {
    assert_eq!(padded_len(0), Some(MIN_PADDED_LEN));
    assert_eq!(padded_len(255), Some(MIN_PADDED_LEN));
    assert_eq!(padded_len(256), Some(272));
}

proptest! {
    #[test]
    fn round_trip_any(pt in proptest::collection::vec(any::<u8>(), 0..20_000)) {
        let padded = pad(&pt).unwrap();
        prop_assert_eq!(unpad(&padded).unwrap(), pt.as_slice());
    }

    /// The padded length always fits the marker, never shrinks as the input
    /// grows, and adds at most about 12% beyond the 256-byte minimum.
    #[test]
    fn padded_len_properties(len in 0u64..(1u64 << 48)) {
        let p = padded_len(len).unwrap();
        prop_assert!(p > len);
        prop_assert!(p >= MIN_PADDED_LEN);
        prop_assert!(padded_len(len + 1).unwrap() >= p);
        if len >= MIN_PADDED_LEN {
            prop_assert!((p - len - 1) * 100 <= (len + 1) * 12);
        }
    }

    /// Each plaintext has exactly one valid padded form: extra or missing
    /// trailing zeros are rejected.
    #[test]
    fn only_the_canonical_length_is_accepted(pt in proptest::collection::vec(any::<u8>(), 0..600),
                                              extra in 1usize..300) {
        let padded = pad(&pt).unwrap();
        let mut longer = padded.to_vec();
        longer.resize(padded.len() + extra, 0);
        prop_assert_eq!(unpad(&longer), Err(Error::InvalidPadding));
        let cut = extra.min(padded.len() - pt.len() - 1);
        if cut > 0 {
            prop_assert_eq!(unpad(&padded[..padded.len() - cut]), Err(Error::InvalidPadding));
        }
    }
}
