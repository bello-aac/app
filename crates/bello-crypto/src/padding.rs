// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Padmé padding (Nikitin et al., PETS 2019) in the design's format.
//!
//! Every envelope and log body plaintext, and every media file before
//! segmentation, is padded to hide its exact size: append one `0x80` byte,
//! then `0x00` bytes up to the padded length. The padded length is 256 bytes
//! if `len + 1` is at most 256, otherwise `padme(len + 1)`.
//!
//! Unpadding strips trailing zeros, then requires and removes one `0x80`.
//! Anything else is rejected, including a buffer whose length is not exactly
//! the padded length of what it carries, so each plaintext has exactly one
//! valid padded form.

use zeroize::Zeroizing;

use crate::Error;

/// The smallest padded length.
pub const MIN_PADDED_LEN: u64 = 256;

const MARKER: u8 = 0x80;

/// Padmé rounding of a length `l >= 2`: with `E = floor(log2(l))`,
/// `S = floor(log2(E)) + 1` and `mask = 2^(E - S) - 1`, the result is
/// `(l + mask) & !mask`.
fn padme(l: u64) -> Option<u64> {
    debug_assert!(l >= 2);
    let e = 63 - l.leading_zeros(); // floor(log2(l))
    let s = 32 - e.leading_zeros(); // floor(log2(e)) + 1, for e >= 1
    let mask = (1u64 << (e - s)) - 1;
    Some(l.checked_add(mask)? & !mask)
}

/// The padded length of a plaintext of `len` bytes, or `None` if it would
/// overflow.
pub fn padded_len(len: u64) -> Option<u64> {
    let with_marker = len.checked_add(1)?;
    if with_marker <= MIN_PADDED_LEN {
        Some(MIN_PADDED_LEN)
    } else {
        padme(with_marker)
    }
}

/// Pads `plaintext`. The result holds plaintext, so it zeroizes on drop.
pub fn pad(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let total = padded_len(plaintext.len() as u64).ok_or(Error::InvalidInput)?;
    let total = usize::try_from(total).map_err(|_| Error::InvalidInput)?;
    // Allocate the final size up front so the buffer never reallocates and
    // leaves unzeroized copies behind.
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    out.extend_from_slice(plaintext);
    out.push(MARKER);
    out.resize(total, 0);
    Ok(out)
}

/// Removes padding, returning the plaintext as a slice of `padded`.
pub fn unpad(padded: &[u8]) -> Result<&[u8], Error> {
    let end = padded
        .iter()
        .rposition(|&b| b != 0)
        .ok_or(Error::InvalidPadding)?;
    if padded[end] != MARKER {
        return Err(Error::InvalidPadding);
    }
    let plaintext = &padded[..end];
    if padded_len(plaintext.len() as u64) != Some(padded.len() as u64) {
        return Err(Error::InvalidPadding);
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{hex, load};

    #[test]
    fn padded_lengths_match_independent_implementation() {
        let file = load(include_str!("../tests/vectors/bello-labels.json"));
        for case in file["padding"]["lengths"].as_array().unwrap() {
            let len = case["len"].as_u64().unwrap();
            assert_eq!(padded_len(len), case["padded_len"].as_u64(), "len {len}");
        }
        let example = &file["padding"]["example"];
        let padded = pad(&hex(&example["plaintext"])).unwrap();
        assert_eq!(padded.as_slice(), hex(&example["padded"]).as_slice());
    }

    #[test]
    fn padme_examples_from_the_formula() {
        // len + 1 = 257: E = 8, S = 4, mask = 15.
        assert_eq!(padded_len(256), Some(272));
        // len + 1 = 1001: E = 9, S = 4, mask = 31.
        assert_eq!(padded_len(1000), Some(1024));
        // len + 1 = 65537: E = 16, S = 5, mask = 2047.
        assert_eq!(padded_len(65536), Some(67584));
    }

    #[test]
    fn padded_len_overflow_is_reported() {
        assert_eq!(padded_len(u64::MAX), None);
        assert_eq!(padded_len(u64::MAX - 1), None);
        // The largest lengths round up past u64::MAX.
        assert_eq!(padded_len(u64::MAX - 2), None);
    }
}
