// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! ICC profiles, scrubbed in place: the colour data stays, the parts that can
//! name a device or a moment go.
//!
//! The header's creation date (bytes 24 to 35), device manufacturer and
//! model (48 to 55), creator and profile ID (80 to 99) are zeroed; the
//! device manufacturer and model description tags (`dmnd`, `dmdd`) become
//! empty multi-localised text and the metadata tag (`meta`) an empty
//! dictionary, each padded with zeros; the calibration date (`calt`) is
//! zeroed; and any bytes after the profile's declared size are zeroed.
//! Nothing moves, so a profile split across JPEG segments or held in a HEIF
//! box keeps its size; PNG and WebP also cut the profile to its declared
//! size ([`declared_len`]).
//!
//! **Residual risk.** Other tags (the description `desc`, copyright `cprt`,
//! private tags) and unused bytes between tags are kept as they are. Real
//! profiles hold colour-space names there, but a crafted file could hide
//! data in them. Stripping is about the metadata cameras and phones write,
//! not about every channel a determined author could build.

use super::{StripError, be32};

/// The most tags a profile may have.
const MAX_TAGS: usize = 1024;

/// Empty multi-localised Unicode text: type, reserved, no records, record
/// size 12.
const EMPTY_MLUC: [u8; 16] = *b"mluc\0\0\0\0\0\0\0\0\0\0\0\x0c";

/// An empty dictionary: type, reserved, no records, record size 16.
const EMPTY_DICT: [u8; 16] = *b"dict\0\0\0\0\0\0\0\0\0\0\0\x10";

/// The bytes of a date-time tag kept: its type and reserved field.
const DTIM_HEAD: usize = 8;

/// The declared size of the profile `p`, if it reads as one.
pub(crate) fn declared_len(p: &[u8]) -> Result<usize, StripError> {
    let declared = usize::try_from(be32(p, 0)?).map_err(|_| StripError::Malformed)?;
    if declared < 132 || declared > p.len() || p.get(36..40) != Some(b"acsp") {
        return Err(StripError::Malformed);
    }
    Ok(declared)
}

/// `size` bytes starting with `head` (cut if `size` is smaller), padded with
/// zeros.
fn emptied(head: &[u8], size: usize) -> Vec<u8> {
    let mut out = vec![0u8; size];
    if size >= head.len() {
        out[..head.len()].copy_from_slice(head);
    }
    out
}

fn set(p: &mut [u8], at: usize, value: &[u8]) -> bool {
    let region = &mut p[at..at + value.len()];
    if region == value {
        return false;
    }
    region.copy_from_slice(value);
    true
}

/// Scrubs the profile `p` in place. Returns true if anything changed, and
/// [`StripError::Malformed`] if `p` isn't a profile this can read.
pub(crate) fn scrub(p: &mut [u8]) -> Result<bool, StripError> {
    let declared = declared_len(p)?;
    let mut changed = false;
    let tail = vec![0u8; p.len() - declared];
    changed |= set(p, declared, &tail);
    changed |= set(p, 24, &[0; 12]);
    changed |= set(p, 48, &[0; 8]);
    changed |= set(p, 80, &[0; 20]);
    let count = usize::try_from(be32(p, 128)?).map_err(|_| StripError::Malformed)?;
    if count > MAX_TAGS || 132 + 12 * count > declared {
        return Err(StripError::Malformed);
    }
    for i in 0..count {
        let entry = 132 + 12 * i;
        let sig = [p[entry], p[entry + 1], p[entry + 2], p[entry + 3]];
        let offset = usize::try_from(be32(p, entry + 4)?).map_err(|_| StripError::Malformed)?;
        let size = usize::try_from(be32(p, entry + 8)?).map_err(|_| StripError::Malformed)?;
        let end = offset.checked_add(size).ok_or(StripError::Malformed)?;
        if end > declared {
            return Err(StripError::Malformed);
        }
        let replacement = match &sig {
            b"dmnd" | b"dmdd" => emptied(&EMPTY_MLUC, size),
            b"meta" => emptied(&EMPTY_DICT, size),
            b"calt" => {
                let keep = size.min(DTIM_HEAD);
                emptied(&p[offset..offset + keep], size)
            }
            _ => continue,
        };
        changed |= set(p, offset, &replacement);
    }
    Ok(changed)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A small invented profile with a date, device fields, a profile ID and
    /// both device description tags.
    pub(crate) fn profile() -> Vec<u8> {
        let mut p = vec![0u8; 132 + 12 * 5];
        p[24..36].copy_from_slice(b"\x07\xe6\x00\x01\x00\x02\x00\x03\x00\x04\x00\x05");
        p[36..40].copy_from_slice(b"acsp");
        p[48..56].copy_from_slice(b"EXMPCAM1");
        p[80..100].copy_from_slice(b"CRTRprofile-id-bytes");
        p[128..132].copy_from_slice(&5u32.to_be_bytes());
        let mut data = Vec::new();
        for (i, (sig, body)) in [
            (b"desc", &b"descDisplay colour"[..]),
            (b"dmnd", &b"mlucExampleCam maker"[..]),
            (b"dmdd", &b"mlucExampleCam model"[..]),
            (
                b"calt",
                &b"dtim\0\0\0\0\x07\xe6\0\x01\0\x02\0\x03\0\x04\0\x05"[..],
            ),
            (b"meta", &b"dict\0\0\0\0ExampleCam serial 0042"[..]),
        ]
        .into_iter()
        .enumerate()
        {
            let offset = p.len() + data.len();
            let e = 132 + 12 * i;
            p[e..e + 4].copy_from_slice(sig);
            p[e + 4..e + 8].copy_from_slice(&(offset as u32).to_be_bytes());
            p[e + 8..e + 12].copy_from_slice(&(body.len() as u32).to_be_bytes());
            data.extend_from_slice(body);
        }
        p.extend(data);
        let len = p.len() as u32;
        p[0..4].copy_from_slice(&len.to_be_bytes());
        p
    }

    #[test]
    fn scrubs_in_place() {
        let mut p = profile();
        let before = p.clone();
        assert!(scrub(&mut p).unwrap());
        assert_eq!(p.len(), before.len());
        assert!(
            p[24..36]
                .iter()
                .chain(&p[48..56])
                .chain(&p[80..100])
                .all(|&b| b == 0)
        );
        let text = String::from_utf8_lossy(&p);
        assert!(!text.contains("ExampleCam"));
        assert!(!text.contains("EXMPCAM1"));
        assert!(text.contains("Display colour"));
        assert!(text.contains("dtim") && text.contains("dict"));
        assert!(!p.windows(2).any(|w| w == b"\x07\xe6"));
        // Bytes past the declared size are zeroed.
        let mut padded = before.clone();
        padded.extend_from_slice(b"hidden tail");
        assert!(scrub(&mut padded).unwrap());
        assert!(padded[before.len()..].iter().all(|&b| b == 0));
        assert_eq!(declared_len(&padded), Ok(before.len()));
        // Idempotent.
        assert!(!scrub(&mut p).unwrap());
        let mut bad = before[..100].to_vec();
        assert_eq!(scrub(&mut bad), Err(StripError::Malformed));
    }
}
