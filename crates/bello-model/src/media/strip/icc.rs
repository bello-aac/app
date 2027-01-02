// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! ICC profiles, scrubbed in place: the colour data stays, the parts that can
//! name a device or a moment go.
//!
//! The header's creation date (bytes 24 to 35), device manufacturer and
//! model (48 to 55), creator and profile ID (80 to 99) are zeroed, and the
//! device manufacturer and model description tags (`dmnd`, `dmdd`) become
//! empty multi-localised text, padded with zeros. Nothing moves, so a profile
//! split across JPEG segments or held in a HEIF box keeps its size.

use super::{StripError, be32};

/// The most tags a profile may have.
const MAX_TAGS: usize = 1024;

/// Empty multi-localised Unicode text: type, reserved, no records, record
/// size 12.
const EMPTY_MLUC: [u8; 16] = *b"mluc\0\0\0\0\0\0\0\0\0\0\0\x0c";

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
    let declared = usize::try_from(be32(p, 0)?).map_err(|_| StripError::Malformed)?;
    if declared < 132 || declared > p.len() || p.get(36..40) != Some(b"acsp") {
        return Err(StripError::Malformed);
    }
    let mut changed = false;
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
        if &sig == b"dmnd" || &sig == b"dmdd" {
            let mut empty = vec![0u8; size];
            if size >= EMPTY_MLUC.len() {
                empty[..EMPTY_MLUC.len()].copy_from_slice(&EMPTY_MLUC);
            }
            changed |= set(p, offset, &empty);
        }
    }
    Ok(changed)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A small invented profile with a date, device fields, a profile ID and
    /// both device description tags.
    pub(crate) fn profile() -> Vec<u8> {
        let mut p = vec![0u8; 132 + 12 * 3];
        p[24..36].copy_from_slice(b"\x07\xe6\x00\x01\x00\x02\x00\x03\x00\x04\x00\x05");
        p[36..40].copy_from_slice(b"acsp");
        p[48..56].copy_from_slice(b"EXMPCAM1");
        p[80..100].copy_from_slice(b"CRTRprofile-id-bytes");
        p[128..132].copy_from_slice(&3u32.to_be_bytes());
        let mut data = Vec::new();
        for (i, (sig, body)) in [
            (b"desc", &b"descDisplay colour"[..]),
            (b"dmnd", &b"mlucExampleCam maker"[..]),
            (b"dmdd", &b"mlucExampleCam model"[..]),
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
        // Idempotent.
        assert!(!scrub(&mut p).unwrap());
        let mut bad = before[..100].to_vec();
        assert_eq!(scrub(&mut bad), Err(StripError::Malformed));
    }
}
