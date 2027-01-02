// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Just enough Exif (a TIFF structure) to read the orientation tag and to
//! write a minimal block that holds nothing else.

/// The orientation tag in IFD0.
const ORIENTATION: u16 = 0x0112;
/// TIFF type SHORT.
const SHORT: u16 = 3;

/// The orientation, 1 to 8, in the IFD0 of the TIFF structure `tiff`, or
/// `None` if there is none or it is out of range.
pub(crate) fn orientation(tiff: &[u8]) -> Option<u16> {
    let big = match tiff.get(0..2)? {
        b"MM" => true,
        b"II" => false,
        _ => return None,
    };
    let u16_at = |at: usize| -> Option<u16> {
        let s = tiff.get(at..at.checked_add(2)?)?;
        Some(if big {
            u16::from_be_bytes([s[0], s[1]])
        } else {
            u16::from_le_bytes([s[0], s[1]])
        })
    };
    let u32_at = |at: usize| -> Option<u32> {
        let s = tiff.get(at..at.checked_add(4)?)?;
        let a = [s[0], s[1], s[2], s[3]];
        Some(if big {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        })
    };
    if u16_at(2)? != 42 {
        return None;
    }
    let ifd = usize::try_from(u32_at(4)?).ok()?;
    let count = usize::from(u16_at(ifd)?);
    for i in 0..count {
        let entry = ifd.checked_add(2)?.checked_add(i.checked_mul(12)?)?;
        if u16_at(entry)? == ORIENTATION {
            if u16_at(entry + 2)? != SHORT || u32_at(entry + 4)? != 1 {
                return None;
            }
            let value = u16_at(entry + 8)?;
            return (1..=8).contains(&value).then_some(value);
        }
    }
    None
}

/// A big-endian TIFF structure whose IFD0 holds only `orientation`.
pub(crate) fn minimal(orientation: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(26);
    out.extend_from_slice(b"MM\x00\x2a\x00\x00\x00\x08");
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ORIENTATION.to_be_bytes());
    out.extend_from_slice(&SHORT.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&orientation.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

/// A big-endian TIFF structure with an empty IFD0.
pub(crate) const EMPTY: [u8; 14] = *b"MM\x00\x2a\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00";

/// What a stripped file keeps of the TIFF structure `tiff`: the minimal
/// block for a non-default orientation, or nothing.
pub(crate) fn replacement(tiff: &[u8]) -> (Option<Vec<u8>>, u16) {
    match orientation(tiff) {
        Some(o) if o != 1 => (Some(minimal(o)), o),
        _ => (None, 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_round_trips() {
        for o in 1..=8 {
            assert_eq!(orientation(&minimal(o)), Some(o));
        }
        assert_eq!(orientation(&EMPTY), None);
        assert_eq!(orientation(b"MM\x00\x2a"), None);
        assert_eq!(orientation(b""), None);
        assert_eq!(orientation(&minimal(9)), None);
    }

    #[test]
    fn little_endian() {
        let mut t = b"II\x2a\x00\x08\x00\x00\x00\x01\x00".to_vec();
        t.extend_from_slice(&[0x12, 0x01, 3, 0, 1, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(orientation(&t), Some(6));
        assert_eq!(replacement(&t), (Some(minimal(6)), 6));
        // An offset past the end, or a huge count, is simply not found.
        let mut bad = t.clone();
        bad[4] = 0xff;
        assert_eq!(orientation(&bad), None);
        let mut many = t;
        many[8] = 0xff;
        many[9] = 0xff;
        assert_eq!(orientation(&many), Some(6));
    }
}
