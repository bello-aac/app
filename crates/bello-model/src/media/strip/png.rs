// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! PNG and APNG: chunks are copied or dropped.

use std::collections::BTreeSet;

use super::{Removed, StripError, be32, exif, slice};

pub(super) const SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

/// Ancillary chunks needed to show the image as intended.
const KEPT: &[&[u8; 4]] = &[
    b"tRNS", b"cHRM", b"gAMA", b"iCCP", b"sBIT", b"sRGB", b"cICP", b"mDCV", b"mDCv", b"cLLI",
    b"cLLi", b"bKGD", b"hIST", b"pHYs", b"acTL", b"fcTL", b"fdAT",
];

fn critical(kind: &[u8]) -> bool {
    kind[0] & 0x20 == 0
}

fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) -> Result<(), StripError> {
    let len = u32::try_from(data.len()).map_err(|_| StripError::Malformed)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc = crc32fast::Hasher::new();
    crc.update(kind);
    crc.update(data);
    out.extend_from_slice(&crc.finalize().to_be_bytes());
    Ok(())
}

pub(super) fn strip(
    b: &[u8],
    removed: &mut BTreeSet<Removed>,
) -> Result<(Vec<u8>, u16), StripError> {
    if !b.starts_with(SIGNATURE) {
        return Err(StripError::Malformed);
    }
    let mut out = Vec::with_capacity(b.len());
    out.extend_from_slice(SIGNATURE);
    let mut pos = SIGNATURE.len();
    let mut first = true;
    let mut orientation = None;
    loop {
        let len = usize::try_from(be32(b, pos)?).map_err(|_| StripError::Malformed)?;
        if len > 0x7FFF_FFFF {
            return Err(StripError::Malformed);
        }
        let kind: [u8; 4] = slice(b, pos + 4, 4)?
            .try_into()
            .map_err(|_| StripError::Malformed)?;
        if !kind.iter().all(u8::is_ascii_alphabetic) {
            return Err(StripError::Malformed);
        }
        let data = slice(b, pos + 8, len)?;
        let end = pos + 12 + len;
        slice(b, pos + 8 + len, 4)?;
        if first && &kind != b"IHDR" {
            return Err(StripError::Malformed);
        }
        first = false;
        let raw = &b[pos..end];
        match &kind {
            b"IEND" => {
                out.extend_from_slice(raw);
                if end < b.len() {
                    removed.insert(Removed::TrailingData);
                }
                break;
            }
            b"eXIf" => {
                if orientation.is_some() {
                    removed.insert(Removed::Exif);
                } else {
                    let (kept, o) = exif::replacement(data);
                    orientation = Some(o);
                    match kept {
                        Some(tiff) if tiff == data => out.extend_from_slice(raw),
                        Some(tiff) => {
                            removed.insert(Removed::Exif);
                            push_chunk(&mut out, b"eXIf", &tiff)?;
                        }
                        None => {
                            removed.insert(Removed::Exif);
                        }
                    }
                }
            }
            b"iTXt" if data.starts_with(b"XML:com.adobe.xmp\0") => {
                removed.insert(Removed::Xmp);
            }
            b"tEXt" | b"zTXt" | b"iTXt" => {
                removed.insert(Removed::Text);
            }
            b"tIME" => {
                removed.insert(Removed::Timestamp);
            }
            k if critical(k) || KEPT.contains(&k) => out.extend_from_slice(raw),
            _ => {
                removed.insert(Removed::Vendor);
            }
        }
        pos = end;
    }
    Ok((out, orientation.unwrap_or(1)))
}
