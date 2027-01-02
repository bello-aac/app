// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! PNG and APNG: chunks are copied or dropped.

use std::collections::BTreeSet;

use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;

use super::{Removed, StripError, be32, exif, icc, slice};

pub(super) const SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

/// Critical chunks: anything else critical can't be dropped safely, so the
/// file is refused.
const CRITICAL: &[&[u8; 4]] = &[b"IHDR", b"PLTE", b"IDAT", b"IEND"];

/// Ancillary chunks needed to show the image as intended (iCCP is rewritten).
const KEPT: &[&[u8; 4]] = &[
    b"tRNS", b"cHRM", b"gAMA", b"sBIT", b"sRGB", b"cICP", b"mDCV", b"mDCv", b"cLLI", b"cLLi",
    b"bKGD", b"hIST", b"pHYs", b"acTL", b"fcTL", b"fdAT",
];

/// The name every kept ICC profile gets.
const ICC_NAME: &[u8] = b"ICC profile";

/// The largest decompressed ICC profile read.
const MAX_ICC: u64 = 4 << 20;

fn critical(kind: &[u8]) -> bool {
    kind[0] & 0x20 == 0
}

/// The iCCP chunk data with a fixed name and a scrubbed profile, or `None`
/// if it is already so.
fn iccp(data: &[u8]) -> Result<Option<Vec<u8>>, StripError> {
    let nul = data
        .iter()
        .position(|&c| c == 0)
        .ok_or(StripError::Malformed)?;
    let (name, rest) = (&data[..nul], &data[nul + 1..]);
    // Compression method 0 (zlib), then the compressed profile.
    let (&method, compressed) = rest.split_first().ok_or(StripError::Malformed)?;
    if method != 0 {
        return Err(StripError::Malformed);
    }
    let mut profile = Vec::new();
    let mut decoder = ZlibDecoder::new(compressed);
    (&mut decoder)
        .take(MAX_ICC + 1)
        .read_to_end(&mut profile)
        .map_err(|_| StripError::Malformed)?;
    if profile.len() as u64 > MAX_ICC {
        return Err(StripError::Malformed);
    }
    // Bytes after the zlib stream are rewritten away.
    let consumed_all = decoder.total_in() == compressed.len() as u64;
    let scrubbed = icc::scrub(&mut profile)?;
    let declared = icc::declared_len(&profile)?;
    let cut = declared != profile.len();
    profile.truncate(declared);
    if !scrubbed && !cut && consumed_all && name == ICC_NAME {
        return Ok(None);
    }
    let mut out = ICC_NAME.to_vec();
    out.extend_from_slice(&[0, 0]);
    let mut encoder = ZlibEncoder::new(out, Compression::default());
    encoder
        .write_all(&profile)
        .map_err(|_| StripError::Malformed)?;
    encoder
        .finish()
        .map(Some)
        .map_err(|_| StripError::Malformed)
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
            b"iCCP" => match iccp(data)? {
                None => out.extend_from_slice(raw),
                Some(new) => {
                    removed.insert(Removed::Vendor);
                    push_chunk(&mut out, b"iCCP", &new)?;
                }
            },
            k if CRITICAL.contains(&k) || KEPT.contains(&k) => out.extend_from_slice(raw),
            k if critical(k) => return Err(StripError::Unsupported),
            _ => {
                removed.insert(Removed::Vendor);
            }
        }
        pos = end;
    }
    Ok((out, orientation.unwrap_or(1)))
}
