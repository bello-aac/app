// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! WebP: RIFF chunks are copied or dropped, the VP8X flags and the RIFF size
//! are rewritten to match.

use std::collections::BTreeSet;

use super::{Removed, StripError, exif, icc, le32, slice};

/// Image chunks kept at the top level. ANIM (exactly 6 bytes) and ICCP
/// (scrubbed) are kept only in extended files.
const KEPT: &[&[u8; 4]] = &[b"VP8 ", b"VP8L", b"ALPH", b"ANMF"];

/// The size of an ANIM chunk: background colour and loop count.
const ANIM_LEN: usize = 6;
/// Chunks kept inside an animation frame.
const FRAME_KEPT: &[&[u8; 4]] = &[b"VP8 ", b"VP8L", b"ALPH"];
/// Bytes of an ANMF header before its sub-chunks.
const ANMF_HEADER: usize = 16;

const FLAG_EXIF: u8 = 0x08;
const FLAG_XMP: u8 = 0x04;

/// One RIFF chunk: its FourCC, its data and the whole chunk with padding.
struct Chunk<'a> {
    kind: [u8; 4],
    data: &'a [u8],
    raw: &'a [u8],
}

fn chunks(b: &[u8]) -> Result<Vec<Chunk<'_>>, StripError> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < b.len() {
        let kind: [u8; 4] = slice(b, pos, 4)?
            .try_into()
            .map_err(|_| StripError::Malformed)?;
        let len = usize::try_from(le32(b, pos + 4)?).map_err(|_| StripError::Malformed)?;
        let data = slice(b, pos + 8, len)?;
        let padded = len + (len & 1);
        let end = pos + 8 + padded;
        if end > b.len() {
            return Err(StripError::Malformed);
        }
        out.push(Chunk {
            kind,
            data,
            raw: &b[pos..end],
        });
        pos = end;
    }
    Ok(out)
}

fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) -> Result<(), StripError> {
    let len = u32::try_from(data.len()).map_err(|_| StripError::Malformed)?;
    out.extend_from_slice(kind);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    if data.len() & 1 == 1 {
        out.push(0);
    }
    Ok(())
}

fn strip_frame(chunk: &Chunk<'_>, removed: &mut BTreeSet<Removed>) -> Result<Vec<u8>, StripError> {
    let header = slice(chunk.data, 0, ANMF_HEADER)?;
    let mut data = header.to_vec();
    let mut changed = false;
    for sub in chunks(&chunk.data[ANMF_HEADER..])? {
        if FRAME_KEPT.contains(&&sub.kind) {
            data.extend_from_slice(sub.raw);
        } else {
            changed = true;
            removed.insert(Removed::Vendor);
        }
    }
    if !changed {
        return Ok(chunk.raw.to_vec());
    }
    let mut out = Vec::new();
    push_chunk(&mut out, b"ANMF", &data)?;
    Ok(out)
}

pub(super) fn strip(
    b: &[u8],
    removed: &mut BTreeSet<Removed>,
) -> Result<(Vec<u8>, u16), StripError> {
    if b.get(0..4) != Some(b"RIFF") || b.get(8..12) != Some(b"WEBP") {
        return Err(StripError::Malformed);
    }
    let size = usize::try_from(le32(b, 4)?).map_err(|_| StripError::Malformed)?;
    let riff_end = size.checked_add(8).ok_or(StripError::Malformed)?;
    if riff_end > b.len() || size < 4 {
        return Err(StripError::Malformed);
    }
    if riff_end < b.len() {
        removed.insert(Removed::TrailingData);
    }
    let list = chunks(&b[12..riff_end])?;
    let extended = list.first().is_some_and(|c| &c.kind == b"VP8X");
    if !list
        .iter()
        .any(|c| matches!(&c.kind, b"VP8 " | b"VP8L" | b"ANMF"))
    {
        return Err(StripError::Malformed);
    }
    let mut body = Vec::with_capacity(riff_end);
    let mut orientation = None;
    let mut kept_exif = false;
    let mut flags_at = None;
    for c in &list {
        match &c.kind {
            b"VP8X" if extended && flags_at.is_none() => {
                if c.data.len() != 10 {
                    return Err(StripError::Malformed);
                }
                flags_at = Some(body.len() + 8);
                body.extend_from_slice(c.raw);
            }
            b"ANMF" => body.extend_from_slice(&strip_frame(c, removed)?),
            b"EXIF" if extended && orientation.is_none() => {
                let tiff = c.data.strip_prefix(b"Exif\0\0").unwrap_or(c.data);
                let (kept, o) = exif::replacement(tiff);
                orientation = Some(o);
                match kept {
                    Some(new) if new == c.data => {
                        kept_exif = true;
                        body.extend_from_slice(c.raw);
                    }
                    Some(new) => {
                        kept_exif = true;
                        removed.insert(Removed::Exif);
                        push_chunk(&mut body, b"EXIF", &new)?;
                    }
                    None => {
                        removed.insert(Removed::Exif);
                    }
                }
            }
            b"EXIF" => {
                removed.insert(Removed::Exif);
            }
            b"XMP " => {
                removed.insert(Removed::Xmp);
            }
            b"ANIM" if extended && c.data.len() == ANIM_LEN => body.extend_from_slice(c.raw),
            b"ICCP" if extended => {
                let mut profile = c.data.to_vec();
                let scrubbed = icc::scrub(&mut profile)?;
                let declared = icc::declared_len(&profile)?;
                let cut = declared != profile.len();
                profile.truncate(declared);
                if scrubbed || cut {
                    removed.insert(Removed::Vendor);
                    push_chunk(&mut body, b"ICCP", &profile)?;
                } else {
                    body.extend_from_slice(c.raw);
                }
            }
            k if KEPT.contains(&k) => body.extend_from_slice(c.raw),
            _ => {
                removed.insert(Removed::Vendor);
            }
        }
    }
    if let Some(at) = flags_at {
        let old = body[at];
        let mut flags = old & !(FLAG_EXIF | FLAG_XMP);
        if kept_exif {
            flags |= FLAG_EXIF;
        }
        if flags != old {
            removed.insert(if old & FLAG_XMP != 0 {
                Removed::Xmp
            } else {
                Removed::Exif
            });
            body[at] = flags;
        }
    }
    let size = u32::try_from(body.len() + 4).map_err(|_| StripError::Malformed)?;
    let mut out = Vec::with_capacity(body.len() + 12);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(&body);
    Ok((out, orientation.unwrap_or(1)))
}
