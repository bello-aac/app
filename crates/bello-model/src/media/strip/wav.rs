// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! WAV (RIFF WAVE): the file is rebuilt from its `fmt `, `fact` and `data`
//! chunks.
//!
//! The format chunk is cut to its defined length: 16 bytes, or 18 plus the
//! extension its format tag defines (none for PCM, IEEE float, A-law and
//! mu-law, where any other extension is cut; 22 for WAVE_FORMAT_EXTENSIBLE;
//! the coefficient table for Microsoft ADPCM; 2 for IMA ADPCM and GSM 6.10;
//! 12 for MP3). Other format tags, or an extension of the wrong size, are
//! refused. `fact` is cut to its 4 bytes. Every other chunk goes: `LIST`
//! (including `INFO` with titles, artists, dates and software), `bext`
//! (broadcast origination, with names, dates and times), `iXML`, `axml`,
//! `cart`, `id3 ` and `ID3 `, `_PMX` (XMP), `DISP`, `cue `, `smpl` and
//! unknown chunks, and anything after the RIFF size.
//!
//! Refused: RF64 and BW64 files (larger than 4 GiB, with a `ds64` chunk), a
//! file without exactly one format chunk before exactly one data chunk, and
//! chunks that overrun the file.
//!
//! **Residual risk.** The sample data is copied unchanged, so bytes a crafted
//! file hides in the samples themselves survive.

use std::collections::BTreeSet;

use super::{Removed, StripError, le32, slice};

/// Chunks that hold tags: names, places, dates, software and devices.
const TAGS: &[&[u8; 4]] = &[
    b"LIST", b"bext", b"iXML", b"axml", b"cart", b"id3 ", b"ID3 ", b"_PMX", b"DISP", b"umid",
];

/// True if `b` starts like a WAV file.
pub(super) fn detect(b: &[u8]) -> bool {
    b.len() >= 12 && matches!(&b[0..4], b"RIFF" | b"RF64" | b"BW64") && &b[8..12] == b"WAVE"
}

/// How much of a format chunk to keep: 16 bytes, or 18 plus the extension
/// size its format defines. An extension a format doesn't define is cut
/// (PCM and the like) or refused (formats that need their exact extension).
fn fmt_len(chunk: &[u8]) -> Result<usize, StripError> {
    if chunk.len() < 16 {
        return Err(StripError::Malformed);
    }
    let le16 = |at: usize| {
        chunk
            .get(at..at + 2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
    };
    let tag = le16(0).ok_or(StripError::Malformed)?;
    let extension = le16(16);
    let expected = match tag {
        // PCM, IEEE float, A-law, mu-law: no extension.
        1 | 3 | 6 | 7 => {
            return Ok(if extension == Some(0) { 18 } else { 16 });
        }
        // WAVE_FORMAT_EXTENSIBLE.
        0xFFFE => 22,
        // Microsoft ADPCM: the coefficient count, then four bytes each.
        2 => 4 + 4 * usize::from(le16(20).ok_or(StripError::Malformed)?),
        // IMA ADPCM and GSM 6.10: samples per block.
        0x11 | 0x31 => 2,
        // MPEG layer III.
        0x55 => 12,
        _ => return Err(StripError::Unsupported),
    };
    if extension.map(usize::from) != Some(expected) || chunk.len() < 18 + expected {
        return Err(StripError::Unsupported);
    }
    Ok(18 + expected)
}

fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) -> Result<(), StripError> {
    let len = u32::try_from(data.len()).map_err(|_| StripError::Malformed)?;
    out.extend_from_slice(kind);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(0);
    }
    Ok(())
}

pub(super) fn strip(b: &[u8], removed: &mut BTreeSet<Removed>) -> Result<Vec<u8>, StripError> {
    if !detect(b) {
        return Err(StripError::Malformed);
    }
    if &b[0..4] != b"RIFF" {
        return Err(StripError::Unsupported);
    }
    let riff_end = usize::try_from(le32(b, 4)?)
        .ok()
        .and_then(|n| n.checked_add(8))
        .ok_or(StripError::Malformed)?;
    if riff_end > b.len() || riff_end < 12 {
        return Err(StripError::Malformed);
    }
    if riff_end < b.len() {
        removed.insert(Removed::TrailingData);
    }
    let (mut fmt, mut fact, mut data) = (None, None, None);
    let mut pos = 12;
    while pos < riff_end {
        let kind: [u8; 4] = slice(b, pos, 4)?
            .try_into()
            .map_err(|_| StripError::Malformed)?;
        let len = usize::try_from(le32(b, pos + 4)?).map_err(|_| StripError::Malformed)?;
        let body = pos + 8;
        let chunk = slice(b, body, len)?;
        if body + len > riff_end {
            return Err(StripError::Malformed);
        }
        let padded = body + len + len % 2;
        if len % 2 == 1 && b.get(body + len).is_some_and(|&p| p != 0) {
            removed.insert(Removed::Vendor);
        }
        match &kind {
            b"fmt " if fmt.is_none() && data.is_none() => {
                let defined = fmt_len(chunk)?;
                if defined < len {
                    removed.insert(Removed::Vendor);
                }
                fmt = Some(&chunk[..defined]);
            }
            b"fact" if fact.is_none() => {
                if len < 4 {
                    return Err(StripError::Malformed);
                }
                if len > 4 {
                    removed.insert(Removed::Vendor);
                }
                fact = Some(&chunk[..4]);
            }
            b"data" if fmt.is_some() && data.is_none() => data = Some(chunk),
            b"fmt " | b"fact" | b"data" | b"ds64" => return Err(StripError::Unsupported),
            k if TAGS.contains(&k) => {
                removed.insert(Removed::Tags);
            }
            _ => {
                removed.insert(Removed::Vendor);
            }
        }
        pos = padded.min(riff_end);
    }
    let (Some(fmt), Some(data)) = (fmt, data) else {
        return Err(StripError::Unsupported);
    };
    let mut body = Vec::with_capacity(data.len() + 64);
    body.extend_from_slice(b"WAVE");
    push_chunk(&mut body, b"fmt ", fmt)?;
    if let Some(fact) = fact {
        push_chunk(&mut body, b"fact", fact)?;
    }
    push_chunk(&mut body, b"data", data)?;
    let mut out = Vec::with_capacity(body.len() + 8);
    out.extend_from_slice(b"RIFF");
    let size = u32::try_from(body.len()).map_err(|_| StripError::Malformed)?;
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}
