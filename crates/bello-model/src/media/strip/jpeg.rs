// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! JPEG: segments are copied or dropped; scans are copied unchanged.

use std::collections::BTreeSet;

use super::{Removed, StripError, be16, exif, icc, slice};

const EXIF: &[u8] = b"Exif\0\0";
const XMP: &[u8] = b"http://ns.adobe.com/xap/1.0/\0";
const XMP_EXTENDED: &[u8] = b"http://ns.adobe.com/xmp/extension/\0";
const JFIF: &[u8] = b"JFIF\0";
/// A JFIF APP0 body without a thumbnail: identifier, version, units,
/// densities, and zero thumbnail width and height.
const JFIF_LEN: usize = 14;
const ICC: &[u8] = b"ICC_PROFILE\0";
const ADOBE: &[u8] = b"Adobe";

const SOI: u8 = 0xD8;
const EOI: u8 = 0xD9;
const SOS: u8 = 0xDA;
const APP0: u8 = 0xE0;
const APP1: u8 = 0xE1;
const APP2: u8 = 0xE2;
const APP13: u8 = 0xED;
const APP14: u8 = 0xEE;
const COM: u8 = 0xFE;

/// Adobe APP14 body: identifier, version, two flag words and the colour
/// transform. Anything after it is dropped.
const ADOBE_LEN: usize = 12;

/// Frame, table and restart markers needed to decode: SOF0 to SOF15 except
/// the reserved 0xC8 (DHT 0xC4 and DAC 0xCC among them), DNL, DQT, DRI, DHP
/// and EXP.
fn decoding(marker: u8) -> bool {
    matches!(marker, 0xC0..=0xCF if marker != 0xC8) || matches!(marker, 0xDB..=0xDF)
}

fn standalone(marker: u8) -> bool {
    (0xD0..=0xD7).contains(&marker) || marker == 0x01
}

fn push_segment(out: &mut Vec<u8>, marker: u8, body: &[u8]) -> Result<(), StripError> {
    let len = u16::try_from(body.len() + 2).map_err(|_| StripError::Malformed)?;
    out.extend_from_slice(&[0xFF, marker]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(())
}

pub(super) fn strip(
    b: &[u8],
    removed: &mut BTreeSet<Removed>,
) -> Result<(Vec<u8>, u16), StripError> {
    if b.get(0..2) != Some(&[0xFF, SOI]) {
        return Err(StripError::Malformed);
    }
    let mut out = Vec::with_capacity(b.len());
    out.extend_from_slice(&[0xFF, SOI]);
    let mut pos = 2;
    let mut orientation = None;
    // ICC segments: (sequence number, count, where their data sits in out).
    let mut icc_parts: Vec<(u8, u8, usize, usize)> = Vec::new();
    loop {
        if b.get(pos) != Some(&0xFF) {
            return Err(StripError::Malformed);
        }
        // Kept segments are copied from here, with any fill bytes.
        let seg_start = pos;
        // Fill bytes before a marker.
        while b.get(pos) == Some(&0xFF) {
            pos += 1;
        }
        let marker = *b.get(pos).ok_or(StripError::Malformed)?;
        pos += 1;
        if marker == EOI {
            out.extend_from_slice(&b[seg_start..pos]);
            if pos < b.len() {
                removed.insert(Removed::TrailingData);
            }
            break;
        }
        if standalone(marker) {
            out.extend_from_slice(&b[seg_start..pos]);
            continue;
        }
        if marker == SOI || marker == 0x00 {
            return Err(StripError::Malformed);
        }
        let len = usize::from(be16(b, pos)?);
        if len < 2 {
            return Err(StripError::Malformed);
        }
        let body = slice(b, pos + 2, len - 2)?;
        let segment_end = pos + len;
        match marker {
            APP0 if body.starts_with(JFIF) && body.len() >= JFIF_LEN => {
                let mut kept = body[..JFIF_LEN].to_vec();
                kept[12] = 0;
                kept[13] = 0;
                if kept == body {
                    out.extend_from_slice(&b[seg_start..segment_end]);
                } else {
                    removed.insert(Removed::Thumbnail);
                    push_segment(&mut out, APP0, &kept)?;
                }
            }
            APP0 if body.starts_with(b"JFXX") => {
                removed.insert(Removed::Thumbnail);
            }
            APP1 if body.starts_with(EXIF) => {
                if orientation.is_some() {
                    // A second Exif block is dropped whatever it holds.
                    removed.insert(Removed::Exif);
                } else {
                    let (kept, o) = exif::replacement(&body[EXIF.len()..]);
                    orientation = Some(o);
                    match kept {
                        Some(tiff) => {
                            let mut new = EXIF.to_vec();
                            new.extend_from_slice(&tiff);
                            if new == body {
                                out.extend_from_slice(&b[seg_start..segment_end]);
                            } else {
                                removed.insert(Removed::Exif);
                                push_segment(&mut out, APP1, &new)?;
                            }
                        }
                        None => {
                            removed.insert(Removed::Exif);
                        }
                    }
                }
            }
            APP1 if body.starts_with(XMP) || body.starts_with(XMP_EXTENDED) => {
                removed.insert(Removed::Xmp);
            }
            APP2 if body.starts_with(ICC) && body.len() > ICC.len() + 2 => {
                out.extend_from_slice(&b[seg_start..segment_end]);
                let data_len = body.len() - ICC.len() - 2;
                icc_parts.push((
                    body[ICC.len()],
                    body[ICC.len() + 1],
                    out.len() - data_len,
                    data_len,
                ));
            }
            APP13 => {
                removed.insert(Removed::Iptc);
            }
            APP14 if body.starts_with(ADOBE) && body.len() >= ADOBE_LEN => {
                if body.len() == ADOBE_LEN {
                    out.extend_from_slice(&b[seg_start..segment_end]);
                } else {
                    removed.insert(Removed::Vendor);
                    push_segment(&mut out, APP14, &body[..ADOBE_LEN])?;
                }
            }
            0xE0..=0xEF => {
                removed.insert(Removed::Vendor);
            }
            COM => {
                removed.insert(Removed::Comment);
            }
            SOS => {
                out.extend_from_slice(&b[seg_start..segment_end]);
                // Entropy-coded data runs to the next marker that isn't a
                // stuffed zero or a restart marker.
                let mut i = segment_end;
                loop {
                    let Some(&byte) = b.get(i) else {
                        return Err(StripError::Malformed);
                    };
                    if byte == 0xFF {
                        let next = *b.get(i + 1).ok_or(StripError::Malformed)?;
                        if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                            i += 2;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
                out.extend_from_slice(&b[segment_end..i]);
                pos = i;
                continue;
            }
            m if decoding(m) => out.extend_from_slice(&b[seg_start..segment_end]),
            _ => {
                removed.insert(Removed::Vendor);
            }
        }
        pos = segment_end;
    }
    scrub_icc(&mut out, icc_parts, removed)?;
    Ok((out, orientation.unwrap_or(1)))
}

/// Scrubs an ICC profile split across APP2 segments, in place in `out`.
fn scrub_icc(
    out: &mut [u8],
    mut parts: Vec<(u8, u8, usize, usize)>,
    removed: &mut BTreeSet<Removed>,
) -> Result<(), StripError> {
    if parts.is_empty() {
        return Ok(());
    }
    parts.sort_by_key(|p| p.0);
    let count = parts[0].1;
    if usize::from(count) != parts.len()
        || parts
            .iter()
            .enumerate()
            .any(|(i, p)| usize::from(p.0) != i + 1 || p.1 != count)
    {
        return Err(StripError::Malformed);
    }
    let mut profile: Vec<u8> = parts
        .iter()
        .flat_map(|&(_, _, at, len)| out[at..at + len].iter().copied())
        .collect();
    if icc::scrub(&mut profile)? {
        removed.insert(Removed::Vendor);
        let mut i = 0;
        for &(_, _, at, len) in &parts {
            out[at..at + len].copy_from_slice(&profile[i..i + len]);
            i += len;
        }
    }
    Ok(())
}
