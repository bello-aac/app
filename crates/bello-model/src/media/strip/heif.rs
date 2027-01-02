// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! HEIF, HEIC and AVIF (ISO/IEC 23008-12 on the ISO base media file format).
//!
//! Item data is addressed by absolute file offsets in `iloc`, so removing a
//! box would move every image after it. Instead the stripper keeps every box
//! in its size and place and overwrites metadata in place:
//!
//! - every `Exif` item becomes an Exif payload with an empty IFD0, every XMP
//!   item (`mime`, `application/rdf+xml`) and `xml ` box an empty XMP packet
//!   padded with spaces, and every other `mime` or `uri ` item, and `bxml`
//!   box, zeros;
//! - bytes of `mdat` and `idat` that no item refers to are zeroed, so data an
//!   editor left behind goes too;
//! - `free`, `skip` and `uuid` boxes are zeroed, and a `uuid` box (which can
//!   hold XMP) becomes a `free` box.
//!
//! Image items, properties (including orientation) and references are
//! unchanged. Anything the stripper can't account for gives
//! [`StripError::Unsupported`], and the import falls back to re-encoding:
//! image sequences (`moov`), other top-level or `meta` boxes, protected
//! items, item data in other files or built from other items, `infe`
//! versions before 2, and item data shared between an image and metadata.

use std::collections::BTreeSet;

use super::{ImageFormat, Removed, StripError, be16, be32, exif, slice};

/// An XMP packet with nothing in it; XML allows the trailing spaces that pad
/// it to the original length.
const EMPTY_XMP: &[u8] = b"<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"/>";

const AVIF_BRANDS: &[&[u8; 4]] = &[b"avif", b"avis"];
const HEIC_BRANDS: &[&[u8; 4]] = &[b"heic", b"heix", b"heim", b"heis", b"hevc", b"hevx"];
const HEIF_BRANDS: &[&[u8; 4]] = &[b"mif1", b"msf1", b"mif2"];

const META_CHILDREN: &[&[u8; 4]] = &[
    b"hdlr", b"pitm", b"iloc", b"iinf", b"iref", b"iprp", b"idat", b"dinf", b"grpl", b"xml ",
    b"bxml",
];

/// The format of a HEIF-family file, from its `ftyp` brands.
pub(super) fn detect(b: &[u8]) -> Option<ImageFormat> {
    if b.get(4..8) != Some(b"ftyp") {
        return None;
    }
    let size = usize::try_from(be32(b, 0).ok()?).ok()?;
    let ftyp = b.get(8..size.max(16).min(b.len()))?;
    let major: &[u8] = ftyp.get(0..4)?;
    let compatible: Vec<&[u8]> = ftyp
        .get(8..)?
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| &c[..])
        .collect();
    let has = |set: &[&[u8; 4]], brand: &[u8]| set.iter().any(|s| &s[..] == brand);
    for (set, format) in [
        (AVIF_BRANDS, ImageFormat::Avif),
        (HEIC_BRANDS, ImageFormat::Heic),
    ] {
        if has(set, major) {
            return Some(format);
        }
    }
    for (set, format) in [
        (AVIF_BRANDS, ImageFormat::Avif),
        (HEIC_BRANDS, ImageFormat::Heic),
        (HEIF_BRANDS, ImageFormat::Heif),
    ] {
        if has(set, major) || compatible.iter().any(|c| has(set, c)) {
            return Some(format);
        }
    }
    None
}

fn be64(b: &[u8], at: usize) -> Result<u64, StripError> {
    let s = slice(b, at, 8)?;
    Ok(u64::from_be_bytes(
        s.try_into().map_err(|_| StripError::Malformed)?,
    ))
}

fn usize_of(n: u64) -> Result<usize, StripError> {
    usize::try_from(n).map_err(|_| StripError::Malformed)
}

/// One box: its type, where it starts, where its payload starts and where it
/// ends.
#[derive(Clone, Copy, Debug)]
struct BoxRef {
    kind: [u8; 4],
    start: usize,
    body: usize,
    end: usize,
}

fn boxes(b: &[u8], start: usize, end: usize) -> Result<Vec<BoxRef>, StripError> {
    let mut out = Vec::new();
    let mut pos = start;
    while pos < end {
        let size32 = be32(b, pos)?;
        let kind: [u8; 4] = slice(b, pos + 4, 4)?
            .try_into()
            .map_err(|_| StripError::Malformed)?;
        let (size, header) = match size32 {
            1 => (usize_of(be64(b, pos + 8)?)?, 16),
            0 => (end - pos, 8),
            n => (usize_of(u64::from(n))?, 8),
        };
        let box_end = pos.checked_add(size).ok_or(StripError::Malformed)?;
        if size < header || box_end > end {
            return Err(StripError::Malformed);
        }
        out.push(BoxRef {
            kind,
            start: pos,
            body: pos + header,
            end: box_end,
        });
        pos = box_end;
    }
    Ok(out)
}

/// A NUL-terminated string starting at `at`, before `end`; returns it and
/// the position after the NUL.
fn c_string(b: &[u8], at: usize, end: usize) -> Result<(&[u8], usize), StripError> {
    let region = b.get(at..end).ok_or(StripError::Malformed)?;
    let n = region
        .iter()
        .position(|&c| c == 0)
        .ok_or(StripError::Malformed)?;
    Ok((&region[..n], at + n + 1))
}

/// What an item holds, for stripping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ItemKind {
    Image,
    Exif,
    Xmp,
    OtherMetadata,
}

fn item_kinds(b: &[u8], iinf: &BoxRef) -> Result<Vec<(u32, ItemKind)>, StripError> {
    let version = *b.get(iinf.body).ok_or(StripError::Malformed)?;
    let first = iinf.body + 4 + if version == 0 { 2 } else { 4 };
    let mut out = Vec::new();
    for infe in boxes(b, first, iinf.end)? {
        if &infe.kind != b"infe" {
            continue;
        }
        let v = *b.get(infe.body).ok_or(StripError::Malformed)?;
        if v < 2 {
            return Err(StripError::Unsupported);
        }
        let mut q = infe.body + 4;
        let id = if v == 2 {
            q += 2;
            u32::from(be16(b, q - 2)?)
        } else {
            q += 4;
            be32(b, q - 4)?
        };
        if be16(b, q)? != 0 {
            // Protected item.
            return Err(StripError::Unsupported);
        }
        let item_type = slice(b, q + 2, 4)?;
        let (_name, after) = c_string(b, q + 6, infe.end)?;
        let kind = match item_type {
            b"Exif" => ItemKind::Exif,
            b"mime" => {
                let (content_type, _) = c_string(b, after, infe.end)?;
                if content_type == b"application/rdf+xml" {
                    ItemKind::Xmp
                } else {
                    ItemKind::OtherMetadata
                }
            }
            b"uri " => ItemKind::OtherMetadata,
            _ => ItemKind::Image,
        };
        out.push((id, kind));
    }
    Ok(out)
}

/// Byte ranges `[start, end)` of the file.
type Extents = Vec<(usize, usize)>;

/// Item extents as absolute byte ranges of the file, by item id.
fn item_extents(
    b: &[u8],
    iloc: &BoxRef,
    idat: Option<&BoxRef>,
) -> Result<Vec<(u32, Extents)>, StripError> {
    let version = *b.get(iloc.body).ok_or(StripError::Malformed)?;
    if version > 2 {
        return Err(StripError::Unsupported);
    }
    let mut p = iloc.body + 4;
    let sizes = slice(b, p, 2)?;
    let offset_size = sizes[0] >> 4;
    let length_size = sizes[0] & 0x0F;
    let base_offset_size = sizes[1] >> 4;
    let index_size = if version >= 1 { sizes[1] & 0x0F } else { 0 };
    for s in [offset_size, length_size, base_offset_size, index_size] {
        if !matches!(s, 0 | 4 | 8) {
            return Err(StripError::Malformed);
        }
    }
    p += 2;
    let read = |p: &mut usize, size: u8| -> Result<u64, StripError> {
        let v = match size {
            0 => 0,
            4 => u64::from(be32(b, *p)?),
            _ => be64(b, *p)?,
        };
        *p += usize::from(size);
        Ok(v)
    };
    let count = if version < 2 {
        p += 2;
        u32::from(be16(b, p - 2)?)
    } else {
        p += 4;
        be32(b, p - 4)?
    };
    let mut out = Vec::new();
    for _ in 0..count {
        let id = if version < 2 {
            p += 2;
            u32::from(be16(b, p - 2)?)
        } else {
            p += 4;
            be32(b, p - 4)?
        };
        let method = if version >= 1 {
            p += 2;
            be16(b, p - 2)? & 0x0F
        } else {
            0
        };
        let data_reference = be16(b, p)?;
        p += 2;
        let base = read(&mut p, base_offset_size)?;
        let extent_count = be16(b, p)?;
        p += 2;
        if data_reference != 0 || method > 1 {
            return Err(StripError::Unsupported);
        }
        let (origin, limit) = match method {
            0 => (0, b.len()),
            _ => {
                let idat = idat.ok_or(StripError::Malformed)?;
                (idat.body, idat.end)
            }
        };
        let mut extents = Vec::new();
        for _ in 0..extent_count {
            p += usize::from(index_size);
            let offset = read(&mut p, offset_size)?;
            let len = usize_of(read(&mut p, length_size)?)?;
            if len == 0 {
                return Err(StripError::Unsupported);
            }
            let start = origin
                .checked_add(usize_of(
                    base.checked_add(offset).ok_or(StripError::Malformed)?,
                )?)
                .ok_or(StripError::Malformed)?;
            let end = start.checked_add(len).ok_or(StripError::Malformed)?;
            if end > limit {
                return Err(StripError::Malformed);
            }
            extents.push((start, end));
        }
        if p > iloc.end {
            return Err(StripError::Malformed);
        }
        out.push((id, extents));
    }
    Ok(out)
}

fn overlaps(a: (usize, usize), b: (usize, usize)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

fn inside(r: (usize, usize), region: (usize, usize)) -> bool {
    region.0 <= r.0 && r.1 <= region.1
}

/// Writes `payload`, padded with `fill` (or all `fill` if it doesn't fit),
/// across `extents` of `out`. Returns true if anything changed.
fn overwrite(out: &mut [u8], extents: &[(usize, usize)], payload: &[u8], fill: u8) -> bool {
    let total: usize = extents.iter().map(|(s, e)| e - s).sum();
    let mut data = if payload.len() <= total {
        payload.to_vec()
    } else {
        Vec::new()
    };
    data.resize(total, fill);
    let mut changed = false;
    let mut i = 0;
    for &(s, e) in extents {
        let n = e - s;
        if out[s..e] != data[i..i + n] {
            out[s..e].copy_from_slice(&data[i..i + n]);
            changed = true;
        }
        i += n;
    }
    changed
}

fn zero(out: &mut [u8], start: usize, end: usize) -> bool {
    let region = &mut out[start..end];
    if region.iter().all(|&c| c == 0) {
        return false;
    }
    region.fill(0);
    true
}

pub(super) fn strip(b: &[u8], removed: &mut BTreeSet<Removed>) -> Result<Vec<u8>, StripError> {
    let top = boxes(b, 0, b.len())?;
    if top.first().map(|x| &x.kind) != Some(b"ftyp") {
        return Err(StripError::Malformed);
    }
    let mut meta = None;
    let mut data_boxes = Vec::new();
    let mut spare = Vec::new();
    for x in &top[1..] {
        match &x.kind {
            b"meta" if meta.is_none() => meta = Some(*x),
            b"mdat" => data_boxes.push((x.body, x.end)),
            b"free" | b"skip" | b"uuid" => spare.push(*x),
            _ => return Err(StripError::Unsupported),
        }
    }
    let meta = meta.ok_or(StripError::Malformed)?;
    let children = boxes(b, meta.body + 4, meta.end)?;
    let find = |kind: &[u8; 4]| children.iter().find(|c| &c.kind == kind);
    for c in &children {
        if !META_CHILDREN.contains(&&c.kind) {
            return Err(StripError::Unsupported);
        }
    }
    let hdlr = find(b"hdlr").ok_or(StripError::Malformed)?;
    if slice(b, hdlr.body + 8, 4)? != b"pict" {
        return Err(StripError::Unsupported);
    }
    let iinf = find(b"iinf").ok_or(StripError::Malformed)?;
    let iloc = find(b"iloc").ok_or(StripError::Malformed)?;
    let idat = find(b"idat");
    if let Some(idat) = idat {
        data_boxes.push((idat.body, idat.end));
    }
    let kinds = item_kinds(b, iinf)?;
    let extents = item_extents(b, iloc, idat)?;
    let kind_of = |id: u32| {
        kinds
            .iter()
            .find(|(i, _)| *i == id)
            .map_or(ItemKind::Image, |(_, k)| *k)
    };

    let mut kept = Vec::new();
    let mut metadata = Vec::new();
    for (id, list) in &extents {
        match kind_of(*id) {
            ItemKind::Image => kept.extend(list.iter().copied()),
            kind => metadata.push((kind, list.clone())),
        }
    }
    for (_, list) in &metadata {
        for r in list {
            if kept.iter().any(|k| overlaps(*k, *r)) {
                return Err(StripError::Unsupported);
            }
            if !data_boxes.iter().any(|d| inside(*r, *d)) {
                return Err(StripError::Unsupported);
            }
        }
    }
    for s in &spare {
        if kept.iter().any(|k| overlaps(*k, (s.start, s.end))) {
            return Err(StripError::Unsupported);
        }
    }

    let mut out = b.to_vec();
    // Metadata items.
    let mut empty_exif = vec![0u8; 4];
    empty_exif.extend_from_slice(&exif::EMPTY);
    for (kind, list) in &metadata {
        let (payload, fill, what): (&[u8], u8, Removed) = match kind {
            ItemKind::Exif => (&empty_exif, 0, Removed::Exif),
            ItemKind::Xmp => (EMPTY_XMP, b' ', Removed::Xmp),
            _ => (&[], 0, Removed::Vendor),
        };
        if overwrite(&mut out, list, payload, fill) {
            removed.insert(what);
        }
    }
    // XML boxes in `meta`, after their version and flags.
    for c in &children {
        let body = c.body + 4;
        if body > c.end {
            return Err(StripError::Malformed);
        }
        let changed = match &c.kind {
            b"xml " => overwrite(&mut out, &[(body, c.end)], EMPTY_XMP, b' '),
            b"bxml" => zero(&mut out, body, c.end),
            _ => false,
        };
        if changed {
            removed.insert(if &c.kind == b"xml " {
                Removed::Xmp
            } else {
                Removed::Vendor
            });
        }
    }
    // Bytes of `mdat` and `idat` that no item refers to.
    let mut used: Vec<(usize, usize)> = kept;
    used.extend(metadata.iter().flat_map(|(_, l)| l.iter().copied()));
    used.sort_unstable();
    for &(start, end) in &data_boxes {
        let mut at = start;
        for &(s, e) in used.iter().filter(|r| inside(**r, (start, end))) {
            if s > at && zero(&mut out, at, s) {
                removed.insert(Removed::UnreferencedData);
            }
            at = at.max(e);
        }
        if at < end && zero(&mut out, at, end) {
            removed.insert(Removed::UnreferencedData);
        }
    }
    // Spare boxes.
    for s in &spare {
        if &s.kind == b"uuid" {
            out[s.start + 4..s.start + 8].copy_from_slice(b"free");
            zero(&mut out, s.body, s.end);
            removed.insert(Removed::Vendor);
        } else if zero(&mut out, s.body, s.end) {
            removed.insert(Removed::UnreferencedData);
        }
    }
    Ok(out)
}
