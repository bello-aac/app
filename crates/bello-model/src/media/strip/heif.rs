// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! HEIF, HEIC and AVIF (ISO/IEC 23008-12 on the ISO base media file format).
//!
//! Item data is addressed by absolute file offsets in `iloc`, so removing a
//! box would move every image after it. Instead the stripper keeps every box
//! in its size and place and overwrites metadata in place. It works from
//! allow-lists: every box, item type and property it keeps is one it knows
//! to hold only image data, structure or colour, and anything else gives
//! [`StripError::Unsupported`], so the import falls back to re-encoding.
//!
//! Overwritten in place:
//!
//! - every `Exif` item becomes an Exif payload with an empty IFD0, every XMP
//!   item (`mime`, `application/rdf+xml`) and `xml ` box an empty XMP packet
//!   padded with spaces, and every other `mime` or `uri ` item, and `bxml`
//!   box, zeros;
//! - the `hdlr` name and every item name are zeroed, and ICC profiles in
//!   `colr` properties are scrubbed ([`super::icc`]);
//! - bytes of `mdat` and `idat` that no item refers to are zeroed, so data an
//!   editor left behind goes too;
//! - `free`, `skip` and `uuid` boxes are zeroed, and a `uuid` box (which can
//!   hold XMP) becomes a `free` box.
//!
//! Kept as they are: image items ([`IMAGE_ITEMS`]), the item properties in
//! [`PROPERTIES`] (including orientation, `irot` and `imir`), item
//! references and associations, which hold only ids and indexes.
//!
//! Refused, so the import re-encodes: image sequences (`moov`) and other
//! top-level or `meta` boxes, other item types, items without an `infe`
//! entry, other boxes in `iinf`, `iprp` or `ipco`, protected items, item
//! data in other files (a `dref` entry that isn't self-contained) or built
//! from other items, `infe` versions before 2, references or groups with
//! extra data, item data shared between an image and metadata, and more than
//! [`MAX_EXTENTS`] extents.
//!
//! **Residual risk.** Allowed boxes are kept whole, so bytes a crafted file
//! puts after a box's defined fields (inside `ispe`, `pixi`, `auxC` and the
//! like), and SEI messages in an `hvcC` parameter-set array, survive. Camera
//! and phone files don't carry metadata there; closing these covert channels
//! would mean parsing every property exactly, which stripping doesn't
//! attempt. The same holds for ICC tags other than those [`super::icc`]
//! empties.

use std::collections::{BTreeSet, HashMap};

use super::{ImageFormat, Removed, StripError, be16, be32, exif, icc, slice};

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

/// Item types that hold coded image data or derive an image from others.
pub(super) const IMAGE_ITEMS: &[&[u8; 4]] = &[b"hvc1", b"av01", b"grid", b"iden", b"iovl", b"tmap"];

/// Item types that hold metadata, overwritten in place.
const METADATA_ITEMS: &[&[u8; 4]] = &[b"Exif", b"mime", b"uri "];

/// Item properties that describe coding, geometry or colour.
pub(super) const PROPERTIES: &[&[u8; 4]] = &[
    b"hvcC", b"av1C", b"ispe", b"pixi", b"colr", b"irot", b"imir", b"clap", b"auxC", b"pasp",
    b"rloc", b"lsel", b"a1op", b"a1lx", b"clli", b"mdcv", b"cclv", b"amve",
];

/// Entity groups kept: they hold only ids.
const GROUPS: &[&[u8; 4]] = &[b"altr", b"ster"];

/// The most item extents the stripper reads.
pub(super) const MAX_EXTENTS: usize = 65_536;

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

pub(super) fn be64(b: &[u8], at: usize) -> Result<u64, StripError> {
    let s = slice(b, at, 8)?;
    Ok(u64::from_be_bytes(
        s.try_into().map_err(|_| StripError::Malformed)?,
    ))
}

pub(super) fn usize_of(n: u64) -> Result<usize, StripError> {
    usize::try_from(n).map_err(|_| StripError::Malformed)
}

/// One box: its type, where it starts, where its payload starts and where it
/// ends.
#[derive(Clone, Copy, Debug)]
pub(super) struct BoxRef {
    pub(super) kind: [u8; 4],
    pub(super) start: usize,
    pub(super) body: usize,
    pub(super) end: usize,
}

pub(super) fn boxes(b: &[u8], start: usize, end: usize) -> Result<Vec<BoxRef>, StripError> {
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

/// A NUL-terminated string starting at `at`, before `end`; returns its end
/// (the NUL's position) and the position after the NUL.
fn c_string(b: &[u8], at: usize, end: usize) -> Result<(usize, usize), StripError> {
    let region = b.get(at..end).ok_or(StripError::Malformed)?;
    let n = region
        .iter()
        .position(|&c| c == 0)
        .ok_or(StripError::Malformed)?;
    Ok((at + n, at + n + 1))
}

/// What an item holds, for stripping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ItemKind {
    Image,
    Exif,
    Xmp,
    OtherMetadata,
}

/// One item from `iinf`: its kind and the byte range of its name.
struct ItemInfo {
    kind: ItemKind,
    name: (usize, usize),
}

fn item_infos(b: &[u8], iinf: &BoxRef) -> Result<HashMap<u32, ItemInfo>, StripError> {
    let version = *b.get(iinf.body).ok_or(StripError::Malformed)?;
    let first = iinf.body + 4 + if version == 0 { 2 } else { 4 };
    let mut out = HashMap::new();
    for infe in boxes(b, first, iinf.end)? {
        if &infe.kind != b"infe" {
            return Err(StripError::Unsupported);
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
        let item_type: [u8; 4] = slice(b, q + 2, 4)?
            .try_into()
            .map_err(|_| StripError::Malformed)?;
        let name_start = q + 6;
        let (name_end, after) = c_string(b, name_start, infe.end)?;
        let kind = if IMAGE_ITEMS.contains(&&item_type) {
            ItemKind::Image
        } else if &item_type == b"mime" {
            let (ct_end, _) = c_string(b, after, infe.end)?;
            if &b[after..ct_end] == b"application/rdf+xml" {
                ItemKind::Xmp
            } else {
                ItemKind::OtherMetadata
            }
        } else if &item_type == b"Exif" {
            ItemKind::Exif
        } else if METADATA_ITEMS.contains(&&item_type) {
            ItemKind::OtherMetadata
        } else {
            return Err(StripError::Unsupported);
        };
        let info = ItemInfo {
            kind,
            name: (name_start, name_end),
        };
        if out.insert(id, info).is_some() {
            return Err(StripError::Malformed);
        }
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
    let mut total = 0usize;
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
        let extent_count = usize::from(be16(b, p)?);
        p += 2;
        if data_reference != 0 || method > 1 {
            return Err(StripError::Unsupported);
        }
        total += extent_count;
        if total > MAX_EXTENTS {
            return Err(StripError::Unsupported);
        }
        let (origin, limit) = match method {
            0 => (0, b.len()),
            _ => {
                let idat = idat.ok_or(StripError::Malformed)?;
                (idat.body, idat.end)
            }
        };
        let mut extents = Vec::with_capacity(extent_count);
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

/// Sorts `ranges` and merges overlapping or touching ones.
fn merged(mut ranges: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    ranges.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

/// True if `r` overlaps any of the sorted, disjoint `set`.
fn overlaps_any(set: &[(usize, usize)], r: (usize, usize)) -> bool {
    // The first range ending after r starts.
    let i = set.partition_point(|x| x.1 <= r.0);
    set.get(i).is_some_and(|x| x.0 < r.1)
}

/// True if `r` lies inside one of the sorted, disjoint `set`.
fn inside_any(set: &[(usize, usize)], r: (usize, usize)) -> bool {
    let i = set.partition_point(|x| x.1 <= r.0);
    set.get(i).is_some_and(|x| x.0 <= r.0 && r.1 <= x.1)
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

/// Checks `dinf`: only a `dref` whose entries are self-contained `url `
/// boxes with no location string.
fn check_dinf(b: &[u8], dinf: &BoxRef) -> Result<(), StripError> {
    for c in boxes(b, dinf.body, dinf.end)? {
        if &c.kind != b"dref" {
            return Err(StripError::Unsupported);
        }
        for entry in boxes(b, c.body + 8, c.end)? {
            let flags = be32(b, entry.body)? & 0x00FF_FFFF;
            if &entry.kind != b"url " || flags & 1 == 0 || entry.end != entry.body + 4 {
                return Err(StripError::Unsupported);
            }
        }
    }
    Ok(())
}

/// Checks that every `iref` reference and `grpl` group holds ids only.
fn check_id_lists(b: &[u8], parent: &BoxRef, groups: bool) -> Result<(), StripError> {
    let version = *b.get(parent.body).ok_or(StripError::Malformed)?;
    let first = if groups { parent.body } else { parent.body + 4 };
    for c in boxes(b, first, parent.end)? {
        let size = c.end - c.body;
        let exact = if groups {
            // A full box: group id, count, then that many ids.
            if !GROUPS.contains(&&c.kind) {
                return Err(StripError::Unsupported);
            }
            let n = usize::try_from(be32(b, c.body + 8)?).map_err(|_| StripError::Malformed)?;
            n.checked_mul(4).and_then(|x| x.checked_add(12))
        } else {
            // From id, count, then that many ids, each 2 or 4 bytes.
            let id = if version == 0 { 2 } else { 4 };
            let n = usize::from(be16(b, c.body + id)?);
            n.checked_mul(id).and_then(|x| x.checked_add(id + 2))
        };
        if exact != Some(size) {
            return Err(StripError::Unsupported);
        }
    }
    Ok(())
}

/// Checks `iprp`: an `ipco` of allowed properties and `ipma` associations.
/// Returns the ranges of ICC profiles in `colr` properties.
fn check_iprp(b: &[u8], iprp: &BoxRef) -> Result<Vec<(usize, usize)>, StripError> {
    let mut profiles = Vec::new();
    for c in boxes(b, iprp.body, iprp.end)? {
        match &c.kind {
            b"ipma" => {}
            b"ipco" => {
                for p in boxes(b, c.body, c.end)? {
                    if !PROPERTIES.contains(&&p.kind) {
                        return Err(StripError::Unsupported);
                    }
                    if &p.kind == b"colr" && matches!(slice(b, p.body, 4)?, b"prof" | b"rICC") {
                        profiles.push((p.body + 4, p.end));
                    }
                }
            }
            _ => return Err(StripError::Unsupported),
        }
    }
    Ok(profiles)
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
        if children.iter().filter(|o| o.kind == c.kind).count() > 1 {
            return Err(StripError::Unsupported);
        }
    }
    let hdlr = find(b"hdlr").ok_or(StripError::Malformed)?;
    if slice(b, hdlr.body + 8, 4)? != b"pict" || hdlr.body + 24 > hdlr.end {
        return Err(StripError::Unsupported);
    }
    let iinf = find(b"iinf").ok_or(StripError::Malformed)?;
    let iloc = find(b"iloc").ok_or(StripError::Malformed)?;
    let idat = find(b"idat");
    if let Some(idat) = idat {
        data_boxes.push((idat.body, idat.end));
    }
    if let Some(dinf) = find(b"dinf") {
        check_dinf(b, dinf)?;
    }
    if let Some(iref) = find(b"iref") {
        check_id_lists(b, iref, false)?;
    }
    if let Some(grpl) = find(b"grpl") {
        check_id_lists(b, grpl, true)?;
    }
    let profiles = match find(b"iprp") {
        Some(iprp) => check_iprp(b, iprp)?,
        None => Vec::new(),
    };
    let infos = item_infos(b, iinf)?;
    let extents = item_extents(b, iloc, idat)?;

    let mut kept = Vec::new();
    let mut metadata = Vec::new();
    for (id, list) in &extents {
        match infos.get(id).map(|i| i.kind) {
            None => return Err(StripError::Unsupported),
            Some(ItemKind::Image) => kept.extend(list.iter().copied()),
            Some(kind) => metadata.push((kind, list.clone())),
        }
    }
    let kept_set = merged(kept);
    let data_set = merged(data_boxes.clone());
    for (_, list) in &metadata {
        for r in list {
            if overlaps_any(&kept_set, *r) || !inside_any(&data_set, *r) {
                return Err(StripError::Unsupported);
            }
        }
    }
    for s in &spare {
        if overlaps_any(&kept_set, (s.start, s.end)) {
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
    // Names: the handler's and every item's.
    if zero(&mut out, hdlr.body + 24, hdlr.end) {
        removed.insert(Removed::Text);
    }
    for info in infos.values() {
        if zero(&mut out, info.name.0, info.name.1) {
            removed.insert(Removed::Text);
        }
    }
    // ICC profiles.
    for &(s, e) in &profiles {
        if icc::scrub(&mut out[s..e])? {
            removed.insert(Removed::Vendor);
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
    // Bytes of `mdat` and `idat` that no item refers to, in one sweep.
    let mut all: Vec<(usize, usize)> = kept_set;
    all.extend(metadata.iter().flat_map(|(_, l)| l.iter().copied()));
    let used = merged(all);
    for &(start, end) in &data_set {
        let mut at = start;
        let mut i = used.partition_point(|x| x.1 <= start);
        while let Some(&(s, e)) = used.get(i).filter(|x| x.0 < end) {
            if s > at && zero(&mut out, at, s.min(end)) {
                removed.insert(Removed::UnreferencedData);
            }
            at = at.max(e);
            i += 1;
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
