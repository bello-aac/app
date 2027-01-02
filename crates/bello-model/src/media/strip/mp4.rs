// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! MP4, M4A and 3GP audio (ISO base media file format): the file is rebuilt
//! from an allow-list of boxes.
//!
//! Kept: `ftyp`, `mdat`, and in `moov` the movie header and the sound tracks
//! with the boxes needed to play them (`tkhd`, `edts` with `elst`, `mdia`,
//! `mdhd`, `hdlr`, `minf`, `smhd`, `dinf`, `stbl` and the sample tables), and
//! the sample descriptions in [`SAMPLE_ENTRIES`] with their decoder
//! configuration boxes ([`ENTRY_CHILDREN`]). Sample data stays where it is in
//! `mdat`, and the chunk offsets (`stco`, `co64`) are rewritten for the
//! boxes removed before it.
//!
//! Removed: `udta` and `meta` (iTunes tags, `©xyz` location, Nero chapter
//! names, device and software names), `uuid` boxes (XMP), `free`, `skip` and
//! `wide` boxes, `iods`, track references, and every track that isn't sound
//! (chapter and text tracks, timecode, metadata tracks). The creation and
//! modification times in `mvhd`, `tkhd` and `mdhd` are zeroed, and so are the
//! names and manufacturer fields of `hdlr` boxes. Bytes of `mdat` that no kept
//! sample refers to (a removed chapter track's text, or data hidden between
//! samples) are zeroed.
//!
//! Refused ([`StripError::Unsupported`]): video tracks (video is a later
//! feature), fragmented files (`moof`, `mvex` and the like), other boxes or
//! sample descriptions, protected (encrypted) sample entries, data in other
//! files (a `dref` entry that isn't self-contained), an `esds` stream that
//! names a URL, chunk offsets outside `mdat`, and more than [`MAX_TRACKS`]
//! tracks, [`MAX_MDATS`] `mdat` boxes or [`MAX_CHUNKS`] chunks. Sample groups
//! other than `roll` and `prol` are dropped.
//!
//! **Residual risk.** Kept boxes are copied whole, so bytes a crafted file
//! puts after a box's defined fields survive: in sample descriptions and
//! decoder configurations, `ftyp` brands, `elst`, `smhd`, `subs`, `padb`
//! and the kept sample groups, and inside the coded audio itself. Recorders
//! and phones don't write metadata there.

use std::collections::BTreeSet;

use super::heif::{BoxRef, be64, boxes, usize_of};
use super::{AudioFormat, Removed, StripError, be16, be32, slice};

/// Sample descriptions kept: AAC and other MPEG-4 audio, Apple Lossless,
/// MP3, Opus, FLAC, and AMR narrow and wide band (3GP).
const SAMPLE_ENTRIES: &[&[u8; 4]] = &[
    b"mp4a", b"alac", b".mp3", b"Opus", b"fLaC", b"samr", b"sawb",
];

/// Decoder configuration boxes kept inside a sample description.
const ENTRY_CHILDREN: &[&[u8; 4]] = &[
    b"esds", b"alac", b"dOps", b"dfLa", b"chan", b"btrt", b"damr", b"wave", b"srat", b"chnl",
];

/// Boxes kept inside a QuickTime `wave` box, including its empty terminator.
const WAVE_CHILDREN: &[&[u8; 4]] = &[
    b"frma", b"mp4a", b"esds", b"enda", b"chan", b"alac", &[0; 4],
];

/// Sample table boxes kept.
const STBL_KEPT: &[&[u8; 4]] = &[
    b"stsd", b"stts", b"ctts", b"stsc", b"stsz", b"stz2", b"stco", b"co64", b"stss", b"stps",
    b"sdtp", b"sgpd", b"sbgp", b"subs", b"cslg", b"padb",
];

/// Padding boxes, removed wherever they are.
const FREE: &[&[u8; 4]] = &[b"free", b"skip", b"wide"];

/// Metadata boxes, removed wherever they are.
const TAGS: &[&[u8; 4]] = &[b"udta", b"meta", b"uuid"];

/// Boxes of fragmented files.
const FRAGMENTS: &[&[u8; 4]] = &[
    b"moof", b"mfra", b"sidx", b"styp", b"ssix", b"prft", b"emsg", b"mvex",
];

/// The most tracks read.
pub(super) const MAX_TRACKS: usize = 64;

/// The most `mdat` boxes read.
pub(super) const MAX_MDATS: usize = 1024;

/// The most chunks read, over all sound tracks. An hour of AAC at one
/// frame per chunk is about 170,000.
pub const MAX_CHUNKS: usize = 1 << 20;

/// Sample group types kept (`sgpd`, `sbgp`): AAC and Opus priming (`roll`,
/// `prol`). Other groups are dropped.
const GROUPS: &[&[u8; 4]] = &[b"roll", b"prol"];

/// The format of an ISO BMFF audio file, from its `ftyp` box. HEIF-family
/// images are not audio.
pub(super) fn detect(b: &[u8]) -> Option<AudioFormat> {
    if b.get(4..8) != Some(b"ftyp") || super::heif::detect(b).is_some() {
        return None;
    }
    let major = b.get(8..12)?;
    Some(if major.starts_with(b"3g") {
        AudioFormat::ThreeGpp
    } else {
        AudioFormat::Mp4
    })
}

fn is(kind: &[u8; 4], set: &[&[u8; 4]]) -> bool {
    set.contains(&kind)
}

/// Appends a box with a 32-bit size.
fn push_box(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) -> Result<(), StripError> {
    let size = u32::try_from(body.len() + 8).map_err(|_| StripError::Malformed)?;
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    Ok(())
}

/// The body of `bx` with `range` (relative to the body) zeroed; records
/// `what` if a byte there wasn't zero.
fn zeroed(
    b: &[u8],
    bx: &BoxRef,
    range: (usize, usize),
    what: Removed,
    removed: &mut BTreeSet<Removed>,
) -> Result<Vec<u8>, StripError> {
    let mut body = b[bx.body..bx.end].to_vec();
    let region = body
        .get_mut(range.0..range.1)
        .ok_or(StripError::Malformed)?;
    if region.iter().any(|&c| c != 0) {
        removed.insert(what);
        region.fill(0);
    }
    Ok(body)
}

/// `mvhd`, `tkhd` or `mdhd` with its creation and modification times zeroed.
fn without_times(
    b: &[u8],
    bx: &BoxRef,
    removed: &mut BTreeSet<Removed>,
) -> Result<Vec<u8>, StripError> {
    let version = *b.get(bx.body).ok_or(StripError::Malformed)?;
    let len = match version {
        0 => 8,
        1 => 16,
        _ => return Err(StripError::Unsupported),
    };
    zeroed(b, bx, (4, 4 + len), Removed::Timestamp, removed)
}

/// The handler type of an `hdlr` box.
fn handler_type(b: &[u8], hdlr: &BoxRef) -> Result<[u8; 4], StripError> {
    if hdlr.end - hdlr.body < 24 {
        return Err(StripError::Malformed);
    }
    slice(b, hdlr.body + 8, 4)?
        .try_into()
        .map_err(|_| StripError::Malformed)
}

/// `hdlr` with its manufacturer field and name zeroed.
fn hdlr(b: &[u8], bx: &BoxRef, removed: &mut BTreeSet<Removed>) -> Result<Vec<u8>, StripError> {
    handler_type(b, bx)?;
    zeroed(b, bx, (12, bx.end - bx.body), Removed::Vendor, removed)
}

/// Where chunk offsets point, before and after rewriting.
enum Offsets<'a> {
    /// Keep every offset (the first pass, which measures the new `moov`).
    Same,
    /// Each `mdat` body: old start, old end, new start.
    Moved(&'a [(u64, u64, u64)]),
}

impl Offsets<'_> {
    fn map(&self, offset: u64) -> Result<u64, StripError> {
        match self {
            Offsets::Same => Ok(offset),
            Offsets::Moved(mdats) => {
                // Bodies are in file order and don't overlap.
                let i = mdats.partition_point(|(start, _, _)| *start <= offset);
                mdats[..i]
                    .last()
                    .filter(|(_, end, _)| offset <= *end)
                    .map(|(start, _, new)| offset - start + new)
                    .ok_or(StripError::Unsupported)
            }
        }
    }
}

/// What rebuilding `moov` collects: the byte ranges kept sound tracks read.
struct Walk<'a> {
    b: &'a [u8],
    removed: BTreeSet<Removed>,
    ranges: Vec<(u64, u64)>,
    offsets: Offsets<'a>,
}

impl Walk<'_> {
    fn moov(&mut self, moov: &BoxRef) -> Result<Vec<u8>, StripError> {
        let b = self.b;
        let mut body = Vec::new();
        let mut header = false;
        let mut sound = 0;
        let mut tracks = 0;
        for c in boxes(b, moov.body, moov.end)? {
            match &c.kind {
                b"mvhd" if !header => {
                    header = true;
                    let kept = without_times(b, &c, &mut self.removed)?;
                    push_box(&mut body, b"mvhd", &kept)?;
                }
                b"trak" => {
                    tracks += 1;
                    if tracks > MAX_TRACKS {
                        return Err(StripError::Unsupported);
                    }
                    if let Some(kept) = self.trak(&c)? {
                        sound += 1;
                        push_box(&mut body, b"trak", &kept)?;
                    }
                }
                k if is(k, TAGS) => {
                    self.removed.insert(Removed::Tags);
                }
                k if is(k, FREE) || k == b"iods" => {
                    self.removed.insert(Removed::Vendor);
                }
                _ => return Err(StripError::Unsupported),
            }
        }
        if !header || sound == 0 {
            return Err(StripError::Unsupported);
        }
        Ok(body)
    }

    /// A sound track, rebuilt; `None` for any other track but video, which
    /// is refused.
    fn trak(&mut self, trak: &BoxRef) -> Result<Option<Vec<u8>>, StripError> {
        let b = self.b;
        let children = boxes(b, trak.body, trak.end)?;
        let mdia = single(&children, b"mdia")?;
        let mdia_children = boxes(b, mdia.body, mdia.end)?;
        let handler = handler_type(b, &single(&mdia_children, b"hdlr")?)?;
        match &handler {
            b"soun" => {}
            b"vide" => return Err(StripError::Unsupported),
            _ => {
                self.removed.insert(Removed::Track);
                return Ok(None);
            }
        }
        let mut body = Vec::new();
        let mut header = false;
        for c in children {
            match &c.kind {
                b"tkhd" if !header => {
                    header = true;
                    let kept = without_times(b, &c, &mut self.removed)?;
                    push_box(&mut body, b"tkhd", &kept)?;
                }
                b"edts" => {
                    for e in boxes(b, c.body, c.end)? {
                        if &e.kind != b"elst" {
                            return Err(StripError::Unsupported);
                        }
                    }
                    body.extend_from_slice(&b[c.start..c.end]);
                }
                b"mdia" => {
                    let kept = self.mdia(&mdia_children)?;
                    push_box(&mut body, b"mdia", &kept)?;
                }
                b"tref" => {
                    self.removed.insert(Removed::Track);
                }
                k if is(k, TAGS) => {
                    self.removed.insert(Removed::Tags);
                }
                k if is(k, FREE) => {
                    self.removed.insert(Removed::Vendor);
                }
                _ => return Err(StripError::Unsupported),
            }
        }
        if !header {
            return Err(StripError::Malformed);
        }
        Ok(Some(body))
    }

    fn mdia(&mut self, children: &[BoxRef]) -> Result<Vec<u8>, StripError> {
        let b = self.b;
        let mut body = Vec::new();
        for c in children {
            match &c.kind {
                b"mdhd" => {
                    let kept = without_times(b, c, &mut self.removed)?;
                    push_box(&mut body, b"mdhd", &kept)?;
                }
                b"hdlr" => push_box(&mut body, b"hdlr", &hdlr(b, c, &mut self.removed)?)?,
                b"minf" => {
                    let kept = self.minf(c)?;
                    push_box(&mut body, b"minf", &kept)?;
                }
                k if is(k, TAGS) => {
                    self.removed.insert(Removed::Tags);
                }
                k if is(k, FREE) => {
                    self.removed.insert(Removed::Vendor);
                }
                _ => return Err(StripError::Unsupported),
            }
        }
        Ok(body)
    }

    fn minf(&mut self, minf: &BoxRef) -> Result<Vec<u8>, StripError> {
        let b = self.b;
        let mut body = Vec::new();
        let mut table = false;
        for c in boxes(b, minf.body, minf.end)? {
            match &c.kind {
                b"smhd" => body.extend_from_slice(&b[c.start..c.end]),
                b"dinf" => {
                    dinf(b, &c)?;
                    body.extend_from_slice(&b[c.start..c.end]);
                }
                b"hdlr" => push_box(&mut body, b"hdlr", &hdlr(b, &c, &mut self.removed)?)?,
                b"stbl" if !table => {
                    table = true;
                    let kept = self.stbl(&c)?;
                    push_box(&mut body, b"stbl", &kept)?;
                }
                k if is(k, TAGS) => {
                    self.removed.insert(Removed::Tags);
                }
                k if is(k, FREE) => {
                    self.removed.insert(Removed::Vendor);
                }
                _ => return Err(StripError::Unsupported),
            }
        }
        if !table {
            return Err(StripError::Malformed);
        }
        Ok(body)
    }

    fn stbl(&mut self, stbl: &BoxRef) -> Result<Vec<u8>, StripError> {
        let b = self.b;
        let children = boxes(b, stbl.body, stbl.end)?;
        // The chunk count, against the running total, before any list of
        // offsets or ranges is built.
        for c in children
            .iter()
            .filter(|c| matches!(&c.kind, b"stco" | b"co64"))
        {
            let width = if &c.kind == b"co64" { 8 } else { 4 };
            let (count, _) = entries(b, c, width)?;
            if count > MAX_CHUNKS - self.ranges.len().min(MAX_CHUNKS) {
                return Err(StripError::Unsupported);
            }
        }
        let mut body = Vec::new();
        for c in &children {
            match &c.kind {
                b"stsd" => {
                    stsd(b, c)?;
                    body.extend_from_slice(&b[c.start..c.end]);
                }
                b"stco" | b"co64" => {
                    let kept = self.chunk_offsets(c)?;
                    if kept.len() != c.end - c.body {
                        // Bytes after the entries.
                        self.removed.insert(Removed::Vendor);
                    }
                    push_box(&mut body, &c.kind, &kept)?;
                }
                b"sgpd" | b"sbgp" => {
                    let group: [u8; 4] = slice(b, c.body + 4, 4)?
                        .try_into()
                        .map_err(|_| StripError::Malformed)?;
                    if is(&group, GROUPS) {
                        body.extend_from_slice(&b[c.start..c.end]);
                    } else {
                        self.removed.insert(Removed::Vendor);
                    }
                }
                k if is(k, STBL_KEPT) => body.extend_from_slice(&b[c.start..c.end]),
                k if is(k, FREE) => {
                    self.removed.insert(Removed::Vendor);
                }
                _ => return Err(StripError::Unsupported),
            }
        }
        single(&children, b"stsd")?;
        self.ranges.extend(chunk_ranges(b, &children)?);
        if self.ranges.len() > MAX_CHUNKS {
            return Err(StripError::Unsupported);
        }
        Ok(body)
    }

    /// `stco` or `co64` with every offset moved to where its `mdat` went.
    fn chunk_offsets(&self, bx: &BoxRef) -> Result<Vec<u8>, StripError> {
        let b = self.b;
        let wide = &bx.kind == b"co64";
        let mut body = b[bx.body..bx.body + 8.min(bx.end - bx.body)].to_vec();
        for offset in chunk_offset_list(b, bx)? {
            let moved = self.offsets.map(offset)?;
            if wide {
                body.extend_from_slice(&moved.to_be_bytes());
            } else {
                let narrow = u32::try_from(moved).map_err(|_| StripError::Malformed)?;
                body.extend_from_slice(&narrow.to_be_bytes());
            }
        }
        Ok(body)
    }
}

/// The one child of kind `kind`.
fn single(children: &[BoxRef], kind: &[u8; 4]) -> Result<BoxRef, StripError> {
    let mut found = children.iter().filter(|c| &c.kind == kind);
    match (found.next(), found.next()) {
        (Some(c), None) => Ok(*c),
        (None, _) => Err(StripError::Malformed),
        _ => Err(StripError::Unsupported),
    }
}

/// A full box's entry count, and where its entries start; the entries must
/// fit in the box at `width` bytes each.
fn entries(b: &[u8], bx: &BoxRef, width: usize) -> Result<(usize, usize), StripError> {
    let count = usize_of(u64::from(be32(b, bx.body + 4)?))?;
    let start = bx.body + 8;
    let need = count.checked_mul(width).ok_or(StripError::Malformed)?;
    if start.checked_add(need).is_none_or(|end| end > bx.end) {
        return Err(StripError::Malformed);
    }
    Ok((count, start))
}

/// Every data reference must be self-contained: the sample data is in this
/// file, not at a URL or in another file.
fn dinf(b: &[u8], dinf: &BoxRef) -> Result<(), StripError> {
    for c in boxes(b, dinf.body, dinf.end)? {
        if &c.kind != b"dref" {
            return Err(StripError::Unsupported);
        }
        let first = c.body + 8;
        if first > c.end {
            return Err(StripError::Malformed);
        }
        let list = boxes(b, first, c.end)?;
        if list.len() != usize_of(u64::from(be32(b, c.body + 4)?))? {
            return Err(StripError::Malformed);
        }
        for e in list {
            let flags = be32(b, e.body)? & 0x00FF_FFFF;
            let self_contained = matches!(&e.kind, b"url " | b"alis") && flags & 1 == 1;
            if !self_contained || e.end != e.body + 4 {
                return Err(StripError::Unsupported);
            }
        }
    }
    Ok(())
}

/// The sample descriptions must be known audio codings with known
/// configuration boxes.
fn stsd(b: &[u8], stsd: &BoxRef) -> Result<(), StripError> {
    let first = stsd.body + 8;
    if first > stsd.end {
        return Err(StripError::Malformed);
    }
    let list = boxes(b, first, stsd.end)?;
    if list.is_empty() || list.len() != usize_of(u64::from(be32(b, stsd.body + 4)?))? {
        return Err(StripError::Malformed);
    }
    for e in list {
        if !is(&e.kind, SAMPLE_ENTRIES) {
            return Err(StripError::Unsupported);
        }
        // SampleEntry (8 bytes), then AudioSampleEntry: 20 bytes in version
        // 0, with 16 or 36 more in QuickTime's versions 1 and 2.
        let fixed = match be16(b, e.body + 8)? {
            0 => 28,
            1 => 44,
            2 => 64,
            _ => return Err(StripError::Unsupported),
        };
        let children_start = e.body + fixed;
        if children_start > e.end {
            return Err(StripError::Malformed);
        }
        for c in boxes(b, children_start, e.end)? {
            match &c.kind {
                b"esds" => esds(b, &c)?,
                b"wave" => {
                    for w in boxes(b, c.body, c.end)? {
                        match &w.kind {
                            b"esds" => esds(b, &w)?,
                            k if is(k, WAVE_CHILDREN) => {}
                            _ => return Err(StripError::Unsupported),
                        }
                    }
                }
                k if is(k, ENTRY_CHILDREN) => {}
                _ => return Err(StripError::Unsupported),
            }
        }
    }
    Ok(())
}

/// An elementary stream descriptor must not name a URL (ISO/IEC 14496-1,
/// 7.2.6.5: the stream would be fetched from elsewhere).
fn esds(b: &[u8], esds: &BoxRef) -> Result<(), StripError> {
    let mut at = esds.body + 4;
    if *b.get(at).ok_or(StripError::Malformed)? != 0x03 {
        return Err(StripError::Unsupported);
    }
    at += 1;
    // Expandable size: up to four bytes, seven bits each.
    for _ in 0..4 {
        let byte = *b.get(at).ok_or(StripError::Malformed)?;
        at += 1;
        if byte & 0x80 == 0 {
            break;
        }
    }
    let flags = *b.get(at + 2).ok_or(StripError::Malformed)?;
    if at + 2 >= esds.end || flags & 0x40 != 0 {
        return Err(StripError::Unsupported);
    }
    Ok(())
}

fn chunk_offset_list(b: &[u8], bx: &BoxRef) -> Result<Vec<u64>, StripError> {
    let wide = &bx.kind == b"co64";
    let width = if wide { 8 } else { 4 };
    let (count, start) = entries(b, bx, width)?;
    if count > MAX_CHUNKS {
        return Err(StripError::Unsupported);
    }
    (0..count)
        .map(|i| {
            let at = start + i * width;
            if wide {
                be64(b, at)
            } else {
                be32(b, at).map(u64::from)
            }
        })
        .collect()
}

/// Sample sizes from `stsz` or `stz2`: a constant size, or one per sample.
enum Sizes<'a> {
    Constant {
        size: u64,
        count: u64,
    },
    Table {
        b: &'a [u8],
        start: usize,
        field: usize,
        count: u64,
    },
}

impl Sizes<'_> {
    fn count(&self) -> u64 {
        match self {
            Sizes::Constant { count, .. } | Sizes::Table { count, .. } => *count,
        }
    }

    fn get(&self, i: u64) -> Result<u64, StripError> {
        match self {
            Sizes::Constant { size, .. } => Ok(*size),
            Sizes::Table {
                b, start, field, ..
            } => {
                let i = usize_of(i)?;
                match field {
                    4 => {
                        let byte = *b.get(start + i / 2).ok_or(StripError::Malformed)?;
                        Ok(u64::from(if i % 2 == 0 { byte >> 4 } else { byte & 0x0F }))
                    }
                    8 => b
                        .get(start + i)
                        .map(|&v| u64::from(v))
                        .ok_or(StripError::Malformed),
                    16 => be16(b, start + 2 * i).map(u64::from),
                    _ => be32(b, start + 4 * i).map(u64::from),
                }
            }
        }
    }
}

fn sample_sizes<'a>(b: &'a [u8], children: &[BoxRef]) -> Result<Sizes<'a>, StripError> {
    let stsz: Vec<_> = children
        .iter()
        .filter(|c| matches!(&c.kind, b"stsz" | b"stz2"))
        .collect();
    let [bx] = stsz[..] else {
        return if stsz.is_empty() {
            Ok(Sizes::Constant { size: 0, count: 0 })
        } else {
            Err(StripError::Unsupported)
        };
    };
    let count = u64::from(be32(b, bx.body + 8)?);
    let start = bx.body + 12;
    let field = if &bx.kind == b"stsz" {
        let size = u64::from(be32(b, bx.body + 4)?);
        if size != 0 {
            return Ok(Sizes::Constant { size, count });
        }
        32
    } else {
        match *b.get(bx.body + 7).ok_or(StripError::Malformed)? {
            f @ (4 | 8 | 16) => usize::from(f),
            _ => return Err(StripError::Malformed),
        }
    };
    let bits = count
        .checked_mul(field as u64)
        .ok_or(StripError::Malformed)?;
    let bytes = usize_of(bits.div_ceil(8))?;
    if start.checked_add(bytes).is_none_or(|end| end > bx.end) {
        return Err(StripError::Malformed);
    }
    Ok(Sizes::Table {
        b,
        start,
        field,
        count,
    })
}

/// The byte range of every chunk of a track: `(offset, length)`.
fn chunk_ranges(b: &[u8], children: &[BoxRef]) -> Result<Vec<(u64, u64)>, StripError> {
    let offsets = match children
        .iter()
        .filter(|c| matches!(&c.kind, b"stco" | b"co64"))
        .collect::<Vec<_>>()[..]
    {
        [bx] => chunk_offset_list(b, bx)?,
        [] => Vec::new(),
        _ => return Err(StripError::Unsupported),
    };
    let sizes = sample_sizes(b, children)?;
    if offsets.is_empty() {
        return if sizes.count() == 0 {
            Ok(Vec::new())
        } else {
            Err(StripError::Malformed)
        };
    }
    let stsc = single(children, b"stsc")?;
    let (runs, start) = entries(b, &stsc, 12)?;
    let run = |i: usize| -> Result<(u64, u64), StripError> {
        let at = start + i * 12;
        Ok((u64::from(be32(b, at)?), u64::from(be32(b, at + 4)?)))
    };
    if runs == 0 || run(0)?.0 != 1 {
        return Err(StripError::Malformed);
    }
    let mut out = Vec::with_capacity(offsets.len());
    let mut current = 0;
    let mut sample = 0u64;
    for (i, &offset) in offsets.iter().enumerate() {
        let chunk = i as u64 + 1;
        while current + 1 < runs {
            let (next_first, _) = run(current + 1)?;
            if next_first <= run(current)?.0 {
                return Err(StripError::Malformed);
            }
            if next_first > chunk {
                break;
            }
            current += 1;
        }
        let per_chunk = run(current)?.1;
        let end_sample = sample
            .checked_add(per_chunk)
            .filter(|&e| e <= sizes.count())
            .ok_or(StripError::Malformed)?;
        let len = match sizes {
            Sizes::Constant { size, .. } => per_chunk.checked_mul(size),
            Sizes::Table { .. } => {
                let mut total = 0u64;
                for s in sample..end_sample {
                    total = total
                        .checked_add(sizes.get(s)?)
                        .ok_or(StripError::Malformed)?;
                }
                Some(total)
            }
        }
        .ok_or(StripError::Malformed)?;
        sample = end_sample;
        offset.checked_add(len).ok_or(StripError::Malformed)?;
        out.push((offset, len));
    }
    if sample != sizes.count() {
        return Err(StripError::Malformed);
    }
    Ok(out)
}

pub(super) fn strip(b: &[u8], removed: &mut BTreeSet<Removed>) -> Result<Vec<u8>, StripError> {
    let top = boxes(b, 0, b.len())?;
    if top.first().map(|t| &t.kind) != Some(b"ftyp") {
        return Err(StripError::Malformed);
    }
    let mut moov = None;
    let mut mdats = Vec::new();
    for (i, t) in top.iter().enumerate() {
        match &t.kind {
            b"ftyp" if i == 0 => {}
            b"moov" if moov.is_none() => moov = Some(*t),
            b"mdat" => {
                if mdats.len() == MAX_MDATS {
                    return Err(StripError::Unsupported);
                }
                mdats.push(*t);
            }
            k if is(k, TAGS) => {
                removed.insert(Removed::Tags);
            }
            k if is(k, FREE) || k == b"pdin" => {
                removed.insert(Removed::Vendor);
            }
            k if is(k, FRAGMENTS) => return Err(StripError::Unsupported),
            _ => return Err(StripError::Unsupported),
        }
    }
    let moov = moov.ok_or(StripError::Malformed)?;

    // First pass: the new moov's size, and the ranges sound samples read.
    let mut walk = Walk {
        b,
        removed: BTreeSet::new(),
        ranges: Vec::new(),
        offsets: Offsets::Same,
    };
    let measured = walk.moov(&moov)?;
    let moov_len = (measured.len() + 8) as u64;
    let mut ranges = std::mem::take(&mut walk.ranges);
    removed.append(&mut walk.removed);

    // Every chunk must lie inside an mdat body. Bodies are in file order
    // and don't overlap, so a binary search finds the only candidate.
    let body = |m: &BoxRef| (m.body as u64, m.end as u64);
    for &(offset, len) in &ranges {
        let end = offset + len;
        let i = mdats.partition_point(|m| m.body as u64 <= offset);
        if !mdats[..i].last().is_some_and(|m| end <= m.end as u64) {
            return Err(StripError::Unsupported);
        }
    }

    // Lay the file out: ftyp, then moov and the mdats in their order.
    let mut at = (top[0].end - top[0].start) as u64;
    let mut moved = Vec::new();
    for t in &top {
        match &t.kind {
            b"moov" if t.start == moov.start => at += moov_len,
            b"mdat" => {
                let header = (t.body - t.start) as u64;
                moved.push((t.body as u64, t.end as u64, at + header));
                at += (t.end - t.start) as u64;
            }
            _ => {}
        }
    }
    let mut walk = Walk {
        b,
        removed: BTreeSet::new(),
        ranges: Vec::new(),
        offsets: Offsets::Moved(&moved),
    };
    let rebuilt = walk.moov(&moov)?;
    debug_assert_eq!(rebuilt.len(), measured.len());

    // Zero what no kept sample reads.
    ranges.sort_unstable();
    let mut out = Vec::with_capacity(b.len());
    out.extend_from_slice(&b[top[0].start..top[0].end]);
    for t in &top {
        match &t.kind {
            b"moov" if t.start == moov.start => push_box(&mut out, b"moov", &rebuilt)?,
            b"mdat" => {
                let start = out.len();
                out.extend_from_slice(&b[t.start..t.end]);
                let (s, e) = body(t);
                let mut cursor = s;
                let mut zero = |from: u64, to: u64, out: &mut Vec<u8>| {
                    let (from, to) = (from - s, to - s);
                    let base = start + (t.body - t.start);
                    let region = &mut out[base + from as usize..base + to as usize];
                    if region.iter().any(|&c| c != 0) {
                        removed.insert(Removed::UnreferencedData);
                        region.fill(0);
                    }
                };
                let first = ranges.partition_point(|(o, _)| *o < s);
                for &(offset, len) in ranges[first..].iter().take_while(|(o, _)| *o <= e) {
                    if offset > cursor {
                        zero(cursor, offset, &mut out);
                    }
                    cursor = cursor.max(offset + len);
                }
                if cursor < e {
                    zero(cursor, e, &mut out);
                }
            }
            _ => {}
        }
    }
    Ok(out)
}
