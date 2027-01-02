// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! MP3 (MPEG-1, MPEG-2 and MPEG-2.5 audio, layers I to III): only audio
//! frames are kept.
//!
//! The stripper walks the file frame by frame, reading each frame's length
//! from its header, and copies the frames. Everything else goes: ID3v2 tags
//! at the start, in the middle or at the end, ID3v1 (`TAG`), APE and Lyrics3
//! tags, and any other bytes between or after frames. After bytes that aren't
//! a frame, the walk resumes at the next place where two frames of the same
//! stream follow each other (or one frame ends the file), so a tag in the
//! middle doesn't cut the audio short.
//!
//! Frames must all have the first frame's MPEG version, layer and sample
//! rate. Free-format streams (no bitrate in the header) are refused, as is a
//! file with no frame.
//!
//! **Residual risk.** A frame's contents are copied unchanged, so a Xing or
//! LAME header frame keeps its encoder name, and bytes a crafted file hides
//! in a frame's ancillary data survive.

use std::collections::BTreeSet;

use super::{Removed, StripError};

/// The sample-rate and bitrate tables, by MPEG version.
const SAMPLE_RATES: [[u32; 3]; 3] = [
    [44_100, 48_000, 32_000], // MPEG-1
    [22_050, 24_000, 16_000], // MPEG-2
    [11_025, 12_000, 8_000],  // MPEG-2.5
];

/// Bitrates in kbit/s, by table, then index 1 to 14.
const BITRATES: [[u32; 14]; 5] = [
    [
        32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
    ], // MPEG-1 layer I
    [
        32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
    ], // MPEG-1 layer II
    [
        32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
    ], // MPEG-1 layer III
    [
        32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256,
    ], // MPEG-2 layer I
    [8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160], // MPEG-2 layers II, III
];

/// What frames of one stream share: version, layer and sample rate bits.
type Key = (u8, u8, u8);

/// The frame starting at `at`: its stream key and length.
fn frame(b: &[u8], at: usize) -> Option<(Key, usize)> {
    let h = b.get(at..at + 4)?;
    if h[0] != 0xFF || h[1] & 0xE0 != 0xE0 {
        return None;
    }
    let version = (h[1] >> 3) & 3; // 0: 2.5, 1: reserved, 2: 2, 3: 1
    let layer = (h[1] >> 1) & 3; // 1: III, 2: II, 3: I
    let bitrate = usize::from(h[2] >> 4);
    let rate = (h[2] >> 2) & 3;
    let padding = u32::from((h[2] >> 1) & 1);
    if version == 1 || layer == 0 || bitrate == 0 || bitrate == 15 || rate == 3 || h[3] & 3 == 2 {
        return None;
    }
    let mpeg1 = version == 3;
    let table = match (mpeg1, layer) {
        (true, 3) => 0,
        (true, 2) => 1,
        (true, _) => 2,
        (false, 3) => 3,
        (false, _) => 4,
    };
    let kbps = BITRATES[table][bitrate - 1];
    let sr = SAMPLE_RATES[match version {
        3 => 0,
        2 => 1,
        _ => 2,
    }][usize::from(rate)];
    let bps = kbps * 1000;
    let len = match layer {
        3 => (12 * bps / sr + padding) * 4,
        1 if !mpeg1 => 72 * bps / sr + padding,
        _ => 144 * bps / sr + padding,
    };
    Some(((version, layer, rate), len as usize))
}

/// The frame at `at`, if it belongs to stream `key` and fits in the file.
fn frame_of(b: &[u8], at: usize, key: Option<Key>) -> Option<(Key, usize)> {
    let (k, len) = frame(b, at)?;
    (key.is_none_or(|key| key == k) && at + len <= b.len()).then_some((k, len))
}

/// True if a frame at `at` is confirmed: the next frame follows it, or it
/// ends the file.
fn confirmed(b: &[u8], at: usize, key: Option<Key>) -> Option<(Key, usize)> {
    let (k, len) = frame_of(b, at, key)?;
    let next = at + len;
    (next == b.len() || frame_of(b, next, Some(k)).is_some()).then_some((k, len))
}

/// The next confirmed frame at or after `from`.
fn resync(b: &[u8], from: usize, key: Option<Key>) -> Option<(usize, Key, usize)> {
    let mut at = from;
    while at < b.len() {
        let next = at + b[at..].iter().position(|&c| c == 0xFF)?;
        if let Some((k, len)) = confirmed(b, next, key) {
            return Some((next, k, len));
        }
        at = next + 1;
    }
    None
}

/// The length of the ID3v2 tag at `at`, if one starts there.
fn id3v2(b: &[u8], at: usize) -> Result<Option<usize>, StripError> {
    let Some(h) = b.get(at..at + 10).filter(|h| h.starts_with(b"ID3")) else {
        return Ok(None);
    };
    if h[3] == 0xFF || h[4] == 0xFF || h[6..10].iter().any(|&c| c & 0x80 != 0) {
        return Err(StripError::Malformed);
    }
    let size = h[6..10]
        .iter()
        .fold(0usize, |n, &c| (n << 7) | usize::from(c));
    let footer = if h[5] & 0x10 != 0 { 10 } else { 0 };
    let len = 10 + size + footer;
    if at + len > b.len() {
        return Err(StripError::Malformed);
    }
    Ok(Some(len))
}

/// True if the bytes at `at` start a tag format.
fn tag_at(b: &[u8], at: usize) -> bool {
    let rest = &b[at..];
    rest.starts_with(b"TAG")
        || rest.starts_with(b"APETAGEX")
        || rest.starts_with(b"LYRICSBEGIN")
        || rest.starts_with(b"ID3")
        || rest.starts_with(b"3DI")
}

/// True if `b` starts like an MP3 file: an ID3v2 tag, or a confirmed frame.
pub(super) fn detect(b: &[u8]) -> bool {
    b.starts_with(b"ID3") || confirmed(b, 0, None).is_some()
}

pub(super) fn strip(b: &[u8], removed: &mut BTreeSet<Removed>) -> Result<Vec<u8>, StripError> {
    let mut pos = 0;
    while let Some(len) = id3v2(b, pos)? {
        removed.insert(Removed::Tags);
        pos += len;
    }
    let (first, key, _) = resync(b, pos, None).ok_or(StripError::Unsupported)?;
    if first > pos {
        removed.insert(Removed::Vendor);
    }
    let mut out = Vec::with_capacity(b.len() - first);
    let mut at = first;
    while at < b.len() {
        if let Some((_, len)) = frame_of(b, at, Some(key)) {
            out.extend_from_slice(&b[at..at + len]);
            at += len;
            continue;
        }
        removed.insert(if tag_at(b, at) {
            Removed::Tags
        } else {
            Removed::Vendor
        });
        match resync(b, at + 1, Some(key)) {
            Some((next, _, _)) => at = next,
            None => {
                removed.insert(Removed::TrailingData);
                break;
            }
        }
    }
    Ok(out)
}
