// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Compressing the published state for field 13 of a publish payload, and
//! decompressing it within a fixed bound (data model wire format, section
//! 9.5).
//!
//! A publish payload carries the deterministic CBOR of the published state,
//! zstd-compressed. A receiver decompresses it to at most
//! [`MAX_STATE_BYTES`], so a small payload can't expand into a large
//! allocation (a zstd bomb), and then decodes it with an item budget of
//! [`STATE_MAX_ITEMS`], so the decoded tree stays bounded too. The publisher
//! checks both bounds before sealing, so it never writes a state receivers
//! would refuse.
//!
//! Field 13 must be exactly one zstd frame (RFC 8878): no skippable frames,
//! no dictionary, a window of at most [`MAX_STATE_BYTES`], a matching
//! checksum if the frame has one, and nothing after the frame. The output
//! of compression needn't be deterministic (the envelope is signed as
//! sent), so the encoder's choices are free within that.

use std::io::Read;

use ruzstd::decoding::StreamingDecoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

use crate::error::DecodeError;

/// The most bytes a published state may take, uncompressed: 8 MiB.
///
/// Chunk D5 measured the 5,000-cell vocabulary fixture's published state at
/// about 0.5 MiB (`tests/publish_state.rs`), so this leaves room for about
/// 80,000 cells.
pub const MAX_STATE_BYTES: usize = 8 << 20;

/// The most CBOR data items a published state may hold, map keys included:
/// 2^20 (1,048,576). No larger than [`MAX_STATE_BYTES`], since every item
/// takes at least one byte, so the decoded tree takes at most about 40 MiB.
/// The 5,000-cell fixture's state holds about 175,000 items, so this leaves
/// room for about 30,000 cells, past the design's open question on boards
/// beyond 20,000 cells.
pub const STATE_MAX_ITEMS: usize = 1 << 20;

/// Compresses an encoded published state for field 13: one zstd frame, at
/// the encoder's fastest level (about zstd level 1).
pub fn compress(state: &[u8]) -> Vec<u8> {
    compress_to_vec(state, CompressionLevel::Fastest)
}

/// Decompresses field 13 to at most [`MAX_STATE_BYTES`].
///
/// | Error | When |
/// | --- | --- |
/// | `bad-compression` | not exactly one zstd frame that decodes cleanly: a bad header, block or checksum, a skippable frame, a dictionary, a window above the bound, a truncated frame, or bytes after it |
/// | `state-too-large` | the frame decodes to more than [`MAX_STATE_BYTES`] |
///
/// Decoding stops one byte past the bound, so a frame claiming any size
/// never makes this allocate much more than the bound.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>, DecodeError> {
    // The decoder is pure Rust; a panic would be a bug in it, and is
    // caught as a safety net so a hostile publish can't take the app down.
    std::panic::catch_unwind(|| decompress_inner(data)).unwrap_or(Err(DecodeError::Compression))
}

fn decompress_inner(data: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let mut source: &[u8] = data;
    let mut decoder =
        StreamingDecoder::new_with_max_window_size(&mut source, MAX_STATE_BYTES as u64)
            .map_err(|_| DecodeError::Compression)?;
    let mut out = Vec::new();
    (&mut decoder)
        .take(MAX_STATE_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| DecodeError::Compression)?;
    if out.len() > MAX_STATE_BYTES {
        return Err(DecodeError::StateTooLarge);
    }
    let (_, frame) = decoder.into_parts();
    if !frame.is_finished() {
        return Err(DecodeError::Compression);
    }
    if let Some(sent) = frame.get_checksum_from_data()
        && frame.get_calculated_checksum() != Some(sent)
    {
        return Err(DecodeError::Compression);
    }
    if !source.is_empty() {
        return Err(DecodeError::Compression);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A frame of raw and RLE blocks, written by hand (RFC 8878 section
    /// 3.1.1): magic number, a descriptor with no content size, no
    /// checksum and a window descriptor, then the blocks.
    pub(crate) fn frame(blocks: &[(u8, &[u8], u32)], window_log: u8) -> Vec<u8> {
        let mut out = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, (window_log - 10) << 3];
        for (i, (kind, data, size)) in blocks.iter().enumerate() {
            let last = u32::from(i + 1 == blocks.len());
            let header = last | (u32::from(*kind) << 1) | (size << 3);
            out.extend_from_slice(&header.to_le_bytes()[..3]);
            out.extend_from_slice(data);
        }
        out
    }

    #[test]
    fn round_trip() {
        let state: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let z = compress(&state);
        assert!(z.len() < state.len() / 4);
        assert_eq!(decompress(&z).unwrap(), state);
        assert_eq!(decompress(&compress(&[])).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn hand_written_frames() {
        let raw = frame(&[(0, b"\xa1\x01\x02", 3)], 10);
        assert_eq!(decompress(&raw).unwrap(), b"\xa1\x01\x02");
        let rle = frame(&[(1, b"\x00", 5)], 10);
        assert_eq!(decompress(&rle).unwrap(), vec![0; 5]);
    }

    #[test]
    fn bounds_and_strictness() {
        // 65 RLE blocks of 128 KiB: 8 MiB and one block more.
        let block = 128 * 1024;
        let blocks: Vec<(u8, &[u8], u32)> = (0..65).map(|_| (1u8, &b"\x00"[..], block)).collect();
        assert_eq!(
            decompress(&frame(&blocks, 23)),
            Err(DecodeError::StateTooLarge)
        );
        // Exactly 8 MiB decodes.
        assert_eq!(
            decompress(&frame(&blocks[..64], 23)).unwrap().len(),
            MAX_STATE_BYTES
        );
        // A window above the bound is refused before anything is decoded.
        assert_eq!(
            decompress(&frame(&[(0, b"x", 1)], 24)),
            Err(DecodeError::Compression)
        );
        let ok = frame(&[(0, b"abc", 3)], 10);
        let mut trailing = ok.clone();
        trailing.push(0);
        assert_eq!(decompress(&trailing), Err(DecodeError::Compression));
        let mut two = ok.clone();
        two.extend_from_slice(&ok);
        assert_eq!(decompress(&two), Err(DecodeError::Compression));
        assert_eq!(
            decompress(&ok[..ok.len() - 1]),
            Err(DecodeError::Compression)
        );
        assert_eq!(decompress(b""), Err(DecodeError::Compression));
        assert_eq!(decompress(b"\xa1\x01\x02"), Err(DecodeError::Compression));
        // A skippable frame (magic 0x184D2A5?) is not a state.
        let skippable = [0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0];
        assert_eq!(decompress(&skippable), Err(DecodeError::Compression));
        // A reserved block type.
        assert_eq!(
            decompress(&frame(&[(3, b"", 0)], 10)),
            Err(DecodeError::Compression)
        );
    }

    #[test]
    fn checksums_are_checked() {
        let mut z = frame(&[(0, b"abc", 3)], 10);
        z[4] = 0x04; // content checksum flag
        let good = {
            let mut v = z.clone();
            let h = twox_checksum(b"abc");
            v.extend_from_slice(&h.to_le_bytes());
            v
        };
        assert_eq!(decompress(&good).unwrap(), b"abc");
        let mut bad = good.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert_eq!(decompress(&bad), Err(DecodeError::Compression));
    }

    /// The low 32 bits of XXH64 with seed 0, as a zstd content checksum.
    fn twox_checksum(data: &[u8]) -> u32 {
        // Recompute with the decoder itself: decode a frame without a
        // checksum and read the one it calculates.
        let z = frame(&[(0, data, data.len() as u32)], 10);
        let mut src: &[u8] = &z;
        let mut d = StreamingDecoder::new(&mut src).unwrap();
        let mut out = Vec::new();
        d.read_to_end(&mut out).unwrap();
        let (_, f) = d.into_parts();
        f.get_calculated_checksum().unwrap()
    }
}
