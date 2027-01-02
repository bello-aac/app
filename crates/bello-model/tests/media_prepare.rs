// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Preparing images: stripped originals, the re-encode fallback, renditions
//! and thumbnails, orientation, and formats the platform decodes.

mod media_util;

use bello_model::media::prepare::{
    DecodedImage, MAX_DIMENSION, PlatformDecoder, PrepareError, prepare_image,
};
use bello_model::media::strip::{ImageFormat, Removed, is_clean};
use bello_model::media::{MAX_IMAGE_BYTES, NoPlatformDecoder, RENDITION_MAX, THUMB_MAX};
use media_util::*;

/// A platform that decodes HEIF-family files (as Apple's ImageIO would) by
/// handing back a fixed test pattern.
struct FakePlatform {
    size: (u32, u32),
}

impl PlatformDecoder for FakePlatform {
    fn decode(&self, _bytes: &[u8], format: Option<ImageFormat>) -> Option<DecodedImage> {
        matches!(
            format,
            Some(ImageFormat::Heic | ImageFormat::Heif | ImageFormat::Avif)
        )
        .then(|| DecodedImage {
            width: self.size.0,
            height: self.size.1,
            rgba: rgba(self.size.0, self.size.1).into_raw(),
        })
    }
}

fn no_metadata(bytes: &[u8]) {
    assert!(is_clean(bytes));
    assert!(!contains(bytes, SECRET));
    assert!(!contains(bytes, b"Exif"));
}

#[test]
fn small_jpeg_needs_nothing_more() {
    let p = prepare_image(&jpeg_with_metadata(&jpeg(64, 48), None), &NoPlatformDecoder).unwrap();
    assert!(!p.reencoded);
    assert!(p.removed.contains(&Removed::Exif));
    assert_eq!(p.original.mime, "image/jpeg");
    assert_eq!((p.original.width, p.original.height), (64, 48));
    assert!(p.rendition.is_none());
    assert!(p.thumb.is_none());
    no_metadata(&p.original.bytes);
}

#[test]
fn large_images_get_a_thumbnail_within_the_limit() {
    let p = prepare_image(&jpeg(1000, 600), &NoPlatformDecoder).unwrap();
    assert!(p.rendition.is_none());
    let t = p.thumb.unwrap();
    assert_eq!((t.width, t.height), (THUMB_MAX, 307));
    assert_eq!(t.mime, "image/jpeg");
    assert_eq!(pixels(&t.bytes).dimensions(), (THUMB_MAX, 307));
    no_metadata(&t.bytes);
}

#[test]
fn very_large_images_get_a_rendition_within_the_limit() {
    let p = prepare_image(&png(RENDITION_MAX + 100, 10), &NoPlatformDecoder).unwrap();
    let r = p.rendition.unwrap();
    assert_eq!((r.width, r.height), (RENDITION_MAX, 10));
    // A lossless original gets lossless display copies.
    assert_eq!(r.mime, "image/png");
    assert_eq!(p.thumb.unwrap().width, THUMB_MAX);
    no_metadata(&r.bytes);
}

#[test]
fn gif_gets_a_png_rendition() {
    let p = prepare_image(&gif_with_metadata(&gif(40, 30)), &NoPlatformDecoder).unwrap();
    assert_eq!(p.original.mime, "image/gif");
    let r = p.rendition.unwrap();
    assert_eq!(r.mime, "image/png");
    assert_eq!((r.width, r.height), (40, 30));
    assert!(p.thumb.is_none());
    no_metadata(&p.original.bytes);
}

#[test]
fn transparency_keeps_png_display_copies() {
    let p = prepare_image(&png_alpha(700, 100), &NoPlatformDecoder).unwrap();
    assert_eq!(p.thumb.unwrap().mime, "image/png");
}

#[test]
fn jpeg_orientation_is_honoured_in_sizes_and_copies() {
    // 600 by 200 stored, turned 90 degrees: displayed 200 by 600.
    let input = jpeg_with_metadata(&jpeg(600, 200), Some(6));
    let p = prepare_image(&input, &NoPlatformDecoder).unwrap();
    assert_eq!((p.original.width, p.original.height), (200, 600));
    // JPEG orientation is honoured everywhere: no rendition just for that.
    assert!(p.rendition.is_none());
    let t = p.thumb.unwrap();
    assert_eq!((t.width, t.height), (171, THUMB_MAX));
    // The thumbnail's pixels are already turned and it carries no Exif.
    assert_eq!(pixels(&t.bytes).dimensions(), (171, THUMB_MAX));
    no_metadata(&t.bytes);
}

#[test]
fn turned_png_gets_a_rendition() {
    let input = png_with_metadata(&png(60, 20), Some(6));
    let p = prepare_image(&input, &NoPlatformDecoder).unwrap();
    assert_eq!((p.original.width, p.original.height), (20, 60));
    let r = p.rendition.unwrap();
    assert_eq!(pixels(&r.bytes).dimensions(), (20, 60));
}

#[test]
fn heic_is_stripped_in_the_core_and_drawn_by_the_platform() {
    let h = heif(&[], 2);
    let platform = FakePlatform { size: (2400, 1600) };
    let p = prepare_image(&h.bytes, &platform).unwrap();
    assert!(!p.reencoded);
    assert_eq!(p.original.mime, "image/heic");
    assert_eq!(p.original.bytes.len(), h.bytes.len());
    assert!(!contains(&p.original.bytes, SECRET));
    assert_eq!((p.original.width, p.original.height), (2400, 1600));
    let r = p.rendition.unwrap();
    assert_eq!((r.width, r.height), (RENDITION_MAX, 1365));
    let t = p.thumb.unwrap();
    assert_eq!((t.width, t.height), (THUMB_MAX, 341));
    // Without a platform decoder there can be no rendition, so no import.
    assert_eq!(
        prepare_image(&h.bytes, &NoPlatformDecoder),
        Err(PrepareError::Undecodable)
    );
}

#[test]
fn bmp_is_reencoded_losslessly() {
    let p = prepare_image(&bmp(30, 20), &NoPlatformDecoder).unwrap();
    assert!(p.reencoded);
    assert_eq!(p.original.mime, "image/png");
    assert_eq!(pixels(&p.original.bytes), pixels(&bmp(30, 20)));
    assert!(p.rendition.is_none());
    no_metadata(&p.original.bytes);
}

#[test]
fn unstrippable_heif_is_reencoded_from_platform_pixels() {
    // An image sequence can't be stripped in place.
    let h = heif(&moov_box(), 2);
    let p = prepare_image(&h.bytes, &FakePlatform { size: (80, 60) }).unwrap();
    assert!(p.reencoded);
    // The test pattern has transparency, so the copy is PNG.
    assert_eq!(p.original.mime, "image/png");
    assert!(!contains(&p.original.bytes, SECRET));
    assert_eq!((p.original.width, p.original.height), (80, 60));
    assert!(p.rendition.is_none());
}

#[test]
fn truncated_jpeg_that_decodes_is_reencoded_as_jpeg() {
    // Without its end marker the stripper refuses the file, but the decoder
    // still reads it: a lossy source is re-encoded as JPEG.
    let mut f = jpeg_with_metadata(&jpeg(40, 30), Some(6));
    let eoi = f.windows(2).rposition(|w| w == [0xFF, 0xD9]).unwrap();
    f.truncate(eoi);
    assert!(bello_model::media::strip::strip(&f).is_err());
    let p = prepare_image(&f, &NoPlatformDecoder).unwrap();
    assert!(p.reencoded);
    assert!(p.removed.is_empty());
    assert_eq!(p.original.mime, "image/jpeg");
    // Orientation was applied to the pixels, so none is stored.
    assert_eq!((p.original.width, p.original.height), (30, 40));
    assert_eq!(pixels(&p.original.bytes).dimensions(), (30, 40));
    no_metadata(&p.original.bytes);
    assert!(!contains(&p.original.bytes, CAMERA));
}

#[test]
fn undecodable_and_oversized_files_are_refused() {
    assert_eq!(
        prepare_image(b"not an image at all", &NoPlatformDecoder),
        Err(PrepareError::Undecodable)
    );
    let mut huge = jpeg(8, 8);
    huge.resize(MAX_IMAGE_BYTES as usize + 1, 0);
    assert_eq!(
        prepare_image(&huge, &NoPlatformDecoder),
        Err(PrepareError::TooLarge)
    );
    // A platform that claims impossible sizes is ignored.
    let liar = FakePlatform {
        size: (MAX_DIMENSION + 1, 1),
    };
    assert_eq!(
        prepare_image(&heif(&[], 2).bytes, &liar),
        Err(PrepareError::Undecodable)
    );
}

#[test]
fn pixel_budget_applies_to_core_and_platform_decoding() {
    // A PNG whose header claims 8,000 by 8,000 pixels: refused before any
    // pixel is decoded.
    let mut f = png(1, 1);
    f[16..20].copy_from_slice(&8_000u32.to_be_bytes());
    f[20..24].copy_from_slice(&8_000u32.to_be_bytes());
    let mut crc = crc32fast::Hasher::new();
    crc.update(&f[12..29]);
    let sum = crc.finalize().to_be_bytes();
    f[29..33].copy_from_slice(&sum);
    assert_eq!(
        prepare_image(&f, &NoPlatformDecoder),
        Err(PrepareError::TooManyPixels)
    );
    // The platform is held to the same budget (it reports the size; the
    // test pattern it would send isn't built for this case).
    struct Huge;
    impl PlatformDecoder for Huge {
        fn decode(&self, _: &[u8], _: Option<ImageFormat>) -> Option<DecodedImage> {
            Some(DecodedImage {
                width: 8_000,
                height: 8_000,
                rgba: Vec::new(),
            })
        }
    }
    assert_eq!(
        prepare_image(&heif(&[], 2).bytes, &Huge),
        Err(PrepareError::TooManyPixels)
    );
}
