// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Metadata stripping: for each format, location and other identifying
//! metadata go, the coded image is untouched, orientation survives, and
//! stripping is idempotent. Images are generated; metadata is invented.

mod media_util;

use bello_model::media::strip::{ImageFormat, Removed, StripError, detect, is_clean, strip};
use media_util::*;
use proptest::prelude::*;

/// The checks every stripped file must pass.
fn assert_stripped(input: &[u8], format: ImageFormat) -> Vec<u8> {
    let s = strip(input).unwrap();
    assert_eq!(s.format, format);
    assert!(!contains(&s.bytes, SECRET), "{format:?} keeps the secret");
    assert!(!contains(&s.bytes, CAMERA), "{format:?} keeps the camera");
    assert!(!s.removed.is_empty());
    let again = strip(&s.bytes).unwrap();
    assert!(again.removed.is_empty(), "{:?}", again.removed);
    assert_eq!(again.bytes, s.bytes, "{format:?} isn't idempotent");
    assert!(is_clean(&s.bytes));
    assert!(!is_clean(input));
    s.bytes
}

#[test]
fn detects_formats() {
    assert_eq!(detect(&jpeg(8, 8)), Some(ImageFormat::Jpeg));
    assert_eq!(detect(&png(8, 8)), Some(ImageFormat::Png));
    assert_eq!(detect(&gif(8, 8)), Some(ImageFormat::Gif));
    assert_eq!(detect(&webp(8, 8)), Some(ImageFormat::WebP));
    assert_eq!(detect(&bmp(8, 8)), Some(ImageFormat::Bmp));
    assert_eq!(detect(&heif(&[], 2).bytes), Some(ImageFormat::Heic));
    assert_eq!(detect(b"<svg/>"), None);
    assert_eq!(strip(&bmp(8, 8)), Err(StripError::UnsupportedFormat));
}

#[test]
fn jpeg_strips_everything_but_orientation_and_colour() {
    let clean = jpeg(40, 24);
    let input = jpeg_with_metadata(&clean, Some(6));
    let out = assert_stripped(&input, ImageFormat::Jpeg);
    let s = strip(&input).unwrap();
    assert_eq!(s.orientation, 6);
    for r in [
        Removed::Exif,
        Removed::Xmp,
        Removed::Iptc,
        Removed::Comment,
        Removed::Vendor,
        Removed::Thumbnail,
        Removed::TrailingData,
    ] {
        assert!(s.removed.contains(&r), "{r:?}");
    }
    // The ICC profile stays.
    assert!(contains(&out, b"ICC_PROFILE\0"));
    // The scan is copied byte for byte: the pixels are identical.
    assert_eq!(pixels(&out), pixels(&clean));
    let scan = |b: &[u8]| {
        let at = b.windows(2).position(|w| w == [0xFF, 0xDA]).unwrap();
        b[at..].to_vec()
    };
    assert_eq!(scan(&out), scan(&clean));
    // Orientation 6 survives in a minimal Exif block that image reads.
    let mut decoder = image::ImageReader::new(std::io::Cursor::new(&out))
        .with_guessed_format()
        .unwrap()
        .into_decoder()
        .unwrap();
    use image::ImageDecoder;
    assert_eq!(
        decoder.orientation().unwrap(),
        image::metadata::Orientation::Rotate90
    );
}

#[test]
fn jpeg_default_orientation_drops_exif() {
    let input = jpeg_with_metadata(&jpeg(16, 16), None);
    let out = assert_stripped(&input, ImageFormat::Jpeg);
    assert!(!contains(&out, b"Exif\0\0"));
    assert_eq!(strip(&input).unwrap().orientation, 1);
    let one = jpeg_with_metadata(&jpeg(16, 16), Some(1));
    assert!(!contains(&strip(&one).unwrap().bytes, b"Exif\0\0"));
}

#[test]
fn clean_files_are_unchanged() {
    for bytes in [jpeg(20, 10), png(20, 10), webp(20, 10), gif(20, 10)] {
        let s = strip(&bytes).unwrap();
        assert!(s.removed.is_empty(), "{:?} {:?}", s.format, s.removed);
        assert_eq!(s.bytes, bytes);
    }
}

#[test]
fn png_strips_text_exif_and_private_chunks() {
    let clean = png(30, 20);
    let input = png_with_metadata(&clean, Some(8));
    let out = assert_stripped(&input, ImageFormat::Png);
    let s = strip(&input).unwrap();
    assert_eq!(s.orientation, 8);
    for r in [
        Removed::Text,
        Removed::Xmp,
        Removed::Exif,
        Removed::Timestamp,
        Removed::Vendor,
        Removed::TrailingData,
    ] {
        assert!(s.removed.contains(&r), "{r:?}");
    }
    assert!(contains(&out, b"gAMA"));
    assert!(contains(&out, b"eXIf"));
    assert_eq!(pixels(&out), pixels(&clean));
    // Without an orientation the eXIf chunk goes entirely.
    let plain = strip(&png_with_metadata(&clean, None)).unwrap();
    assert!(!contains(&plain.bytes, b"eXIf"));
}

#[test]
fn png_chunks_keep_valid_checksums() {
    use image::ImageDecoder;
    let out = strip(&png_with_metadata(&png(9, 9), Some(3)))
        .unwrap()
        .bytes;
    // The PNG decoder checks every chunk's CRC.
    let mut decoder = image::codecs::png::PngDecoder::new(std::io::Cursor::new(&out)).unwrap();
    assert_eq!(
        decoder.orientation().unwrap(),
        image::metadata::Orientation::Rotate180
    );
    let mut buf = vec![0; decoder.total_bytes() as usize];
    decoder.read_image(&mut buf).unwrap();
}

#[test]
fn webp_strips_exif_xmp_and_unknown_chunks() {
    let clean = webp(24, 16);
    let input = webp_with_metadata(&clean, 24, 16, Some(3));
    let out = assert_stripped(&input, ImageFormat::WebP);
    let s = strip(&input).unwrap();
    assert_eq!(s.orientation, 3);
    assert!(s.removed.contains(&Removed::Xmp));
    assert!(s.removed.contains(&Removed::Vendor));
    assert!(s.removed.contains(&Removed::TrailingData));
    // VP8X flags: EXIF kept for the orientation, XMP cleared.
    assert_eq!(out[20] & 0x0C, 0x08);
    let size = u32::from_le_bytes(out[4..8].try_into().unwrap()) as usize;
    assert_eq!(size + 8, out.len());
    assert_eq!(pixels(&out), pixels(&clean));
    // Without an orientation both flags clear.
    let plain = strip(&webp_with_metadata(&clean, 24, 16, None))
        .unwrap()
        .bytes;
    assert_eq!(plain[20] & 0x0C, 0);
    assert!(!contains(&plain, b"EXIF"));
}

#[test]
fn gif_strips_comments_and_application_data() {
    let clean = gif(12, 12);
    let input = gif_with_metadata(&clean);
    let out = assert_stripped(&input, ImageFormat::Gif);
    let s = strip(&input).unwrap();
    for r in [
        Removed::Comment,
        Removed::Xmp,
        Removed::Vendor,
        Removed::TrailingData,
    ] {
        assert!(s.removed.contains(&r), "{r:?}");
    }
    assert_eq!(out, clean);
    assert_eq!(pixels(&out), pixels(&clean));
}

#[test]
fn heif_overwrites_metadata_in_place() {
    let h = heif(&[], 2);
    let out = assert_stripped(&h.bytes, ImageFormat::Heic);
    let s = strip(&h.bytes).unwrap();
    assert_eq!(out.len(), h.bytes.len());
    for r in [
        Removed::Exif,
        Removed::Xmp,
        Removed::UnreferencedData,
        Removed::Vendor,
    ] {
        assert!(s.removed.contains(&r), "{r:?}");
    }
    // The coded image and every box header are untouched.
    assert_eq!(out[h.image.clone()], h.bytes[h.image.clone()]);
    assert_eq!(out[..h.image.start], h.bytes[..h.image.start]);
    // The Exif item is an Exif payload with an empty IFD0.
    let exif = &out[h.exif.clone()];
    assert_eq!(&exif[..4], &[0, 0, 0, 0]);
    assert_eq!(
        &exif[4..18],
        b"MM\x00\x2a\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00"
    );
    assert!(exif[18..].iter().all(|&b| b == 0));
    // The XMP item is an empty packet padded with spaces.
    let xmp = &out[h.xmp.clone()];
    assert!(xmp.starts_with(b"<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"/>"));
    assert!(xmp.ends_with(b"   "));
    // The uuid box became a zeroed free box.
    let tail = &out[out.len() - 8 - 16 - SECRET.len()..];
    assert_eq!(&tail[4..8], b"free");
    assert!(tail[8..].iter().all(|&b| b == 0));
}

#[test]
fn heif_structures_it_cant_account_for_fall_back() {
    // An image sequence.
    let seq = heif(&moov_box(), 2);
    assert_eq!(strip(&seq.bytes), Err(StripError::Unsupported));
    // An old item info entry.
    let old = heif(&[], 1);
    assert_eq!(strip(&old.bytes), Err(StripError::Unsupported));
    // Truncated.
    let h = heif(&[], 2);
    assert_eq!(
        strip(&h.bytes[..h.bytes.len() - 100]),
        Err(StripError::Malformed)
    );
}

#[test]
fn truncated_files_are_refused_not_misread() {
    let files = [
        jpeg_with_metadata(&jpeg(16, 16), Some(6)),
        png_with_metadata(&png(16, 16), Some(6)),
        webp_with_metadata(&webp(16, 16), 16, 16, Some(6)),
        gif(16, 16),
    ];
    for f in files {
        for cut in [f.len() / 3, f.len() / 2] {
            assert!(strip(&f[..cut]).is_err(), "{:?} cut at {cut}", detect(&f));
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Whatever the bytes, stripping never panics, and whatever it accepts
    /// comes out clean and stable.
    #[test]
    fn hostile_bytes_never_panic(
        which in 0usize..5,
        flips in proptest::collection::vec((any::<usize>(), any::<u8>()), 0..8),
        cut in any::<usize>(),
    ) {
        let mut f = match which {
            0 => jpeg_with_metadata(&jpeg(16, 8), Some(6)),
            1 => png_with_metadata(&png(16, 8), Some(6)),
            2 => webp_with_metadata(&webp(16, 8), 16, 8, Some(6)),
            3 => gif_with_metadata(&gif(16, 8)),
            _ => heif(&[], 2).bytes,
        };
        for (at, byte) in flips {
            let n = f.len();
            f[at % n] = byte;
        }
        let keep = cut % (f.len() + 1);
        f.truncate(keep.max(1));
        if let Ok(s) = strip(&f) {
            let again = strip(&s.bytes).unwrap();
            prop_assert!(again.removed.is_empty(), "{:?}", again.removed);
            prop_assert_eq!(again.bytes, s.bytes);
        }
    }
}
