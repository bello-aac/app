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
    assert_eq!(detect(b"<svg/>"), Some(ImageFormat::Svg));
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
    // The ICC profile stays, scrubbed; Adobe is cut to its 12 bytes and
    // the reserved marker goes.
    assert!(contains(&out, b"ICC_PROFILE\0"));
    assert!(contains(&out, b"Display colour"));
    assert!(!contains(&out, b"EXMPCAM1"));
    assert!(contains(&out, b"\xFF\xEE\x00\x0EAdobe"));
    assert!(!contains(&out, &[0xFF, 0xF1]));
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
    // The iCCP chunk keeps a scrubbed profile under a fixed name.
    let at = out.windows(4).position(|w| w == b"iCCP").unwrap();
    let len = u32::from_be_bytes(out[at - 4..at].try_into().unwrap()) as usize;
    let data = &out[at + 4..at + 4 + len];
    assert!(data.starts_with(b"ICC profile\0\0"));
    let profile = unzlib(&data[13..]);
    assert!(contains(&profile, b"Display colour"));
    assert!(!contains(&profile, CAMERA) && !contains(&profile, b"EXMPCAM1"));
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
    // VP8X flags: ICC and EXIF kept, XMP cleared.
    assert_eq!(out[20] & 0x2C, 0x28);
    assert!(contains(&out, b"Display colour"));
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
    assert_eq!(pixels(&out), pixels(&clean));
    // Plain text goes; looping and graphic control are rebuilt with only
    // their defined sub-block.
    assert!(!contains(&out, &[0x21, 0x01]));
    let looping = [b"\x21\xFF\x0BNETSCAPE2.0".as_slice(), &[3, 1, 0, 0, 0]].concat();
    assert!(contains(&out, &looping));
    assert!(contains(&out, &[0x21, 0xF9, 4, 0, 10, 0, 0, 0]));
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
    // The coded image is untouched, and so is everything in `meta` apart
    // from the handler name and the ICC profile's identifying fields.
    assert_eq!(out[h.image.clone()], h.bytes[h.image.clone()]);
    let differ: Vec<usize> = (0..h.image.start)
        .filter(|&i| out[i] != h.bytes[i])
        .collect();
    assert!(!differ.is_empty());
    assert!(contains(
        &h.bytes[..h.image.start],
        b"Handler made by ExampleCam"
    ));
    assert!(!contains(&out[..h.image.start], b"ExampleCam"));
    assert_eq!(out[..60], h.bytes[..60]);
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

// ----- Review round 1: stricter allow-lists -----

fn refused(bytes: &[u8]) {
    assert_eq!(strip(bytes), Err(StripError::Unsupported));
    assert!(!is_clean(bytes));
}

#[test]
fn heif_zeroes_names_and_scrubs_colour() {
    let h = heif_with(HeifOpts::default());
    let out = strip(&h.bytes).unwrap().bytes;
    assert!(!contains(&out, b"Handler made by"));
    assert!(contains(&out, b"Display colour"));
    assert!(!contains(&out, b"EXMPCAM1"));
}

#[test]
fn heif_refuses_unknown_item_types() {
    // An Exif item relabelled as a JPEG image item keeps its GPS data if
    // the stripper trusts the label, so only known image types are kept.
    for kind in [*b"jpeg", *b"xyzw"] {
        refused(
            &heif_with(HeifOpts {
                exif_type: kind,
                ..HeifOpts::default()
            })
            .bytes,
        );
    }
}

#[test]
fn heif_refuses_unknown_properties() {
    // A user description property carrying text.
    let mut udes = vec![0, 0, 0, 0];
    udes.extend_from_slice(b"en\0Our trip\0");
    udes.extend_from_slice(SECRET);
    udes.push(0);
    refused(
        &heif_with(HeifOpts {
            extra_ipco: iso_box_pub(b"udes", &udes),
            ..HeifOpts::default()
        })
        .bytes,
    );
}

#[test]
fn heif_refuses_items_without_info_and_foreign_iinf_boxes() {
    refused(
        &heif_with(HeifOpts {
            orphan_item: true,
            ..HeifOpts::default()
        })
        .bytes,
    );
    refused(
        &heif_with(HeifOpts {
            extra_iinf: iso_box_pub(b"abcd", SECRET),
            ..HeifOpts::default()
        })
        .bytes,
    );
}

#[test]
fn heif_data_references_must_be_self_contained() {
    let dinf = |entry: Vec<u8>| {
        let mut dref = 1u32.to_be_bytes().to_vec();
        dref.extend(entry);
        iso_box_pub(b"dinf", &full_box_pub(b"dref", 0, 0, &dref))
    };
    let ok = heif_with(HeifOpts {
        dinf: Some(dinf(full_box_pub(b"url ", 0, 1, &[]))),
        ..HeifOpts::default()
    });
    assert!(strip(&ok.bytes).is_ok());
    let mut url = b"https://example.invalid/".to_vec();
    url.push(0);
    refused(
        &heif_with(HeifOpts {
            dinf: Some(dinf(full_box_pub(b"url ", 0, 0, &url))),
            ..HeifOpts::default()
        })
        .bytes,
    );
}

#[test]
fn heif_references_hold_only_ids() {
    let reference = |extra: &[u8]| {
        // thmb from item 1 to item 1, version 0.
        let mut r = vec![0, 1, 0, 1, 0, 1];
        r.extend_from_slice(extra);
        full_box_pub(b"iref", 0, 0, &iso_box_pub(b"thmb", &r))
    };
    let ok = heif_with(HeifOpts {
        iref: Some(reference(&[])),
        ..HeifOpts::default()
    });
    assert!(strip(&ok.bytes).is_ok());
    refused(
        &heif_with(HeifOpts {
            iref: Some(reference(SECRET)),
            ..HeifOpts::default()
        })
        .bytes,
    );
}

#[test]
fn heif_many_extents_stay_fast_and_are_capped() {
    let many = heif_with(HeifOpts {
        image_extents: 60_000,
        ..HeifOpts::default()
    });
    let started = std::time::Instant::now();
    let s = strip(&many.bytes).unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    assert_eq!(s.bytes[many.image.clone()], many.bytes[many.image.clone()]);
    // 65,535 image extents plus the Exif and XMP items is over the cap.
    let over = heif_with(HeifOpts {
        image_extents: u16::MAX,
        ..HeifOpts::default()
    });
    refused(&over.bytes);
}

#[test]
fn jpeg_keeps_only_decoding_markers() {
    let clean = jpeg(16, 16);
    // A reserved 0xC8 segment after SOI.
    let mut f = clean[..2].to_vec();
    f.extend_from_slice(&[0xFF, 0xC8, 0x00, 0x04, 1, 2]);
    f.extend_from_slice(&clean[2..]);
    let s = strip(&f).unwrap();
    assert!(s.removed.contains(&Removed::Vendor));
    assert_eq!(s.bytes, clean);
}

#[test]
fn png_refuses_unknown_critical_chunks() {
    let clean = png(8, 8);
    let mut f = clean[..33].to_vec();
    f.extend(png_chunk(b"ABCD", SECRET));
    f.extend_from_slice(&clean[33..]);
    refused(&f);
}

#[test]
fn webp_keeps_animation_and_colour_only_where_valid() {
    let clean = webp(8, 8);
    // A simple file with ANIM and ICCP chunks: both dropped.
    let mut body = clean[12..].to_vec();
    for (kind, data) in [(b"ANIM", vec![0u8; 6]), (b"ICCP", icc_profile())] {
        body.extend_from_slice(kind);
        body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        body.extend_from_slice(&data);
    }
    let mut f = b"RIFF".to_vec();
    f.extend_from_slice(&((body.len() + 4) as u32).to_le_bytes());
    f.extend_from_slice(b"WEBP");
    f.extend_from_slice(&body);
    let s = strip(&f).unwrap();
    assert_eq!(s.bytes, clean);
    // An extended file with an ANIM chunk of the wrong size: dropped.
    let ext = webp_with_metadata(&clean, 8, 8, None);
    let stripped = strip(&ext).unwrap().bytes;
    let mut with_anim = stripped[..12].to_vec();
    let mut rest = stripped[12..].to_vec();
    rest.extend_from_slice(b"ANIM\x07\x00\x00\x00abcdefg\x00");
    with_anim.extend_from_slice(&rest);
    let size = (with_anim.len() - 8) as u32;
    with_anim[4..8].copy_from_slice(&size.to_le_bytes());
    assert_eq!(strip(&with_anim).unwrap().bytes, stripped);
}

// ----- Review round 2: ICC hardening -----

#[test]
fn png_icc_trailing_input_and_padding_are_rewritten() {
    let clean = png(8, 8);
    let mut padded = icc_profile();
    padded.extend_from_slice(SECRET);
    let mut data = b"ICC profile\0\0".to_vec();
    data.extend(zlib(&padded));
    // Bytes after the zlib stream.
    data.extend_from_slice(SECRET);
    let mut f = clean[..33].to_vec();
    f.extend(png_chunk(b"iCCP", &data));
    f.extend_from_slice(&clean[33..]);
    let out = strip(&f).unwrap().bytes;
    assert!(!contains(&out, SECRET));
    let at = out.windows(4).position(|w| w == b"iCCP").unwrap();
    let len = u32::from_be_bytes(out[at - 4..at].try_into().unwrap()) as usize;
    let profile = unzlib(&out[at + 4 + 13..at + 4 + len]);
    assert_eq!(profile.len(), icc_profile().len());
    assert!(is_clean(&out));
}

#[test]
fn webp_icc_is_cut_to_its_declared_size() {
    let clean = webp(8, 8);
    let ext = strip(&webp_with_metadata(&clean, 8, 8, None))
        .unwrap()
        .bytes;
    // Rebuild with a profile padded past its declared size.
    let mut padded = icc_profile();
    padded.extend_from_slice(SECRET);
    let at = ext.windows(4).position(|w| w == b"ICCP").unwrap();
    let len = u32::from_le_bytes(ext[at + 4..at + 8].try_into().unwrap()) as usize;
    let mut f = ext[..at].to_vec();
    f.extend_from_slice(b"ICCP");
    f.extend_from_slice(&(padded.len() as u32).to_le_bytes());
    f.extend_from_slice(&padded);
    if padded.len() % 2 == 1 {
        f.push(0);
    }
    f.extend_from_slice(&ext[at + 8 + len + (len & 1)..]);
    let size = (f.len() - 8) as u32;
    f[4..8].copy_from_slice(&size.to_le_bytes());
    let out = strip(&f).unwrap().bytes;
    assert!(!contains(&out, SECRET));
    assert_eq!(out, ext);
}
