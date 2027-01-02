// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Preparing an image for the media library: stripping, the re-encode
//! fallback, renditions and thumbnails (data model, "Media library
//! document").
//!
//! [`prepare_image`] turns the bytes an author chose into the files the
//! media library stores:
//!
//! 1. **The original.** If [`strip`] handles the file, its output, with
//!    pixels untouched. Otherwise the core decodes the file (or asks the
//!    platform, through [`PlatformDecoder`]) and stores a re-encoded copy as
//!    the original, and [`PreparedImage::reencoded`] tells the app to say so
//!    to the author: PNG, which is lossless, when the file has transparency
//!    or isn't known to be lossy; JPEG at quality 95 for JPEG, HEIF-family
//!    and lossy WebP files, where PNG would multiply the size without
//!    restoring anything.
//! 2. **A rendition**, a display copy every platform shows, when the
//!    original is not PNG, JPEG or WebP (rule 11), when its longer side is
//!    over [`RENDITION_MAX`] pixels, or when it is a PNG or WebP turned by
//!    Exif orientation (JPEG orientation is honoured everywhere, the others
//!    not reliably). It fits within [`RENDITION_MAX`].
//! 3. **A thumbnail**, when the longer side is over [`THUMB_MAX`] pixels. It
//!    fits within [`THUMB_MAX`].
//!
//! Renditions and thumbnails are drawn from the decoded pixels with the
//! orientation applied, so they carry no metadata at all. They are PNG when
//! the image has transparency or the original is lossless (PNG, GIF, BMP),
//! and JPEG (quality 90 for renditions, 85 for thumbnails) otherwise. Width
//! and height are always the image as displayed, after orientation, so an
//! ImageRef's crop means the same region in the original, the rendition and
//! the thumbnail.
//!
//! The core decodes JPEG, PNG, GIF, WebP and BMP in pure Rust (`image`).
//! HEIC, HEIF, AVIF and anything else need [`PlatformDecoder`]: there is no
//! suitable pure-Rust HEVC decoder, and the platforms all have one (Apple's
//! ImageIO, Android's ImageDecoder). A HEIF file is still stripped in the
//! core; the platform only supplies the pixels for its rendition.

use std::collections::BTreeSet;
use std::io::Cursor;

use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::imageops::FilterType;
use image::metadata::Orientation;
use image::{DynamicImage, ExtendedColorType, ImageDecoder, ImageEncoder, ImageReader, Limits};

use super::strip::{ImageFormat, Removed, detect, strip};
use super::{MAX_IMAGE_BYTES, RENDITION_MAX, THUMB_MAX};

/// The largest width or height the core decodes.
pub const MAX_DIMENSION: u32 = 16_384;

/// The most memory a decoder may allocate.
const MAX_DECODE_BYTES: u64 = 512 << 20;

/// Pixels from the platform: 8-bit RGBA, rows top to bottom, with any
/// orientation already applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedImage {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// `width * height * 4` bytes.
    pub rgba: Vec<u8>,
}

/// Decodes images the core can't: HEIC, HEIF, AVIF, SVG and others. The
/// apps implement it with the platform's codecs.
pub trait PlatformDecoder {
    /// The pixels of `bytes`, whose format the core detected as `format`
    /// (`None` if it didn't recognise it), or `None` if the platform can't
    /// decode it either.
    fn decode(&self, bytes: &[u8], format: Option<ImageFormat>) -> Option<DecodedImage>;
}

/// A [`PlatformDecoder`] that decodes nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPlatformDecoder;

impl PlatformDecoder for NoPlatformDecoder {
    fn decode(&self, _bytes: &[u8], _format: Option<ImageFormat>) -> Option<DecodedImage> {
        None
    }
}

/// One file to store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedImage {
    /// The file.
    pub bytes: Vec<u8>,
    /// Its MIME type.
    pub mime: &'static str,
    /// Width in pixels, as displayed.
    pub width: u32,
    /// Height in pixels, as displayed.
    pub height: u32,
}

/// The files for one new image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedImage {
    /// The original, stripped or re-encoded.
    pub original: EncodedImage,
    /// The display copy, if needed.
    pub rendition: Option<EncodedImage>,
    /// The small display copy, if the image is larger than a thumbnail.
    pub thumb: Option<EncodedImage>,
    /// True if the original couldn't be stripped and was re-encoded: the app
    /// tells the author.
    pub reencoded: bool,
    /// What stripping removed (empty when re-encoded: everything but the
    /// pixels went).
    pub removed: BTreeSet<Removed>,
}

/// Why an image couldn't be prepared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrepareError {
    /// Larger than [`MAX_IMAGE_BYTES`].
    TooLarge,
    /// Neither the core nor the platform can decode it, so it can be neither
    /// re-encoded nor given a rendition.
    Undecodable,
    /// Encoding a rendition, thumbnail or re-encoded copy failed.
    Encode,
}

impl core::fmt::Display for PrepareError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            PrepareError::TooLarge => "the image is larger than 32 MiB",
            PrepareError::Undecodable => "the image can't be decoded",
            PrepareError::Encode => "the image couldn't be encoded",
        })
    }
}

impl std::error::Error for PrepareError {}

fn limits() -> Limits {
    let mut l = Limits::default();
    l.max_image_width = Some(MAX_DIMENSION);
    l.max_image_height = Some(MAX_DIMENSION);
    l.max_alloc = Some(MAX_DECODE_BYTES);
    l
}

/// Decodes with the core's own decoders, applying Exif orientation.
fn core_decode(bytes: &[u8], format: ImageFormat) -> Option<DynamicImage> {
    let f = match format {
        ImageFormat::Jpeg => image::ImageFormat::Jpeg,
        ImageFormat::Png => image::ImageFormat::Png,
        ImageFormat::Gif => image::ImageFormat::Gif,
        ImageFormat::WebP => image::ImageFormat::WebP,
        ImageFormat::Bmp => image::ImageFormat::Bmp,
        _ => return None,
    };
    let mut reader = ImageReader::with_format(Cursor::new(bytes), f);
    reader.limits(limits());
    let mut decoder = reader.into_decoder().ok()?;
    let orientation = decoder.orientation().unwrap_or(Orientation::NoTransforms);
    let mut img = DynamicImage::from_decoder(decoder).ok()?;
    img.apply_orientation(orientation);
    Some(img)
}

fn platform_decode(
    bytes: &[u8],
    format: Option<ImageFormat>,
    platform: &dyn PlatformDecoder,
) -> Option<DynamicImage> {
    let d = platform.decode(bytes, format)?;
    if d.width == 0 || d.height == 0 || d.width > MAX_DIMENSION || d.height > MAX_DIMENSION {
        return None;
    }
    image::RgbaImage::from_raw(d.width, d.height, d.rgba).map(DynamicImage::ImageRgba8)
}

fn decode(
    bytes: &[u8],
    format: Option<ImageFormat>,
    platform: &dyn PlatformDecoder,
) -> Option<DynamicImage> {
    format
        .and_then(|f| core_decode(bytes, f))
        .or_else(|| platform_decode(bytes, format, platform))
}

fn has_alpha(img: &DynamicImage) -> bool {
    img.color().has_alpha() && img.to_rgba8().pixels().any(|p| p.0[3] != 255)
}

fn encode_png(img: &DynamicImage) -> Result<Vec<u8>, PrepareError> {
    let mut out = Vec::new();
    let (w, h) = (img.width(), img.height());
    let encoder = PngEncoder::new(&mut out);
    if has_alpha(img) {
        encoder.write_image(img.to_rgba8().as_raw(), w, h, ExtendedColorType::Rgba8)
    } else {
        encoder.write_image(img.to_rgb8().as_raw(), w, h, ExtendedColorType::Rgb8)
    }
    .map_err(|_| PrepareError::Encode)?;
    Ok(out)
}

fn encode_jpeg(img: &DynamicImage, quality: u8) -> Result<Vec<u8>, PrepareError> {
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(&mut out, quality)
        .write_image(
            img.to_rgb8().as_raw(),
            img.width(),
            img.height(),
            ExtendedColorType::Rgb8,
        )
        .map_err(|_| PrepareError::Encode)?;
    Ok(out)
}

/// True unless the source is known to be lossy: JPEG, the HEIF family, or
/// WebP with a lossy (VP8) first image. Unrecognised formats count as
/// lossless, so the fallback never loses more than it must.
fn source_lossless(bytes: &[u8], format: Option<ImageFormat>) -> bool {
    match format {
        Some(ImageFormat::Jpeg | ImageFormat::Heic | ImageFormat::Heif | ImageFormat::Avif) => {
            false
        }
        Some(ImageFormat::WebP) => !bytes
            .get(12..64.min(bytes.len()))
            .is_some_and(|head| head.windows(4).any(|w| w == b"VP8 ")),
        _ => true,
    }
}

/// `(width, height)` scaled to fit within `max` on the longer side, never
/// below 1, rounded to the nearest pixel.
pub fn fit_within(width: u32, height: u32, max: u32) -> (u32, u32) {
    let long = width.max(height);
    if long <= max {
        return (width, height);
    }
    let scale = |n: u32| {
        let scaled = (u64::from(n) * u64::from(max) + u64::from(long) / 2) / u64::from(long);
        u32::try_from(scaled).unwrap_or(max).max(1)
    };
    (scale(width), scale(height))
}

/// A display copy of `img` within `max` pixels.
fn display_copy(
    img: &DynamicImage,
    max: u32,
    lossless: bool,
    quality: u8,
) -> Result<EncodedImage, PrepareError> {
    let (w, h) = fit_within(img.width(), img.height(), max);
    let resized;
    let source = if (w, h) == (img.width(), img.height()) {
        img
    } else {
        resized = img.resize_exact(w, h, FilterType::Triangle);
        &resized
    };
    let (bytes, mime) = if lossless || has_alpha(source) {
        (encode_png(source)?, "image/png")
    } else {
        (encode_jpeg(source, quality)?, "image/jpeg")
    };
    Ok(EncodedImage {
        bytes,
        mime,
        width: w,
        height: h,
    })
}

/// Prepares an image for the media library. See the module documentation.
pub fn prepare_image(
    bytes: &[u8],
    platform: &dyn PlatformDecoder,
) -> Result<PreparedImage, PrepareError> {
    if bytes.len() as u64 > MAX_IMAGE_BYTES {
        return Err(PrepareError::TooLarge);
    }
    let format = detect(bytes);
    let stripped = format
        .filter(|f| f.strippable())
        .and_then(|_| strip(bytes).ok());
    let (original, pixels, lossless, turned, reencoded, removed) = match stripped {
        Some(s) => {
            let pixels =
                decode(&s.bytes, Some(s.format), platform).ok_or(PrepareError::Undecodable)?;
            let lossless = matches!(s.format, ImageFormat::Png | ImageFormat::Gif);
            let turned = s.orientation != 1 && s.format != ImageFormat::Jpeg;
            let original = EncodedImage {
                bytes: s.bytes,
                mime: s.format.mime(),
                width: pixels.width(),
                height: pixels.height(),
            };
            (original, pixels, lossless, turned, false, s.removed)
        }
        None => {
            let pixels = decode(bytes, format, platform).ok_or(PrepareError::Undecodable)?;
            let lossless = source_lossless(bytes, format);
            let (out, mime) = if lossless || has_alpha(&pixels) {
                (encode_png(&pixels)?, ImageFormat::Png.mime())
            } else {
                (encode_jpeg(&pixels, 95)?, ImageFormat::Jpeg.mime())
            };
            if out.len() as u64 > MAX_IMAGE_BYTES {
                return Err(PrepareError::TooLarge);
            }
            let original = EncodedImage {
                bytes: out,
                mime,
                width: pixels.width(),
                height: pixels.height(),
            };
            (original, pixels, lossless, false, true, BTreeSet::new())
        }
    };
    let long = pixels.width().max(pixels.height());
    let needs_rendition =
        !super::strip::displayable_mime(original.mime) || long > RENDITION_MAX || turned;
    let rendition = needs_rendition
        .then(|| display_copy(&pixels, RENDITION_MAX, lossless, 90))
        .transpose()?;
    let thumb = (long > THUMB_MAX)
        .then(|| display_copy(&pixels, THUMB_MAX, lossless, 85))
        .transpose()?;
    Ok(PreparedImage {
        original,
        rendition,
        thumb,
        reencoded,
        removed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fitting() {
        assert_eq!(fit_within(100, 50, 512), (100, 50));
        assert_eq!(fit_within(4000, 3000, 2048), (2048, 1536));
        assert_eq!(fit_within(3000, 4000, 512), (384, 512));
        assert_eq!(fit_within(10_000, 1, 512), (512, 1));
        assert_eq!(fit_within(513, 513, 512), (512, 512));
    }
}
