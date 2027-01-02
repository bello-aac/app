// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Preparing images and audio for the media library: stripping, the
//! re-encode fallback, renditions and thumbnails (data model, "Media library
//! document").
//!
//! [`prepare_image`] turns the bytes an author chose into the files the
//! media library stores:
//!
//! 1. **The original.** If [`strip`] handles the file, its output, with
//!    pixels untouched; for an SVG drawing, its cleaned copy. An SVG the
//!    cleaner refuses is refused ([`PrepareError::Unsupported`]), never
//!    rasterised as it is. Otherwise the core decodes the file (or asks the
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
//! HEIC, HEIF, AVIF, SVG and anything else need [`PlatformDecoder`]: there
//! is no suitable pure-Rust HEVC decoder, and the platforms all have one
//! (Apple's ImageIO, Android's ImageDecoder). A HEIF file is still stripped,
//! and an SVG cleaned, in the core; the platform only supplies the pixels for
//! the rendition, drawn from the stripped or cleaned copy. SVG renditions are
//! PNG.
//!
//! [`prepare_audio`] strips an audio file ([`strip_audio`]). An imported
//! file that can't be stripped is refused; a file from the app's own
//! recorder or speech renderer, which write no metadata, is stripped when its
//! format allows and otherwise stored as it is.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io::Cursor;

use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::imageops::FilterType;
use image::metadata::Orientation;
use image::{DynamicImage, ExtendedColorType, ImageDecoder, ImageEncoder, ImageReader, Limits};

use super::model::SourceKind;
use super::strip::{ImageFormat, Removed, detect, strip, strip_audio};
use super::{MAX_AUDIO_BYTES, MAX_IMAGE_BYTES, RENDITION_MAX, THUMB_MAX};

/// The largest width or height the core decodes.
pub const MAX_DIMENSION: u32 = 16_384;

/// The most pixels the core decodes: 50 megapixels, enough for a 48
/// megapixel phone photo. Decoded as 8-bit RGBA that is 200 MB, and a
/// rendition and a thumbnail add little, so a phone with 3 GB of memory
/// copes; anything larger is refused with [`PrepareError::TooManyPixels`]
/// rather than risk the app being killed.
///
/// The app doesn't leave the family stuck there: on `TooManyPixels` it asks
/// the platform for a downscaled decode (Apple's ImageIO and Android's
/// ImageDecoder both decode straight to a smaller size, without holding the
/// full image), encodes that to PNG or JPEG, and imports the result, which
/// the core then treats as any other file. The author is told the photo was
/// stored as a smaller, re-encoded copy, as for the re-encode fallback.
pub const MAX_PIXELS: u64 = 50_000_000;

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
///
/// The bytes come from an author's file, so they are untrusted. An
/// implementation must never fetch anything while decoding: in particular,
/// when it renders an SVG it must not load external resources (`xlink:href`
/// or `href` to other files or URLs, CSS `url()` and `@import`, web fonts,
/// or anything else over the network or from the file system). Fetching
/// would leak that the file was opened, and from where, and would let the
/// file pull in content nobody approved. Render with external loading
/// disabled, or refuse the file.
///
/// The core hands over an SVG only after its cleaner has removed scripts and
/// every outside reference, and always with `format` set to
/// `Some(ImageFormat::Svg)`. An implementation must not render bytes as SVG
/// when `format` is anything else (including `None`): those are bytes the
/// core didn't recognise, not a cleaned drawing. Rendering with external
/// loading disabled stays required as a second line of defence.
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
    /// More than [`MAX_PIXELS`] pixels.
    TooManyPixels,
    /// Encoding a rendition, thumbnail or re-encoded copy failed.
    Encode,
    /// The file can't be checked for metadata and made safe, so it isn't
    /// stored: an SVG drawing the cleaner refuses, or an imported audio file
    /// whose format or structure can't be stripped.
    Unsupported,
}

impl core::fmt::Display for PrepareError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            PrepareError::TooLarge => "the image is larger than 32 MiB",
            PrepareError::Undecodable => "the image can't be decoded",
            PrepareError::TooManyPixels => "the image has more than 50 megapixels",
            PrepareError::Encode => "the image couldn't be encoded",
            PrepareError::Unsupported => {
                "the file can't be checked for hidden data, so it can't be added"
            }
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

/// Decodes with the core's own decoders, applying Exif orientation. The
/// size is checked against [`MAX_PIXELS`] before any pixel is decoded.
fn core_decode(bytes: &[u8], format: ImageFormat) -> Result<Option<DynamicImage>, PrepareError> {
    let f = match format {
        ImageFormat::Jpeg => image::ImageFormat::Jpeg,
        ImageFormat::Png => image::ImageFormat::Png,
        ImageFormat::Gif => image::ImageFormat::Gif,
        ImageFormat::WebP => image::ImageFormat::WebP,
        ImageFormat::Bmp => image::ImageFormat::Bmp,
        _ => return Ok(None),
    };
    let mut reader = ImageReader::with_format(Cursor::new(bytes), f);
    reader.limits(limits());
    let Ok(mut decoder) = reader.into_decoder() else {
        return Ok(None);
    };
    let (w, h) = decoder.dimensions();
    if u64::from(w) * u64::from(h) > MAX_PIXELS {
        return Err(PrepareError::TooManyPixels);
    }
    let orientation = decoder.orientation().unwrap_or(Orientation::NoTransforms);
    let Ok(mut img) = DynamicImage::from_decoder(decoder) else {
        return Ok(None);
    };
    img.apply_orientation(orientation);
    Ok(Some(img))
}

/// Pixels from the platform, checked against the same limits as the core's
/// own decoding: at most [`MAX_DIMENSION`] each way, [`MAX_PIXELS`] in all,
/// and exactly `width * height * 4` bytes.
fn platform_decode(
    bytes: &[u8],
    format: Option<ImageFormat>,
    platform: &dyn PlatformDecoder,
) -> Result<Option<DynamicImage>, PrepareError> {
    let Some(d) = platform.decode(bytes, format) else {
        return Ok(None);
    };
    if d.width == 0 || d.height == 0 || d.width > MAX_DIMENSION || d.height > MAX_DIMENSION {
        return Ok(None);
    }
    let pixels = u64::from(d.width) * u64::from(d.height);
    if pixels > MAX_PIXELS || pixels * 4 > MAX_DECODE_BYTES {
        return Err(PrepareError::TooManyPixels);
    }
    if d.rgba.len() as u64 != pixels * 4 {
        return Ok(None);
    }
    Ok(image::RgbaImage::from_raw(d.width, d.height, d.rgba).map(DynamicImage::ImageRgba8))
}

fn decode(
    bytes: &[u8],
    format: Option<ImageFormat>,
    platform: &dyn PlatformDecoder,
) -> Result<DynamicImage, PrepareError> {
    if let Some(f) = format
        && let Some(img) = core_decode(bytes, f)?
    {
        return Ok(img);
    }
    platform_decode(bytes, format, platform)?.ok_or(PrepareError::Undecodable)
}

/// True if any pixel is not fully opaque, read in place without converting
/// the image.
fn has_alpha(img: &DynamicImage) -> bool {
    match img {
        DynamicImage::ImageRgba8(b) => b
            .as_raw()
            .as_chunks::<4>()
            .0
            .iter()
            .any(|p| p[3] != u8::MAX),
        DynamicImage::ImageLumaA8(b) => b
            .as_raw()
            .as_chunks::<2>()
            .0
            .iter()
            .any(|p| p[1] != u8::MAX),
        DynamicImage::ImageRgba16(b) => b
            .as_raw()
            .as_chunks::<4>()
            .0
            .iter()
            .any(|p| p[3] != u16::MAX),
        DynamicImage::ImageLumaA16(b) => b
            .as_raw()
            .as_chunks::<2>()
            .0
            .iter()
            .any(|p| p[1] != u16::MAX),
        DynamicImage::ImageRgba32F(b) => b.as_raw().as_chunks::<4>().0.iter().any(|p| p[3] < 1.0),
        _ => false,
    }
}

/// `img` as 8-bit RGBA, borrowed when it already is.
fn rgba8(img: &DynamicImage) -> Cow<'_, image::RgbaImage> {
    match img.as_rgba8() {
        Some(b) => Cow::Borrowed(b),
        None => Cow::Owned(img.to_rgba8()),
    }
}

/// `img` as 8-bit RGB, borrowed when it already is.
fn rgb8(img: &DynamicImage) -> Cow<'_, image::RgbImage> {
    match img.as_rgb8() {
        Some(b) => Cow::Borrowed(b),
        None => Cow::Owned(img.to_rgb8()),
    }
}

fn encode_png(img: &DynamicImage) -> Result<Vec<u8>, PrepareError> {
    let mut out = Vec::new();
    let (w, h) = (img.width(), img.height());
    let encoder = PngEncoder::new(&mut out);
    if has_alpha(img) {
        encoder.write_image(rgba8(img).as_raw(), w, h, ExtendedColorType::Rgba8)
    } else {
        encoder.write_image(rgb8(img).as_raw(), w, h, ExtendedColorType::Rgb8)
    }
    .map_err(|_| PrepareError::Encode)?;
    Ok(out)
}

fn encode_jpeg(img: &DynamicImage, quality: u8) -> Result<Vec<u8>, PrepareError> {
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(&mut out, quality)
        .write_image(
            rgb8(img).as_raw(),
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
    // Post-condition: the stripped file strips again to itself with nothing
    // removed. If not, something slipped past, so re-encode instead.
    let stripped = format
        .filter(|f| f.strippable())
        .and_then(|_| strip(bytes).ok())
        .filter(|s| {
            strip(&s.bytes).is_ok_and(|again| again.removed.is_empty() && again.bytes == s.bytes)
        });
    if stripped.is_none() && format == Some(ImageFormat::Svg) {
        return Err(PrepareError::Unsupported);
    }
    let (original, pixels, lossless, turned, reencoded, removed) = match stripped {
        Some(s) => {
            let pixels = decode(&s.bytes, Some(s.format), platform)?;
            let lossless = matches!(
                s.format,
                ImageFormat::Png | ImageFormat::Gif | ImageFormat::Svg
            );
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
            let pixels = decode(bytes, format, platform)?;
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

/// An audio file ready to seal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedAudio {
    /// The stripped file, or the file as it was for a recording or speech
    /// the stripper doesn't handle.
    pub bytes: Vec<u8>,
    /// Its MIME type: the detected format's when stripped, else the one the
    /// platform gave.
    pub mime: String,
    /// True if the file went through [`strip_audio`].
    pub stripped: bool,
    /// What stripping removed.
    pub removed: BTreeSet<Removed>,
}

/// Prepares an audio file for the media library: strips it, checking that
/// the stripped file strips again to itself with nothing removed.
///
/// If that fails, a `recording` (the app's own recorder) or `speech` (the
/// app's speech renderer) file is stored as it is, with the platform's
/// `mime`, as those write no metadata; any other source is refused with
/// [`PrepareError::Unsupported`], since the file could carry location or
/// device data the core can't remove.
pub fn prepare_audio(
    bytes: &[u8],
    mime: &str,
    source: SourceKind,
) -> Result<PreparedAudio, PrepareError> {
    if bytes.len() as u64 > MAX_AUDIO_BYTES {
        return Err(PrepareError::TooLarge);
    }
    let stripped = strip_audio(bytes).ok().filter(|s| {
        strip_audio(&s.bytes).is_ok_and(|again| again.removed.is_empty() && again.bytes == s.bytes)
    });
    match stripped {
        Some(s) => Ok(PreparedAudio {
            bytes: s.bytes,
            mime: s.format.mime().to_string(),
            stripped: true,
            removed: s.removed,
        }),
        None if matches!(source, SourceKind::Recording | SourceKind::Speech) => Ok(PreparedAudio {
            bytes: bytes.to_vec(),
            mime: mime.to_string(),
            stripped: false,
            removed: BTreeSet::new(),
        }),
        None => Err(PrepareError::Unsupported),
    }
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
