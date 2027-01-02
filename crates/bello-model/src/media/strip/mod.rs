// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Metadata stripping without re-encoding pixels (data model, "Media library
//! document", metadata stripping).
//!
//! [`strip`] removes location, device and other identifying metadata from an
//! image file while copying its coded pixel data unchanged. Each format keeps
//! an allow-list of the parts needed to show the image; anything else is
//! removed or, where removing it could break the image, makes the file fall
//! back to re-encoding ([`StripError::Unsupported`]):
//!
//! | Format | Kept | Removed | Refused |
//! | --- | --- | --- | --- |
//! | JPEG | JFIF header (without its thumbnail), ICC profile (scrubbed), Adobe segment cut to 12 bytes, SOF0 to SOF15 except 0xC8, DHT, DAC, DQT, DRI, DNL, DHP, EXP, scans | Exif (GPS, maker notes, thumbnail), XMP, IPTC and Photoshop data, comments, MPF and other application segments, reserved markers, anything after the end marker | |
//! | PNG | IHDR, PLTE, IDAT, IEND, transparency, colour, physical size, background, APNG; iCCP under a fixed name with a scrubbed profile | Text chunks (including XMP), eXIf, tIME, unknown ancillary chunks, anything after IEND | Other critical chunks |
//! | WebP | Image data, alpha, animation frames; in extended files a 6-byte ANIM and a scrubbed ICCP | EXIF, XMP, unknown chunks (also inside animation frames), ANIM and ICCP in simple files, anything after the RIFF size | |
//! | GIF | Image data; graphic control and looping extensions rebuilt with only their defined sub-block | Comments, plain text, XMP and other application extensions, anything after the trailer | |
//! | HEIF, HEIC, AVIF | Every box, unchanged in size and place; known image item types and properties | Exif, XMP and other metadata items and `xml ` boxes overwritten with empty metadata; handler and item names zeroed; ICC scrubbed; unreferenced bytes in `mdat` and `idat`, and `free`, `skip` and `uuid` boxes, zeroed | Other item types and properties, and the other structures listed in the data model |
//!
//! ICC profiles lose their date, device, creator and profile ID fields and
//! their device description tags.
//!
//! **Orientation.** In JPEG, PNG and WebP the Exif orientation tag decides
//! how the photo is turned, so removing Exif would show a portrait photo on
//! its side. Exif is therefore replaced by a minimal Exif block holding only
//! the orientation, when it isn't the default (1), and removed otherwise. HEIF
//! carries orientation in its `irot` and `imir` properties, which are kept.
//!
//! A file that [`strip`] can't parse, or whose structure it can't rewrite
//! safely (for example a HEIF image sequence), gives [`StripError`]; the
//! import then falls back to a re-encoded copy ([`super::prepare`]).
//!
//! [`strip`] is idempotent: stripping its output again removes nothing and
//! returns the same bytes, so [`is_clean`] checks a stored file.

use std::collections::BTreeSet;

mod exif;
mod gif;
mod heif;
mod icc;
mod jpeg;
mod png;
mod webp;

/// An image file format the core recognises.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ImageFormat {
    /// JPEG (JFIF or Exif).
    Jpeg,
    /// PNG, including APNG.
    Png,
    /// GIF.
    Gif,
    /// WebP.
    WebP,
    /// HEIF with HEVC images (HEIC).
    Heic,
    /// HEIF with other or mixed codings.
    Heif,
    /// AVIF: HEIF with AV1 images.
    Avif,
    /// Windows bitmap.
    Bmp,
}

impl ImageFormat {
    /// The MIME type stored in the media item.
    pub fn mime(self) -> &'static str {
        match self {
            ImageFormat::Jpeg => "image/jpeg",
            ImageFormat::Png => "image/png",
            ImageFormat::Gif => "image/gif",
            ImageFormat::WebP => "image/webp",
            ImageFormat::Heic => "image/heic",
            ImageFormat::Heif => "image/heif",
            ImageFormat::Avif => "image/avif",
            ImageFormat::Bmp => "image/bmp",
        }
    }

    /// True for the display formats every platform shows: PNG, JPEG and
    /// WebP. An image in any other format needs a rendition (rule 11).
    pub fn displayable(self) -> bool {
        matches!(
            self,
            ImageFormat::Jpeg | ImageFormat::Png | ImageFormat::WebP
        )
    }

    /// True if [`strip`] handles this format.
    pub fn strippable(self) -> bool {
        !matches!(self, ImageFormat::Bmp)
    }
}

/// True if `mime` is one of the display formats (PNG, JPEG, WebP).
pub fn displayable_mime(mime: &str) -> bool {
    matches!(mime, "image/png" | "image/jpeg" | "image/webp")
}

/// The format of an image file, from its first bytes.
pub fn detect(bytes: &[u8]) -> Option<ImageFormat> {
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(ImageFormat::Jpeg);
    }
    if bytes.starts_with(png::SIGNATURE) {
        return Some(ImageFormat::Png);
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some(ImageFormat::Gif);
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(ImageFormat::WebP);
    }
    if bytes.starts_with(b"BM") && bytes.len() >= 26 {
        return Some(ImageFormat::Bmp);
    }
    heif::detect(bytes)
}

/// A kind of metadata that stripping removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Removed {
    /// Exif: GPS position, camera and maker notes, times, thumbnails.
    Exif,
    /// XMP, which can hold location and editing history.
    Xmp,
    /// IPTC and other Photoshop resources, which can hold place names.
    Iptc,
    /// Free-text comments.
    Comment,
    /// Text chunks (PNG `tEXt`, `zTXt`, `iTXt`).
    Text,
    /// A modification time.
    Timestamp,
    /// An embedded thumbnail outside Exif (JFIF).
    Thumbnail,
    /// Vendor or unknown segments, chunks, boxes and extensions.
    Vendor,
    /// Bytes after the end of the image.
    TrailingData,
    /// Bytes inside the file that no image item refers to (HEIF).
    UnreferencedData,
}

/// The result of [`strip`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stripped {
    /// The format found.
    pub format: ImageFormat,
    /// The stripped file.
    pub bytes: Vec<u8>,
    /// The Exif orientation, 1 to 8, that the stripped file keeps (1 when it
    /// has none). HEIF keeps its own orientation properties and reports 1.
    pub orientation: u16,
    /// What was removed. Empty when the file was already clean, in which case
    /// `bytes` equals the input.
    pub removed: BTreeSet<Removed>,
}

/// Why a file couldn't be stripped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StripError {
    /// Not a format [`strip`] handles.
    UnsupportedFormat,
    /// The file breaks its format's structure (truncated, bad lengths).
    Malformed,
    /// A valid structure that can't be rewritten safely without re-encoding,
    /// such as a HEIF image sequence or item data shared with metadata.
    Unsupported,
}

impl core::fmt::Display for StripError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            StripError::UnsupportedFormat => "not a format metadata can be stripped from",
            StripError::Malformed => "the file is malformed",
            StripError::Unsupported => "the file's structure can't be stripped without re-encoding",
        })
    }
}

impl std::error::Error for StripError {}

/// Strips identifying metadata from an image file without re-encoding it.
pub fn strip(bytes: &[u8]) -> Result<Stripped, StripError> {
    let format = detect(bytes).ok_or(StripError::UnsupportedFormat)?;
    let mut removed = BTreeSet::new();
    let (out, orientation) = match format {
        ImageFormat::Jpeg => jpeg::strip(bytes, &mut removed)?,
        ImageFormat::Png => png::strip(bytes, &mut removed)?,
        ImageFormat::Gif => (gif::strip(bytes, &mut removed)?, 1),
        ImageFormat::WebP => webp::strip(bytes, &mut removed)?,
        ImageFormat::Heic | ImageFormat::Heif | ImageFormat::Avif => {
            (heif::strip(bytes, &mut removed)?, 1)
        }
        ImageFormat::Bmp => return Err(StripError::UnsupportedFormat),
    };
    debug_assert!(!removed.is_empty() || out == bytes);
    Ok(Stripped {
        format,
        bytes: out,
        orientation,
        removed,
    })
}

/// True if `bytes` is a file [`strip`] handles and it holds nothing that
/// stripping would remove.
pub fn is_clean(bytes: &[u8]) -> bool {
    strip(bytes).is_ok_and(|s| s.removed.is_empty())
}

/// Bounds-checked big-endian reads.
pub(crate) fn be16(b: &[u8], at: usize) -> Result<u16, StripError> {
    let s = b.get(at..at + 2).ok_or(StripError::Malformed)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

pub(crate) fn be32(b: &[u8], at: usize) -> Result<u32, StripError> {
    let s = b.get(at..at + 4).ok_or(StripError::Malformed)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

pub(crate) fn le32(b: &[u8], at: usize) -> Result<u32, StripError> {
    let s = b.get(at..at + 4).ok_or(StripError::Malformed)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// `b[start..start + len]`, or [`StripError::Malformed`].
pub(crate) fn slice(b: &[u8], start: usize, len: usize) -> Result<&[u8], StripError> {
    let end = start.checked_add(len).ok_or(StripError::Malformed)?;
    b.get(start..end).ok_or(StripError::Malformed)
}
