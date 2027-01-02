// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Helpers shared by the media tests: small generated images, and invented
//! metadata to inject into them. No real photo, place or device is used;
//! the "location" is an obviously fake marker string, so a test can search
//! the output for it.

#![allow(dead_code)]

pub mod audio;
pub mod svg;

use std::io::Cursor;

use bello_model::media::model::{ContentAddress, MediaKeyBytes, MediaRef};
use bello_model::media::seal::{SealedFile, SealedImage, SealedImageFile};
use image::codecs::gif::GifEncoder;
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::codecs::webp::WebPEncoder;
use image::{DynamicImage, ExtendedColorType, ImageEncoder, Rgb, RgbImage, Rgba, RgbaImage};

/// The invented location string hidden in every kind of metadata.
pub const SECRET: &[u8] = b"SECRET-PLACE-51N";
/// The invented camera maker.
pub const CAMERA: &[u8] = b"ExampleCam";

pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

pub fn rgb(w: u32, h: u32) -> RgbImage {
    RgbImage::from_fn(w, h, |x, y| {
        Rgb([(x * 255 / w.max(1)) as u8, (y * 255 / h.max(1)) as u8, 96])
    })
}

pub fn rgba(w: u32, h: u32) -> RgbaImage {
    RgbaImage::from_fn(w, h, |x, y| {
        Rgba([
            (x * 7) as u8,
            (y * 5) as u8,
            200,
            if x < w / 2 { 255 } else { 64 },
        ])
    })
}

pub fn jpeg(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(&mut out, 90)
        .write_image(rgb(w, h).as_raw(), w, h, ExtendedColorType::Rgb8)
        .unwrap();
    out
}

pub fn png(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    PngEncoder::new(&mut out)
        .write_image(rgb(w, h).as_raw(), w, h, ExtendedColorType::Rgb8)
        .unwrap();
    out
}

pub fn png_alpha(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    PngEncoder::new(&mut out)
        .write_image(rgba(w, h).as_raw(), w, h, ExtendedColorType::Rgba8)
        .unwrap();
    out
}

pub fn webp(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    WebPEncoder::new_lossless(&mut out)
        .write_image(rgb(w, h).as_raw(), w, h, ExtendedColorType::Rgb8)
        .unwrap();
    out
}

pub fn gif(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = GifEncoder::new(&mut out);
        enc.encode(rgba(w, h).as_raw(), w, h, ExtendedColorType::Rgba8)
            .unwrap();
    }
    out
}

pub fn bmp(w: u32, h: u32) -> Vec<u8> {
    let mut out = Cursor::new(Vec::new());
    DynamicImage::ImageRgb8(rgb(w, h))
        .write_to(&mut out, image::ImageFormat::Bmp)
        .unwrap();
    out.into_inner()
}

/// Decodes with the `image` crate, without applying orientation.
pub fn pixels(bytes: &[u8]) -> RgbaImage {
    image::load_from_memory(bytes).unwrap().to_rgba8()
}

// ----- ICC -----

/// A small invented ICC profile with a creation date, device fields, a
/// profile ID and device description tags naming the camera.
pub fn icc_profile() -> Vec<u8> {
    let mut p = vec![0u8; 132 + 12 * 3];
    p[24..36].copy_from_slice(b"\x07\xe6\x00\x01\x00\x02\x00\x03\x00\x04\x00\x05");
    p[36..40].copy_from_slice(b"acsp");
    p[48..56].copy_from_slice(b"EXMPCAM1");
    p[80..100].copy_from_slice(b"CRTRprofile-id-bytes");
    p[128..132].copy_from_slice(&3u32.to_be_bytes());
    let mut maker = b"mluc".to_vec();
    maker.extend_from_slice(CAMERA);
    let mut model = b"mluc".to_vec();
    model.extend_from_slice(SECRET);
    let mut data = Vec::new();
    for (i, (sig, body)) in [
        (b"desc", b"descDisplay colour".to_vec()),
        (b"dmnd", maker),
        (b"dmdd", model),
    ]
    .into_iter()
    .enumerate()
    {
        let offset = p.len() + data.len();
        let e = 132 + 12 * i;
        p[e..e + 4].copy_from_slice(sig);
        p[e + 4..e + 8].copy_from_slice(&(offset as u32).to_be_bytes());
        p[e + 8..e + 12].copy_from_slice(&(body.len() as u32).to_be_bytes());
        data.extend_from_slice(&body);
    }
    p.extend(data);
    let len = p.len() as u32;
    p[0..4].copy_from_slice(&len.to_be_bytes());
    p
}

pub fn zlib(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

pub fn unzlib(data: &[u8]) -> Vec<u8> {
    use std::io::Read;
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(data)
        .read_to_end(&mut out)
        .unwrap();
    out
}

// ----- Exif -----

/// A big-endian TIFF structure with a camera make, an optional orientation,
/// a GPS IFD holding a latitude and the secret place name, and a maker note.
pub fn exif_tiff(orientation: Option<u16>) -> Vec<u8> {
    // IFD0 at 8. Entries: Make (0x010F), Orientation (0x0112), ExifIFD
    // (0x8769), GPSInfo (0x8825), sorted by tag.
    let mut entries: Vec<(u16, u16, u32, [u8; 4])> = Vec::new();
    let ifd0_count = 3 + u16::from(orientation.is_some());
    let ifd0_len = 2 + 12 * usize::from(ifd0_count) + 4;
    let data_start = 8 + ifd0_len;
    let mut data = Vec::new();
    // Make string.
    let make_at = data_start + data.len();
    data.extend_from_slice(CAMERA);
    data.push(0);
    entries.push((
        0x010F,
        2,
        CAMERA.len() as u32 + 1,
        (make_at as u32).to_be_bytes(),
    ));
    if let Some(o) = orientation {
        let mut v = [0u8; 4];
        v[..2].copy_from_slice(&o.to_be_bytes());
        entries.push((0x0112, 3, 1, v));
    }
    // Exif IFD with a maker note.
    let exif_at = data_start + data.len();
    let note_at = exif_at + 2 + 12 + 4;
    data.extend_from_slice(&1u16.to_be_bytes());
    data.extend_from_slice(&0x927Cu16.to_be_bytes());
    data.extend_from_slice(&7u16.to_be_bytes());
    data.extend_from_slice(&(SECRET.len() as u32).to_be_bytes());
    data.extend_from_slice(&(note_at as u32).to_be_bytes());
    data.extend_from_slice(&0u32.to_be_bytes());
    data.extend_from_slice(SECRET);
    entries.push((0x8769, 4, 1, (exif_at as u32).to_be_bytes()));
    // GPS IFD: latitude ref, latitude, area information.
    let gps_at = data_start + data.len();
    let lat_at = gps_at + 2 + 3 * 12 + 4;
    let area_at = lat_at + 24;
    data.extend_from_slice(&3u16.to_be_bytes());
    data.extend_from_slice(&[0x00, 0x01, 0x00, 0x02, 0, 0, 0, 2, b'N', 0, 0, 0]);
    data.extend_from_slice(&[0x00, 0x02, 0x00, 0x05, 0, 0, 0, 3]);
    data.extend_from_slice(&(lat_at as u32).to_be_bytes());
    data.extend_from_slice(&[0x00, 0x1C, 0x00, 0x07]);
    data.extend_from_slice(&(SECRET.len() as u32).to_be_bytes());
    data.extend_from_slice(&(area_at as u32).to_be_bytes());
    data.extend_from_slice(&0u32.to_be_bytes());
    for (n, d) in [(51u32, 1u32), (30, 1), (0, 1)] {
        data.extend_from_slice(&n.to_be_bytes());
        data.extend_from_slice(&d.to_be_bytes());
    }
    data.extend_from_slice(SECRET);
    entries.push((0x8825, 4, 1, (gps_at as u32).to_be_bytes()));
    entries.sort_by_key(|e| e.0);

    let mut out = b"MM\x00\x2a\x00\x00\x00\x08".to_vec();
    out.extend_from_slice(&ifd0_count.to_be_bytes());
    for (tag, kind, count, value) in entries {
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&count.to_be_bytes());
        out.extend_from_slice(&value);
    }
    out.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(out.len(), data_start);
    out.extend_from_slice(&data);
    out
}

pub fn xmp_packet() -> Vec<u8> {
    let mut out =
        b"<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF><rdf:Description exif:GPSLatitude=\""
            .to_vec();
    out.extend_from_slice(SECRET);
    out.extend_from_slice(b"\"/></rdf:RDF></x:xmpmeta>");
    out
}

// ----- JPEG -----

fn jpeg_segment(marker: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xFF, marker];
    out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// `jpeg` with Exif (GPS, maker note, optional orientation), XMP, IPTC, a
/// comment, MPF, a JFXX thumbnail and an ICC profile after SOI, and data
/// after EOI.
pub fn jpeg_with_metadata(jpeg: &[u8], orientation: Option<u16>) -> Vec<u8> {
    let mut out = jpeg[..2].to_vec();
    let mut exif = b"Exif\0\0".to_vec();
    exif.extend_from_slice(&exif_tiff(orientation));
    out.extend(jpeg_segment(0xE1, &exif));
    let mut xmp = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
    xmp.extend_from_slice(&xmp_packet());
    out.extend(jpeg_segment(0xE1, &xmp));
    let mut iptc = b"Photoshop 3.0\08BIM".to_vec();
    iptc.extend_from_slice(SECRET);
    out.extend(jpeg_segment(0xED, &iptc));
    out.extend(jpeg_segment(0xFE, SECRET));
    let mut mpf = b"MPF\0".to_vec();
    mpf.extend_from_slice(SECRET);
    out.extend(jpeg_segment(0xE2, &mpf));
    let mut jfxx = b"JFXX\0\x10".to_vec();
    jfxx.extend_from_slice(SECRET);
    out.extend(jpeg_segment(0xE0, &jfxx));
    let mut icc = b"ICC_PROFILE\0\x01\x01".to_vec();
    icc.extend_from_slice(&icc_profile());
    out.extend(jpeg_segment(0xE2, &icc));
    let mut adobe = b"Adobe\x00\x64\x00\x00\x00\x00\x01".to_vec();
    adobe.extend_from_slice(SECRET);
    out.extend(jpeg_segment(0xEE, &adobe));
    // A reserved JPGn marker segment.
    out.extend(jpeg_segment(0xF1, SECRET));
    out.extend_from_slice(&jpeg[2..]);
    out.extend_from_slice(b"trailer ");
    out.extend_from_slice(SECRET);
    out
}

// ----- PNG -----

pub fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc = crc32fast::Hasher::new();
    crc.update(kind);
    crc.update(data);
    out.extend_from_slice(&crc.finalize().to_be_bytes());
    out
}

/// `png` with text, XMP, eXIf, tIME and an unknown private chunk after
/// IHDR, a gAMA chunk that stays, and data after IEND.
pub fn png_with_metadata(png: &[u8], orientation: Option<u16>) -> Vec<u8> {
    let ihdr_end = 8 + 25;
    let mut out = png[..ihdr_end].to_vec();
    out.extend(png_chunk(b"gAMA", &45455u32.to_be_bytes()));
    let mut iccp = b"Camera profile\0\0".to_vec();
    iccp.extend(zlib(&icc_profile()));
    out.extend(png_chunk(b"iCCP", &iccp));
    let mut text = b"Location\0".to_vec();
    text.extend_from_slice(SECRET);
    out.extend(png_chunk(b"tEXt", &text));
    let mut ztxt = b"Comment\0\0".to_vec();
    ztxt.extend_from_slice(SECRET);
    out.extend(png_chunk(b"zTXt", &ztxt));
    let mut itxt = b"XML:com.adobe.xmp\0\0\0\0\0".to_vec();
    itxt.extend_from_slice(&xmp_packet());
    out.extend(png_chunk(b"iTXt", &itxt));
    out.extend(png_chunk(b"eXIf", &exif_tiff(orientation)));
    out.extend(png_chunk(b"tIME", &[7, 0xE6, 1, 2, 3, 4, 5]));
    out.extend(png_chunk(b"prVt", SECRET));
    out.extend_from_slice(&png[ihdr_end..]);
    out.extend_from_slice(SECRET);
    out
}

// ----- WebP -----

fn riff_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = kind.to_vec();
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(0);
    }
    out
}

/// A simple lossless `webp` of `w` by `h` turned into an extended file with
/// EXIF, XMP and an unknown chunk, and data after the RIFF size.
pub fn webp_with_metadata(webp: &[u8], w: u32, h: u32, orientation: Option<u16>) -> Vec<u8> {
    assert_eq!(&webp[12..16], b"VP8L");
    let image_chunk = &webp[12..];
    let mut vp8x = vec![0x20 | 0x08 | 0x04, 0, 0, 0];
    vp8x.extend_from_slice(&(w - 1).to_le_bytes()[..3]);
    vp8x.extend_from_slice(&(h - 1).to_le_bytes()[..3]);
    let mut body = riff_chunk(b"VP8X", &vp8x);
    body.extend(riff_chunk(b"ICCP", &icc_profile()));
    body.extend_from_slice(image_chunk);
    body.extend(riff_chunk(b"EXIF", &exif_tiff(orientation)));
    body.extend(riff_chunk(b"XMP ", &xmp_packet()));
    body.extend(riff_chunk(b"ABCD", SECRET));
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&((body.len() + 4) as u32).to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(&body);
    out.extend_from_slice(SECRET);
    out
}

// ----- GIF -----

/// `gif` with a comment, an XMP application extension and an unknown one
/// before the trailer, and data after it.
pub fn gif_with_metadata(gif: &[u8]) -> Vec<u8> {
    assert_eq!(gif.last(), Some(&0x3B));
    let mut out = gif[..gif.len() - 1].to_vec();
    let sub_blocks = |out: &mut Vec<u8>, data: &[u8]| {
        for chunk in data.chunks(255) {
            out.push(chunk.len() as u8);
            out.extend_from_slice(chunk);
        }
        out.push(0);
    };
    out.extend_from_slice(&[0x21, 0xFE]);
    sub_blocks(&mut out, SECRET);
    // Plain text.
    out.extend_from_slice(&[0x21, 0x01, 12, 0, 0, 0, 0, 8, 0, 8, 0, 8, 8, 1, 0]);
    sub_blocks(&mut out, SECRET);
    // Looping with an extra sub-block after the defined one.
    out.extend_from_slice(&[0x21, 0xFF, 11]);
    out.extend_from_slice(b"NETSCAPE2.0");
    out.extend_from_slice(&[3, 1, 0, 0]);
    sub_blocks(&mut out, SECRET);
    // A graphic control extension with an extra sub-block.
    out.extend_from_slice(&[0x21, 0xF9, 4, 0, 10, 0, 0]);
    sub_blocks(&mut out, SECRET);
    out.extend_from_slice(&[0x21, 0xFF, 11]);
    out.extend_from_slice(b"XMP DataXMP");
    sub_blocks(&mut out, &xmp_packet());
    out.extend_from_slice(&[0x21, 0xFF, 11]);
    out.extend_from_slice(b"VENDOR01abc");
    sub_blocks(&mut out, SECRET);
    out.push(0x3B);
    out.extend_from_slice(SECRET);
    out
}

// ----- HEIF -----

fn iso_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out = ((body.len() + 8) as u32).to_be_bytes().to_vec();
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    out
}

fn full_box(kind: &[u8; 4], version: u8, body: &[u8]) -> Vec<u8> {
    let mut b = vec![version, 0, 0, 0];
    b.extend_from_slice(body);
    iso_box(kind, &b)
}

fn infe(id: u16, kind: &[u8; 4], extra: &[u8]) -> Vec<u8> {
    let mut b = id.to_be_bytes().to_vec();
    b.extend_from_slice(&[0, 0]);
    b.extend_from_slice(kind);
    b.push(0); // empty name
    b.extend_from_slice(extra);
    full_box(b"infe", 2, &b)
}

/// The parts of a synthetic HEIC file, for checking what stripping did.
pub struct Heif {
    pub bytes: Vec<u8>,
    /// Where the (fake) HEVC image data lies.
    pub image: std::ops::Range<usize>,
    pub exif: std::ops::Range<usize>,
    pub xmp: std::ops::Range<usize>,
}

/// Variations of the synthetic HEIC file, to probe what the stripper
/// refuses.
#[derive(Clone)]
pub struct HeifOpts {
    /// Further top-level boxes.
    pub extra_top: Vec<u8>,
    /// The image item's `infe` version.
    pub infe_version: u8,
    /// The Exif item's type.
    pub exif_type: [u8; 4],
    /// Further item properties.
    pub extra_ipco: Vec<u8>,
    /// Further boxes in `iinf`.
    pub extra_iinf: Vec<u8>,
    /// An `iloc` entry for an item with no `infe`.
    pub orphan_item: bool,
    /// The handler name.
    pub hdlr_name: Vec<u8>,
    /// A `dinf` box, if any.
    pub dinf: Option<Vec<u8>>,
    /// An `iref` box, if any.
    pub iref: Option<Vec<u8>>,
    /// The image item's data is split into this many one-byte extents
    /// (0: one extent of the usual data).
    pub image_extents: u16,
}

impl Default for HeifOpts {
    fn default() -> Self {
        Self {
            extra_top: Vec::new(),
            infe_version: 2,
            exif_type: *b"Exif",
            extra_ipco: Vec::new(),
            extra_iinf: Vec::new(),
            orphan_item: false,
            hdlr_name: b"Handler made by ExampleCam\0".to_vec(),
            dinf: None,
            iref: None,
            image_extents: 0,
        }
    }
}

pub fn iso_box_pub(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    iso_box(kind, body)
}

pub fn full_box_pub(kind: &[u8; 4], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut b = flags.to_be_bytes().to_vec();
    b[0] = version;
    b.extend_from_slice(body);
    iso_box(kind, &b)
}

/// A synthetic HEIC file: one `hvc1` image item (with fake coded data), an
/// Exif item and an XMP item in `mdat`, an unreferenced leftover in `mdat`,
/// a `uuid` box, an ICC profile naming the camera, and a handler name, all
/// carrying the secret or the camera. `extra_top` is appended as further
/// top-level boxes; `infe_version` sets the image item's info version.
pub fn heif(extra_top: &[u8], infe_version: u8) -> Heif {
    heif_with(HeifOpts {
        extra_top: extra_top.to_vec(),
        infe_version,
        ..HeifOpts::default()
    })
}

pub fn heif_with(o: HeifOpts) -> Heif {
    let image_data = if o.image_extents == 0 {
        b"HEVC-CODED-IMAGE-DATA-0123456789".to_vec()
    } else {
        (0..o.image_extents).map(|i| (i % 251) as u8 | 1).collect()
    };
    let mut exif_data = vec![0, 0, 0, 6];
    exif_data.extend_from_slice(b"Exif\0\0");
    exif_data.extend_from_slice(&exif_tiff(Some(6)));
    let xmp_data = xmp_packet();
    let mut leftover = b"leftover ".to_vec();
    leftover.extend_from_slice(SECRET);

    let ftyp = iso_box(b"ftyp", b"heic\0\0\0\0mif1heic");
    let build = |mdat_start: usize| -> Vec<u8> {
        let mut hdlr_body = b"\0\0\0\0pict\0\0\0\0\0\0\0\0\0\0\0\0".to_vec();
        hdlr_body.extend_from_slice(&o.hdlr_name);
        let hdlr = full_box(b"hdlr", 0, &hdlr_body);
        let pitm = full_box(b"pitm", 0, &1u16.to_be_bytes());
        let mut entries = 3u16.to_be_bytes().to_vec();
        let mut hvc = infe(1, b"hvc1", &[]);
        if o.infe_version != 2 {
            hvc[8] = o.infe_version;
        }
        entries.extend(hvc);
        entries.extend(infe(2, &o.exif_type, &[]));
        entries.extend(infe(3, b"mime", b"application/rdf+xml\0"));
        entries.extend_from_slice(&o.extra_iinf);
        let iinf = full_box(b"iinf", 0, &entries);
        // iloc version 1: offset 4, length 4, base 0, index 0.
        let mut il = vec![0x44, 0x00];
        let items = 3 + u16::from(o.orphan_item);
        il.extend_from_slice(&items.to_be_bytes());
        let body = mdat_start + 8;
        let push = |il: &mut Vec<u8>, id: u16, extents: &[(usize, usize)]| {
            il.extend_from_slice(&id.to_be_bytes());
            il.extend_from_slice(&0u16.to_be_bytes()); // construction method 0
            il.extend_from_slice(&0u16.to_be_bytes()); // data reference 0
            il.extend_from_slice(&(extents.len() as u16).to_be_bytes());
            for &(off, len) in extents {
                il.extend_from_slice(&(off as u32).to_be_bytes());
                il.extend_from_slice(&(len as u32).to_be_bytes());
            }
        };
        let image_extents: Vec<(usize, usize)> = if o.image_extents == 0 {
            vec![(body, image_data.len())]
        } else {
            (0..image_data.len()).map(|i| (body + i, 1)).collect()
        };
        push(&mut il, 1, &image_extents);
        push(&mut il, 2, &[(body + image_data.len(), exif_data.len())]);
        push(
            &mut il,
            3,
            &[(body + image_data.len() + exif_data.len(), xmp_data.len())],
        );
        if o.orphan_item {
            push(&mut il, 9, &[(body, 4)]);
        }
        let iloc = full_box(b"iloc", 1, &il);
        let ispe = full_box(b"ispe", 0, &[0, 0, 0, 64, 0, 0, 0, 48]);
        let irot = iso_box(b"irot", &[1]);
        let mut colr_body = b"prof".to_vec();
        colr_body.extend(icc_profile());
        let colr = iso_box(b"colr", &colr_body);
        let mut ipco_body = ispe;
        ipco_body.extend(irot);
        ipco_body.extend(colr);
        ipco_body.extend_from_slice(&o.extra_ipco);
        let ipco = iso_box(b"ipco", &ipco_body);
        let ipma = full_box(b"ipma", 0, &[0, 0, 0, 1, 0, 1, 3, 0x81, 0x02, 0x03]);
        let mut iprp_body = ipco;
        iprp_body.extend(ipma);
        let iprp = iso_box(b"iprp", &iprp_body);
        let mut meta_body = hdlr;
        for b in [pitm, iinf, iloc, iprp] {
            meta_body.extend(b);
        }
        if let Some(d) = &o.dinf {
            meta_body.extend_from_slice(d);
        }
        if let Some(r) = &o.iref {
            meta_body.extend_from_slice(r);
        }
        full_box(b"meta", 0, &meta_body)
    };
    // The meta box's size doesn't depend on the offsets, so build it twice.
    let meta_len = build(0).len();
    let mdat_start = ftyp.len() + meta_len;
    let meta = build(mdat_start);
    let mut mdat_body = image_data.clone();
    mdat_body.extend_from_slice(&exif_data);
    mdat_body.extend_from_slice(&xmp_data);
    mdat_body.extend_from_slice(&leftover);
    let mdat = iso_box(b"mdat", &mdat_body);
    let mut uuid_body = vec![0xBE; 16];
    uuid_body.extend_from_slice(SECRET);
    let uuid = iso_box(b"uuid", &uuid_body);

    let mut bytes = ftyp;
    bytes.extend(meta);
    bytes.extend(mdat);
    bytes.extend(uuid);
    bytes.extend_from_slice(&o.extra_top);
    let body = mdat_start + 8;
    let exif_start = body + image_data.len();
    let xmp_start = exif_start + exif_data.len();
    Heif {
        bytes,
        image: body..exif_start,
        exif: exif_start..xmp_start,
        xmp: xmp_start..xmp_start + xmp_data.len(),
    }
}

pub fn moov_box() -> Vec<u8> {
    iso_box(b"moov", SECRET)
}

// ----- Sealed files without cryptography, for draft tests -----

/// A MediaRef for a plaintext of `len` bytes, with an invented key and
/// address derived from `n`.
pub fn fake_ref(n: u8, len: u64) -> MediaRef {
    MediaRef {
        key: MediaKeyBytes::new([n; 32]),
        address: ContentAddress([n.wrapping_add(1); 32]),
        padded_len: bello_crypto::padding::padded_len(len).unwrap(),
    }
}

pub fn fake_file(n: u8, len: u64) -> SealedFile {
    SealedFile {
        media_ref: fake_ref(n, len),
        len,
    }
}

pub fn fake_image_file(n: u8, mime: &str, w: u32, h: u32) -> SealedImageFile {
    SealedImageFile {
        file: fake_file(n, 1000 + u64::from(n)),
        mime: mime.into(),
        width: w,
        height: h,
    }
}

/// A sealed JPEG with a thumbnail, or a HEIC with a rendition and a
/// thumbnail.
pub fn fake_jpeg(n: u8) -> SealedImage {
    SealedImage {
        original: fake_image_file(n, "image/jpeg", 1024, 768),
        rendition: None,
        thumb: Some(fake_image_file(n.wrapping_add(100), "image/jpeg", 512, 384)),
    }
}

pub fn fake_heic(n: u8) -> SealedImage {
    SealedImage {
        original: fake_image_file(n, "image/heic", 4032, 3024),
        rendition: Some(fake_image_file(
            n.wrapping_add(50),
            "image/jpeg",
            2048,
            1536,
        )),
        thumb: Some(fake_image_file(n.wrapping_add(100), "image/jpeg", 512, 384)),
    }
}
