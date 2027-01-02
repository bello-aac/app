// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Invented audio files: MP4/M4A, MP3 and WAV with fake coded audio and
//! planted metadata (the fake location [`super::SECRET`] and camera
//! [`super::CAMERA`] in every kind of tag), and a reader that pulls the
//! sound samples back out, to check that a stripped file still plays the
//! same audio.

use super::{CAMERA, SECRET, full_box_pub as full, iso_box_pub as bx};

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// Options for [`mp4`].
#[derive(Clone, Copy, Debug)]
pub struct Mp4Opts {
    /// `moov` before `mdat` (as phones write for streaming), so removing
    /// boxes moves the sample data.
    pub moov_first: bool,
    /// 64-bit chunk offsets.
    pub co64: bool,
    /// Plant metadata everywhere; without it the file is already clean.
    pub metadata: bool,
}

impl Default for Mp4Opts {
    fn default() -> Self {
        Self {
            moov_first: true,
            co64: false,
            metadata: true,
        }
    }
}

/// An invented M4A file and the sound samples it holds.
pub struct Mp4 {
    pub bytes: Vec<u8>,
    pub samples: Vec<Vec<u8>>,
}

const SIZES: [usize; 6] = [20, 33, 17, 40, 25, 30];

fn sample(i: usize, len: usize) -> Vec<u8> {
    (0..len).map(|j| (0x21 + (i * 7 + j) % 90) as u8).collect()
}

fn hdlr(kind: &[u8; 4], name: &[u8]) -> Vec<u8> {
    let mut body = vec![0; 4];
    body.extend_from_slice(kind);
    body.extend_from_slice(&[0; 12]);
    body.extend_from_slice(name);
    full(b"hdlr", 0, 0, &body)
}

fn times(metadata: bool) -> Vec<u8> {
    if metadata {
        vec![0xDA, 0xDA, 0xDA, 0x01, 0xDA, 0xDA, 0xDA, 0x02]
    } else {
        vec![0; 8]
    }
}

fn stco(offsets: &[u64], co64: bool) -> Vec<u8> {
    let mut body = (offsets.len() as u32).to_be_bytes().to_vec();
    for &o in offsets {
        if co64 {
            body.extend_from_slice(&o.to_be_bytes());
        } else {
            body.extend_from_slice(&(o as u32).to_be_bytes());
        }
    }
    full(if co64 { b"co64" } else { b"stco" }, 0, 0, &body)
}

fn esds() -> Vec<u8> {
    full(
        b"esds",
        0,
        0,
        &[
            0x03, 0x19, 0x00, 0x01, 0x00, 0x04, 0x11, 0x40, 0x15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0x05, 0x02, 0x12, 0x10, 0x06, 0x01, 0x02,
        ],
    )
}

/// AAC priming (`roll`), kept; with `metadata`, a sample group of an
/// unknown type holding the place, dropped.
fn groups(metadata: bool) -> Vec<u8> {
    let roll = full(
        b"sgpd",
        1,
        0,
        &[b'r', b'o', b'l', b'l', 0, 0, 0, 2, 0, 0, 0, 1, 0xFF, 0xFF],
    );
    let roll_map = full(
        b"sbgp",
        0,
        0,
        &[b'r', b'o', b'l', b'l', 0, 0, 0, 1, 0, 0, 0, 6, 0, 0, 0, 1],
    );
    if !metadata {
        return cat(&[&roll, &roll_map]);
    }
    let mut odd = b"zzzz".to_vec();
    odd.extend_from_slice(&(SECRET.len() as u32).to_be_bytes());
    odd.extend_from_slice(&[0, 0, 0, 1]);
    odd.extend_from_slice(SECRET);
    cat(&[
        &roll,
        &roll_map,
        &full(b"sgpd", 1, 0, &odd),
        &full(
            b"sbgp",
            0,
            0,
            &[b'z', b'z', b'z', b'z', 0, 0, 0, 1, 0, 0, 0, 6, 0, 0, 0, 1],
        ),
    ])
}

fn mp4a() -> Vec<u8> {
    let mut body = vec![0, 0, 0, 0, 0, 0, 0, 1]; // reserved, data reference 1
    body.extend_from_slice(&[0; 8]); // version 0, revision, vendor
    body.extend_from_slice(&[0, 1, 0, 16, 0, 0, 0, 0]); // mono, 16-bit
    body.extend_from_slice(&[0xAC, 0x44, 0, 0]); // 44.1 kHz
    body.extend_from_slice(&esds());
    bx(b"mp4a", &body)
}

fn sound_trak(offsets: &[u64], o: Mp4Opts) -> Vec<u8> {
    let mut tkhd = times(o.metadata);
    tkhd.extend_from_slice(&[0, 0, 0, 1]);
    tkhd.extend_from_slice(&[0; 72]);
    let mut mdhd = times(o.metadata);
    mdhd.extend_from_slice(&[0, 0, 0xAC, 0x44, 0, 0, 0x18, 0, 0x55, 0xC4, 0, 0]);
    let mut stsz = vec![0, 0, 0, 0, 0, 0, 0, 6];
    for s in SIZES {
        stsz.extend_from_slice(&(s as u32).to_be_bytes());
    }
    let stbl = bx(
        b"stbl",
        &cat(&[
            &full(b"stsd", 0, 0, &cat(&[&[0, 0, 0, 1], &mp4a()])),
            &full(b"stts", 0, 0, &[0, 0, 0, 1, 0, 0, 0, 6, 0, 0, 4, 0]),
            &full(
                b"stsc",
                0,
                0,
                &[0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1],
            ),
            &full(b"stsz", 0, 0, &stsz),
            &stco(offsets, o.co64),
            &groups(o.metadata),
        ]),
    );
    let minf = bx(
        b"minf",
        &cat(&[
            &full(b"smhd", 0, 0, &[0; 4]),
            &bx(
                b"dinf",
                &full(
                    b"dref",
                    0,
                    0,
                    &cat(&[&[0, 0, 0, 1], &full(b"url ", 0, 1, &[])]),
                ),
            ),
            &stbl,
        ]),
    );
    let name: &[u8] = if o.metadata {
        b"ExampleCam Sound Handler\0"
    } else {
        b"\0"
    };
    let mdia = bx(
        b"mdia",
        &cat(&[&full(b"mdhd", 0, 0, &mdhd), &hdlr(b"soun", name), &minf]),
    );
    let elst = full(
        b"elst",
        0,
        0,
        &[0, 0, 0, 1, 0, 0, 0x18, 0, 0, 0, 0, 0, 0, 1, 0, 0],
    );
    let mut parts = vec![full(b"tkhd", 0, 7, &tkhd), bx(b"edts", &elst), mdia];
    if o.metadata {
        parts.push(bx(b"tref", &bx(b"chap", &[0, 0, 0, 2])));
        parts.push(bx(b"udta", &bx(b"name", CAMERA)));
    }
    bx(b"trak", &parts.concat())
}

fn text_trak(offset: u64, len: usize) -> Vec<u8> {
    let mut tkhd = vec![0; 8];
    tkhd.extend_from_slice(&[0, 0, 0, 2]);
    tkhd.extend_from_slice(&[0; 72]);
    let stbl = bx(
        b"stbl",
        &cat(&[
            &full(b"stsd", 0, 0, &cat(&[&[0, 0, 0, 1], &bx(b"text", &[0; 8])])),
            &full(
                b"stsc",
                0,
                0,
                &[0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1],
            ),
            &full(
                b"stsz",
                0,
                0,
                &cat(&[&(len as u32).to_be_bytes(), &[0, 0, 0, 1]]),
            ),
            &stco(&[offset], false),
        ]),
    );
    let mdia = bx(
        b"mdia",
        &cat(&[
            &full(b"mdhd", 0, 0, &[0; 20]),
            &hdlr(b"text", b"Chapters\0"),
            &bx(b"minf", &stbl),
        ]),
    );
    bx(b"trak", &cat(&[&full(b"tkhd", 0, 7, &tkhd), &mdia]))
}

fn udta() -> Vec<u8> {
    // ©xyz: ISO 6709 location, as phones write it.
    let mut xyz = vec![0, 40, 0x15, 0xC7];
    xyz.extend_from_slice(b"+51.5000-000.1200+SECRET-PLACE-51N/\0\0\0\0\0");
    let ilst = bx(
        b"ilst",
        &cat(&[
            &bx(
                b"\xA9nam",
                &bx(b"data", &cat(&[&[0, 0, 0, 1, 0, 0, 0, 0], SECRET])),
            ),
            &bx(
                b"\xA9too",
                &bx(b"data", &cat(&[&[0, 0, 0, 1, 0, 0, 0, 0], CAMERA])),
            ),
        ]),
    );
    let meta = full(b"meta", 0, 0, &cat(&[&hdlr(b"mdir", b"appl\0"), &ilst]));
    bx(
        b"udta",
        &cat(&[&bx(b"\xA9xyz", &xyz), &meta, &bx(b"chpl", SECRET)]),
    )
}

/// An M4A file: one AAC track of six fake samples in three chunks, with,
/// when `metadata` is set, a `udta` holding a `©xyz` location, iTunes tags
/// and Nero chapters, a chapter text track whose sample names the place,
/// bytes no sample refers to, creation times, a handler name, and `uuid`
/// and `free` boxes.
pub fn mp4(o: Mp4Opts) -> Mp4 {
    let samples: Vec<Vec<u8>> = SIZES
        .iter()
        .enumerate()
        .map(|(i, &n)| sample(i, n))
        .collect();
    let chapter = cat(&[&[0, 16], SECRET]);
    // mdat body: chunk 1, junk, chunk 2, chapter text, chunk 3.
    let mut body = Vec::new();
    let mut rel = Vec::new();
    let mut chapter_at = 0;
    for chunk in 0..3 {
        rel.push(body.len());
        body.extend_from_slice(&samples[2 * chunk]);
        body.extend_from_slice(&samples[2 * chunk + 1]);
        if o.metadata && chunk == 0 {
            body.extend_from_slice(CAMERA);
        }
        if o.metadata && chunk == 1 {
            chapter_at = body.len();
            body.extend_from_slice(&chapter);
        }
    }
    let ftyp = bx(b"ftyp", b"M4A \0\0\0\0M4A mp42isom");
    let extra_top = if o.metadata {
        cat(&[
            &bx(b"free", CAMERA),
            &bx(b"uuid", &cat(&[&[0xBE; 16], SECRET])),
        ])
    } else {
        Vec::new()
    };
    let moov_for = |mdat_body: u64| {
        let offsets: Vec<u64> = rel.iter().map(|&r| mdat_body + r as u64).collect();
        let mut mvhd = times(o.metadata);
        mvhd.extend_from_slice(&[0; 88]);
        let mut parts = vec![full(b"mvhd", 0, 0, &mvhd), sound_trak(&offsets, o)];
        if o.metadata {
            parts.push(text_trak(mdat_body + chapter_at as u64, chapter.len()));
            parts.push(udta());
        }
        bx(b"moov", &parts.concat())
    };
    let mdat_header = 8u64;
    let bytes = if o.moov_first {
        let moov_len = moov_for(0).len() as u64;
        let at = (ftyp.len() + extra_top.len()) as u64 + moov_len + mdat_header;
        cat(&[&ftyp, &moov_for(at), &extra_top, &bx(b"mdat", &body)])
    } else {
        let at = (ftyp.len() + extra_top.len()) as u64 + mdat_header;
        cat(&[&ftyp, &extra_top, &bx(b"mdat", &body), &moov_for(at)])
    };
    Mp4 { bytes, samples }
}

/// A box found by [`find_boxes`]: kind, body start and end.
pub type Found = ([u8; 4], usize, usize);

/// The boxes in `b[start..end]` (32-bit sizes only, as the fixtures use).
pub fn find_boxes(b: &[u8], start: usize, end: usize) -> Vec<Found> {
    let mut out = Vec::new();
    let mut at = start;
    while at + 8 <= end {
        let size = u32::from_be_bytes(b[at..at + 4].try_into().unwrap()) as usize;
        let kind: [u8; 4] = b[at + 4..at + 8].try_into().unwrap();
        out.push((kind, at + 8, at + size));
        at += size;
    }
    out
}

fn child(b: &[u8], parent: Found, kind: &[u8; 4]) -> Option<Found> {
    find_boxes(b, parent.1, parent.2)
        .into_iter()
        .find(|c| &c.0 == kind)
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}

/// The sound samples of every sound track, read through the sample tables
/// as a player would (samples per chunk, sizes, chunk offsets).
pub fn sound_samples(b: &[u8]) -> Vec<Vec<u8>> {
    let moov = find_boxes(b, 0, b.len())
        .into_iter()
        .find(|c| &c.0 == b"moov")
        .unwrap();
    let mut out = Vec::new();
    for trak in find_boxes(b, moov.1, moov.2)
        .into_iter()
        .filter(|c| &c.0 == b"trak")
    {
        let mdia = child(b, trak, b"mdia").unwrap();
        let hdlr = child(b, mdia, b"hdlr").unwrap();
        if &b[hdlr.1 + 8..hdlr.1 + 12] != b"soun" {
            continue;
        }
        let stbl = child(b, child(b, mdia, b"minf").unwrap(), b"stbl").unwrap();
        let stsz = child(b, stbl, b"stsz").unwrap();
        let count = be32(b, stsz.1 + 8) as usize;
        let sizes: Vec<usize> = (0..count)
            .map(|i| be32(b, stsz.1 + 12 + 4 * i) as usize)
            .collect();
        let stsc = child(b, stbl, b"stsc").unwrap();
        let per_chunk = be32(b, stsc.1 + 12) as usize;
        let offsets: Vec<usize> = if let Some(co) = child(b, stbl, b"stco") {
            (0..be32(b, co.1 + 4) as usize)
                .map(|i| be32(b, co.1 + 8 + 4 * i) as usize)
                .collect()
        } else {
            let co = child(b, stbl, b"co64").unwrap();
            (0..be32(b, co.1 + 4) as usize)
                .map(|i| {
                    u64::from_be_bytes(b[co.1 + 8 + 8 * i..][..8].try_into().unwrap()) as usize
                })
                .collect()
        };
        let mut s = 0;
        for off in offsets {
            let mut at = off;
            for _ in 0..per_chunk {
                out.push(b[at..at + sizes[s]].to_vec());
                at += sizes[s];
                s += 1;
            }
        }
    }
    out
}

/// One MPEG-1 layer III frame (128 kbit/s, 44.1 kHz, 417 bytes) with fake
/// audio data.
pub fn mp3_frame(i: usize) -> Vec<u8> {
    let mut f = vec![0xFF, 0xFB, 0x90, 0x00];
    f.resize(417, 0x20 + (i % 64) as u8);
    f
}

/// An ID3v2.3 tag with title, software and a place.
pub fn id3v2() -> Vec<u8> {
    let frame = |id: &[u8; 4], text: &[u8]| {
        let mut f = id.to_vec();
        f.extend_from_slice(&(text.len() as u32 + 1).to_be_bytes());
        f.extend_from_slice(&[0, 0, 0]);
        f.extend_from_slice(text);
        f
    };
    let body = cat(&[&frame(b"TIT2", SECRET), &frame(b"TSSE", CAMERA)]);
    let n = body.len();
    let size = [
        (n >> 21) as u8 & 0x7F,
        (n >> 14) as u8 & 0x7F,
        (n >> 7) as u8 & 0x7F,
        n as u8 & 0x7F,
    ];
    cat(&[b"ID3\x03\x00\x00", &size, &body])
}

/// An MP3 file: eight frames, and with `metadata` an ID3v2 tag at the start,
/// another tag and junk between frames 3 and 4, a truncated frame, an APE tag
/// and an ID3v1 tag at the end. Returns the file and the frames alone.
pub fn mp3(metadata: bool) -> (Vec<u8>, Vec<u8>) {
    let frames: Vec<Vec<u8>> = (0..8).map(mp3_frame).collect();
    let audio = frames.concat();
    if !metadata {
        return (audio.clone(), audio);
    }
    let mut ape = b"APETAGEX\xD0\x07\0\0".to_vec();
    ape.extend_from_slice(SECRET);
    ape.extend_from_slice(b"APETAGEX\xD0\x07\0\0");
    let mut v1 = b"TAG".to_vec();
    v1.extend_from_slice(SECRET);
    v1.extend_from_slice(CAMERA);
    v1.resize(128, 0);
    let file = cat(&[
        &id3v2(),
        &frames[..3].concat(),
        &id3v2(),
        CAMERA,
        &frames[3..].concat(),
        &mp3_frame(9)[..100],
        &ape,
        &v1,
    ]);
    (file, audio)
}

fn riff_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut c = kind.to_vec();
    c.extend_from_slice(&(data.len() as u32).to_le_bytes());
    c.extend_from_slice(data);
    if data.len() % 2 == 1 {
        c.push(0);
    }
    c
}

/// 16-bit mono PCM at 8 kHz.
pub const WAV_FMT: [u8; 16] = [1, 0, 1, 0, 0x40, 0x1F, 0, 0, 0x80, 0x3E, 0, 0, 2, 0, 16, 0];

/// Fake PCM samples.
pub fn pcm() -> Vec<u8> {
    (0..301u32).map(|i| (i * 13 % 251) as u8).collect()
}

/// A WAV file; with `metadata`, a `LIST`/`INFO` chunk with a title and
/// software, `bext` with the place, `iXML`, an unknown chunk, a format chunk
/// with extra bytes, and trailing data.
pub fn wav(metadata: bool) -> Vec<u8> {
    let mut body = b"WAVE".to_vec();
    if metadata {
        let info = cat(&[
            b"INFO",
            &riff_chunk(b"INAM", SECRET),
            &riff_chunk(b"ISFT", CAMERA),
        ]);
        body.extend_from_slice(&riff_chunk(b"LIST", &info));
        body.extend_from_slice(&riff_chunk(b"bext", &cat(&[SECRET, &[0; 40]])));
        let mut fmt = WAV_FMT.to_vec();
        fmt.extend_from_slice(&[0, 0]); // cbSize 0: 18 bytes defined
        fmt.extend_from_slice(CAMERA);
        body.extend_from_slice(&riff_chunk(b"fmt ", &fmt));
        body.extend_from_slice(&riff_chunk(b"iXML", SECRET));
        body.extend_from_slice(&riff_chunk(b"zzzz", CAMERA));
    } else {
        body.extend_from_slice(&riff_chunk(b"fmt ", &WAV_FMT));
    }
    body.extend_from_slice(&riff_chunk(b"data", &pcm()));
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    if metadata {
        out.extend_from_slice(SECRET);
    }
    out
}

/// A minimal M4A with `chunks` one-byte samples, one per chunk, after
/// `empty_mdats` empty `mdat` boxes: the shape that makes chunk checks
/// expensive.
pub fn mp4_chunks(chunks: usize, empty_mdats: usize) -> Vec<u8> {
    let ftyp = bx(b"ftyp", b"M4A \0\0\0\0M4A mp42isom");
    let empties = bx(b"mdat", &[]).repeat(empty_mdats);
    let data_at = (ftyp.len() + empties.len() + 8) as u64;
    let offsets: Vec<u64> = (0..chunks as u64).map(|i| data_at + i).collect();
    let mdat = bx(b"mdat", &vec![0x42; chunks]);
    let stbl = bx(
        b"stbl",
        &cat(&[
            &full(b"stsd", 0, 0, &cat(&[&[0, 0, 0, 1], &mp4a()])),
            &full(
                b"stsc",
                0,
                0,
                &[0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1],
            ),
            &full(
                b"stsz",
                0,
                0,
                &cat(&[&[0, 0, 0, 1], &(chunks as u32).to_be_bytes()]),
            ),
            &stco(&offsets, false),
        ]),
    );
    let minf = bx(
        b"minf",
        &cat(&[
            &full(b"smhd", 0, 0, &[0; 4]),
            &bx(
                b"dinf",
                &full(
                    b"dref",
                    0,
                    0,
                    &cat(&[&[0, 0, 0, 1], &full(b"url ", 0, 1, &[])]),
                ),
            ),
            &stbl,
        ]),
    );
    let mdia = bx(
        b"mdia",
        &cat(&[&full(b"mdhd", 0, 0, &[0; 20]), &hdlr(b"soun", b"\0"), &minf]),
    );
    let trak = bx(b"trak", &cat(&[&full(b"tkhd", 0, 7, &[0; 80]), &mdia]));
    let moov = bx(b"moov", &cat(&[&full(b"mvhd", 0, 0, &[0; 96]), &trak]));
    cat(&[&ftyp, &empties, &mdat, &moov])
}

/// An APE tag with a header, whose items hold two fake MP3 frames.
pub fn ape_with_fake_frames() -> Vec<u8> {
    let items = [mp3_frame(40), mp3_frame(41), SECRET.to_vec()].concat();
    let size = (items.len() + 32) as u32;
    let head = |header: bool| {
        let mut h = b"APETAGEX".to_vec();
        h.extend_from_slice(&2000u32.to_le_bytes());
        h.extend_from_slice(&size.to_le_bytes());
        h.extend_from_slice(&1u32.to_le_bytes());
        h.extend_from_slice(&(if header { 0xA000_0000u32 } else { 0x8000_0000 }).to_le_bytes());
        h.extend_from_slice(&[0; 8]);
        h
    };
    [head(true), items, head(false)].concat()
}

/// A Lyrics3 version 2 tag whose lyrics field holds two fake MP3 frames.
pub fn lyrics3_with_fake_frames() -> Vec<u8> {
    let lyrics = [mp3_frame(50), mp3_frame(51), SECRET.to_vec()].concat();
    let mut t = b"LYRICSBEGIN".to_vec();
    t.extend_from_slice(b"IND00002");
    t.extend_from_slice(b"10");
    t.extend_from_slice(format!("LYR{:05}", lyrics.len()).as_bytes());
    t.extend_from_slice(&lyrics);
    let size = t.len();
    t.extend_from_slice(format!("{size:06}LYRICS200").as_bytes());
    t
}
