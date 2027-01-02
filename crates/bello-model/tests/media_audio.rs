// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Audio metadata stripping: for each format, tags, locations, names and
//! hidden bytes go, the coded audio plays the same, stripping is
//! idempotent, and hostile input is refused rather than misread. Files are
//! invented; metadata is a fake marker string.

mod media_util;

use bello_model::ids::Id;
use bello_model::media::import::{ImportError, import_audio};
use bello_model::media::model::{Source, SourceKind};
use bello_model::media::prepare::PrepareError;
use bello_model::media::seal::{BlobStore, MediaSealer, MemoryBlobStore, StreamSealer};
use bello_model::media::strip::{
    AudioFormat, Removed, StripError, detect_audio, is_clean_audio, strip_audio,
};
use bello_model::media::{MediaDetails, MediaLibraryDraft};
use bello_model::peer::PeerId;
use bello_model::vocab::fixture::IdSource;
use media_util::audio::*;
use media_util::*;
use proptest::prelude::*;

/// The checks every stripped file must pass; returns the output.
fn assert_stripped(input: &[u8], format: AudioFormat) -> Vec<u8> {
    let s = strip_audio(input).unwrap();
    assert_eq!(s.format, format);
    assert!(!contains(&s.bytes, SECRET), "{format:?} keeps the secret");
    assert!(!contains(&s.bytes, CAMERA), "{format:?} keeps the camera");
    assert!(!s.removed.is_empty());
    let again = strip_audio(&s.bytes).unwrap();
    assert!(again.removed.is_empty(), "{:?}", again.removed);
    assert_eq!(again.bytes, s.bytes, "{format:?} isn't idempotent");
    assert!(is_clean_audio(&s.bytes));
    assert!(!is_clean_audio(input));
    s.bytes
}

#[test]
fn detects_formats() {
    assert_eq!(
        detect_audio(&mp4(Mp4Opts::default()).bytes),
        Some(AudioFormat::Mp4)
    );
    assert_eq!(detect_audio(&mp3(true).0), Some(AudioFormat::Mp3));
    assert_eq!(detect_audio(&mp3(false).0), Some(AudioFormat::Mp3));
    assert_eq!(detect_audio(&wav(true)), Some(AudioFormat::Wav));
    assert_eq!(detect_audio(b"OggS\0\x02"), None);
    assert_eq!(detect_audio(b"fLaC\0\0\0\x22"), None);
    assert_eq!(detect_audio(&heif(&[], 2).bytes), None);
    assert_eq!(detect_audio(&jpeg(8, 8)), None);
    assert_eq!(
        strip_audio(b"OggS\0\x02"),
        Err(StripError::UnsupportedFormat)
    );
    let mut three_gp = mp4(Mp4Opts::default()).bytes;
    three_gp[8..12].copy_from_slice(b"3gp4");
    assert_eq!(detect_audio(&three_gp), Some(AudioFormat::ThreeGpp));
    assert_eq!(strip_audio(&three_gp).unwrap().format.mime(), "audio/3gpp");
}

#[test]
fn mp4_strips_tags_location_chapters_and_hidden_bytes() {
    for moov_first in [true, false] {
        for co64 in [false, true] {
            let f = mp4(Mp4Opts {
                moov_first,
                co64,
                metadata: true,
            });
            let out = assert_stripped(&f.bytes, AudioFormat::Mp4);
            let s = strip_audio(&f.bytes).unwrap();
            for r in [
                Removed::Tags,
                Removed::Track,
                Removed::Timestamp,
                Removed::Vendor,
                Removed::UnreferencedData,
            ] {
                assert!(s.removed.contains(&r), "{r:?}");
            }
            for gone in [
                &b"udta"[..],
                b"\xA9xyz",
                b"ilst",
                b"uuid",
                b"free",
                b"tref",
                b"Chapters",
            ] {
                assert!(!contains(&out, gone), "{:?}", String::from_utf8_lossy(gone));
            }
            // The sound plays the same: every sample, read through the
            // rewritten chunk offsets, is byte for byte the original.
            assert_eq!(
                sound_samples(&out),
                f.samples,
                "moov_first {moov_first} co64 {co64}"
            );
            assert_eq!(sound_samples(&f.bytes), f.samples);
            assert!(out.len() < f.bytes.len());
        }
    }
}

#[test]
fn clean_files_are_unchanged() {
    for input in [
        mp4(Mp4Opts {
            metadata: false,
            ..Mp4Opts::default()
        })
        .bytes,
        mp3(false).0,
        wav(false),
    ] {
        let s = strip_audio(&input).unwrap();
        assert!(s.removed.is_empty(), "{:?}: {:?}", s.format, s.removed);
        assert_eq!(s.bytes, input);
        assert!(is_clean_audio(&input));
    }
}

#[test]
fn mp3_keeps_only_frames() {
    let (file, frames) = mp3(true);
    let out = assert_stripped(&file, AudioFormat::Mp3);
    assert_eq!(out, frames);
    let s = strip_audio(&file).unwrap();
    for r in [Removed::Tags, Removed::Vendor, Removed::TrailingData] {
        assert!(s.removed.contains(&r), "{r:?}");
    }
    assert!(!contains(&out, b"ID3"));
    assert!(!contains(&out, b"APETAGEX"));
    assert!(!contains(&out, b"TAG"));
}

#[test]
fn mp3_refuses_files_without_frames_and_free_format() {
    let tag_only = id3v2();
    assert_eq!(strip_audio(&tag_only), Err(StripError::Unsupported));
    let mut free = mp3_frame(0);
    free[2] &= 0x0F; // bitrate index 0: free format
    let free = [free.clone(), free].concat();
    assert_eq!(strip_audio(&free), Err(StripError::UnsupportedFormat));
    let junk_after_tag = [id3v2(), b"nothing but junk".to_vec()].concat();
    assert_eq!(strip_audio(&junk_after_tag), Err(StripError::Unsupported));
}

#[test]
fn wav_keeps_format_and_samples_only() {
    let input = wav(true);
    let out = assert_stripped(&input, AudioFormat::Wav);
    // fmt cut to its 18 defined bytes (cbSize 0), then the data unchanged.
    let mut expected = b"RIFF\x54\x01\0\0WAVEfmt \x12\0\0\0".to_vec();
    expected.extend_from_slice(&WAV_FMT);
    expected.extend_from_slice(&[0, 0]);
    expected.extend_from_slice(b"data\x2d\x01\0\0");
    expected.extend_from_slice(&pcm());
    expected.push(0);
    assert_eq!(out, expected);
    let s = strip_audio(&input).unwrap();
    for r in [Removed::Tags, Removed::Vendor, Removed::TrailingData] {
        assert!(s.removed.contains(&r), "{r:?}");
    }
    assert!(contains(&out, &pcm()));
    assert!(!contains(&out, b"LIST"));
}

#[test]
fn wav_structures_it_cant_account_for_are_refused() {
    let mut rf64 = wav(false);
    rf64[0..4].copy_from_slice(b"RF64");
    assert_eq!(strip_audio(&rf64), Err(StripError::Unsupported));
    // No data chunk.
    let mut no_data = b"RIFF\x1c\0\0\0WAVEfmt \x10\0\0\0".to_vec();
    no_data.extend_from_slice(&WAV_FMT);
    assert_eq!(strip_audio(&no_data), Err(StripError::Unsupported));
    // A chunk longer than the file.
    let mut long = wav(false);
    let n = long.len();
    long[n - 306..n - 302].copy_from_slice(&9999u32.to_le_bytes());
    assert_eq!(strip_audio(&long), Err(StripError::Malformed));
}

/// Replaces the first occurrence of `from` with `to` (same length).
fn patch(b: &mut [u8], from: &[u8], to: &[u8]) {
    assert_eq!(from.len(), to.len());
    let at = b.windows(from.len()).position(|w| w == from).unwrap();
    b[at..at + to.len()].copy_from_slice(to);
}

#[test]
fn mp4_structures_it_cant_account_for_are_refused() {
    let base = || mp4(Mp4Opts::default()).bytes;
    // A video track.
    let mut video = base();
    patch(&mut video, b"text", b"vide");
    assert_eq!(strip_audio(&video), Err(StripError::Unsupported));
    // An unknown sample description.
    let mut codec = base();
    patch(&mut codec, b"mp4a", b"enca");
    assert_eq!(strip_audio(&codec), Err(StripError::Unsupported));
    // Sample data in another file.
    let mut external = base();
    patch(&mut external, b"url \0\0\0\x01", b"url \0\0\0\0");
    assert_eq!(strip_audio(&external), Err(StripError::Unsupported));
    // An elementary stream that names a URL.
    let mut url = base();
    patch(
        &mut url,
        &[0x03, 0x19, 0x00, 0x01, 0x00],
        &[0x03, 0x19, 0x00, 0x01, 0x40],
    );
    assert_eq!(strip_audio(&url), Err(StripError::Unsupported));
    // A fragmented file.
    let mut fragmented = base();
    fragmented.extend_from_slice(&iso_box_pub(b"moof", &[0; 8]));
    assert_eq!(strip_audio(&fragmented), Err(StripError::Unsupported));
    // An unknown box in the sample table.
    let mut unknown = base();
    patch(&mut unknown, b"stts", b"zzzz");
    assert_eq!(strip_audio(&unknown), Err(StripError::Unsupported));
    // A chunk offset outside mdat.
    let mut outside = mp4(Mp4Opts {
        metadata: false,
        ..Mp4Opts::default()
    })
    .bytes;
    let at = outside.windows(4).position(|w| w == b"stco").unwrap() + 12;
    outside[at..at + 4].copy_from_slice(&8u32.to_be_bytes());
    assert_eq!(strip_audio(&outside), Err(StripError::Unsupported));
    // No sound track at all.
    let mut silent = base();
    patch(&mut silent, b"soun", b"text");
    assert_eq!(strip_audio(&silent), Err(StripError::Unsupported));
}

#[test]
fn truncated_files_are_refused_not_misread() {
    for (f, last) in [(mp4(Mp4Opts::default()).bytes, true), (wav(true), false)] {
        let n = f.len();
        // Cutting a WAV file's trailing data only is fine.
        let cuts = if last {
            vec![n / 3, n / 2, n - 1]
        } else {
            vec![n / 3, n / 2]
        };
        for cut in cuts {
            assert!(strip_audio(&f[..cut]).is_err(), "cut at {cut}");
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
            0 => mp4(Mp4Opts::default()).bytes,
            1 => mp4(Mp4Opts { moov_first: false, co64: true, metadata: true }).bytes,
            2 => mp3(true).0,
            3 => wav(true),
            _ => mp4(Mp4Opts { metadata: false, ..Mp4Opts::default() }).bytes,
        };
        for (at, byte) in flips {
            let n = f.len();
            f[at % n] = byte;
        }
        let keep = cut % (f.len() + 1);
        f.truncate(keep.max(1));
        if let Ok(s) = strip_audio(&f) {
            let again = strip_audio(&s.bytes).unwrap();
            prop_assert!(again.removed.is_empty(), "{:?}", again.removed);
            prop_assert_eq!(again.bytes, s.bytes);
        }
    }
}

// ----- Import -----

struct Setup {
    draft: MediaLibraryDraft,
    store: MemoryBlobStore,
    ids: IdSource,
}

impl Setup {
    fn new() -> Self {
        let mut draft = MediaLibraryDraft::new(PeerId::new(4).unwrap());
        draft.create().unwrap();
        Self {
            draft,
            store: MemoryBlobStore::default(),
            ids: IdSource::new(4),
        }
    }

    fn import(
        &mut self,
        bytes: &[u8],
        mime: &str,
        kind: SourceKind,
    ) -> Result<(Id, bello_model::media::import::AudioImport), ImportError> {
        let id = self.ids.next_id();
        import_audio(
            &mut self.draft,
            id,
            bytes,
            mime,
            1_000,
            &MediaDetails::new(Source::new(kind)),
            &StreamSealer,
            &mut self.store,
        )
        .map(|r| (id, r))
    }

    fn plaintext(&self, id: Id) -> Vec<u8> {
        let item = &self.draft.model().items[&id];
        let blob = self.store.get(&item.media_ref.address).unwrap();
        StreamSealer.open(&item.media_ref, &blob).unwrap().to_vec()
    }
}

#[test]
fn imported_audio_is_stripped_before_sealing() {
    let mut s = Setup::new();
    for (bytes, mime) in [
        (mp4(Mp4Opts::default()).bytes, "audio/mp4"),
        (mp3(true).0, "audio/mpeg"),
        (wav(true), "audio/wav"),
    ] {
        for kind in [
            SourceKind::File,
            SourceKind::Import,
            SourceKind::Copy,
            SourceKind::Recording,
        ] {
            let (id, report) = s.import(&bytes, "audio/x-whatever", kind).unwrap();
            assert!(report.stripped);
            assert!(
                report.removed.contains(&Removed::Tags)
                    || report.removed.contains(&Removed::Vendor)
            );
            let item = &s.draft.model().items[&id];
            assert_eq!(item.mime, mime, "the detected format's MIME type");
            assert!(item.personal, "imported audio is personal by default");
            let plain = s.plaintext(id);
            assert!(is_clean_audio(&plain));
            assert!(!contains(&plain, SECRET));
            assert!(!contains(&plain, CAMERA));
        }
    }
}

#[test]
fn imported_audio_that_cant_be_stripped_is_refused() {
    let mut s = Setup::new();
    let before = s.draft.model().items.len();
    for bytes in [b"OggS\0\x02 pretend Opus with a comment header".to_vec(), {
        let mut v = mp4(Mp4Opts::default()).bytes;
        patch(&mut v, b"text", b"vide");
        v
    }] {
        for kind in [
            SourceKind::File,
            SourceKind::Import,
            SourceKind::Copy,
            SourceKind::PhotoLibrary,
        ] {
            assert!(matches!(
                s.import(&bytes, "audio/ogg", kind),
                Err(ImportError::Prepare(PrepareError::Unsupported))
            ));
        }
    }
    assert_eq!(s.draft.model().items.len(), before);
    assert!(s.store.0.is_empty(), "nothing was sealed");
}

#[test]
fn recordings_and_speech_the_stripper_cant_read_are_kept_as_they_are() {
    let mut s = Setup::new();
    for kind in [SourceKind::Recording, SourceKind::Speech] {
        let (id, report) = s
            .import(b"pretend this is AMR audio", "audio/amr", kind)
            .unwrap();
        assert!(!report.stripped);
        assert_eq!(s.draft.model().items[&id].mime, "audio/amr");
        assert_eq!(s.plaintext(id), b"pretend this is AMR audio");
    }
}

#[test]
fn oversized_audio_is_refused() {
    let mut s = Setup::new();
    let big = vec![0u8; (bello_model::media::MAX_AUDIO_BYTES + 1) as usize];
    assert!(matches!(
        s.import(&big, "audio/wav", SourceKind::Recording),
        Err(ImportError::TooLarge)
    ));
}

#[test]
fn hostile_shapes_near_the_limit_stay_fast() {
    let n = bello_model::media::MAX_AUDIO_BYTES as usize;
    // Frame headers everywhere, none confirmed by a following frame.
    let headers: Vec<u8> = [0xFF, 0xFB, 0x90, 0x00].repeat(n / 4);
    // One real frame, then sync-like bytes all the way.
    let mut tail = mp3_frame(0);
    tail.resize(n, 0xFF);
    for f in [headers, tail] {
        let started = std::time::Instant::now();
        let _ = strip_audio(&f);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }
}

#[test]
fn mp4_keeps_only_priming_sample_groups() {
    let out = strip_audio(&mp4(Mp4Opts::default()).bytes).unwrap().bytes;
    assert!(contains(&out, b"sgpd\x01\0\0\0roll"));
    assert!(!contains(&out, b"zzzz"));
}

#[test]
fn mp4_many_chunks_and_mdats_stay_fast_and_are_capped() {
    use bello_model::media::strip::MAX_MP4_CHUNKS;
    let many = mp4_chunks(MAX_MP4_CHUNKS, 1_023);
    let started = std::time::Instant::now();
    let s = strip_audio(&many).unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(s.removed.is_empty(), "{:?}", s.removed);
    assert_eq!(
        strip_audio(&mp4_chunks(MAX_MP4_CHUNKS + 1, 0)),
        Err(StripError::Unsupported)
    );
    // A table far over the cap is refused from its entry count, before
    // anything is allocated for it: quickly, even in a debug build.
    let huge = mp4_chunks(8 << 20, 0);
    let started = std::time::Instant::now();
    assert_eq!(strip_audio(&huge), Err(StripError::Unsupported));
    assert!(
        started.elapsed() < std::time::Duration::from_millis(500),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn mp3_tags_are_skipped_by_their_declared_lengths() {
    let frames: Vec<Vec<u8>> = (0..6).map(mp3_frame).collect();
    for tag in [ape_with_fake_frames(), lyrics3_with_fake_frames(), id3v2()] {
        let file = [frames[..3].concat(), tag.clone(), frames[3..].concat(), tag].concat();
        let out = assert_stripped(&file, AudioFormat::Mp3);
        assert_eq!(out, frames.concat(), "the tag's fake frames are not audio");
    }
}

#[test]
fn mp3_needs_two_frames_in_a_row_after_stray_bytes() {
    let frames: Vec<Vec<u8>> = (0..4).map(mp3_frame).collect();
    // One lone frame after junk at the end is not taken for audio.
    let file = [frames.concat(), CAMERA.to_vec(), mp3_frame(9)].concat();
    assert_eq!(strip_audio(&file).unwrap().bytes, frames.concat());
    // Two in a row are.
    let file = [frames.concat(), CAMERA.to_vec(), mp3_frame(8), mp3_frame(9)].concat();
    let out = strip_audio(&file).unwrap().bytes;
    assert_eq!(out, [frames.concat(), mp3_frame(8), mp3_frame(9)].concat());
}

/// A WAV file with this format chunk.
fn wav_with_fmt(fmt: &[u8]) -> Vec<u8> {
    let mut body = b"WAVEfmt ".to_vec();
    body.extend_from_slice(&(fmt.len() as u32).to_le_bytes());
    body.extend_from_slice(fmt);
    if fmt.len() % 2 == 1 {
        body.push(0);
    }
    body.extend_from_slice(b"data\x04\0\0\0\x01\x02\x03\x04");
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

#[test]
fn wav_format_extensions_are_limited_by_format() {
    let with_ext = |tag: u16, ext: &[u8]| {
        let mut f = WAV_FMT.to_vec();
        f[0..2].copy_from_slice(&tag.to_le_bytes());
        f.extend_from_slice(&(ext.len() as u16).to_le_bytes());
        f.extend_from_slice(ext);
        f
    };
    // PCM with an extension it doesn't define: cut to 16 bytes.
    let pcm = strip_audio(&wav_with_fmt(&with_ext(1, SECRET))).unwrap();
    assert!(!contains(&pcm.bytes, SECRET));
    assert_eq!(pcm.bytes, wav_with_fmt(&WAV_FMT));
    // WAVE_FORMAT_EXTENSIBLE with its 22 bytes: kept.
    let ext = wav_with_fmt(&with_ext(0xFFFE, &[7; 22]));
    assert!(is_clean_audio(&ext));
    // The wrong size for the format, or an unknown format: refused.
    for bad in [
        with_ext(0xFFFE, &[7; 30]),
        with_ext(0x11, SECRET),
        with_ext(0x1234, &[]),
    ] {
        assert_eq!(
            strip_audio(&wav_with_fmt(&bad)),
            Err(StripError::Unsupported)
        );
    }
    // Microsoft ADPCM: the coefficient table's size follows its count.
    let mut adpcm = vec![0, 2, 7, 0];
    adpcm.extend_from_slice(&[1; 28]);
    assert!(is_clean_audio(&wav_with_fmt(&with_ext(2, &adpcm))));
    adpcm.push(0);
    assert_eq!(
        strip_audio(&wav_with_fmt(&with_ext(2, &adpcm))),
        Err(StripError::Unsupported)
    );
}
