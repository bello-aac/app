// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Media sealing through the trait, with bello-crypto's real STREAM, and a
//! whole import: prepare, seal, store, record, then open again from what the
//! draft holds.

mod media_util;

use bello_model::media::draft::{ImageIds, MediaDetails, MediaLibraryDraft};
use bello_model::media::import::{ImportError, import_audio, import_image};
use bello_model::media::model::{Source, SourceKind};
use bello_model::media::seal::{MediaSealer, SealError, seal_file};
use bello_model::media::strip::is_clean;
use bello_model::media::{BlobStore, MemoryBlobStore, NoPlatformDecoder, StreamSealer};
use bello_model::peer::PeerId;
use bello_model::vocab::fixture::IdSource;
use media_util::*;

#[test]
fn stream_round_trip_through_the_trait() {
    let sealer: &dyn MediaSealer = &StreamSealer;
    // Empty, tiny, a segment boundary, and several segments.
    for len in [0usize, 1, 255, 65_535, 65_536, 200_000] {
        let plaintext: Vec<u8> = (0..len).map(|i| (i * 31) as u8).collect();
        let sealed = sealer.seal(&plaintext).unwrap();
        let padded = bello_crypto::padding::padded_len(len as u64).unwrap();
        assert_eq!(sealed.media_ref.padded_len, padded);
        assert_eq!(
            sealed.blob.len() as u64,
            bello_crypto::stream::sealed_len(padded).unwrap()
        );
        assert_eq!(
            sealed.media_ref.address.0,
            bello_crypto::hash::sha256(&sealed.blob)
        );
        let opened = sealer.open(&sealed.media_ref, &sealed.blob).unwrap();
        assert_eq!(&opened[..], &plaintext[..]);
    }
}

#[test]
fn every_file_gets_a_fresh_key() {
    let a = StreamSealer.seal(b"same bytes").unwrap();
    let b = StreamSealer.seal(b"same bytes").unwrap();
    assert_ne!(a.media_ref.key, b.media_ref.key);
    assert_ne!(a.media_ref.address, b.media_ref.address);
}

#[test]
fn tampering_is_refused() {
    let sealed = StreamSealer.seal(&[7u8; 70_000]).unwrap();
    let r = &sealed.media_ref;
    // A flipped bit: the content address no longer matches.
    let mut flipped = sealed.blob.clone();
    flipped[100] ^= 1;
    assert_eq!(StreamSealer.open(r, &flipped), Err(SealError::Open));
    // Truncated.
    assert_eq!(
        StreamSealer.open(r, &sealed.blob[..sealed.blob.len() - 1]),
        Err(SealError::Open)
    );
    // The right address but the wrong key.
    let mut wrong_key = r.clone();
    wrong_key.key = bello_model::media::MediaKeyBytes::new([9; 32]);
    assert_eq!(
        StreamSealer.open(&wrong_key, &sealed.blob),
        Err(SealError::Open)
    );
    // A wrong padded length.
    let mut wrong_len = r.clone();
    wrong_len.padded_len += 1;
    assert_eq!(
        StreamSealer.open(&wrong_len, &sealed.blob),
        Err(SealError::Open)
    );
}

#[test]
fn seal_file_stores_by_content_address() {
    let mut store = MemoryBlobStore::default();
    let f = seal_file(b"a recording", &StreamSealer, &mut store).unwrap();
    assert_eq!(f.len, 11);
    let blob = store.get(&f.media_ref.address).unwrap();
    assert_eq!(
        &StreamSealer.open(&f.media_ref, &blob).unwrap()[..],
        b"a recording"
    );
}

#[test]
fn import_end_to_end() {
    let mut draft = MediaLibraryDraft::new(PeerId::new(4).unwrap());
    draft.create().unwrap();
    let mut store = MemoryBlobStore::default();
    let mut ids = IdSource::new(4);
    let image = ImageIds {
        original: ids.next_id(),
        rendition: ids.next_id(),
        thumb: ids.next_id(),
    };
    let input = jpeg_with_metadata(&jpeg(800, 600), Some(6));
    let report = import_image(
        &mut draft,
        image,
        &input,
        &MediaDetails::new(Source::new(SourceKind::Camera)),
        &NoPlatformDecoder,
        &StreamSealer,
        &mut store,
    )
    .unwrap();
    assert!(!report.reencoded);
    assert!(report.thumb && !report.rendition);
    assert_eq!(store.0.len(), 2);
    // Open every stored file again from the MediaRef the draft holds: the
    // plaintext is clean and the server-side bytes reveal nothing.
    for id in [image.original, image.thumb] {
        let item = &draft.model().items[&id];
        let blob = store.get(&item.media_ref.address).unwrap();
        assert!(!contains(&blob, SECRET));
        let plain = StreamSealer.open(&item.media_ref, &blob).unwrap();
        assert_eq!(plain.len() as u64, item.len);
        assert!(is_clean(&plain));
        assert!(!contains(&plain, SECRET));
    }
    let original = &draft.model().items[&image.original];
    assert_eq!((original.width, original.height), (Some(600), Some(800)));

    let rec = ids.next_id();
    import_audio(
        &mut draft,
        rec,
        b"pretend this is AAC audio",
        "audio/mp4",
        1_200,
        &MediaDetails::new(Source::new(SourceKind::Recording)),
        &StreamSealer,
        &mut store,
    )
    .unwrap();
    assert!(draft.model().items[&rec].personal);

    // A refused import records nothing.
    let again = import_image(
        &mut draft,
        image,
        &input,
        &MediaDetails::new(Source::new(SourceKind::Camera)),
        &NoPlatformDecoder,
        &StreamSealer,
        &mut store,
    );
    assert!(matches!(again, Err(ImportError::Action(_))));
    assert!(matches!(
        import_image(
            &mut draft,
            image,
            b"nonsense",
            &MediaDetails::new(Source::new(SourceKind::File)),
            &NoPlatformDecoder,
            &StreamSealer,
            &mut store,
        ),
        Err(ImportError::Prepare(_))
    ));
}
