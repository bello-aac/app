// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! STREAM for media through the public API.

use bello_crypto::padding;
use bello_crypto::stream::{
    self, Decryptor, Encryptor, MediaKey, SEALED_SEGMENT_LEN, SEGMENT_LEN, TAG_LEN, sealed_len,
};
use bello_crypto::{Error, Zeroizing};
use proptest::prelude::*;

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

const BOUNDARY_LENGTHS: [usize; 8] = [
    1,
    SEGMENT_LEN - 1,
    SEGMENT_LEN,
    SEGMENT_LEN + 1,
    2 * SEGMENT_LEN - 1,
    2 * SEGMENT_LEN,
    2 * SEGMENT_LEN + 1,
    3 * SEGMENT_LEN + 5,
];

#[test]
fn round_trip_at_segment_boundaries() {
    let key = MediaKey::generate().unwrap();
    for len in BOUNDARY_LENGTHS {
        let pt = data(len);
        let ct = stream::seal(&key, &pt).unwrap();
        assert_eq!(
            ct.len() as u64,
            sealed_len(len as u64).unwrap(),
            "len {len}"
        );
        assert_eq!(
            stream::open(&key, &ct).unwrap().as_slice(),
            pt.as_slice(),
            "len {len}"
        );
    }
}

#[test]
fn sealed_lengths() {
    assert_eq!(sealed_len(0), Some(0));
    assert_eq!(sealed_len(1), Some(17));
    assert_eq!(
        sealed_len(SEGMENT_LEN as u64),
        Some(SEALED_SEGMENT_LEN as u64)
    );
    assert_eq!(
        sealed_len(SEGMENT_LEN as u64 + 1),
        Some(SEALED_SEGMENT_LEN as u64 + 17)
    );
    assert_eq!(sealed_len(u64::MAX), None);
}

#[test]
fn io_helpers_match_in_memory() {
    let key = MediaKey::generate().unwrap();
    for len in BOUNDARY_LENGTHS {
        let pt = data(len);
        let mut ct = Vec::new();
        let written = stream::seal_stream(&key, &mut pt.as_slice(), &mut ct).unwrap();
        assert_eq!(written, ct.len() as u64);
        assert_eq!(
            stream::open(&key, &ct).unwrap().as_slice(),
            pt.as_slice(),
            "len {len}"
        );

        let mut out = Vec::new();
        let read = stream::open_stream(&key, &mut ct.as_slice(), &mut out).unwrap();
        assert_eq!(read, len as u64);
        assert_eq!(out, pt, "len {len}");
    }
}

/// A reader that returns at most 1000 bytes per call, to exercise partial
/// reads.
struct Trickle<'a>(&'a [u8]);

impl std::io::Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.0.len()).min(1000);
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

#[test]
fn io_helpers_handle_short_reads() {
    let key = MediaKey::generate().unwrap();
    let pt = data(2 * SEGMENT_LEN + 3);
    let mut ct = Vec::new();
    stream::seal_stream(&key, &mut Trickle(&pt), &mut ct).unwrap();
    assert_eq!(ct, {
        // Same segments as in memory; only the random key matters.
        let mut expected = Vec::new();
        stream::seal_stream(&key, &mut pt.as_slice(), &mut expected).unwrap();
        expected
    });
    let mut out = Vec::new();
    stream::open_stream(&key, &mut Trickle(&ct), &mut out).unwrap();
    assert_eq!(out, pt);
}

#[test]
fn truncation_is_detected() {
    let key = MediaKey::generate().unwrap();
    // Two full segments: dropping the second leaves a full segment that was
    // not sealed as the last.
    let ct = stream::seal(&key, &data(2 * SEGMENT_LEN)).unwrap();
    assert_eq!(
        stream::open(&key, &ct[..SEALED_SEGMENT_LEN]),
        Err(Error::Decryption)
    );
    let mut out = Vec::new();
    assert!(stream::open_stream(&key, &mut &ct[..SEALED_SEGMENT_LEN], &mut out).is_err());

    // Any shorter cut fails too.
    for cut in [
        1,
        TAG_LEN,
        SEALED_SEGMENT_LEN + 1,
        SEALED_SEGMENT_LEN + TAG_LEN,
        ct.len() - 1,
    ] {
        assert_eq!(
            stream::open(&key, &ct[..cut]),
            Err(Error::Decryption),
            "cut at {cut}"
        );
    }
    assert_eq!(stream::open(&key, &[]), Err(Error::Decryption));
}

#[test]
fn reordering_duplication_and_extension_are_detected() {
    let key = MediaKey::generate().unwrap();
    let ct = stream::seal(&key, &data(2 * SEGMENT_LEN + 10)).unwrap();
    let (s0, rest) = ct.split_at(SEALED_SEGMENT_LEN);
    let (s1, s2) = rest.split_at(SEALED_SEGMENT_LEN);

    let swapped = [s1, s0, s2].concat();
    assert_eq!(stream::open(&key, &swapped), Err(Error::Decryption));
    let duplicated = [s0, s0, s1, s2].concat();
    assert_eq!(stream::open(&key, &duplicated), Err(Error::Decryption));
    let dropped_middle = [s0, s2].concat();
    assert_eq!(stream::open(&key, &dropped_middle), Err(Error::Decryption));

    // Appending a final segment from another file under the same key.
    let other = stream::seal(&key, b"x").unwrap();
    assert_eq!(
        stream::open(&key, &[ct.as_slice(), &other].concat()),
        Err(Error::Decryption)
    );
}

#[test]
fn tampering_and_wrong_key_are_detected() {
    let key = MediaKey::generate().unwrap();
    let ct = stream::seal(&key, &data(SEGMENT_LEN + 100)).unwrap();
    for i in [
        0,
        100,
        SEALED_SEGMENT_LEN - 1,
        SEALED_SEGMENT_LEN,
        ct.len() - 1,
    ] {
        let mut bad = ct.clone();
        bad[i] ^= 1;
        assert_eq!(stream::open(&key, &bad), Err(Error::Decryption), "byte {i}");
    }
    assert_eq!(
        stream::open(&MediaKey::generate().unwrap(), &ct),
        Err(Error::Decryption)
    );
}

#[test]
fn incremental_api_enforces_segment_rules() {
    let key = MediaKey::generate().unwrap();
    let mut enc = Encryptor::new(&key);
    assert_eq!(enc.seal_segment(&[0u8; 10]), Err(Error::InvalidInput));
    let first = enc.seal_segment(&vec![1u8; SEGMENT_LEN]).unwrap();
    // A final segment may not be larger than a segment...
    assert_eq!(
        Encryptor::new(&key).finish(&vec![0u8; SEGMENT_LEN + 1]),
        Err(Error::InvalidInput)
    );
    // ...and may not be empty after a full one.
    let mut enc2 = Encryptor::new(&key);
    enc2.seal_segment(&vec![1u8; SEGMENT_LEN]).unwrap();
    assert_eq!(enc2.finish(&[]), Err(Error::InvalidInput));
    let last = enc.finish(b"tail").unwrap();

    let mut dec = Decryptor::new(&key);
    assert_eq!(dec.open_segment(&last), Err(Error::Decryption));
    let p0: Zeroizing<Vec<u8>> = dec.open_segment(&first).unwrap();
    assert_eq!(p0.as_slice(), vec![1u8; SEGMENT_LEN].as_slice());
    assert_eq!(dec.finish(&last).unwrap().as_slice(), b"tail");

    // The last segment can't be opened as a middle one, nor a middle one as
    // the last.
    let dec = Decryptor::new(&key);
    assert_eq!(dec.finish(&first), Err(Error::Decryption));
}

#[test]
fn padded_media_round_trip() {
    let key = MediaKey::generate().unwrap();
    let photo = data(SEGMENT_LEN * 2 + 777);
    let padded = padding::pad(&photo).unwrap();
    let ct = stream::seal(&key, &padded).unwrap();
    let opened = stream::open(&key, &ct).unwrap();
    assert_eq!(padding::unpad(&opened).unwrap(), photo.as_slice());
}

#[test]
fn media_key_storage_round_trip() {
    let key = MediaKey::generate().unwrap();
    let ct = stream::seal(&key, b"recording").unwrap();
    let restored = MediaKey::from_secret_bytes(key.expose_secret());
    assert_eq!(
        stream::open(&restored, &ct).unwrap().as_slice(),
        b"recording"
    );
    assert_eq!(format!("{key:?}"), "MediaKey(redacted)");
}

/// Media is padded to at least 256 bytes before sealing, so empty input is
/// refused on both sides, including a lone 16-byte tag.
#[test]
fn empty_input_is_refused() {
    let key = MediaKey::generate().unwrap();
    assert_eq!(stream::seal(&key, &[]), Err(Error::InvalidInput));
    assert_eq!(Encryptor::new(&key).finish(&[]), Err(Error::InvalidInput));
    let mut out = Vec::new();
    assert!(stream::seal_stream(&key, &mut &[][..], &mut out).is_err());

    // A lone 16-byte tag is rejected before decryption is attempted.
    assert_eq!(stream::open(&key, &[0u8; TAG_LEN]), Err(Error::Decryption));
    assert_eq!(
        Decryptor::new(&key).finish(&[0u8; TAG_LEN]),
        Err(Error::Decryption)
    );
    assert_eq!(stream::open(&key, &[]), Err(Error::Decryption));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]
    #[test]
    fn round_trip_any(len in 1usize..(3 * SEGMENT_LEN + 100), seed in any::<u8>()) {
        let key = MediaKey::generate().unwrap();
        let pt: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect();
        let ct = stream::seal(&key, &pt).unwrap();
        prop_assert_eq!(ct.len() as u64, sealed_len(len as u64).unwrap());
        let opened = stream::open(&key, &ct).unwrap();
        prop_assert_eq!(opened.as_slice(), pt.as_slice());
    }
}
