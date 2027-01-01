// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! ChaCha20-Poly1305 in the STREAM construction, for photos and audio.
//!
//! The layout is the age file format payload: the plaintext is split into
//! 64 KiB segments, each sealed with ChaCha20-Poly1305 under one random key
//! per file. Segment `i` uses the 12-byte nonce made of `i` as an 11-byte
//! big-endian counter followed by a flag byte, `0x01` for the final segment
//! and `0x00` otherwise. There is no associated data.
//!
//! Every segment but the last holds exactly 64 KiB of plaintext. The last
//! holds 1 to 64 KiB. So reordering, dropping, duplicating or truncating
//! segments is detected.
//!
//! Callers pad media with [`crate::padding`] before encrypting, so the
//! plaintext is at least 256 bytes (wire format section 7). Empty plaintext
//! is refused, and a blob's length is `len + 16 * ceil(len / 65536)`.

use std::io::{self, Read, Write};

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, AeadInOut, KeyInit, Payload};
use zeroize::Zeroizing;

use crate::Error;
use crate::secret::secret_type;

/// Plaintext bytes in every segment but the last.
pub const SEGMENT_LEN: usize = 64 * 1024;

/// Length of the Poly1305 tag on every segment.
pub const TAG_LEN: usize = 16;

/// Ciphertext bytes in every segment but the last.
pub const SEALED_SEGMENT_LEN: usize = SEGMENT_LEN + TAG_LEN;

const LAST: u8 = 0x01;
const NOT_LAST: u8 = 0x00;
/// The counter is 11 bytes wide.
const MAX_COUNTER: u128 = (1 << 88) - 1;

secret_type!(
    /// A random 256-bit key for one media file.
    ///
    /// The key is stored inside the encrypted document that references the
    /// file, so it can be exported with [`MediaKey::expose_secret`] for that
    /// purpose only.
    MediaKey,
    storable
);

/// The ciphertext length for a plaintext of `len` bytes,
/// `len + 16 * ceil(len / 65536)`, or `None` on overflow. (Empty plaintext
/// can't be sealed.)
pub fn sealed_len(len: u64) -> Option<u64> {
    let segments = len.div_ceil(SEGMENT_LEN as u64);
    len.checked_add(segments.checked_mul(TAG_LEN as u64)?)
}

fn nonce(counter: u128, last: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..11].copy_from_slice(&counter.to_be_bytes()[5..]);
    nonce[11] = if last { LAST } else { NOT_LAST };
    nonce
}

fn cipher(key: &MediaKey) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(key.secret_bytes().into())
}

/// Seals a media file held in memory. Fails with [`Error::InvalidInput`] if
/// `plaintext` is empty.
pub fn seal(key: &MediaKey, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    if plaintext.is_empty() {
        return Err(Error::InvalidInput);
    }
    let total = sealed_len(plaintext.len() as u64).ok_or(Error::InvalidInput)?;
    let mut out = Vec::with_capacity(usize::try_from(total).map_err(|_| Error::InvalidInput)?);
    let mut encryptor = Encryptor::new(key);
    let mut segments = plaintext.chunks(SEGMENT_LEN).peekable();
    while let Some(segment) = segments.next() {
        if segments.peek().is_some() {
            out.extend(encryptor.seal_segment(segment)?);
        } else {
            out.extend(encryptor.finish(segment)?);
            break;
        }
    }
    Ok(out)
}

/// Opens a media file held in memory.
pub fn open(key: &MediaKey, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if ciphertext.len() <= TAG_LEN {
        return Err(Error::Decryption);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    let mut decryptor = Decryptor::new(key);
    let mut segments = ciphertext.chunks(SEALED_SEGMENT_LEN).peekable();
    while let Some(segment) = segments.next() {
        if segments.peek().is_some() {
            out.extend_from_slice(&decryptor.open_segment(segment)?);
        } else {
            out.extend_from_slice(&decryptor.finish(segment)?);
            return Ok(out);
        }
    }
    unreachable!("the ciphertext is not empty, so there is a last segment")
}

/// Incremental STREAM encryption, one segment at a time.
pub struct Encryptor {
    cipher: ChaCha20Poly1305,
    counter: u128,
}

impl core::fmt::Debug for Encryptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Encryptor")
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

impl Encryptor {
    /// Starts encrypting a file under `key`.
    pub fn new(key: &MediaKey) -> Self {
        Self {
            cipher: cipher(key),
            counter: 0,
        }
    }

    /// Seals a segment that is not the last. It must hold exactly
    /// [`SEGMENT_LEN`] bytes.
    pub fn seal_segment(&mut self, segment: &[u8]) -> Result<Vec<u8>, Error> {
        if segment.len() != SEGMENT_LEN {
            return Err(Error::InvalidInput);
        }
        let sealed = self.seal(segment, false)?;
        self.counter += 1;
        Ok(sealed)
    }

    /// Seals the last segment, which holds 1 to [`SEGMENT_LEN`] bytes.
    pub fn finish(self, segment: &[u8]) -> Result<Vec<u8>, Error> {
        if segment.is_empty() || segment.len() > SEGMENT_LEN {
            return Err(Error::InvalidInput);
        }
        self.seal(segment, true)
    }

    fn seal(&self, segment: &[u8], last: bool) -> Result<Vec<u8>, Error> {
        if self.counter > MAX_COUNTER {
            return Err(Error::InvalidInput);
        }
        let nonce = nonce(self.counter, last);
        self.cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: segment,
                    aad: &[],
                },
            )
            .map_err(|_| Error::InvalidInput)
    }
}

/// Incremental STREAM decryption, one segment at a time.
///
/// The caller must know which segment is the last (for example because the
/// input ends after it) and pass it to [`Decryptor::finish`]. A stream that
/// ends without a valid last segment has been truncated.
pub struct Decryptor {
    cipher: ChaCha20Poly1305,
    counter: u128,
}

impl core::fmt::Debug for Decryptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Decryptor")
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

impl Decryptor {
    /// Starts decrypting a file sealed under `key`.
    pub fn new(key: &MediaKey) -> Self {
        Self {
            cipher: cipher(key),
            counter: 0,
        }
    }

    /// Opens a segment that is not the last. It must hold exactly
    /// [`SEALED_SEGMENT_LEN`] bytes.
    pub fn open_segment(&mut self, segment: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if segment.len() != SEALED_SEGMENT_LEN {
            return Err(Error::Decryption);
        }
        let plaintext = self.open(segment, false)?;
        self.counter += 1;
        Ok(plaintext)
    }

    /// Opens the last segment.
    pub fn finish(self, segment: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if segment.len() > SEALED_SEGMENT_LEN || segment.len() <= TAG_LEN {
            return Err(Error::Decryption);
        }
        self.open(segment, true)
    }

    fn open(&self, segment: &[u8], last: bool) -> Result<Zeroizing<Vec<u8>>, Error> {
        if self.counter > MAX_COUNTER {
            return Err(Error::Decryption);
        }
        let nonce = nonce(self.counter, last);
        let mut buffer = Zeroizing::new(segment.to_vec());
        self.cipher
            .decrypt_in_place((&nonce).into(), &[], &mut *buffer)
            .map_err(|_| Error::Decryption)?;
        Ok(buffer)
    }
}

/// Reads until `buf` is full or the reader ends. Returns the bytes read.
fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn to_io(e: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// Reads plaintext from `reader` until it ends and writes the sealed stream
/// to `writer`. Returns the number of ciphertext bytes written. Fails if the
/// reader is empty.
pub fn seal_stream(
    key: &MediaKey,
    reader: &mut impl Read,
    writer: &mut impl Write,
) -> io::Result<u64> {
    let mut encryptor = Encryptor::new(key);
    // Read one segment ahead, so the last segment is known before sealing.
    let mut current = Zeroizing::new(vec![0u8; SEGMENT_LEN]);
    let mut next = Zeroizing::new(vec![0u8; SEGMENT_LEN]);
    let mut current_len = read_full(reader, &mut current)?;
    let mut written = 0u64;
    loop {
        let next_len = if current_len == SEGMENT_LEN {
            read_full(reader, &mut next)?
        } else {
            0
        };
        if next_len == 0 {
            let sealed = encryptor.finish(&current[..current_len]).map_err(to_io)?;
            writer.write_all(&sealed)?;
            return Ok(written + sealed.len() as u64);
        }
        let sealed = encryptor.seal_segment(&current).map_err(to_io)?;
        writer.write_all(&sealed)?;
        written += sealed.len() as u64;
        core::mem::swap(&mut current, &mut next);
        current_len = next_len;
    }
}

/// Reads a sealed stream from `reader` until it ends and writes the
/// plaintext to `writer`. Returns the number of plaintext bytes written.
///
/// Plaintext is written segment by segment as each one authenticates. If
/// this returns an error, the plaintext already written is not the whole
/// file and must be discarded.
pub fn open_stream(
    key: &MediaKey,
    reader: &mut impl Read,
    writer: &mut impl Write,
) -> io::Result<u64> {
    let mut decryptor = Decryptor::new(key);
    let mut current = vec![0u8; SEALED_SEGMENT_LEN];
    let mut next = vec![0u8; SEALED_SEGMENT_LEN];
    let mut current_len = read_full(reader, &mut current)?;
    let mut written = 0u64;
    loop {
        let next_len = if current_len == SEALED_SEGMENT_LEN {
            read_full(reader, &mut next)?
        } else {
            0
        };
        if next_len == 0 {
            let plaintext = decryptor.finish(&current[..current_len]).map_err(to_io)?;
            writer.write_all(&plaintext)?;
            return Ok(written + plaintext.len() as u64);
        }
        let plaintext = decryptor.open_segment(&current).map_err(to_io)?;
        writer.write_all(&plaintext)?;
        written += plaintext.len() as u64;
        core::mem::swap(&mut current, &mut next);
        current_len = next_len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{hex, load};

    /// The segment cipher is plain ChaCha20-Poly1305 (RFC 8439).
    #[test]
    fn chacha20poly1305_known_answer() {
        let file = load(include_str!(
            "../tests/vectors/rfc8439-chacha20poly1305.json"
        ));
        for v in file["vectors"].as_array().unwrap() {
            let key: [u8; 32] = hex(&v["key"]).try_into().unwrap();
            let nonce: [u8; 12] = hex(&v["nonce"]).try_into().unwrap();
            let cipher = cipher(&MediaKey::from_secret_bytes(&key));
            let aad = hex(&v["aad"]);
            let plaintext = hex(&v["plaintext"]);
            let mut expected = hex(&v["ciphertext"]);
            expected.extend(hex(&v["tag"]));
            let sealed = cipher
                .encrypt(
                    (&nonce).into(),
                    Payload {
                        msg: &plaintext,
                        aad: &aad,
                    },
                )
                .unwrap();
            assert_eq!(sealed, expected, "{}", v["name"]);
            let opened = cipher
                .decrypt(
                    (&nonce).into(),
                    Payload {
                        msg: &sealed,
                        aad: &aad,
                    },
                )
                .unwrap();
            assert_eq!(opened, plaintext);
        }
    }

    #[test]
    fn nonce_layout() {
        assert_eq!(nonce(0, false), [0; 12]);
        assert_eq!(nonce(0, true), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(nonce(0x0102, false), [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 0]);
        assert_eq!(
            nonce(MAX_COUNTER, true),
            [
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1
            ]
        );
    }

    /// Segment 0 of a one-segment file is ChaCha20-Poly1305 with nonce
    /// `00..00 01` and no associated data, as in age.
    #[test]
    fn single_segment_matches_raw_aead() {
        let key = MediaKey::from_secret_bytes(&[7u8; 32]);
        let sealed = seal(&key, b"hello").unwrap();
        let raw = cipher(&key)
            .encrypt(
                (&nonce(0, true)).into(),
                Payload {
                    msg: b"hello",
                    aad: &[],
                },
            )
            .unwrap();
        assert_eq!(sealed, raw);
    }
}
