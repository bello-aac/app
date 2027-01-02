// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Media encryption and blob storage, behind traits (encryption wire format,
//! section 7).
//!
//! [`MediaSealer`] turns a plaintext file into an encrypted blob and the
//! [`MediaRef`] that opens it; [`StreamSealer`] is the real implementation,
//! calling `bello-crypto`: a fresh random media key per file, Padmé padding,
//! ChaCha20-Poly1305 STREAM in 64 KiB segments, and the SHA-256 of the whole
//! blob as its content address. [`BlobStore`] is where sealed blobs go until
//! they are uploaded; the sync client (a later chunk) plugs in its own, and
//! [`MemoryBlobStore`] serves tests.

use std::collections::BTreeMap;

use bello_crypto::stream::{self, MediaKey};
use bello_crypto::{Zeroizing, hash, padding};

use super::model::{ContentAddress, MediaKeyBytes, MediaRef};
use super::prepare::{EncodedImage, PreparedImage};

/// Why sealing, opening or storing failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealError {
    /// The random number generator failed, or the input is empty or too
    /// large.
    Seal,
    /// The blob doesn't match its MediaRef (length or content address), or
    /// fails authentication, or its padding is wrong.
    Open,
    /// The blob store refused the blob.
    Store,
}

impl core::fmt::Display for SealError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            SealError::Seal => "the file couldn't be encrypted",
            SealError::Open => "the blob doesn't open with its MediaRef",
            SealError::Store => "the blob couldn't be stored",
        })
    }
}

impl std::error::Error for SealError {}

/// A sealed file.
#[derive(Debug)]
pub struct SealedBlob {
    /// How to find and open the blob.
    pub media_ref: MediaRef,
    /// The encrypted blob.
    pub blob: Vec<u8>,
}

/// Encrypts and decrypts media files.
pub trait MediaSealer {
    /// Seals `plaintext` under a fresh random key.
    fn seal(&self, plaintext: &[u8]) -> Result<SealedBlob, SealError>;

    /// Opens `blob` with `media_ref`, checking its length and content
    /// address first.
    fn open(&self, media_ref: &MediaRef, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError>;
}

/// [`MediaSealer`] with `bello-crypto`'s STREAM construction.
#[derive(Clone, Copy, Debug, Default)]
pub struct StreamSealer;

impl MediaSealer for StreamSealer {
    fn seal(&self, plaintext: &[u8]) -> Result<SealedBlob, SealError> {
        let key = MediaKey::generate().map_err(|_| SealError::Seal)?;
        let padded = padding::pad(plaintext).map_err(|_| SealError::Seal)?;
        let blob = stream::seal(&key, &padded).map_err(|_| SealError::Seal)?;
        let address = ContentAddress(hash::sha256(&blob));
        Ok(SealedBlob {
            media_ref: MediaRef {
                key: MediaKeyBytes::new(*key.expose_secret()),
                address,
                padded_len: padded.len() as u64,
            },
            blob,
        })
    }

    fn open(&self, media_ref: &MediaRef, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let expected = stream::sealed_len(media_ref.padded_len).ok_or(SealError::Open)?;
        if blob.len() as u64 != expected || hash::sha256(blob) != media_ref.address.0 {
            return Err(SealError::Open);
        }
        let key = MediaKey::from_secret_bytes(media_ref.key.expose_secret());
        let padded = stream::open(&key, blob).map_err(|_| SealError::Open)?;
        if padded.len() as u64 != media_ref.padded_len {
            return Err(SealError::Open);
        }
        let plaintext = padding::unpad(&padded).map_err(|_| SealError::Open)?;
        Ok(Zeroizing::new(plaintext.to_vec()))
    }
}

/// Where sealed blobs wait to be uploaded, by content address.
pub trait BlobStore {
    /// Stores a blob. Storing the same address twice is harmless.
    fn put(&mut self, address: ContentAddress, blob: Vec<u8>) -> Result<(), SealError>;

    /// A stored blob.
    fn get(&self, address: &ContentAddress) -> Option<Vec<u8>>;
}

/// A [`BlobStore`] in memory, for tests.
#[derive(Debug, Default)]
pub struct MemoryBlobStore(pub BTreeMap<ContentAddress, Vec<u8>>);

impl BlobStore for MemoryBlobStore {
    fn put(&mut self, address: ContentAddress, blob: Vec<u8>) -> Result<(), SealError> {
        self.0.insert(address, blob);
        Ok(())
    }

    fn get(&self, address: &ContentAddress) -> Option<Vec<u8>> {
        self.0.get(address).cloned()
    }
}

/// A sealed and stored file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedFile {
    /// How to find and open it.
    pub media_ref: MediaRef,
    /// Its plaintext length.
    pub len: u64,
}

/// A sealed image file with what the media item records about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedImageFile {
    /// The sealed file.
    pub file: SealedFile,
    /// Its MIME type.
    pub mime: String,
    /// Width in pixels, as displayed.
    pub width: u32,
    /// Height in pixels, as displayed.
    pub height: u32,
}

/// A prepared image, sealed and stored: the original and its rendition and
/// thumbnail, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedImage {
    /// The stripped or re-encoded original.
    pub original: SealedImageFile,
    /// The display copy.
    pub rendition: Option<SealedImageFile>,
    /// The small display copy.
    pub thumb: Option<SealedImageFile>,
}

/// Seals `plaintext` and puts the blob in `store`.
pub fn seal_file(
    plaintext: &[u8],
    sealer: &dyn MediaSealer,
    store: &mut dyn BlobStore,
) -> Result<SealedFile, SealError> {
    let sealed = sealer.seal(plaintext)?;
    store.put(sealed.media_ref.address, sealed.blob)?;
    Ok(SealedFile {
        media_ref: sealed.media_ref,
        len: plaintext.len() as u64,
    })
}

fn seal_encoded(
    image: &EncodedImage,
    sealer: &dyn MediaSealer,
    store: &mut dyn BlobStore,
) -> Result<SealedImageFile, SealError> {
    Ok(SealedImageFile {
        file: seal_file(&image.bytes, sealer, store)?,
        mime: image.mime.to_string(),
        width: image.width,
        height: image.height,
    })
}

/// Seals every file of a prepared image and puts the blobs in `store`.
pub fn seal_image(
    prepared: &PreparedImage,
    sealer: &dyn MediaSealer,
    store: &mut dyn BlobStore,
) -> Result<SealedImage, SealError> {
    Ok(SealedImage {
        original: seal_encoded(&prepared.original, sealer, store)?,
        rendition: prepared
            .rendition
            .as_ref()
            .map(|r| seal_encoded(r, sealer, store))
            .transpose()?,
        thumb: prepared
            .thumb
            .as_ref()
            .map(|t| seal_encoded(t, sealer, store))
            .transpose()?,
    })
}
