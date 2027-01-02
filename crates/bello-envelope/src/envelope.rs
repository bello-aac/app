// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The envelope structure (wire format section 6.1) and its hash (6.3).

use core::ops::Range;

use bello_cbor::{Decoder, Error as CborError};
use bello_crypto::sign::{SIGNATURE_LEN, Signature};
use bello_crypto::{EnvelopeHash, hash};

use crate::error::DecodeError;
use crate::header::EnvelopeHeader;

/// The largest encoded envelope allowed: 4 MiB (wire format section 1.6).
pub const MAX_ENVELOPE_LEN: usize = 4_194_304;

/// A content envelope: `[header_bytes, ciphertext, signature]`.
///
/// It keeps the exact encoded bytes it was decoded from (or sealed as), so
/// the signature, the AEAD associated data and the envelope hash always cover
/// the bytes as received and nothing is re-encoded. The header is also kept
/// decoded; decoding is strict, so the two always agree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    bytes: Vec<u8>,
    header: EnvelopeHeader,
    header_range: Range<usize>,
    ciphertext_range: Range<usize>,
    signature: Signature,
}

/// What decoding found, before the envelope takes its bytes.
struct Parts {
    header: EnvelopeHeader,
    header_range: Range<usize>,
    ciphertext_range: Range<usize>,
    signature: Signature,
}

/// An error in the outer structure: a well-formed item of the wrong type is
/// a shape error, anything else breaks the CBOR profile.
fn outer(e: CborError) -> DecodeError {
    match e {
        CborError::UnexpectedType => DecodeError::NotAnEnvelope,
        e => DecodeError::Cbor(e),
    }
}

impl Envelope {
    /// Decodes an envelope strictly: the size limit, then the outer array
    /// (three byte strings, the last 64 bytes, nothing after it), then the
    /// header (suite first). This is the decoding half of check 1; it needs
    /// no keys, so the sync server can run it too.
    ///
    /// The outer structure is read in place, with no intermediate tree, and
    /// the input is copied once, so decoding allocates little more than the
    /// input's size whatever it contains.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let parts = Self::parts(bytes)?;
        Ok(Self::assemble(bytes.to_vec(), parts))
    }

    /// [`Envelope::decode`] for bytes the caller already owns, which the
    /// envelope keeps instead of copying (an envelope can be 4 MiB). The
    /// checks and results are the same.
    pub fn decode_vec(bytes: Vec<u8>) -> Result<Self, DecodeError> {
        let parts = Self::parts(&bytes)?;
        Ok(Self::assemble(bytes, parts))
    }

    /// The size check, the outer array and the header, as
    /// [`Envelope::decode`] describes.
    fn parts(bytes: &[u8]) -> Result<Parts, DecodeError> {
        if bytes.len() > MAX_ENVELOPE_LEN {
            return Err(DecodeError::TooLarge);
        }
        let (header_range, ciphertext_range, signature) = Self::layout(bytes)?;
        let header = EnvelopeHeader::decode(&bytes[header_range.clone()])?;
        Ok(Parts {
            header,
            header_range,
            ciphertext_range,
            signature,
        })
    }

    fn assemble(bytes: Vec<u8>, parts: Parts) -> Self {
        Self {
            bytes,
            header: parts.header,
            header_range: parts.header_range,
            ciphertext_range: parts.ciphertext_range,
            signature: parts.signature,
        }
    }

    /// Reads the outer array, returning where the header and ciphertext are
    /// and the signature.
    fn layout(bytes: &[u8]) -> Result<(Range<usize>, Range<usize>, Signature), DecodeError> {
        let mut d = Decoder::new(bytes);
        if d.array_len().map_err(outer)? != 3 {
            return Err(DecodeError::NotAnEnvelope);
        }
        let header_len = d.bytes().map_err(outer)?.len();
        let header_range = d.position() - header_len..d.position();
        let ciphertext_len = d.bytes().map_err(outer)?.len();
        let ciphertext_range = d.position() - ciphertext_len..d.position();
        let signature: [u8; SIGNATURE_LEN] = d
            .bytes()
            .map_err(outer)?
            .try_into()
            .map_err(|_| DecodeError::NotAnEnvelope)?;
        d.finish().map_err(DecodeError::Cbor)?;
        Ok((
            header_range,
            ciphertext_range,
            Signature::from_bytes(&signature),
        ))
    }

    /// Builds an envelope from bytes this crate just encoded.
    pub(crate) fn from_sealed(bytes: Vec<u8>, header: EnvelopeHeader) -> Self {
        let (header_range, ciphertext_range, signature) =
            Self::layout(&bytes).expect("a sealed envelope has the right layout");
        debug_assert_eq!(
            EnvelopeHeader::decode(&bytes[header_range.clone()]).as_ref(),
            Ok(&header)
        );
        Self {
            bytes,
            header,
            header_range,
            ciphertext_range,
            signature,
        }
    }

    /// The envelope's encoding, `enc(Envelope)`: the bytes stored, fetched
    /// and hashed.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// A copy of [`Envelope::as_bytes`].
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// The envelope hash (`bello/envelope-hash/v1` over `enc(Envelope)`),
    /// for publish ordering and duplicate detection.
    pub fn hash(&self) -> EnvelopeHash {
        hash::envelope_hash(&self.bytes)
    }

    /// The decoded header.
    pub fn header(&self) -> &EnvelopeHeader {
        &self.header
    }

    /// The header exactly as carried (`header_bytes`).
    pub fn header_bytes(&self) -> &[u8] {
        &self.bytes[self.header_range.clone()]
    }

    /// The ciphertext, tag included.
    pub fn ciphertext(&self) -> &[u8] {
        &self.bytes[self.ciphertext_range.clone()]
    }

    /// The sender's signature.
    pub fn signature(&self) -> &Signature {
        &self.signature
    }
}
