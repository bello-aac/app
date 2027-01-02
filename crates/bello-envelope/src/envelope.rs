// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The envelope structure (wire format section 6.1) and its hash (6.3).

use bello_cbor::Value;
use bello_crypto::sign::{SIGNATURE_LEN, Signature};
use bello_crypto::{EnvelopeHash, hash};

use crate::error::DecodeError;
use crate::header::EnvelopeHeader;

/// The largest encoded envelope allowed: 4 MiB (wire format section 1.6).
pub const MAX_ENVELOPE_LEN: usize = 4_194_304;

/// A content envelope: `[header_bytes, ciphertext, signature]`.
///
/// It holds the header both decoded and as the exact bytes received, because
/// the signature and the AEAD associated data cover those bytes and are never
/// checked against a re-encoding. Decoding is strict, so the two always
/// agree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    header: EnvelopeHeader,
    header_bytes: Vec<u8>,
    ciphertext: Vec<u8>,
    signature: Signature,
}

impl Envelope {
    pub(crate) fn from_parts(
        header: EnvelopeHeader,
        header_bytes: Vec<u8>,
        ciphertext: Vec<u8>,
        signature: Signature,
    ) -> Self {
        Self {
            header,
            header_bytes,
            ciphertext,
            signature,
        }
    }

    /// Decodes an envelope strictly: size limit, the CBOR profile, the
    /// outer structure, then the header (suite first). This is the decoding
    /// half of check 1; it needs no keys, so the sync server can run it too.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > MAX_ENVELOPE_LEN {
            return Err(DecodeError::TooLarge);
        }
        let value = bello_cbor::decode(bytes).map_err(DecodeError::Cbor)?;
        let [header_bytes, ciphertext, signature] = value
            .as_array()
            .and_then(|a| <&[Value; 3]>::try_from(a).ok())
            .ok_or(DecodeError::NotAnEnvelope)?;
        let header_bytes = header_bytes.as_bytes().ok_or(DecodeError::NotAnEnvelope)?;
        let ciphertext = ciphertext.as_bytes().ok_or(DecodeError::NotAnEnvelope)?;
        let signature: [u8; SIGNATURE_LEN] =
            signature.as_fixed().ok_or(DecodeError::NotAnEnvelope)?;
        let header = EnvelopeHeader::decode(header_bytes)?;
        Ok(Self {
            header,
            header_bytes: header_bytes.to_vec(),
            ciphertext: ciphertext.to_vec(),
            signature: Signature::from_bytes(&signature),
        })
    }

    /// The envelope's encoding, `enc(Envelope)`: the bytes stored, fetched
    /// and hashed.
    pub fn to_bytes(&self) -> Vec<u8> {
        bello_cbor::encode(&Value::Array(vec![
            Value::Bytes(self.header_bytes.clone()),
            Value::Bytes(self.ciphertext.clone()),
            Value::Bytes(self.signature.to_bytes().to_vec()),
        ]))
        .expect("an array of byte strings is always in the profile")
    }

    /// The envelope hash (`bello/envelope-hash/v1` over `enc(Envelope)`),
    /// for publish ordering and duplicate detection.
    pub fn hash(&self) -> EnvelopeHash {
        hash::envelope_hash(&self.to_bytes())
    }

    /// The decoded header.
    pub fn header(&self) -> &EnvelopeHeader {
        &self.header
    }

    /// The header exactly as carried (`header_bytes`).
    pub fn header_bytes(&self) -> &[u8] {
        &self.header_bytes
    }

    /// The ciphertext, tag included.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// The sender's signature.
    pub fn signature(&self) -> &Signature {
        &self.signature
    }
}
