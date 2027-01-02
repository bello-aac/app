// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The envelope header (wire format section 6.1).

use bello_cbor::{Decoder, Error as CborError, Fields, Limits, Value};
use bello_crypto::kdf::EpochKeyId;
use bello_crypto::{DocumentId, EntryHash, EnvelopeKind, KeyId, SpaceId};

use crate::error::{DecodeError, HeaderError};

/// The suite this crate implements. Header field 1.
pub const SUITE: u64 = 1;

/// The highest publish counter allowed (2^53).
pub const MAX_PUBLISH_COUNTER: u64 = 1 << 53;

/// The most CBOR items a header may hold when decoded: a map of 12 fields is
/// 25 (the map, 12 keys and 12 values).
pub const HEADER_MAX_ITEMS: usize = 32;

/// The length of the header nonce (field 11).
pub const NONCE_LEN: usize = bello_crypto::aead::NONCE_LEN;

/// An envelope's kind, with the publish counter that only a publish carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Kind 1: a draft change (`ChangePayload`).
    Change,
    /// Kind 2: a snapshot (`SnapshotPayload`).
    Snapshot,
    /// Kind 3: a publish (`PublishPayload`) with its publish counter, 1 to
    /// 2^53 (header field 12).
    Publish {
        /// The publish counter.
        counter: u64,
    },
}

impl Kind {
    /// The kind as the crypto layer knows it, an input to the content key.
    pub fn envelope_kind(&self) -> EnvelopeKind {
        match self {
            Kind::Change => EnvelopeKind::Change,
            Kind::Snapshot => EnvelopeKind::Snapshot,
            Kind::Publish { .. } => EnvelopeKind::Publish,
        }
    }

    /// The publish counter, for a publish.
    pub fn publish_counter(&self) -> Option<u64> {
        match self {
            Kind::Publish { counter } => Some(*counter),
            _ => None,
        }
    }
}

/// The log position an envelope names: the log seq its sender had verified
/// when sealing (header field 9) and the entry hash at that seq (field 10).
/// The envelope is judged against the membership state after that entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LogPosition {
    /// The log seq.
    pub seq: u64,
    /// The entry hash at that seq.
    pub entry_hash: EntryHash,
}

/// A decoded envelope header (`EnvelopeHeader`, wire format section 6.1).
/// The suite (field 1) is always 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeHeader {
    /// Fields 2 and 12.
    pub kind: Kind,
    /// Field 3.
    pub space_id: SpaceId,
    /// Field 4.
    pub document_id: DocumentId,
    /// Field 5.
    pub epoch: u64,
    /// Field 6: the commitment of the epoch's key.
    pub epoch_key_id: EpochKeyId,
    /// Field 7: the sender's device id (its content signing key id).
    pub sender: KeyId,
    /// Field 8: the sender's device seq, from 1.
    pub device_seq: u64,
    /// Fields 9 and 10.
    pub log_position: LogPosition,
    /// Field 11: the XChaCha20-Poly1305 nonce.
    pub nonce: [u8; NONCE_LEN],
}

impl EnvelopeHeader {
    /// Encodes the header as deterministic CBOR (`header_bytes`).
    ///
    /// Fails if the device seq is 0 or a publish counter is outside 1 to
    /// 2^53, values a decoder would reject.
    pub fn encode(&self) -> Result<Vec<u8>, HeaderError> {
        if self.device_seq == 0 {
            return Err(HeaderError::DeviceSeqZero);
        }
        let mut fields = vec![
            (1, Value::Uint(SUITE)),
            (2, Value::Uint(u64::from(self.kind.envelope_kind().as_u8()))),
            (3, Value::Bytes(self.space_id.0.to_vec())),
            (4, Value::Bytes(self.document_id.0.to_vec())),
            (5, Value::Uint(self.epoch)),
            (6, Value::Bytes(self.epoch_key_id.0.to_vec())),
            (7, Value::Bytes(self.sender.0.to_vec())),
            (8, Value::Uint(self.device_seq)),
            (9, Value::Uint(self.log_position.seq)),
            (10, Value::Bytes(self.log_position.entry_hash.0.to_vec())),
            (11, Value::Bytes(self.nonce.to_vec())),
        ];
        if let Kind::Publish { counter } = self.kind {
            if !(1..=MAX_PUBLISH_COUNTER).contains(&counter) {
                return Err(HeaderError::PublishCounterOutOfRange);
            }
            fields.push((12, Value::Uint(counter)));
        }
        Ok(
            bello_cbor::encode(&Value::Map(fields))
                .expect("keys are ascending and nesting is flat"),
        )
    }

    /// Decodes `header_bytes` strictly (wire format sections 1.3 and 6.1).
    ///
    /// The suite is read first. Across suites the header stays a map whose
    /// first key is 1, the suite as an unsigned integer, so a header that
    /// starts with another suite is reported as
    /// [`DecodeError::UnsupportedSuite`] (hold and show an update notice,
    /// section 12) before anything else in it is checked. Then the whole
    /// header is decoded within a budget of [`HEADER_MAX_ITEMS`] items, so
    /// hostile input can't make the decoder allocate more than a few
    /// kilobytes beyond the input, and every field is checked.
    pub fn decode(header_bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(header_bytes);
        match d.map_len() {
            Err(CborError::UnexpectedType) => return Err(DecodeError::HeaderNotAMap),
            Err(e) => return Err(DecodeError::Cbor(e)),
            Ok(0) => {}
            Ok(_) => {
                if let (Ok(1), Ok(suite)) = (d.map_key(None), d.uint())
                    && suite != SUITE
                {
                    return Err(DecodeError::UnsupportedSuite(suite));
                }
            }
        }

        let value = bello_cbor::decode_with_limits(
            header_bytes,
            Limits {
                max_items: HEADER_MAX_ITEMS,
                max_depth: bello_cbor::MAX_DEPTH,
            },
        )
        .map_err(DecodeError::Cbor)?;
        let map = value.as_map().ok_or(DecodeError::HeaderNotAMap)?;
        let mut f = Fields::new(map);

        let suite = uint(&mut f, 1)?;
        if suite != SUITE {
            return Err(DecodeError::UnsupportedSuite(suite));
        }
        let kind_number = uint(&mut f, 2)?;
        let kind = EnvelopeKind::from_u64(kind_number).ok_or(DecodeError::InvalidField(2))?;
        let space_id = SpaceId(fixed(&mut f, 3)?);
        let document_id = DocumentId(fixed(&mut f, 4)?);
        let epoch = uint(&mut f, 5)?;
        let epoch_key_id = EpochKeyId(fixed(&mut f, 6)?);
        let sender = KeyId(fixed(&mut f, 7)?);
        let device_seq = uint(&mut f, 8)?;
        if device_seq == 0 {
            return Err(DecodeError::InvalidField(8));
        }
        let log_seq = uint(&mut f, 9)?;
        let entry_hash = EntryHash(fixed(&mut f, 10)?);
        let nonce = fixed(&mut f, 11)?;
        let counter = f
            .optional(12)
            .map_err(DecodeError::from)?
            .map(|v| v.as_uint().ok_or(DecodeError::InvalidField(12)))
            .transpose()?;
        f.finish().map_err(DecodeError::from)?;

        let kind = match (kind, counter) {
            (EnvelopeKind::Change, None) => Kind::Change,
            (EnvelopeKind::Snapshot, None) => Kind::Snapshot,
            (EnvelopeKind::Publish, Some(counter)) => {
                if !(1..=MAX_PUBLISH_COUNTER).contains(&counter) {
                    return Err(DecodeError::InvalidField(12));
                }
                Kind::Publish { counter }
            }
            (EnvelopeKind::Publish, None) => return Err(DecodeError::MissingField(12)),
            // Field 12 is present only for a publish.
            (_, Some(_)) => return Err(DecodeError::InvalidField(12)),
        };

        Ok(Self {
            kind,
            space_id,
            document_id,
            epoch,
            epoch_key_id,
            sender,
            device_seq,
            log_position: LogPosition {
                seq: log_seq,
                entry_hash,
            },
            nonce,
        })
    }
}

fn uint(f: &mut Fields<'_>, key: u64) -> Result<u64, DecodeError> {
    f.required(key)?
        .as_uint()
        .ok_or(DecodeError::InvalidField(key))
}

fn fixed<const N: usize>(f: &mut Fields<'_>, key: u64) -> Result<[u8; N], DecodeError> {
    f.required(key)?
        .as_fixed()
        .ok_or(DecodeError::InvalidField(key))
}
