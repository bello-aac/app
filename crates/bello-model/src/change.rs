// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The change payload: the plaintext of a kind 1 envelope (data model,
//! "Change payload").
//!
//! ```text
//! ChangePayload = {
//!   1: 1,                 ; payload version
//!   2: uint,              ; document type code, must match the directory
//!   3: [+ uint],          ; sessions whose peer ids the updates use, ascending
//!   4: bstr,              ; Loro updates: ExportMode::UpdatesInRange over the sender's own spans
//! }
//! ```
//!
//! Encoding uses the wire format's deterministic CBOR profile. Decoding is
//! strict, in the order of the data model wire format's section 9: the
//! profile, unknown keys, then each field in key order. Sessions are strictly
//! ascending (no repeats) and at most [`MAX_SESSIONS`], which bounds the
//! decoder's work whatever a sender claims.

use bello_cbor::{Limits, Value};

use crate::codec::{Decode, MapReader, expect_bytes, expect_uint, type_error};
use crate::deep::DocumentType;
use crate::error::{DecodeError, EncodeError};

/// The payload version this code writes and reads.
pub const PAYLOAD_VERSION: u64 = 1;

/// The most sessions one change payload may list. A sender with more
/// unsealed sessions splits its changes over several envelopes.
pub const MAX_SESSIONS: usize = 256;

/// The data items a valid payload can hold: the map, four keys, the version,
/// the type, the session array and its items, and the updates.
const MAX_ITEMS: usize = 1 + 4 + 1 + 1 + 1 + MAX_SESSIONS + 1;

/// A decoded change payload.
#[derive(Clone, PartialEq, Eq)]
pub struct ChangePayload {
    /// The document type. A receiver checks it against the directory entry
    /// for the envelope's document id.
    pub doc_type: DocumentType,
    /// The sessions whose derived peer ids the updates write under,
    /// strictly ascending.
    pub sessions: Vec<u64>,
    /// The Loro updates over the sender's own ID spans.
    pub updates: Vec<u8>,
}

impl core::fmt::Debug for ChangePayload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChangePayload")
            .field("doc_type", &self.doc_type)
            .field("sessions", &self.sessions)
            .field("updates_len", &self.updates.len())
            .finish()
    }
}

impl ChangePayload {
    /// The deterministic encoding. Fails with
    /// [`EncodeError::Omitted`] if `sessions` is empty, and with a profile
    /// error if they are not strictly ascending or more than
    /// [`MAX_SESSIONS`], so this never writes what [`decode`](Self::decode)
    /// would refuse.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        if self.sessions.is_empty() {
            return Err(EncodeError::Omitted);
        }
        if self.sessions.len() > MAX_SESSIONS {
            return Err(EncodeError::Cbor(bello_cbor::Error::TooManyItems));
        }
        if !self.sessions.windows(2).all(|w| w[0] < w[1]) {
            return Err(EncodeError::Cbor(bello_cbor::Error::UnsortedKeys));
        }
        let value = Value::Map(vec![
            (1, Value::Uint(PAYLOAD_VERSION)),
            (2, Value::Uint(self.doc_type.code())),
            (
                3,
                Value::Array(self.sessions.iter().map(|s| Value::Uint(*s)).collect()),
            ),
            (4, Value::Bytes(self.updates.clone())),
        ]);
        Ok(bello_cbor::encode(&value)?)
    }

    /// Decodes a payload strictly.
    ///
    /// | Error | When |
    /// | --- | --- |
    /// | a profile error | the bytes are not profile CBOR, or hold more items than a payload with [`MAX_SESSIONS`] sessions |
    /// | `wrong-type`, `null` | not a map, or a field of the wrong type |
    /// | `unknown-key` | a key other than 1 to 4 |
    /// | `missing-key` | a key is missing |
    /// | `bad-enum` | a version other than 1, or a document type code outside 1 to 5 |
    /// | `empty-list` | no sessions |
    /// | `unsorted-collection`, `duplicate-collection-key` | sessions out of order, or repeated |
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let value = bello_cbor::decode_with_limits(
            bytes,
            Limits {
                max_items: MAX_ITEMS,
                max_depth: 2,
            },
        )?;
        let m = MapReader::new(&value, &[1, 2, 3, 4])?;
        let version = m.field_with(1, expect_uint)?;
        if version != PAYLOAD_VERSION {
            return Err(DecodeError::BadEnum);
        }
        let doc_type: DocumentType = m.field(2)?;
        let sessions = m.field_with(3, decode_sessions)?;
        let updates = m.field_with(4, |v| expect_bytes(v).map(<[u8]>::to_vec))?;
        Ok(Self {
            doc_type,
            sessions,
            updates,
        })
    }
}

fn decode_sessions(value: &Value) -> Result<Vec<u64>, DecodeError> {
    let items = match value {
        Value::Array(items) => items,
        other => return Err(type_error(other)),
    };
    if items.is_empty() {
        return Err(DecodeError::EmptyList);
    }
    let mut out: Vec<u64> = Vec::with_capacity(items.len());
    for item in items {
        let s = u64::from_value(item)?;
        if let Some(last) = out.last() {
            if s == *last {
                return Err(DecodeError::DuplicateCollectionKey);
            }
            if s < *last {
                return Err(DecodeError::UnsortedCollection);
            }
        }
        out.push(s);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload() -> ChangePayload {
        ChangePayload {
            doc_type: DocumentType::Calendar,
            sessions: vec![0, 3],
            updates: vec![0xaa, 0xbb],
        }
    }

    #[test]
    fn round_trip_and_exact_bytes() {
        let bytes = payload().encode().unwrap();
        assert_eq!(
            hex::encode(&bytes),
            // {1: 1, 2: 2, 3: [0, 3], 4: h'aabb'}
            "a401010202038200030442aabb"
        );
        assert_eq!(ChangePayload::decode(&bytes).unwrap(), payload());
    }

    fn enc(v: Value) -> Vec<u8> {
        bello_cbor::encode(&v).unwrap()
    }

    fn map(entries: Vec<(u64, Value)>) -> Vec<u8> {
        enc(Value::Map(entries))
    }

    fn base() -> Vec<(u64, Value)> {
        vec![
            (1, Value::Uint(1)),
            (2, Value::Uint(1)),
            (3, Value::Array(vec![Value::Uint(0)])),
            (4, Value::Bytes(vec![1])),
        ]
    }

    #[test]
    fn strict_decoding() {
        let with = |k: u64, v: Value| {
            let mut m = base();
            for e in m.iter_mut() {
                if e.0 == k {
                    e.1 = v.clone();
                }
            }
            map(m)
        };
        let without = |k: u64| map(base().into_iter().filter(|e| e.0 != k).collect());
        let cases: Vec<(Vec<u8>, DecodeError)> = vec![
            (enc(Value::Array(vec![])), DecodeError::WrongType),
            (
                map([base(), vec![(5, Value::Uint(0))]].concat()),
                DecodeError::UnknownKey,
            ),
            (without(1), DecodeError::MissingKey),
            (without(4), DecodeError::MissingKey),
            (with(1, Value::Uint(2)), DecodeError::BadEnum),
            (with(2, Value::Uint(0)), DecodeError::BadEnum),
            (with(2, Value::Uint(6)), DecodeError::BadEnum),
            (with(3, Value::Array(vec![])), DecodeError::EmptyList),
            (
                with(3, Value::Array(vec![Value::Uint(2), Value::Uint(1)])),
                DecodeError::UnsortedCollection,
            ),
            (
                with(3, Value::Array(vec![Value::Uint(2), Value::Uint(2)])),
                DecodeError::DuplicateCollectionKey,
            ),
            (with(3, Value::Uint(1)), DecodeError::WrongType),
            (with(4, Value::Text("x".into())), DecodeError::WrongType),
            (with(4, Value::Null), DecodeError::Null),
            (
                with(
                    3,
                    Value::Array((0..=MAX_SESSIONS as u64).map(Value::Uint).collect()),
                ),
                DecodeError::Cbor(bello_cbor::Error::TooManyItems),
            ),
        ];
        for (bytes, expected) in cases {
            assert_eq!(
                ChangePayload::decode(&bytes).unwrap_err(),
                expected,
                "{}",
                hex::encode(&bytes)
            );
        }
        // The largest session list decodes.
        let most = with(
            3,
            Value::Array((0..MAX_SESSIONS as u64).map(Value::Uint).collect()),
        );
        assert_eq!(
            ChangePayload::decode(&most).unwrap().sessions.len(),
            MAX_SESSIONS
        );
        // Trailing bytes and non-shortest forms are profile errors.
        let mut trailing = map(base());
        trailing.push(0);
        assert!(matches!(
            ChangePayload::decode(&trailing),
            Err(DecodeError::Cbor(_))
        ));
    }

    #[test]
    fn encoding_refuses_what_decoding_would() {
        let mut p = payload();
        p.sessions = vec![];
        assert_eq!(p.encode(), Err(EncodeError::Omitted));
        p.sessions = vec![2, 1];
        assert!(p.encode().is_err());
        p.sessions = (0..=MAX_SESSIONS as u64).collect();
        assert!(p.encode().is_err());
    }
}
