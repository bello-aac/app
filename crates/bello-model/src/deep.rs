// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The Loro deep value mapping and the state hash.
//!
//! [`DeepValue`] mirrors the values a Loro document's deep value holds,
//! independently of Loro; [`crate::crdt`] converts a Loro document by
//! walking its containers, so that a container type Bello doesn't
//! use (text, tree, counter) arrives here as
//! [`DeepValue::UnsupportedContainer`] rather than as the plain value Loro's
//! own deep value would turn it into.
//!
//! The mapping to CBOR (data model, "Encoding published states and hashes";
//! CDDL `DeepValue` in `docs/design/data-model-wire-format.md`):
//!
//! | Loro | CBOR |
//! | --- | --- |
//! | Map | `[1, key, value, key, value, ...]`: keys as text in ascending byte order, no duplicates |
//! | List or movable list | `[2, item, item, ...]` |
//! | String | text string |
//! | Binary | byte string |
//! | Bool | `false` or `true` |
//! | Null | `null` |
//! | Non-negative `I64` | unsigned integer |
//! | Negative `I64`, `Double`, text, tree or counter container | invalid document |
//!
//! The leading 1 or 2 tells maps and lists apart, so different deep values
//! never share an encoding, and each container costs one nesting level.
//!
//! The state hash is `SHA-256("bello/state/v1" || 0x00 || enc(deep value))`,
//! where the deep value is the root map built by [`DocumentRoots`]: exactly
//! the document type's schema roots, so a root Loro created only because a
//! device accessed it can't change the hash.

use core::fmt;
use std::collections::BTreeMap;

use bello_cbor::{Limits, MAX_DEPTH, Value};

use crate::enumerated;
use crate::error::{DecodeError, StateError};

enumerated! {
    /// A document type: its code is the type code in the directory and in
    /// change, snapshot and publish payloads.
    pub enum DocumentType {
        /// Boards: pages, cells, zones, links.
        Vocabulary = 1 => "vocabulary",
        /// Events, templates, week plan, overrides, view settings.
        Calendar = 2 => "calendar",
        /// Profile, presets, devices, team, partner settings.
        Settings = 3 => "settings",
        /// Voices, pronunciations, rendered speech.
        Voice = 4 => "voice",
        /// Media items.
        MediaLibrary = 5 => "media_library",
    }
}

impl DocumentType {
    /// The document's schema root containers, each a Loro map, in the order
    /// the data model lists them.
    ///
    /// Loro roots are containers, so the root-level values the data model
    /// lists (`default_template` in the calendar, `default_preset` and
    /// `handover_preset` in settings, `prompt_voice` in voice) live in a
    /// `values` root map of their document, under those names.
    pub fn roots(self) -> &'static [&'static str] {
        match self {
            DocumentType::Vocabulary => &["meta", "board", "pages", "zones", "links", "used_by"],
            DocumentType::Calendar => &[
                "meta",
                "events",
                "templates",
                "week_plan",
                "overrides",
                "view",
                "values",
            ],
            DocumentType::Settings => &[
                "meta", "profile", "presets", "devices", "team", "partner", "values",
            ],
            DocumentType::Voice => &["meta", "voices", "pronunciations", "renders", "values"],
            DocumentType::MediaLibrary => &["meta", "items"],
        }
    }
}

/// A document's root containers as read from Loro, with its type.
///
/// [`crate::crdt::document_roots`] fills `roots` by walking every root
/// container in the Loro document (not Loro's own deep value, which flattens
/// text and counter containers), stopping with [`StateError::TooDeep`] at
/// level 17.
#[derive(Clone, Debug, PartialEq)]
pub struct DocumentRoots {
    /// The document type, from the directory.
    pub doc_type: DocumentType,
    /// Every root container, by name.
    pub roots: BTreeMap<String, DeepValue>,
}

impl DocumentRoots {
    /// The deep value the state hash covers: a map holding exactly the
    /// schema roots, each present, an absent one as an empty map.
    ///
    /// Fails if a schema root isn't a map ([`StateError::RootKind`]) or
    /// another root holds content ([`StateError::UnknownRoot`]). Another
    /// root that is an empty map or list is ignored, since Loro may create a
    /// root just because it was accessed.
    pub fn deep_value(&self) -> Result<DeepValue, StateError> {
        let schema = self.doc_type.roots();
        let mut out = BTreeMap::new();
        for (name, value) in &self.roots {
            if !schema.contains(&name.as_str()) {
                let empty = match value {
                    DeepValue::Map(m) => m.is_empty(),
                    DeepValue::List(l) => l.is_empty(),
                    _ => false,
                };
                if !empty {
                    return Err(StateError::UnknownRoot);
                }
            }
        }
        for name in schema {
            let value = match self.roots.get(*name) {
                None => DeepValue::Map(BTreeMap::new()),
                Some(v @ DeepValue::Map(_)) => v.clone(),
                Some(DeepValue::UnsupportedContainer) => {
                    return Err(StateError::UnsupportedContainer);
                }
                Some(_) => return Err(StateError::RootKind),
            };
            out.insert((*name).to_string(), value);
        }
        Ok(DeepValue::Map(out))
    }

    /// The document's state hash, or why the document is invalid.
    pub fn state_hash(&self) -> Result<StateHash, StateError> {
        state_hash(&self.deep_value()?)
    }
}

/// The encoding's marker for a Loro map.
pub const MAP_MARKER: u64 = 1;
/// The encoding's marker for a Loro list or movable list.
pub const LIST_MARKER: u64 = 2;

/// A value in a Loro document's deep value.
#[derive(Clone, Debug, PartialEq)]
pub enum DeepValue {
    /// Null.
    Null,
    /// A boolean.
    Bool(bool),
    /// A 64-bit signed integer. Only non-negative values are valid.
    I64(i64),
    /// A float. Never valid in a Bello document.
    Double(f64),
    /// A string.
    String(String),
    /// Binary data.
    Binary(Vec<u8>),
    /// A list or movable list.
    List(Vec<DeepValue>),
    /// A map, keyed by string.
    Map(BTreeMap<String, DeepValue>),
    /// A container of a type Bello doesn't use (text, tree, counter or a type
    /// unknown to the core). Never valid in a Bello document.
    UnsupportedContainer,
}

impl DeepValue {
    /// Levels of maps and lists in this value, counting the outermost. A
    /// scalar has depth 0. Equal to the depth of its CBOR encoding.
    pub fn depth(&self) -> usize {
        match self {
            DeepValue::List(items) => 1 + items.iter().map(DeepValue::depth).max().unwrap_or(0),
            DeepValue::Map(map) => 1 + map.values().map(DeepValue::depth).max().unwrap_or(0),
            _ => 0,
        }
    }
}

/// Maps a deep value to its CBOR item, or says why the document is invalid.
pub fn to_cbor(value: &DeepValue) -> Result<Value, StateError> {
    fn walk(value: &DeepValue, level: usize) -> Result<Value, StateError> {
        Ok(match value {
            DeepValue::Null => Value::Null,
            DeepValue::Bool(b) => Value::Bool(*b),
            DeepValue::I64(n) => {
                Value::Uint(u64::try_from(*n).map_err(|_| StateError::NegativeI64)?)
            }
            DeepValue::Double(_) => return Err(StateError::Double),
            DeepValue::String(s) => Value::Text(s.clone()),
            DeepValue::Binary(b) => Value::Bytes(b.clone()),
            DeepValue::UnsupportedContainer => return Err(StateError::UnsupportedContainer),
            DeepValue::List(items) => {
                if level > MAX_DEPTH {
                    return Err(StateError::TooDeep);
                }
                let mut out = Vec::with_capacity(items.len() + 1);
                out.push(Value::Uint(LIST_MARKER));
                for item in items {
                    out.push(walk(item, level + 1)?);
                }
                Value::Array(out)
            }
            DeepValue::Map(map) => {
                if level > MAX_DEPTH {
                    return Err(StateError::TooDeep);
                }
                let mut out = Vec::with_capacity(2 * map.len() + 1);
                out.push(Value::Uint(MAP_MARKER));
                // BTreeMap<String, _> iterates in ascending byte order.
                for (k, v) in map {
                    out.push(Value::Text(k.clone()));
                    out.push(walk(v, level + 1)?);
                }
                Value::Array(out)
            }
        })
    }
    walk(value, 1)
}

/// The deterministic encoding of a deep value: the state hash input after the
/// label.
pub fn encode(value: &DeepValue) -> Result<Vec<u8>, StateError> {
    let item = to_cbor(value)?;
    // `to_cbor` has checked the depth and builds no CBOR maps, so the
    // profile's encoder can't refuse the item.
    bello_cbor::encode(&item).map_err(|_| StateError::TooDeep)
}

/// Decodes the encoding of a deep value strictly. For input from another
/// device, use [`decode_with_limits`].
pub fn decode(bytes: &[u8]) -> Result<DeepValue, DecodeError> {
    decode_with_limits(bytes, Limits::default())
}

/// As [`decode`], within `limits` (see [`crate::codec::from_bytes_with_limits`]).
pub fn decode_with_limits(bytes: &[u8], limits: Limits) -> Result<DeepValue, DecodeError> {
    from_cbor(&bello_cbor::decode_with_limits(bytes, limits)?)
}

/// Maps a CBOR item back to a deep value, rejecting anything [`to_cbor`]
/// can't produce.
pub fn from_cbor(value: &Value) -> Result<DeepValue, DecodeError> {
    Ok(match value {
        Value::Null => DeepValue::Null,
        Value::Bool(b) => DeepValue::Bool(*b),
        Value::Uint(n) => DeepValue::I64(i64::try_from(*n).map_err(|_| DecodeError::OutOfRange)?),
        Value::Text(s) => DeepValue::String(s.clone()),
        Value::Bytes(b) => DeepValue::Binary(b.clone()),
        Value::Map(_) => return Err(DecodeError::WrongType),
        Value::Array(items) => match items.split_first() {
            None => return Err(DecodeError::WrongLength),
            Some((Value::Uint(LIST_MARKER), rest)) => {
                DeepValue::List(rest.iter().map(from_cbor).collect::<Result<_, _>>()?)
            }
            Some((Value::Uint(MAP_MARKER), rest)) => {
                let (pairs, []) = rest.as_chunks::<2>() else {
                    return Err(DecodeError::WrongLength);
                };
                let mut map: BTreeMap<String, DeepValue> = BTreeMap::new();
                for [key, value] in pairs {
                    let key = match key {
                        Value::Text(s) => s,
                        Value::Null => return Err(DecodeError::Null),
                        _ => return Err(DecodeError::WrongType),
                    };
                    if let Some((last, _)) = map.last_key_value() {
                        match key.as_str().cmp(last.as_str()) {
                            core::cmp::Ordering::Equal => {
                                return Err(DecodeError::DuplicateCollectionKey);
                            }
                            core::cmp::Ordering::Less => {
                                return Err(DecodeError::UnsortedCollection);
                            }
                            core::cmp::Ordering::Greater => {}
                        }
                    }
                    map.insert(key.clone(), from_cbor(value)?);
                }
                DeepValue::Map(map)
            }
            Some((Value::Uint(_), _)) => return Err(DecodeError::BadEnum),
            Some(_) => return Err(DecodeError::WrongType),
        },
    })
}

/// A document's state hash.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct StateHash(pub [u8; 32]);

impl fmt::Debug for StateHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StateHash({self})")
    }
}

impl fmt::Display for StateHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// The state hash over a deep value, or why it can't be hashed. For a whole
/// document use [`DocumentRoots::state_hash`], which fixes the root map.
pub fn state_hash(value: &DeepValue) -> Result<StateHash, StateError> {
    Ok(state_hash_of_encoding(&encode(value)?))
}

/// The state hash over an already encoded deep value: `bello/state/v1`
/// through bello-crypto's typed hash.
pub fn state_hash_of_encoding(encoding: &[u8]) -> StateHash {
    StateHash(bello_crypto::hash::state_hash(encoding))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: &[(&str, DeepValue)]) -> DeepValue {
        DeepValue::Map(
            entries
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
        )
    }

    #[test]
    fn maps_and_lists_never_collide() {
        // A map {"a": 1} and a list [["a", 1]] had the same encoding under a
        // plain pair-array mapping. With markers they differ.
        let m = map(&[("a", DeepValue::I64(1))]);
        let l = DeepValue::List(vec![DeepValue::List(vec![
            DeepValue::String("a".into()),
            DeepValue::I64(1),
        ])]);
        assert_ne!(encode(&m).unwrap(), encode(&l).unwrap());
        assert_eq!(::hex::encode(encode(&m).unwrap()), "8301616101");
        assert_eq!(::hex::encode(encode(&l).unwrap()), "82028302616101");
    }

    #[test]
    fn document_roots_fix_the_root_map() {
        let roots = |entries: &[(&str, DeepValue)]| DocumentRoots {
            doc_type: DocumentType::MediaLibrary,
            roots: entries
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
        };
        let items = map(&[("x", DeepValue::Bool(true))]);
        let plain = roots(&[("items", items.clone())]);
        // meta is absent, so it appears as an empty map.
        assert_eq!(
            plain.deep_value().unwrap(),
            map(&[("items", items.clone()), ("meta", map(&[]))])
        );
        // An empty root Loro created on access doesn't change the hash.
        let accessed = roots(&[
            ("items", items.clone()),
            ("meta", map(&[])),
            ("scratch", DeepValue::List(vec![])),
        ]);
        assert_eq!(accessed.state_hash(), plain.state_hash());
        let content = roots(&[
            ("items", items.clone()),
            ("scratch", map(&[("a", DeepValue::Null)])),
        ]);
        assert_eq!(content.state_hash(), Err(StateError::UnknownRoot));
        let kind = roots(&[("items", DeepValue::List(vec![]))]);
        assert_eq!(kind.state_hash(), Err(StateError::RootKind));
        assert_eq!(DocumentType::Vocabulary.code(), 1);
        assert_eq!(DocumentType::MediaLibrary.code(), 5);
    }

    #[test]
    fn invalid_documents() {
        assert_eq!(
            state_hash(&DeepValue::I64(-1)),
            Err(StateError::NegativeI64)
        );
        assert_eq!(state_hash(&DeepValue::Double(0.5)), Err(StateError::Double));
        assert_eq!(StateError::NegativeI64.code(), "negative-i64");
        assert_eq!(StateError::Double.code(), "double");
        assert_eq!(
            state_hash(&DeepValue::List(vec![DeepValue::UnsupportedContainer])),
            Err(StateError::UnsupportedContainer)
        );
    }

    #[test]
    fn depth_limit() {
        let mut v = DeepValue::Null;
        for _ in 0..MAX_DEPTH {
            v = DeepValue::List(vec![v]);
        }
        assert_eq!(v.depth(), MAX_DEPTH);
        let bytes = encode(&v).unwrap();
        assert_eq!(decode(&bytes), Ok(v.clone()));
        let too_deep = DeepValue::List(vec![v]);
        assert_eq!(encode(&too_deep), Err(StateError::TooDeep));
    }
}
