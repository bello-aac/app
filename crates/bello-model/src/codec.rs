// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Typed encoding on top of the CBOR profile: the data model's mapping rules.
//!
//! The rules (data model, "Encoding published states and hashes"; CDDL in
//! `docs/design/data-model-wire-format.md`):
//!
//! | Structure | Encoding | Here |
//! | --- | --- | --- |
//! | Entity or small value structure | Map keyed by field number or 1-based position | [`MapWriter`], [`MapReader`] |
//! | Enumerated string | Unsigned integer, its 1-based position | [`enumerated!`](crate::enumerated) |
//! | Collection keyed by Id or text | Array of `[key, value]` pairs sorted by key bytes, no duplicates | `BTreeMap<K, V>` with `K:` [`CollectionKey`] |
//! | List | Array, never empty | `Vec<T>` |
//! | Empty collection or list | Field omitted | [`MapWriter::collection`], [`MapReader::collection`] |
//! | Null | Field omitted | [`MapWriter::optional`], [`MapReader::optional`] |
//!
//! Decoders are strict. A [`MapReader`] first rejects keys the structure
//! doesn't define, then reads fields in the order the decoder asks for them.
//! `null` is rejected everywhere ([`DecodeError::Null`]), and so is an empty
//! array, because an empty collection or list is always omitted.

use std::collections::BTreeMap;

use crate::cbor::{self, Value};
use crate::error::{DecodeError, EncodeError};

/// A type with a published-state encoding.
pub trait Encode {
    /// The value's CBOR item.
    fn to_value(&self) -> Value;
}

/// A type with a strict published-state decoder.
pub trait Decode: Sized {
    /// Decodes an item, rejecting anything outside the structure.
    fn from_value(value: &Value) -> Result<Self, DecodeError>;
}

/// A value whose encoding is omitted from its map when it is empty: keyed
/// collections, lists and [`LocalText`](crate::LocalText).
pub trait Omittable: Encode {
    /// True if the value is empty and its field is therefore omitted.
    fn is_omitted(&self) -> bool;
}

/// Encodes a value to its deterministic bytes.
pub fn to_bytes<T: Encode + ?Sized>(value: &T) -> Result<Vec<u8>, EncodeError> {
    cbor::encode(&value.to_value())
}

/// Decodes a value from bytes, strictly: profile first, then structure.
pub fn from_bytes<T: Decode>(bytes: &[u8]) -> Result<T, DecodeError> {
    T::from_value(&cbor::decode(bytes)?)
}

/// The error for an item of the wrong type: [`DecodeError::Null`] for `null`,
/// [`DecodeError::WrongType`] otherwise.
pub(crate) fn type_error(value: &Value) -> DecodeError {
    match value {
        Value::Null => DecodeError::Null,
        _ => DecodeError::WrongType,
    }
}

pub(crate) fn expect_uint(value: &Value) -> Result<u64, DecodeError> {
    match value {
        Value::Uint(n) => Ok(*n),
        other => Err(type_error(other)),
    }
}

pub(crate) fn expect_text(value: &Value) -> Result<&str, DecodeError> {
    match value {
        Value::Text(s) => Ok(s),
        other => Err(type_error(other)),
    }
}

pub(crate) fn expect_bytes(value: &Value) -> Result<&[u8], DecodeError> {
    match value {
        Value::Bytes(b) => Ok(b),
        other => Err(type_error(other)),
    }
}

/// An array of exactly `N` elements.
pub(crate) fn expect_fixed_array<const N: usize>(
    value: &Value,
) -> Result<&[Value; N], DecodeError> {
    match value {
        Value::Array(items) => items
            .as_slice()
            .try_into()
            .map_err(|_| DecodeError::WrongLength),
        other => Err(type_error(other)),
    }
}

/// An unsigned integer in `min..=max`.
pub(crate) fn uint_in(value: &Value, min: u64, max: u64) -> Result<u64, DecodeError> {
    let n = expect_uint(value)?;
    if n < min || n > max {
        return Err(DecodeError::OutOfRange);
    }
    Ok(n)
}

impl Encode for bool {
    fn to_value(&self) -> Value {
        Value::Bool(*self)
    }
}

impl Decode for bool {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        match value {
            Value::Bool(b) => Ok(*b),
            other => Err(type_error(other)),
        }
    }
}

impl Encode for u64 {
    fn to_value(&self) -> Value {
        Value::Uint(*self)
    }
}

impl Decode for u64 {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        expect_uint(value)
    }
}

impl Encode for u32 {
    fn to_value(&self) -> Value {
        Value::Uint(u64::from(*self))
    }
}

impl Decode for u32 {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        u32::try_from(expect_uint(value)?).map_err(|_| DecodeError::OutOfRange)
    }
}

impl Encode for String {
    fn to_value(&self) -> Value {
        Value::Text(self.clone())
    }
}

impl Decode for String {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        expect_text(value).map(str::to_owned)
    }
}

/// A list: `[+ T]`. Encoded in order; an empty list is omitted from its map,
/// so decoding an empty array fails with [`DecodeError::EmptyList`].
impl<T: Encode> Encode for Vec<T> {
    fn to_value(&self) -> Value {
        Value::Array(self.iter().map(Encode::to_value).collect())
    }
}

impl<T: Decode> Decode for Vec<T> {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        match value {
            Value::Array(items) if items.is_empty() => Err(DecodeError::EmptyList),
            Value::Array(items) => items.iter().map(T::from_value).collect(),
            other => Err(type_error(other)),
        }
    }
}

impl<T: Encode> Omittable for Vec<T> {
    fn is_omitted(&self) -> bool {
        self.is_empty()
    }
}

/// A key of a keyed collection.
///
/// Implementors promise that `Ord` is the ascending order of the key's bytes
/// (the 16 bytes of an Id, or the UTF-8 bytes of a text key), which is the
/// order the encoding requires.
pub trait CollectionKey: Ord + Encode + Decode {}

impl CollectionKey for String {}

/// A keyed collection: an array of `[key, value]` pairs sorted by key bytes,
/// with no duplicate keys, never empty.
impl<K: CollectionKey, V: Encode> Encode for BTreeMap<K, V> {
    fn to_value(&self) -> Value {
        Value::Array(
            self.iter()
                .map(|(k, v)| Value::Array(vec![k.to_value(), v.to_value()]))
                .collect(),
        )
    }
}

impl<K: CollectionKey, V: Decode> Decode for BTreeMap<K, V> {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let items = match value {
            Value::Array(items) if items.is_empty() => return Err(DecodeError::EmptyList),
            Value::Array(items) => items,
            other => return Err(type_error(other)),
        };
        let mut map = BTreeMap::new();
        for item in items {
            let [k, v] = expect_fixed_array::<2>(item)?;
            let key = K::from_value(k)?;
            if let Some((last, _)) = map.last_key_value() {
                match key.cmp(last) {
                    core::cmp::Ordering::Equal => return Err(DecodeError::DuplicateCollectionKey),
                    core::cmp::Ordering::Less => return Err(DecodeError::UnsortedCollection),
                    core::cmp::Ordering::Greater => {}
                }
            }
            let value = V::from_value(v)?;
            map.insert(key, value);
        }
        Ok(map)
    }
}

impl<K: CollectionKey, V: Encode> Omittable for BTreeMap<K, V> {
    fn is_omitted(&self) -> bool {
        self.is_empty()
    }
}

/// Builds the map of an entity or small value structure.
#[derive(Debug, Default)]
pub struct MapWriter(BTreeMap<u64, Value>);

impl MapWriter {
    /// An empty map.
    pub fn new() -> Self {
        Self::default()
    }

    /// A required field.
    pub fn field<T: Encode + ?Sized>(mut self, key: u64, value: &T) -> Self {
        self.0.insert(key, value.to_value());
        self
    }

    /// A field that may be null: omitted when `None`.
    pub fn optional<T: Encode>(mut self, key: u64, value: Option<&T>) -> Self {
        if let Some(value) = value {
            self.0.insert(key, value.to_value());
        }
        self
    }

    /// A collection, list or LocalText field: omitted when empty.
    pub fn collection<T: Omittable>(mut self, key: u64, value: &T) -> Self {
        if !value.is_omitted() {
            self.0.insert(key, value.to_value());
        }
        self
    }

    /// The finished map.
    pub fn finish(self) -> Value {
        Value::Map(self.0)
    }
}

/// Reads the map of an entity or small value structure.
#[derive(Debug)]
pub struct MapReader<'a> {
    map: &'a BTreeMap<u64, Value>,
}

impl<'a> MapReader<'a> {
    /// Starts reading a map whose keys must all be in `known`.
    pub fn new(value: &'a Value, known: &[u64]) -> Result<Self, DecodeError> {
        let map = match value {
            Value::Map(map) => map,
            other => return Err(type_error(other)),
        };
        if map.keys().any(|k| !known.contains(k)) {
            return Err(DecodeError::UnknownKey);
        }
        Ok(Self { map })
    }

    /// True if the map has no fields.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// A required field.
    pub fn field<T: Decode>(&self, key: u64) -> Result<T, DecodeError> {
        self.map
            .get(&key)
            .ok_or(DecodeError::MissingKey)
            .and_then(T::from_value)
    }

    /// A required field decoded with a custom function.
    pub fn field_with<T>(
        &self,
        key: u64,
        f: impl FnOnce(&Value) -> Result<T, DecodeError>,
    ) -> Result<T, DecodeError> {
        self.map
            .get(&key)
            .ok_or(DecodeError::MissingKey)
            .and_then(f)
    }

    /// A field that may be null (absent).
    pub fn optional<T: Decode>(&self, key: u64) -> Result<Option<T>, DecodeError> {
        self.map.get(&key).map(T::from_value).transpose()
    }

    /// A collection, list or LocalText field: empty when absent.
    pub fn collection<T: Decode + Default>(&self, key: u64) -> Result<T, DecodeError> {
        self.optional(key).map(Option::unwrap_or_default)
    }
}

/// Defines an enumerated string value: a Rust enum whose encoding is the
/// 1-based position of the value in its list in the design.
///
/// ```
/// bello_model::enumerated! {
///     /// How the app plays a recording.
///     pub enum AudioMode {
///         /// Instead of speech.
///         Instead = 1 => "instead",
///         /// After speech.
///         After = 2 => "after",
///     }
/// }
/// assert_eq!(AudioMode::After.code(), 2);
/// assert_eq!(AudioMode::from_name("instead"), Some(AudioMode::Instead));
/// ```
#[macro_export]
macro_rules! enumerated {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident = $code:literal => $text:literal, )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name {
            $( $(#[$vmeta])* $variant = $code, )+
        }

        impl $name {
            /// Every value, in list order.
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            /// The value's encoding: its 1-based position in the list.
            pub fn code(self) -> u64 {
                self as u64
            }

            /// The value's name in the design and in Loro documents.
            pub fn name(self) -> &'static str {
                match self {
                    $( $name::$variant => $text, )+
                }
            }

            /// The value with this encoding, if any.
            pub fn from_code(code: u64) -> Option<Self> {
                match code {
                    $( $code => Some($name::$variant), )+
                    _ => None,
                }
            }

            /// The value with this name, if any.
            pub fn from_name(name: &str) -> Option<Self> {
                match name {
                    $( $text => Some($name::$variant), )+
                    _ => None,
                }
            }
        }

        impl $crate::codec::Encode for $name {
            fn to_value(&self) -> $crate::cbor::Value {
                $crate::cbor::Value::Uint(self.code())
            }
        }

        impl $crate::codec::Decode for $name {
            fn from_value(
                value: &$crate::cbor::Value,
            ) -> ::core::result::Result<Self, $crate::DecodeError> {
                match value {
                    $crate::cbor::Value::Uint(n) => {
                        Self::from_code(*n).ok_or($crate::DecodeError::BadEnum)
                    }
                    $crate::cbor::Value::Null => Err($crate::DecodeError::Null),
                    _ => Err($crate::DecodeError::WrongType),
                }
            }
        }
    };
}
