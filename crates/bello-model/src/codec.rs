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
//! | Set of field numbers | Array of unsigned integers, ascending, no duplicates, never empty | `BTreeSet<u64>` |
//! | Empty collection, list or LocalText; Licence with every field null | Field omitted | [`Encode::is_omitted`], [`MapWriter::omittable`], [`MapReader::omittable`] |
//! | Null | Field omitted | [`MapWriter::optional`], [`MapReader::optional`] |
//!
//! Omission is structural. A type whose value can be omitted says so through
//! [`Encode::is_omitted`]; only types marked [`Required`], which never are,
//! can be written with [`MapWriter::field`] or [`MapWriter::optional`], so an
//! empty list or an unknown Licence can't be written as `[]` or `{}` by
//! mistake. [`to_bytes`] refuses an omitted value outright.
//!
//! Decoders are strict and check in a fixed order (data model wire format,
//! section 9): the whole input against the profile first, with `bello-cbor`
//! (its errors arrive as [`DecodeError::Cbor`]); then, in a map, unknown
//! keys, then each defined key in ascending order (missing, then the value's
//! own checks, depth first), then rules across fields. `null` is rejected
//! everywhere ([`DecodeError::Null`]), and so is an empty array.

use std::collections::{BTreeMap, BTreeSet};

use bello_cbor::{Limits, Value};

use crate::error::{DecodeError, EncodeError};

/// A type with a published-state encoding.
pub trait Encode {
    /// The value's CBOR item.
    fn to_value(&self) -> Value;

    /// True if this value is encoded by omitting its field: an empty
    /// collection, list or LocalText, or a nullable structure with every
    /// field null (Licence). Such a value has no encoding of its own.
    fn is_omitted(&self) -> bool {
        false
    }
}

/// A type whose values are never omitted, so it can be a required field.
///
/// Collections, lists, LocalText and Licence are deliberately not
/// `Required`: they go through [`MapWriter::omittable`].
pub trait Required: Encode {}

/// A type with a strict published-state decoder.
pub trait Decode: Sized {
    /// Decodes an item, rejecting anything outside the structure.
    fn from_value(value: &Value) -> Result<Self, DecodeError>;
}

/// Encodes a value to its deterministic bytes. An omitted value (for
/// example an empty LocalText) has no encoding of its own and is refused with
/// [`EncodeError::Omitted`].
pub fn to_bytes<T: Encode + ?Sized>(value: &T) -> Result<Vec<u8>, EncodeError> {
    if value.is_omitted() {
        return Err(EncodeError::Omitted);
    }
    Ok(bello_cbor::encode(&value.to_value())?)
}

/// Decodes a value from bytes, strictly: profile first, then structure.
///
/// The profile's decoder builds a tree of the whole input first, which can
/// take about 40 times the input's size. For input from another device, such
/// as a published state, use [`from_bytes_with_limits`].
pub fn from_bytes<T: Decode>(bytes: &[u8]) -> Result<T, DecodeError> {
    from_bytes_with_limits(bytes, Limits::default())
}

/// As [`from_bytes`], within `limits`: more data items than
/// `limits.max_items` fail with `too-many-items` before the tree is
/// allocated. `limits.max_depth` counts from the outermost item of `bytes`,
/// which is right for a published state: it is an encoding of its own (a
/// publish payload carries it compressed in a byte string), not an item
/// read in place inside an open container.
pub fn from_bytes_with_limits<T: Decode>(bytes: &[u8], limits: Limits) -> Result<T, DecodeError> {
    T::from_value(&bello_cbor::decode_with_limits(bytes, limits)?)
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

impl Required for bool {}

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

impl Required for u64 {}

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

impl Required for u32 {}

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

impl Required for String {}

impl Decode for String {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        expect_text(value).map(str::to_owned)
    }
}

/// A list: `[+ T]`. Encoded in order; an empty list is omitted from its map,
/// so decoding an empty array fails with [`DecodeError::EmptyList`].
///
/// Items must not be omitted values themselves (an empty list inside a
/// list): callers leave such items out.
impl<T: Encode> Encode for Vec<T> {
    fn to_value(&self) -> Value {
        debug_assert!(
            self.iter().all(|item| !item.is_omitted()),
            "a list item has no encoding of its own"
        );
        Value::Array(self.iter().map(Encode::to_value).collect())
    }

    fn is_omitted(&self) -> bool {
        self.is_empty()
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

/// A key of a keyed collection.
///
/// Implementors promise that `Ord` is the ascending order of the key's bytes
/// (the 16 bytes of an Id, or the UTF-8 bytes of a text key), which is the
/// order the encoding requires.
pub trait CollectionKey: Ord + Encode + Decode {}

impl CollectionKey for String {}

/// A keyed collection: an array of `[key, value]` pairs sorted by key bytes,
/// with no duplicate keys, never empty.
///
/// Values must not be omitted values themselves (for example an empty list of
/// word forms for one language): callers leave such entries out.
impl<K: CollectionKey, V: Encode> Encode for BTreeMap<K, V> {
    fn is_omitted(&self) -> bool {
        self.is_empty()
    }

    fn to_value(&self) -> Value {
        debug_assert!(
            self.values().all(|v| !v.is_omitted()),
            "a collection value has no encoding of its own"
        );
        Value::Array(
            self.iter()
                .map(|(k, v)| Value::Array(vec![k.to_value(), v.to_value()]))
                .collect(),
        )
    }
}

impl<K: CollectionKey, V: Decode> Decode for BTreeMap<K, V> {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        decode_pairs_with(value, V::from_value)
    }
}

/// Decodes a keyed collection whose values `f` decodes: an array of `[key,
/// value]` pairs sorted by key bytes, with no duplicate keys, never empty.
/// Each pair is checked in section 9's order: its shape, the key, the key's
/// order against the previous key, then the value.
pub(crate) fn decode_pairs_with<K: CollectionKey, V>(
    value: &Value,
    f: impl Fn(&Value) -> Result<V, DecodeError>,
) -> Result<BTreeMap<K, V>, DecodeError> {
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
        let value = f(v)?;
        map.insert(key, value);
    }
    Ok(map)
}

/// A set of field numbers, such as an override's cleared fields: an array of
/// unsigned integers in ascending order, with no duplicates, never empty.
impl Encode for BTreeSet<u64> {
    fn to_value(&self) -> Value {
        Value::Array(self.iter().map(|n| Value::Uint(*n)).collect())
    }

    fn is_omitted(&self) -> bool {
        self.is_empty()
    }
}

impl Decode for BTreeSet<u64> {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let items = match value {
            Value::Array(items) if items.is_empty() => return Err(DecodeError::EmptyList),
            Value::Array(items) => items,
            other => return Err(type_error(other)),
        };
        let mut set = BTreeSet::new();
        for item in items {
            let n = expect_uint(item)?;
            if let Some(&last) = set.last() {
                if n == last {
                    return Err(DecodeError::DuplicateCollectionKey);
                }
                if n < last {
                    return Err(DecodeError::UnsortedCollection);
                }
            }
            set.insert(n);
        }
        Ok(set)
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

    /// A required field of a type that is never omitted.
    pub fn field<T: Required + ?Sized>(mut self, key: u64, value: &T) -> Self {
        self.0.insert(key, value.to_value());
        self
    }

    /// A field that may be null: omitted when `None`.
    pub fn optional<T: Required>(mut self, key: u64, value: Option<&T>) -> Self {
        if let Some(value) = value {
            self.0.insert(key, value.to_value());
        }
        self
    }

    /// A collection, list, LocalText or all-nullable structure field:
    /// omitted when [`Encode::is_omitted`] is true.
    pub fn omittable<T: Encode + ?Sized>(mut self, key: u64, value: &T) -> Self {
        if !value.is_omitted() {
            self.0.insert(key, value.to_value());
        }
        self
    }

    /// As [`omittable`](Self::omittable), for a field that may also be null.
    pub fn optional_omittable<T: Encode>(self, key: u64, value: Option<&T>) -> Self {
        match value {
            Some(value) => self.omittable(key, value),
            None => self,
        }
    }

    /// An already built item, omitted when `None`: for structures whose
    /// encoder builds the value itself (such as a published state's
    /// entities, which leave out draft-only fields).
    pub(crate) fn item(mut self, key: u64, value: Option<Value>) -> Self {
        if let Some(value) = value {
            self.0.insert(key, value);
        }
        self
    }

    /// The finished map, its entries in ascending key order.
    pub fn finish(self) -> Value {
        Value::from(self.0)
    }
}

/// Reads the map of an entity or small value structure.
///
/// Not to be confused with `bello_cbor::MapReader`, re-exported as
/// [`crate::cbor::MapReader`], which reads an owned map and reports an
/// unknown key where the read reaches it.
///
/// Unknown keys are checked up front, in [`new`](Self::new), before any
/// field: section 9's order reports `unknown-key` before `missing-key` or any
/// error in a field's value. (`bello_cbor::Fields` reports an unknown key
/// only when the read reaches it, so it isn't used here.)
#[derive(Debug)]
pub struct MapReader<'a> {
    /// The map's entries. Maps are small, so lookups scan them.
    entries: &'a [(u64, Value)],
}

impl<'a> MapReader<'a> {
    /// Starts reading a map whose keys must all be in `known`.
    pub fn new(value: &'a Value, known: &[u64]) -> Result<Self, DecodeError> {
        let entries = match value {
            Value::Map(entries) => entries.as_slice(),
            other => return Err(type_error(other)),
        };
        if entries.iter().any(|(k, _)| !known.contains(k)) {
            return Err(DecodeError::UnknownKey);
        }
        Ok(Self { entries })
    }

    /// The value at `key`, if present.
    fn get(&self, key: u64) -> Option<&'a Value> {
        self.entries
            .iter()
            .find_map(|(k, v)| (*k == key).then_some(v))
    }

    /// Starts reading the map of a structure that is omitted when every
    /// field is absent (Licence, cell style, place, override patch): as
    /// [`new`](Self::new), and an empty map fails with
    /// [`DecodeError::EmptyStructure`].
    pub fn new_omittable(value: &'a Value, known: &[u64]) -> Result<Self, DecodeError> {
        let reader = Self::new(value, known)?;
        if reader.entries.is_empty() {
            return Err(DecodeError::EmptyStructure);
        }
        Ok(reader)
    }

    /// True if the map has `key`.
    pub fn has(&self, key: u64) -> bool {
        self.get(key).is_some()
    }

    /// A required field.
    pub fn field<T: Decode>(&self, key: u64) -> Result<T, DecodeError> {
        self.get(key)
            .ok_or(DecodeError::MissingKey)
            .and_then(T::from_value)
    }

    /// A required field decoded with a custom function.
    pub fn field_with<T>(
        &self,
        key: u64,
        f: impl FnOnce(&Value) -> Result<T, DecodeError>,
    ) -> Result<T, DecodeError> {
        self.get(key).ok_or(DecodeError::MissingKey).and_then(f)
    }

    /// The raw item at `key`, if present, for a decoder that needs to look
    /// inside it before deciding how to decode it.
    pub fn optional_value(&self, key: u64) -> Option<&'a Value> {
        self.get(key)
    }

    /// A field that may be null (absent).
    pub fn optional<T: Decode>(&self, key: u64) -> Result<Option<T>, DecodeError> {
        self.get(key).map(T::from_value).transpose()
    }

    /// A collection, list or LocalText field: empty when absent.
    pub fn omittable<T: Decode + Default>(&self, key: u64) -> Result<T, DecodeError> {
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

        // Each value's code is its 1-based position in the list.
        const _: () = {
            let mut i = 0;
            while i < $name::ALL.len() {
                assert!($name::ALL[i] as u64 == i as u64 + 1, "codes must be 1, 2, 3, ... in order");
                i += 1;
            }
        };

        impl $crate::codec::Encode for $name {
            fn to_value(&self) -> $crate::cbor::Value {
                $crate::cbor::Value::Uint(self.code())
            }
        }

        impl $crate::codec::Required for $name {}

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

#[cfg(test)]
mod tests {
    use super::*;

    /// The shape of a calendar override (chunk D8 builds the real one): the
    /// fields in key 4 must not also be keys of the patch in key 2.
    fn override_fields(value: &Value) -> Result<(BTreeSet<u64>, Vec<u64>), DecodeError> {
        let r = MapReader::new(value, &[1, 2, 3, 4])?;
        let _cancelled: bool = r.field(1)?;
        let patch = match r.optional_value(2) {
            Some(v) => Some(MapReader::new_omittable(v, &(2..=16).collect::<Vec<_>>())?),
            None => None,
        };
        let cleared: BTreeSet<u64> = r.omittable(4)?;
        let patched: Vec<u64> = (2..=16)
            .filter(|k| patch.as_ref().is_some_and(|p| p.has(*k)))
            .collect();
        if patched.iter().any(|k| cleared.contains(k)) {
            return Err(DecodeError::ConflictingFields);
        }
        Ok((cleared, patched))
    }

    fn map(entries: Vec<(u64, Value)>) -> Value {
        Value::from(entries.into_iter().collect::<BTreeMap<_, _>>())
    }

    fn uints(ns: &[u64]) -> Value {
        Value::Array(ns.iter().map(|n| Value::Uint(*n)).collect())
    }

    #[test]
    fn field_sets() {
        let patch = map(vec![(2, Value::Text("10:00".into()))]);
        let ok = map(vec![
            (1, Value::Bool(false)),
            (2, patch.clone()),
            (4, uints(&[6, 8])),
        ]);
        assert_eq!(override_fields(&ok), Ok(([6, 8].into(), vec![2])));
        let both = map(vec![
            (1, Value::Bool(false)),
            (2, patch.clone()),
            (4, uints(&[2])),
        ]);
        assert_eq!(override_fields(&both), Err(DecodeError::ConflictingFields));
        assert_eq!(DecodeError::ConflictingFields.code(), "conflicting-fields");
        let unsorted = map(vec![(1, Value::Bool(false)), (4, uints(&[8, 6]))]);
        assert_eq!(
            override_fields(&unsorted),
            Err(DecodeError::UnsortedCollection)
        );
        let duplicate = map(vec![(1, Value::Bool(false)), (4, uints(&[6, 6]))]);
        assert_eq!(
            override_fields(&duplicate),
            Err(DecodeError::DuplicateCollectionKey)
        );
        let empty = map(vec![(1, Value::Bool(false)), (4, uints(&[]))]);
        assert_eq!(override_fields(&empty), Err(DecodeError::EmptyList));
        let empty_patch = map(vec![(1, Value::Bool(false)), (2, map(vec![]))]);
        assert_eq!(
            override_fields(&empty_patch),
            Err(DecodeError::EmptyStructure)
        );
    }

    #[test]
    fn omitted_values_have_no_encoding() {
        assert_eq!(to_bytes(&Vec::<u64>::new()), Err(EncodeError::Omitted));
        assert_eq!(to_bytes(&BTreeSet::<u64>::new()), Err(EncodeError::Omitted));
        let written = MapWriter::new()
            .omittable(1, &Vec::<u64>::new())
            .optional_omittable::<Vec<u64>>(2, None)
            .omittable(3, &vec![1u64])
            .finish();
        assert_eq!(written, map(vec![(3, uints(&[1]))]));
    }
}
