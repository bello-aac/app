// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use core::fmt;

/// Why an encoding was rejected.
///
/// Every variant has a stable [`code`](DecodeError::code), the `error` string
/// used by the vector files in `docs/design/vectors/`, so decoders in other
/// languages can report the same result. Decoding is all or nothing: an error
/// means no part of the input was accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    // Profile errors: the bytes are not deterministic CBOR under the wire
    // format's profile (section 1.2).
    /// The input ended inside an item.
    Truncated,
    /// Bytes remain after the top-level item.
    TrailingBytes,
    /// An integer or length was not in its shortest form.
    NonMinimal,
    /// An indefinite length (additional information 31) or a break byte.
    IndefiniteLength,
    /// A negative integer, a tag, a float or a simple value other than
    /// `false`, `true` and `null`, or reserved additional information.
    ForbiddenType,
    /// A map key that is not an unsigned integer.
    MapKeyType,
    /// Map keys out of ascending order.
    UnsortedKeys,
    /// The same map key twice.
    DuplicateKey,
    /// More than 16 levels of arrays and maps.
    TooDeep,
    /// A text string that is not valid UTF-8.
    InvalidUtf8,

    // Schema errors: valid profile CBOR that doesn't match the structure.
    /// An item of the wrong major type for its place in the structure.
    WrongType,
    /// `null` where the structure has no null. Published states never hold
    /// null: an absent field means null.
    Null,
    /// A map key the structure doesn't define.
    UnknownKey,
    /// A required map key is missing.
    MissingKey,
    /// A fixed-shape array with the wrong number of elements.
    WrongLength,
    /// A byte string of the wrong fixed size.
    WrongSize,
    /// An empty array where the structure requires at least one element
    /// (empty collections and lists are omitted instead).
    EmptyList,
    /// An empty map for a structure that is encoded as absent when every
    /// field is absent (Licence, cell style, place).
    EmptyStructure,
    /// An enumerated value outside its list.
    BadEnum,
    /// An integer outside the range the structure allows.
    OutOfRange,
    /// A keyed collection whose keys are out of ascending byte order.
    UnsortedCollection,
    /// A keyed collection with the same key twice.
    DuplicateCollectionKey,
    /// A text value that isn't in its required syntax (language tag, civil
    /// date or time, base32 Id).
    BadText,
    /// Two fields that exclude each other are both present, such as a field
    /// that an override both patches and clears.
    ConflictingFields,
}

impl DecodeError {
    /// The stable error code used in the vector files.
    pub fn code(self) -> &'static str {
        match self {
            DecodeError::Truncated => "truncated",
            DecodeError::TrailingBytes => "trailing-bytes",
            DecodeError::NonMinimal => "non-minimal",
            DecodeError::IndefiniteLength => "indefinite-length",
            DecodeError::ForbiddenType => "forbidden-type",
            DecodeError::MapKeyType => "map-key-type",
            DecodeError::UnsortedKeys => "unsorted-keys",
            DecodeError::DuplicateKey => "duplicate-key",
            DecodeError::TooDeep => "too-deep",
            DecodeError::InvalidUtf8 => "invalid-utf8",
            DecodeError::WrongType => "wrong-type",
            DecodeError::Null => "null",
            DecodeError::UnknownKey => "unknown-key",
            DecodeError::MissingKey => "missing-key",
            DecodeError::WrongLength => "wrong-length",
            DecodeError::WrongSize => "wrong-size",
            DecodeError::EmptyList => "empty-list",
            DecodeError::EmptyStructure => "empty-structure",
            DecodeError::BadEnum => "bad-enum",
            DecodeError::OutOfRange => "out-of-range",
            DecodeError::UnsortedCollection => "unsorted-collection",
            DecodeError::DuplicateCollectionKey => "duplicate-collection-key",
            DecodeError::BadText => "bad-text",
            DecodeError::ConflictingFields => "conflicting-fields",
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rejected encoding: {}", self.code())
    }
}

impl std::error::Error for DecodeError {}

/// Why a value could not be encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// The value nests more than 16 levels of arrays and maps, which the
    /// profile forbids.
    TooDeep,
    /// The value is encoded by omitting its field (an empty collection, list
    /// or LocalText, or an unknown Licence) and has no encoding of its own.
    Omitted,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            EncodeError::TooDeep => "value nests more than 16 levels",
            EncodeError::Omitted => "value is omitted and has no encoding of its own",
        })
    }
}

impl std::error::Error for EncodeError {}

/// Why a document's deep value has no state hash: the document is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StateError {
    /// A negative integer.
    NegativeInteger,
    /// A floating-point value.
    Float,
    /// A container type Bello doesn't use (text, tree, counter or unknown).
    UnsupportedContainer,
    /// More than 16 levels of nesting.
    TooDeep,
    /// A root container outside the document type's schema holds content.
    UnknownRoot,
    /// A schema root container is not a map.
    RootKind,
}

impl StateError {
    /// The stable error code used in the vector files.
    pub fn code(self) -> &'static str {
        match self {
            StateError::NegativeInteger => "negative-integer",
            StateError::Float => "float",
            StateError::UnsupportedContainer => "unsupported-container",
            StateError::TooDeep => "too-deep",
            StateError::UnknownRoot => "unknown-root",
            StateError::RootKind => "root-kind",
        }
    }
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            StateError::NegativeInteger => "document holds a negative integer",
            StateError::Float => "document holds a floating-point value",
            StateError::UnsupportedContainer => "document holds an unsupported container type",
            StateError::TooDeep => "document nests more than 16 levels",
            StateError::UnknownRoot => "document has content in a root outside its schema",
            StateError::RootKind => "a schema root container is not a map",
        })
    }
}

impl std::error::Error for StateError {}
