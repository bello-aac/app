// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use core::fmt;

/// Why an encoding was rejected.
///
/// Every variant has a stable [`code`](DecodeError::code), the `error` string
/// used by the vector files in `docs/design/vectors/`, so decoders in other
/// languages can report the same result. Profile errors come from
/// `bello-cbor` and keep its codes, the ones `docs/design/vectors/cbor.json`
/// defines. Decoding is all or nothing: an error means no part of the input
/// was accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// The bytes are not deterministic CBOR under the wire format's profile
    /// (section 1.2), or exceed the decoder's [`bello_cbor::Limits`].
    Cbor(bello_cbor::Error),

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

    // Publish payloads: field 13, the compressed published state.
    /// Field 13 isn't exactly one zstd frame (RFC 8878) that decodes
    /// cleanly: a bad frame or block, a dictionary, a skippable frame, a
    /// checksum that doesn't match, or bytes after the frame.
    Compression,
    /// Field 13 decompresses to more than the published state's size bound
    /// (`publish::MAX_STATE_BYTES`).
    StateTooLarge,
}

impl DecodeError {
    /// The stable error code used in the vector files.
    pub fn code(self) -> &'static str {
        match self {
            DecodeError::Cbor(e) => e.code(),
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
            DecodeError::Compression => "bad-compression",
            DecodeError::StateTooLarge => "state-too-large",
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rejected encoding: {}", self.code())
    }
}

impl std::error::Error for DecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DecodeError::Cbor(e) => Some(e),
            _ => None,
        }
    }
}

impl From<bello_cbor::Error> for DecodeError {
    fn from(e: bello_cbor::Error) -> Self {
        DecodeError::Cbor(e)
    }
}

/// Why a value could not be encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// The value breaks the profile: it nests more than 16 levels of arrays
    /// and maps, or holds a map with keys out of order or repeated.
    Cbor(bello_cbor::Error),
    /// The value is encoded by omitting its field (an empty collection, list
    /// or LocalText, or an unknown Licence) and has no encoding of its own.
    Omitted,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodeError::Cbor(e) => write!(f, "{e}"),
            EncodeError::Omitted => f.write_str("value is omitted and has no encoding of its own"),
        }
    }
}

impl std::error::Error for EncodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            EncodeError::Cbor(e) => Some(e),
            EncodeError::Omitted => None,
        }
    }
}

impl From<bello_cbor::Error> for EncodeError {
    fn from(e: bello_cbor::Error) -> Self {
        EncodeError::Cbor(e)
    }
}

/// Why a document's deep value has no state hash: the document is invalid.
///
/// The codes name Loro's value types (`negative-i64`, `double`), so they
/// don't collide with the CBOR profile's `negative-integer` and `float`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StateError {
    /// A negative `I64`.
    NegativeI64,
    /// A `Double`.
    Double,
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
            StateError::NegativeI64 => "negative-i64",
            StateError::Double => "double",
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
            StateError::NegativeI64 => "document holds a negative integer",
            StateError::Double => "document holds a floating-point value",
            StateError::UnsupportedContainer => "document holds an unsupported container type",
            StateError::TooDeep => "document nests more than 16 levels",
            StateError::UnknownRoot => "document has content in a root outside its schema",
            StateError::RootKind => "a schema root container is not a map",
        })
    }
}

impl std::error::Error for StateError {}
