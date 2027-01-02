// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The deterministic CBOR profile of the Bello AAC wire format.
//!
//! `docs/design/encryption-wire-format.md` section 1.2 restricts RFC 8949's
//! core deterministic encoding further, and section 1.3 says what a decoder
//! must reject. This crate implements exactly that profile:
//!
//! - major types 0 (unsigned integer), 2 (byte string), 3 (text string),
//!   4 (array) and 5 (map), and the simple values `false`, `true` and `null`;
//! - no negative integers, tags, floats, `undefined` or other simple values;
//! - shortest-form integers and lengths, definite lengths only;
//! - map keys are unsigned integers in strictly ascending order (so no
//!   duplicates);
//! - at most 16 levels of arrays and maps, counting the outermost;
//! - text strings are valid UTF-8;
//! - a top-level item occupies exactly the bytes given.
//!
//! [`decode`] checks each rule directly as it reads, and [`encode`] refuses to
//! produce anything outside the profile, so `encode(decode(b)) == b` for every
//! accepted `b`. Schema checks (which keys a map may hold, fixed sizes, enum
//! values) belong to the structure being decoded; [`Fields`] helps with the
//! map part.
//!
//! Untrusted input: a [`Value`] tree can take about 40 times the size of its
//! encoding, so [`decode_with_limits`] bounds the number of items (failing
//! with [`Error::TooManyItems`] before allocating), and the borrowing pull
//! [`Decoder`] reads a known structure with no tree and no copies. No
//! container reserves more than 256 elements up front, whatever length it
//! claims.

use core::fmt;
use std::collections::BTreeMap;

/// The deepest nesting of arrays and maps allowed, counting the outermost.
pub const MAX_DEPTH: usize = 16;

/// A decoded value in the profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// Major type 0.
    Uint(u64),
    /// Major type 2.
    Bytes(Vec<u8>),
    /// Major type 3, valid UTF-8.
    Text(String),
    /// Major type 4.
    Array(Vec<Value>),
    /// Major type 5, with unsigned integer keys in strictly ascending order.
    Map(Vec<(u64, Value)>),
    /// `0xf4` or `0xf5`.
    Bool(bool),
    /// `0xf6`.
    Null,
}

impl From<BTreeMap<u64, Value>> for Value {
    /// A map with the entries in ascending key order, as the profile
    /// requires.
    fn from(map: BTreeMap<u64, Value>) -> Self {
        Value::Map(map.into_iter().collect())
    }
}

impl Value {
    /// The nesting depth of arrays and maps: 0 for a scalar, 1 for a
    /// container of scalars. [`encode`] refuses depths above [`MAX_DEPTH`].
    pub fn depth(&self) -> usize {
        match self {
            Value::Array(items) => 1 + items.iter().map(Value::depth).max().unwrap_or(0),
            Value::Map(entries) => 1 + entries.iter().map(|(_, v)| v.depth()).max().unwrap_or(0),
            _ => 0,
        }
    }

    /// The integer, if this is one.
    pub fn as_uint(&self) -> Option<u64> {
        match self {
            Value::Uint(n) => Some(*n),
            _ => None,
        }
    }

    /// The bytes, if this is a byte string.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// The bytes as a fixed-size array, if this is a byte string of exactly
    /// `N` bytes.
    pub fn as_fixed<const N: usize>(&self) -> Option<[u8; N]> {
        self.as_bytes()?.try_into().ok()
    }

    /// The text, if this is a text string.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }

    /// The elements, if this is an array.
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    /// The entries, if this is a map.
    pub fn as_map(&self) -> Option<&[(u64, Value)]> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }

    /// The boolean, if this is one.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

/// Why bytes are not an encoding in the profile, or a value can't be encoded
/// in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input ends inside an item.
    Truncated,
    /// Bytes follow the top-level item.
    TrailingBytes,
    /// An integer or length is not in its shortest form.
    NonShortest,
    /// An indefinite length (additional information 31) or a break byte.
    Indefinite,
    /// Additional information 28, 29 or 30, which RFC 8949 reserves, in any
    /// major type (including `0xfc` to `0xfe`).
    Reserved,
    /// A negative integer (major type 1).
    NegativeInteger,
    /// A tag (major type 6).
    Tag,
    /// A floating-point number.
    Float,
    /// A simple value other than `false`, `true` and `null`.
    SimpleValue,
    /// A map key that is not an unsigned integer.
    NonIntegerKey,
    /// The same map key twice.
    DuplicateKey,
    /// Map keys not in ascending order.
    UnsortedKeys,
    /// More than 16 levels of arrays and maps.
    TooDeep,
    /// A text string that is not valid UTF-8.
    InvalidUtf8,
    /// More data items than the decoder's [`Limits`] allow.
    TooManyItems,
    /// From the pull [`Decoder`] only: the next item is of another type than
    /// the one asked for.
    UnexpectedType,
}

impl Error {
    /// A stable code for test vectors (`docs/design/vectors/cbor.json`).
    pub fn code(&self) -> &'static str {
        match self {
            Error::Truncated => "truncated",
            Error::TrailingBytes => "trailing-bytes",
            Error::NonShortest => "non-shortest",
            Error::Indefinite => "indefinite-length",
            Error::Reserved => "reserved",
            Error::NegativeInteger => "negative-integer",
            Error::Tag => "tag",
            Error::Float => "float",
            Error::SimpleValue => "simple-value",
            Error::NonIntegerKey => "non-integer-key",
            Error::DuplicateKey => "duplicate-key",
            Error::UnsortedKeys => "unsorted-keys",
            Error::TooDeep => "too-deep",
            Error::InvalidUtf8 => "invalid-utf8",
            Error::TooManyItems => "too-many-items",
            Error::UnexpectedType => "unexpected-type",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "not deterministic CBOR in the Bello profile: {}",
            self.code()
        )
    }
}

impl std::error::Error for Error {}

/// Limits on what a decoder accepts, beyond the profile's own rules.
///
/// A decoded [`Value`] tree takes more memory than its encoding (up to about
/// 40 bytes per one-byte item), so a decoder reading untrusted input should
/// bound the number of items. Each data item counts once, map keys included.
/// A container whose claimed length would exceed the budget fails with
/// [`Error::TooManyItems`] before anything is allocated for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most data items in the whole input.
    pub max_items: usize,
    /// The deepest nesting of arrays and maps, counting the outermost. Values
    /// above [`MAX_DEPTH`] are treated as [`MAX_DEPTH`].
    pub max_depth: usize,
}

impl Default for Limits {
    /// No item limit, and the profile's depth limit of 16.
    fn default() -> Self {
        Self {
            max_items: usize::MAX,
            max_depth: MAX_DEPTH,
        }
    }
}

/// The most elements reserved up front for an array or map. Longer
/// containers grow as their elements are actually read, so a claimed length
/// never reserves memory the input doesn't back.
const MAX_PREALLOCATION: usize = 256;

/// Decodes `bytes` as exactly one item in the profile, with no item limit.
///
/// For untrusted input, prefer [`decode_with_limits`] or the borrowing
/// [`Decoder`]: a tree can take up to about 40 times the input's size.
pub fn decode(bytes: &[u8]) -> Result<Value, Error> {
    decode_with_limits(bytes, Limits::default())
}

/// Decodes `bytes` as exactly one item in the profile, within `limits`.
pub fn decode_with_limits(bytes: &[u8], limits: Limits) -> Result<Value, Error> {
    let mut reader = Reader::new(bytes, limits);
    let value = reader.item(1)?;
    if reader.pos != bytes.len() {
        return Err(Error::TrailingBytes);
    }
    Ok(value)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    items_left: usize,
    max_depth: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], limits: Limits) -> Self {
        Self {
            bytes,
            pos: 0,
            items_left: limits.max_items,
            max_depth: limits.max_depth.min(MAX_DEPTH),
        }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.remaining() {
            return Err(Error::Truncated);
        }
        let out = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn peek(&self) -> Result<u8, Error> {
        self.bytes.get(self.pos).copied().ok_or(Error::Truncated)
    }

    /// Reads the argument of an initial byte with additional information
    /// `ai`, requiring the shortest form.
    fn argument(&mut self, ai: u8) -> Result<u64, Error> {
        let (n, min) = match ai {
            0..=23 => return Ok(u64::from(ai)),
            24 => (1, 24),
            25 => (2, 1 << 8),
            26 => (4, 1 << 16),
            27 => (8, 1 << 32),
            28..=30 => return Err(Error::Reserved),
            _ => return Err(Error::Indefinite),
        };
        let mut value = 0u64;
        for &b in self.take(n)? {
            value = (value << 8) | u64::from(b);
        }
        if value < min {
            return Err(Error::NonShortest);
        }
        Ok(value)
    }

    /// A length that must fit in the remaining input, where each unit takes
    /// at least `unit` bytes. Checked before allocating, so a huge claimed
    /// length can't exhaust memory.
    fn length(&mut self, ai: u8, unit: usize) -> Result<usize, Error> {
        let len = self.argument(ai)?;
        match usize::try_from(len) {
            Ok(len) if len.checked_mul(unit).is_some_and(|n| n <= self.remaining()) => Ok(len),
            _ => Err(Error::Truncated),
        }
    }

    /// Takes `n` items from the budget.
    fn spend(&mut self, n: usize) -> Result<(), Error> {
        self.items_left = self.items_left.checked_sub(n).ok_or(Error::TooManyItems)?;
        Ok(())
    }

    /// Reads one item at nesting level `depth` (1 for the top level).
    fn item(&mut self, depth: usize) -> Result<Value, Error> {
        self.spend(1)?;
        let initial = self.byte()?;
        let major = initial >> 5;
        let ai = initial & 0x1f;
        match major {
            0 => Ok(Value::Uint(self.argument(ai)?)),
            1 => Err(Error::NegativeInteger),
            2 => {
                let len = self.length(ai, 1)?;
                Ok(Value::Bytes(self.take(len)?.to_vec()))
            }
            3 => {
                let len = self.length(ai, 1)?;
                let text = core::str::from_utf8(self.take(len)?).map_err(|_| Error::InvalidUtf8)?;
                Ok(Value::Text(text.to_owned()))
            }
            4 => {
                if depth > self.max_depth {
                    return Err(Error::TooDeep);
                }
                let len = self.length(ai, 1)?;
                if len > self.items_left {
                    return Err(Error::TooManyItems);
                }
                let mut items = Vec::with_capacity(len.min(MAX_PREALLOCATION));
                for _ in 0..len {
                    items.push(self.item(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                if depth > self.max_depth {
                    return Err(Error::TooDeep);
                }
                let len = self.length(ai, 2)?;
                if len > self.items_left / 2 {
                    return Err(Error::TooManyItems);
                }
                let mut entries: Vec<(u64, Value)> = Vec::with_capacity(len.min(MAX_PREALLOCATION));
                for _ in 0..len {
                    self.spend(1)?;
                    let previous = entries.last().map(|&(k, _)| k);
                    let key = self.map_key(previous)?;
                    let value = self.item(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(Value::Map(entries))
            }
            6 => Err(Error::Tag),
            _ => simple(ai),
        }
    }

    /// Reads a map key, which must be an unsigned integer above `previous`.
    fn map_key(&mut self, previous: Option<u64>) -> Result<u64, Error> {
        let initial = self.byte()?;
        if initial >> 5 != 0 {
            return Err(Error::NonIntegerKey);
        }
        let key = self.argument(initial & 0x1f)?;
        match previous {
            Some(p) if key == p => Err(Error::DuplicateKey),
            Some(p) if key < p => Err(Error::UnsortedKeys),
            _ => Ok(key),
        }
    }
}

/// Major type 7 with additional information `ai`.
fn simple(ai: u8) -> Result<Value, Error> {
    match ai {
        20 => Ok(Value::Bool(false)),
        21 => Ok(Value::Bool(true)),
        22 => Ok(Value::Null),
        25..=27 => Err(Error::Float),
        28..=30 => Err(Error::Reserved),
        31 => Err(Error::Indefinite),
        _ => Err(Error::SimpleValue),
    }
}

/// The major type of the next item, as [`Decoder::peek_major`] reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Major {
    /// Major type 0.
    Uint,
    /// Major type 1, which the profile forbids.
    Negative,
    /// Major type 2.
    Bytes,
    /// Major type 3.
    Text,
    /// Major type 4.
    Array,
    /// Major type 5.
    Map,
    /// Major type 6, which the profile forbids.
    Tag,
    /// Major type 7: `false`, `true`, `null`, or something the profile
    /// forbids.
    Simple,
}

/// A borrowing pull decoder, for reading a known structure without building
/// a [`Value`] tree or copying byte strings.
///
/// Each read checks the item's encoding against the profile (shortest form,
/// definite length, allowed types, UTF-8) and returns
/// [`Error::UnexpectedType`] if the next item is well-formed so far but of
/// another type. Lengths are checked against the remaining input before
/// anything is returned. The structure itself is the caller's: read exactly
/// the elements a container announces, read map keys with
/// [`Decoder::map_key`] so their order is checked, use [`Decoder::value`]
/// for a nested item of unknown shape, and end with [`Decoder::finish`].
pub struct Decoder<'a> {
    reader: Reader<'a>,
}

impl<'a> Decoder<'a> {
    /// Starts reading `bytes`.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            reader: Reader::new(bytes, Limits::default()),
        }
    }

    /// How many bytes have been read.
    pub fn position(&self) -> usize {
        self.reader.pos
    }

    /// The major type of the next item, without reading it. Fails only at
    /// the end of the input.
    pub fn peek_major(&self) -> Result<Major, Error> {
        Ok(match self.reader.peek()? >> 5 {
            0 => Major::Uint,
            1 => Major::Negative,
            2 => Major::Bytes,
            3 => Major::Text,
            4 => Major::Array,
            5 => Major::Map,
            6 => Major::Tag,
            _ => Major::Simple,
        })
    }

    /// Reads the head of the next item, which must have major type
    /// `expected` (0 to 5), and returns its additional information.
    fn head(&mut self, expected: u8) -> Result<u8, Error> {
        let initial = self.reader.byte()?;
        let (major, ai) = (initial >> 5, initial & 0x1f);
        match major {
            1 => Err(Error::NegativeInteger),
            6 => Err(Error::Tag),
            7 => simple(ai).and(Err(Error::UnexpectedType)),
            m if m == expected => Ok(ai),
            _ => Err(Error::UnexpectedType),
        }
    }

    /// Reads an unsigned integer.
    pub fn uint(&mut self) -> Result<u64, Error> {
        let ai = self.head(0)?;
        self.reader.argument(ai)
    }

    /// Reads a byte string, borrowed from the input.
    pub fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let ai = self.head(2)?;
        let len = self.reader.length(ai, 1)?;
        self.reader.take(len)
    }

    /// Reads a text string, borrowed from the input.
    pub fn text(&mut self) -> Result<&'a str, Error> {
        let ai = self.head(3)?;
        let len = self.reader.length(ai, 1)?;
        core::str::from_utf8(self.reader.take(len)?).map_err(|_| Error::InvalidUtf8)
    }

    /// Reads `false` or `true`.
    pub fn bool(&mut self) -> Result<bool, Error> {
        match self.simple_value()? {
            Value::Bool(b) => Ok(b),
            _ => Err(Error::UnexpectedType),
        }
    }

    /// Reads `null`.
    pub fn null(&mut self) -> Result<(), Error> {
        match self.simple_value()? {
            Value::Null => Ok(()),
            _ => Err(Error::UnexpectedType),
        }
    }

    fn simple_value(&mut self) -> Result<Value, Error> {
        let initial = self.reader.byte()?;
        match initial >> 5 {
            1 => Err(Error::NegativeInteger),
            6 => Err(Error::Tag),
            7 => simple(initial & 0x1f),
            _ => Err(Error::UnexpectedType),
        }
    }

    /// Reads an array head and returns its length, which is at most the
    /// number of bytes left.
    pub fn array_len(&mut self) -> Result<usize, Error> {
        let ai = self.head(4)?;
        self.reader.length(ai, 1)
    }

    /// Reads a map head and returns its number of entries, which is at most
    /// half the number of bytes left.
    pub fn map_len(&mut self) -> Result<usize, Error> {
        let ai = self.head(5)?;
        self.reader.length(ai, 2)
    }

    /// Reads a map key: an unsigned integer above `previous`, the key before
    /// it in the same map (`None` for the first).
    pub fn map_key(&mut self, previous: Option<u64>) -> Result<u64, Error> {
        self.reader.map_key(previous)
    }

    /// Reads the next item as a [`Value`] tree, within `limits`. Its depth
    /// counts from 1 again, as for an embedded encoding.
    pub fn value(&mut self, limits: Limits) -> Result<Value, Error> {
        let mut sub = Reader::new(&self.reader.bytes[self.reader.pos..], limits);
        let value = sub.item(1)?;
        self.reader.pos += sub.pos;
        Ok(value)
    }

    /// Fails if any input is left.
    pub fn finish(self) -> Result<(), Error> {
        if self.reader.remaining() != 0 {
            return Err(Error::TrailingBytes);
        }
        Ok(())
    }
}

/// Encodes `value` in the profile. Fails only if `value` breaks it: map keys
/// out of order or repeated, or nesting deeper than 16 levels.
pub fn encode(value: &Value) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    write_item(&mut out, value, 1)?;
    Ok(out)
}

fn write_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.push(m | 24);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn write_item(out: &mut Vec<u8>, value: &Value, depth: usize) -> Result<(), Error> {
    match value {
        Value::Uint(n) => write_head(out, 0, *n),
        Value::Bytes(b) => {
            write_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(t) => {
            write_head(out, 3, t.len() as u64);
            out.extend_from_slice(t.as_bytes());
        }
        Value::Array(items) => {
            if depth > MAX_DEPTH {
                return Err(Error::TooDeep);
            }
            write_head(out, 4, items.len() as u64);
            for item in items {
                write_item(out, item, depth + 1)?;
            }
        }
        Value::Map(entries) => {
            if depth > MAX_DEPTH {
                return Err(Error::TooDeep);
            }
            write_head(out, 5, entries.len() as u64);
            let mut previous: Option<u64> = None;
            for (key, item) in entries {
                match previous {
                    Some(p) if *key == p => return Err(Error::DuplicateKey),
                    Some(p) if *key < p => return Err(Error::UnsortedKeys),
                    _ => {}
                }
                previous = Some(*key);
                write_head(out, 0, *key);
                write_item(out, item, depth + 1)?;
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
    Ok(())
}

/// Why a map doesn't match its schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldError {
    /// A key the schema doesn't define.
    Unknown(u64),
    /// A required key is absent.
    Missing(u64),
}

/// Reads a map's entries against a schema, in ascending key order.
///
/// Ask for each key the schema defines, in ascending order, with
/// [`Fields::required`] or [`Fields::optional`], then call
/// [`Fields::finish`]. Any key the caller didn't ask for is reported as
/// [`FieldError::Unknown`].
pub struct Fields<'a> {
    entries: &'a [(u64, Value)],
    next: usize,
}

impl<'a> Fields<'a> {
    /// Starts reading `entries`, which a successful [`decode`] has already
    /// checked are in strictly ascending key order.
    pub fn new(entries: &'a [(u64, Value)]) -> Self {
        Self { entries, next: 0 }
    }

    /// The value of `key`, or `None` if it is absent. Fails if a smaller key
    /// that wasn't asked for comes first.
    pub fn optional(&mut self, key: u64) -> Result<Option<&'a Value>, FieldError> {
        match self.entries.get(self.next) {
            Some((k, _)) if *k < key => Err(FieldError::Unknown(*k)),
            Some((k, v)) if *k == key => {
                self.next += 1;
                Ok(Some(v))
            }
            _ => Ok(None),
        }
    }

    /// The value of `key`, which must be present.
    pub fn required(&mut self, key: u64) -> Result<&'a Value, FieldError> {
        self.optional(key)?.ok_or(FieldError::Missing(key))
    }

    /// Fails if any entry was not asked for.
    pub fn finish(self) -> Result<(), FieldError> {
        match self.entries.get(self.next) {
            Some((k, _)) => Err(FieldError::Unknown(*k)),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_reports_unknown_and_missing_keys() {
        let map = vec![(1, Value::Uint(1)), (3, Value::Uint(3)), (9, Value::Null)];
        let mut f = Fields::new(&map);
        assert_eq!(f.required(1).unwrap(), &Value::Uint(1));
        assert_eq!(f.optional(2).unwrap(), None);
        assert_eq!(f.required(3).unwrap(), &Value::Uint(3));
        assert_eq!(f.finish(), Err(FieldError::Unknown(9)));

        let mut f = Fields::new(&map);
        assert_eq!(f.required(2), Err(FieldError::Unknown(1)));

        let mut f = Fields::new(&map[..1]);
        f.required(1).unwrap();
        assert_eq!(f.required(2), Err(FieldError::Missing(2)));
    }

    #[test]
    fn encoder_refuses_non_canonical_maps() {
        let unsorted = Value::Map(vec![(2, Value::Null), (1, Value::Null)]);
        assert_eq!(encode(&unsorted), Err(Error::UnsortedKeys));
        let duplicate = Value::Map(vec![(1, Value::Null), (1, Value::Null)]);
        assert_eq!(encode(&duplicate), Err(Error::DuplicateKey));
    }

    #[test]
    fn limits_count_every_item_and_fail_before_allocating() {
        // [1, {2: 3}] is 5 items: the array, 1, the map, key 2 and 3.
        let bytes = [0x82, 0x01, 0xa1, 0x02, 0x03];
        let at = |max_items| {
            decode_with_limits(
                &bytes,
                Limits {
                    max_items,
                    max_depth: MAX_DEPTH,
                },
            )
        };
        assert!(at(5).is_ok());
        assert_eq!(at(4), Err(Error::TooManyItems));
        assert_eq!(at(1), Err(Error::TooManyItems));
        // A container claiming more elements than the budget fails at its
        // head, before reading or reserving anything for them.
        let mut claim = vec![0x9a, 0x00, 0x01, 0x00, 0x00];
        claim.resize(5 + 65_536, 0);
        let limits = Limits {
            max_items: 1000,
            max_depth: MAX_DEPTH,
        };
        assert_eq!(decode_with_limits(&claim, limits), Err(Error::TooManyItems));
    }

    #[test]
    fn limits_can_lower_the_depth() {
        let bytes = [0x81, 0x81, 0x00];
        let limits = |max_depth| Limits {
            max_items: usize::MAX,
            max_depth,
        };
        assert!(decode_with_limits(&bytes, limits(2)).is_ok());
        assert_eq!(decode_with_limits(&bytes, limits(1)), Err(Error::TooDeep));
        // Above 16 is treated as 16.
        let mut deep = vec![0x81; 17];
        deep.push(0x00);
        assert_eq!(decode_with_limits(&deep, limits(100)), Err(Error::TooDeep));
    }

    #[test]
    fn pull_decoder_reads_a_structure_without_copying() {
        // [h'0102', "hi", {1: true, 2: null}, 7]
        let bytes = [
            0x84, 0x42, 0x01, 0x02, 0x62, b'h', b'i', 0xa2, 0x01, 0xf5, 0x02, 0xf6, 0x07,
        ];
        let mut d = Decoder::new(&bytes);
        assert_eq!(d.peek_major(), Ok(Major::Array));
        assert_eq!(d.array_len(), Ok(4));
        let b = d.bytes().unwrap();
        assert_eq!(b, &[1, 2]);
        assert!(core::ptr::eq(b.as_ptr(), bytes[2..].as_ptr()));
        assert_eq!(d.text(), Ok("hi"));
        assert_eq!(d.map_len(), Ok(2));
        assert_eq!(d.map_key(None), Ok(1));
        assert_eq!(d.bool(), Ok(true));
        assert_eq!(d.map_key(Some(1)), Ok(2));
        assert_eq!(d.null(), Ok(()));
        assert_eq!(d.value(Limits::default()), Ok(Value::Uint(7)));
        assert_eq!(d.position(), bytes.len());
        assert_eq!(d.finish(), Ok(()));
    }

    #[test]
    fn pull_decoder_errors() {
        assert_eq!(Decoder::new(&[0x01]).bytes(), Err(Error::UnexpectedType));
        assert_eq!(Decoder::new(&[0xf5]).uint(), Err(Error::UnexpectedType));
        assert_eq!(Decoder::new(&[0xf9, 0, 0]).uint(), Err(Error::Float));
        assert_eq!(Decoder::new(&[0xfc]).uint(), Err(Error::Reserved));
        assert_eq!(Decoder::new(&[0x20]).uint(), Err(Error::NegativeInteger));
        assert_eq!(Decoder::new(&[0xc0, 0x00]).uint(), Err(Error::Tag));
        assert_eq!(Decoder::new(&[0x18, 0x01]).uint(), Err(Error::NonShortest));
        assert_eq!(Decoder::new(&[0x5f]).bytes(), Err(Error::Indefinite));
        assert_eq!(
            Decoder::new(&[0x62, 0xc3, 0x28]).text(),
            Err(Error::InvalidUtf8)
        );
        assert_eq!(Decoder::new(&[0x01]).null(), Err(Error::UnexpectedType));
        assert_eq!(Decoder::new(&[0xf6]).bool(), Err(Error::UnexpectedType));
        assert_eq!(Decoder::new(&[]).peek_major(), Err(Error::Truncated));
        // Claimed lengths are checked against the input.
        assert_eq!(
            Decoder::new(&[0x9a, 0, 1, 0, 0]).array_len(),
            Err(Error::Truncated)
        );
        assert_eq!(
            Decoder::new(&[0xa2, 0, 0, 1]).map_len(),
            Err(Error::Truncated)
        );
        assert_eq!(
            Decoder::new(&[0x61, b'a', 0x00]).finish(),
            Err(Error::TrailingBytes)
        );
        let mut d = Decoder::new(&[0x61, 0x00]);
        assert_eq!(d.map_key(None), Err(Error::NonIntegerKey));
        let mut d = Decoder::new(&[0x01, 0x01, 0x00]);
        assert_eq!(d.map_key(Some(1)), Err(Error::DuplicateKey));
        assert_eq!(d.map_key(Some(2)), Err(Error::UnsortedKeys));
    }

    #[test]
    fn depth_and_maps_from_btree() {
        assert_eq!(Value::Uint(1).depth(), 0);
        assert_eq!(Value::Array(vec![]).depth(), 1);
        let mut m = BTreeMap::new();
        m.insert(9, Value::Array(vec![Value::Null]));
        m.insert(1, Value::Bool(true));
        let v = Value::from(m);
        assert_eq!(v.depth(), 2);
        assert_eq!(encode(&v).unwrap(), [0xa2, 0x01, 0xf5, 0x09, 0x81, 0xf6]);
    }

    #[test]
    fn encoder_refuses_deep_nesting() {
        let mut v = Value::Uint(0);
        for _ in 0..MAX_DEPTH {
            v = Value::Array(vec![v]);
        }
        assert!(encode(&v).is_ok());
        assert_eq!(encode(&Value::Array(vec![v])), Err(Error::TooDeep));
    }
}
