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

use core::fmt;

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

impl Value {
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
    /// Additional information 28, 29 or 30, which RFC 8949 reserves.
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

/// Decodes `bytes` as exactly one item in the profile.
pub fn decode(bytes: &[u8]) -> Result<Value, Error> {
    let mut reader = Reader { bytes, pos: 0 };
    let value = reader.item(1)?;
    if reader.pos != bytes.len() {
        return Err(Error::TrailingBytes);
    }
    Ok(value)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&[u8], Error> {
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

    /// Reads the argument of an initial byte with additional information
    /// `ai` in 0 to 27, requiring the shortest form.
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

    /// Reads one item at nesting level `depth` (1 for the top level).
    fn item(&mut self, depth: usize) -> Result<Value, Error> {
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
                if depth > MAX_DEPTH {
                    return Err(Error::TooDeep);
                }
                let len = self.length(ai, 1)?;
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(self.item(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                if depth > MAX_DEPTH {
                    return Err(Error::TooDeep);
                }
                let len = self.length(ai, 2)?;
                let mut entries: Vec<(u64, Value)> = Vec::with_capacity(len);
                for _ in 0..len {
                    let key_initial = self.byte()?;
                    if key_initial >> 5 != 0 {
                        return Err(Error::NonIntegerKey);
                    }
                    let key = self.argument(key_initial & 0x1f)?;
                    if let Some(&(previous, _)) = entries.last() {
                        if key == previous {
                            return Err(Error::DuplicateKey);
                        }
                        if key < previous {
                            return Err(Error::UnsortedKeys);
                        }
                    }
                    let value = self.item(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(Value::Map(entries))
            }
            6 => Err(Error::Tag),
            _ => match ai {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                25..=27 => Err(Error::Float),
                31 => Err(Error::Indefinite),
                _ => Err(Error::SimpleValue),
            },
        }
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
    fn encoder_refuses_deep_nesting() {
        let mut v = Value::Uint(0);
        for _ in 0..MAX_DEPTH {
            v = Value::Array(vec![v]);
        }
        assert!(encode(&v).is_ok());
        assert_eq!(encode(&Value::Array(vec![v])), Err(Error::TooDeep));
    }
}
