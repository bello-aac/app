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
//! accepted `b`. [`Writer`] builds a message from parts, including parts
//! already encoded, and [`encoded_len`] gives a value's encoded length without
//! encoding it. Schema checks (which keys a map may hold, fixed sizes, enum
//! values) belong to the structure being decoded; [`Fields`] and
//! [`MapReader`] help with the map part (they differ in where an unknown key
//! is reported, which sets a structure's check order), and the owned
//! accessors ([`Value::into_uint`] and the others) with the rest.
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

    /// Reads the next item as a [`Value`] tree, within `limits`.
    ///
    /// The limits apply to this item alone, as if it were a separate
    /// encoding: its items are counted from 0 and its depth from 1, not from
    /// the containers already opened around it. A caller reading inside open
    /// containers must lower the depth by their number, for example
    /// `Limits { max_depth: MAX_DEPTH - 2, .. }` for an item inside a map
    /// inside an array, or the input as a whole could nest deeper than the
    /// profile's 16 levels.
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
    let mut w = Writer::new();
    w.value(value)?;
    Ok(w.into_bytes())
}

/// The length of `value`'s encoding, without encoding it. For a value that
/// [`encode`] accepts, this is the length of its output; for a decoded value
/// it is the length of the bytes it was decoded from, as every accepted
/// encoding is canonical.
pub fn encoded_len(value: &Value) -> usize {
    match value {
        Value::Uint(n) => head_len(*n),
        Value::Bytes(b) => head_len(b.len() as u64) + b.len(),
        Value::Text(t) => head_len(t.len() as u64) + t.len(),
        Value::Array(items) => {
            head_len(items.len() as u64) + items.iter().map(encoded_len).sum::<usize>()
        }
        Value::Map(entries) => {
            head_len(entries.len() as u64)
                + entries
                    .iter()
                    .map(|(k, v)| head_len(*k) + encoded_len(v))
                    .sum::<usize>()
        }
        Value::Bool(_) | Value::Null => 1,
    }
}

/// The length of a head with argument `n`, in shortest form.
fn head_len(n: u64) -> usize {
    match n {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// A streaming encoder, for building a message from parts without a
/// [`Value`] tree, including parts that are already encoded (such as stored
/// envelopes or log entries) with [`Writer::raw`].
///
/// Every head is written in shortest form with a definite length, so the
/// output is in the profile as long as the caller writes a valid structure:
/// exactly the number of items each [`Writer::array`] and [`Writer::map`]
/// announces, map keys in strictly ascending order, at most 16 levels of
/// nesting, and only profile encodings through [`Writer::raw`]. Those
/// structural rules are the caller's; [`Writer::value`] and [`encode`]
/// check them for a whole [`Value`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Writer {
    out: Vec<u8>,
}

impl Writer {
    /// An empty writer.
    pub fn new() -> Self {
        Self::default()
    }

    /// The bytes written.
    pub fn into_bytes(self) -> Vec<u8> {
        self.out
    }

    /// How many bytes have been written.
    pub fn len(&self) -> usize {
        self.out.len()
    }

    /// Whether nothing has been written.
    pub fn is_empty(&self) -> bool {
        self.out.is_empty()
    }

    fn head(&mut self, major: u8, n: u64) {
        let m = major << 5;
        if n < 24 {
            self.out.push(m | n as u8);
        } else if n <= 0xff {
            self.out.push(m | 24);
            self.out.push(n as u8);
        } else if n <= 0xffff {
            self.out.push(m | 25);
            self.out.extend_from_slice(&(n as u16).to_be_bytes());
        } else if n <= 0xffff_ffff {
            self.out.push(m | 26);
            self.out.extend_from_slice(&(n as u32).to_be_bytes());
        } else {
            self.out.push(m | 27);
            self.out.extend_from_slice(&n.to_be_bytes());
        }
    }

    /// An unsigned integer.
    pub fn uint(&mut self, n: u64) -> &mut Self {
        self.head(0, n);
        self
    }

    /// A byte string.
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.head(2, b.len() as u64);
        self.out.extend_from_slice(b);
        self
    }

    /// A text string.
    pub fn text(&mut self, t: &str) -> &mut Self {
        self.head(3, t.len() as u64);
        self.out.extend_from_slice(t.as_bytes());
        self
    }

    /// The head of an array of `len` items. The caller writes the items.
    pub fn array(&mut self, len: usize) -> &mut Self {
        self.head(4, len as u64);
        self
    }

    /// The head of a map of `len` entries. The caller writes each key, in
    /// strictly ascending order, followed by its value.
    pub fn map(&mut self, len: usize) -> &mut Self {
        self.head(5, len as u64);
        self
    }

    /// `false` or `true`.
    pub fn bool(&mut self, b: bool) -> &mut Self {
        self.out.push(if b { 0xf5 } else { 0xf4 });
        self
    }

    /// `null`.
    pub fn null(&mut self) -> &mut Self {
        self.out.push(0xf6);
        self
    }

    /// Bytes that are already one or more complete items in the profile,
    /// copied as they are.
    pub fn raw(&mut self, encoded: &[u8]) -> &mut Self {
        self.out.extend_from_slice(encoded);
        self
    }

    /// A whole value, checked as [`encode`] checks it. On failure nothing is
    /// written.
    ///
    /// The depth check counts from 1 at this value, not from the containers
    /// already opened around it with [`Writer::array`] or [`Writer::map`]: a
    /// caller writing it inside open containers must keep the value's depth
    /// ([`Value::depth`]) plus their number within 16 levels.
    pub fn value(&mut self, value: &Value) -> Result<&mut Self, Error> {
        let start = self.out.len();
        if let Err(e) = self.item(value, 1) {
            self.out.truncate(start);
            return Err(e);
        }
        Ok(self)
    }

    fn item(&mut self, value: &Value, depth: usize) -> Result<(), Error> {
        match value {
            Value::Uint(n) => {
                self.uint(*n);
            }
            Value::Bytes(b) => {
                self.bytes(b);
            }
            Value::Text(t) => {
                self.text(t);
            }
            Value::Array(items) => {
                if depth > MAX_DEPTH {
                    return Err(Error::TooDeep);
                }
                self.array(items.len());
                for item in items {
                    self.item(item, depth + 1)?;
                }
            }
            Value::Map(entries) => {
                if depth > MAX_DEPTH {
                    return Err(Error::TooDeep);
                }
                self.map(entries.len());
                let mut previous: Option<u64> = None;
                for (key, item) in entries {
                    match previous {
                        Some(p) if *key == p => return Err(Error::DuplicateKey),
                        Some(p) if *key < p => return Err(Error::UnsortedKeys),
                        _ => {}
                    }
                    previous = Some(*key);
                    self.uint(*key);
                    self.item(item, depth + 1)?;
                }
            }
            Value::Bool(b) => {
                self.bool(*b);
            }
            Value::Null => {
                self.null();
            }
        }
        Ok(())
    }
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
/// [`FieldError::Unknown`]: by the first request for a larger key, so
/// interleaved with the caller's own checks on the fields before it, or by
/// `finish` if it is above every key asked for.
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

/// Why a decoded value doesn't have the shape a schema asks for, as the
/// owned accessors ([`Value::into_uint`] and the others) and [`MapReader`]
/// report it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShapeError {
    /// The value is of another type than the one asked for.
    UnexpectedType,
    /// A byte string or array has another length than the one asked for.
    WrongLength,
    /// A required map key is absent.
    MissingKey(u64),
    /// A map key the schema doesn't define.
    UnknownKey(u64),
}

impl ShapeError {
    /// A stable code, for logs and tests.
    pub fn code(&self) -> &'static str {
        match self {
            ShapeError::UnexpectedType => "unexpected-type",
            ShapeError::WrongLength => "wrong-length",
            ShapeError::MissingKey(_) => "missing-key",
            ShapeError::UnknownKey(_) => "unknown-key",
        }
    }
}

impl fmt::Display for ShapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShapeError::MissingKey(k) | ShapeError::UnknownKey(k) => {
                write!(f, "value does not match its schema: {} {k}", self.code())
            }
            _ => write!(f, "value does not match its schema: {}", self.code()),
        }
    }
}

impl std::error::Error for ShapeError {}

/// Owned accessors, which move the contents out instead of copying them
/// (a log entry body or a media part can be a megabyte).
impl Value {
    /// The integer.
    pub fn into_uint(self) -> Result<u64, ShapeError> {
        self.as_uint().ok_or(ShapeError::UnexpectedType)
    }

    /// The byte string.
    pub fn into_bytes(self) -> Result<Vec<u8>, ShapeError> {
        match self {
            Value::Bytes(b) => Ok(b),
            _ => Err(ShapeError::UnexpectedType),
        }
    }

    /// A byte string of exactly `N` bytes.
    pub fn into_fixed<const N: usize>(self) -> Result<[u8; N], ShapeError> {
        self.into_bytes()?
            .try_into()
            .map_err(|_| ShapeError::WrongLength)
    }

    /// The text string.
    pub fn into_text(self) -> Result<String, ShapeError> {
        match self {
            Value::Text(t) => Ok(t),
            _ => Err(ShapeError::UnexpectedType),
        }
    }

    /// The boolean.
    pub fn into_bool(self) -> Result<bool, ShapeError> {
        self.as_bool().ok_or(ShapeError::UnexpectedType)
    }

    /// The array's elements.
    pub fn into_array(self) -> Result<Vec<Value>, ShapeError> {
        match self {
            Value::Array(items) => Ok(items),
            _ => Err(ShapeError::UnexpectedType),
        }
    }

    /// The elements of an array of exactly `len` elements.
    pub fn into_array_n(self, len: usize) -> Result<Vec<Value>, ShapeError> {
        let items = self.into_array()?;
        if items.len() != len {
            return Err(ShapeError::WrongLength);
        }
        Ok(items)
    }

    /// A [`MapReader`] over the map's entries.
    pub fn into_map(self) -> Result<MapReader, ShapeError> {
        match self {
            Value::Map(entries) => Ok(MapReader::new(entries)),
            _ => Err(ShapeError::UnexpectedType),
        }
    }
}

/// Takes a map's values by key, in any order, moving them out.
///
/// Where an unknown key is reported is the caller's choice, which sets the
/// structure's check order:
///
/// - [`MapReader::only`], called before reading any field, reports an
///   unknown key before any field check (the order the sync server uses
///   for log headers, and the data model's published states require);
/// - otherwise [`MapReader::finish`] reports it after every check the
///   structure makes on the fields it knows (a size limit, say), whatever
///   other keys are present.
///
/// [`Fields`], by contrast, reports an unknown key when a larger key is asked
/// for. The data model crate keeps its own schema reader for now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapReader {
    /// In ascending key order; `None` once taken.
    entries: Vec<(u64, Option<Value>)>,
}

impl MapReader {
    /// A reader over `entries`. Decoded maps are already in ascending key
    /// order; others are sorted (stably) so lookups can bisect.
    fn new(mut entries: Vec<(u64, Value)>) -> Self {
        entries.sort_by_key(|&(k, _)| k);
        Self {
            entries: entries.into_iter().map(|(k, v)| (k, Some(v))).collect(),
        }
    }

    /// Fails with the smallest key not yet taken that is not in `known`.
    /// Call it first to check for unknown keys before any field.
    pub fn only(&self, known: &[u64]) -> Result<(), ShapeError> {
        match self
            .entries
            .iter()
            .find(|(k, v)| v.is_some() && !known.contains(k))
        {
            Some((k, _)) => Err(ShapeError::UnknownKey(*k)),
            None => Ok(()),
        }
    }

    /// Removes and returns the value of `key`, or `None` if it is absent.
    pub fn optional(&mut self, key: u64) -> Option<Value> {
        let i = self.entries.binary_search_by_key(&key, |&(k, _)| k).ok()?;
        self.entries[i].1.take()
    }

    /// Removes and returns the value of `key`, which must be present.
    pub fn required(&mut self, key: u64) -> Result<Value, ShapeError> {
        self.optional(key).ok_or(ShapeError::MissingKey(key))
    }

    /// Fails with the smallest key not taken, if any.
    pub fn finish(self) -> Result<(), ShapeError> {
        self.only(&[])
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
    fn writer_writes_shortest_heads_and_raw_items() {
        let mut w = Writer::new();
        assert!(w.is_empty());
        w.array(5)
            .uint(23)
            .uint(24)
            .bytes(&[1, 2])
            .text("a")
            .map(2)
            .uint(1)
            .bool(false)
            .uint(256)
            .raw(&[0xf6]);
        assert_eq!(w.len(), 16);
        assert_eq!(
            w.into_bytes(),
            [
                0x85, 0x17, 0x18, 0x18, 0x42, 1, 2, 0x61, b'a', 0xa2, 0x01, 0xf4, 0x19, 0x01, 0x00,
                0xf6,
            ]
        );
        let mut w = Writer::new();
        w.uint(u64::MAX).uint(1 << 32).uint(65_535).uint(65_536);
        assert_eq!(
            w.into_bytes(),
            [
                &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..],
                &[0x1b, 0, 0, 0, 1, 0, 0, 0, 0],
                &[0x19, 0xff, 0xff],
                &[0x1a, 0, 1, 0, 0],
            ]
            .concat()
        );
    }

    #[test]
    fn writer_value_checks_and_writes_nothing_on_failure() {
        let mut w = Writer::new();
        w.array(1);
        let unsorted = Value::Array(vec![Value::Map(vec![(2, Value::Null), (1, Value::Null)])]);
        assert_eq!(w.value(&unsorted), Err(Error::UnsortedKeys));
        assert_eq!(w.len(), 1);
        w.value(&Value::Null).unwrap();
        assert_eq!(w.into_bytes(), [0x81, 0xf6]);
    }

    #[test]
    fn encoded_len_counts_heads_and_contents() {
        assert_eq!(encoded_len(&Value::Uint(23)), 1);
        assert_eq!(encoded_len(&Value::Uint(24)), 2);
        assert_eq!(encoded_len(&Value::Uint(1 << 32)), 9);
        assert_eq!(encoded_len(&Value::Bytes(vec![0; 300])), 303);
        assert_eq!(encoded_len(&Value::Text("hi".into())), 3);
        let v = Value::Array(vec![Value::Map(vec![
            (1, Value::Bool(true)),
            (500, Value::Null),
        ])]);
        assert_eq!(encoded_len(&v), encode(&v).unwrap().len());
    }

    #[test]
    fn owned_accessors_move_or_report_the_shape() {
        assert_eq!(Value::Uint(7).into_uint(), Ok(7));
        assert_eq!(Value::Null.into_uint(), Err(ShapeError::UnexpectedType));
        assert_eq!(Value::Bytes(vec![1, 2]).into_bytes(), Ok(vec![1, 2]));
        assert_eq!(Value::Uint(1).into_bytes(), Err(ShapeError::UnexpectedType));
        assert_eq!(Value::Bytes(vec![1, 2]).into_fixed::<2>(), Ok([1, 2]));
        assert_eq!(
            Value::Bytes(vec![1, 2]).into_fixed::<3>(),
            Err(ShapeError::WrongLength)
        );
        assert_eq!(
            Value::Text("a".into()).into_fixed::<1>(),
            Err(ShapeError::UnexpectedType)
        );
        assert_eq!(Value::Text("a".into()).into_text(), Ok("a".to_owned()));
        assert_eq!(
            Value::Bytes(vec![]).into_text(),
            Err(ShapeError::UnexpectedType)
        );
        assert_eq!(Value::Bool(true).into_bool(), Ok(true));
        assert_eq!(Value::Null.into_bool(), Err(ShapeError::UnexpectedType));
        let pair = Value::Array(vec![Value::Null, Value::Uint(1)]);
        assert_eq!(pair.clone().into_array().map(|a| a.len()), Ok(2));
        assert_eq!(pair.clone().into_array_n(2).map(|a| a.len()), Ok(2));
        assert_eq!(pair.into_array_n(3), Err(ShapeError::WrongLength));
        assert_eq!(Value::Null.into_array(), Err(ShapeError::UnexpectedType));
        assert_eq!(
            Value::Array(vec![]).into_map(),
            Err(ShapeError::UnexpectedType)
        );
        let byte_buffer = vec![9u8; 64];
        let ptr = byte_buffer.as_ptr();
        let moved = Value::Bytes(byte_buffer).into_bytes().unwrap();
        assert!(core::ptr::eq(moved.as_ptr(), ptr));
        assert_eq!(ShapeError::MissingKey(3).code(), "missing-key");
        assert_eq!(
            ShapeError::UnknownKey(9).to_string(),
            "value does not match its schema: unknown-key 9"
        );
    }

    #[test]
    fn map_reader_takes_keys_in_any_order_and_reports_unknown_keys_last() {
        let map = Value::Map(vec![
            (1, Value::Uint(1)),
            (3, Value::Uint(3)),
            (9, Value::Null),
        ]);
        let mut m = map.clone().into_map().unwrap();
        assert_eq!(m.required(3), Ok(Value::Uint(3)));
        assert_eq!(m.optional(2), None);
        assert_eq!(m.required(2), Err(ShapeError::MissingKey(2)));
        assert_eq!(m.required(1), Ok(Value::Uint(1)));
        // A key is taken once.
        assert_eq!(m.optional(1), None);
        assert_eq!(m.clone().finish(), Err(ShapeError::UnknownKey(9)));
        assert_eq!(m.optional(9), Some(Value::Null));
        assert_eq!(m.finish(), Ok(()));
        // Unlike Fields, a smaller unknown key doesn't stop a larger known
        // one from being read; it is reported at the end.
        let mut m = Value::Map(vec![(0, Value::Null), (5, Value::Uint(5))])
            .into_map()
            .unwrap();
        assert_eq!(m.required(5), Ok(Value::Uint(5)));
        assert_eq!(m.finish(), Err(ShapeError::UnknownKey(0)));
    }

    #[test]
    fn map_reader_only_checks_unknown_keys_up_front() {
        let map = Value::Map(vec![(1, Value::Null), (4, Value::Null), (7, Value::Null)]);
        let mut m = map.into_map().unwrap();
        assert_eq!(m.only(&[1, 4, 7]), Ok(()));
        assert_eq!(m.only(&[7, 1, 4, 9]), Ok(()));
        assert_eq!(m.only(&[1, 7]), Err(ShapeError::UnknownKey(4)));
        assert_eq!(m.only(&[]), Err(ShapeError::UnknownKey(1)));
        // Keys already taken don't count.
        m.required(1).unwrap();
        assert_eq!(m.only(&[4, 7]), Ok(()));
        assert_eq!(m.only(&[7]), Err(ShapeError::UnknownKey(4)));
    }

    #[test]
    fn map_reader_sorts_a_map_that_was_not_decoded() {
        let map = Value::Map(vec![
            (9, Value::Uint(9)),
            (2, Value::Uint(2)),
            (5, Value::Uint(5)),
        ]);
        let mut m = map.into_map().unwrap();
        assert_eq!(m.required(2), Ok(Value::Uint(2)));
        assert_eq!(m.required(9), Ok(Value::Uint(9)));
        assert_eq!(m.finish(), Err(ShapeError::UnknownKey(5)));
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
