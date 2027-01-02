// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The deterministic CBOR profile of wire format section 1.2, decoded
//! strictly (section 1.3) and encoded canonically.
//!
//! The decoder checks every rule directly as it reads, so it never has to
//! re-encode to compare: shortest-form heads, definite lengths only, no
//! negative integers, tags, floats or simple values other than `false`,
//! `true` and `null`, unsigned integer map keys in strictly ascending order
//! (which also rules out duplicates), valid UTF-8, at most 16 levels of
//! nesting and no trailing bytes. Because every accepted encoding is the
//! unique canonical one, re-encoding a decoded [`Value`] gives back exactly
//! the bytes that were decoded.

use core::fmt;

/// Maximum nesting of arrays and maps, counting the outermost (section 1.2).
pub const MAX_DEPTH: usize = 16;

/// Resource limits for one decode. Besides the profile's nesting limit, a
/// cap on the number of items stops a small input from expanding into a
/// large tree (a 4 MiB frame of empty arrays would otherwise become
/// millions of values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Most data items, map keys included, in one decode.
    pub max_items: usize,
    /// Most levels of arrays and maps, at most [`MAX_DEPTH`].
    pub max_depth: usize,
}

impl Limits {
    /// For anything a client sends: frames, log headers, wraps and
    /// envelope headers. The largest legitimate one, a header with 64
    /// access ops, has under 1000 items.
    pub const CLIENT: Limits = Limits {
        max_items: 4096,
        max_depth: MAX_DEPTH,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::CLIENT
    }
}

/// Largest capacity reserved up front for an array or map; longer ones
/// grow as their items are actually read.
const MAX_PREALLOC: usize = 1024;

/// A decoded CBOR item in the wire profile.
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
    /// Major type 5 with unsigned integer keys in ascending order.
    Map(Vec<(u64, Value)>),
    /// `false` or `true`.
    Bool(bool),
    /// `null`.
    Null,
}

/// Why an input was refused. The reason is for tests and logs; the
/// protocol reports every decode failure the same way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeError(pub &'static str);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CBOR decode error: {}", self.0)
    }
}

impl std::error::Error for DecodeError {}

/// Decodes exactly one top-level item occupying all of `bytes`, under
/// [`Limits::CLIENT`].
pub fn decode(bytes: &[u8]) -> Result<Value, DecodeError> {
    decode_with(bytes, Limits::CLIENT)
}

/// Decodes exactly one top-level item occupying all of `bytes`, under
/// `limits`.
pub fn decode_with(bytes: &[u8], limits: Limits) -> Result<Value, DecodeError> {
    let mut d = Decoder {
        buf: bytes,
        pos: 0,
        items: 0,
        limits,
    };
    let value = d.item(1)?;
    if d.pos != bytes.len() {
        return Err(DecodeError("trailing bytes"));
    }
    Ok(value)
}

struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
    items: usize,
    limits: Limits,
}

impl Decoder<'_> {
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&[u8], DecodeError> {
        if n > self.remaining() {
            return Err(DecodeError("truncated"));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// Reads an initial byte and its argument, enforcing shortest form and
    /// definite lengths. Returns (major type, additional info, argument).
    fn head(&mut self) -> Result<(u8, u8, u64), DecodeError> {
        let initial = self.take(1)?[0];
        let major = initial >> 5;
        let info = initial & 0x1f;
        let arg = match info {
            0..=23 => u64::from(info),
            24 => {
                let v = u64::from(self.take(1)?[0]);
                if v < 24 {
                    return Err(DecodeError("non-shortest integer"));
                }
                v
            }
            25 => {
                let b = self.take(2)?;
                let v = u64::from(u16::from_be_bytes([b[0], b[1]]));
                if v <= 0xff {
                    return Err(DecodeError("non-shortest integer"));
                }
                v
            }
            26 => {
                let b = self.take(4)?;
                let v = u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                if v <= 0xffff {
                    return Err(DecodeError("non-shortest integer"));
                }
                v
            }
            27 => {
                let b = self.take(8)?;
                let mut a = [0u8; 8];
                a.copy_from_slice(b);
                let v = u64::from_be_bytes(a);
                if v <= 0xffff_ffff {
                    return Err(DecodeError("non-shortest integer"));
                }
                v
            }
            31 => return Err(DecodeError("indefinite length")),
            _ => return Err(DecodeError("reserved additional information")),
        };
        Ok((major, info, arg))
    }

    fn length(&self, arg: u64, min_item_size: usize) -> Result<usize, DecodeError> {
        // Every element takes at least `min_item_size` bytes, so a length
        // beyond what remains is refused before anything is allocated.
        let n = usize::try_from(arg).map_err(|_| DecodeError("length too large"))?;
        if n.saturating_mul(min_item_size) > self.remaining() {
            return Err(DecodeError("truncated"));
        }
        Ok(n)
    }

    fn count(&mut self) -> Result<(), DecodeError> {
        self.items += 1;
        if self.items > self.limits.max_items {
            return Err(DecodeError("too many items"));
        }
        Ok(())
    }

    fn item(&mut self, depth: usize) -> Result<Value, DecodeError> {
        self.count()?;
        let (major, info, arg) = self.head()?;
        match major {
            0 => Ok(Value::Uint(arg)),
            1 => Err(DecodeError("negative integer")),
            2 => {
                let n = self.length(arg, 1)?;
                Ok(Value::Bytes(self.take(n)?.to_vec()))
            }
            3 => {
                let n = self.length(arg, 1)?;
                let s = core::str::from_utf8(self.take(n)?)
                    .map_err(|_| DecodeError("invalid UTF-8"))?;
                Ok(Value::Text(s.to_owned()))
            }
            4 => {
                if depth > self.limits.max_depth.min(MAX_DEPTH) {
                    return Err(DecodeError("nesting too deep"));
                }
                let n = self.length(arg, 1)?;
                let mut items = Vec::with_capacity(n.min(MAX_PREALLOC));
                for _ in 0..n {
                    items.push(self.item(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                if depth > self.limits.max_depth.min(MAX_DEPTH) {
                    return Err(DecodeError("nesting too deep"));
                }
                let n = self.length(arg, 2)?;
                let mut entries: Vec<(u64, Value)> = Vec::with_capacity(n.min(MAX_PREALLOC));
                for _ in 0..n {
                    self.count()?;
                    let (key_major, _, key) = self.head()?;
                    if key_major != 0 {
                        return Err(DecodeError("map key is not an unsigned integer"));
                    }
                    if let Some((prev, _)) = entries.last()
                        && key <= *prev
                    {
                        return Err(DecodeError("map keys unsorted or duplicated"));
                    }
                    let value = self.item(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(Value::Map(entries))
            }
            6 => Err(DecodeError("tag")),
            _ => match info {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                _ => Err(DecodeError("forbidden simple value or float")),
            },
        }
    }
}

/// Encodes a value canonically. Map entries are written in ascending key
/// order whatever order they are held in.
pub fn encode(value: &Value) -> Vec<u8> {
    let mut w = Writer::new();
    w.value(value);
    w.into_bytes()
}

/// A canonical CBOR writer, for building responses that embed stored
/// encodings without decoding them again.
#[derive(Default)]
pub struct Writer(Vec<u8>);

impl Writer {
    /// An empty writer.
    pub fn new() -> Self {
        Self(Vec::new())
    }

    /// The bytes written so far.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Number of bytes written so far.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether nothing has been written.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn head(&mut self, major: u8, arg: u64) {
        let m = major << 5;
        if arg < 24 {
            self.0.push(m | arg as u8);
        } else if arg <= 0xff {
            self.0.push(m | 24);
            self.0.push(arg as u8);
        } else if arg <= 0xffff {
            self.0.push(m | 25);
            self.0.extend_from_slice(&(arg as u16).to_be_bytes());
        } else if arg <= 0xffff_ffff {
            self.0.push(m | 26);
            self.0.extend_from_slice(&(arg as u32).to_be_bytes());
        } else {
            self.0.push(m | 27);
            self.0.extend_from_slice(&arg.to_be_bytes());
        }
    }

    /// An unsigned integer.
    pub fn uint(&mut self, v: u64) -> &mut Self {
        self.head(0, v);
        self
    }

    /// A byte string.
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.head(2, b.len() as u64);
        self.0.extend_from_slice(b);
        self
    }

    /// A text string.
    pub fn text(&mut self, s: &str) -> &mut Self {
        self.head(3, s.len() as u64);
        self.0.extend_from_slice(s.as_bytes());
        self
    }

    /// The head of an array of `n` items; the caller writes the items.
    pub fn array(&mut self, n: usize) -> &mut Self {
        self.head(4, n as u64);
        self
    }

    /// The head of a map of `n` entries; the caller writes keys in
    /// ascending order, each followed by its value.
    pub fn map(&mut self, n: usize) -> &mut Self {
        self.head(5, n as u64);
        self
    }

    /// A boolean.
    pub fn bool(&mut self, b: bool) -> &mut Self {
        self.0.push(if b { 0xf5 } else { 0xf4 });
        self
    }

    /// `null`.
    pub fn null(&mut self) -> &mut Self {
        self.0.push(0xf6);
        self
    }

    /// An item that is already canonically encoded.
    pub fn raw(&mut self, encoded: &[u8]) -> &mut Self {
        self.0.extend_from_slice(encoded);
        self
    }

    /// Any value.
    pub fn value(&mut self, v: &Value) -> &mut Self {
        match v {
            Value::Uint(n) => {
                self.uint(*n);
            }
            Value::Bytes(b) => {
                self.bytes(b);
            }
            Value::Text(s) => {
                self.text(s);
            }
            Value::Array(items) => {
                self.array(items.len());
                for item in items {
                    self.value(item);
                }
            }
            Value::Map(entries) => {
                let mut sorted: Vec<&(u64, Value)> = entries.iter().collect();
                sorted.sort_by_key(|(k, _)| *k);
                self.map(sorted.len());
                for (k, item) in sorted {
                    self.uint(*k);
                    self.value(item);
                }
            }
            Value::Bool(b) => {
                self.bool(*b);
            }
            Value::Null => {
                self.null();
            }
        }
        self
    }
}

/// Length of the canonical encoding of `v`, without encoding it.
pub fn encoded_len(v: &Value) -> usize {
    match v {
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

/// Encoded length of a CBOR head with argument `arg`.
pub fn head_len(arg: u64) -> usize {
    match arg {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

impl Value {
    /// The unsigned integer, or an error.
    pub fn into_uint(self) -> Result<u64, DecodeError> {
        match self {
            Value::Uint(n) => Ok(n),
            _ => Err(DecodeError("expected unsigned integer")),
        }
    }

    /// The byte string, or an error.
    pub fn into_bytes(self) -> Result<Vec<u8>, DecodeError> {
        match self {
            Value::Bytes(b) => Ok(b),
            _ => Err(DecodeError("expected byte string")),
        }
    }

    /// A byte string of exactly `N` bytes.
    pub fn into_array_bytes<const N: usize>(self) -> Result<[u8; N], DecodeError> {
        let b = self.into_bytes()?;
        b.try_into()
            .map_err(|_| DecodeError("byte string of the wrong size"))
    }

    /// The text string, or an error.
    pub fn into_text(self) -> Result<String, DecodeError> {
        match self {
            Value::Text(s) => Ok(s),
            _ => Err(DecodeError("expected text string")),
        }
    }

    /// The boolean, or an error.
    pub fn into_bool(self) -> Result<bool, DecodeError> {
        match self {
            Value::Bool(b) => Ok(b),
            _ => Err(DecodeError("expected boolean")),
        }
    }

    /// The array's items, or an error.
    pub fn into_array(self) -> Result<Vec<Value>, DecodeError> {
        match self {
            Value::Array(items) => Ok(items),
            _ => Err(DecodeError("expected array")),
        }
    }

    /// A fixed-shape array of exactly `n` items.
    pub fn into_array_n(self, n: usize) -> Result<Vec<Value>, DecodeError> {
        let items = self.into_array()?;
        if items.len() != n {
            return Err(DecodeError("array with the wrong number of elements"));
        }
        Ok(items)
    }

    /// A reader over the map's entries, or an error.
    pub fn into_map(self) -> Result<MapReader, DecodeError> {
        match self {
            Value::Map(entries) => Ok(MapReader { entries }),
            _ => Err(DecodeError("expected map")),
        }
    }
}

/// Reads a decoded map field by field and refuses unknown keys when done.
#[derive(Debug)]
pub struct MapReader {
    entries: Vec<(u64, Value)>,
}

impl MapReader {
    /// Removes and returns an optional field.
    pub fn optional(&mut self, key: u64) -> Option<Value> {
        let i = self.entries.iter().position(|(k, _)| *k == key)?;
        Some(self.entries.remove(i).1)
    }

    /// Removes and returns a required field.
    pub fn required(&mut self, key: u64) -> Result<Value, DecodeError> {
        self.optional(key)
            .ok_or(DecodeError("missing required field"))
    }

    /// Succeeds only if every field has been taken.
    pub fn finish(self) -> Result<(), DecodeError> {
        if self.entries.is_empty() {
            Ok(())
        } else {
            Err(DecodeError("unknown map key"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn accepts_canonical_items() {
        assert_eq!(decode(&h("00")).unwrap(), Value::Uint(0));
        assert_eq!(decode(&h("17")).unwrap(), Value::Uint(23));
        assert_eq!(decode(&h("1818")).unwrap(), Value::Uint(24));
        assert_eq!(decode(&h("190100")).unwrap(), Value::Uint(256));
        assert_eq!(decode(&h("1a00010000")).unwrap(), Value::Uint(65536));
        assert_eq!(
            decode(&h("1b0000000100000000")).unwrap(),
            Value::Uint(1 << 32)
        );
        assert_eq!(decode(&h("f4")).unwrap(), Value::Bool(false));
        assert_eq!(decode(&h("f5")).unwrap(), Value::Bool(true));
        assert_eq!(decode(&h("f6")).unwrap(), Value::Null);
        assert_eq!(decode(&h("a0")).unwrap(), Value::Map(vec![]));
        assert_eq!(decode(&h("6161")).unwrap(), Value::Text("a".into()));
        assert_eq!(
            decode(&h("a201000201")).unwrap(),
            Value::Map(vec![(1, Value::Uint(0)), (2, Value::Uint(1))])
        );
    }

    #[test]
    fn refuses_every_profile_violation() {
        let cases = [
            ("1817", "non-shortest integer"),
            ("1900ff", "non-shortest integer"),
            ("1a0000ffff", "non-shortest integer"),
            ("1b00000000ffffffff", "non-shortest integer"),
            ("20", "negative integer"),
            ("c000", "tag"),
            ("f93c00", "forbidden simple value or float"),
            ("f7", "forbidden simple value or float"),
            ("f820", "forbidden simple value or float"),
            ("5f41ff", "indefinite length"),
            ("9fff", "indefinite length"),
            ("bfff", "indefinite length"),
            ("1c", "reserved additional information"),
            ("a2020001 00", "map keys unsorted or duplicated"),
            ("a201000100", "map keys unsorted or duplicated"),
            ("a1616100", "map key is not an unsigned integer"),
            ("62c328", "invalid UTF-8"),
            ("0000", "trailing bytes"),
            ("43 0102", "truncated"),
            ("9b ffffffffffffffff", "length too large"),
        ];
        for (hex, reason) in cases {
            let bytes = h(&hex.replace(' ', ""));
            let got = decode(&bytes);
            // A length that doesn't fit in usize is reported as too large
            // on 32-bit targets and as truncated on 64-bit targets.
            if reason == "length too large" {
                assert!(got.is_err(), "{hex}");
            } else {
                assert_eq!(got, Err(DecodeError(reason)), "{hex}");
            }
        }
    }

    #[test]
    fn nesting_limit_counts_the_outermost() {
        let mut ok = vec![0x81u8; MAX_DEPTH - 1];
        ok.push(0x80);
        assert!(decode(&ok).is_ok());
        let mut deep = vec![0x81u8; MAX_DEPTH];
        deep.push(0x80);
        assert_eq!(decode(&deep), Err(DecodeError("nesting too deep")));
    }

    #[test]
    fn huge_claimed_lengths_do_not_allocate() {
        // An array claiming 2^32 elements in a 5-byte input.
        assert_eq!(decode(&h("9affffffff")), Err(DecodeError("truncated")));
        assert_eq!(decode(&h("baffffffff")), Err(DecodeError("truncated")));
    }

    #[test]
    fn item_limit_stops_expansion() {
        // An array of 5000 empty arrays: small input, many values.
        let mut bytes = vec![0x99, 0x13, 0x88];
        bytes.extend(std::iter::repeat_n(0x80u8, 5000));
        assert_eq!(decode(&bytes), Err(DecodeError("too many items")));
        let roomy = Limits {
            max_items: 10_000,
            max_depth: MAX_DEPTH,
        };
        assert!(decode_with(&bytes, roomy).is_ok());
        // Map keys count too.
        let mut map = vec![0xb9, 0x08, 0x00];
        for k in 0u16..2048 {
            map.push(0x19);
            map.extend((256 + k).to_be_bytes());
            map.push(0x00);
        }
        assert_eq!(decode(&map), Err(DecodeError("too many items")));
    }

    #[test]
    fn map_reader_refuses_unknown_and_missing_keys() {
        let mut m = decode(&h("a201000201")).unwrap().into_map().unwrap();
        assert_eq!(m.required(1).unwrap(), Value::Uint(0));
        assert!(m.required(3).is_err());
        assert!(m.finish().is_err());
    }

    proptest::proptest! {
        /// Whatever decodes re-encodes to the same bytes, so the decoder
        /// accepts only canonical encodings.
        #[test]
        fn decode_then_encode_is_identity(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..64)) {
            if let Ok(v) = decode(&bytes) {
                proptest::prop_assert_eq!(encode(&v), bytes);
            }
        }

        #[test]
        fn encoded_len_matches(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..64)) {
            if let Ok(v) = decode(&bytes) {
                proptest::prop_assert_eq!(encoded_len(&v), bytes.len());
            }
        }

        #[test]
        fn encode_then_decode_round_trips(n in proptest::num::u64::ANY, b in proptest::collection::vec(proptest::num::u8::ANY, 0..40), flag in proptest::bool::ANY) {
            let v = Value::Array(vec![
                Value::Uint(n),
                Value::Bytes(b),
                Value::Map(vec![(0, Value::Bool(flag)), (n, Value::Null)]),
            ]);
            let bytes = encode(&v);
            let back = decode(&bytes);
            if n == 0 {
                // Duplicate key 0 is refused.
                proptest::prop_assert!(back.is_err());
            } else {
                proptest::prop_assert_eq!(back.unwrap(), v);
            }
        }
    }
}
