// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The wire format's deterministic CBOR profile (section 1.2).
//!
//! [`Value`] holds exactly what the profile allows: unsigned integers, byte
//! strings, text strings, arrays, maps with unsigned integer keys, booleans
//! and `null`. [`encode`] always produces the single deterministic encoding.
//! [`decode`] accepts only that encoding: anything the profile forbids, or
//! any second way of writing the same value, is an error.
//!
//! This layer knows nothing about schemas. Whether `null`, an empty array or
//! an empty map may appear somewhere is decided by the typed decoders built
//! on it ([`crate::codec`]).

use std::collections::BTreeMap;

use crate::error::{DecodeError, EncodeError};

/// The most levels of arrays and maps an item may nest, counting the
/// outermost (wire format section 1.2).
pub const MAX_DEPTH: usize = 16;

/// A CBOR item within the profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// Major type 0.
    Uint(u64),
    /// Major type 2.
    Bytes(Vec<u8>),
    /// Major type 3.
    Text(String),
    /// Major type 4.
    Array(Vec<Value>),
    /// Major type 5. A `BTreeMap` keeps keys unique and in ascending order,
    /// which for shortest-form unsigned integers is the profile's order.
    Map(BTreeMap<u64, Value>),
    /// `false` (`0xf4`) or `true` (`0xf5`).
    Bool(bool),
    /// `null` (`0xf6`).
    Null,
}

impl Value {
    /// Levels of arrays and maps in this item, counting the outermost. A
    /// scalar has depth 0.
    pub fn depth(&self) -> usize {
        match self {
            Value::Array(items) => 1 + items.iter().map(Value::depth).max().unwrap_or(0),
            Value::Map(map) => 1 + map.values().map(Value::depth).max().unwrap_or(0),
            _ => 0,
        }
    }
}

const MAJOR_UINT: u8 = 0;
const MAJOR_NEGATIVE: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_TAG: u8 = 6;
const MAJOR_SIMPLE: u8 = 7;

const FALSE: u8 = 0xf4;
const TRUE: u8 = 0xf5;
const NULL: u8 = 0xf6;

/// Encodes `value` deterministically.
///
/// Fails only if the value nests more than [`MAX_DEPTH`] levels.
pub fn encode(value: &Value) -> Result<Vec<u8>, EncodeError> {
    if value.depth() > MAX_DEPTH {
        return Err(EncodeError::TooDeep);
    }
    let mut out = Vec::new();
    write_value(&mut out, value);
    Ok(out)
}

fn write_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if let Ok(n) = u8::try_from(n) {
        out.push(m | 24);
        out.push(n);
    } else if let Ok(n) = u16::try_from(n) {
        out.push(m | 25);
        out.extend_from_slice(&n.to_be_bytes());
    } else if let Ok(n) = u32::try_from(n) {
        out.push(m | 26);
        out.extend_from_slice(&n.to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn write_len(out: &mut Vec<u8>, major: u8, len: usize) {
    // usize is at most 64 bits on every supported target.
    write_head(out, major, len as u64);
}

fn write_value(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Uint(n) => write_head(out, MAJOR_UINT, *n),
        Value::Bytes(b) => {
            write_len(out, MAJOR_BYTES, b.len());
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            write_len(out, MAJOR_TEXT, s.len());
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(items) => {
            write_len(out, MAJOR_ARRAY, items.len());
            for item in items {
                write_value(out, item);
            }
        }
        Value::Map(map) => {
            write_len(out, MAJOR_MAP, map.len());
            for (k, v) in map {
                write_head(out, MAJOR_UINT, *k);
                write_value(out, v);
            }
        }
        Value::Bool(false) => out.push(FALSE),
        Value::Bool(true) => out.push(TRUE),
        Value::Null => out.push(NULL),
    }
}

/// Decodes exactly one item occupying all of `bytes`, under the profile.
pub fn decode(bytes: &[u8]) -> Result<Value, DecodeError> {
    let mut reader = Reader { bytes, pos: 0 };
    let value = reader.item(1)?;
    if reader.pos != bytes.len() {
        return Err(DecodeError::TrailingBytes);
    }
    Ok(value)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

/// The head of an item: major type and argument.
struct Head {
    major: u8,
    arg: u64,
}

impl Reader<'_> {
    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&[u8], DecodeError> {
        if n > self.remaining() {
            return Err(DecodeError::Truncated);
        }
        let slice = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn head(&mut self) -> Result<Head, DecodeError> {
        let initial = self.take(1)?[0];
        let major = initial >> 5;
        let info = initial & 0x1f;
        match major {
            MAJOR_NEGATIVE | MAJOR_TAG => return Err(DecodeError::ForbiddenType),
            MAJOR_SIMPLE => {
                return match initial {
                    FALSE | TRUE | NULL => Ok(Head {
                        major,
                        arg: u64::from(info),
                    }),
                    0xff => Err(DecodeError::IndefiniteLength),
                    _ => Err(DecodeError::ForbiddenType),
                };
            }
            _ => {}
        }
        let arg = match info {
            0..=23 => u64::from(info),
            24 => {
                let n = u64::from(self.take(1)?[0]);
                if n < 24 {
                    return Err(DecodeError::NonMinimal);
                }
                n
            }
            25 => {
                let n = u64::from(u16::from_be_bytes(self.array()?));
                if n <= u64::from(u8::MAX) {
                    return Err(DecodeError::NonMinimal);
                }
                n
            }
            26 => {
                let n = u64::from(u32::from_be_bytes(self.array()?));
                if n <= u64::from(u16::MAX) {
                    return Err(DecodeError::NonMinimal);
                }
                n
            }
            27 => {
                let n = u64::from_be_bytes(self.array()?);
                if n <= u64::from(u32::MAX) {
                    return Err(DecodeError::NonMinimal);
                }
                n
            }
            31 if major != MAJOR_UINT => return Err(DecodeError::IndefiniteLength),
            // 28 to 30 are reserved; 31 on an integer is malformed.
            _ => return Err(DecodeError::ForbiddenType),
        };
        Ok(Head { major, arg })
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// A length or count that must fit in what is left of the input, each
    /// element taking at least `min_each` bytes. Checked before anything is
    /// allocated, so a huge claimed length can't exhaust memory.
    fn count(&self, arg: u64, min_each: usize) -> Result<usize, DecodeError> {
        let n = usize::try_from(arg).map_err(|_| DecodeError::Truncated)?;
        if n.checked_mul(min_each)
            .is_none_or(|need| need > self.remaining())
        {
            return Err(DecodeError::Truncated);
        }
        Ok(n)
    }

    /// Reads one item. `level` is the nesting level an array or map read
    /// here would be at.
    fn item(&mut self, level: usize) -> Result<Value, DecodeError> {
        let head = self.head()?;
        match head.major {
            MAJOR_UINT => Ok(Value::Uint(head.arg)),
            MAJOR_BYTES => {
                let n = self.count(head.arg, 1)?;
                Ok(Value::Bytes(self.take(n)?.to_vec()))
            }
            MAJOR_TEXT => {
                let n = self.count(head.arg, 1)?;
                let bytes = self.take(n)?.to_vec();
                String::from_utf8(bytes)
                    .map(Value::Text)
                    .map_err(|_| DecodeError::InvalidUtf8)
            }
            MAJOR_ARRAY => {
                if level > MAX_DEPTH {
                    return Err(DecodeError::TooDeep);
                }
                let n = self.count(head.arg, 1)?;
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(self.item(level + 1)?);
                }
                Ok(Value::Array(items))
            }
            MAJOR_MAP => {
                if level > MAX_DEPTH {
                    return Err(DecodeError::TooDeep);
                }
                let n = self.count(head.arg, 2)?;
                let mut map = BTreeMap::new();
                let mut previous: Option<u64> = None;
                for _ in 0..n {
                    let key = match self.item(level + 1)? {
                        Value::Uint(k) => k,
                        _ => return Err(DecodeError::MapKeyType),
                    };
                    if let Some(p) = previous {
                        if key == p {
                            return Err(DecodeError::DuplicateKey);
                        }
                        if key < p {
                            return Err(DecodeError::UnsortedKeys);
                        }
                    }
                    previous = Some(key);
                    let value = self.item(level + 1)?;
                    map.insert(key, value);
                }
                Ok(Value::Map(map))
            }
            MAJOR_SIMPLE => Ok(match head.arg {
                20 => Value::Bool(false),
                21 => Value::Bool(true),
                _ => Value::Null,
            }),
            _ => unreachable!("head() rejects major types 1 and 6"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(hex: &str) -> Result<Value, DecodeError> {
        decode(&::hex::decode(hex).unwrap())
    }

    #[test]
    fn rfc8949_examples_within_the_profile() {
        let cases: &[(&str, Value)] = &[
            ("00", Value::Uint(0)),
            ("17", Value::Uint(23)),
            ("1818", Value::Uint(24)),
            ("1903e8", Value::Uint(1000)),
            ("1a000f4240", Value::Uint(1_000_000)),
            ("1b000000e8d4a51000", Value::Uint(1_000_000_000_000)),
            ("1bffffffffffffffff", Value::Uint(u64::MAX)),
            ("40", Value::Bytes(vec![])),
            ("4401020304", Value::Bytes(vec![1, 2, 3, 4])),
            ("60", Value::Text(String::new())),
            ("6449455446", Value::Text("IETF".into())),
            ("62c3bc", Value::Text("\u{fc}".into())),
            ("80", Value::Array(vec![])),
            ("a0", Value::Map(BTreeMap::new())),
            ("f4", Value::Bool(false)),
            ("f5", Value::Bool(true)),
            ("f6", Value::Null),
        ];
        for (hex, value) in cases {
            assert_eq!(dec(hex).as_ref(), Ok(value), "{hex}");
            assert_eq!(::hex::encode(encode(value).unwrap()), *hex);
        }
    }

    #[test]
    fn profile_violations() {
        let cases: &[(&str, DecodeError)] = &[
            ("", DecodeError::Truncated),
            ("1817", DecodeError::NonMinimal),
            ("1900ff", DecodeError::NonMinimal),
            ("1a0000ffff", DecodeError::NonMinimal),
            ("1b00000000ffffffff", DecodeError::NonMinimal),
            ("20", DecodeError::ForbiddenType),
            ("c240", DecodeError::ForbiddenType),
            ("f7", DecodeError::ForbiddenType),
            ("f820", DecodeError::ForbiddenType),
            ("f93c00", DecodeError::ForbiddenType),
            ("fb3ff0000000000000", DecodeError::ForbiddenType),
            ("1c", DecodeError::ForbiddenType),
            ("1f", DecodeError::ForbiddenType),
            ("5f4101ff", DecodeError::IndefiniteLength),
            ("7f6161ff", DecodeError::IndefiniteLength),
            ("9f01ff", DecodeError::IndefiniteLength),
            ("bf0101ff", DecodeError::IndefiniteLength),
            ("ff", DecodeError::IndefiniteLength),
            ("a20201", DecodeError::Truncated),
            ("a202010101", DecodeError::UnsortedKeys),
            ("a201010101", DecodeError::DuplicateKey),
            ("a1616101", DecodeError::MapKeyType),
            ("a1f401", DecodeError::MapKeyType),
            ("62c328", DecodeError::InvalidUtf8),
            ("0000", DecodeError::TrailingBytes),
            ("5affffffff", DecodeError::Truncated),
            ("9bffffffffffffffff", DecodeError::Truncated),
        ];
        for (hex, err) in cases {
            assert_eq!(dec(hex), Err(*err), "{hex}");
        }
    }

    fn nested(levels: usize) -> Value {
        let mut v = Value::Uint(0);
        for _ in 0..levels {
            v = Value::Array(vec![v]);
        }
        v
    }

    #[test]
    fn depth_limit() {
        let ok = nested(MAX_DEPTH);
        assert_eq!(ok.depth(), 16);
        let bytes = encode(&ok).unwrap();
        assert_eq!(decode(&bytes), Ok(ok));

        let deep = nested(MAX_DEPTH + 1);
        assert_eq!(encode(&deep), Err(EncodeError::TooDeep));
        let mut bytes = vec![0x81; MAX_DEPTH + 1];
        bytes.push(0x00);
        assert_eq!(decode(&bytes), Err(DecodeError::TooDeep));

        // Maps count as levels too.
        let mut bytes = [0xa1, 0x00].repeat(MAX_DEPTH);
        bytes.push(0x00);
        assert!(decode(&bytes).is_ok());
        let mut bytes = [0xa1, 0x00].repeat(MAX_DEPTH + 1);
        bytes.push(0x00);
        assert_eq!(decode(&bytes), Err(DecodeError::TooDeep));
    }
}
