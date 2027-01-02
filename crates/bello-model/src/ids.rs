// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Identifiers: 16-byte values, encoded as 16-byte byte strings in published
//! states.
//!
//! In Loro documents an [`Id`] is written as 26 characters of lowercase
//! RFC 4648 base32 without padding, and [`AuthorId`] and [`DeviceKeyId`] as
//! 32 lowercase hex digits (data model, "Identifiers and value types").

use core::fmt;

use crate::cbor::Value;
use crate::codec::{CollectionKey, Decode, Encode, Required, expect_bytes};
use crate::error::DecodeError;

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// The length of an Id in base32 text.
pub const ID_TEXT_LEN: usize = 26;

fn decode_16(value: &Value) -> Result<[u8; 16], DecodeError> {
    expect_bytes(value)?
        .try_into()
        .map_err(|_| DecodeError::WrongSize)
}

fn base32_encode(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(ID_TEXT_LEN);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

fn base32_decode(text: &str) -> Option<[u8; 16]> {
    if text.len() != ID_TEXT_LEN {
        return None;
    }
    let mut out = [0u8; 16];
    let mut buffer: u32 = 0;
    let mut bits = 0;
    let mut i = 0;
    for c in text.bytes() {
        let v = BASE32.iter().position(|&a| a == c)? as u32;
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[i] = (buffer >> bits) as u8;
            i += 1;
        }
    }
    // 26 characters carry 130 bits; the final 2 must be zero, so each Id has
    // exactly one text form.
    if buffer & ((1 << bits) - 1) != 0 {
        return None;
    }
    Some(out)
}

fn hex_encode(bytes: &[u8; 16]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 || !text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

macro_rules! id16 {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub [u8; 16]);

        impl $name {
            /// The 16 bytes.
            pub fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }

        impl From<[u8; 16]> for $name {
            fn from(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }
        }

        impl Encode for $name {
            fn to_value(&self) -> Value {
                Value::Bytes(self.0.to_vec())
            }
        }

        impl Decode for $name {
            fn from_value(value: &Value) -> Result<Self, DecodeError> {
                decode_16(value).map(Self)
            }
        }

        impl Required for $name {}

        impl CollectionKey for $name {}
    };
}

id16! {
    /// An entity or media item Id: 16 random bytes.
    Id
}

id16! {
    /// An author id from the membership log's author record.
    AuthorId
}

id16! {
    /// A device's content signing key id in a space (the wire format's
    /// `device-id`).
    DeviceKeyId
}

id16! {
    /// A space id (the wire format's `space-id`).
    SpaceId
}

id16! {
    /// A document id from the space's document directory (the wire format's
    /// `document-id`).
    DocumentId
}

impl Id {
    /// The Id as Loro documents store it: 26 lowercase base32 characters.
    pub fn to_base32(&self) -> String {
        base32_encode(&self.0)
    }

    /// Parses the base32 form strictly: exactly 26 lowercase characters from
    /// the RFC 4648 alphabet, with the 2 unused final bits zero.
    pub fn from_base32(text: &str) -> Option<Self> {
        base32_decode(text).map(Self)
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base32())
    }
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id({})", self.to_base32())
    }
}

macro_rules! hex_text {
    ($name:ident) => {
        impl $name {
            /// The id as Loro documents store it: 32 lowercase hex digits.
            pub fn to_hex(&self) -> String {
                hex_encode(&self.0)
            }

            /// Parses exactly 32 lowercase hex digits.
            pub fn from_hex(text: &str) -> Option<Self> {
                hex_decode(text).map(Self)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_hex())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.to_hex())
            }
        }
    };
}

hex_text!(AuthorId);
hex_text!(DeviceKeyId);
hex_text!(SpaceId);
hex_text!(DocumentId);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_known_values() {
        assert_eq!(Id([0; 16]).to_base32(), "aaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(Id([0xff; 16]).to_base32(), "77777777777777777777777774");
        let id = Id(*b"0123456789abcdef");
        // RFC 4648 base32 of "0123456789abcdef", lowercased, padding removed.
        assert_eq!(id.to_base32(), "gaytemzugu3doobzmfrggzdfmy");
        assert_eq!(Id::from_base32("gaytemzugu3doobzmfrggzdfmy"), Some(id));
    }

    #[test]
    fn base32_rejects_non_canonical_text() {
        assert_eq!(Id::from_base32("GAYTEMZUGU3DOOBZMFRGGZDFMY"), None);
        assert_eq!(Id::from_base32("gaytemzugu3doobzmfrggzdfmy======"), None);
        assert_eq!(Id::from_base32("gaytemzugu3doobzmfrggzdfm"), None);
        assert_eq!(Id::from_base32("gaytemzugu3doobzmfrggzdfm1"), None);
        // Final character with a non-zero unused bit.
        assert_eq!(Id::from_base32("aaaaaaaaaaaaaaaaaaaaaaaaab"), None);
        assert!(Id::from_base32("aaaaaaaaaaaaaaaaaaaaaaaaae").is_some());
    }

    #[test]
    fn hex_ids() {
        let a = AuthorId([0xab; 16]);
        assert_eq!(a.to_hex(), "ab".repeat(16));
        assert_eq!(AuthorId::from_hex(&"ab".repeat(16)), Some(a));
        assert_eq!(AuthorId::from_hex(&"AB".repeat(16)), None);
        assert_eq!(DeviceKeyId::from_hex("00"), None);
    }
}
