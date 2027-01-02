// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The server-visible parts of the wire format.
//!
//! The membership log's types (log entries, headers, wraps, access
//! operations, their hashes and ids) are `bello-log`'s, re-exported here, so
//! the server decodes them with exactly the code clients use to judge it.
//! Envelopes are decoded by `bello-envelope`'s keyless
//! [`Envelope::decode`]. Nothing here touches encrypted bodies or
//! ciphertexts: the server carries them as opaque bytes and checks only
//! their SHA-256 against the signed header.

use bello_cbor::Value;
use bello_envelope::{DecodeError as EnvelopeDecodeError, Envelope};
pub use bello_log::wire::*;

/// A 16-byte document id.
pub type DocumentId = [u8; 16];

/// Maximum encoded `Envelope`.
pub const MAX_ENVELOPE: usize = bello_envelope::MAX_ENVELOPE_LEN;
/// Maximum publish counter.
pub const MAX_PUBLISH_COUNTER: u64 = bello_envelope::MAX_PUBLISH_COUNTER;

/// Envelope decode errors keep the statuses the server has always given
/// them: too large, unsupported suite, and malformed for everything else.
fn envelope_error(e: EnvelopeDecodeError) -> WireError {
    match e {
        EnvelopeDecodeError::TooLarge => WireError::TooLarge,
        EnvelopeDecodeError::UnsupportedSuite(_) => WireError::Unsupported,
        e => WireError::Malformed(e.code()),
    }
}

/// Decodes an `Envelope` (section 6.1) that arrived as a nested item, with
/// `bello-envelope`'s keyless decoder: the decoding half of the clients'
/// opening check 1, size limit and suite included. Accepted encodings are
/// canonical, so re-encoding the item gives exactly the bytes received. The
/// item is dropped once encoded, and the envelope keeps that encoding
/// without copying it again.
pub fn decode_envelope(v: Value) -> Result<Envelope, WireError> {
    // Checked before encoding, so an oversized item is never copied.
    if bello_cbor::encoded_len(&v) > MAX_ENVELOPE {
        return Err(WireError::TooLarge);
    }
    let bytes = bello_cbor::encode(&v)?;
    drop(v);
    Envelope::decode_vec(bytes).map_err(envelope_error)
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

    /// Worked example 16.2 of the wire format.
    #[test]
    fn key_id_matches_worked_example() {
        let key: [u8; 32] = h("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .try_into()
            .unwrap();
        assert_eq!(
            ed25519_key_id(&key).to_vec(),
            h("82905c226dba1e5a368688bbbee13f32")
        );
    }

    /// Worked example 16.4: the envelope header decodes (through
    /// `bello-envelope`, as the server decodes every envelope).
    #[test]
    fn envelope_header_matches_worked_example() {
        // Built exactly as the appendix lays it out.
        let mut bytes = h("ac01010203");
        bytes.extend(h("0350000102030405060708090a0b0c0d0e0f"));
        bytes.extend(h("0450d0000000000000000000000000000000"));
        bytes.extend(h("0500"));
        bytes.extend(h("065820"));
        bytes.extend([0u8; 32]);
        bytes.extend(h("075082905c226dba1e5a368688bbbee13f32"));
        bytes.extend(h("08010905"));
        bytes.extend(h("0a5820"));
        bytes.extend([0u8; 32]);
        bytes.extend(h("0b5818"));
        bytes.extend([0u8; 24]);
        bytes.extend(h("0c01"));
        assert_eq!(bytes.len(), 164);
        let env = decode_envelope(envelope_value(bytes)).unwrap();
        let header = env.header();
        assert_eq!(header.kind.publish_counter(), Some(1));
        assert_eq!(header.log_position.seq, 5);
        assert_eq!(
            header.sender.0.to_vec(),
            h("82905c226dba1e5a368688bbbee13f32")
        );
    }

    /// `[header_bytes, ciphertext, signature]` with a dummy ciphertext and
    /// signature: decoding doesn't check the signature.
    fn envelope_value(header_bytes: Vec<u8>) -> Value {
        Value::Array(vec![
            Value::Bytes(header_bytes),
            Value::Bytes(vec![0; 17]),
            Value::Bytes(vec![0; 64]),
        ])
    }

    fn encode(v: &Value) -> Vec<u8> {
        bello_cbor::encode(v).unwrap()
    }

    #[test]
    fn publish_counter_present_iff_publish() {
        let base = |kind: u64, counter: Option<u64>| {
            let mut f = vec![
                (1, Value::Uint(1)),
                (2, Value::Uint(kind)),
                (3, Value::Bytes(vec![0; 16])),
                (4, Value::Bytes(vec![0; 16])),
                (5, Value::Uint(0)),
                (6, Value::Bytes(vec![0; 32])),
                (7, Value::Bytes(vec![0; 16])),
                (8, Value::Uint(1)),
                (9, Value::Uint(0)),
                (10, Value::Bytes(vec![0; 32])),
                (11, Value::Bytes(vec![0; 24])),
            ];
            if let Some(c) = counter {
                f.push((12, Value::Uint(c)));
            }
            decode_envelope(envelope_value(encode(&Value::Map(f))))
        };
        assert!(base(1, None).is_ok());
        assert!(base(3, Some(1)).is_ok());
        assert!(base(3, Some(MAX_PUBLISH_COUNTER)).is_ok());
        assert!(base(3, Some(MAX_PUBLISH_COUNTER + 1)).is_err());
        assert!(base(3, Some(0)).is_err());
        assert!(base(3, None).is_err());
        assert!(base(1, Some(1)).is_err());
        assert!(base(4, None).is_err());
    }

    /// Envelope decode errors map to the statuses the server has always
    /// given them.
    #[test]
    fn envelope_decode_errors_keep_their_statuses() {
        let header = |suite: u64| {
            encode(&Value::Map(vec![
                (1, Value::Uint(suite)),
                (2, Value::Uint(1)),
                (3, Value::Bytes(vec![0; 16])),
                (4, Value::Bytes(vec![0; 16])),
                (5, Value::Uint(0)),
                (6, Value::Bytes(vec![0; 32])),
                (7, Value::Bytes(vec![0; 16])),
                (8, Value::Uint(1)),
                (9, Value::Uint(0)),
                (10, Value::Bytes(vec![0; 32])),
                (11, Value::Bytes(vec![0; 24])),
            ]))
        };
        assert!(decode_envelope(envelope_value(header(1))).is_ok());
        assert_eq!(
            decode_envelope(envelope_value(header(2))),
            Err(WireError::Unsupported)
        );
        // The suite is read first (section 6.4): a header starting with
        // suite 2 is unsupported even if the rest is broken or followed by
        // other bytes.
        let mut broken = header(2);
        broken[4] = 0xff; // a break byte as the kind
        for bytes in [[header(2), vec![0x00]].concat(), broken] {
            assert_eq!(
                decode_envelope(envelope_value(bytes)),
                Err(WireError::Unsupported)
            );
        }
        // A key 0 before suite 2 is malformed: the suite is only read first
        // when key 1 comes first.
        let mut key0 = vec![0xac, 0x00, 0x00];
        key0.extend_from_slice(&header(2)[1..]);
        assert!(matches!(
            decode_envelope(envelope_value(key0)),
            Err(WireError::Malformed(_))
        ));
        let big = Value::Array(vec![
            Value::Bytes(header(1)),
            Value::Bytes(vec![0; MAX_ENVELOPE]),
            Value::Bytes(vec![0; 64]),
        ]);
        assert_eq!(decode_envelope(big), Err(WireError::TooLarge));
        for bad in [
            Value::Uint(1),
            Value::Array(vec![Value::Bytes(header(1)), Value::Bytes(vec![])]),
            Value::Array(vec![
                Value::Bytes(header(1)),
                Value::Bytes(vec![]),
                Value::Bytes(vec![0; 63]),
            ]),
            envelope_value(vec![0xa0]),
            envelope_value(vec![0x18]),
        ] {
            assert!(
                matches!(decode_envelope(bad.clone()), Err(WireError::Malformed(_))),
                "{bad:?}"
            );
        }
    }
}
