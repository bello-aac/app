// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fixed-length identifiers used as inputs to derivations and signatures.
//!
//! They are distinct types so a space id can't be passed where a document id
//! is expected.

/// A space id: 16 random bytes chosen by the device that creates the space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SpaceId(pub [u8; 16]);

/// A document id: 16 random bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DocumentId(pub [u8; 16]);

/// A key id: the first 16 bytes of
/// `SHA-256("bello/key-id/v1" || 0x00 || u16(alg) || key)` (wire format
/// section 2.2). A device id is the key id of a device's content signing key.
///
/// Compute one with [`hash::key_id_ed25519`](crate::hash::key_id_ed25519) or
/// [`hash::key_id_xwing`](crate::hash::key_id_xwing). Ordered bytewise, as the
/// wire format's sorted lists and publish ordering require.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(pub [u8; 16]);

/// A log entry hash: `SHA-256("bello/log-entry/v1" || 0x00 || header_bytes)`
/// (wire format section 2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryHash(pub [u8; 32]);

/// An envelope hash:
/// `SHA-256("bello/envelope-hash/v1" || 0x00 || envelope_bytes)` (wire
/// format section 6.3). Ordered bytewise, the last key of publish ordering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeHash(pub [u8; 32]);

/// The kind of a content envelope, an input to the content key derivation.
///
/// Because the kind is an input, a change envelope can't be relabelled as a
/// publish.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EnvelopeKind {
    /// Kind 1: a draft change.
    Change = 1,
    /// Kind 2: a snapshot.
    Snapshot = 2,
    /// Kind 3: a publish.
    Publish = 3,
}

impl EnvelopeKind {
    /// The kind's number, encoded as a u8 in derivations.
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// The kind with number `n`, if it is defined in suite 1.
    pub fn from_u64(n: u64) -> Option<Self> {
        match n {
            1 => Some(EnvelopeKind::Change),
            2 => Some(EnvelopeKind::Snapshot),
            3 => Some(EnvelopeKind::Publish),
            _ => None,
        }
    }
}
