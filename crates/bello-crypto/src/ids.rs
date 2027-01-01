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
}
