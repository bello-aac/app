// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Peer ids and sessions (data model, "Peer binding and attribution" and
//! "How the core uses Loro").
//!
//! Each device writes to a document under Loro peer ids derived from its own
//! key, never random:
//!
//! ```text
//! peer = u64 from the first 8 bytes, big-endian, of
//!        SHA-256("bello/crdt-peer/v1" || 0x00 || space id || document id
//!                || sender device id || u64(session))
//! ```
//!
//! `session` is a counter the device keeps per document. It is reused while
//! the local store shows a clean shutdown, and moves to the next value,
//! persisted before the first commit, after an unclean shutdown. Two
//! concurrent writers must never share a peer id, so only one process may
//! write a space's local store at a time. The encrypted local store
//! (`bello-store`'s `LocalStore`) holds that lock and keeps each document's
//! session record; this module derives the peers.
//!
//! Loro reserves some peer ids for its own use; [`is_reserved`] lists them,
//! and a session whose peer would be reserved is skipped.

use crate::ids::{DeviceKeyId, DocumentId, SpaceId};

/// How many of the highest `u64` values are treated as reserved.
///
/// Loro 1.21.4 refuses `u64::MAX` in `set_peer_id` (it marks "no peer"
/// internally) and uses `u64::MAX - 2` as a placeholder element id when it
/// replays movable-list moves during import. No other reserved value exists
/// in that version. Bello reserves the top 256 values so that a future Loro
/// sentinel near the top of the range can't collide with a derived peer; a
/// derived value lands there with probability 2^-56.
pub const RESERVED_PEERS: u64 = 256;

/// A Loro peer id that isn't reserved: the only kind the core writes under.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(pub(crate) u64);

/// A peer id that Loro, or Bello's margin around Loro's sentinels, reserves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservedPeer(pub u64);

impl core::fmt::Display for ReservedPeer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "peer id {} is reserved", self.0)
    }
}

impl std::error::Error for ReservedPeer {}

impl PeerId {
    /// `peer`, if it isn't reserved. Derived peers come from
    /// [`first_usable_session`] (through the local store's sessions); this
    /// constructor is for peers read from elsewhere and for tests.
    pub fn new(peer: u64) -> Result<Self, ReservedPeer> {
        if is_reserved(peer) {
            Err(ReservedPeer(peer))
        } else {
            Ok(Self(peer))
        }
    }

    /// The peer id as Loro uses it.
    pub fn get(self) -> u64 {
        self.0
    }
}

/// True if Loro, or Bello's margin around Loro's sentinels, reserves `peer`.
pub fn is_reserved(peer: u64) -> bool {
    peer > u64::MAX - RESERVED_PEERS
}

/// The peer id for `session`, whether or not it is reserved:
/// `bello/crdt-peer/v1` (encryption wire format section 4.4) through
/// bello-crypto's typed hash.
pub fn derive_peer(
    space: &SpaceId,
    document: &DocumentId,
    device: &DeviceKeyId,
    session: u64,
) -> u64 {
    bello_crypto::hash::crdt_peer(
        &bello_crypto::SpaceId(space.0),
        &bello_crypto::DocumentId(document.0),
        &bello_crypto::KeyId(device.0),
        session,
    )
}

/// The first session at or after `from` whose peer id isn't reserved, with
/// that peer id. A receiver checks the same rule: a change payload that lists
/// a session whose peer is reserved is invalid.
///
/// # Panics
///
/// If every session from `from` to `u64::MAX` is reserved, which takes more
/// than 2^56 consecutive reserved hashes.
pub fn first_usable_session(
    space: &SpaceId,
    document: &DocumentId,
    device: &DeviceKeyId,
    from: u64,
) -> (u64, PeerId) {
    let mut session = from;
    loop {
        let peer = derive_peer(space, document, device, session);
        if !is_reserved(peer) {
            return (session, PeerId(peer));
        }
        session = session
            .checked_add(1)
            .expect("session counter exhausted by reserved peers");
    }
}

/// A session in progress: the session number and its peer id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    /// The document's session counter.
    pub session: u64,
    /// The peer id derived from it.
    pub peer: PeerId,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> (SpaceId, DocumentId, DeviceKeyId) {
        (SpaceId([1; 16]), DocumentId([2; 16]), DeviceKeyId([3; 16]))
    }

    /// Written out from the formula with plain SHA-256, so the ids reach
    /// bello-crypto in the right order and the session as a big-endian u64.
    /// bello-crypto's own vectors check `crdt_peer` against the independent
    /// Python implementation.
    #[test]
    fn derivation_is_the_labelled_hash() {
        let (space, doc, device) = ids();
        for session in [0, 1, 5, u64::MAX] {
            let mut input = Vec::new();
            input.extend_from_slice(b"bello/crdt-peer/v1\0");
            input.extend_from_slice(&[1; 16]);
            input.extend_from_slice(&[2; 16]);
            input.extend_from_slice(&[3; 16]);
            input.extend_from_slice(&session.to_be_bytes());
            let digest = bello_crypto::hash::sha256(&input);
            let expected = u64::from_be_bytes(digest[..8].try_into().unwrap());
            assert_eq!(derive_peer(&space, &doc, &device, session), expected);
        }
        assert_ne!(
            derive_peer(&space, &doc, &device, 5),
            derive_peer(&space, &doc, &device, 6)
        );
    }

    #[test]
    fn reserved_range() {
        assert!(is_reserved(u64::MAX));
        assert!(is_reserved(u64::MAX - 2));
        assert!(is_reserved(u64::MAX - 255));
        assert!(!is_reserved(u64::MAX - 256));
        assert!(!is_reserved(0));
        assert_eq!(PeerId::new(u64::MAX - 2), Err(ReservedPeer(u64::MAX - 2)));
        assert_eq!(PeerId::new(7).map(PeerId::get), Ok(7));
    }
}
