// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Content envelopes for Bello AAC (encryption chunk 4).
//!
//! Everything the server stores or relays besides the membership log and
//! media is an envelope: a change, snapshot or publish for one document,
//! encrypted under a key derived from the epoch key and signed by the
//! sender's content signing key. Bytes follow
//! `docs/design/encryption-wire-format.md` section 6; behaviour follows
//! `docs/design/encryption.md`, "Content envelopes".
//!
//! - [`seal`] builds an envelope from [`SealParams`], an epoch key, the
//!   device's content signing key and an opaque plaintext.
//! - [`Envelope::decode`] decodes strictly, needing no keys (the server can
//!   use it).
//! - [`open`] runs the receiver's checks in the design's order and stops at
//!   the first failure, with a distinct [`OpenError`] for each:
//!
//! | Check | What | Source |
//! | --- | --- | --- |
//! | 1 | Decode strictly; size, suite, space id | this crate |
//! | 2 | Resolve the log position: hold, or fork | [`LogView::entry_hash`] |
//! | 3 | Sender is a member at that position | [`LogView::sender_key`] |
//! | 4 | Signature, `verify_strict` | this crate |
//! | 5 | Cuts and the permission for the kind | [`LogView::authorise`] |
//! | 6 | Epoch in effect at that position, and its commitment | [`LogView::epoch_at`] |
//! | 7 | Device seq: duplicates, re-seals, equivocation | [`DeviceSeqs::status`] |
//! | 8 | Publish ordering key | this crate ([`PublishOrder`]) |
//! | 9 | Derive the content key, decrypt, unpad | this crate, key from [`EpochKeys`] |
//!
//! Check 10, handing the plaintext to the CRDT layer, is the caller's. The
//! log traits are implemented by the membership log (`bello-log`) and
//! [`EpochKeys`] by the key hierarchy (chunk 6); [`memory`] has in-memory
//! versions for tests.

mod envelope;
mod error;
mod header;
pub mod memory;
mod open;
mod seal;

#[cfg(test)]
mod tests;

pub use envelope::{Envelope, MAX_ENVELOPE_LEN};
pub use error::{DecodeError, Disposition, HeaderError, OpenError, SealError};
pub use header::{
    EnvelopeHeader, HEADER_MAX_ITEMS, Kind, LogPosition, MAX_PUBLISH_COUNTER, NONCE_LEN, SUITE,
};
pub use open::{
    Authorisation, DeviceSeqs, EpochCommitment, EpochKeys, LogView, OpenContext, Opened,
    PublishOrder, SeqStatus, open, open_envelope,
};
pub use seal::{SealParams, seal};
