// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The membership log for Bello AAC (encryption chunks 5 and 6).
//!
//! Each space's membership log is an append-only, hash-chained list of
//! signed entries, ordered by the sync server. Bytes follow
//! `docs/design/encryption-wire-format.md` section 5; behaviour follows
//! `docs/design/encryption.md`, "Membership log".
//!
//! | Module | Role |
//! | --- | --- |
//! | [`wire`] | Log entries, headers, wraps and access operations: decoding, encoding, hashes and ids |
//! | [`state`] | The access list and proposals the honest server keeps: the clients' server view |
//! | [`rules`] | The honest server's genesis and append checks and the access list rules |
//! | [`body`] | The encrypted log body and its records |
//! | [`entry`] | Building entries: body encryption, signatures, wraps sections, and checking wraps against their derivation |
//! | [`epochs`] | Epoch keys: a device's keyring (opening its wraps, walking the key history chain), the keys usable for envelopes, and building entries with fresh keys and wraps |
//! | [`membership`] | Membership in the valid log, and its history by position |
//! | [`validate`] | The permission matrix and invariants for one entry |
//! | [`log`] | A client's verified log: the forgery test, no-op classification, alerts, forks, repair |
//! | [`view`] | Authorisation by log position: the log as `bello-envelope`'s `LogView`, fork evidence and the hold warning |
//! | [`accept`] | Which envelopes are accepted: holds, cuts, quarantine, re-seals and equivocation, as a pure function |
//!
//! The sync server and every client run exactly the same code on everything
//! the server checks ([`wire`], [`state`], [`rules`]), so a client
//! classifies an entry as a forgery exactly when the honest server would
//! have refused it.

pub mod accept;
pub mod body;
pub mod entry;
pub mod epochs;
pub mod log;
pub mod membership;
pub mod rules;
pub mod state;
pub mod validate;
pub mod view;
pub mod wire;

pub use epochs::{Keyring, LogKeys, build_entry};
pub use log::{
    AccessDifference, Alert, Anchor, Arrival, EntryStatus, Forgery, MembershipLog, Prepared,
    Rejection, RepairPlan, StoredEntry,
};
pub use validate::{Invalid, Notice};
