// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The membership log for Bello AAC (encryption chunk 5).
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
//!
//! The sync server and every client run exactly this code on everything the
//! server checks, so a client classifies an entry as a forgery exactly when
//! the honest server would have refused it.

pub mod rules;
pub mod state;
pub mod wire;
