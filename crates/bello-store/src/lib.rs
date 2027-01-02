// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Encrypted local storage for one space on a device (encryption chunk 11;
//! encryption.md, "Local storage", and wire format section 4.6).
//!
//! A [`LocalStore`] is a directory holding a bundled SQLite database and a
//! write lock. Every record is sealed on its own with XChaCha20-Poly1305
//! under a key derived from the store's **local storage key**
//! (`bello/local/v1`), which the platform wraps under the device protection
//! class through [`bello_core::keys::KeyWrapper`]. SQLite only ever sees
//! ciphertext, random nonces, blind indexes (`bello/local-index/v1`) and
//! table numbers; encryption.md records why this was chosen over SQLCipher.
//!
//! The store holds what a device must keep across restarts for the space:
//!
//! - its wrapped per-space keys ([`LocalStore::set_space_keys`]);
//! - the membership log ([`LocalStore::put_log_entries`]) and its join
//!   confirmation ([`LocalStore::set_join_record`]);
//! - received envelopes by document, with a status
//!   ([`LocalStore::put_envelopes`], [`LocalStore::set_statuses`]), and the
//!   faults replicas found importing them ([`LocalStore::put_learned_faults`]);
//! - its own commits before they are exported
//!   ([`LocalStore::put_own_changes`]), and its sealed envelopes before
//!   upload, stored atomically with the sealed version vector, plaintext
//!   and device seq ([`LocalStore::record_seal`]);
//! - each replica's orphaned own changes ([`LocalStore::set_orphans`]);
//! - each document's session record ([`LocalStore::begin_session`]).
//!
//! Decrypted values come back in zeroizing buffers where they hold user
//! content. The store never holds plaintext on disk; `tests/store.rs`
//! scans the database files for planted markers.

mod codec;
mod crypt;
mod error;
mod store;
mod tables;

#[cfg(test)]
mod tests;

pub use error::{Result, StoreError};
pub use store::{DB_FILE, FORMAT_VERSION, LOCK_FILE, LocalStore};
pub use tables::{EnvelopeStatus, OutboxEntry, OwnChange, SealedChange};
