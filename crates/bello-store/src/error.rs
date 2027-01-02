// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Errors from the local store.

use core::fmt;
use std::io;

use bello_core::keys::KeyWrapperError;
use bello_model::DocumentId;

/// Why a local store call failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum StoreError {
    /// Another process, or another handle in this one, holds the store's
    /// write lock (data model, "Peer binding and attribution").
    Locked,
    /// [`LocalStore::open`](crate::LocalStore::open) found no store in the
    /// directory.
    NotFound,
    /// [`LocalStore::create`](crate::LocalStore::create) found a store
    /// already in the directory.
    AlreadyExists,
    /// The platform key wrapper failed. [`KeyWrapperError::Locked`] is
    /// temporary (the device hasn't been unlocked since it started);
    /// [`KeyWrapperError::KeyInvalidated`] means the local storage key is
    /// lost for good, so the store can't be read and the device must treat
    /// itself as new for the space and pair again.
    Wrapper(KeyWrapperError),
    /// The local storage key unwrapped, but it isn't this space's key: the
    /// key record was swapped for another store's, or the caller named the
    /// wrong space.
    WrongSpace,
    /// The store was written by a newer format version.
    UnsupportedVersion(u32),
    /// A record failed authentication: the database was altered, or damaged
    /// on disk. Nothing from the record is returned.
    Tampered,
    /// A record authenticated but doesn't decode as its table's format, or
    /// a stored value is out of range. A bug in the writer, never a result
    /// of tampering alone.
    Malformed(&'static str),
    /// A document's session record is open with a different session, so
    /// [`LocalStore::end_session`](crate::LocalStore::end_session) refused.
    NotOpen(DocumentId),
    /// A document's session counter can't advance.
    SessionsExhausted(DocumentId),
    /// The records given to a write don't fit the store's state, for
    /// example a device seq that isn't the next one. Nothing was written.
    Conflict(&'static str),
    /// The key wrapper or the random number generator failed while making
    /// a key.
    Crypto(bello_crypto::Error),
    /// SQLite failed. The message names the operation, never bound values.
    Sqlite(String),
    /// A filesystem error.
    Io(io::Error),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Locked => f.write_str("another writer holds the local store lock"),
            StoreError::NotFound => f.write_str("no local store in this directory"),
            StoreError::AlreadyExists => f.write_str("a local store already exists here"),
            StoreError::Wrapper(e) => write!(f, "local storage key: {e}"),
            StoreError::WrongSpace => f.write_str("the local storage key is for another space"),
            StoreError::UnsupportedVersion(v) => {
                write!(f, "local store format version {v} is not supported")
            }
            StoreError::Tampered => f.write_str("a local record failed authentication"),
            StoreError::Malformed(what) => write!(f, "a local record is malformed: {what}"),
            StoreError::NotOpen(doc) => write!(f, "no such open session for {doc}"),
            StoreError::SessionsExhausted(doc) => write!(f, "sessions for {doc} are exhausted"),
            StoreError::Conflict(what) => write!(f, "write refused: {what}"),
            StoreError::Crypto(e) => write!(f, "local store crypto: {e}"),
            StoreError::Sqlite(e) => write!(f, "local store database: {e}"),
            StoreError::Io(e) => write!(f, "local store I/O: {e}"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StoreError::Wrapper(e) => Some(e),
            StoreError::Crypto(e) => Some(e),
            StoreError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<KeyWrapperError> for StoreError {
    fn from(e: KeyWrapperError) -> Self {
        StoreError::Wrapper(e)
    }
}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        StoreError::Io(e)
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        // SQLite's messages name the failing statement or constraint; they
        // never include bound values, and every bound value is ciphertext
        // or a blind index anyway.
        StoreError::Sqlite(e.to_string())
    }
}

impl From<bello_crypto::Error> for StoreError {
    fn from(e: bello_crypto::Error) -> Self {
        StoreError::Crypto(e)
    }
}

/// The result of a local store call.
pub type Result<T> = core::result::Result<T, StoreError>;
