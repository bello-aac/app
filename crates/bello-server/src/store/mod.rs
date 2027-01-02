// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Storage behind a trait, with an in-memory implementation for tests and
//! a SQLite implementation for real use.
//!
//! Everything stored is either ciphertext the server can't read (log
//! bodies, wraps, envelopes, media, mailbox messages) or the metadata the
//! design lists under "what the server sees" (headers, the access list,
//! cursors, sizes, times). The service serialises writes to each space, and
//! [`Store::append_entry`] also refuses an entry that doesn't extend the
//! stored head, so a second writer can never fork the log.

mod memory;
mod sqlite;

pub use memory::MemoryStore;
pub use sqlite::SqliteStore;

use crate::state::SpaceState;
use crate::wire::{DeviceId, DocumentId, Hash32, SpaceId};

/// A stored log entry: its parts as received, and the server receive time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredEntry {
    /// Log position.
    pub seq: u64,
    /// Exact header bytes.
    pub header_bytes: Vec<u8>,
    /// Signature.
    pub signature: [u8; 64],
    /// Body ciphertext.
    pub body: Vec<u8>,
    /// Wraps encoding, if any.
    pub wraps_bytes: Option<Vec<u8>>,
    /// Server receive time.
    pub received_at: u64,
}

impl StoredEntry {
    /// Bytes this entry takes, for quota accounting.
    pub fn size(&self) -> u64 {
        (self.header_bytes.len()
            + 64
            + self.body.len()
            + self.wraps_bytes.as_ref().map_or(0, Vec::len)) as u64
    }
}

/// A stored envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredEnvelope {
    /// Space-wide cursor, from 1.
    pub cursor: u64,
    /// Server receive time.
    pub received_at: u64,
    /// The envelope's canonical encoding.
    pub bytes: Vec<u8>,
}

/// An envelope to store.
#[derive(Clone, Debug)]
pub struct NewEnvelope<'a> {
    /// Its document.
    pub document_id: DocumentId,
    /// Its sender.
    pub sender: DeviceId,
    /// Its device seq.
    pub device_seq: u64,
    /// Server receive time.
    pub received_at: u64,
    /// Its canonical encoding.
    pub bytes: &'a [u8],
}

/// Progress of a media blob upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MediaStatus {
    /// Declared total length.
    pub total: u64,
    /// Bytes received so far.
    pub received: u64,
    /// Whether the blob is complete and its content address checked.
    pub complete: bool,
}

/// A mailbox's metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxInfo {
    /// 1 pairing, 2 invitation.
    pub purpose: u64,
    /// Server time it expires.
    pub expires_at: u64,
    /// Whether it was closed. A closed mailbox keeps a tombstone until it
    /// expires, so its id can't be created again.
    pub closed: bool,
}

/// What to purge in [`Store::purge`].
#[derive(Clone, Copy, Debug)]
pub struct PurgePolicy {
    /// The current server time.
    pub now: u64,
    /// Delete spaces whose deletion was executed at or before this time.
    pub deleted_before: u64,
    /// Discard incomplete media uploads last written at or before this
    /// time.
    pub stale_uploads_before: u64,
}

/// A storage failure.
#[derive(Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The entry doesn't extend the stored head.
    Conflict,
    /// The id is already taken.
    Exists,
    /// The backend failed. The message names the operation, never content.
    Backend(String),
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StoreError::Conflict => f.write_str("log head moved"),
            StoreError::Exists => f.write_str("already exists"),
            StoreError::Backend(m) => write!(f, "storage failure: {m}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Shorthand for store results.
pub type StoreResult<T> = Result<T, StoreError>;

/// Server storage. Implementations must make each method atomic.
pub trait Store: Send + Sync {
    /// Creates a space with its genesis entry and state. [`StoreError::Exists`]
    /// if the space id is taken, including by a space awaiting deletion.
    fn create_space(
        &self,
        space: &SpaceId,
        genesis: &StoredEntry,
        state: &SpaceState,
    ) -> StoreResult<()>;

    /// The space's state, if it exists.
    fn space_state(&self, space: &SpaceId) -> StoreResult<Option<SpaceState>>;

    /// Appends an entry and replaces the state, atomically.
    /// [`StoreError::Conflict`] unless `entry.seq` is the stored head plus
    /// one.
    fn append_entry(
        &self,
        space: &SpaceId,
        entry: &StoredEntry,
        state: &SpaceState,
    ) -> StoreResult<()>;

    /// Up to `limit` entries from `from_seq`, in seq order.
    fn entries(
        &self,
        space: &SpaceId,
        from_seq: u64,
        limit: usize,
    ) -> StoreResult<Vec<StoredEntry>>;

    /// The highest device seq accepted from `device` in the space, 0 if
    /// none.
    fn max_device_seq(&self, space: &SpaceId, device: &DeviceId) -> StoreResult<u64>;

    /// Stores an envelope and returns its new cursor.
    fn put_envelope(&self, space: &SpaceId, envelope: &NewEnvelope<'_>) -> StoreResult<u64>;

    /// Up to `limit` envelopes of a document after `after`, in cursor order.
    fn envelopes(
        &self,
        space: &SpaceId,
        document: &DocumentId,
        after: u64,
        limit: usize,
    ) -> StoreResult<Vec<StoredEnvelope>>;

    /// Documents with envelopes after `after`, each with its latest cursor,
    /// in document id order, and the space's latest cursor.
    fn documents(&self, space: &SpaceId, after: u64) -> StoreResult<(Vec<(DocumentId, u64)>, u64)>;

    /// The space's latest envelope cursor, 0 if none.
    fn latest_cursor(&self, space: &SpaceId) -> StoreResult<u64>;

    /// Bytes stored for the space: log entries, envelopes and media,
    /// including incomplete uploads.
    fn bytes_used(&self, space: &SpaceId) -> StoreResult<u64>;

    /// Progress of a media upload, if one exists.
    fn media_status(&self, space: &SpaceId, address: &Hash32) -> StoreResult<Option<MediaStatus>>;

    /// Starts an upload, discarding any incomplete one at the address.
    fn media_start(
        &self,
        space: &SpaceId,
        address: &Hash32,
        total: u64,
        now: u64,
    ) -> StoreResult<()>;

    /// Appends a part at offset `received` of an incomplete upload.
    fn media_append(
        &self,
        space: &SpaceId,
        address: &Hash32,
        bytes: &[u8],
        now: u64,
    ) -> StoreResult<()>;

    /// SHA-256 of the bytes received for an upload.
    fn media_hash(&self, space: &SpaceId, address: &Hash32) -> StoreResult<Hash32>;

    /// Marks an upload complete.
    fn media_complete(&self, space: &SpaceId, address: &Hash32) -> StoreResult<()>;

    /// Discards an upload.
    fn media_discard(&self, space: &SpaceId, address: &Hash32) -> StoreResult<()>;

    /// Up to `len` bytes of a complete blob from `offset`.
    fn media_read(
        &self,
        space: &SpaceId,
        address: &Hash32,
        offset: u64,
        len: u64,
    ) -> StoreResult<Vec<u8>>;

    /// Sets or clears a device's push token.
    fn set_push_token(
        &self,
        space: &SpaceId,
        device: &DeviceId,
        platform: u64,
        token: Option<&[u8]>,
    ) -> StoreResult<()>;

    /// Creates a mailbox. [`StoreError::Exists`] if the id exists or has a
    /// tombstone.
    fn mailbox_create(&self, id: &[u8; 16], purpose: u64, expires_at: u64) -> StoreResult<()>;

    /// A mailbox's metadata.
    fn mailbox(&self, id: &[u8; 16]) -> StoreResult<Option<MailboxInfo>>;

    /// Writes a slot once. [`StoreError::Exists`] if it was written.
    fn mailbox_post(&self, id: &[u8; 16], slot: u64, bytes: &[u8]) -> StoreResult<()>;

    /// Reads a slot.
    fn mailbox_fetch(&self, id: &[u8; 16], slot: u64) -> StoreResult<Option<Vec<u8>>>;

    /// Deletes a mailbox's slots and leaves a tombstone until it expires.
    fn mailbox_close(&self, id: &[u8; 16]) -> StoreResult<()>;

    /// Reserves a nameplate number. [`StoreError::Exists`] if in use.
    fn nameplate_insert(&self, number: u64, mailbox: &[u8; 16], expires_at: u64)
    -> StoreResult<()>;

    /// Claims and frees a nameplate, returning its mailbox id and expiry.
    fn nameplate_take(&self, number: u64) -> StoreResult<Option<([u8; 16], u64)>>;

    /// Number of nameplates in use.
    fn nameplate_count(&self) -> StoreResult<u64>;

    /// Deletes expired mailboxes and nameplates, spaces past their deletion
    /// grace period, and stale incomplete uploads.
    fn purge(&self, policy: PurgePolicy) -> StoreResult<()>;

    /// Whether the space has any envelope for `document` (an indexed
    /// lookup).
    fn has_document(&self, space: &SpaceId, document: &DocumentId) -> StoreResult<bool>;

    /// Number of distinct documents with envelopes in the space.
    fn document_count(&self, space: &SpaceId) -> StoreResult<u64>;

    /// Open mailboxes and the bytes stored in all mailbox slots.
    fn mailbox_usage(&self) -> StoreResult<(u64, u64)>;
}

#[cfg(test)]
pub(crate) mod tests {
    //! Tests every store implementation must pass.

    use super::*;
    use crate::state::SpaceState;

    fn state(head: u64) -> SpaceState {
        SpaceState {
            head_seq: head,
            head_hash: [head as u8; 32],
            epoch: 0,
            epoch_key_id: [0; 32],
            epoch_started_seq: 0,
            access: vec![],
            proposals: vec![],
            self_removed: None,
            deleted_at: None,
        }
    }

    fn entry(seq: u64) -> StoredEntry {
        StoredEntry {
            seq,
            header_bytes: vec![seq as u8; 10],
            signature: [1; 64],
            body: vec![2; 5],
            wraps_bytes: if seq == 0 { Some(vec![3; 4]) } else { None },
            received_at: 100 + seq,
        }
    }

    pub(crate) fn exercise(store: &dyn Store) {
        let s = [1u8; 16];
        assert_eq!(store.space_state(&s).unwrap(), None);
        store.create_space(&s, &entry(0), &state(0)).unwrap();
        assert_eq!(
            store.create_space(&s, &entry(0), &state(0)),
            Err(StoreError::Exists)
        );
        assert_eq!(store.space_state(&s).unwrap(), Some(state(0)));

        // Compare-and-swap on the head.
        store.append_entry(&s, &entry(1), &state(1)).unwrap();
        assert_eq!(
            store.append_entry(&s, &entry(1), &state(1)),
            Err(StoreError::Conflict)
        );
        assert_eq!(
            store.append_entry(&s, &entry(3), &state(3)),
            Err(StoreError::Conflict)
        );
        store.append_entry(&s, &entry(2), &state(2)).unwrap();
        let got = store.entries(&s, 1, 10).unwrap();
        assert_eq!(got, vec![entry(1), entry(2)]);
        assert_eq!(store.entries(&s, 0, 1).unwrap(), vec![entry(0)]);

        // Envelopes: cursors are space-wide and increasing.
        let d1 = [0xd1; 16];
        let d2 = [0xd2; 16];
        let dev = [9; 16];
        let put = |doc, seq, bytes: &[u8]| {
            store
                .put_envelope(
                    &s,
                    &NewEnvelope {
                        document_id: doc,
                        sender: dev,
                        device_seq: seq,
                        received_at: 7,
                        bytes,
                    },
                )
                .unwrap()
        };
        assert_eq!(put(d1, 1, b"a"), 1);
        assert_eq!(put(d2, 2, b"bb"), 2);
        assert_eq!(put(d1, 3, b"ccc"), 3);
        assert_eq!(store.max_device_seq(&s, &dev).unwrap(), 3);
        assert_eq!(store.max_device_seq(&s, &[8; 16]).unwrap(), 0);
        let e = store.envelopes(&s, &d1, 0, 10).unwrap();
        assert_eq!(e.iter().map(|e| e.cursor).collect::<Vec<_>>(), vec![1, 3]);
        assert_eq!(store.envelopes(&s, &d1, 1, 10).unwrap()[0].bytes, b"ccc");
        assert_eq!(store.envelopes(&s, &d1, 0, 1).unwrap().len(), 1);
        assert_eq!(store.documents(&s, 0).unwrap(), (vec![(d1, 3), (d2, 2)], 3));
        assert_eq!(store.documents(&s, 2).unwrap(), (vec![(d1, 3)], 3));
        let (docs, latest) = store.documents(&s, 0).unwrap();
        assert!(docs.iter().all(|(_, c)| *c <= latest));
        assert_eq!(store.documents(&s, 3).unwrap(), (vec![], 3));
        assert_eq!(store.latest_cursor(&s).unwrap(), 3);
        assert!(store.has_document(&s, &d1).unwrap());
        assert!(!store.has_document(&s, &[0xd3; 16]).unwrap());
        assert_eq!(store.document_count(&s).unwrap(), 2);

        // Media.
        let addr = [0xaa; 32];
        assert_eq!(store.media_status(&s, &addr).unwrap(), None);
        store.media_start(&s, &addr, 6, 1).unwrap();
        store.media_append(&s, &addr, b"abc", 1).unwrap();
        store.media_append(&s, &addr, b"def", 1).unwrap();
        assert_eq!(
            store.media_status(&s, &addr).unwrap(),
            Some(MediaStatus {
                total: 6,
                received: 6,
                complete: false
            })
        );
        assert_eq!(
            store.media_hash(&s, &addr).unwrap(),
            crate::wire::sha256(b"abcdef")
        );
        store.media_complete(&s, &addr).unwrap();
        assert_eq!(store.media_read(&s, &addr, 2, 3).unwrap(), b"cde");
        assert_eq!(store.media_read(&s, &addr, 4, 100).unwrap(), b"ef");
        let used = store.bytes_used(&s).unwrap();
        let log: u64 = (0..3).map(|i| entry(i).size()).sum();
        assert_eq!(used, log + 6 + 6);
        let other = [0xbb; 32];
        store.media_start(&s, &other, 10, 1).unwrap();
        store.media_append(&s, &other, b"xy", 1).unwrap();
        store.media_discard(&s, &other).unwrap();
        assert_eq!(store.media_status(&s, &other).unwrap(), None);
        assert_eq!(store.bytes_used(&s).unwrap(), used);

        store.set_push_token(&s, &dev, 1, Some(b"token")).unwrap();
        store.set_push_token(&s, &dev, 1, None).unwrap();

        // Mailboxes.
        let m = [5u8; 16];
        store.mailbox_create(&m, 1, 600).unwrap();
        assert_eq!(store.mailbox_create(&m, 1, 600), Err(StoreError::Exists));
        store.mailbox_post(&m, 0, b"hi").unwrap();
        assert_eq!(store.mailbox_post(&m, 0, b"again"), Err(StoreError::Exists));
        assert_eq!(store.mailbox_fetch(&m, 0).unwrap(), Some(b"hi".to_vec()));
        assert_eq!(store.mailbox_fetch(&m, 1).unwrap(), None);
        assert_eq!(store.mailbox_usage().unwrap(), (1, 2));
        store.mailbox_close(&m).unwrap();
        assert_eq!(store.mailbox_usage().unwrap(), (0, 0));
        assert!(store.mailbox(&m).unwrap().unwrap().closed);
        assert_eq!(store.mailbox_fetch(&m, 0).unwrap(), None);
        assert_eq!(store.mailbox_create(&m, 1, 600), Err(StoreError::Exists));

        store.nameplate_insert(123, &m, 600).unwrap();
        assert_eq!(
            store.nameplate_insert(123, &m, 600),
            Err(StoreError::Exists)
        );
        assert_eq!(store.nameplate_count().unwrap(), 1);
        assert_eq!(store.nameplate_take(123).unwrap(), Some((m, 600)));
        assert_eq!(store.nameplate_take(123).unwrap(), None);

        // Purge: expired mailboxes and deleted spaces.
        let mut deleted = state(2);
        deleted.deleted_at = Some(50);
        store.append_entry(&s, &entry(3), &deleted).unwrap();
        store
            .purge(PurgePolicy {
                now: 601,
                deleted_before: 49,
                stale_uploads_before: 0,
            })
            .unwrap();
        assert!(store.space_state(&s).unwrap().is_some());
        assert_eq!(store.mailbox(&m).unwrap(), None);
        store
            .purge(PurgePolicy {
                now: 601,
                deleted_before: 50,
                stale_uploads_before: 0,
            })
            .unwrap();
        assert_eq!(store.space_state(&s).unwrap(), None);
        assert!(store.entries(&s, 0, 10).unwrap().is_empty());
        assert!(store.envelopes(&s, &d1, 0, 10).unwrap().is_empty());
        assert_eq!(store.media_status(&s, &addr).unwrap(), None);
        assert_eq!(store.bytes_used(&s).unwrap(), 0);
    }

    #[test]
    fn memory_store() {
        exercise(&MemoryStore::new());
    }

    #[test]
    fn sqlite_store() {
        exercise(&SqliteStore::open_in_memory().unwrap());
    }

    /// The database refuses a second envelope with the same sender and
    /// device seq, whatever the service checked.
    #[test]
    fn sqlite_device_seq_is_unique() {
        let store = SqliteStore::open_in_memory().unwrap();
        let s = [3u8; 16];
        store.create_space(&s, &entry(0), &state(0)).unwrap();
        let env = |doc| NewEnvelope {
            document_id: doc,
            sender: [9; 16],
            device_seq: 1,
            received_at: 1,
            bytes: b"x",
        };
        store.put_envelope(&s, &env([1; 16])).unwrap();
        assert!(matches!(
            store.put_envelope(&s, &env([2; 16])),
            Err(StoreError::Backend(_))
        ));
        assert_eq!(store.latest_cursor(&s).unwrap(), 1);
    }

    #[test]
    fn sqlite_store_persists_across_reopen() {
        let dir = std::env::temp_dir().join(format!(
            "bello-server-test-{}-{}",
            std::process::id(),
            crate::clock::unix_now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.sqlite");
        let s = [2u8; 16];
        {
            let store = SqliteStore::open(&path).unwrap();
            store.create_space(&s, &entry(0), &state(0)).unwrap();
            store.mailbox_create(&[1; 16], 2, 1000).unwrap();
        }
        let store = SqliteStore::open(&path).unwrap();
        assert_eq!(store.space_state(&s).unwrap(), Some(state(0)));
        assert!(store.mailbox(&[1; 16]).unwrap().is_some());
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
