// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Peer ids, sessions and the single-writer lock (data model, "Peer binding
//! and attribution" and "How the core uses Loro").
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
//! write a space's local store at a time: [`SpaceStore`] holds an exclusive
//! file lock for as long as it is open.
//!
//! Loro reserves some peer ids for its own use; [`is_reserved`] lists them,
//! and a session whose peer would be reserved is skipped.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::ids::{DeviceKeyId, DocumentId, SpaceId};

/// The hash label for peer derivation (encryption wire format section 4.4).
/// `bello_crypto::hash::crdt_peer` computes the same value; a test checks
/// that they agree.
pub const CRDT_PEER_LABEL: &str = "bello/crdt-peer/v1";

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
    /// [`first_usable_session`] or [`SpaceStore::begin_session`]; this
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

/// The peer id for `session`, whether or not it is reserved.
pub fn derive_peer(
    space: &SpaceId,
    document: &DocumentId,
    device: &DeviceKeyId,
    session: u64,
) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(CRDT_PEER_LABEL.as_bytes());
    hasher.update([0x00]);
    hasher.update(space.as_bytes());
    hasher.update(document.as_bytes());
    hasher.update(device.as_bytes());
    hasher.update(session.to_be_bytes());
    let digest = hasher.finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(first)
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

/// Why a space's local store couldn't be opened or a session started.
#[derive(Debug)]
#[non_exhaustive]
pub enum StoreError {
    /// Another process (or another handle in this one) holds the write lock.
    Locked,
    /// A session record exists but isn't valid, so the store can't prove
    /// which sessions were used. The caller must recover the store before
    /// writing (data model, "Peer binding and attribution").
    CorruptSession(DocumentId),
    /// The session counter can't advance.
    SessionsExhausted(DocumentId),
    /// [`SpaceStore::end_session`] was called for a session that isn't the
    /// document's open session.
    NotOpen(DocumentId),
    /// A filesystem error.
    Io(io::Error),
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StoreError::Locked => f.write_str("another writer holds the space store lock"),
            StoreError::CorruptSession(doc) => write!(f, "session record for {doc} is corrupt"),
            StoreError::SessionsExhausted(doc) => write!(f, "sessions for {doc} are exhausted"),
            StoreError::NotOpen(doc) => write!(f, "no such open session for {doc}"),
            StoreError::Io(e) => write!(f, "space store I/O error: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        StoreError::Io(e)
    }
}

const LOCK_FILE: &str = "write.lock";
const SESSION_DIR: &str = "sessions";
const SESSION_MAGIC: &[u8; 4] = b"BSE1";
const OPEN: u8 = 0;
const CLEAN: u8 = 1;

/// The writable local store of one space: the directory that holds its
/// documents' working copies, with an exclusive lock held while open.
///
/// This chunk stores only the session records; the encrypted working copies
/// arrive with local storage (encryption chunk 11 and data model chunk D12).
/// App extensions, widgets and second windows never open a `SpaceStore`;
/// they read only, or go through the process that holds it.
#[derive(Debug)]
pub struct SpaceStore {
    dir: PathBuf,
    // Held for the lock; released when dropped.
    _lock: File,
}

/// A session in progress: the session number and its peer id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    /// The document's session counter.
    pub session: u64,
    /// The peer id derived from it.
    pub peer: PeerId,
}

impl SpaceStore {
    /// Opens the store in `dir`, creating it if needed, and takes the
    /// exclusive write lock. Fails with [`StoreError::Locked`] if another
    /// writer holds it.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(dir.join(SESSION_DIR))?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(LOCK_FILE))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(StoreError::Locked),
            Err(TryLockError::Error(e)) => return Err(StoreError::Io(e)),
        }
        Ok(Self { dir, _lock: lock })
    }

    /// Starts writing to a document: reuses the last session if the store
    /// recorded a clean shutdown, otherwise moves to the next session, then
    /// skips sessions whose peer id is reserved. The session is recorded as
    /// open, durably, before this returns, so it is persisted before the
    /// first commit.
    pub fn begin_session(
        &self,
        space: &SpaceId,
        document: &DocumentId,
        device: &DeviceKeyId,
    ) -> Result<Session, StoreError> {
        let from = match self.read_record(document)? {
            None => 0,
            Some((session, CLEAN)) => session,
            Some((session, _)) => session
                .checked_add(1)
                .ok_or(StoreError::SessionsExhausted(*document))?,
        };
        // A reserved peer lands in the top 256 of 2^64 values, so the
        // session counter can't realistically run out while skipping.
        let (session, peer) = first_usable_session(space, document, device, from);
        self.write_record(document, session, OPEN)?;
        Ok(Session { session, peer })
    }

    /// Records a clean shutdown of the document's session. Call only after
    /// every commit of the session is persisted; the next
    /// [`begin_session`](Self::begin_session) then reuses it. Fails with
    /// [`StoreError::NotOpen`] unless the record holds this session, open.
    pub fn end_session(&self, document: &DocumentId, session: &Session) -> Result<(), StoreError> {
        match self.read_record(document)? {
            Some((s, OPEN)) if s == session.session => {
                self.write_record(document, session.session, CLEAN)
            }
            _ => Err(StoreError::NotOpen(*document)),
        }
    }

    fn record_path(&self, document: &DocumentId) -> PathBuf {
        self.dir.join(SESSION_DIR).join(document.to_hex())
    }

    fn read_record(&self, document: &DocumentId) -> Result<Option<(u64, u8)>, StoreError> {
        let bytes = match fs::read(self.record_path(document)) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let corrupt = || StoreError::CorruptSession(*document);
        let (magic, rest) = bytes.split_first_chunk::<4>().ok_or_else(corrupt)?;
        let (session, rest) = rest.split_first_chunk::<8>().ok_or_else(corrupt)?;
        let ([state], true) = (rest, magic == SESSION_MAGIC) else {
            return Err(corrupt());
        };
        if *state != OPEN && *state != CLEAN {
            return Err(corrupt());
        }
        Ok(Some((u64::from_be_bytes(*session), *state)))
    }

    fn write_record(
        &self,
        document: &DocumentId,
        session: u64,
        state: u8,
    ) -> Result<(), StoreError> {
        let path = self.record_path(document);
        let tmp = path.with_extension("tmp");
        let mut record = Vec::with_capacity(13);
        record.extend_from_slice(SESSION_MAGIC);
        record.extend_from_slice(&session.to_be_bytes());
        record.push(state);
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&record)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        sync_dir(&self.dir.join(SESSION_DIR));
        Ok(())
    }
}

/// Makes a rename durable where the platform allows opening a directory.
fn sync_dir(dir: &Path) {
    // Opening a directory as a file works on Unix-like systems; elsewhere the
    // rename is durable once the file itself is synced, so a failure here is
    // not an error.
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> (SpaceId, DocumentId, DeviceKeyId) {
        (SpaceId([1; 16]), DocumentId([2; 16]), DeviceKeyId([3; 16]))
    }

    #[test]
    fn derivation_is_the_labelled_hash() {
        let (space, doc, device) = ids();
        let mut input = Vec::new();
        input.extend_from_slice(b"bello/crdt-peer/v1\0");
        input.extend_from_slice(&[1; 16]);
        input.extend_from_slice(&[2; 16]);
        input.extend_from_slice(&[3; 16]);
        input.extend_from_slice(&5u64.to_be_bytes());
        let digest = Sha256::digest(&input);
        let expected = u64::from_be_bytes(digest[..8].try_into().unwrap());
        assert_eq!(derive_peer(&space, &doc, &device, 5), expected);
        assert_ne!(
            derive_peer(&space, &doc, &device, 5),
            derive_peer(&space, &doc, &device, 6)
        );
    }

    #[test]
    fn matches_bello_crypto() {
        let (space, doc, device) = ids();
        for session in [0, 1, 7, u64::MAX] {
            assert_eq!(
                derive_peer(&space, &doc, &device, session),
                bello_crypto::hash::crdt_peer(
                    &bello_crypto::SpaceId(space.0),
                    &bello_crypto::DocumentId(doc.0),
                    &bello_crypto::KeyId(device.0),
                    session,
                )
            );
        }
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

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bello-model-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn sessions_advance_after_an_unclean_shutdown() {
        let dir = temp_dir("sessions");
        let (space, doc, device) = ids();
        {
            let store = SpaceStore::open(&dir).unwrap();
            let s0 = store.begin_session(&space, &doc, &device).unwrap();
            assert_eq!(s0.session, 0);
            assert_eq!(s0.peer.0, derive_peer(&space, &doc, &device, 0));
            store.end_session(&doc, &s0).unwrap();
            // Clean shutdown: the session is reused.
            let again = store.begin_session(&space, &doc, &device).unwrap();
            assert_eq!(again, s0);
            // Ending a session twice, or a session that isn't open, fails.
            store.end_session(&doc, &again).unwrap();
            assert!(matches!(
                store.end_session(&doc, &again),
                Err(StoreError::NotOpen(_))
            ));
            let again = store.begin_session(&space, &doc, &device).unwrap();
            let stale = Session {
                session: 5,
                peer: again.peer,
            };
            assert!(matches!(
                store.end_session(&doc, &stale),
                Err(StoreError::NotOpen(_))
            ));
            // No end_session: an unclean shutdown.
        }
        let store = SpaceStore::open(&dir).unwrap();
        let s1 = store.begin_session(&space, &doc, &device).unwrap();
        assert_eq!(s1.session, 1);
        // Another document starts at 0.
        let other = store
            .begin_session(&space, &DocumentId([9; 16]), &device)
            .unwrap();
        assert_eq!(other.session, 0);
        drop(store);
        fs::write(dir.join(SESSION_DIR).join(doc.to_hex()), b"junk").unwrap();
        let store = SpaceStore::open(&dir).unwrap();
        assert!(matches!(
            store.begin_session(&space, &doc, &device),
            Err(StoreError::CorruptSession(_))
        ));
        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn one_writer_at_a_time() {
        let dir = temp_dir("lock");
        let first = SpaceStore::open(&dir).unwrap();
        assert!(matches!(SpaceStore::open(&dir), Err(StoreError::Locked)));
        drop(first);
        assert!(SpaceStore::open(&dir).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}
