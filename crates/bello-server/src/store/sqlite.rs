// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! SQLite store (bundled SQLite, WAL mode).
//!
//! Media blobs are kept as their upload parts, so no blob is ever held in
//! memory whole: hashing and ranged reads walk the parts in order.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use super::{
    MailboxInfo, MediaStatus, NewEnvelope, PurgePolicy, Store, StoreError, StoreResult,
    StoredEntry, StoredEnvelope,
};
use crate::state::SpaceState;
use crate::wire::{DeviceId, DocumentId, Hash32, SpaceId};

const SCHEMA: &str = "
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS spaces (
    space_id BLOB PRIMARY KEY,
    state BLOB NOT NULL,
    deleted_at INTEGER,
    bytes_used INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS log_entries (
    space_id BLOB NOT NULL REFERENCES spaces(space_id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    header BLOB NOT NULL,
    signature BLOB NOT NULL,
    body BLOB NOT NULL,
    wraps BLOB,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (space_id, seq)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS envelopes (
    space_id BLOB NOT NULL REFERENCES spaces(space_id) ON DELETE CASCADE,
    cursor INTEGER NOT NULL,
    document_id BLOB NOT NULL,
    sender BLOB NOT NULL,
    device_seq INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    bytes BLOB NOT NULL,
    PRIMARY KEY (space_id, cursor)
);
CREATE INDEX IF NOT EXISTS envelopes_by_document ON envelopes (space_id, document_id, cursor);
CREATE UNIQUE INDEX IF NOT EXISTS envelopes_by_sender ON envelopes (space_id, sender, device_seq);
CREATE TABLE IF NOT EXISTS media (
    space_id BLOB NOT NULL REFERENCES spaces(space_id) ON DELETE CASCADE,
    address BLOB NOT NULL,
    total INTEGER NOT NULL,
    received INTEGER NOT NULL,
    complete INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (space_id, address)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS media_parts (
    space_id BLOB NOT NULL,
    address BLOB NOT NULL,
    offset INTEGER NOT NULL,
    bytes BLOB NOT NULL,
    PRIMARY KEY (space_id, address, offset),
    FOREIGN KEY (space_id, address) REFERENCES media(space_id, address) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS push_tokens (
    space_id BLOB NOT NULL REFERENCES spaces(space_id) ON DELETE CASCADE,
    device_id BLOB NOT NULL,
    platform INTEGER NOT NULL,
    token BLOB NOT NULL,
    PRIMARY KEY (space_id, device_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mailboxes (
    id BLOB PRIMARY KEY,
    purpose INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    closed INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mailbox_slots (
    id BLOB NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    slot INTEGER NOT NULL,
    bytes BLOB NOT NULL,
    PRIMARY KEY (id, slot)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mailbox_totals (
    id INTEGER PRIMARY KEY CHECK (id = 0),
    open INTEGER NOT NULL,
    bytes INTEGER NOT NULL
);
INSERT OR IGNORE INTO mailbox_totals (id, open, bytes) VALUES (0, 0, 0);
CREATE TABLE IF NOT EXISTS nameplates (
    number INTEGER PRIMARY KEY,
    mailbox_id BLOB NOT NULL,
    expires_at INTEGER NOT NULL
);
";

/// A store in one SQLite database file.
///
/// One connection behind one mutex serialises every call. Long calls,
/// hashing a large media blob on completion and the periodic purge, hold it
/// for their whole run; that is acceptable for version 1 and a connection
/// pool is the upgrade path.
pub struct SqliteStore(Mutex<Connection>);

fn be(e: rusqlite::Error) -> StoreError {
    // The SQLite message names the failing operation or constraint; it
    // never includes bound values.
    StoreError::Backend(e.to_string())
}

/// SQLite integers are signed; every value stored here fits in i64.
fn int(v: u64) -> StoreResult<i64> {
    i64::try_from(v).map_err(|_| StoreError::Backend("integer out of range".into()))
}

fn uint(v: i64) -> u64 {
    v.max(0) as u64
}

fn fixed<const N: usize>(v: Vec<u8>) -> StoreResult<[u8; N]> {
    v.try_into()
        .map_err(|_| StoreError::Backend("stored value has the wrong length".into()))
}

fn add_bytes(conn: &Connection, space: &SpaceId, delta: i64) -> StoreResult<()> {
    conn.execute(
        "UPDATE spaces SET bytes_used = bytes_used + ?2 WHERE space_id = ?1",
        params![space.as_slice(), delta],
    )
    .map_err(be)?;
    Ok(())
}

impl SqliteStore {
    /// Opens or creates a database file.
    pub fn open(path: &Path) -> StoreResult<Self> {
        let conn = Connection::open(path).map_err(be)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(be)?;
        // FULL: with WAL, NORMAL can lose the last commits on power loss,
        // which would move a log head backwards and fork the log for
        // devices that already saw the lost entries.
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(be)?;
        Self::init(conn)
    }

    /// A private in-memory database, for tests.
    pub fn open_in_memory() -> StoreResult<Self> {
        Self::init(Connection::open_in_memory().map_err(be)?)
    }

    fn init(conn: Connection) -> StoreResult<Self> {
        conn.execute_batch(SCHEMA).map_err(be)?;
        recount_mailboxes(&conn)?;
        Ok(Self(Mutex::new(conn)))
    }

    fn lock(&self) -> StoreResult<MutexGuard<'_, Connection>> {
        self.0
            .lock()
            .map_err(|_| StoreError::Backend("lock poisoned".into()))
    }
}

impl Store for SqliteStore {
    fn create_space(
        &self,
        space: &SpaceId,
        genesis: &StoredEntry,
        state: &SpaceState,
    ) -> StoreResult<()> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(be)?;
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO spaces (space_id, state, deleted_at, bytes_used) VALUES (?1, ?2, NULL, ?3)",
                params![space.as_slice(), state.encode(), int(genesis.size())?],
            )
            .map_err(be)?;
        if inserted == 0 {
            return Err(StoreError::Exists);
        }
        insert_entry(&tx, space, genesis)?;
        tx.commit().map_err(be)
    }

    fn space_state(&self, space: &SpaceId) -> StoreResult<Option<SpaceState>> {
        let conn = self.lock()?;
        let bytes: Option<Vec<u8>> = conn
            .query_row(
                "SELECT state FROM spaces WHERE space_id = ?1",
                params![space.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(be)?;
        bytes
            .map(|b| {
                SpaceState::decode(&b)
                    .map_err(|e| StoreError::Backend(format!("stored state: {}", e.0)))
            })
            .transpose()
    }

    fn append_entry(
        &self,
        space: &SpaceId,
        entry: &StoredEntry,
        state: &SpaceState,
    ) -> StoreResult<()> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(be)?;
        let head: Option<i64> = tx
            .query_row(
                "SELECT MAX(seq) FROM log_entries WHERE space_id = ?1",
                params![space.as_slice()],
                |r| r.get(0),
            )
            .map_err(be)?;
        if head.map(|h| uint(h) + 1) != Some(entry.seq) {
            return Err(StoreError::Conflict);
        }
        insert_entry(&tx, space, entry)?;
        tx.execute(
            "UPDATE spaces SET state = ?2, deleted_at = ?3, bytes_used = bytes_used + ?4 WHERE space_id = ?1",
            params![
                space.as_slice(),
                state.encode(),
                state.deleted_at.map(int).transpose()?,
                int(entry.size())?
            ],
        )
        .map_err(be)?;
        tx.commit().map_err(be)
    }

    fn entries(
        &self,
        space: &SpaceId,
        from_seq: u64,
        limit: usize,
    ) -> StoreResult<Vec<StoredEntry>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT seq, header, signature, body, wraps, received_at FROM log_entries
                 WHERE space_id = ?1 AND seq >= ?2 ORDER BY seq LIMIT ?3",
            )
            .map_err(be)?;
        let rows = stmt
            .query_map(
                params![space.as_slice(), int(from_seq)?, int(limit as u64)?],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Option<Vec<u8>>>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                },
            )
            .map_err(be)?;
        let mut out = Vec::new();
        for row in rows {
            let (seq, header_bytes, signature, body, wraps_bytes, received_at) = row.map_err(be)?;
            out.push(StoredEntry {
                seq: uint(seq),
                header_bytes,
                signature: fixed(signature)?,
                body,
                wraps_bytes,
                received_at: uint(received_at),
            });
        }
        Ok(out)
    }

    fn max_device_seq(&self, space: &SpaceId, device: &DeviceId) -> StoreResult<u64> {
        let conn = self.lock()?;
        let max: Option<i64> = conn
            .query_row(
                "SELECT MAX(device_seq) FROM envelopes WHERE space_id = ?1 AND sender = ?2",
                params![space.as_slice(), device.as_slice()],
                |r| r.get(0),
            )
            .map_err(be)?;
        Ok(max.map_or(0, uint))
    }

    fn put_envelope(&self, space: &SpaceId, env: &NewEnvelope<'_>) -> StoreResult<u64> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(be)?;
        let last: Option<i64> = tx
            .query_row(
                "SELECT MAX(cursor) FROM envelopes WHERE space_id = ?1",
                params![space.as_slice()],
                |r| r.get(0),
            )
            .map_err(be)?;
        let cursor = last.map_or(1, |c| uint(c) + 1);
        tx.execute(
            "INSERT INTO envelopes (space_id, cursor, document_id, sender, device_seq, received_at, bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                space.as_slice(),
                int(cursor)?,
                env.document_id.as_slice(),
                env.sender.as_slice(),
                int(env.device_seq)?,
                int(env.received_at)?,
                env.bytes
            ],
        )
        .map_err(be)?;
        add_bytes(&tx, space, env.bytes.len() as i64)?;
        tx.commit().map_err(be)?;
        Ok(cursor)
    }

    fn envelopes(
        &self,
        space: &SpaceId,
        document: &DocumentId,
        after: u64,
        limit: usize,
    ) -> StoreResult<Vec<StoredEnvelope>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT cursor, received_at, bytes FROM envelopes
                 WHERE space_id = ?1 AND document_id = ?2 AND cursor > ?3 ORDER BY cursor LIMIT ?4",
            )
            .map_err(be)?;
        let rows = stmt
            .query_map(
                params![
                    space.as_slice(),
                    document.as_slice(),
                    int(after)?,
                    int(limit as u64)?
                ],
                |r| {
                    Ok(StoredEnvelope {
                        cursor: uint(r.get(0)?),
                        received_at: uint(r.get(1)?),
                        bytes: r.get(2)?,
                    })
                },
            )
            .map_err(be)?;
        rows.collect::<Result<_, _>>().map_err(be)
    }

    fn documents(&self, space: &SpaceId, after: u64) -> StoreResult<(Vec<(DocumentId, u64)>, u64)> {
        // One lock and a bound on the cursor, so the list and the latest
        // cursor describe the same moment.
        let conn = self.lock()?;
        let latest = latest_cursor(&conn, space)?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT document_id, MAX(cursor) FROM envelopes
                 WHERE space_id = ?1 AND cursor > ?2 AND cursor <= ?3
                 GROUP BY document_id ORDER BY document_id",
            )
            .map_err(be)?;
        let rows = stmt
            .query_map(params![space.as_slice(), int(after)?, int(latest)?], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
            })
            .map_err(be)?;
        let mut docs = Vec::new();
        for row in rows {
            let (d, c) = row.map_err(be)?;
            docs.push((fixed(d)?, uint(c)));
        }
        Ok((docs, latest))
    }

    fn latest_cursor(&self, space: &SpaceId) -> StoreResult<u64> {
        latest_cursor(&*self.lock()?, space)
    }

    fn bytes_used(&self, space: &SpaceId) -> StoreResult<u64> {
        let conn = self.lock()?;
        let used: Option<i64> = conn
            .query_row(
                "SELECT bytes_used FROM spaces WHERE space_id = ?1",
                params![space.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(be)?;
        Ok(used.map_or(0, uint))
    }

    fn media_status(&self, space: &SpaceId, address: &Hash32) -> StoreResult<Option<MediaStatus>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT total, received, complete FROM media WHERE space_id = ?1 AND address = ?2",
            params![space.as_slice(), address.as_slice()],
            |r| {
                Ok(MediaStatus {
                    total: uint(r.get(0)?),
                    received: uint(r.get(1)?),
                    complete: r.get::<_, i64>(2)? != 0,
                })
            },
        )
        .optional()
        .map_err(be)
    }

    fn media_start(
        &self,
        space: &SpaceId,
        address: &Hash32,
        total: u64,
        now: u64,
    ) -> StoreResult<()> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(be)?;
        discard(&tx, space, address)?;
        tx.execute(
            "INSERT INTO media (space_id, address, total, received, complete, updated_at)
             VALUES (?1, ?2, ?3, 0, 0, ?4)",
            params![space.as_slice(), address.as_slice(), int(total)?, int(now)?],
        )
        .map_err(be)?;
        tx.commit().map_err(be)
    }

    fn media_append(
        &self,
        space: &SpaceId,
        address: &Hash32,
        bytes: &[u8],
        now: u64,
    ) -> StoreResult<()> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(be)?;
        let received: i64 = tx
            .query_row(
                "SELECT received FROM media WHERE space_id = ?1 AND address = ?2",
                params![space.as_slice(), address.as_slice()],
                |r| r.get(0),
            )
            .map_err(be)?;
        tx.execute(
            "INSERT INTO media_parts (space_id, address, offset, bytes) VALUES (?1, ?2, ?3, ?4)",
            params![space.as_slice(), address.as_slice(), received, bytes],
        )
        .map_err(be)?;
        tx.execute(
            "UPDATE media SET received = received + ?3, updated_at = ?4 WHERE space_id = ?1 AND address = ?2",
            params![
                space.as_slice(),
                address.as_slice(),
                bytes.len() as i64,
                int(now)?
            ],
        )
        .map_err(be)?;
        add_bytes(&tx, space, bytes.len() as i64)?;
        tx.commit().map_err(be)
    }

    fn media_hash(&self, space: &SpaceId, address: &Hash32) -> StoreResult<Hash32> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT bytes FROM media_parts WHERE space_id = ?1 AND address = ?2 ORDER BY offset",
            )
            .map_err(be)?;
        let mut rows = stmt
            .query(params![space.as_slice(), address.as_slice()])
            .map_err(be)?;
        let mut h = Sha256::new();
        while let Some(row) = rows.next().map_err(be)? {
            let part = row
                .get_ref(0)
                .map_err(be)?
                .as_blob()
                .map_err(|e| be(e.into()))?;
            h.update(part);
        }
        Ok(h.finalize().into())
    }

    fn media_complete(&self, space: &SpaceId, address: &Hash32) -> StoreResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE media SET complete = 1 WHERE space_id = ?1 AND address = ?2",
            params![space.as_slice(), address.as_slice()],
        )
        .map_err(be)?;
        Ok(())
    }

    fn media_discard(&self, space: &SpaceId, address: &Hash32) -> StoreResult<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(be)?;
        discard(&tx, space, address)?;
        tx.commit().map_err(be)
    }

    fn media_read(
        &self,
        space: &SpaceId,
        address: &Hash32,
        offset: u64,
        len: u64,
    ) -> StoreResult<Vec<u8>> {
        let conn = self.lock()?;
        let end = offset.saturating_add(len);
        // Parts overlapping [offset, end): start before `end`, and the last
        // part starting at or before `offset`.
        let mut stmt = conn
            .prepare_cached(
                "SELECT offset, bytes FROM media_parts WHERE space_id = ?1 AND address = ?2
                 AND offset < ?4 AND offset >= COALESCE(
                    (SELECT MAX(offset) FROM media_parts WHERE space_id = ?1 AND address = ?2 AND offset <= ?3), 0)
                 ORDER BY offset",
            )
            .map_err(be)?;
        let mut rows = stmt
            .query(params![
                space.as_slice(),
                address.as_slice(),
                int(offset)?,
                int(end.min(i64::MAX as u64))?
            ])
            .map_err(be)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(be)? {
            let start = uint(row.get(0).map_err(be)?);
            let part = row
                .get_ref(1)
                .map_err(be)?
                .as_blob()
                .map_err(|e| be(e.into()))?;
            let part_end = start + part.len() as u64;
            let from = offset.max(start);
            let to = end.min(part_end);
            if from < to {
                out.extend_from_slice(&part[(from - start) as usize..(to - start) as usize]);
            }
        }
        Ok(out)
    }

    fn set_push_token(
        &self,
        space: &SpaceId,
        device: &DeviceId,
        platform: u64,
        token: Option<&[u8]>,
    ) -> StoreResult<()> {
        let conn = self.lock()?;
        match token {
            Some(t) => conn.execute(
                "INSERT INTO push_tokens (space_id, device_id, platform, token) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (space_id, device_id) DO UPDATE SET platform = ?3, token = ?4",
                params![space.as_slice(), device.as_slice(), int(platform)?, t],
            ),
            None => conn.execute(
                "DELETE FROM push_tokens WHERE space_id = ?1 AND device_id = ?2",
                params![space.as_slice(), device.as_slice()],
            ),
        }
        .map_err(be)?;
        Ok(())
    }

    fn mailbox_create(&self, id: &[u8; 16], purpose: u64, expires_at: u64) -> StoreResult<()> {
        let conn = self.lock()?;
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO mailboxes (id, purpose, expires_at, closed) VALUES (?1, ?2, ?3, 0)",
                params![id.as_slice(), int(purpose)?, int(expires_at)?],
            )
            .map_err(be)?;
        if n == 0 {
            return Err(StoreError::Exists);
        }
        conn.execute("UPDATE mailbox_totals SET open = open + 1", [])
            .map_err(be)?;
        Ok(())
    }

    fn mailbox(&self, id: &[u8; 16]) -> StoreResult<Option<MailboxInfo>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT purpose, expires_at, closed FROM mailboxes WHERE id = ?1",
            params![id.as_slice()],
            |r| {
                Ok(MailboxInfo {
                    purpose: uint(r.get(0)?),
                    expires_at: uint(r.get(1)?),
                    closed: r.get::<_, i64>(2)? != 0,
                })
            },
        )
        .optional()
        .map_err(be)
    }

    fn mailbox_post(&self, id: &[u8; 16], slot: u64, bytes: &[u8]) -> StoreResult<()> {
        let conn = self.lock()?;
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO mailbox_slots (id, slot, bytes) VALUES (?1, ?2, ?3)",
                params![id.as_slice(), int(slot)?, bytes],
            )
            .map_err(be)?;
        if n == 0 {
            return Err(StoreError::Exists);
        }
        conn.execute(
            "UPDATE mailbox_totals SET bytes = bytes + ?1",
            params![bytes.len() as i64],
        )
        .map_err(be)?;
        Ok(())
    }

    fn mailbox_fetch(&self, id: &[u8; 16], slot: u64) -> StoreResult<Option<Vec<u8>>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT bytes FROM mailbox_slots WHERE id = ?1 AND slot = ?2",
            params![id.as_slice(), int(slot)?],
            |r| r.get(0),
        )
        .optional()
        .map_err(be)
    }

    fn mailbox_close(&self, id: &[u8; 16]) -> StoreResult<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(be)?;
        let slot_bytes: i64 = tx
            .query_row(
                "SELECT COALESCE(SUM(LENGTH(bytes)), 0) FROM mailbox_slots WHERE id = ?1",
                params![id.as_slice()],
                |r| r.get(0),
            )
            .map_err(be)?;
        tx.execute(
            "DELETE FROM mailbox_slots WHERE id = ?1",
            params![id.as_slice()],
        )
        .map_err(be)?;
        let closed = tx
            .execute(
                "UPDATE mailboxes SET closed = 1 WHERE id = ?1 AND closed = 0",
                params![id.as_slice()],
            )
            .map_err(be)?;
        tx.execute(
            "UPDATE mailbox_totals SET open = open - ?1, bytes = bytes - ?2",
            params![closed as i64, slot_bytes],
        )
        .map_err(be)?;
        tx.commit().map_err(be)
    }

    fn nameplate_insert(
        &self,
        number: u64,
        mailbox: &[u8; 16],
        expires_at: u64,
    ) -> StoreResult<()> {
        let conn = self.lock()?;
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO nameplates (number, mailbox_id, expires_at) VALUES (?1, ?2, ?3)",
                params![int(number)?, mailbox.as_slice(), int(expires_at)?],
            )
            .map_err(be)?;
        if n == 0 {
            return Err(StoreError::Exists);
        }
        Ok(())
    }

    fn nameplate_take(&self, number: u64) -> StoreResult<Option<([u8; 16], u64)>> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(be)?;
        let row: Option<(Vec<u8>, i64)> = tx
            .query_row(
                "SELECT mailbox_id, expires_at FROM nameplates WHERE number = ?1",
                params![int(number)?],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(be)?;
        tx.execute(
            "DELETE FROM nameplates WHERE number = ?1",
            params![int(number)?],
        )
        .map_err(be)?;
        tx.commit().map_err(be)?;
        row.map(|(m, e)| Ok((fixed(m)?, uint(e)))).transpose()
    }

    fn nameplate_count(&self) -> StoreResult<u64> {
        let conn = self.lock()?;
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM nameplates", [], |r| r.get(0))
            .map_err(be)?;
        Ok(uint(n))
    }

    fn purge(&self, p: PurgePolicy) -> StoreResult<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(be)?;
        let now = int(p.now)?;
        tx.execute("DELETE FROM mailboxes WHERE expires_at <= ?1", params![now])
            .map_err(be)?;
        tx.execute(
            "DELETE FROM nameplates WHERE expires_at <= ?1",
            params![now],
        )
        .map_err(be)?;
        tx.execute(
            "DELETE FROM spaces WHERE deleted_at IS NOT NULL AND deleted_at <= ?1",
            params![int(p.deleted_before)?],
        )
        .map_err(be)?;
        // Stale incomplete uploads: give their bytes back, then delete them.
        tx.execute(
            "UPDATE spaces SET bytes_used = bytes_used - COALESCE((
                SELECT SUM(received) FROM media
                WHERE media.space_id = spaces.space_id AND complete = 0 AND updated_at <= ?1), 0)",
            params![int(p.stale_uploads_before)?],
        )
        .map_err(be)?;
        tx.execute(
            "DELETE FROM media WHERE complete = 0 AND updated_at <= ?1",
            params![int(p.stale_uploads_before)?],
        )
        .map_err(be)?;
        recount_mailboxes(&tx)?;
        tx.commit().map_err(be)
    }

    fn has_document(&self, space: &SpaceId, document: &DocumentId) -> StoreResult<bool> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM envelopes WHERE space_id = ?1 AND document_id = ?2)",
            params![space.as_slice(), document.as_slice()],
            |r| r.get(0),
        )
        .map_err(be)
    }

    fn document_count(&self, space: &SpaceId) -> StoreResult<u64> {
        let conn = self.lock()?;
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(DISTINCT document_id) FROM envelopes WHERE space_id = ?1",
                params![space.as_slice()],
                |r| r.get(0),
            )
            .map_err(be)?;
        Ok(uint(n))
    }

    fn mailbox_usage(&self) -> StoreResult<(u64, u64)> {
        let conn = self.lock()?;
        conn.query_row("SELECT open, bytes FROM mailbox_totals", [], |r| {
            Ok((uint(r.get(0)?), uint(r.get(1)?)))
        })
        .map_err(be)
    }
}

fn insert_entry(conn: &Connection, space: &SpaceId, e: &StoredEntry) -> StoreResult<()> {
    conn.execute(
        "INSERT INTO log_entries (space_id, seq, header, signature, body, wraps, received_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            space.as_slice(),
            int(e.seq)?,
            e.header_bytes,
            e.signature.as_slice(),
            e.body,
            e.wraps_bytes,
            int(e.received_at)?
        ],
    )
    .map_err(be)?;
    Ok(())
}

fn discard(conn: &Connection, space: &SpaceId, address: &Hash32) -> StoreResult<()> {
    let received: Option<i64> = conn
        .query_row(
            "SELECT received FROM media WHERE space_id = ?1 AND address = ?2",
            params![space.as_slice(), address.as_slice()],
            |r| r.get(0),
        )
        .optional()
        .map_err(be)?;
    if let Some(r) = received {
        conn.execute(
            "DELETE FROM media WHERE space_id = ?1 AND address = ?2",
            params![space.as_slice(), address.as_slice()],
        )
        .map_err(be)?;
        add_bytes(conn, space, -r)?;
    }
    Ok(())
}

fn latest_cursor(conn: &Connection, space: &SpaceId) -> StoreResult<u64> {
    let max: Option<i64> = conn
        .query_row(
            "SELECT MAX(cursor) FROM envelopes WHERE space_id = ?1",
            params![space.as_slice()],
            |r| r.get(0),
        )
        .map_err(be)?;
    Ok(max.map_or(0, uint))
}

/// Recomputes the mailbox totals from the tables, at startup and after
/// each purge, so any drift is corrected.
fn recount_mailboxes(conn: &Connection) -> StoreResult<()> {
    conn.execute(
        "UPDATE mailbox_totals SET
            open = (SELECT COUNT(*) FROM mailboxes WHERE closed = 0),
            bytes = (SELECT COALESCE(SUM(LENGTH(bytes)), 0) FROM mailbox_slots)",
        [],
    )
    .map_err(be)?;
    Ok(())
}
