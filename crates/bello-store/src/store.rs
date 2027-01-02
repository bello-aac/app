// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The database, the write lock and the generic record operations.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};

use bello_core::keys::KeyWrapper;
use bello_crypto::SpaceId;
use bello_crypto::aead::NONCE_LEN;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::crypt::{MAX_KEY_BLOB, Opened, StoreKey};
use crate::error::{Result, StoreError};
use crate::tables::Table;

/// The database file in a store's directory.
pub const DB_FILE: &str = "store.db";
/// The lock file in a store's directory (data model, "Peer binding and
/// attribution").
pub const LOCK_FILE: &str = "write.lock";
/// The store format this crate writes.
pub const FORMAT_VERSION: u32 = 1;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (
    id INTEGER PRIMARY KEY CHECK (id = 0),
    version INTEGER NOT NULL,
    key_blob BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
    tbl INTEGER NOT NULL,
    id BLOB NOT NULL,
    grp BLOB,
    nonce BLOB NOT NULL,
    ct BLOB NOT NULL,
    PRIMARY KEY (tbl, id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS records_by_group ON records (tbl, grp) WHERE grp IS NOT NULL;
";

/// The encrypted local store of one space on this device.
///
/// One directory per space holds `store.db` (with SQLite's `-wal` and
/// `-shm` files beside it) and `write.lock`. Only one process writes a
/// space's store: [`LocalStore::create`] and [`LocalStore::open`] take an
/// exclusive lock on `write.lock` and hold it until the store is dropped.
/// App extensions, widgets and second windows never open a `LocalStore`;
/// they go through the process that holds it.
///
/// Every call is one SQLite transaction in WAL mode with
/// `synchronous = FULL`, so a call that returns `Ok` is durable and a
/// crash leaves each call's writes either all present or all absent.
pub struct LocalStore {
    // Dropped before the lock, so the database is closed before another
    // writer can take it.
    pub(crate) conn: Connection,
    pub(crate) key: StoreKey,
    dir: PathBuf,
    _lock: File,
}

impl core::fmt::Debug for LocalStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LocalStore")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

fn take_lock(dir: &Path) -> Result<File> {
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(LOCK_FILE))?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(StoreError::Locked),
        Err(TryLockError::Error(e)) => Err(StoreError::Io(e)),
    }
}

fn configure(conn: &Connection) -> Result<()> {
    // WAL with FULL syncs the log on every commit: a committed transaction
    // survives a crash or power loss, and an interrupted one is rolled back.
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(StoreError::Sqlite(format!("journal mode {mode}")));
    }
    conn.execute_batch(
        "PRAGMA synchronous = FULL;
         PRAGMA secure_delete = ON;
         PRAGMA temp_store = MEMORY;",
    )?;
    Ok(())
}

fn read_meta(conn: &Connection) -> Result<Option<(u32, Vec<u8>)>> {
    let has_meta: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta')",
        [],
        |r| r.get(0),
    )?;
    if !has_meta {
        return Ok(None);
    }
    let row = conn
        .query_row("SELECT version, key_blob FROM meta WHERE id = 0", [], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .optional()?;
    row.map(|(v, blob)| {
        let v = u32::try_from(v).map_err(|_| StoreError::Malformed("format version"))?;
        Ok((v, blob))
    })
    .transpose()
}

impl LocalStore {
    /// Creates the store for `space` in `dir` (creating the directory if
    /// need be), with a fresh local storage key wrapped under the device
    /// protection class. Fails with [`StoreError::AlreadyExists`] if `dir`
    /// already holds a store.
    ///
    /// The directory should be excluded from backups and device transfer: a
    /// restored copy can't be opened anyway, because the platform wrapping
    /// key doesn't travel. Don't name it after the space id, so the file
    /// system doesn't show which space it holds.
    pub fn create(dir: impl AsRef<Path>, space: SpaceId, wrapper: &dyn KeyWrapper) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let lock = take_lock(&dir)?;
        let mut conn = Connection::open(dir.join(DB_FILE))?;
        configure(&conn)?;
        if read_meta(&conn)?.is_some() {
            return Err(StoreError::AlreadyExists);
        }
        let key = StoreKey::generate(space)?;
        let blob = key.wrap(wrapper)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        tx.execute(
            "INSERT INTO meta (id, version, key_blob) VALUES (0, ?1, ?2)",
            params![FORMAT_VERSION, blob],
        )?;
        tx.commit()?;
        Ok(Self {
            conn,
            key,
            dir,
            _lock: lock,
        })
    }

    /// Opens the store for `space` in `dir`, unwrapping its local storage
    /// key. Fails with [`StoreError::NotFound`] if there is none,
    /// [`StoreError::Locked`] if another writer holds it, and
    /// [`StoreError::Wrapper`] if the key can't be unwrapped: wait and try
    /// again for [`KeyWrapperError::Locked`](bello_core::keys::KeyWrapperError::Locked);
    /// for [`KeyWrapperError::KeyInvalidated`](bello_core::keys::KeyWrapperError::KeyInvalidated)
    /// the store is lost and the device pairs again.
    pub fn open(dir: impl AsRef<Path>, space: SpaceId, wrapper: &dyn KeyWrapper) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        if !dir.join(DB_FILE).is_file() {
            return Err(StoreError::NotFound);
        }
        let lock = take_lock(&dir)?;
        let conn = Connection::open_with_flags(
            dir.join(DB_FILE),
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        configure(&conn)?;
        let (version, blob) = read_meta(&conn)?.ok_or(StoreError::NotFound)?;
        if version != FORMAT_VERSION {
            return Err(StoreError::UnsupportedVersion(version));
        }
        if blob.len() > MAX_KEY_BLOB {
            return Err(StoreError::Malformed("local storage key blob size"));
        }
        let key = StoreKey::unwrap(wrapper, space, &blob)?;
        Ok(Self {
            conn,
            key,
            dir,
            _lock: lock,
        })
    }

    /// Whether `dir` holds a store (without opening it).
    pub fn exists(dir: impl AsRef<Path>) -> Result<bool> {
        let path = dir.as_ref().join(DB_FILE);
        if !path.is_file() {
            return Ok(false);
        }
        let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        Ok(read_meta(&conn)?.is_some())
    }

    /// The space this store belongs to.
    pub fn space(&self) -> SpaceId {
        self.key.space()
    }

    /// The store's directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Replaces the local storage key with a fresh one: every record is
    /// decrypted and sealed again under the new key, with new blind
    /// indexes, and the new key's blob replaces the old, in one
    /// transaction. If wrapping the new key fails, nothing changes.
    ///
    /// Only needed if the old key may have leaked; a new platform wrapping
    /// key can't be moved to, because the old one is needed to unwrap.
    pub fn rekey(&mut self, wrapper: &dyn KeyWrapper) -> Result<()> {
        let new = StoreKey::generate(self.key.space())?;
        let blob = new.wrap(wrapper)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rows: Vec<Row> = {
            let mut stmt = tx.prepare("SELECT tbl, id, grp, nonce, ct FROM records")?;
            stmt.query_map([], Row::read)?
                .collect::<core::result::Result<_, _>>()?
        };
        tx.execute("DELETE FROM records", [])?;
        for row in rows {
            let table = row.table()?;
            let opened = row.open(&self.key, table)?;
            let sealed = new.seal(
                table,
                &opened.key,
                opened.group.as_deref().map(|g| g.as_slice()),
                &opened.value,
            )?;
            insert(&tx, table, &sealed)?;
        }
        tx.execute("UPDATE meta SET key_blob = ?1 WHERE id = 0", params![blob])?;
        tx.commit()?;
        self.key = new;
        Ok(())
    }

    /// Runs `f` in one immediate transaction and commits it.
    pub(crate) fn write<T>(&mut self, f: impl FnOnce(&Tx<'_>) -> Result<T>) -> Result<T> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&Tx {
            tx: &tx,
            key: &self.key,
        })?;
        #[cfg(test)]
        crate::tests::crash_point("before-commit");
        tx.commit()?;
        Ok(out)
    }

    /// Reads one record.
    pub(crate) fn get(&self, table: Table, key: &[u8]) -> Result<Option<Opened>> {
        get(&self.conn, &self.key, table, key)
    }

    /// Reads every record of a table.
    pub(crate) fn scan(&self, table: Table) -> Result<Vec<Opened>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT tbl, id, grp, nonce, ct FROM records WHERE tbl = ?1")?;
        let rows: Vec<Row> = stmt
            .query_map(params![table.id()], Row::read)?
            .collect::<core::result::Result<_, _>>()?;
        rows.iter().map(|r| r.open(&self.key, table.id())).collect()
    }

    /// Reads every record of a table in one group.
    pub(crate) fn scan_group(&self, table: Table, group: &[u8]) -> Result<Vec<Opened>> {
        scan_group(&self.conn, &self.key, table, group)
    }
}

/// A write transaction with the store's key.
pub(crate) struct Tx<'a> {
    tx: &'a rusqlite::Transaction<'a>,
    key: &'a StoreKey,
}

impl Tx<'_> {
    /// Writes a record, replacing any with the same key.
    pub(crate) fn put(
        &self,
        table: Table,
        key: &[u8],
        group: Option<&[u8]>,
        value: &[u8],
    ) -> Result<()> {
        let sealed = self.key.seal(table.id(), key, group, value)?;
        insert(self.tx, table.id(), &sealed)?;
        #[cfg(test)]
        crate::tests::crash_point("after-put");
        Ok(())
    }

    /// Deletes a record, if present.
    pub(crate) fn delete(&self, table: Table, key: &[u8]) -> Result<()> {
        self.tx.execute(
            "DELETE FROM records WHERE tbl = ?1 AND id = ?2",
            params![table.id(), self.key.record_id(table.id(), key)],
        )?;
        Ok(())
    }

    /// Deletes every record of a table.
    pub(crate) fn delete_table(&self, table: Table) -> Result<()> {
        self.tx
            .execute("DELETE FROM records WHERE tbl = ?1", params![table.id()])?;
        Ok(())
    }

    /// Reads one record inside the transaction.
    pub(crate) fn get(&self, table: Table, key: &[u8]) -> Result<Option<Opened>> {
        get(self.tx, self.key, table, key)
    }

    /// Reads a group inside the transaction.
    pub(crate) fn scan_group(&self, table: Table, group: &[u8]) -> Result<Vec<Opened>> {
        scan_group(self.tx, self.key, table, group)
    }
}

fn insert(conn: &Connection, table: u16, sealed: &crate::crypt::Sealed) -> Result<()> {
    conn.prepare_cached(
        "INSERT OR REPLACE INTO records (tbl, id, grp, nonce, ct) VALUES (?1, ?2, ?3, ?4, ?5)",
    )?
    .execute(params![
        table,
        sealed.id,
        sealed.grp,
        sealed.nonce,
        sealed.ct
    ])?;
    Ok(())
}

fn get(conn: &Connection, key: &StoreKey, table: Table, natural: &[u8]) -> Result<Option<Opened>> {
    let id = key.record_id(table.id(), natural);
    let row = conn
        .prepare_cached("SELECT tbl, id, grp, nonce, ct FROM records WHERE tbl = ?1 AND id = ?2")?
        .query_row(params![table.id(), id], Row::read)
        .optional()?;
    row.map(|r| r.open(key, table.id())).transpose()
}

fn scan_group(
    conn: &Connection,
    key: &StoreKey,
    table: Table,
    group: &[u8],
) -> Result<Vec<Opened>> {
    let grp = key.group_id(table.id(), group);
    let mut stmt = conn.prepare_cached(
        "SELECT tbl, id, grp, nonce, ct FROM records WHERE tbl = ?1 AND grp = ?2",
    )?;
    let rows: Vec<Row> = stmt
        .query_map(params![table.id(), grp], Row::read)?
        .collect::<core::result::Result<_, _>>()?;
    let opened: Vec<Opened> = rows
        .iter()
        .map(|r| r.open(key, table.id()))
        .collect::<Result<_>>()?;
    // A record whose group index matches must carry the group key itself.
    if opened
        .iter()
        .any(|o| o.group.as_deref().map(|g| g.as_slice()) != Some(group))
    {
        return Err(StoreError::Malformed("group key does not match"));
    }
    Ok(opened)
}

/// A row as read from `records`.
struct Row {
    tbl: i64,
    id: Vec<u8>,
    grp: Option<Vec<u8>>,
    nonce: Vec<u8>,
    ct: Vec<u8>,
}

impl Row {
    fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            tbl: r.get(0)?,
            id: r.get(1)?,
            grp: r.get(2)?,
            nonce: r.get(3)?,
            ct: r.get(4)?,
        })
    }

    fn table(&self) -> Result<u16> {
        u16::try_from(self.tbl).map_err(|_| StoreError::Tampered)
    }

    /// Opens the row as a record of `table`. A row whose columns don't
    /// have their fixed sizes was altered.
    fn open(&self, key: &StoreKey, table: u16) -> Result<Opened> {
        if self.table()? != table {
            return Err(StoreError::Tampered);
        }
        let id: [u8; 16] = self
            .id
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Tampered)?;
        let grp: Option<[u8; 16]> = self
            .grp
            .as_deref()
            .map(|g| g.try_into().map_err(|_| StoreError::Tampered))
            .transpose()?;
        let nonce: [u8; NONCE_LEN] = self
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Tampered)?;
        key.open(table, &id, grp.as_ref(), &nonce, &self.ct)
    }
}
