// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The local store: round trips of every table, the write lock, wrong keys,
//! tampering, and no plaintext on disk. Crash atomicity is tested in the
//! crate's unit tests, which run a child process that aborts mid-write.

use std::path::{Path, PathBuf};

use bello_core::keys::insecure::{FileKeyWrapper, MemoryKeyWrapper};
use bello_core::keys::{KeyWrapperError, ProtectionClass, SpaceKeys};
use bello_crypto::{EnvelopeHash, SpaceId};
use bello_log::epochs::JoinRecord;
use bello_model::replica::{Hostile, Quarantine};
use bello_model::{DeviceKeyId, DocumentId, StateError};
use bello_store::{DB_FILE, EnvelopeStatus, LocalStore, OwnChange, SealedChange, StoreError};
use loro::{IdSpan, VersionVector};
use rusqlite::{Connection, params};
use zeroize::Zeroizing;

const SPACE: SpaceId = SpaceId([0x5a; 16]);
const OTHER_SPACE: SpaceId = SpaceId([0x6b; 16]);
const DOC: DocumentId = DocumentId([0xd0; 16]);
const DOC2: DocumentId = DocumentId([0xd1; 16]);
const DEVICE: DeviceKeyId = DeviceKeyId([0xde; 16]);

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bello-store-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn vv(entries: &[(u64, i32)]) -> VersionVector {
    let mut v = VersionVector::new();
    for (peer, end) in entries {
        v.insert(*peer, *end);
    }
    v
}

fn sealed_change(seq: u64, marker: &str, span: IdSpan) -> SealedChange {
    SealedChange {
        device_seq: seq,
        envelope: format!("envelope {seq} {marker}").into_bytes(),
        plaintext: Zeroizing::new(format!("plaintext {seq} {marker}").into_bytes()),
        spans: vec![span],
    }
}

fn own(peer: u64, start: i32, end: i32, marker: &str) -> OwnChange {
    OwnChange {
        span: IdSpan::new(peer, start, end),
        updates: Zeroizing::new(format!("own {peer}:{start} {marker}").into_bytes()),
    }
}

/// Fills every table, with `marker` inside every plaintext value.
fn fill(store: &mut LocalStore, wrapper: &MemoryKeyWrapper, marker: &str) -> Vec<EnvelopeHash> {
    let keys = SpaceKeys::generate(SPACE, true).unwrap();
    store.set_space_keys(&keys.wrap(wrapper).unwrap()).unwrap();
    let e1 = format!("log entry 1 {marker}").into_bytes();
    let e0 = format!("log entry 0 {marker}").into_bytes();
    store
        .put_log_entries([(1, e1.as_slice()), (0, e0.as_slice())])
        .unwrap();
    store
        .set_join_record(&JoinRecord {
            head_seq: 1,
            digest: [0x77; 32],
        })
        .unwrap();
    let env_a = format!("envelope a {marker}").into_bytes();
    let env_b = format!("envelope b {marker}").into_bytes();
    let hashes = store
        .put_envelopes(&DOC, [env_a.as_slice(), env_b.as_slice()])
        .unwrap();
    store
        .set_statuses(&DOC, [(hashes[0], EnvelopeStatus::Applied)])
        .unwrap();
    store
        .put_learned_faults(
            &DOC,
            [(
                hashes[1],
                &Quarantine::Hostile(Hostile::Loro(format!("loro said {marker}"))),
            )],
        )
        .unwrap();
    store
        .put_own_changes(&DOC, &[own(7, 0, 2, marker), own(7, 2, 5, marker)])
        .unwrap();
    store
        .record_seal(
            &DOC,
            &vv(&[(7, 2)]),
            &[sealed_change(1, marker, IdSpan::new(7, 0, 2))],
        )
        .unwrap();
    store
        .set_orphans(&DOC, &[format!("orphan {marker}").into_bytes()])
        .unwrap();
    let session = store.begin_session(&DOC, &DEVICE).unwrap();
    assert_eq!(session.session, 0);
    hashes
}

#[test]
fn every_table_round_trips_across_a_reopen() {
    let dir = temp_dir("round-trip");
    let wrapper = MemoryKeyWrapper::new();
    let mut store = LocalStore::create(&dir, SPACE, &wrapper).unwrap();
    assert_eq!(store.space(), SPACE);
    let hashes = fill(&mut store, &wrapper, "m");
    let keys_before = store.space_keys().unwrap().unwrap();
    drop(store);

    let mut store = LocalStore::open(&dir, SPACE, &wrapper).unwrap();
    assert_eq!(store.space_keys().unwrap().unwrap(), keys_before);
    // The wrapped keys still unwrap: they're the device's keys.
    keys_before.unwrap_device_keys(&wrapper).unwrap();
    assert_eq!(
        store.log_entries().unwrap(),
        vec![
            (0, b"log entry 0 m".to_vec()),
            (1, b"log entry 1 m".to_vec())
        ]
    );
    assert_eq!(
        store.join_record().unwrap(),
        Some(JoinRecord {
            head_seq: 1,
            digest: [0x77; 32]
        })
    );
    let envelopes = store.envelopes(&DOC).unwrap();
    assert_eq!(envelopes.len(), 2);
    assert_eq!(envelopes[&hashes[0]], b"envelope a m");
    assert_eq!(
        hashes[0],
        bello_crypto::hash::envelope_hash(b"envelope a m")
    );
    assert!(store.envelopes(&DOC2).unwrap().is_empty());
    let statuses = store.statuses(&DOC).unwrap();
    assert_eq!(statuses[&hashes[0]], EnvelopeStatus::Applied);
    assert_eq!(statuses[&hashes[1]], EnvelopeStatus::Received);
    assert_eq!(
        store.learned_faults(&DOC).unwrap()[&hashes[1]],
        Quarantine::Hostile(Hostile::Loro("loro said m".into()))
    );
    // The seal dropped the own change it covers and kept the other.
    let own_changes = store.own_changes(&DOC).unwrap();
    assert_eq!(own_changes.len(), 1);
    assert_eq!(own_changes[0].span, IdSpan::new(7, 2, 5));
    assert_eq!(own_changes[0].updates.as_slice(), b"own 7:2 m");
    assert_eq!(store.sealed(&DOC).unwrap(), vv(&[(7, 2)]));
    assert_eq!(store.sealed(&DOC2).unwrap(), VersionVector::new());
    assert_eq!(store.next_device_seq().unwrap(), 2);
    let outbox = store.outbox(&DOC).unwrap();
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox[0].document, DOC);
    assert_eq!(outbox[0].change.device_seq, 1);
    assert_eq!(outbox[0].change.plaintext.as_slice(), b"plaintext 1 m");
    assert_eq!(outbox[0].change.spans, vec![IdSpan::new(7, 0, 2)]);
    assert_eq!(
        outbox[0].envelope_hash,
        bello_crypto::hash::envelope_hash(b"envelope 1 m")
    );
    assert_eq!(store.orphans(&DOC).unwrap()[0].as_slice(), b"orphan m");
    // The session was left open (no clean shutdown), so the next one moves
    // on.
    assert_eq!(store.begin_session(&DOC, &DEVICE).unwrap().session, 1);

    // Removing and clearing.
    store.remove_envelopes(&hashes[1..]).unwrap();
    assert_eq!(store.envelopes(&DOC).unwrap().len(), 1);
    assert!(store.learned_faults(&DOC).unwrap().is_empty());
    assert_eq!(store.statuses(&DOC).unwrap().len(), 1);
    store.remove_outbox(&[1]).unwrap();
    assert!(store.outbox(&DOC).unwrap().is_empty());
    store.set_orphans(&DOC, &[]).unwrap();
    assert!(store.orphans(&DOC).unwrap().is_empty());
    store.clear_log().unwrap();
    assert!(store.log_entries().unwrap().is_empty());
    assert_eq!(store.join_record().unwrap(), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn create_and_open_refuse_the_wrong_state() {
    let dir = temp_dir("create-open");
    let wrapper = MemoryKeyWrapper::new();
    assert!(!LocalStore::exists(&dir).unwrap());
    assert!(matches!(
        LocalStore::open(&dir, SPACE, &wrapper),
        Err(StoreError::NotFound)
    ));
    // Opening a missing store creates nothing.
    assert!(!dir.join(DB_FILE).exists());
    let store = LocalStore::create(&dir, SPACE, &wrapper).unwrap();
    assert!(LocalStore::exists(&dir).unwrap());
    // One writer at a time, in this process or another.
    assert!(matches!(
        LocalStore::open(&dir, SPACE, &wrapper),
        Err(StoreError::Locked)
    ));
    assert!(matches!(
        LocalStore::create(&dir, SPACE, &wrapper),
        Err(StoreError::Locked)
    ));
    drop(store);
    assert!(matches!(
        LocalStore::create(&dir, SPACE, &wrapper),
        Err(StoreError::AlreadyExists)
    ));
    LocalStore::open(&dir, SPACE, &wrapper).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sessions_advance_after_an_unclean_shutdown() {
    let dir = temp_dir("sessions");
    let wrapper = MemoryKeyWrapper::new();
    let mut store = LocalStore::create(&dir, SPACE, &wrapper).unwrap();
    let s0 = store.begin_session(&DOC, &DEVICE).unwrap();
    assert_eq!(s0.session, 0);
    assert_eq!(
        s0.peer.get(),
        bello_model::peer::derive_peer(&bello_model::SpaceId(SPACE.0), &DOC, &DEVICE, 0)
    );
    store.end_session(&DOC, &s0).unwrap();
    // A clean shutdown: the session is reused.
    let again = store.begin_session(&DOC, &DEVICE).unwrap();
    assert_eq!(again, s0);
    store.end_session(&DOC, &again).unwrap();
    // Ending a session twice, or one that isn't open, fails.
    assert!(matches!(
        store.end_session(&DOC, &again),
        Err(StoreError::NotOpen(_))
    ));
    let again = store.begin_session(&DOC, &DEVICE).unwrap();
    let stale = bello_model::peer::Session {
        session: 5,
        peer: again.peer,
    };
    assert!(matches!(
        store.end_session(&DOC, &stale),
        Err(StoreError::NotOpen(_))
    ));
    // No end_session: an unclean shutdown.
    drop(store);
    let mut store = LocalStore::open(&dir, SPACE, &wrapper).unwrap();
    assert_eq!(store.begin_session(&DOC, &DEVICE).unwrap().session, 1);
    // Another document starts at 0.
    assert_eq!(store.begin_session(&DOC2, &DEVICE).unwrap().session, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn record_seal_refuses_gaps_and_shrinking_and_writes_nothing() {
    let dir = temp_dir("seal-checks");
    let wrapper = MemoryKeyWrapper::new();
    let mut store = LocalStore::create(&dir, SPACE, &wrapper).unwrap();
    let span = IdSpan::new(7, 0, 2);
    // Device seqs start at 1 and run on without a gap.
    for bad in [
        vec![sealed_change(2, "x", span)],
        vec![sealed_change(1, "x", span), sealed_change(3, "x", span)],
    ] {
        assert!(matches!(
            store.record_seal(&DOC, &vv(&[(7, 2)]), &bad),
            Err(StoreError::Conflict(_))
        ));
    }
    assert_eq!(store.next_device_seq().unwrap(), 1);
    store
        .record_seal(&DOC, &vv(&[(7, 2)]), &[sealed_change(1, "x", span)])
        .unwrap();
    // The sealed vector never shrinks.
    assert!(matches!(
        store.record_seal(
            &DOC,
            &vv(&[(7, 1)]),
            &[sealed_change(2, "x", IdSpan::new(7, 2, 3))]
        ),
        Err(StoreError::Conflict(_))
    ));
    assert_eq!(store.next_device_seq().unwrap(), 2);
    assert_eq!(store.outbox(&DOC).unwrap().len(), 1);
    // Device seqs are per space, across documents.
    store
        .record_seal(
            &DOC2,
            &vv(&[(9, 1)]),
            &[sealed_change(2, "y", IdSpan::new(9, 0, 1))],
        )
        .unwrap();
    assert_eq!(store.next_device_seq().unwrap(), 3);

    // A re-seal keeps the device seq and plaintext, with a new envelope.
    let new_hash = store.reseal(1, b"re-sealed".to_vec()).unwrap();
    let outbox = store.outbox(&DOC).unwrap();
    assert_eq!(outbox[0].envelope_hash, new_hash);
    assert_eq!(outbox[0].change.envelope, b"re-sealed");
    assert_eq!(outbox[0].change.plaintext.as_slice(), b"plaintext 1 x");
    assert!(matches!(
        store.reseal(9, b"nothing".to_vec()),
        Err(StoreError::Conflict(_))
    ));
    // Only faults found on import are stored.
    assert!(matches!(
        store.put_learned_faults(&DOC, [(new_hash, &Quarantine::ReservedSession(1))]),
        Err(StoreError::Conflict(_))
    ));
    store
        .put_learned_faults(&DOC, [(new_hash, &Quarantine::Roots(StateError::RootKind))])
        .unwrap();
    assert_eq!(
        store.learned_faults(&DOC).unwrap()[&new_hash],
        Quarantine::Roots(StateError::RootKind)
    );
    // Keys for another space are refused.
    let other = SpaceKeys::generate(OTHER_SPACE, false).unwrap();
    assert!(matches!(
        store.set_space_keys(&other.wrap(&wrapper).unwrap()),
        Err(StoreError::Conflict(_))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_wrong_key_opens_nothing() {
    let dir = temp_dir("wrong-key");
    let wrapper = FileKeyWrapper::new(dir.join("keys")).unwrap();
    let mut store = LocalStore::create(dir.join("a"), SPACE, &wrapper).unwrap();
    store.put_log_entries([(0, b"entry".as_slice())]).unwrap();
    drop(store);

    // Another device's wrapper (another wrapping key): invalidated, as a
    // store restored from a backup would be.
    let other_device = FileKeyWrapper::new(dir.join("other-keys")).unwrap();
    assert!(matches!(
        LocalStore::open(dir.join("a"), SPACE, &other_device),
        Err(StoreError::Wrapper(KeyWrapperError::KeyInvalidated))
    ));
    // The right wrapper, the wrong space.
    assert!(matches!(
        LocalStore::open(dir.join("a"), OTHER_SPACE, &wrapper),
        Err(StoreError::WrongSpace)
    ));
    // Before the first unlock: a temporary failure, and the store is kept.
    wrapper.fail_next(ProtectionClass::Device, KeyWrapperError::Locked);
    assert!(matches!(
        LocalStore::open(dir.join("a"), SPACE, &wrapper),
        Err(StoreError::Wrapper(KeyWrapperError::Locked))
    ));
    let store = LocalStore::open(dir.join("a"), SPACE, &wrapper).unwrap();
    assert_eq!(store.log_entries().unwrap().len(), 1);
    drop(store);

    // Another space's store key blob, swapped in: refused as the wrong
    // space, although the same wrapper made it.
    LocalStore::create(dir.join("b"), OTHER_SPACE, &wrapper).unwrap();
    let blob_b: Vec<u8> = db(&dir.join("b"))
        .query_row("SELECT key_blob FROM meta", [], |r| r.get(0))
        .unwrap();
    db(&dir.join("a"))
        .execute("UPDATE meta SET key_blob = ?1", params![blob_b])
        .unwrap();
    assert!(matches!(
        LocalStore::open(dir.join("a"), SPACE, &wrapper),
        Err(StoreError::WrongSpace)
    ));

    // A lost wrapping key: the store is lost too.
    wrapper.invalidate(ProtectionClass::Device);
    assert!(matches!(
        LocalStore::open(dir.join("b"), OTHER_SPACE, &wrapper),
        Err(StoreError::Wrapper(KeyWrapperError::KeyInvalidated))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

fn db(dir: &Path) -> Connection {
    Connection::open(dir.join(DB_FILE)).unwrap()
}

fn rows(conn: &Connection) -> Vec<(i64, Vec<u8>)> {
    let mut stmt = conn
        .prepare("SELECT tbl, id FROM records ORDER BY tbl, id")
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Every way of altering a record is detected, and nothing of it returned.
#[test]
fn tampering_is_detected() {
    let dir = temp_dir("tamper");
    let wrapper = MemoryKeyWrapper::new();
    let mut store = LocalStore::create(&dir, SPACE, &wrapper).unwrap();
    store
        .put_log_entries([(0, b"entry 0".as_slice()), (1, b"entry 1".as_slice())])
        .unwrap();
    let hashes = store
        .put_envelopes(&DOC, [b"env a".as_slice(), b"env b".as_slice()])
        .unwrap();
    store.put_envelopes(&DOC2, [b"env c".as_slice()]).unwrap();
    drop(store);

    let log_rows: Vec<Vec<u8>> = rows(&db(&dir))
        .into_iter()
        .filter(|(t, _)| *t == 2)
        .map(|(_, id)| id)
        .collect();
    assert_eq!(log_rows.len(), 2);

    // Each case alters a fresh copy of the database, then reads.
    type Alter = fn(&Connection, &[Vec<u8>]);
    let cases: Vec<(&str, Alter)> = vec![
        ("flip a ciphertext bit", |c, ids| {
            let ct: Vec<u8> = c
                .query_row(
                    "SELECT ct FROM records WHERE tbl = 2 AND id = ?1",
                    params![ids[0]],
                    |r| r.get(0),
                )
                .unwrap();
            let mut ct = ct;
            ct[3] ^= 1;
            c.execute(
                "UPDATE records SET ct = ?1 WHERE tbl = 2 AND id = ?2",
                params![ct, ids[0]],
            )
            .unwrap();
        }),
        ("swap two records' contents", |c, ids| {
            c.execute_batch("CREATE TEMP TABLE t AS SELECT * FROM records WHERE tbl = 2")
                .unwrap();
            c.execute(
                "UPDATE records SET (nonce, ct) = (SELECT nonce, ct FROM t WHERE id = ?2) WHERE tbl = 2 AND id = ?1",
                params![ids[0], ids[1]],
            )
            .unwrap();
        }),
        ("alter a nonce", |c, ids| {
            c.execute(
                "UPDATE records SET nonce = zeroblob(24) WHERE tbl = 2 AND id = ?1",
                params![ids[0]],
            )
            .unwrap();
        }),
        ("truncate a nonce", |c, ids| {
            c.execute(
                "UPDATE records SET nonce = zeroblob(8) WHERE tbl = 2 AND id = ?1",
                params![ids[0]],
            )
            .unwrap();
        }),
        ("truncate a ciphertext", |c, ids| {
            c.execute(
                "UPDATE records SET ct = substr(ct, 1, 10) WHERE tbl = 2 AND id = ?1",
                params![ids[0]],
            )
            .unwrap();
        }),
    ];
    for (name, alter) in cases {
        let copy = temp_dir(&format!("tamper-{}", name.replace(' ', "-")));
        std::fs::create_dir_all(&copy).unwrap();
        std::fs::copy(dir.join(DB_FILE), copy.join(DB_FILE)).unwrap();
        alter(&db(&copy), &log_rows);
        let store = LocalStore::open(&copy, SPACE, &wrapper).unwrap();
        assert!(
            matches!(store.log_entries(), Err(StoreError::Tampered)),
            "{name}"
        );
        let _ = std::fs::remove_dir_all(&copy);
    }

    // Moving a record to another group (an envelope of DOC shown as
    // DOC2's) or another table fails too.
    let copy = temp_dir("tamper-move");
    std::fs::create_dir_all(&copy).unwrap();
    std::fs::copy(dir.join(DB_FILE), copy.join(DB_FILE)).unwrap();
    {
        let c = db(&copy);
        let grp2: Vec<u8> = c
            .query_row(
                "SELECT grp FROM records WHERE tbl = 4 AND grp IS NOT NULL
                 GROUP BY grp HAVING count(*) = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        c.execute(
            "UPDATE records SET grp = ?1 WHERE tbl = 4 AND grp != ?1",
            params![grp2],
        )
        .unwrap();
    }
    let store = LocalStore::open(&copy, SPACE, &wrapper).unwrap();
    assert!(matches!(store.envelopes(&DOC2), Err(StoreError::Tampered)));
    assert!(store.envelopes(&DOC).unwrap().is_empty());
    drop(store);
    db(&copy)
        .execute(
            "UPDATE records SET tbl = 3 WHERE tbl = 2 AND id = ?1",
            params![log_rows[0]],
        )
        .unwrap();
    let store = LocalStore::open(&copy, SPACE, &wrapper).unwrap();
    // The moved row is no longer where the log is read from, and where it
    // now sits it doesn't open.
    assert_eq!(store.log_entries().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&copy);

    // The untouched store still reads.
    let store = LocalStore::open(&dir, SPACE, &wrapper).unwrap();
    assert_eq!(store.log_entries().unwrap().len(), 2);
    assert_eq!(store.envelopes(&DOC).unwrap().len(), 2);
    assert!(store.envelopes(&DOC).unwrap().contains_key(&hashes[0]));
    let _ = std::fs::remove_dir_all(&dir);
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Scans every file in `dir` for every needle.
fn assert_absent(dir: &Path, needles: &[(&str, Vec<u8>)]) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if !path.is_file() {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        for (what, needle) in needles {
            assert!(
                !contains(&bytes, needle),
                "{what} found in {}",
                path.display()
            );
        }
    }
}

/// No plaintext reaches the disk: markers planted in every table's values,
/// and the natural keys (space id, document ids, envelope hashes, log
/// seqs' encodings are too short to search for), are absent from the
/// database, its WAL and every other file, while the store is open and
/// after it is closed and checkpointed.
#[test]
fn no_plaintext_on_disk() {
    let dir = temp_dir("plaintext");
    let wrapper = MemoryKeyWrapper::new();
    let marker = "PLANTED-MARKER-5b1d9c";
    let mut store = LocalStore::create(&dir, SPACE, &wrapper).unwrap();
    let hashes = fill(&mut store, &wrapper, marker);
    let mut needles: Vec<(&str, Vec<u8>)> = vec![
        ("marker", marker.as_bytes().to_vec()),
        ("space id", SPACE.0.to_vec()),
        ("document id", DOC.0.to_vec()),
        ("device id", DEVICE.0.to_vec()),
        ("join digest", vec![0x77; 32]),
    ];
    for h in &hashes {
        needles.push(("envelope hash", h.0.to_vec()));
    }
    // Before the WAL is checkpointed, the writes are only in the WAL.
    assert!(dir.join(format!("{DB_FILE}-wal")).exists());
    assert_absent(&dir, &needles);
    // Overwriting and deleting leaves no old plaintext behind either.
    store.set_orphans(&DOC, &[]).unwrap();
    store.remove_envelopes(&hashes).unwrap();
    assert_absent(&dir, &needles);
    drop(store);
    assert_absent(&dir, &needles);
    // After a rekey, too.
    let mut store = LocalStore::open(&dir, SPACE, &wrapper).unwrap();
    store.rekey(&wrapper).unwrap();
    drop(store);
    assert_absent(&dir, &needles);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Records sizes are padded, so similar values can't be told apart by
/// length.
#[test]
fn record_sizes_are_padded() {
    let dir = temp_dir("padding");
    let wrapper = MemoryKeyWrapper::new();
    let mut store = LocalStore::create(&dir, SPACE, &wrapper).unwrap();
    let short = vec![b'a'; 3];
    let longer = vec![b'a'; 150];
    store
        .put_log_entries([(0, short.as_slice()), (1, longer.as_slice())])
        .unwrap();
    drop(store);
    let lens: Vec<i64> = db(&dir)
        .prepare("SELECT length(ct) FROM records WHERE tbl = 2")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(lens.len(), 2);
    assert_eq!(lens[0], lens[1]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rekey_keeps_every_record_and_changes_every_row() {
    let dir = temp_dir("rekey");
    let wrapper = MemoryKeyWrapper::new();
    let mut store = LocalStore::create(&dir, SPACE, &wrapper).unwrap();
    let hashes = fill(&mut store, &wrapper, "r");
    let before = rows(&db(&dir));
    let blob_before: Vec<u8> = db(&dir)
        .query_row("SELECT key_blob FROM meta", [], |r| r.get(0))
        .unwrap();
    store.rekey(&wrapper).unwrap();
    let after = rows(&db(&dir));
    assert_eq!(before.len(), after.len());
    // New blind indexes: no row id survives.
    for (_, id) in &before {
        assert!(!after.iter().any(|(_, a)| a == id));
    }
    drop(store);
    let blob_after: Vec<u8> = db(&dir)
        .query_row("SELECT key_blob FROM meta", [], |r| r.get(0))
        .unwrap();
    assert_ne!(blob_before, blob_after);
    let store = LocalStore::open(&dir, SPACE, &wrapper).unwrap();
    assert_eq!(store.log_entries().unwrap().len(), 2);
    assert_eq!(store.envelopes(&DOC).unwrap().len(), 2);
    assert_eq!(
        store.statuses(&DOC).unwrap()[&hashes[0]],
        EnvelopeStatus::Applied
    );
    assert_eq!(store.outbox(&DOC).unwrap().len(), 1);
    assert_eq!(store.own_changes(&DOC).unwrap().len(), 1);
    assert!(store.space_keys().unwrap().is_some());
    drop(store);

    // A failed wrap leaves the old key in place.
    let mut store = LocalStore::open(&dir, SPACE, &wrapper).unwrap();
    wrapper.fail_next(ProtectionClass::Device, KeyWrapperError::Locked);
    assert!(matches!(
        store.rekey(&wrapper),
        Err(StoreError::Wrapper(KeyWrapperError::Locked))
    ));
    assert_eq!(store.log_entries().unwrap().len(), 2);
    drop(store);
    LocalStore::open(&dir, SPACE, &wrapper).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
