// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Unit tests that need the crate's internals: crash simulation with a
//! child process, and scanning for the local storage key.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use bello_core::keys::insecure::FileKeyWrapper;
use bello_crypto::SpaceId;
use bello_model::DocumentId;
use loro::{IdSpan, VersionVector};
use zeroize::Zeroizing;

use crate::{LocalStore, OwnChange, SealedChange};

/// Environment variables of the crash child.
const CRASH_DIR: &str = "BELLO_STORE_CRASH_DIR";
const CRASH_AT: &str = "BELLO_STORE_CRASH_AT";
const CRASH_AFTER: &str = "BELLO_STORE_CRASH_AFTER";

/// How many crash points of the kind named by `BELLO_STORE_CRASH_AT` have
/// been passed in this process.
static PASSED: AtomicU32 = AtomicU32::new(0);

/// Aborts the process at the named point when the crash child asks for it:
/// `BELLO_STORE_CRASH_AT` names the point and `BELLO_STORE_CRASH_AFTER`
/// how many times to pass it first. `abort` runs no destructors and no
/// SQLite cleanup, as in a real crash; only the operating system closes
/// the files and releases the lock.
pub(crate) fn crash_point(name: &str) {
    if std::env::var(CRASH_AT).as_deref() != Ok(name) {
        return;
    }
    let after: u32 = std::env::var(CRASH_AFTER)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if PASSED.fetch_add(1, Ordering::SeqCst) >= after {
        std::process::abort();
    }
}

pub(crate) fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bello-store-unit-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

const SPACE: SpaceId = SpaceId([0x5a; 16]);
const DOC: DocumentId = DocumentId([0xd0; 16]);

fn wrapper(dir: &Path) -> FileKeyWrapper {
    FileKeyWrapper::new(dir.join("keys")).unwrap()
}

fn change(seq: u64, peer: u64, end: i32) -> SealedChange {
    SealedChange {
        device_seq: seq,
        envelope: format!("envelope {seq}").into_bytes(),
        plaintext: Zeroizing::new(format!("plaintext {seq}").into_bytes()),
        spans: vec![IdSpan::new(peer, 0, end)],
    }
}

fn vv(peer: u64, end: i32) -> VersionVector {
    let mut v = VersionVector::new();
    v.insert(peer, end);
    v
}

/// The work the crash child does: one own change, then one seal of two
/// envelopes. Each is one transaction.
fn crash_workload(dir: &Path) {
    let w = wrapper(dir);
    let mut store = LocalStore::open(dir.join("store"), SPACE, &w).unwrap();
    store
        .put_own_changes(
            &DOC,
            &[OwnChange {
                span: IdSpan::new(7, 0, 3),
                updates: Zeroizing::new(b"own commit".to_vec()),
            }],
        )
        .unwrap();
    store
        .record_seal(&DOC, &vv(7, 3), &[change(1, 7, 2), change(2, 7, 3)])
        .unwrap();
}

/// Runs in a child process only (see `crash_child`).
#[test]
#[ignore = "run by crash tests in a child process"]
fn crash_child() {
    let dir = PathBuf::from(std::env::var(CRASH_DIR).expect("run by the crash tests"));
    crash_workload(&dir);
    // Reached only if no crash point fired: crash after committing.
    std::process::abort();
}

/// Runs the workload in a child process that aborts at `point` after
/// passing it `after` times.
fn run_child(dir: &Path, point: &str, after: u32) {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tests::crash_child", "--ignored", "--nocapture"])
        .env(CRASH_DIR, dir)
        .env(CRASH_AT, point)
        .env(CRASH_AFTER, after.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success(), "the child must have crashed");
}

fn fresh(name: &str) -> PathBuf {
    let dir = temp_dir(name);
    let w = wrapper(&dir);
    LocalStore::create(dir.join("store"), SPACE, &w).unwrap();
    dir
}

/// A crash inside a transaction leaves the store as it was before the
/// call; a crash after the commit leaves all of it. Either way the lock is
/// released and the store opens.
#[test]
fn a_crash_leaves_each_call_whole() {
    // Crash inside the own-change transaction, after its write: nothing.
    let dir = fresh("crash-own");
    run_child(&dir, "after-put", 0);
    let w = wrapper(&dir);
    let store = LocalStore::open(dir.join("store"), SPACE, &w).unwrap();
    assert!(store.own_changes(&DOC).unwrap().is_empty());
    assert_eq!(store.next_device_seq().unwrap(), 1);
    drop(store);

    // Crash inside the seal, after some of its records were written (the
    // own change is put, then the first outbox entry): the own change is
    // there, nothing of the seal is.
    for after in 1..=3 {
        let dir = fresh(&format!("crash-seal-{after}"));
        run_child(&dir, "after-put", after);
        let store = LocalStore::open(dir.join("store"), SPACE, &wrapper(&dir)).unwrap();
        assert_eq!(store.own_changes(&DOC).unwrap().len(), 1);
        assert!(store.outbox(&DOC).unwrap().is_empty());
        assert_eq!(store.sealed(&DOC).unwrap(), VersionVector::new());
        assert_eq!(store.next_device_seq().unwrap(), 1);
    }

    // Crash just before the seal commits: still nothing of the seal.
    let dir = fresh("crash-before-commit");
    run_child(&dir, "before-commit", 1);
    let store = LocalStore::open(dir.join("store"), SPACE, &wrapper(&dir)).unwrap();
    assert_eq!(store.own_changes(&DOC).unwrap().len(), 1);
    assert!(store.outbox(&DOC).unwrap().is_empty());
    drop(store);

    // Crash after everything committed: all of it, and the own change the
    // seal covers is gone.
    let dir = fresh("crash-after");
    run_child(&dir, "never", 0);
    let store = LocalStore::open(dir.join("store"), SPACE, &wrapper(&dir)).unwrap();
    assert!(store.own_changes(&DOC).unwrap().is_empty());
    let outbox = store.outbox(&DOC).unwrap();
    assert_eq!(
        outbox
            .iter()
            .map(|e| e.change.device_seq)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(store.sealed(&DOC).unwrap(), vv(7, 3));
    assert_eq!(store.next_device_seq().unwrap(), 3);
}

/// The local storage key never reaches the disk, wrapped or not, in any
/// file of the store's directory.
#[test]
fn the_local_storage_key_is_not_on_disk() {
    let dir = temp_dir("key-scan");
    let w = wrapper(&dir);
    let mut store = LocalStore::create(dir.join("store"), SPACE, &w).unwrap();
    store.put_log_entries([(1, b"entry".as_slice())]).unwrap();
    let key = store.key.bytes_for_tests();
    let files = crate::tests::files_in(&dir.join("store"));
    for f in &files {
        let bytes = std::fs::read(f).unwrap();
        assert!(!contains(&bytes, &key), "{}", f.display());
    }
    drop(store);
    for f in crate::tests::files_in(&dir.join("store")) {
        let bytes = std::fs::read(&f).unwrap();
        assert!(!contains(&bytes, &key), "{}", f.display());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

pub(crate) fn files_in(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .collect()
}

pub(crate) fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}
