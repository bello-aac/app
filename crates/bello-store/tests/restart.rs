// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A device restarts from its local store and reaches the same document
//! (data model chunk D4's persistence duties): its own unsealed and sealed
//! changes come back, its outbox keeps what it sealed, and a hostile
//! envelope isn't imported again.
//!
//! The replica takes accepted envelopes' plaintexts. Opening envelopes
//! needs the membership log and keys (`bello-log`'s `accept::evaluate`),
//! which this test leaves out: it stores each change payload in place of
//! its envelope, so the store's envelope hash stands in for the real one.

use bello_core::keys::insecure::MemoryKeyWrapper;
use bello_crypto::{SpaceId, Zeroizing};
use bello_model::change::ChangePayload;
use bello_model::crdt;
use bello_model::outbox::{self, OwnSession};
use bello_model::peer::{PeerId, derive_peer};
use bello_model::replica::{CheckMode, ReceivedChange, Replica};
use bello_model::{DeviceKeyId, DocumentId, DocumentType};
use bello_store::{EnvelopeStatus, LocalStore, OwnChange, SealedChange};
use loro::{ExportMode, IdSpan, LoroDoc, VersionVector};

const SPACE: SpaceId = SpaceId([0x5a; 16]);
const DOC: DocumentId = DocumentId([0x0d; 16]);
const TYPE: DocumentType = DocumentType::Calendar;
const ME: DeviceKeyId = DeviceKeyId([0xee; 16]);
const THEM: DeviceKeyId = DeviceKeyId([0x01; 16]);

fn model_space() -> bello_model::SpaceId {
    bello_model::SpaceId(SPACE.0)
}

fn commit(doc: &LoroDoc, root: &str, key: &str, value: i64) {
    doc.set_next_commit_message(&format!("{{\"v\":1,\"a\":\"test.put\",\"k\":\"{key}\"}}"));
    doc.get_map(root).insert(key, value).unwrap();
    doc.commit();
}

/// The other device's payloads: two honest ones and, between them, one
/// that writes a root outside the schema (quarantined on import).
fn their_payloads() -> Vec<Vec<u8>> {
    let peer = derive_peer(&model_space(), &DOC, &THEM, 0);
    let doc = crdt::new_doc(PeerId::new(peer).unwrap());
    let sessions = [OwnSession {
        session: 0,
        peer: PeerId::new(peer).unwrap(),
    }];
    let mut sealed = VersionVector::new();
    let mut out = Vec::new();
    for (root, key) in [("events", "theirs"), ("evil", "x"), ("events", "later")] {
        commit(&doc, root, key, 1);
        for o in outbox::plan(&doc, TYPE, &sessions, &sealed) {
            sealed = o.sealed.clone();
            out.push(o.payload.encode().unwrap());
        }
    }
    out
}

fn received(hash: bello_crypto::EnvelopeHash, seq: u64, plaintext: &[u8]) -> ReceivedChange {
    ReceivedChange {
        envelope_hash: hash,
        sender: THEM,
        device_seq: seq,
        plaintext: Zeroizing::new(plaintext.to_vec()),
    }
}

/// This device's peers through session 1.
fn own_peers() -> Vec<PeerId> {
    outbox::own_sessions(&model_space(), &DOC, &ME, 1)
        .into_iter()
        .map(|s| s.peer)
        .collect()
}

#[test]
fn a_restart_from_the_store_reaches_the_same_document() {
    let dir = std::env::temp_dir().join(format!("bello-store-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let wrapper = MemoryKeyWrapper::new();
    let mut store = LocalStore::create(&dir, SPACE, &wrapper).unwrap();

    // Their envelopes arrive and are stored.
    let theirs = their_payloads();
    let hashes = store
        .put_envelopes(&DOC, theirs.iter().map(Vec::as_slice))
        .unwrap();
    let accepted: Vec<ReceivedChange> = hashes
        .iter()
        .zip(&theirs)
        .enumerate()
        .map(|(i, (h, p))| received(*h, i as u64 + 1, p))
        .collect();

    // This device writes in session 0, storing each commit before export.
    let session = store.begin_session(&DOC, &ME).unwrap();
    let mut replica = Replica::new(
        model_space(),
        DOC,
        TYPE,
        crdt::new_doc(session.peer),
        [session.peer],
        CheckMode::Direct,
    );
    let report = replica.add(accepted.clone());
    assert!(
        report.rebuilt,
        "the hostile envelope was imported, then removed"
    );
    let mine = session.peer.get();
    let doc = replica.working().clone();
    for (i, key) in ["sealed", "unsealed"].into_iter().enumerate() {
        commit(&doc, "events", key, 7);
        let span = IdSpan::new(mine, i as i32, i as i32 + 1);
        store
            .put_own_changes(
                &DOC,
                &[OwnChange {
                    span,
                    updates: Zeroizing::new(
                        doc.export(ExportMode::updates_in_range(vec![span]))
                            .unwrap(),
                    ),
                }],
            )
            .unwrap();
        if i == 0 {
            // The first commit is sealed and stored before upload.
            let sessions = outbox::own_sessions(&model_space(), &DOC, &ME, 0);
            let plan = outbox::plan(&doc, TYPE, &sessions, &store.sealed(&DOC).unwrap());
            assert_eq!(plan.len(), 1);
            let o = &plan[0];
            let plaintext = o.payload.encode().unwrap();
            let seq = store.next_device_seq().unwrap();
            let sealed_hashes = store
                .record_seal(
                    &DOC,
                    &o.sealed,
                    &[SealedChange {
                        device_seq: seq,
                        // Stands in for the sealed envelope.
                        envelope: plaintext.clone(),
                        plaintext: Zeroizing::new(plaintext),
                        spans: o.spans.clone(),
                    }],
                )
                .unwrap();
            replica.record_sealed(sealed_hashes[0], o.spans.clone());
        }
    }
    // What the replica found and keeps goes to the store.
    store
        .put_learned_faults(&DOC, replica.learned_faults())
        .unwrap();
    store
        .set_statuses(
            &DOC,
            replica
                .statuses()
                .map(|(h, s)| (h, EnvelopeStatus::from(s)))
                .collect::<Vec<_>>(),
        )
        .unwrap();
    store.set_orphans(&DOC, replica.orphans()).unwrap();
    let before = crdt::state_hash(replica.working(), TYPE).unwrap();
    assert_eq!(
        store.own_changes(&DOC).unwrap().len(),
        1,
        "the sealed one is dropped"
    );
    // A crash: no clean shutdown of the session.
    drop(replica);
    drop(store);

    // The restart.
    let mut store = LocalStore::open(&dir, SPACE, &wrapper).unwrap();
    let session = store.begin_session(&DOC, &ME).unwrap();
    assert_eq!(
        session.session, 1,
        "a new session after an unclean shutdown"
    );
    let mut replica = Replica::new(
        model_space(),
        DOC,
        TYPE,
        crdt::new_doc(session.peer),
        own_peers(),
        CheckMode::Direct,
    );
    replica.restore_learned_faults(store.learned_faults(&DOC).unwrap());
    let mut own: Vec<Vec<u8>> = Vec::new();
    for entry in store.outbox(&DOC).unwrap() {
        replica.record_sealed(entry.envelope_hash, entry.change.spans.clone());
        own.push(
            ChangePayload::decode(&entry.change.plaintext)
                .unwrap()
                .updates,
        );
    }
    own.extend(
        store
            .own_changes(&DOC)
            .unwrap()
            .into_iter()
            .map(|c| c.updates.to_vec()),
    );
    own.extend(store.orphans(&DOC).unwrap().into_iter().map(|o| o.to_vec()));
    replica.restore_own_changes(own);
    let stored: Vec<ReceivedChange> = store
        .envelopes(&DOC)
        .unwrap()
        .into_iter()
        .map(|(h, bytes)| {
            let seq = accepted
                .iter()
                .find(|c| c.envelope_hash == h)
                .unwrap()
                .device_seq;
            received(h, seq, &bytes)
        })
        .collect();
    let report = replica.add(stored);
    assert!(!report.rebuilt, "the hostile envelope isn't imported again");
    assert_eq!(replica.rebuilds(), 0);
    assert_eq!(crdt::state_hash(replica.working(), TYPE).unwrap(), before);
    let statuses = store.statuses(&DOC).unwrap();
    for (h, s) in replica.statuses() {
        assert_eq!(statuses[&h], EnvelopeStatus::from(s));
    }
    // The outbox still holds the sealed envelope for upload, and the next
    // seal takes the next device seq.
    assert_eq!(store.outbox(&DOC).unwrap().len(), 1);
    assert_eq!(store.next_device_seq().unwrap(), 2);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
