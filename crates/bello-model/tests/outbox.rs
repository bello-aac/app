// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sealing a device's own commits into change payloads (data model chunk
//! D4): sessions, whole commits, the size budget and the sealed version
//! vector.

use bello_model::crdt;
use bello_model::outbox::{self, OwnSession};
use bello_model::peer::{PeerId, derive_peer};
use bello_model::{ChangePayload, DeviceKeyId, DocumentId, DocumentType, SpaceId};
use loro::{ExportMode, IdSpan, LoroDoc, VersionVector};

const SPACE: SpaceId = SpaceId([0x5a; 16]);
const DOC: DocumentId = DocumentId([0x0d; 16]);
const TYPE: DocumentType = DocumentType::Calendar;

struct Device {
    id: DeviceKeyId,
    session: u64,
    doc: LoroDoc,
    sealed: VersionVector,
}

impl Device {
    fn new(n: u8) -> Self {
        let id = DeviceKeyId([n; 16]);
        let peer = derive_peer(&SPACE, &DOC, &id, 0);
        Self {
            id,
            session: 0,
            doc: crdt::new_doc(PeerId::new(peer).unwrap()),
            sealed: VersionVector::new(),
        }
    }

    fn next_session(&mut self) {
        self.session += 1;
        let peer = derive_peer(&SPACE, &DOC, &self.id, self.session);
        self.doc.set_peer_id(peer).unwrap();
    }

    fn sessions(&self) -> Vec<OwnSession> {
        outbox::own_sessions(&SPACE, &DOC, &self.id, self.session)
    }

    fn put(&self, key: &str, value: i64) {
        self.doc
            .set_next_commit_message(&format!("{{\"v\":1,\"a\":\"test.put\",\"k\":\"{key}\"}}"));
        self.doc.get_map("events").insert(key, value).unwrap();
        self.doc.commit();
    }
}

#[test]
fn sessions_and_large_actions_seal_into_whole_commits() {
    let mut a = Device::new(1);
    for i in 0..20 {
        a.put(&format!("k{i}"), i);
    }
    a.next_session();
    // A large commit: stored by Loro as several changes, sealed whole.
    a.doc
        .set_next_commit_message("{\"v\":1,\"a\":\"test.big\"}");
    let events = a.doc.get_map("events");
    for i in 0..2_000 {
        events.insert(&format!("big{i}"), i).unwrap();
    }
    a.doc.commit();
    assert!(a.doc.len_changes() > 21);
    let peer0 = derive_peer(&SPACE, &DOC, &a.id, 0);
    let peer1 = derive_peer(&SPACE, &DOC, &a.id, 1);
    let big_len = a
        .doc
        .export(ExportMode::updates_in_range(vec![IdSpan::new(
            peer1, 0, 2_000,
        )]))
        .unwrap()
        .len();

    // Small commits are packed under the budget, never split.
    let small =
        bello_model::outbox::plan_with_budget(&a.doc, TYPE, &a.sessions()[..1], &a.sealed, 600);
    assert!(small.len() >= 2);
    for o in &small {
        assert!(o.payload.updates.len() <= 600);
        assert_eq!(o.payload.sessions, vec![0]);
    }
    assert_eq!(small.last().unwrap().sealed.get(&peer0), Some(&20));

    // With a budget that fits it, the large commit, several Loro changes,
    // is one payload of its own.
    let out =
        bello_model::outbox::plan_with_budget(&a.doc, TYPE, &a.sessions(), &a.sealed, big_len);
    let big = out
        .iter()
        .find(|o| o.spans.iter().any(|s| s.peer == peer1))
        .unwrap();
    assert_eq!(big.spans, vec![IdSpan::new(peer1, 0, 2_000)]);
    assert_eq!(big.payload.sessions, vec![1]);
    assert_eq!(out.last().unwrap().sealed.get(&peer1), Some(&2_000));
    assert_eq!(out.last().unwrap().sealed.get(&peer0), Some(&20));

    // Everything imports at a receiver, in order, from the payloads alone.
    let receiver = crdt::new_doc(PeerId::new(99).unwrap());
    for o in &out {
        let p = ChangePayload::decode(&o.payload.encode().unwrap()).unwrap();
        let status = receiver.import(&p.updates).unwrap();
        assert!(status.pending.is_none());
    }
    assert_eq!(receiver.oplog_vv(), a.doc.oplog_vv());
    // Nothing is left to seal.
    let sealed = out.last().unwrap().sealed.clone();
    assert!(bello_model::outbox::plan(&a.doc, TYPE, &a.sessions(), &sealed).is_empty());

    // A budget smaller than one commit splits it between Loro changes, the
    // only case that divides a commit.
    let tiny = bello_model::outbox::plan_with_budget(
        &a.doc,
        TYPE,
        &a.sessions()[1..],
        &a.sealed,
        big_len / 2,
    );
    assert!(tiny.len() >= 2);
}

#[test]
fn identical_actions_in_a_row_stay_together() {
    // Two identical actions (a double tap) have the same record: a run,
    // never split between envelopes under the budget.
    let a = Device::new(1);
    for i in 0..2 {
        a.doc
            .set_next_commit_message("{\"v\":1,\"a\":\"test.same\"}");
        a.doc.get_map("events").insert("k", i).unwrap();
        a.doc.commit();
    }
    assert_eq!(a.doc.len_changes(), 2);
    a.put("other", 2);
    let peer = a.doc.peer_id();
    let run = a
        .doc
        .export(ExportMode::updates_in_range(vec![IdSpan::new(peer, 0, 2)]))
        .unwrap()
        .len();
    let one = outbox::plan_with_budget(&a.doc, TYPE, &a.sessions(), &a.sealed, run);
    assert_eq!(one[0].spans, vec![IdSpan::new(peer, 0, 2)]);
    assert_eq!(one[1].spans, vec![IdSpan::new(peer, 2, 3)]);
}
