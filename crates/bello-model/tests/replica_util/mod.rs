// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Helpers for the change payload and replica tests: devices that write a
//! calendar document under their derived peers and seal their commits into
//! change payloads, standing in for accepted envelopes. Envelope hashes are
//! stand-ins (a hash of sender, seq and plaintext); `tests/accepted.rs` runs
//! real envelopes through `bello-log`.

#![allow(dead_code)]

use bello_crypto::{EnvelopeHash, Zeroizing};
use bello_model::change::ChangePayload;
use bello_model::crdt;
use bello_model::outbox::{self, OwnSession};
use bello_model::peer::{PeerId, derive_peer};
use bello_model::replica::{CheckMode, ReceivedChange, Replica};
use bello_model::{DeviceKeyId, DocumentId, DocumentType, SpaceId};
use loro::{ExportMode, IdSpan, LoroDoc, VersionVector};

pub const SPACE: SpaceId = SpaceId([0x5a; 16]);
pub const DOC: DocumentId = DocumentId([0x0d; 16]);
pub const TYPE: DocumentType = DocumentType::Calendar;

/// A device writing the calendar document.
pub struct Device {
    pub id: DeviceKeyId,
    pub session: u64,
    pub doc: LoroDoc,
    pub sealed: VersionVector,
    pub seq: u64,
}

impl Device {
    pub fn new(n: u8) -> Self {
        let id = DeviceKeyId([n; 16]);
        let peer = derive_peer(&SPACE, &DOC, &id, 0);
        Self {
            id,
            session: 0,
            doc: crdt::new_doc(PeerId::new(peer).unwrap()),
            sealed: VersionVector::new(),
            seq: 0,
        }
    }

    pub fn peer(&self) -> PeerId {
        PeerId::new(self.doc.peer_id()).unwrap()
    }

    /// Moves to the next session, as after an unclean shutdown.
    pub fn next_session(&mut self) {
        self.session += 1;
        let peer = derive_peer(&SPACE, &DOC, &self.id, self.session);
        self.doc.set_peer_id(peer).unwrap();
    }

    pub fn sessions(&self) -> Vec<OwnSession> {
        outbox::own_sessions(&SPACE, &DOC, &self.id, self.session)
    }

    /// One commit writing `key` = `value` in the `events` root map.
    pub fn put(&self, key: &str, value: i64) {
        self.doc
            .set_next_commit_message(&format!("{{\"v\":1,\"a\":\"test.put\",\"k\":\"{key}\"}}"));
        self.doc.get_map("events").insert(key, value).unwrap();
        self.doc.commit();
    }

    /// Imports other envelopes' updates, to build on them.
    pub fn learn(&self, changes: &[ReceivedChange]) {
        for c in changes {
            let p = ChangePayload::decode(&c.plaintext).unwrap();
            self.doc.import(&p.updates).unwrap();
        }
    }

    /// Seals everything unsealed into received changes, one per payload.
    pub fn seal(&mut self) -> Vec<ReceivedChange> {
        let out = outbox::plan(&self.doc, TYPE, &self.sessions(), &self.sealed);
        let mut changes = Vec::new();
        for o in out {
            self.sealed = o.sealed.clone();
            changes.push(self.received(&o.payload));
        }
        changes
    }

    /// A received change from this device with `payload`, at the next seq.
    pub fn received(&mut self, payload: &ChangePayload) -> ReceivedChange {
        self.seq += 1;
        received(self.id, self.seq, payload.encode().unwrap())
    }

    /// The updates in `spans` as a payload listing this device's sessions.
    pub fn payload(&self, spans: Vec<IdSpan>) -> ChangePayload {
        ChangePayload {
            doc_type: TYPE,
            sessions: vec![self.session],
            updates: self
                .doc
                .export(ExportMode::updates_in_range(spans))
                .unwrap(),
        }
    }
}

/// A received change with a stand-in envelope hash.
pub fn received(sender: DeviceKeyId, seq: u64, plaintext: Vec<u8>) -> ReceivedChange {
    let mut input = sender.0.to_vec();
    input.extend_from_slice(&seq.to_be_bytes());
    input.extend_from_slice(&plaintext);
    ReceivedChange {
        envelope_hash: EnvelopeHash(bello_crypto::hash::sha256(&input)),
        sender,
        device_seq: seq,
        plaintext: Zeroizing::new(plaintext),
    }
}

/// A receiving device's replica of the calendar.
pub fn replica(mode: CheckMode) -> Replica<LoroDoc> {
    let me = DeviceKeyId([0xee; 16]);
    let peer = PeerId::new(derive_peer(&SPACE, &DOC, &me, 0)).unwrap();
    Replica::new(SPACE, DOC, TYPE, crdt::new_doc(peer), [peer], mode)
}

/// The working copy's state hash.
pub fn hash(r: &Replica<LoroDoc>) -> bello_model::StateHash {
    crdt::state_hash(r.working(), TYPE).unwrap()
}
