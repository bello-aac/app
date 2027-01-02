// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Space creation and change envelopes end to end, with the real membership
//! log and envelope layer: a genesis entry carrying the directory, the five
//! initial changes sealed as envelopes, `bello-log`'s accept::evaluate for
//! the accepted set, routing by document id, and replicas built from it,
//! including after a cut (data model chunk D4).
//!
//! Epoch keys come from `bello-envelope`'s memory stub; entries carry real
//! wraps derived from them.

use std::collections::BTreeMap;

use bello_crypto::hpke::{KemPublicKey, generate_key_pair};
use bello_crypto::kdf::EpochKey;
use bello_crypto::sign::SigningKey;
use bello_crypto::{EntryHash, Zeroizing};
use bello_envelope::memory::MemoryEpochKeys;
use bello_envelope::{Envelope, Kind, LogPosition, SealParams};
use bello_log::accept::{EnvelopeSet, evaluate};
use bello_log::body::{
    AuthorId, AuthorRecord, Cut, DeviceRecord, EntryType, KeyHistoryLink, LogBody, Role, SpaceKind,
    Transcript, TranscriptKind,
};
use bello_log::entry::{EntryDraft, build_wraps};
use bello_log::rules::{self, Delay, KeyLimits};
use bello_log::state::SpaceState;
use bello_log::wire::{DeviceId, LogEntry, ed25519_key_id};
use bello_log::{Arrival, Invalid, MembershipLog};
use bello_model::accepted::{directory, route};
use bello_model::change::ChangePayload;
use bello_model::outbox::{self, OwnSession};
use bello_model::peer::PeerId;
use bello_model::replica::{CheckMode, Replica, Status};
use bello_model::space::{self, Directory};
use bello_model::vocab::VocabularyDraft;
use bello_model::{DeviceKeyId, DocumentId, DocumentType, SpaceId};
use loro::{LoroDoc, VersionVector};

struct Dev {
    content: SigningKey,
    log: SigningKey,
    kem: KemPublicKey,
}

impl Dev {
    fn new() -> Self {
        Self {
            content: SigningKey::generate().unwrap(),
            log: SigningKey::generate().unwrap(),
            kem: generate_key_pair().unwrap().1,
        }
    }

    fn id(&self) -> DeviceId {
        ed25519_key_id(&self.content.verifying_key().to_bytes())
    }

    fn key_id(&self) -> DeviceKeyId {
        DeviceKeyId(self.id())
    }

    fn record(&self) -> DeviceRecord {
        DeviceRecord {
            content: self.content.verifying_key().to_bytes(),
            log: Some(self.log.verifying_key().to_bytes()),
            kem: self.kem.clone(),
            label: None,
        }
    }
}

fn random16() -> [u8; 16] {
    let mut b = [0u8; 16];
    b.copy_from_slice(&EpochKey::generate().unwrap().expose_secret()[..16]);
    b
}

fn author(id: AuthorId, role: Role, dev: &Dev) -> AuthorRecord {
    AuthorRecord {
        id,
        name: "An author".into(),
        role,
        can_publish: matches!(role, Role::Admin | Role::Editor),
        end_date: None,
        devices: vec![dev.record()],
    }
}

/// A space with an honest server and one verified client log.
struct World {
    space: [u8; 16],
    server: Option<SpaceState>,
    now: u64,
    keys: BTreeMap<u64, [u8; 32]>,
    log: MembershipLog,
}

impl World {
    fn new() -> Self {
        let space = random16();
        Self {
            space,
            server: None,
            now: 1_800_000_000,
            keys: BTreeMap::new(),
            log: MembershipLog::new(space),
        }
    }

    fn epoch_keys(&self) -> MemoryEpochKeys {
        let mut k = MemoryEpochKeys::new();
        for (e, b) in &self.keys {
            k.insert(*e, EpochKey::from_secret_bytes(b));
        }
        k
    }

    fn key(&mut self, epoch: u64) -> EpochKey {
        let b = *self
            .keys
            .entry(epoch)
            .or_insert_with(|| *EpochKey::generate().unwrap().expose_secret());
        EpochKey::from_secret_bytes(&b)
    }

    fn build(&mut self, signer: &Dev, mut body: LogBody) -> Result<LogEntry, Invalid> {
        let mut p = self.log.prepare(signer.id(), &body);
        if let Err(Invalid::Fields) = p
            && body.key_link.is_none()
            && !self.log.is_empty()
        {
            let last = self.log.membership().last_valid_epoch.unwrap();
            body.key_link = Some(KeyHistoryLink {
                epoch: last.epoch,
                key: Zeroizing::new(self.keys[&last.epoch]),
            });
            p = self.log.prepare(signer.id(), &body);
        }
        let p = p?;
        let key = self.key(p.body_epoch);
        // Real wraps, derived from the epoch key (wire format section 5.3).
        let wraps = p.wrap_keys.as_ref().map(|keys| {
            let recipients: Vec<_> = keys.iter().map(|(id, k)| (*id, &**k)).collect();
            build_wraps(
                &self.space,
                p.seq,
                &p.prev_hash,
                p.body_epoch,
                &key,
                &recipients,
            )
            .unwrap()
        });
        let draft = EntryDraft {
            space_id: self.space,
            seq: p.seq,
            prev_hash: p.prev_hash,
            body_epoch: p.body_epoch,
            new_epoch: p.new_epoch,
            ops: p.ops,
            body,
            wraps,
        };
        Ok(draft.seal(&key, &signer.log).unwrap())
    }

    fn submit(&mut self, e: LogEntry) {
        let next = match &self.server {
            None => rules::check_genesis(&self.space, &e, self.now),
            Some(s) => rules::check_append(
                s,
                &self.space,
                &e,
                self.now,
                KeyLimits::default(),
                Delay::Enforced,
            ),
        }
        .unwrap();
        self.server = Some(next);
        let keys = self.epoch_keys();
        self.log
            .append(
                e,
                Arrival {
                    received_at: self.now,
                    local_time: Some(self.now),
                },
                &keys,
            )
            .unwrap();
        self.now += 60;
    }

    fn act(&mut self, signer: &Dev, body: LogBody) {
        let e = self.build(signer, body).unwrap();
        self.submit(e);
    }

    fn position(&self) -> (LogPosition, u64) {
        let (seq, hash) = self.log.head().unwrap();
        let (epoch, _) = self.log.history().epoch_at(seq).unwrap();
        (
            LogPosition {
                seq,
                entry_hash: EntryHash(hash),
            },
            epoch,
        )
    }
}

/// A device's writer for one document: its sessions, sealed spans and
/// device seqs.
struct Writer {
    dev_id: DeviceKeyId,
    sessions: Vec<OwnSession>,
    sealed: VersionVector,
}

fn writer(space: &SpaceId, document: &DocumentId, dev: &Dev) -> Writer {
    Writer {
        dev_id: dev.key_id(),
        sessions: outbox::own_sessions(space, document, &dev.key_id(), 0),
        sealed: VersionVector::new(),
    }
}

/// Seals every unsealed commit of `doc` as change envelopes.
#[allow(clippy::too_many_arguments)]
fn seal_all(
    w: &mut World,
    dev: &Dev,
    seq: &mut u64,
    wr: &mut Writer,
    doc: &LoroDoc,
    doc_type: DocumentType,
    dir: &Directory,
) -> Vec<Envelope> {
    let (position, epoch) = w.position();
    let key = w.key(epoch);
    let mut out = Vec::new();
    for o in outbox::plan(doc, doc_type, &wr.sessions, &wr.sealed) {
        *seq += 1;
        let params = SealParams {
            kind: Kind::Change,
            space_id: bello_crypto::SpaceId(w.space),
            document_id: bello_crypto::DocumentId(dir.id(doc_type).0),
            epoch,
            device_seq: *seq,
            log_position: position,
        };
        out.push(outbox::seal_change(&o.payload, dir, &params, &key, &dev.content).unwrap());
        wr.sealed = o.sealed;
    }
    assert_eq!(wr.dev_id, dev.key_id());
    out
}

#[test]
fn a_new_space_has_five_documents_and_changes_route_to_them() {
    let admin = Dev::new();
    let editor = Dev::new();
    let mut w = World::new();
    let space_id = SpaceId(w.space);

    // Genesis with the directory; the log checks the settings.
    let dir = Directory::generate().unwrap();
    let settings = space::genesis_settings(SpaceKind::Communicator, &dir);
    space::check_genesis_settings(&settings).unwrap();
    let mut genesis = LogBody::new(EntryType::Genesis);
    genesis.author = Some(author(random16(), Role::Admin, &admin));
    genesis.settings = Some(settings.clone());
    w.act(&admin, genesis);
    assert_eq!(directory(&w.log).unwrap(), dir);

    let editor_author = random16();
    let mut add = LogBody::new(EntryType::AddAuthor);
    add.author = Some(author(editor_author, Role::Editor, &editor));
    add.transcript = Some(Transcript {
        kind: TranscriptKind::Invitation,
        hash: [1; 32],
    });
    w.act(&admin, add);

    // The five initial changes.
    let mut admin_seq = 0;
    let mut set = EnvelopeSet::new();
    let mut writers = BTreeMap::new();
    let mut docs = BTreeMap::new();
    for (t, id) in dir.iter() {
        let mut wr = writer(&space_id, &id, &admin);
        let doc = space::create_document(t, wr.sessions[0].peer);
        for e in seal_all(&mut w, &admin, &mut admin_seq, &mut wr, &doc, t, &dir) {
            set.insert(e);
        }
        writers.insert(t, wr);
        docs.insert(t, doc);
    }
    assert_eq!(set.len(), 5);

    // The editor builds the vocabulary on the admin's initial change.
    let vocab_id = dir.id(DocumentType::Vocabulary);
    let mut ed_writer = writer(&space_id, &vocab_id, &editor);
    let mut ed_draft = VocabularyDraft::new(ed_writer.sessions[0].peer);
    ed_draft
        .import(
            &docs[&DocumentType::Vocabulary]
                .export(loro::ExportMode::all_updates())
                .unwrap(),
        )
        .unwrap();
    let f = bello_model::vocab::fixture::generate(2, 20, 7);
    ed_draft.create(f.home, f.zones, f.pages).unwrap();
    let mut editor_seq = 0;
    let editor_envelopes = seal_all(
        &mut w,
        &editor,
        &mut editor_seq,
        &mut ed_writer,
        ed_draft.doc(),
        DocumentType::Vocabulary,
        &dir,
    );
    for e in &editor_envelopes {
        set.insert(e.clone());
    }

    // An envelope for a document outside the directory.
    let stray = {
        let (position, epoch) = w.position();
        let key = w.key(epoch);
        let payload = ChangePayload {
            doc_type: DocumentType::Calendar,
            sessions: vec![0],
            updates: docs[&DocumentType::Calendar]
                .export(loro::ExportMode::all_updates())
                .unwrap(),
        };
        admin_seq += 1;
        bello_envelope::seal(
            &SealParams {
                kind: Kind::Change,
                space_id: bello_crypto::SpaceId(w.space),
                document_id: bello_crypto::DocumentId([0xff; 16]),
                epoch,
                device_seq: admin_seq,
                log_position: position,
            },
            &key,
            &admin.content,
            &payload.encode().unwrap(),
        )
        .unwrap()
    };
    set.insert(stray.clone());

    let keys = w.epoch_keys();
    let ev = evaluate(&w.log, &keys, &set);
    assert_eq!(ev.accepted.len(), set.len());
    let routed = route(&ev, &set, &dir);
    assert_eq!(
        routed.not_in_directory,
        vec![(stray.hash(), DocumentId([0xff; 16]))]
    );
    assert_eq!(routed.documents.len(), 5);

    // A third device builds each document from the accepted set.
    let reader = Dev::new();
    for (t, id) in dir.iter() {
        let changes = routed.documents[&t].accepted.clone();
        let own: Vec<PeerId> = writer(&space_id, &id, &reader)
            .sessions
            .iter()
            .map(|s| s.peer)
            .collect();
        if t == DocumentType::Vocabulary {
            let draft = VocabularyDraft::new(own[0]);
            let mut r = Replica::new(space_id, id, t, draft, own, CheckMode::Scratch);
            r.add(changes.clone());
            for c in &changes {
                assert_eq!(r.status(&c.envelope_hash), Some(&Status::Applied));
            }
            assert_eq!(r.working().model().pages.len(), 2);
            assert_eq!(r.working().state_hash(), ed_draft.state_hash());
        } else {
            let mut r = Replica::new(
                space_id,
                id,
                t,
                bello_model::crdt::new_doc(own[0]),
                own,
                CheckMode::Direct,
            );
            r.add(changes.clone());
            assert_eq!(changes.len(), 1);
            assert_eq!(r.status(&changes[0].envelope_hash), Some(&Status::Applied));
            let meta = r.working().get_map("meta");
            assert_eq!(
                meta.get("type").unwrap().into_value().unwrap(),
                loro::LoroValue::I64(t.code() as i64)
            );
        }
    }

    // The editor is demoted to viewer with a cut at 0: their vocabulary
    // envelope is now quarantined by the envelope layer, and the admin's
    // later edit that built on it is dependent-quarantined.
    let admin_vocab = writers.get_mut(&DocumentType::Vocabulary).unwrap();
    let mut admin_draft = VocabularyDraft::new(admin_vocab.sessions[0].peer);
    admin_draft
        .import(&ed_draft.export_updates(&VersionVector::new()))
        .unwrap();
    let page = f.home;
    admin_draft
        .edit_page(
            page,
            bello_model::vocab::PageContent {
                name: bello_model::LocalText::new()
                    .with(bello_model::Lang::parse("en-GB").unwrap(), "Start"),
                ..admin_draft.model().pages[&page].content.clone()
            },
        )
        .unwrap();
    let admin_edit = seal_all(
        &mut w,
        &admin,
        &mut admin_seq,
        admin_vocab,
        admin_draft.doc(),
        DocumentType::Vocabulary,
        &dir,
    );
    // It also carries the admin's initial change? No: that was sealed.
    assert_eq!(admin_edit.len(), 1);
    set.insert(admin_edit[0].clone());

    let mut demote = LogBody::new(EntryType::ChangeRole);
    demote.subject = Some(editor_author);
    demote.role = Some(Role::Viewer);
    demote.can_publish = Some(false);
    demote.cuts = Some(vec![Cut {
        device: editor.id(),
        seq: 0,
    }]);
    w.act(&admin, demote);

    let keys = w.epoch_keys();
    let ev = evaluate(&w.log, &keys, &set);
    let routed = route(&ev, &set, &dir);
    let vocab = &routed.documents[&DocumentType::Vocabulary];
    assert_eq!(vocab.unreadable.len(), editor_envelopes.len());
    let own: Vec<PeerId> = writer(&space_id, &vocab_id, &reader)
        .sessions
        .iter()
        .map(|s| s.peer)
        .collect();
    let mut r = Replica::new(
        space_id,
        vocab_id,
        DocumentType::Vocabulary,
        VocabularyDraft::new(own[0]),
        own,
        CheckMode::Scratch,
    );
    r.sync(vocab.accepted.clone(), vocab.unreadable.clone());
    let Some(Status::DependentQuarantined { on }) = r.status(&admin_edit[0].hash()) else {
        panic!("dependent-quarantined");
    };
    assert!(
        on.iter()
            .all(|h| editor_envelopes.iter().any(|e| e.hash() == *h))
    );
    // The admin's initial change is still applied; the board is gone.
    assert!(r.working().model().board.is_none());
    assert_eq!(r.working().model().pages.len(), 0);
}

#[test]
fn a_genesis_that_breaks_the_directory_rule_is_refused_by_the_log() {
    let admin = Dev::new();
    let mut w = World::new();
    let dir = Directory::generate().unwrap();
    let mut settings = space::genesis_settings(SpaceKind::Library, &dir);
    settings.directory.remove(&5);
    assert!(space::check_genesis_settings(&settings).is_err());
    let mut genesis = LogBody::new(EntryType::Genesis);
    genesis.author = Some(author(random16(), Role::Admin, &admin));
    genesis.settings = Some(settings);
    assert_eq!(w.build(&admin, genesis).unwrap_err(), Invalid::Settings);
}
