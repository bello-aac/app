// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Building a document from accepted change envelopes (data model, "Peer
//! binding and attribution", "Building a document from accepted envelopes"
//! and "Holds and quarantine").
//!
//! The envelope layer decides which envelopes are accepted (`bello-log`'s
//! `accept::evaluate`). A [`Replica`] turns the accepted change envelopes of
//! one document into its working copy, and gives every envelope a
//! [`Status`]:
//!
//! - **Applied**: in the working copy.
//! - **Duplicate**: the same updates as an earlier envelope whose spans it
//!   overlaps, so nothing new.
//! - **Held**: waits for changes it depends on.
//! - **Quarantined**: failed a peer binding check ([`Quarantine`]).
//! - **Dependent-quarantined**: depends, directly or through other waiting
//!   envelopes, on a quarantined envelope.
//!
//! # The checks
//!
//! Each envelope's plaintext goes through the peer binding checks of the
//! design:
//!
//! 1. The [`ChangePayload`] decodes strictly and its type is the replica's
//!    document type (the directory routed the envelope here by its
//!    document id, [`crate::space::Directory::route`]).
//! 2. **Peers.** Every listed session's peer is derived from the sender's
//!    device id and is not reserved, and the updates write under exactly
//!    those peers. The updates' spans and external dependencies come from
//!    `decode_import_blob_meta`; after importing, the operation log's
//!    version vector must have grown only on those peers (and the device's
//!    own), and cover every span.
//! 3. **Lamport values.** Loro 1.21.4 recomputes every imported change's
//!    Lamport value from its dependencies and ignores the value in the blob
//!    (confirmed in `tests/loro_confirmations.rs`), so no check is needed.
//! 4. **Overlap.** Two envelopes whose spans overlap are both quarantined
//!    as equivocation, unless their updates are byte-identical, in which
//!    case the later one in `(sender, device seq, envelope hash)` order is a
//!    duplicate. Honest devices seal each span once (see
//!    [`crate::outbox`]), so any other overlap is equivocation.
//! 5. **Hostile input.** A Loro error or panic while decoding or importing
//!    quarantines the envelope ([`crate::crdt::guarded`]).
//! 6. **Roots.** Every root container the imported operations touch is a
//!    schema root of kind map ([`crate::crdt::check_roots_in`]), so a
//!    mergeable child container's synthetic root is refused too.
//!
//! Every check depends only on the envelope, its causal past and the other
//! envelopes' spans, so every device with the same accepted set reaches the
//! same statuses, whatever order envelopes arrived in. A failure found
//! while importing (checks 2, 5 and 6) is remembered, and counts while the
//! envelope could be imported: a device that never held the envelope's
//! dependencies couldn't have found it, and holds the envelope instead.
//!
//! # Scratch copy or direct import
//!
//! With [`CheckMode::Scratch`] a batch of importable envelopes is imported
//! into a copy of the working copy (`LoroDoc::fork`) and checked there; the
//! working copy only ever receives checked changes. With
//! [`CheckMode::Direct`], the default, they are imported into the working
//! copy, checked there, and the document is rebuilt if a check fails. The
//! copy is made once per batch, not per envelope; `benches/changes.rs`
//! measures both (see [`CheckMode`]).
//!
//! # Rebuilds
//!
//! A removal (a newly learned cut, a new quarantine, an equivocation)
//! rebuilds the document: an empty `LoroDoc`, then every accepted envelope
//! that passes the checks, then the device's own changes that no accepted
//! envelope covers yet (unsealed, or sealed and not yet echoed back).

use std::collections::{BTreeMap, BTreeSet};

use bello_crypto::{EnvelopeHash, Zeroizing};
use loro::{EncodedBlobMode, ExportMode, ID, IdSpan, ImportBlobOutcome, LoroDoc, VersionVector};

use crate::change::ChangePayload;
use crate::crdt::{self, Guarded, guarded};
use crate::deep::DocumentType;
use crate::error::{DecodeError, StateError};
use crate::ids::{DeviceKeyId, DocumentId, SpaceId};
use crate::peer::{PeerId, derive_peer, is_reserved};

/// The document a [`Replica`] keeps up to date: a plain Loro document, or a
/// draft that reads one.
pub trait WorkingCopy {
    /// The Loro document.
    fn doc(&self) -> &LoroDoc;
    /// Called after accepted changes were imported into [`doc`](Self::doc),
    /// so a draft can read its model again.
    fn imported(&mut self);
    /// Replaces the document after a rebuild, and reads it again. The new
    /// document is configured ([`crdt::configure`]) and writes under the
    /// same peer.
    fn replace(&mut self, doc: LoroDoc);
}

impl WorkingCopy for LoroDoc {
    fn doc(&self) -> &LoroDoc {
        self
    }

    fn imported(&mut self) {}

    fn replace(&mut self, doc: LoroDoc) {
        *self = doc;
    }
}

/// An accepted change envelope for the replica's document: from
/// `bello-log`'s evaluation, routed by document id.
#[derive(Clone)]
pub struct ReceivedChange {
    /// The envelope hash.
    pub envelope_hash: EnvelopeHash,
    /// The sender's device id (header field 7).
    pub sender: DeviceKeyId,
    /// The sender's device seq (header field 8).
    pub device_seq: u64,
    /// The decrypted plaintext: a change payload.
    pub plaintext: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for ReceivedChange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReceivedChange")
            .field("envelope_hash", &self.envelope_hash)
            .field("sender", &self.sender)
            .field("device_seq", &self.device_seq)
            .field("plaintext_len", &self.plaintext.len())
            .finish()
    }
}

/// A change envelope for the replica's document that the envelope layer
/// quarantined, so its plaintext isn't available (a cut, a permission, or
/// device-seq equivocation). Envelopes that depend on what it may have
/// written are dependent-quarantined rather than held forever.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreadable {
    /// The envelope hash.
    pub envelope_hash: EnvelopeHash,
    /// The sender's device id.
    pub sender: DeviceKeyId,
}

/// Why importing an envelope's updates failed (check 5).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Hostile {
    /// Loro returned an error; its message, for diagnostics only.
    Loro(String),
    /// Loro panicked.
    Panicked,
    /// The updates are a snapshot, not updates.
    NotUpdates,
    /// The updates hold no changes.
    Empty,
}

impl From<Guarded> for Hostile {
    fn from(g: Guarded) -> Self {
        match g {
            Guarded::Loro(e) => Hostile::Loro(e.to_string()),
            Guarded::Panicked => Hostile::Panicked,
        }
    }
}

/// Why an envelope is quarantined.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Quarantine {
    /// Check 1: the payload doesn't decode.
    Payload(DecodeError),
    /// Check 1: the payload's document type isn't this document's.
    WrongDocumentType(DocumentType),
    /// Check 2: a listed session's peer is reserved.
    ReservedSession(u64),
    /// Check 2: the updates write under peers other than the listed
    /// sessions', or don't use every listed session.
    Peers,
    /// Check 4: the envelope's spans overlap these envelopes' with
    /// different updates. Admins are alerted, as for device seqs.
    Equivocation(BTreeSet<EnvelopeHash>),
    /// Check 5: the updates couldn't be decoded or imported.
    Hostile(Hostile),
    /// Check 6: the operations touch a root outside the schema, or a schema
    /// root of another kind.
    Roots(StateError),
}

/// What became of an accepted change envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// Its changes are in the working copy.
    Applied,
    /// Byte-identical updates to an earlier envelope's over the same spans.
    Duplicate {
        /// The envelope that carries them.
        of: EnvelopeHash,
    },
    /// Waiting for these changes, which no received envelope provides yet.
    Held {
        /// Changes it depends on that aren't in the working copy.
        missing: Vec<ID>,
    },
    /// Failed a check.
    Quarantined(Quarantine),
    /// Depends on changes in quarantined or dependent-quarantined
    /// envelopes, or that an unreadable quarantined envelope may hold.
    DependentQuarantined {
        /// The envelopes it depends on.
        on: BTreeSet<EnvelopeHash>,
    },
}

/// How incoming envelopes are checked before they reach the working copy.
///
/// `benches/changes.rs` measured both on the 5,000-cell fixture (release
/// build, a development laptop, three runs): a scratch copy costs 1.8 to
/// 3 ms, so one relabel envelope takes 3.5 to 6 ms checked in a copy
/// against under 0.1 ms checked in the working copy; a rebuild from all 317
/// envelopes takes 60 to 130 ms, the same as importing them unchecked. The copy grows with
/// the document and is paid for every honest envelope, while a rebuild is
/// paid only when a member device sends content that fails a check, which
/// then stays quarantined. So the default is [`CheckMode::Direct`], the
/// design's fallback.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CheckMode {
    /// Import into a copy of the working copy, check, then import into the
    /// working copy.
    Scratch,
    /// Import into the working copy, check, and rebuild if a check fails.
    #[default]
    Direct,
}

/// What a call changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Whether the document was rebuilt.
    pub rebuilt: bool,
    /// Envelopes whose status changed, with the new status.
    pub changed: BTreeMap<EnvelopeHash, Status>,
    /// Envelopes found to equivocate, newly: admins are alerted.
    pub equivocations: BTreeSet<EnvelopeHash>,
}

/// How many of a device's first sessions an unreadable quarantined
/// envelope is taken to cover, besides the sessions its sender's readable
/// envelopes list. Devices move to a new session only after an unclean
/// shutdown, so sessions stay few; a dependency on a later session of such
/// a device leaves its dependents held rather than dependent-quarantined,
/// which hides them just the same.
pub const UNREADABLE_SESSIONS: u64 = 64;

/// Canonical order: sender device id, device seq, envelope hash.
type Key = (DeviceKeyId, u64, EnvelopeHash);

#[derive(Clone)]
struct Parsed {
    payload: ChangePayload,
    /// The ID spans the updates cover, one per peer, from the blob's
    /// metadata.
    spans: Vec<IdSpan>,
    /// Dependencies outside the updates, from the blob's metadata.
    deps: Vec<ID>,
}

#[derive(Clone)]
struct Entry {
    parsed: Option<Parsed>,
    /// A failure of checks 1 and 2 on the payload alone.
    fault: Option<Quarantine>,
    /// A failure found when importing it (checks 2, 5 and 6), a property of
    /// the envelope and its causal past, so it is never retried. It counts
    /// only while the envelope could be imported: a device that doesn't
    /// hold its dependencies couldn't have found it, and holds it instead.
    learned: Option<Quarantine>,
    /// Changes its updates need that the metadata didn't list, learned when
    /// an import left part of it waiting (a gap in its own spans).
    extra_deps: Vec<ID>,
    /// Whether its changes are in the working copy.
    in_doc: bool,
    status: Status,
}

/// The accepted change envelopes of one document, and the working copy
/// built from them.
pub struct Replica<W: WorkingCopy = LoroDoc> {
    space: SpaceId,
    document: DocumentId,
    doc_type: DocumentType,
    own_peers: BTreeSet<u64>,
    mode: CheckMode,
    working: W,
    entries: BTreeMap<Key, Entry>,
    hashes: BTreeMap<EnvelopeHash, Key>,
    unreadable: BTreeMap<EnvelopeHash, DeviceKeyId>,
    rebuilds: u64,
}

impl<W: WorkingCopy> core::fmt::Debug for Replica<W> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Replica")
            .field("doc_type", &self.doc_type)
            .field("envelopes", &self.entries.len())
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

/// How to rebuild the state a batch was imported into, to find a culprit.
#[derive(Clone, Copy)]
enum Base {
    /// A copy of the working copy (the batch went into a copy of it).
    Working,
    /// The envelopes in the document (the batch went into the working copy
    /// or a document being rebuilt, which may now be inconsistent).
    Applied,
}

/// The outcome of importing one batch.
enum Batch {
    /// Every envelope imported and passed.
    Passed,
    /// Some envelopes failed; their faults or extra dependencies are
    /// recorded. The document imported into must be discarded.
    Failed,
}

impl<W: WorkingCopy> Replica<W> {
    /// A replica of `document` (of `doc_type`) in `space`, around
    /// `working`, with no envelopes yet. `own_peers` are the peers this
    /// device writes the document under
    /// ([`crate::outbox::own_sessions`]): its commits on them survive a
    /// rebuild.
    pub fn new(
        space: SpaceId,
        document: DocumentId,
        doc_type: DocumentType,
        working: W,
        own_peers: impl IntoIterator<Item = PeerId>,
        mode: CheckMode,
    ) -> Self {
        Self {
            space,
            document,
            doc_type,
            own_peers: own_peers.into_iter().map(PeerId::get).collect(),
            mode,
            working,
            entries: BTreeMap::new(),
            hashes: BTreeMap::new(),
            unreadable: BTreeMap::new(),
            rebuilds: 0,
        }
    }

    /// The working copy.
    pub fn working(&self) -> &W {
        &self.working
    }

    /// The working copy, for local edits through its own API.
    pub fn working_mut(&mut self) -> &mut W {
        &mut self.working
    }

    /// Adds a peer this device writes under (a new session).
    pub fn add_own_peer(&mut self, peer: PeerId) {
        self.own_peers.insert(peer.get());
    }

    /// The document type.
    pub fn doc_type(&self) -> DocumentType {
        self.doc_type
    }

    /// How many times the document was rebuilt.
    pub fn rebuilds(&self) -> u64 {
        self.rebuilds
    }

    /// The status of an envelope, if the replica has it.
    pub fn status(&self, envelope_hash: &EnvelopeHash) -> Option<&Status> {
        self.hashes
            .get(envelope_hash)
            .map(|k| &self.entries[k].status)
    }

    /// Every envelope's status, in canonical order.
    pub fn statuses(&self) -> impl Iterator<Item = (EnvelopeHash, &Status)> + '_ {
        self.entries.iter().map(|(k, e)| (k.2, &e.status))
    }

    /// Changes this device wrote that wait in the working copy for a
    /// dependency no accepted envelope provides any more, after a rebuild
    /// removed it. They apply if it returns; otherwise the author can
    /// re-apply them ([`crate::reapply`]).
    pub fn orphaned_own_changes(&self) -> Option<Vec<u8>> {
        self.working.doc().export_pending_updates().ok().flatten()
    }

    /// Adds accepted envelopes and imports what can be imported.
    pub fn add(&mut self, changes: impl IntoIterator<Item = ReceivedChange>) -> Report {
        let before = self.snapshot_statuses();
        for c in changes {
            self.insert(c);
        }
        let rebuilt = self.settle();
        self.report(before, rebuilt)
    }

    /// Records envelopes the envelope layer quarantined for this document,
    /// whose plaintext isn't available.
    pub fn add_unreadable(&mut self, unreadable: impl IntoIterator<Item = Unreadable>) -> Report {
        let before = self.snapshot_statuses();
        for u in unreadable {
            self.unreadable.insert(u.envelope_hash, u.sender);
        }
        let rebuilt = self.settle();
        self.report(before, rebuilt)
    }

    /// Makes the replica's envelopes exactly `accepted` (with `unreadable`
    /// as the envelope layer's quarantined ones): new envelopes are
    /// imported incrementally; if any envelope is no longer accepted, the
    /// document is rebuilt from the rest.
    pub fn sync(
        &mut self,
        accepted: impl IntoIterator<Item = ReceivedChange>,
        unreadable: impl IntoIterator<Item = Unreadable>,
    ) -> Report {
        let before = self.snapshot_statuses();
        let accepted: Vec<ReceivedChange> = accepted.into_iter().collect();
        let keep: BTreeSet<EnvelopeHash> = accepted.iter().map(|c| c.envelope_hash).collect();
        let gone: Vec<EnvelopeHash> = self
            .hashes
            .keys()
            .filter(|h| !keep.contains(h))
            .copied()
            .collect();
        self.unreadable = unreadable
            .into_iter()
            .map(|u| (u.envelope_hash, u.sender))
            .collect();
        for c in accepted {
            self.insert(c);
        }
        let mut rebuilt = false;
        if !gone.is_empty() {
            for h in &gone {
                if let Some(k) = self.hashes.remove(h) {
                    self.entries.remove(&k);
                }
            }
            self.rebuild_now();
            rebuilt = true;
        }
        rebuilt |= self.settle();
        let mut report = self.report(before, rebuilt);
        for h in gone {
            report.changed.remove(&h);
        }
        report
    }

    /// Removes envelopes (no longer accepted) and rebuilds the document.
    pub fn remove(&mut self, envelope_hashes: &[EnvelopeHash]) -> Report {
        let before = self.snapshot_statuses();
        for h in envelope_hashes {
            if let Some(k) = self.hashes.remove(h) {
                self.entries.remove(&k);
            }
            self.unreadable.remove(h);
        }
        self.rebuild_now();
        self.settle();
        let mut report = self.report(before, true);
        for h in envelope_hashes {
            report.changed.remove(h);
        }
        report
    }

    /// Rebuilds the document from the accepted envelopes.
    pub fn rebuild(&mut self) -> Report {
        let before = self.snapshot_statuses();
        self.rebuild_now();
        self.settle();
        self.report(before, true)
    }

    // ----- Internals -----

    fn snapshot_statuses(&self) -> BTreeMap<EnvelopeHash, Status> {
        self.entries
            .iter()
            .map(|(k, e)| (k.2, e.status.clone()))
            .collect()
    }

    fn report(&self, before: BTreeMap<EnvelopeHash, Status>, rebuilt: bool) -> Report {
        let mut report = Report {
            rebuilt,
            ..Report::default()
        };
        for (k, e) in &self.entries {
            if before.get(&k.2) != Some(&e.status) {
                report.changed.insert(k.2, e.status.clone());
                if matches!(e.status, Status::Quarantined(Quarantine::Equivocation(_))) {
                    report.equivocations.insert(k.2);
                }
            }
        }
        report
    }

    fn insert(&mut self, c: ReceivedChange) {
        if self.hashes.contains_key(&c.envelope_hash) {
            return;
        }
        let key = (c.sender, c.device_seq, c.envelope_hash);
        let (parsed, fault) = match self.parse(&c) {
            Ok(p) => (Some(p), None),
            Err(q) => (None, Some(q)),
        };
        let status = match &fault {
            Some(q) => Status::Quarantined(q.clone()),
            None => Status::Held {
                missing: Vec::new(),
            },
        };
        self.hashes.insert(c.envelope_hash, key);
        self.entries.insert(
            key,
            Entry {
                parsed,
                fault,
                learned: None,
                extra_deps: Vec::new(),
                in_doc: false,
                status,
            },
        );
    }

    /// Checks 1 and 2 on the payload alone, and reads the blob's metadata.
    fn parse(&self, c: &ReceivedChange) -> Result<Parsed, Quarantine> {
        let payload = ChangePayload::decode(&c.plaintext).map_err(Quarantine::Payload)?;
        if payload.doc_type != self.doc_type {
            return Err(Quarantine::WrongDocumentType(payload.doc_type));
        }
        let mut allowed = BTreeSet::new();
        for s in &payload.sessions {
            let peer = derive_peer(&self.space, &self.document, &c.sender, *s);
            if is_reserved(peer) {
                return Err(Quarantine::ReservedSession(*s));
            }
            allowed.insert(peer);
        }
        let meta = guarded(|| LoroDoc::decode_import_blob_meta(&payload.updates, true))
            .map_err(|g| Quarantine::Hostile(g.into()))?;
        if meta.mode != EncodedBlobMode::Updates {
            return Err(Quarantine::Hostile(Hostile::NotUpdates));
        }
        if meta.change_num == 0 || meta.partial_end_vv.is_empty() {
            return Err(Quarantine::Hostile(Hostile::Empty));
        }
        let peers: BTreeSet<u64> = meta.partial_end_vv.keys().copied().collect();
        if peers != allowed {
            return Err(Quarantine::Peers);
        }
        let mut spans = Vec::with_capacity(peers.len());
        for (peer, end) in meta.partial_end_vv.iter() {
            let start = meta.partial_start_vv.get(peer).copied().unwrap_or(0);
            if start < 0 || *end <= start {
                return Err(Quarantine::Hostile(Hostile::Empty));
            }
            spans.push(IdSpan::new(*peer, start, *end));
        }
        spans.sort_by_key(|s| s.peer);
        let deps = meta.start_frontiers.iter().collect();
        Ok(Parsed {
            payload,
            spans,
            deps,
        })
    }

    /// Check 4 over every parsed envelope: for each, the envelopes whose
    /// spans overlap its own with different updates, and the earliest one
    /// with the same updates.
    fn overlaps(&self) -> BTreeMap<Key, (BTreeSet<EnvelopeHash>, Option<Key>)> {
        let mut by_peer: BTreeMap<u64, Vec<(i32, i32, Key)>> = BTreeMap::new();
        for (k, e) in &self.entries {
            if let Some(p) = &e.parsed {
                for s in &p.spans {
                    by_peer
                        .entry(s.peer)
                        .or_default()
                        .push((s.counter.start, s.counter.end, *k));
                }
            }
        }
        let mut out: BTreeMap<Key, (BTreeSet<EnvelopeHash>, Option<Key>)> = BTreeMap::new();
        for spans in by_peer.values_mut() {
            spans.sort();
            for i in 0..spans.len() {
                let (_, end_i, ki) = spans[i];
                for &(start_j, _, kj) in &spans[i + 1..] {
                    if start_j >= end_i {
                        break;
                    }
                    if ki == kj {
                        continue;
                    }
                    let same = self.updates(&ki) == self.updates(&kj);
                    for (a, b) in [(ki, kj), (kj, ki)] {
                        let slot = out.entry(a).or_default();
                        if same {
                            if b < a && slot.1.is_none_or(|first| b < first) {
                                slot.1 = Some(b);
                            }
                        } else {
                            slot.0.insert(b.2);
                        }
                    }
                }
            }
        }
        out
    }

    fn updates(&self, k: &Key) -> &[u8] {
        self.entries[k]
            .parsed
            .as_ref()
            .map_or(&[][..], |p| &p.payload.updates)
    }

    /// The status every envelope has before importing: a fault,
    /// equivocation or duplicate; `None` for a candidate to import.
    fn base_statuses(&self) -> BTreeMap<Key, Option<Status>> {
        let overlaps = self.overlaps();
        self.entries
            .iter()
            .map(|(k, e)| {
                let status = if let Some(f) = &e.fault {
                    Some(Status::Quarantined(f.clone()))
                } else {
                    match overlaps.get(k) {
                        Some((conflicts, _)) if !conflicts.is_empty() => Some(Status::Quarantined(
                            Quarantine::Equivocation(conflicts.clone()),
                        )),
                        Some((_, Some(first))) => Some(Status::Duplicate { of: first.2 }),
                        _ => None,
                    }
                };
                (*k, status)
            })
            .collect()
    }

    /// Imports whatever can be imported and classifies the rest. Returns
    /// whether the document was rebuilt.
    fn settle(&mut self) -> bool {
        let mut rebuilt = false;
        loop {
            let base = self.base_statuses();
            // An envelope in the document that is now a fault or an
            // equivocator must come out: rebuild. One that became a
            // duplicate hands its place to the earlier identical envelope.
            let mut must_rebuild = false;
            for (k, status) in &base {
                let in_doc = self.entries[k].in_doc;
                match status {
                    Some(Status::Duplicate { of }) if in_doc => {
                        let of_key = self.hashes[of];
                        self.entries.get_mut(&of_key).expect("exists").in_doc = true;
                        self.entries.get_mut(k).expect("exists").in_doc = false;
                    }
                    Some(Status::Quarantined(_)) if in_doc => must_rebuild = true,
                    _ => {}
                }
            }
            if must_rebuild {
                self.rebuild_now();
                rebuilt = true;
                continue;
            }
            let batch = self.importable(&base, &self.working.doc().oplog_vv());
            if batch.is_empty() {
                // Faults found on import count where the envelope could be
                // imported now.
                let vv = self.working.doc().oplog_vv();
                let mut base = base;
                for (k, e) in &self.entries {
                    if let Some(q) = &e.learned
                        && base[k].is_none()
                        && self.ready(e, &vv)
                    {
                        base.insert(*k, Some(Status::Quarantined(q.clone())));
                    }
                }
                self.classify(&base);
                return rebuilt;
            }
            match self.mode {
                CheckMode::Scratch => {
                    let scratch = fork(self.working.doc());
                    match self.import_checked(&scratch, &batch, Base::Working) {
                        Batch::Failed => continue,
                        Batch::Passed => {}
                    }
                    drop(scratch);
                    let blobs = self.blobs(&batch);
                    let ok = guarded(|| self.working.doc().import_batch(&blobs)).is_ok()
                        && covers(&self.working.doc().oplog_vv(), &self.spans(&batch));
                    if !ok {
                        // The checked copy imported these; the working copy
                        // should too. Start again from the envelopes.
                        self.rebuild_now();
                        rebuilt = true;
                        continue;
                    }
                    for k in &batch {
                        self.entries.get_mut(k).expect("exists").in_doc = true;
                    }
                    self.working.imported();
                }
                CheckMode::Direct => {
                    let doc = self.working.doc().clone();
                    match self.import_checked(&doc, &batch, Base::Applied) {
                        Batch::Passed => {
                            for k in &batch {
                                self.entries.get_mut(k).expect("exists").in_doc = true;
                            }
                            self.working.imported();
                        }
                        Batch::Failed => {
                            self.rebuild_now();
                            rebuilt = true;
                        }
                    }
                }
            }
        }
    }

    /// Whether an envelope's dependencies, and the start of each of its
    /// spans, are in a document at `vv`.
    fn ready(&self, e: &Entry, vv: &VersionVector) -> bool {
        let Some(p) = &e.parsed else { return false };
        p.deps
            .iter()
            .chain(&e.extra_deps)
            .all(|d| vv.includes_id(*d))
            && p.spans
                .iter()
                .all(|s| vv.get(&s.peer).copied().unwrap_or(0) >= s.counter.start)
    }

    /// The candidates that can be imported into a document at `vv`, in
    /// canonical order: their dependencies and the start of each span are
    /// in the document, or in other importable candidates.
    fn importable(&self, base: &BTreeMap<Key, Option<Status>>, vv: &VersionVector) -> Vec<Key> {
        let mut prefix = vv.clone();
        let mut chosen = BTreeSet::new();
        loop {
            let mut progress = false;
            for (k, e) in &self.entries {
                if e.in_doc || chosen.contains(k) || base[k].is_some() || e.learned.is_some() {
                    continue;
                }
                let Some(p) = &e.parsed else { continue };
                if self.ready(e, &prefix) {
                    for s in &p.spans {
                        prefix.extend_to_include_end_id(ID::new(s.peer, s.counter.end));
                    }
                    chosen.insert(*k);
                    progress = true;
                }
            }
            if !progress {
                break;
            }
        }
        chosen.into_iter().collect()
    }

    fn blobs(&self, batch: &[Key]) -> Vec<Vec<u8>> {
        batch.iter().map(|k| self.updates(k).to_vec()).collect()
    }

    fn spans(&self, batch: &[Key]) -> Vec<IdSpan> {
        batch
            .iter()
            .flat_map(|k| {
                self.entries[k]
                    .parsed
                    .as_ref()
                    .map(|p| p.spans.clone())
                    .unwrap_or_default()
            })
            .collect()
    }

    /// Imports `batch` into `doc` and runs checks 2, 5 and 6 on it. On
    /// failure, records each culprit's fault (or the dependencies it turned
    /// out to lack) and returns [`Batch::Failed`]: `doc` must then be
    /// discarded. `base` says how to make a copy of `doc` as it was before
    /// the batch, to find a culprit.
    fn import_checked(&mut self, doc: &LoroDoc, batch: &[Key], base: Base) -> Batch {
        let before = doc.oplog_vv();
        if self.load(doc, batch, base).is_err() {
            return Batch::Failed;
        }
        let after = doc.oplog_vv();
        // Check 2: growth only on the batch's peers and the device's own
        // (own changes parked by an earlier rebuild may apply now). Loro
        // imports what the metadata describes, so this is a second line of
        // defence; a breach is traced to its envelope one blob at a time.
        let mut failed = false;
        let allowed: BTreeSet<u64> = self
            .spans(batch)
            .iter()
            .map(|s| s.peer)
            .chain(self.own_peers.iter().copied())
            .collect();
        if after.iter().any(|(peer, end)| {
            *end > before.get(peer).copied().unwrap_or(0) && !allowed.contains(peer)
        }) {
            self.find_peer_breach(batch, base);
            return Batch::Failed;
        }
        for k in batch {
            let spans = self.entries[k]
                .parsed
                .as_ref()
                .map(|p| p.spans.clone())
                .unwrap_or_default();
            // A span not fully imported waits on a change its metadata
            // didn't list: a gap inside its own spans.
            let mut missing = Vec::new();
            for s in &spans {
                let have = after.get(&s.peer).copied().unwrap_or(0);
                if have < s.counter.end {
                    missing.push(ID::new(s.peer, have));
                }
            }
            if !missing.is_empty() {
                let e = self.entries.get_mut(k).expect("exists");
                e.extra_deps.extend(missing);
                e.extra_deps.sort();
                e.extra_deps.dedup();
                failed = true;
                continue;
            }
            // Check 6 on what this envelope added.
            for s in &spans {
                let from = before
                    .get(&s.peer)
                    .copied()
                    .unwrap_or(0)
                    .max(s.counter.start);
                if from >= s.counter.end {
                    continue;
                }
                if let Err(e) = crdt::check_roots_in(
                    doc,
                    self.doc_type,
                    IdSpan::new(s.peer, from, s.counter.end),
                ) {
                    self.fault(k, Quarantine::Roots(e));
                    failed = true;
                    break;
                }
            }
        }
        if failed { Batch::Failed } else { Batch::Passed }
    }

    /// Check 5: imports `batch` into `doc` with `import_batch_detailed`. A
    /// blob Loro refuses is faulted. If Loro rolls the whole batch back or
    /// panics, the blobs are imported one at a time into a copy of the
    /// document as it was, in canonical order, and the first that fails is
    /// faulted; if none fails alone after a rollback, `doc` receives them
    /// one at a time instead.
    fn load(&mut self, doc: &LoroDoc, batch: &[Key], base: Base) -> Result<(), ()> {
        let blobs = self.blobs(batch);
        let panicked = match guarded(|| doc.import_batch_detailed(&blobs)) {
            Ok(d) if d.rollback_error.is_none() => {
                let mut failed = false;
                for (k, outcome) in batch.iter().zip(&d.blobs) {
                    if let ImportBlobOutcome::Failed(e) = outcome {
                        self.fault(k, Quarantine::Hostile(Hostile::Loro(e.to_string())));
                        failed = true;
                    }
                }
                return if failed { Err(()) } else { Ok(()) };
            }
            Ok(_) => false,
            Err(_) => true,
        };
        let copy = match base {
            Base::Working => fork(self.working.doc()),
            Base::Applied => self.rebuilt_applied(),
        };
        for (k, blob) in batch.iter().zip(&blobs) {
            if let Err(g) = guarded(|| copy.import(blob)) {
                self.fault(k, Quarantine::Hostile(g.into()));
                return Err(());
            }
        }
        if panicked {
            // Loro panicked on the batch but on no blob alone: a Loro bug.
            // Fault the last blob, which completed the state Loro failed on,
            // so the document can still be built.
            if let Some(k) = batch.last() {
                self.fault(k, Quarantine::Hostile(Hostile::Panicked));
            }
            return Err(());
        }
        // Rolled back as a batch, but every blob imports alone: import them
        // one at a time (the rollback left `doc` as it was).
        for (k, blob) in batch.iter().zip(&blobs) {
            if let Err(g) = guarded(|| doc.import(blob)) {
                self.fault(k, Quarantine::Hostile(g.into()));
                return Err(());
            }
        }
        Ok(())
    }

    /// Imports `batch` one blob at a time into a copy of the document as it
    /// was, and faults the first whose import grew a peer outside its own
    /// spans and the device's own peers (check 2).
    fn find_peer_breach(&mut self, batch: &[Key], base: Base) {
        let copy = match base {
            Base::Working => fork(self.working.doc()),
            Base::Applied => self.rebuilt_applied(),
        };
        for k in batch {
            let before = copy.oplog_vv();
            let blob = self.updates(k).to_vec();
            if let Err(g) = guarded(|| copy.import(&blob)) {
                self.fault(k, Quarantine::Hostile(g.into()));
                return;
            }
            let mine: BTreeSet<u64> = self.entries[k]
                .parsed
                .as_ref()
                .map(|p| p.spans.iter().map(|s| s.peer).collect())
                .unwrap_or_default();
            let breach = copy.oplog_vv().iter().any(|(peer, end)| {
                *end > before.get(peer).copied().unwrap_or(0)
                    && !mine.contains(peer)
                    && !self.own_peers.contains(peer)
            });
            if breach {
                self.fault(k, Quarantine::Peers);
                return;
            }
        }
        // No single envelope grew another peer: fault the last, so the
        // document can still be built (a Loro bug if it ever happens).
        if let Some(k) = batch.last() {
            self.fault(k, Quarantine::Peers);
        }
    }

    /// A document holding exactly the envelopes marked as in the document.
    fn rebuilt_applied(&self) -> LoroDoc {
        let doc = crdt::new_doc(PeerId(self.working.doc().peer_id()));
        let applied: Vec<Vec<u8>> = self
            .entries
            .values()
            .filter(|e| e.in_doc)
            .filter_map(|e| e.parsed.as_ref().map(|p| p.payload.updates.clone()))
            .collect();
        if !applied.is_empty() {
            let _ = guarded(|| doc.import_batch(&applied));
        }
        doc
    }

    fn fault(&mut self, k: &Key, q: Quarantine) {
        let e = self.entries.get_mut(k).expect("exists");
        e.learned = Some(q.clone());
        e.status = Status::Quarantined(q);
    }

    /// Rebuilds the working copy from the envelopes that pass, then adds
    /// back this device's own changes that no accepted envelope covers.
    fn rebuild_now(&mut self) {
        self.rebuilds += 1;
        let old = self.working.doc().clone();
        let peer = PeerId(old.peer_id());
        let doc = loop {
            for e in self.entries.values_mut() {
                e.in_doc = false;
            }
            let doc = crdt::new_doc(peer);
            let mut failed = false;
            loop {
                let base = self.base_statuses();
                let batch = self.importable(&base, &doc.oplog_vv());
                if batch.is_empty() {
                    break;
                }
                match self.import_checked(&doc, &batch, Base::Applied) {
                    Batch::Passed => {
                        for k in &batch {
                            self.entries.get_mut(k).expect("exists").in_doc = true;
                        }
                    }
                    Batch::Failed => {
                        failed = true;
                        break;
                    }
                }
            }
            if !failed {
                break doc;
            }
        };
        // The device's own changes beyond what accepted envelopes hold. If
        // the old document is unusable (Loro panicked on it), they are lost
        // here; the local store still has them.
        let old_vv = guarded(|| Ok(old.oplog_vv())).unwrap_or_default();
        let new_vv = doc.oplog_vv();
        let own: Vec<IdSpan> = self
            .own_peers
            .iter()
            .filter_map(|p| {
                let from = new_vv.get(p).copied().unwrap_or(0);
                let to = old_vv.get(p).copied().unwrap_or(0);
                (to > from).then(|| IdSpan::new(*p, from, to))
            })
            .collect();
        if !own.is_empty()
            && let Ok(bytes) = guarded(|| {
                old.export(ExportMode::updates_in_range(own.clone()))
                    .map_err(|e| loro::LoroError::DecodeError(e.to_string().into()))
            })
        {
            // If a dependency is gone, Loro parks them until it returns
            // (orphaned_own_changes).
            let _ = guarded(|| doc.import(&bytes));
        }
        self.working.replace(doc);
    }

    /// Statuses for everything not in the document: held, or
    /// dependent-quarantined, computed to a fixpoint.
    fn classify(&mut self, base: &BTreeMap<Key, Option<Status>>) {
        let vv = self.working.doc().oplog_vv();
        // Spans of quarantined envelopes with readable spans.
        let mut bad: Vec<(IdSpan, EnvelopeHash)> = Vec::new();
        // Spans of readable envelopes that aren't quarantined.
        let mut good: Vec<IdSpan> = Vec::new();
        let mut sender_peers: BTreeMap<DeviceKeyId, BTreeSet<u64>> = BTreeMap::new();
        for (k, e) in &self.entries {
            if let Some(p) = &e.parsed {
                sender_peers
                    .entry(k.0)
                    .or_default()
                    .extend(p.spans.iter().map(|s| s.peer));
                let quarantined = matches!(base[k], Some(Status::Quarantined(_)));
                for s in &p.spans {
                    if quarantined {
                        bad.push((*s, k.2));
                    } else {
                        good.push(*s);
                    }
                }
            }
        }
        // Peers an unreadable quarantined envelope may have written: those
        // its sender uses in readable envelopes, and those of its first
        // UNREADABLE_SESSIONS sessions.
        let mut unreadable_peers: BTreeMap<u64, BTreeSet<EnvelopeHash>> = BTreeMap::new();
        let mut derived: BTreeMap<DeviceKeyId, BTreeSet<u64>> = BTreeMap::new();
        for (h, sender) in &self.unreadable {
            let peers = derived.entry(*sender).or_insert_with(|| {
                (0..UNREADABLE_SESSIONS)
                    .map(|s| derive_peer(&self.space, &self.document, sender, s))
                    .collect()
            });
            for p in peers
                .iter()
                .chain(sender_peers.get(sender).into_iter().flatten())
            {
                unreadable_peers.entry(*p).or_default().insert(*h);
            }
        }
        let inside = |span: &IdSpan, id: &ID| {
            span.peer == id.peer
                && span.counter.start <= id.counter
                && id.counter < span.counter.end
        };

        let mut missing: BTreeMap<Key, Vec<ID>> = BTreeMap::new();
        for (k, e) in &self.entries {
            if e.in_doc || base[k].is_some() {
                continue;
            }
            let Some(p) = &e.parsed else { continue };
            let mut m: Vec<ID> = p
                .deps
                .iter()
                .filter(|d| !vv.includes_id(**d))
                .copied()
                .collect();
            for s in &p.spans {
                let have = vv.get(&s.peer).copied().unwrap_or(0);
                if have < s.counter.start {
                    m.push(ID::new(s.peer, s.counter.start - 1));
                }
            }
            // What an import attempt taught only counts once the envelope
            // could be attempted, as on a device that never held more.
            if m.is_empty() {
                m.extend(e.extra_deps.iter().filter(|d| !vv.includes_id(**d)));
            }
            m.sort();
            m.dedup();
            missing.insert(*k, m);
        }
        let mut dependent: BTreeMap<Key, BTreeSet<EnvelopeHash>> = BTreeMap::new();
        loop {
            let mut progress = false;
            for (k, m) in &missing {
                if dependent.contains_key(k) {
                    continue;
                }
                let mut on = BTreeSet::new();
                for id in m {
                    on.extend(bad.iter().filter(|(s, _)| inside(s, id)).map(|(_, h)| *h));
                    for dk in dependent.keys() {
                        let spans = &self.entries[dk].parsed.as_ref().expect("parsed").spans;
                        if spans.iter().any(|s| inside(s, id)) {
                            on.insert(dk.2);
                        }
                    }
                    if !good.iter().any(|s| inside(s, id))
                        && let Some(hs) = unreadable_peers.get(&id.peer)
                    {
                        on.extend(hs.iter().copied());
                    }
                }
                if !on.is_empty() {
                    dependent.insert(*k, on);
                    progress = true;
                }
            }
            if !progress {
                break;
            }
        }
        let keys: Vec<Key> = self.entries.keys().copied().collect();
        for k in keys {
            let status = if let Some(s) = base[&k].clone() {
                s
            } else if self.entries[&k].in_doc {
                Status::Applied
            } else if let Some(on) = dependent.remove(&k) {
                Status::DependentQuarantined { on }
            } else {
                Status::Held {
                    missing: missing.remove(&k).unwrap_or_default(),
                }
            };
            self.entries.get_mut(&k).expect("exists").status = status;
        }
    }

    // ----- For re-applying quarantined work -----

    /// The updates of an envelope the replica holds, if readable.
    pub(crate) fn updates_of(&self, h: &EnvelopeHash) -> Option<&[u8]> {
        let k = self.hashes.get(h)?;
        self.entries[k]
            .parsed
            .as_ref()
            .map(|p| &p.payload.updates[..])
    }

    /// The spans of an envelope the replica holds, if readable.
    pub(crate) fn spans_of(&self, h: &EnvelopeHash) -> Option<&[IdSpan]> {
        let k = self.hashes.get(h)?;
        self.entries[k].parsed.as_ref().map(|p| &p.spans[..])
    }

    /// The dependencies outside an envelope's updates, if readable.
    pub(crate) fn deps_of(&self, h: &EnvelopeHash) -> Vec<ID> {
        self.hashes
            .get(h)
            .and_then(|k| self.entries[k].parsed.as_ref())
            .map(|p| p.deps.clone())
            .unwrap_or_default()
    }

    /// The sender of an envelope the replica holds.
    pub(crate) fn sender_of(&self, h: &EnvelopeHash) -> Option<DeviceKeyId> {
        self.hashes.get(h).map(|k| k.0)
    }

    /// Readable envelopes that are quarantined or dependent-quarantined, in
    /// canonical order.
    pub(crate) fn not_applied(&self) -> Vec<EnvelopeHash> {
        self.entries
            .iter()
            .filter(|(_, e)| {
                e.parsed.is_some()
                    && matches!(
                        e.status,
                        Status::Quarantined(_) | Status::DependentQuarantined { .. }
                    )
            })
            .map(|(k, _)| k.2)
            .collect()
    }
}

/// A configured copy of `doc` for checking, writing under a throwaway peer:
/// nothing is ever committed to it.
fn fork(doc: &LoroDoc) -> LoroDoc {
    let copy = doc.fork();
    crdt::configure(&copy);
    copy
}

/// Whether `vv` includes every span.
fn covers(vv: &VersionVector, spans: &[IdSpan]) -> bool {
    spans
        .iter()
        .all(|s| vv.get(&s.peer).copied().unwrap_or(0) >= s.counter.end)
}
