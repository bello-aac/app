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
//!    those peers. The updates' spans and listed dependencies come from
//!    `decode_import_blob_meta`; after importing, the operation log's
//!    version vector must have grown only on those peers (and the device's
//!    own), and cover every span. A dependency the metadata doesn't list
//!    (on one of the blob's own peers at or beyond that peer's span end, or
//!    inside a hole in its span) quarantines the envelope
//!    ([`Quarantine::UndeclaredDependency`]).
//! 3. **Lamport values.** Loro 1.21.4 recomputes every imported change's
//!    Lamport value from its dependencies and ignores the value in the blob
//!    (confirmed in `tests/loro_confirmations.rs`), so no check is needed.
//! 4. **Overlap.** Two envelopes whose spans overlap are both quarantined
//!    as equivocation, unless their updates are byte-identical, in which
//!    case the later one in `(sender, device seq, envelope hash)` order is a
//!    duplicate. Honest devices seal each span once (see
//!    [`crate::outbox`]), so any other overlap is equivocation.
//! 5. **Hostile input.** A Loro error while decoding or importing
//!    quarantines the envelope. Panics are caught ([`crate::crdt::guarded`])
//!    as a safety net: a panic is a Loro bug, and a document Loro panicked
//!    on is never used again.
//! 6. **Roots.** Every root container the imported operations touch is a
//!    schema root of kind map ([`crate::crdt::check_roots_in`]), so a
//!    mergeable child container's synthetic root is refused too.
//!
//! Envelopes are imported one at a time in dependency order (a topological
//! sort over the spans envelopes provide), so every check applies to
//! exactly one envelope. Every check depends only on the envelope, its
//! causal past and the other envelopes' spans, so every device with the
//! same accepted set reaches the same statuses, whatever order envelopes
//! arrived in. A failure found while importing (checks 2, 5 and 6) is
//! remembered, and counts while the envelope could be imported: a device
//! that never held the envelope's dependencies couldn't have found it, and
//! holds the envelope instead.
//!
//! # Scratch copy or direct import
//!
//! With [`CheckMode::Scratch`] the importable envelopes are imported into a
//! copy of the working copy (`LoroDoc::fork`) and checked there; the
//! working copy only ever receives checked changes. With
//! [`CheckMode::Direct`], the default, they are imported into the working
//! copy, checked there, and the document is rebuilt if a check fails. The
//! copy is made once per round, not per envelope; `benches/changes.rs`
//! measures both (see [`CheckMode`]).
//!
//! # Rebuilds and the device's own changes
//!
//! A removal (a newly learned cut, a new quarantine, an equivocation)
//! rebuilds the document: an empty `LoroDoc`, then every accepted envelope
//! that passes the checks, then the device's own changes that no accepted
//! envelope covers yet. Own changes come back only while they are unsealed
//! or sealed and awaiting acceptance: the spans of an own envelope that is
//! quarantined or dependent-quarantined ([`Replica::record_sealed`]) are
//! left out. Own changes whose dependency is gone wait inside Loro; the
//! replica keeps them as update bytes, re-imports them on every rebuild,
//! and drops them once they are in the document. Before importing into the
//! working copy, the replica copies the own changes out, so a Loro panic
//! there loses none of them.
//!
//! # Local storage
//!
//! The local store (`bello-store`) keeps what a replica can't recompute
//! from the envelopes: the faults found on import
//! ([`Replica::learned_faults`], given back with
//! [`Replica::restore_learned_faults`] so a restart needn't import hostile
//! envelopes again), the spans of each sealed own envelope (given back with
//! [`Replica::record_sealed`]), and the device's own changes: unsealed
//! commits, sealed envelopes' plaintexts and orphans
//! ([`Replica::orphans`]), given back with
//! [`Replica::restore_own_changes`]. Replica calls never return while an
//! import or rebuild is half done, so whatever is stored between calls is
//! a checked state.

use std::collections::{BTreeMap, BTreeSet};

use bello_crypto::{EnvelopeHash, Zeroizing};
use loro::{EncodedBlobMode, ExportMode, ID, IdSpan, LoroDoc, VersionVector};

use crate::change::ChangePayload;
use crate::crdt::{self, Guarded, guarded};
use crate::deep::DocumentType;
use crate::error::{DecodeError, StateError};
use crate::ids::{DeviceKeyId, DocumentId, SpaceId};
use crate::peer::{PeerId, derive_peer, is_reserved};

/// The document a [`Replica`] keeps up to date: a plain Loro document, or a
/// draft that reads one.
///
/// In [`CheckMode::Direct`] the replica imports unchecked envelopes into
/// [`doc`](Self::doc) and may then rebuild, so nothing may subscribe to the
/// document's events (they would see changes that are later taken out):
/// read the document again in [`imported`](Self::imported) and
/// [`replace`](Self::replace) instead.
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
    /// Loro panicked (a Loro bug).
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
    /// Check 2: a change depends on one of the envelope's own peers at or
    /// beyond that peer's span end, or inside a hole in its span, which the
    /// metadata doesn't list.
    UndeclaredDependency,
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
/// envelopes takes 50 to 130 ms, no more than importing them unchecked, and
/// the cost grows about linearly with the number of envelopes (4,000 small
/// envelopes: about 60 ms all at once, 30 ms to rebuild). The
/// copy grows with the document and is paid for every honest envelope,
/// while a rebuild is paid only when a member device sends content that
/// fails a check, which then stays quarantined. So the default is
/// [`CheckMode::Direct`], the design's fallback.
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

impl Parsed {
    /// The changes this envelope needs before it can be imported: its
    /// listed dependencies, and the change before each span.
    fn requirements(&self) -> impl Iterator<Item = ID> + '_ {
        self.deps.iter().copied().chain(
            self.spans
                .iter()
                .filter(|s| s.counter.start > 0)
                .map(|s| ID::new(s.peer, s.counter.start - 1)),
        )
    }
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
    /// Check 4's verdict: equivocation or duplicate.
    overlap: Option<Status>,
    /// Whether its changes are in the working copy.
    in_doc: bool,
    status: Status,
}

impl Entry {
    /// The status that doesn't depend on importing: a fault, equivocation
    /// or duplicate. `None` for a candidate to import.
    fn base(&self) -> Option<Status> {
        match &self.fault {
            Some(f) => Some(Status::Quarantined(f.clone())),
            None => self.overlap.clone(),
        }
    }
}

/// One peer's spans: disjoint segments keyed by start, each with its end
/// and the envelopes whose spans make it up. Honest envelopes never
/// overlap, so each segment is one envelope's span; overlapping spans merge
/// into one segment.
#[derive(Clone, Default)]
struct PeerSpans {
    segments: BTreeMap<i32, Segment>,
}

/// A segment's end, and each envelope's key, start and end in it.
type Segment = (i32, Vec<(Key, i32, i32)>);

impl PeerSpans {
    /// The spans that overlap `start..end`.
    fn overlapping(&self, start: i32, end: i32) -> Vec<(Key, i32, i32)> {
        let mut out = Vec::new();
        for (_, (seg_end, spans)) in self.segments.range(..end).rev() {
            if *seg_end <= start {
                break;
            }
            out.extend(
                spans
                    .iter()
                    .filter(|(_, s, e)| *s < end && start < *e)
                    .copied(),
            );
        }
        out
    }

    /// The envelopes whose span holds `counter`.
    fn holding(&self, counter: i32) -> Vec<Key> {
        match self.segments.range(..=counter).next_back() {
            Some((_, (end, spans))) if counter < *end => spans
                .iter()
                .filter(|(_, s, e)| *s <= counter && counter < *e)
                .map(|(k, _, _)| *k)
                .collect(),
            _ => Vec::new(),
        }
    }

    fn insert(&mut self, key: Key, start: i32, end: i32) {
        let mut spans = vec![(key, start, end)];
        let (mut s, mut e) = (start, end);
        let merged: Vec<i32> = self
            .segments
            .range(..end)
            .rev()
            .take_while(|(_, (seg_end, _))| *seg_end > start)
            .map(|(k, _)| *k)
            .collect();
        for k in merged {
            let (seg_end, seg) = self.segments.remove(&k).expect("listed above");
            s = s.min(k);
            e = e.max(seg_end);
            spans.extend(seg);
        }
        self.segments.insert(s, (e, spans));
    }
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
    /// Entries not in the document.
    pending: BTreeSet<Key>,
    /// Readable entries' spans, by peer.
    spans: BTreeMap<u64, PeerSpans>,
    /// Envelope pairs whose spans overlap, with whether their updates are
    /// byte-identical.
    overlaps: BTreeMap<Key, BTreeMap<Key, bool>>,
    unreadable: BTreeMap<EnvelopeHash, DeviceKeyId>,
    /// The spans each of this device's sealed envelopes covers.
    own_sealed: BTreeMap<EnvelopeHash, Vec<IdSpan>>,
    /// This device's own changes that waited for a dependency at the last
    /// rebuild, as update bytes.
    orphans: Vec<Vec<u8>>,
    /// Faults learned on import in an earlier run, given back from local
    /// storage for envelopes not added yet.
    restored: BTreeMap<EnvelopeHash, Quarantine>,
    /// Statuses as they were when the current call started, for the
    /// report; `None` for an envelope the call added.
    before: BTreeMap<EnvelopeHash, Option<Status>>,
    /// For each own peer, where the own envelopes in the document end (own
    /// envelopes chain, so they cover a prefix).
    own_end: BTreeMap<u64, i32>,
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

/// Why importing one envelope failed. The document imported into must be
/// discarded.
enum Failed {
    /// A check failed, or Loro refused the updates.
    Check,
    /// Loro panicked; the document may be inconsistent.
    Panicked,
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
            pending: BTreeSet::new(),
            spans: BTreeMap::new(),
            overlaps: BTreeMap::new(),
            unreadable: BTreeMap::new(),
            own_sealed: BTreeMap::new(),
            orphans: Vec::new(),
            restored: BTreeMap::new(),
            before: BTreeMap::new(),
            own_end: BTreeMap::new(),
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

    /// Records that this device sealed `spans` of its own changes into the
    /// envelope `envelope_hash` ([`crate::outbox::Outgoing::spans`]). If
    /// that envelope is quarantined, even by the envelope layer without its
    /// plaintext, its spans are left out of the draft at the next rebuild.
    /// Local storage persists the record (chunk D12).
    pub fn record_sealed(&mut self, envelope_hash: EnvelopeHash, spans: Vec<IdSpan>) {
        self.own_sealed.insert(envelope_hash, spans);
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

    /// Whether this device has own changes waiting for a dependency that no
    /// accepted envelope provides any more. They apply if it returns;
    /// otherwise the author can re-apply them ([`crate::reapply`]).
    pub fn has_orphaned_own_changes(&self) -> bool {
        !self.orphans.is_empty()
            || guarded(|| Ok(self.working.doc().export_pending_updates().ok().flatten()))
                .ok()
                .flatten()
                .is_some()
    }

    /// The faults found while importing envelopes (checks 2, 5 and 6):
    /// properties of each envelope and its causal past, so local storage
    /// keeps them and a restart needn't import hostile envelopes again
    /// (data model chunk D12).
    pub fn learned_faults(&self) -> impl Iterator<Item = (EnvelopeHash, &Quarantine)> + '_ {
        self.entries
            .iter()
            .filter_map(|(k, e)| e.learned.as_ref().map(|q| (k.2, q)))
    }

    /// Gives back faults [`learned_faults`](Self::learned_faults) returned
    /// in an earlier run, read from this device's local storage, before the
    /// envelopes are added. An envelope with a restored fault is quarantined
    /// for it once it could be imported, without being imported. Only give
    /// back faults from the device's own encrypted store: they are trusted.
    pub fn restore_learned_faults(
        &mut self,
        faults: impl IntoIterator<Item = (EnvelopeHash, Quarantine)>,
    ) {
        for (hash, fault) in faults {
            match self.hashes.get(&hash) {
                Some(k) => {
                    let e = self.entries.get_mut(k).expect("exists");
                    if !e.in_doc && e.parsed.is_some() {
                        e.learned = Some(fault);
                    }
                }
                None => {
                    self.restored.insert(hash, fault);
                }
            }
        }
    }

    /// This device's own changes that wait for a dependency no accepted
    /// envelope provides, as update bytes, for local storage to keep.
    pub fn orphans(&self) -> &[Vec<u8>] {
        &self.orphans
    }

    /// Gives back this device's own changes after a restart, as update
    /// bytes, read from local storage: its unsealed commits, the plaintext
    /// updates of its sealed envelopes awaiting acceptance, and its stored
    /// orphans. They are imported into the working copy; those still
    /// waiting for a dependency wait inside Loro, are kept as orphans and
    /// come back on every rebuild, as in the run that wrote them. Call it
    /// before adding envelopes, after [`record_sealed`](Self::record_sealed)
    /// for each stored outbox entry.
    pub fn restore_own_changes(&mut self, own: impl IntoIterator<Item = Vec<u8>>) {
        let mut all = std::mem::take(&mut self.orphans);
        all.extend(own);
        self.import_own(all);
    }

    /// Imports own changes into the working copy, keeping as orphans those
    /// that still wait for a dependency.
    fn import_own(&mut self, own: Vec<Vec<u8>>) {
        let doc = self.working.doc().clone();
        let mut orphans = Vec::new();
        for bytes in own {
            let _ = guarded(|| doc.import(&bytes));
            // Still waiting for a dependency: kept for the next rebuild.
            let done = guarded(|| LoroDoc::decode_import_blob_meta(&bytes, false))
                .map(|meta| {
                    let vv = doc.oplog_vv();
                    meta.partial_end_vv
                        .iter()
                        .all(|(p, end)| vv.get(p).copied().unwrap_or(0) >= *end)
                })
                .unwrap_or(true);
            if !done {
                orphans.push(bytes);
            }
        }
        self.orphans = orphans;
        self.working.imported();
    }

    /// Adds accepted envelopes and imports what can be imported.
    pub fn add(&mut self, changes: impl IntoIterator<Item = ReceivedChange>) -> Report {
        self.begin();
        let mut rebuild = false;
        for c in changes {
            rebuild |= self.insert(c);
        }
        let rebuilt = rebuild && self.rebuild_now(None);
        let rebuilt = self.settle() || rebuilt;
        self.finish(rebuilt)
    }

    /// Records envelopes the envelope layer quarantined for this document,
    /// whose plaintext isn't available.
    pub fn add_unreadable(&mut self, unreadable: impl IntoIterator<Item = Unreadable>) -> Report {
        self.begin();
        let mut own = false;
        for u in unreadable {
            own |= self.own_sealed.contains_key(&u.envelope_hash);
            self.unreadable.insert(u.envelope_hash, u.sender);
        }
        let rebuilt = own && self.rebuild_now(None);
        let rebuilt = self.settle() || rebuilt;
        self.finish(rebuilt)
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
        self.begin();
        let accepted: Vec<ReceivedChange> = accepted.into_iter().collect();
        let keep: BTreeSet<EnvelopeHash> = accepted.iter().map(|c| c.envelope_hash).collect();
        let gone: Vec<EnvelopeHash> = self
            .hashes
            .keys()
            .filter(|h| !keep.contains(h))
            .copied()
            .collect();
        let unreadable: BTreeMap<EnvelopeHash, DeviceKeyId> = unreadable
            .into_iter()
            .map(|u| (u.envelope_hash, u.sender))
            .collect();
        let own_newly_unreadable = unreadable
            .keys()
            .any(|h| !self.unreadable.contains_key(h) && self.own_sealed.contains_key(h));
        self.unreadable = unreadable;
        let mut rebuild = own_newly_unreadable;
        if !gone.is_empty() {
            self.drop_entries(&gone);
            rebuild = true;
        }
        for c in accepted {
            rebuild |= self.insert(c);
        }
        let rebuilt = rebuild && self.rebuild_now(None);
        let rebuilt = self.settle() || rebuilt;
        let mut report = self.finish(rebuilt);
        for h in gone {
            report.changed.remove(&h);
        }
        report
    }

    /// Removes envelopes (no longer accepted) and rebuilds the document.
    pub fn remove(&mut self, envelope_hashes: &[EnvelopeHash]) -> Report {
        self.begin();
        self.drop_entries(envelope_hashes);
        for h in envelope_hashes {
            self.unreadable.remove(h);
        }
        self.rebuild_now(None);
        self.settle();
        let mut report = self.finish(true);
        for h in envelope_hashes {
            report.changed.remove(h);
        }
        report
    }

    /// Rebuilds the document from the accepted envelopes.
    pub fn rebuild(&mut self) -> Report {
        self.begin();
        self.rebuild_now(None);
        self.settle();
        self.finish(true)
    }

    // ----- Statuses and the report -----

    fn begin(&mut self) {
        self.before.clear();
    }

    fn set_status(&mut self, k: &Key, status: Status) {
        let e = self.entries.get_mut(k).expect("exists");
        if e.status != status {
            let old = std::mem::replace(&mut e.status, status);
            self.before.entry(k.2).or_insert(Some(old));
        }
    }

    fn finish(&mut self, rebuilt: bool) -> Report {
        let mut report = Report {
            rebuilt,
            ..Report::default()
        };
        for (h, old) in std::mem::take(&mut self.before) {
            let Some(k) = self.hashes.get(&h) else {
                continue;
            };
            let now = &self.entries[k].status;
            if old.as_ref() != Some(now) {
                report.changed.insert(h, now.clone());
                if matches!(now, Status::Quarantined(Quarantine::Equivocation(_))) {
                    report.equivocations.insert(h);
                }
            }
        }
        report
    }

    // ----- Entries and indexes -----

    /// Adds an envelope; returns whether the document must be rebuilt
    /// because an envelope in it now equivocates.
    fn insert(&mut self, c: ReceivedChange) -> bool {
        if self.hashes.contains_key(&c.envelope_hash) {
            return false;
        }
        let key = (c.sender, c.device_seq, c.envelope_hash);
        let (parsed, fault) = match self.parse(&c) {
            Ok(p) => (Some(p), None),
            Err(q) => (None, Some(q)),
        };
        let status = Status::Held {
            missing: Vec::new(),
        };
        self.hashes.insert(c.envelope_hash, key);
        self.entries.insert(
            key,
            Entry {
                learned: parsed.as_ref().and(self.restored.remove(&c.envelope_hash)),
                parsed,
                fault,
                overlap: None,
                in_doc: false,
                status,
            },
        );
        self.before.insert(c.envelope_hash, None);
        self.pending.insert(key);
        self.index(key)
    }

    /// Indexes a readable entry's spans and updates check 4's verdicts of
    /// every envelope it overlaps. Returns whether an envelope in the
    /// document now equivocates.
    fn index(&mut self, key: Key) -> bool {
        let Some(p) = self.entries[&key].parsed.clone() else {
            return false;
        };
        let mut touched = BTreeSet::new();
        for s in &p.spans {
            let peer = self.spans.entry(s.peer).or_default();
            for (other, _, _) in peer.overlapping(s.counter.start, s.counter.end) {
                if other == key {
                    continue;
                }
                let same = self.updates(&key) == self.updates(&other);
                self.overlaps.entry(key).or_default().insert(other, same);
                self.overlaps.entry(other).or_default().insert(key, same);
                touched.insert(other);
            }
            self.spans.get_mut(&s.peer).expect("inserted above").insert(
                key,
                s.counter.start,
                s.counter.end,
            );
        }
        touched.insert(key);
        let mut rebuild = false;
        let mut swapped = Vec::new();
        for k in touched {
            let verdict = self.overlaps.get(&k).and_then(|o| {
                let conflicts: BTreeSet<EnvelopeHash> = o
                    .iter()
                    .filter(|(_, same)| !**same)
                    .map(|(x, _)| x.2)
                    .collect();
                if !conflicts.is_empty() {
                    Some(Status::Quarantined(Quarantine::Equivocation(conflicts)))
                } else {
                    o.keys()
                        .filter(|x| **x < k)
                        .min()
                        .map(|first| Status::Duplicate { of: first.2 })
                }
            });
            let e = self.entries.get_mut(&k).expect("exists");
            e.overlap = verdict.clone();
            match verdict {
                Some(Status::Quarantined(_)) if e.in_doc => rebuild = true,
                Some(Status::Duplicate { of }) if e.in_doc => {
                    // The earlier identical envelope takes its place.
                    e.in_doc = false;
                    self.pending.insert(k);
                    swapped.push(self.hashes[&of]);
                }
                _ => {}
            }
        }
        self.mark_in_doc(&swapped);
        rebuild
    }

    /// Removes envelopes and rebuilds the indexes.
    fn drop_entries(&mut self, hashes: &[EnvelopeHash]) {
        for h in hashes {
            if let Some(k) = self.hashes.remove(h) {
                self.entries.remove(&k);
                self.pending.remove(&k);
            }
        }
        self.spans.clear();
        self.overlaps.clear();
        let keys: Vec<Key> = self.entries.keys().copied().collect();
        for k in &keys {
            self.entries.get_mut(k).expect("exists").overlap = None;
        }
        for k in keys {
            self.index(k);
        }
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

    fn updates(&self, k: &Key) -> &[u8] {
        self.entries[k]
            .parsed
            .as_ref()
            .map_or(&[][..], |p| &p.payload.updates)
    }

    /// The readable, non-duplicate envelopes whose span holds `id`.
    fn holders(&self, id: ID) -> Vec<Key> {
        self.spans
            .get(&id.peer)
            .map(|p| p.holding(id.counter))
            .unwrap_or_default()
            .into_iter()
            .filter(|k| !matches!(self.entries[k].overlap, Some(Status::Duplicate { .. })))
            .collect()
    }

    // ----- Importing -----

    /// A candidate to import: readable, not in the document, with no
    /// fault, verdict or learned fault.
    fn candidate(&self, k: &Key) -> bool {
        let e = &self.entries[k];
        !e.in_doc && e.parsed.is_some() && e.base().is_none() && e.learned.is_none()
    }

    /// The pending candidates importable into a document at `vv`, in
    /// dependency order (Kahn's algorithm, ties in canonical order): each
    /// requirement is in the document or in an earlier candidate's span.
    fn import_order(&self, vv: &VersionVector) -> Vec<Key> {
        let candidates: Vec<Key> = self
            .pending
            .iter()
            .filter(|k| self.candidate(k))
            .copied()
            .collect();
        let mut waits: BTreeMap<Key, usize> = BTreeMap::new();
        let mut dependents: BTreeMap<Key, Vec<Key>> = BTreeMap::new();
        let mut ready = BTreeSet::new();
        'each: for k in &candidates {
            let p = self.entries[k].parsed.as_ref().expect("candidate");
            let mut providers = BTreeSet::new();
            for r in p.requirements() {
                if vv.includes_id(r) {
                    continue;
                }
                let holder = self
                    .holders(r)
                    .into_iter()
                    .find(|h| h != k && self.candidate(h));
                match holder {
                    Some(h) => {
                        providers.insert(h);
                    }
                    None => continue 'each,
                }
            }
            if providers.is_empty() {
                ready.insert(*k);
            } else {
                waits.insert(*k, providers.len());
                for h in providers {
                    dependents.entry(h).or_default().push(*k);
                }
            }
        }
        let mut order = Vec::new();
        while let Some(k) = ready.pop_first() {
            order.push(k);
            for d in dependents.remove(&k).unwrap_or_default() {
                if let Some(n) = waits.get_mut(&d) {
                    *n -= 1;
                    if *n == 0 {
                        waits.remove(&d);
                        ready.insert(d);
                    }
                }
            }
        }
        order
    }

    /// Imports one envelope into `doc` and runs checks 2, 5 and 6 on it. On
    /// failure the fault is recorded and `doc` must be discarded.
    fn import_one(&mut self, doc: &LoroDoc, k: &Key) -> Result<(), Failed> {
        let p = self.entries[k].parsed.clone().expect("candidate");
        let before = doc.oplog_vv();
        match guarded(|| {
            let status = doc.import(&p.payload.updates);
            #[cfg(test)]
            tests::maybe_panic(&k.2);
            status
        }) {
            Ok(_) => {}
            Err(Guarded::Panicked) => {
                self.fault(k, Quarantine::Hostile(Hostile::Panicked));
                return Err(Failed::Panicked);
            }
            Err(g) => {
                self.fault(k, Quarantine::Hostile(g.into()));
                return Err(Failed::Check);
            }
        }
        let checked = guarded(|| Ok(self.check_import(doc, &p, &before)));
        match checked {
            Ok(Ok(())) => Ok(()),
            Ok(Err(q)) => {
                self.fault(k, q);
                Err(Failed::Check)
            }
            Err(_) => {
                self.fault(k, Quarantine::Hostile(Hostile::Panicked));
                Err(Failed::Panicked)
            }
        }
    }

    /// Checks 2 and 6 on what importing `p` added to `doc`.
    fn check_import(
        &self,
        doc: &LoroDoc,
        p: &Parsed,
        before: &VersionVector,
    ) -> Result<(), Quarantine> {
        let after = doc.oplog_vv();
        let mine: BTreeSet<u64> = p.spans.iter().map(|s| s.peer).collect();
        // Growth only on its own peers and the device's own (own changes
        // parked by an earlier rebuild may apply now).
        if after.iter().any(|(peer, end)| {
            *end > before.get(peer).copied().unwrap_or(0)
                && !mine.contains(peer)
                && !self.own_peers.contains(peer)
        }) {
            return Err(Quarantine::Peers);
        }
        // Every listed dependency was present, so a span not fully imported
        // waits on a dependency the metadata didn't list.
        for s in &p.spans {
            if after.get(&s.peer).copied().unwrap_or(0) < s.counter.end {
                return Err(Quarantine::UndeclaredDependency);
            }
        }
        for s in &p.spans {
            let from = before
                .get(&s.peer)
                .copied()
                .unwrap_or(0)
                .max(s.counter.start);
            if from >= s.counter.end {
                continue;
            }
            // No change depends on one of its own peers at or beyond that
            // peer's span end: such a dependency isn't listed, so whether
            // it was already present must not matter.
            let mut counter = from;
            while counter < s.counter.end {
                let Some(change) = doc.get_change(ID::new(s.peer, counter)) else {
                    return Err(Quarantine::UndeclaredDependency);
                };
                for d in change.deps.iter() {
                    let beyond = p
                        .spans
                        .iter()
                        .any(|t| t.peer == d.peer && d.counter >= t.counter.end);
                    if beyond {
                        return Err(Quarantine::UndeclaredDependency);
                    }
                }
                counter = change.id.counter + change.len as i32;
            }
            crdt::check_roots_in(doc, self.doc_type, IdSpan::new(s.peer, from, s.counter.end))
                .map_err(Quarantine::Roots)?;
        }
        Ok(())
    }

    fn fault(&mut self, k: &Key, q: Quarantine) {
        self.entries.get_mut(k).expect("exists").learned = Some(q);
    }

    /// Imports whatever can be imported and classifies the rest. Returns
    /// whether the document was rebuilt.
    fn settle(&mut self) -> bool {
        let mut rebuilt = false;
        loop {
            let order = self.import_order(&self.working.doc().oplog_vv());
            if order.is_empty() {
                self.classify();
                return rebuilt;
            }
            // A copy of the device's own unaccepted changes, in case Loro
            // panics on the working copy.
            let saved = self.own_changes(self.working.doc());
            match self.mode {
                CheckMode::Scratch => {
                    let scratch = fork(self.working.doc());
                    let mut passed = Vec::new();
                    let mut failed = false;
                    for k in &order {
                        if self.import_one(&scratch, k).is_err() {
                            failed = true;
                            break;
                        }
                        passed.push(*k);
                    }
                    drop(scratch);
                    if failed {
                        // Start the round again without the culprit.
                        continue;
                    }
                    let blobs: Vec<Vec<u8>> =
                        passed.iter().map(|k| self.updates(k).to_vec()).collect();
                    let doc = self.working.doc().clone();
                    let ok = guarded(|| doc.import_batch(&blobs)).is_ok();
                    if !ok {
                        // The checked copy imported these; the working copy
                        // should have too. Start again from the envelopes.
                        rebuilt |= self.rebuild_now(saved);
                        continue;
                    }
                    self.mark_in_doc(&passed);
                    self.working.imported();
                }
                CheckMode::Direct => {
                    // A shared handle to the working copy's document, not a
                    // copy.
                    let doc = self.working.doc().clone();
                    let mut passed = Vec::new();
                    let mut failed = false;
                    for k in &order {
                        if self.import_one(&doc, k).is_err() {
                            failed = true;
                            break;
                        }
                        passed.push(*k);
                    }
                    if failed {
                        rebuilt |= self.rebuild_now(saved);
                        continue;
                    }
                    self.mark_in_doc(&passed);
                    self.working.imported();
                }
            }
        }
    }

    fn mark_in_doc(&mut self, keys: &[Key]) {
        for k in keys {
            let e = self.entries.get_mut(k).expect("exists");
            e.in_doc = true;
            if let Some(p) = &e.parsed {
                for s in &p.spans {
                    if self.own_peers.contains(&s.peer) {
                        let end = self.own_end.entry(s.peer).or_default();
                        *end = (*end).max(s.counter.end);
                    }
                }
            }
            self.pending.remove(k);
            self.set_status(k, Status::Applied);
        }
    }

    /// Spans of the device's own envelopes that are quarantined or
    /// dependent-quarantined, or that the envelope layer quarantined.
    fn own_refused(&self) -> Vec<IdSpan> {
        let mut out = Vec::new();
        for (h, spans) in &self.own_sealed {
            let refused = self.unreadable.contains_key(h)
                || self.hashes.get(h).is_some_and(|k| {
                    let e = &self.entries[k];
                    e.learned.is_some()
                        || matches!(e.base(), Some(Status::Quarantined(_)))
                        || matches!(e.status, Status::DependentQuarantined { .. })
                });
            if refused {
                out.extend(spans.iter().copied());
            }
        }
        out
    }

    /// The device's own changes in `doc` that no accepted envelope in the
    /// document covers, less the spans of its own refused envelopes, as
    /// update bytes; with the stored orphans. `None` if `doc` can't be
    /// read (Loro panicked on it).
    fn own_changes(&self, doc: &LoroDoc) -> Option<Vec<Vec<u8>>> {
        let vv = guarded(|| Ok(doc.oplog_vv())).ok()?;
        let covered = &self.own_end;
        let refused = self.own_refused();
        let mut spans = Vec::new();
        for p in &self.own_peers {
            let from = covered.get(p).copied().unwrap_or(0);
            let to = vv.get(p).copied().unwrap_or(0);
            if to <= from {
                continue;
            }
            // Cut the refused spans out of from..to.
            let mut cuts: Vec<(i32, i32)> = refused
                .iter()
                .filter(|s| s.peer == *p)
                .map(|s| (s.counter.start, s.counter.end))
                .collect();
            cuts.sort();
            let mut at = from;
            for (s, e) in cuts {
                if s > at {
                    spans.push(IdSpan::new(*p, at, s.min(to)));
                }
                at = at.max(e);
                if at >= to {
                    break;
                }
            }
            if at < to {
                spans.push(IdSpan::new(*p, at, to));
            }
        }
        let mut out = self.orphans.clone();
        spans.retain(|s| s.counter.start < s.counter.end);
        if !spans.is_empty() {
            let bytes = guarded(|| {
                doc.export(ExportMode::updates_in_range(spans.clone()))
                    .map_err(|e| loro::LoroError::DecodeError(e.to_string().into()))
            })
            .ok()?;
            out.push(bytes);
        }
        Some(out)
    }

    /// Rebuilds the working copy from the envelopes that pass, then adds
    /// back this device's own changes that no accepted envelope covers and
    /// that no refused own envelope holds, read from the old working copy;
    /// or `saved`, taken before an import that may have left the working
    /// copy unusable, if it can't be read. Returns true.
    fn rebuild_now(&mut self, saved: Option<Vec<Vec<u8>>>) -> bool {
        self.rebuilds += 1;
        let old = self.working.doc().clone();
        let peer = PeerId(old.peer_id());
        let doc = loop {
            let keys: Vec<Key> = self.entries.keys().copied().collect();
            for k in &keys {
                self.entries.get_mut(k).expect("exists").in_doc = false;
            }
            self.pending = keys.into_iter().collect();
            self.own_end.clear();
            let doc = crdt::new_doc(peer);
            let order = self.import_order(&doc.oplog_vv());
            let mut failed = false;
            let mut passed = Vec::new();
            for k in &order {
                if self.import_one(&doc, k).is_err() {
                    failed = true;
                    break;
                }
                passed.push(*k);
            }
            if !failed {
                // import_order chains every importable envelope, so one pass
                // imports them all.
                self.mark_in_doc(&passed);
                break doc;
            }
        };
        self.working.replace(doc);
        // Fresh statuses decide which own envelopes are refused.
        self.classify();
        let own = self.own_changes(&old).or(saved).unwrap_or_default();
        self.import_own(own);
        true
    }

    /// Statuses for everything not in the document: quarantined, held, or
    /// dependent-quarantined, computed to a fixpoint.
    fn classify(&mut self) {
        let vv = self.working.doc().oplog_vv();
        let pending: Vec<Key> = self.pending.iter().copied().collect();
        // Envelopes that count as quarantined: a fault or verdict, or a
        // learned fault on an envelope that could be imported now.
        let mut status: BTreeMap<Key, Status> = BTreeMap::new();
        for k in &pending {
            let e = &self.entries[k];
            if let Some(s) = e.base() {
                status.insert(*k, s);
            } else if let (Some(q), Some(p)) = (&e.learned, &e.parsed)
                && p.requirements().all(|r| vv.includes_id(r))
            {
                status.insert(*k, Status::Quarantined(q.clone()));
            }
        }
        let bad = |k: &Key, status: &BTreeMap<Key, Status>| {
            matches!(
                status.get(k),
                Some(Status::Quarantined(_) | Status::DependentQuarantined { .. })
            )
        };
        // Peers an unreadable quarantined envelope may have written.
        let mut unreadable_peers: BTreeMap<u64, BTreeSet<EnvelopeHash>> = BTreeMap::new();
        if !self.unreadable.is_empty() {
            let mut sender_peers: BTreeMap<DeviceKeyId, BTreeSet<u64>> = BTreeMap::new();
            for sender in self.unreadable.values() {
                sender_peers.entry(*sender).or_default();
            }
            for (k, e) in &self.entries {
                if let (Some(peers), Some(p)) = (sender_peers.get_mut(&k.0), &e.parsed) {
                    peers.extend(p.spans.iter().map(|s| s.peer));
                }
            }
            for (h, sender) in &self.unreadable {
                let derived = (0..UNREADABLE_SESSIONS)
                    .map(|s| derive_peer(&self.space, &self.document, sender, s));
                for peer in derived.chain(sender_peers[sender].iter().copied()) {
                    unreadable_peers.entry(peer).or_default().insert(*h);
                }
            }
        }
        // Each waiting envelope's missing changes, and who holds them.
        let mut missing: BTreeMap<Key, Vec<ID>> = BTreeMap::new();
        let mut on: BTreeMap<Key, BTreeSet<EnvelopeHash>> = BTreeMap::new();
        let mut dependents: BTreeMap<Key, Vec<Key>> = BTreeMap::new();
        for k in &pending {
            if status.contains_key(k) {
                continue;
            }
            let Some(p) = &self.entries[k].parsed else {
                continue;
            };
            let mut m: Vec<ID> = p.requirements().filter(|r| !vv.includes_id(*r)).collect();
            m.sort();
            m.dedup();
            for r in &m {
                let holders: Vec<Key> = self.holders(*r).into_iter().filter(|h| h != k).collect();
                if holders.is_empty()
                    && let Some(hs) = unreadable_peers.get(&r.peer)
                {
                    on.entry(*k).or_default().extend(hs.iter().copied());
                }
                for h in holders {
                    if bad(&h, &status) {
                        on.entry(*k).or_default().insert(h.2);
                    } else {
                        dependents.entry(h).or_default().push(*k);
                    }
                }
            }
            missing.insert(*k, m);
        }
        // Propagate dependent quarantine along the waiting graph.
        let mut queue: Vec<Key> = on.keys().copied().collect();
        for k in &queue {
            status.insert(*k, Status::DependentQuarantined { on: on[k].clone() });
        }
        while let Some(k) = queue.pop() {
            for d in dependents.get(&k).cloned().unwrap_or_default() {
                match status.get_mut(&d) {
                    Some(Status::DependentQuarantined { on }) => {
                        on.insert(k.2);
                    }
                    Some(_) => {}
                    None => {
                        status.insert(
                            d,
                            Status::DependentQuarantined {
                                on: BTreeSet::from([k.2]),
                            },
                        );
                        queue.push(d);
                    }
                }
            }
        }
        for k in pending {
            let s = status.remove(&k).unwrap_or_else(|| Status::Held {
                missing: missing.remove(&k).unwrap_or_default(),
            });
            self.set_status(&k, s);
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

    /// What an envelope needs before it can be imported, if readable.
    pub(crate) fn requirements_of(&self, h: &EnvelopeHash) -> Vec<ID> {
        self.hashes
            .get(h)
            .and_then(|k| self.entries[k].parsed.as_ref())
            .map(|p| p.requirements().collect())
            .unwrap_or_default()
    }

    /// The readable envelopes whose span holds `id`, duplicates left out.
    pub(crate) fn holders_of(&self, id: ID) -> Vec<EnvelopeHash> {
        self.holders(id).into_iter().map(|k| k.2).collect()
    }

    /// The sender of an envelope the replica holds.
    pub(crate) fn sender_of(&self, h: &EnvelopeHash) -> Option<DeviceKeyId> {
        self.hashes.get(h).map(|k| k.0)
    }

    /// Readable envelopes that are quarantined or dependent-quarantined, in
    /// canonical order.
    pub(crate) fn not_applied(&self) -> Vec<EnvelopeHash> {
        self.pending
            .iter()
            .filter(|k| {
                let e = &self.entries[*k];
                e.parsed.is_some()
                    && matches!(
                        e.status,
                        Status::Quarantined(_) | Status::DependentQuarantined { .. }
                    )
            })
            .map(|k| k.2)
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

#[cfg(test)]
mod tests {
    //! A Loro panic can't be produced on demand, so these tests make one
    //! after an import to check what the replica does with it.

    use std::cell::RefCell;

    use super::*;

    thread_local! {
        static PANIC_ON: RefCell<Option<EnvelopeHash>> = const { RefCell::new(None) };
    }

    /// Panics if `h` is the envelope a test asked to panic on.
    pub(super) fn maybe_panic(h: &EnvelopeHash) {
        if PANIC_ON.with(|p| p.borrow().as_ref() == Some(h)) {
            panic!("a simulated Loro panic");
        }
    }

    const SPACE: SpaceId = SpaceId([0x5a; 16]);
    const DOC: DocumentId = DocumentId([0x0d; 16]);

    fn peer(dev: u8) -> PeerId {
        PeerId::new(derive_peer(&SPACE, &DOC, &DeviceKeyId([dev; 16]), 0)).unwrap()
    }

    fn change(dev: u8, seq: u64, doc: &LoroDoc, from: &VersionVector) -> ReceivedChange {
        let payload = ChangePayload {
            doc_type: DocumentType::Calendar,
            sessions: vec![0],
            updates: doc.export(ExportMode::updates(from)).unwrap(),
        };
        ReceivedChange {
            envelope_hash: EnvelopeHash([dev.wrapping_mul(16).wrapping_add(seq as u8); 32]),
            sender: DeviceKeyId([dev; 16]),
            device_seq: seq,
            plaintext: Zeroizing::new(payload.encode().unwrap()),
        }
    }

    #[test]
    fn a_panic_on_the_working_copy_keeps_own_changes() {
        let a = crdt::new_doc(peer(1));
        a.get_map("events").insert("a", 1).unwrap();
        a.commit();
        let first = change(1, 1, &a, &VersionVector::new());
        let v1 = a.oplog_vv();
        a.get_map("events").insert("b", 2).unwrap();
        a.commit();
        let second = change(1, 2, &a, &v1);
        for mode in [CheckMode::Direct, CheckMode::Scratch] {
            let mut r = Replica::new(
                SPACE,
                DOC,
                DocumentType::Calendar,
                crdt::new_doc(peer(9)),
                [peer(9)],
                mode,
            );
            r.add([first.clone()]);
            // An unsealed local edit.
            r.working().get_map("events").insert("mine", 5).unwrap();
            r.working().commit();
            PANIC_ON.with(|p| *p.borrow_mut() = Some(second.envelope_hash));
            let report = r.add([second.clone()]);
            PANIC_ON.with(|p| *p.borrow_mut() = None);
            assert_eq!(
                r.status(&second.envelope_hash),
                Some(&Status::Quarantined(Quarantine::Hostile(Hostile::Panicked))),
                "{mode:?}"
            );
            assert_eq!(r.status(&first.envelope_hash), Some(&Status::Applied));
            if mode == CheckMode::Direct {
                assert!(report.rebuilt);
            }
            let events = r.working().get_map("events");
            assert!(events.get("mine").is_some(), "{mode:?}: own edit lost");
            assert!(events.get("b").is_none(), "{mode:?}");
        }
    }
}
