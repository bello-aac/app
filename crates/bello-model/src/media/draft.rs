// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The media library draft and its action API.
//!
//! Actions run the same steps as the vocabulary's
//! ([`crate::vocab::draft`]): apply the change to a copy of the in-memory
//! [`MediaLibrary`], refuse it if it adds a write-phase violation, then write
//! only the changed fields to Loro in one commit, or in several commits of
//! at most [`MAX_COMMIT_BYTES`] for a large action, each carrying its action
//! record.
//!
//! A media item's content (kind, MIME type, `ref`, length, size, duration,
//! source, rendition, thumbnail, origin) never changes once added: new bytes
//! are a new item. Only `alt`, `licence`, `personal`, the AI approval and
//! the trash flag are edited. Ids of new items come from the caller, which
//! draws them at random; the core refuses an Id already in use.

use std::collections::{BTreeMap, BTreeSet};

use loro::{ExportMode, IdSpan, ImportStatus, LoroDoc, VersionVector};

use crate::crdt;
use crate::deep::{DocumentRoots, DocumentType, StateHash};
use crate::error::StateError;
use crate::ids::Id;
use crate::invariants::{Path, Phase, Segment, Violation};
use crate::peer::PeerId;
use crate::record::ActionRecord;
use crate::values::{Licence, LocalText};
use crate::vocab::draft::{ActionError, LoadError, MAX_COMMIT_BYTES, PART_BUDGET};
use crate::vocab::read::ReadError;
use crate::vocab::value::LoroConv;
use crate::vocab::write::{LORO_BLOCK, entity_map};

use super::approval::{self, Approval, ApprovalAuthority};
use super::check::{self, AI_APPROVED, MEDIA_REFERENCES};
use super::model::{AiInfo, MediaItem, MediaKind, MediaLibrary, Source, SourceKind};
use super::read;
use super::seal::{SealedFile, SealedImage, SealedImageFile};
use super::write;

type Result<T> = std::result::Result<T, ActionError>;

/// Why [`MediaLibraryDraft::add_video`] fails in version 1.
pub const VIDEO_REFUSED: &str =
    "video is a later feature; version 1 supports images and recordings";

/// Why [`MediaLibraryDraft::add_audio`] fails for other sources.
pub const AUDIO_SOURCE_REFUSED: &str = "audio is accepted only from the app's recorder or rendered speech until audio metadata is stripped";

/// True for the audio sources version 1 accepts: the app's own recorder and
/// rendered speech, which carry no metadata.
pub fn audio_source_allowed(kind: SourceKind) -> bool {
    matches!(kind, SourceKind::Recording | SourceKind::Speech)
}

/// What the author says about a new item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaDetails {
    /// Where it came from.
    pub source: Source,
    /// Its licence, if known.
    pub licence: Option<Licence>,
    /// Whether it is the family's own; `None` takes the source's default
    /// (camera, photo library, drawing and recording sources are personal).
    pub personal: Option<bool>,
    /// The AI model, required for and only for an AI source.
    pub ai_model: Option<String>,
    /// An optional description.
    pub alt: LocalText,
}

impl MediaDetails {
    /// Details with only a source.
    pub fn new(source: Source) -> Self {
        Self {
            source,
            licence: None,
            personal: None,
            ai_model: None,
            alt: LocalText::new(),
        }
    }
}

/// Ids for a new image and its rendition and thumbnail. The rendition and
/// thumbnail Ids are used only if the image has them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageIds {
    /// The original.
    pub original: Id,
    /// The rendition.
    pub rendition: Id,
    /// The thumbnail.
    pub thumb: Id,
}

/// The editable fields of an item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaEdit {
    /// The description.
    pub alt: LocalText,
    /// The licence.
    pub licence: Option<Licence>,
    /// Whether it is the family's own.
    pub personal: bool,
}

/// The media library draft of one space, on one device.
pub struct MediaLibraryDraft {
    doc: LoroDoc,
    model: MediaLibrary,
    violations: BTreeSet<(&'static str, Path)>,
    in_use: BTreeSet<Id>,
    unreadable: Option<ReadError>,
    note: Option<String>,
}

impl core::fmt::Debug for MediaLibraryDraft {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MediaLibraryDraft")
            .field("peer", &self.doc.peer_id())
            .field("items", &self.model.items.len())
            .finish_non_exhaustive()
    }
}

fn violation_set(lib: &MediaLibrary) -> BTreeSet<(&'static str, Path)> {
    check::violations(lib, Phase::Write)
        .into_iter()
        .map(|x| (x.invariant, x.path))
        .collect()
}

fn item_path(id: &Id) -> Path {
    Path(vec![Segment::Field("items"), Segment::Key(id.to_base32())])
}

/// A known licence, or `None`: an all-null licence means unknown.
fn known(licence: Option<Licence>) -> Option<Licence> {
    licence.filter(|l| !l.is_unknown())
}

/// What a write of size bound `est` costs in a commit whose message is
/// `message` bytes long (as for the vocabulary).
fn write_cost(est: usize, message: usize) -> usize {
    est + est.div_ceil(LORO_BLOCK).max(1) * message
}

impl MediaLibraryDraft {
    /// An empty draft that writes under `peer`. Import the document's
    /// changes, or call [`create`](Self::create) for a new space.
    pub fn new(peer: PeerId) -> Self {
        Self::from_doc(crdt::new_doc(peer)).expect("an empty document reads as an empty draft")
    }

    /// A draft loaded from a full snapshot, writing under `peer`, checked as
    /// the vocabulary's is ([`crate::vocab::VocabularyDraft::from_snapshot`]).
    pub fn from_snapshot(peer: PeerId, snapshot: &[u8]) -> std::result::Result<Self, LoadError> {
        let doc = crdt::new_doc(peer);
        doc.import(snapshot).map_err(LoadError::Loro)?;
        if doc.is_shallow() {
            return Err(LoadError::ShallowSnapshot);
        }
        crdt::check_roots(&doc, DocumentType::MediaLibrary).map_err(LoadError::Invalid)?;
        crdt::state_hash(&doc, DocumentType::MediaLibrary).map_err(LoadError::Invalid)?;
        Self::from_doc(doc)
    }

    fn from_doc(doc: LoroDoc) -> std::result::Result<Self, LoadError> {
        let model = read::read(&doc).map_err(LoadError::Unreadable)?;
        Ok(Self {
            violations: violation_set(&model),
            doc,
            model,
            in_use: BTreeSet::new(),
            unreadable: None,
            note: None,
        })
    }

    /// The Loro document, for reading, exporting and history. Never write
    /// through it: writes bypass the invariants.
    pub fn doc(&self) -> &LoroDoc {
        &self.doc
    }

    /// The current draft.
    pub fn model(&self) -> &MediaLibrary {
        &self.model
    }

    /// The peer this draft writes under.
    pub fn peer(&self) -> PeerId {
        PeerId(self.doc.peer_id())
    }

    /// Sets the media Ids that live items of other documents refer to
    /// (from [`crate::vocab::Vocabulary::media_references`] and, in later
    /// chunks, the calendar, settings and voice). Trashing one is refused.
    pub fn set_in_use(&mut self, ids: BTreeSet<Id>) {
        self.in_use = ids;
    }

    /// The media Ids other documents refer to.
    pub fn in_use(&self) -> &BTreeSet<Id> {
        &self.in_use
    }

    /// Sets the intent note carried by the next action's record.
    pub fn set_next_note(&mut self, note: impl Into<String>) {
        self.note = Some(note.into());
    }

    /// Write-phase violations present now, which only merges create.
    pub fn current_violations(&self) -> Vec<Violation> {
        self.violations
            .iter()
            .map(|(i, p)| Violation {
                invariant: i,
                path: p.clone(),
            })
            .collect()
    }

    /// Every violation of the media library's invariants in `phase`.
    pub fn validate(&self, phase: Phase) -> Vec<Violation> {
        check::violations(&self.model, phase)
    }

    /// The items a publish that refers to `ids` must carry MediaRecords for:
    /// each item and its rendition and thumbnail.
    pub fn closure(&self, ids: &BTreeSet<Id>) -> BTreeSet<Id> {
        let mut out = BTreeSet::new();
        for id in ids {
            out.insert(*id);
            if let Some(item) = self.model.items.get(id) {
                out.extend(item.rendition);
                out.extend(item.thumb);
            }
        }
        out
    }

    /// The approval status of each of `ids` (rule 8, from history).
    pub fn approvals(
        &self,
        ids: &[Id],
        authority: &dyn ApprovalAuthority,
    ) -> BTreeMap<Id, Approval> {
        approval::approvals(&self.doc, &self.model, ids, authority)
    }

    /// The publish-phase violations for a publish that refers to the media
    /// items `ids`: the media library's invariants over the items and their
    /// renditions and thumbnails, any of `ids` that isn't a live original
    /// (a publish refers only to originals), and rule 8's approval from
    /// history.
    pub fn publish_check(
        &self,
        ids: &BTreeSet<Id>,
        authority: &dyn ApprovalAuthority,
    ) -> Vec<Violation> {
        let closure = self.closure(ids);
        let keys: BTreeSet<String> = closure.iter().map(Id::to_base32).collect();
        let mut out: Vec<Violation> = check::violations(&self.model, Phase::Publish)
            .into_iter()
            .filter(|v| matches!(v.path.0.get(1), Some(Segment::Key(k)) if keys.contains(k)))
            .collect();
        for id in ids {
            if !self.model.live(id).is_some_and(MediaItem::is_original) {
                out.push(Violation {
                    invariant: MEDIA_REFERENCES.id,
                    path: item_path(id),
                });
            }
        }
        let list: Vec<Id> = ids.iter().copied().collect();
        for (id, status) in self.approvals(&list, authority) {
            if !status.counts() && status != Approval::NotFound {
                let mut path = item_path(&id);
                path.0.push(Segment::Field("ai"));
                out.push(Violation {
                    invariant: AI_APPROVED.id,
                    path,
                });
            }
        }
        out
    }

    /// The document's roots, walked into deep values.
    pub fn document_roots(&self) -> std::result::Result<DocumentRoots, StateError> {
        crdt::document_roots(&self.doc, DocumentType::MediaLibrary)
    }

    /// The draft's state hash.
    pub fn state_hash(&self) -> std::result::Result<StateHash, StateError> {
        crdt::state_hash(&self.doc, DocumentType::MediaLibrary)
    }

    /// The operation log's version vector.
    pub fn version(&self) -> VersionVector {
        self.doc.oplog_vv()
    }

    /// Every change since `from`.
    pub fn export_updates(&self, from: &VersionVector) -> Vec<u8> {
        self.doc
            .export(ExportMode::updates(from))
            .expect("exporting updates from a valid document")
    }

    /// The changes in `spans`.
    pub fn export_spans(&self, spans: &[IdSpan]) -> Vec<u8> {
        self.doc
            .export(ExportMode::updates_in_range(spans.to_vec()))
            .expect("exporting a span of a valid document")
    }

    /// A full snapshot.
    pub fn export_snapshot(&self) -> Vec<u8> {
        self.doc
            .export(ExportMode::Snapshot)
            .expect("exporting a snapshot of a valid document")
    }

    /// Imports another device's updates and re-reads the draft.
    pub fn import(&mut self, bytes: &[u8]) -> std::result::Result<ImportStatus, LoadError> {
        let status = self.doc.import(bytes).map_err(LoadError::Loro)?;
        self.refresh().map_err(LoadError::Unreadable)?;
        Ok(status)
    }

    /// Re-reads the draft from the document.
    pub fn refresh(&mut self) -> std::result::Result<(), ReadError> {
        match read::read(&self.doc) {
            Ok(model) => {
                self.violations = violation_set(&model);
                self.model = model;
                self.unreadable = None;
                Ok(())
            }
            Err(e) => {
                self.unreadable = Some(e.clone());
                Err(e)
            }
        }
    }

    fn created(&self) -> Result<()> {
        if self.model.created {
            Ok(())
        } else {
            Err(ActionError::NotCreated)
        }
    }

    fn fresh(&self, id: Id) -> Result<()> {
        if self.model.items.contains_key(&id) {
            Err(ActionError::IdInUse(id))
        } else {
            Ok(())
        }
    }

    /// Runs one action: `change` edits a copy of the model, then the checks
    /// and the commit described in the module documentation.
    fn run(
        &mut self,
        action: &'static str,
        items: Vec<Id>,
        change: impl FnOnce(&mut MediaLibrary) -> Result<()>,
    ) -> Result<()> {
        if let Some(e) = &self.unreadable {
            return Err(ActionError::Unreadable(e.clone()));
        }
        self.created()?;
        let mut next = self.model.clone();
        change(&mut next)?;
        if next == self.model {
            self.note = None;
            return Ok(());
        }
        let violations = violation_set(&next);
        let added: Vec<Violation> = violations
            .difference(&self.violations)
            .map(|(i, p)| Violation {
                invariant: i,
                path: p.clone(),
            })
            .collect();
        if !added.is_empty() {
            return Err(ActionError::Refused(added));
        }
        self.commit(action, items, &next, false)?;
        self.model = next;
        self.violations = violations;
        Ok(())
    }

    /// Writes the difference between the model and `next`, split into
    /// commits by an upper bound on their encoded size, as the vocabulary
    /// does.
    fn commit(
        &mut self,
        action: &'static str,
        items: Vec<Id>,
        next: &MediaLibrary,
        meta: bool,
    ) -> Result<()> {
        let message = ActionRecord {
            action,
            items: items.clone(),
            note: self.note.clone(),
            part: Some((u32::MAX, u32::MAX)),
        }
        .to_json()
        .len();
        let part_overhead = message + 1024;
        // An original and its rendition and thumbnail always share a part,
        // so the draft is valid after every part.
        let mut groups: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
        for id in write::diff(&self.model, next) {
            let root = next
                .items
                .get(&id)
                .and_then(|i| i.derived_from)
                .unwrap_or(id);
            groups.entry(root).or_default().push(id);
        }
        let mut parts: Vec<Vec<Id>> = vec![Vec::new()];
        let mut size = part_overhead;
        for group in groups.into_values() {
            let est = group
                .iter()
                .map(|id| write::estimate(id, &self.model, next))
                .sum();
            let cost = write_cost(est, message);
            if cost + part_overhead > MAX_COMMIT_BYTES {
                return Err(ActionError::TooLarge);
            }
            if size + cost > PART_BUDGET && !parts.last().is_some_and(Vec::is_empty) {
                parts.push(Vec::new());
                size = part_overhead;
            }
            size += cost;
            parts.last_mut().expect("never empty").extend(group);
        }
        let n = u32::try_from(parts.len()).unwrap_or(u32::MAX);
        let note = self.note.take();
        for (i, part) in parts.into_iter().enumerate() {
            let record = ActionRecord {
                action,
                items: items.clone(),
                note: note.clone(),
                part: (n > 1).then_some((i as u32 + 1, n)),
            };
            self.doc.set_next_commit_message(&record.to_json());
            let written = (|| -> loro::LoroResult<()> {
                if meta && i == 0 {
                    write::write_meta(&self.doc)?;
                }
                for id in &part {
                    write::apply(&self.doc, id, &self.model, next)?;
                }
                Ok(())
            })();
            self.doc.commit();
            if let Err(e) = written {
                let _ = self.refresh();
                return Err(ActionError::Loro(e));
            }
        }
        Ok(())
    }

    // ----- Creating the draft -----

    /// Creates the draft (`media.create`): writes `meta`.
    pub fn create(&mut self) -> Result<()> {
        if self.model.created {
            return Err(ActionError::AlreadyCreated);
        }
        let mut next = self.model.clone();
        next.created = true;
        self.commit("media.create", vec![], &next, true)?;
        self.model = next;
        Ok(())
    }

    // ----- Adding -----

    fn new_original(
        kind: MediaKind,
        file: &SealedFile,
        mime: String,
        details: &MediaDetails,
    ) -> Result<MediaItem> {
        let ai = match (details.source.kind, &details.ai_model) {
            (SourceKind::Ai, Some(model)) => Some(AiInfo {
                model: model.clone(),
                approved: false,
            }),
            (SourceKind::Ai, None) => {
                return Err(ActionError::InvalidArgument("an AI image needs its model"));
            }
            (_, Some(_)) => {
                return Err(ActionError::InvalidArgument(
                    "only an AI source has a model",
                ));
            }
            (_, None) => None,
        };
        if ai.is_some() && kind != MediaKind::Image {
            return Err(ActionError::InvalidArgument("only images come from AI"));
        }
        Ok(MediaItem {
            kind,
            mime,
            media_ref: file.media_ref.clone(),
            len: file.len,
            width: None,
            height: None,
            duration_ms: None,
            rendition: None,
            thumb: None,
            source: details.source.clone(),
            licence: known(details.licence.clone()),
            personal: details
                .personal
                .unwrap_or_else(|| details.source.kind.personal_by_default()),
            ai,
            alt: details.alt.clone(),
            derived_from: None,
            trashed: false,
        })
    }

    fn derived(original: &MediaItem, of: Id, f: &SealedImageFile) -> MediaItem {
        MediaItem {
            kind: MediaKind::Image,
            mime: f.mime.clone(),
            media_ref: f.file.media_ref.clone(),
            len: f.file.len,
            width: Some(f.width),
            height: Some(f.height),
            duration_ms: None,
            rendition: None,
            thumb: None,
            source: original.source.clone(),
            licence: original.licence.clone(),
            personal: original.personal,
            ai: None,
            alt: LocalText::new(),
            derived_from: Some(of),
            trashed: false,
        }
    }

    /// Adds an image, with its rendition and thumbnail, as one action
    /// (`media.add`). The image must have been prepared
    /// ([`super::prepare::prepare_image`]) and sealed
    /// ([`super::seal::seal_image`]).
    pub fn add_image(
        &mut self,
        ids: ImageIds,
        image: &SealedImage,
        details: &MediaDetails,
    ) -> Result<()> {
        let entries = Self::image_entries(ids, image, details)?;
        let first = ids.original;
        self.add_entries("media.add", vec![first], entries)
    }

    fn image_entries(
        ids: ImageIds,
        image: &SealedImage,
        details: &MediaDetails,
    ) -> Result<Vec<(Id, MediaItem)>> {
        let mut original = Self::new_original(
            MediaKind::Image,
            &image.original.file,
            image.original.mime.clone(),
            details,
        )?;
        original.width = Some(image.original.width);
        original.height = Some(image.original.height);
        let mut entries = Vec::new();
        if let Some(r) = &image.rendition {
            original.rendition = Some(ids.rendition);
            entries.push((ids.rendition, Self::derived(&original, ids.original, r)));
        }
        if let Some(t) = &image.thumb {
            original.thumb = Some(ids.thumb);
            entries.push((ids.thumb, Self::derived(&original, ids.original, t)));
        }
        entries.insert(0, (ids.original, original));
        Ok(entries)
    }

    /// Adds an audio file (`media.add`): a recording made with the app's
    /// own recorder, or rendered speech. Other audio sources are refused
    /// with [`AUDIO_SOURCE_REFUSED`] until audio metadata stripping lands:
    /// imported audio files can carry location and device data (a voice
    /// memo app may name a file after the place it was recorded), while the
    /// app's recorder and speech renderer write none.
    pub fn add_audio(
        &mut self,
        id: Id,
        file: &SealedFile,
        mime: &str,
        duration_ms: u64,
        details: &MediaDetails,
    ) -> Result<()> {
        if !audio_source_allowed(details.source.kind) {
            return Err(ActionError::InvalidArgument(AUDIO_SOURCE_REFUSED));
        }
        let mut item = Self::new_original(MediaKind::Audio, file, mime.to_string(), details)?;
        item.duration_ms = Some(duration_ms);
        self.add_entries("media.add", vec![id], vec![(id, item)])
    }

    /// Video is a later feature: version 1 supports images, text and button
    /// recordings. Always refused with [`VIDEO_REFUSED`]. The `video` kind
    /// stays in the schema, and a video item that arrives from a newer
    /// device is still read and checked, so adding video later needs no
    /// format change.
    pub fn add_video(
        &mut self,
        _id: Id,
        _file: &SealedFile,
        _mime: &str,
        _size: (u32, u32),
        _duration_ms: u64,
        _details: &MediaDetails,
    ) -> Result<()> {
        Err(ActionError::InvalidArgument(VIDEO_REFUSED))
    }

    /// Adds many images as one action named `action` (for example
    /// `media.import` or `copy.in`), split into commits of at most
    /// [`MAX_COMMIT_BYTES`].
    pub fn add_images(
        &mut self,
        action: &'static str,
        images: &[(ImageIds, SealedImage, MediaDetails)],
    ) -> Result<()> {
        let mut entries = Vec::new();
        for (ids, image, details) in images {
            entries.extend(Self::image_entries(*ids, image, details)?);
        }
        let items = images.iter().map(|(ids, _, _)| ids.original).collect();
        self.add_entries(action, items, entries)
    }

    fn add_entries(
        &mut self,
        action: &'static str,
        items: Vec<Id>,
        entries: Vec<(Id, MediaItem)>,
    ) -> Result<()> {
        self.created()?;
        let mut seen = BTreeSet::new();
        for (id, _) in &entries {
            self.fresh(*id)?;
            if !seen.insert(*id) {
                return Err(ActionError::IdInUse(*id));
            }
        }
        self.run(action, items, |lib| {
            lib.items.extend(entries);
            Ok(())
        })
    }

    // ----- Editing -----

    /// Edits an original's description, licence and personal flag
    /// (`media.edit`). Its rendition and thumbnail take the same licence and
    /// personal flag.
    pub fn edit(&mut self, id: Id, edit: MediaEdit) -> Result<()> {
        self.run("media.edit", vec![id], |lib| {
            let item = live_original(lib, id)?;
            item.alt = edit.alt;
            item.licence = known(edit.licence);
            item.personal = edit.personal;
            let (licence, personal) = (item.licence.clone(), item.personal);
            for d in derived_ids(lib, id) {
                if let Some(x) = lib.items.get_mut(&d) {
                    x.licence = licence.clone();
                    x.personal = personal;
                }
            }
            Ok(())
        })
    }

    /// Approves AI images (`media.approve`). The core records the approval;
    /// whether it counts is decided from history at publish
    /// ([`Self::approvals`]): only an approval written by a device of an
    /// author who can publish counts.
    ///
    /// Approving an item that already shows as approved writes the approval
    /// again, so this device's change becomes the one that set it: a
    /// publisher can confirm an approval an editor wrote, or one made stale
    /// by a change of content. Loro skips a write of an equal value, so the
    /// core writes `approved: false` and then `approved: true` in the same
    /// commit.
    pub fn approve_ai(&mut self, ids: &[Id]) -> Result<()> {
        if let Some(e) = &self.unreadable {
            return Err(ActionError::Unreadable(e.clone()));
        }
        self.created()?;
        let mut next = self.model.clone();
        for id in ids {
            let item = live_original(&mut next, *id)?;
            match item.ai.as_mut() {
                Some(ai) => ai.approved = true,
                None => return Err(ActionError::InvalidArgument("not an AI image")),
            }
        }
        let record = ActionRecord {
            action: "media.approve",
            items: ids.to_vec(),
            note: self.note.take(),
            part: None,
        };
        self.doc.set_next_commit_message(&record.to_json());
        let written = (|| -> loro::LoroResult<()> {
            let items = self.doc.get_map("items");
            let mut done = BTreeSet::new();
            for id in ids {
                if !done.insert(*id) {
                    continue;
                }
                let m = entity_map(&items, id)?;
                let ai = next.items[id].ai.clone().expect("checked above");
                let was = self.model.items[id].ai.as_ref().is_some_and(|a| a.approved);
                if was {
                    let withdrawn = AiInfo {
                        approved: false,
                        ..ai.clone()
                    };
                    m.insert("ai", withdrawn.to_loro())?;
                }
                m.insert("ai", ai.to_loro())?;
            }
            Ok(())
        })();
        self.doc.commit();
        if let Err(e) = written {
            let _ = self.refresh();
            return Err(ActionError::Loro(e));
        }
        self.violations = violation_set(&next);
        self.model = next;
        Ok(())
    }

    // ----- Trash -----

    /// Moves originals, with their renditions and thumbnails, to the trash
    /// (`trash`). Refused while another document refers to one
    /// ([`Self::set_in_use`]).
    pub fn trash(&mut self, ids: &[Id]) -> Result<()> {
        for id in ids {
            if self.in_use.contains(id) {
                return Err(ActionError::Refused(vec![Violation {
                    invariant: MEDIA_REFERENCES.id,
                    path: item_path(id),
                }]));
            }
        }
        self.set_trashed("trash", ids, true)
    }

    /// Restores trashed originals with their renditions and thumbnails
    /// (`restore`).
    pub fn restore(&mut self, ids: &[Id]) -> Result<()> {
        self.set_trashed("restore", ids, false)
    }

    fn set_trashed(&mut self, action: &'static str, ids: &[Id], trashed: bool) -> Result<()> {
        self.run(action, ids.to_vec(), |lib| {
            for id in ids {
                let item = lib.items.get_mut(id).ok_or(ActionError::NotFound(*id))?;
                if !item.is_original() {
                    return Err(ActionError::InvalidArgument(
                        "renditions and thumbnails follow their original",
                    ));
                }
                item.trashed = trashed;
                for d in derived_ids(lib, *id) {
                    if let Some(x) = lib.items.get_mut(&d) {
                        x.trashed = trashed;
                    }
                }
            }
            Ok(())
        })
    }
}

impl MediaLibraryDraft {
    /// Re-applies an author's quarantined work (`changes.reapply`, data
    /// model "Holds and quarantine"): each media item the quarantined
    /// changes touched ([`crate::reapply::prepare`]) is copied from the
    /// fork. An item the draft doesn't have is added whole; for an item it
    /// has, only the editable fields (description, licence, personal flag,
    /// trash) are copied, because an item's content never changes after it
    /// is added. An AI approval is not re-applied: the author approves again
    /// ([`Self::approve_ai`]), so the approval is this device's own write.
    pub fn reapply(&mut self, from: &crate::reapply::Reapply) -> Result<()> {
        let theirs = super::read::read(&from.fork).map_err(ActionError::Unreadable)?;
        let ids: BTreeSet<Id> = from
            .touched
            .iter()
            .filter_map(|p| match p.as_slice() {
                [root, id, ..] if root == "items" => Id::from_base32(id),
                _ => None,
            })
            .collect();
        self.run(
            crate::reapply::REAPPLY_ACTION,
            ids.iter().copied().collect(),
            |lib| {
                for id in &ids {
                    let Some(t) = theirs.items.get(id) else {
                        continue;
                    };
                    match lib.items.get_mut(id) {
                        None => {
                            let mut item = t.clone();
                            if let Some(ai) = item.ai.as_mut() {
                                ai.approved = false;
                            }
                            lib.items.insert(*id, item);
                        }
                        Some(mine) => {
                            mine.alt = t.alt.clone();
                            mine.licence = t.licence.clone();
                            mine.personal = t.personal;
                            mine.trashed = t.trashed;
                        }
                    }
                }
                Ok(())
            },
        )
    }
}

impl crate::replica::WorkingCopy for MediaLibraryDraft {
    fn doc(&self) -> &LoroDoc {
        &self.doc
    }

    fn imported(&mut self) {
        let _ = self.refresh();
    }

    fn replace(&mut self, doc: LoroDoc) {
        self.doc = doc;
        let _ = self.refresh();
    }
}

fn live_original(lib: &mut MediaLibrary, id: Id) -> Result<&mut MediaItem> {
    lib.items
        .get_mut(&id)
        .filter(|i| !i.trashed && i.is_original())
        .ok_or(ActionError::NotFound(id))
}

fn derived_ids(lib: &MediaLibrary, id: Id) -> Vec<Id> {
    lib.items
        .get(&id)
        .map(|i| [i.rendition, i.thumb].into_iter().flatten().collect())
        .unwrap_or_default()
}
