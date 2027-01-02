// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The vocabulary draft and its action API.
//!
//! Every action runs the same steps:
//!
//! 1. Apply the change to a copy of the in-memory [`Vocabulary`].
//! 2. Check the copy against the write-phase invariants (rules 2 to 9). An
//!    action is refused if it adds a violation; violations already present,
//!    which only a merge can create, don't block unrelated edits (chunk D7
//!    surfaces them as conflicts).
//! 3. Compare established cells' on-screen positions ([`LayoutImpact`]). A
//!    non-layout action may not change them at all. A layout action that
//!    changes them needs the UI's confirmation: it fails with
//!    [`ActionError::NeedsConfirmation`] carrying the impact, and succeeds
//!    when called again with that same impact.
//! 4. Write only the changed fields to Loro, in one commit, or in several
//!    commits of at most [`MAX_COMMIT_BYTES`] for a large action, each with
//!    its action record as the commit message.
//!
//! Ids of new items come from the caller, which draws them at random; the
//! core refuses an Id already in use.

use std::collections::BTreeSet;

use loro::{ExportMode, IdSpan, ImportStatus, LoroDoc, LoroError, VersionVector};

use crate::crdt;
use crate::deep::{DocumentRoots, DocumentType, StateHash};
use crate::error::StateError;
use crate::ids::Id;
use crate::invariants::{Path, Phase, Segment, Violation};
use crate::media::MediaCatalog;
use crate::peer::PeerId;
use crate::record::ActionRecord;
use crate::values::Lang;

use super::check::{self, ESTABLISHED_POSITIONS, GRID_NO_SHRINK};
use super::layout::{self, LayoutImpact};
use super::model::{
    AutoReturn, Board, Cell, CellContent, CellHome, CellRef, CellState, ColourScheme, CustomScheme,
    GridSize, Item, Page, PageContent, Placement, Vocabulary, Zone, ZoneContent, ZonePlacement,
};
use super::read::{self, ReadError};
use super::write::{self, EntityWrite};

/// The most encoded update bytes one commit may hold.
pub const MAX_COMMIT_BYTES: usize = 1 << 20;

/// The size bound at which a large action starts a new commit. The bound
/// counts every string and charges generous overheads, so Loro's encoding
/// of a commit is smaller; a commit holding one large item may exceed this
/// budget but never [`MAX_COMMIT_BYTES`]. `tests/vocab_split.rs` and the
/// unit tests below check the bound against real encodings.
pub const PART_BUDGET: usize = 256 * 1024;

/// Why an action on a draft (vocabulary or media library) was not applied.
/// Every error but [`ActionError::Loro`] changes nothing.
#[derive(Debug)]
#[non_exhaustive]
pub enum ActionError {
    /// The draft hasn't been created yet: call its `create` first.
    NotCreated,
    /// The draft has already been created.
    AlreadyCreated,
    /// No live item with this Id.
    NotFound(Id),
    /// A new item's Id is already used in the draft.
    IdInUse(Id),
    /// The change would break these invariants.
    Refused(Vec<Violation>),
    /// A layout action would change these established positions; call it
    /// again with this impact to confirm.
    NeedsConfirmation(LayoutImpact),
    /// An argument doesn't fit the action, for example a suggestion passed
    /// to [`VocabularyDraft::add_cell`].
    InvalidArgument(&'static str),
    /// One entity's write would exceed the commit size limit on its own.
    TooLarge,
    /// The draft couldn't be read after an import, so it can't be edited.
    Unreadable(ReadError),
    /// Loro reported an error while writing. Unlike a refusal, this may
    /// leave a partly applied action committed under its record; the draft
    /// was re-read.
    Loro(LoroError),
}

impl core::fmt::Display for ActionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ActionError::NotCreated => f.write_str("the draft has not been created"),
            ActionError::AlreadyCreated => f.write_str("the draft already exists"),
            ActionError::NotFound(id) => write!(f, "no such item: {id}"),
            ActionError::IdInUse(id) => write!(f, "id already in use: {id}"),
            ActionError::Refused(v) => {
                f.write_str("refused: ")?;
                for (i, x) in v.iter().enumerate() {
                    if i > 0 {
                        f.write_str("; ")?;
                    }
                    write!(f, "{x}")?;
                }
                Ok(())
            }
            ActionError::NeedsConfirmation(i) => write!(
                f,
                "needs confirmation: {} positions, {} pages rescaled",
                i.moved.len(),
                i.rescaled.len()
            ),
            ActionError::InvalidArgument(why) => write!(f, "invalid argument: {why}"),
            ActionError::TooLarge => f.write_str("one item is larger than a commit may be"),
            ActionError::Unreadable(e) => write!(f, "{e}"),
            ActionError::Loro(e) => write!(f, "loro error: {e}"),
        }
    }
}

impl std::error::Error for ActionError {}

/// Why importing or loading failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum LoadError {
    /// Loro refused the bytes.
    Loro(LoroError),
    /// The resulting document isn't a readable vocabulary draft.
    Unreadable(ReadError),
    /// The resulting document has no state hash, or touches a root outside
    /// its schema.
    Invalid(StateError),
    /// A shallow snapshot: verifying its roots needs the trimmed history
    /// (chunk D10).
    ShallowSnapshot,
}

impl core::fmt::Display for LoadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LoadError::Loro(e) => write!(f, "loro error: {e}"),
            LoadError::Unreadable(e) => write!(f, "{e}"),
            LoadError::Invalid(e) => write!(f, "invalid document: {e}"),
            LoadError::ShallowSnapshot => f.write_str("shallow snapshots are not supported yet"),
        }
    }
}

impl std::error::Error for LoadError {}

type Result<T> = std::result::Result<T, ActionError>;

/// Whether an action may change established positions.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// May not change them at all.
    Content,
    /// May change them with a confirmation.
    Layout,
}

/// The vocabulary draft of one space, on one device.
pub struct VocabularyDraft {
    doc: LoroDoc,
    model: Vocabulary,
    established: BTreeSet<Id>,
    violations: BTreeSet<(&'static str, Path)>,
    media: Option<MediaCatalog>,
    unreadable: Option<ReadError>,
    note: Option<String>,
}

impl core::fmt::Debug for VocabularyDraft {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VocabularyDraft")
            .field("peer", &self.doc.peer_id())
            .field("pages", &self.model.pages.len())
            .finish_non_exhaustive()
    }
}

fn violation_set(v: &Vocabulary, media: Option<&MediaCatalog>) -> BTreeSet<(&'static str, Path)> {
    check::violations(v, None, media, Phase::Write)
        .into_iter()
        .map(|x| (x.invariant, x.path))
        .collect()
}

fn refused(invariant: &'static crate::invariants::Invariant, path: Vec<Segment>) -> ActionError {
    ActionError::Refused(vec![Violation {
        invariant: invariant.id,
        path: Path(path),
    }])
}

impl VocabularyDraft {
    /// An empty draft that writes under `peer`. Import the document's
    /// changes, or call [`create`](Self::create) for a new space.
    pub fn new(peer: PeerId) -> Self {
        Self::from_doc(crdt::new_doc(peer)).expect("an empty document reads as an empty draft")
    }

    /// A draft loaded from a full snapshot, writing under `peer`. Every root
    /// its history touches must be a vocabulary schema root of kind map
    /// ([`crdt::check_roots`]), its state hash must exist, and its
    /// containers must match the schema.
    pub fn from_snapshot(peer: PeerId, snapshot: &[u8]) -> std::result::Result<Self, LoadError> {
        let doc = crdt::new_doc(peer);
        doc.import(snapshot).map_err(LoadError::Loro)?;
        if doc.is_shallow() {
            return Err(LoadError::ShallowSnapshot);
        }
        crdt::check_roots(&doc, DocumentType::Vocabulary).map_err(LoadError::Invalid)?;
        crdt::state_hash(&doc, DocumentType::Vocabulary).map_err(LoadError::Invalid)?;
        Self::from_doc(doc)
    }

    fn from_doc(doc: LoroDoc) -> std::result::Result<Self, LoadError> {
        let model = read::read(&doc).map_err(LoadError::Unreadable)?;
        let violations = violation_set(&model, None);
        Ok(Self {
            doc,
            model,
            established: BTreeSet::new(),
            violations,
            media: None,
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
    pub fn model(&self) -> &Vocabulary {
        &self.model
    }

    /// The peer this draft writes under.
    pub fn peer(&self) -> PeerId {
        PeerId(self.doc.peer_id())
    }

    /// Sets the established cells: those visible or hidden in the latest
    /// accepted publish (chunk D5 computes them).
    pub fn set_established(&mut self, cells: BTreeSet<Id>) {
        self.established = cells;
    }

    /// The established cells.
    pub fn established(&self) -> &BTreeSet<Id> {
        &self.established
    }

    /// Sets the media library's items, so media references are checked
    /// (rule 2): from [`crate::media::MediaLibrary::catalog`], refreshed
    /// whenever the media library changes. Until it is set, media
    /// references are not checked.
    pub fn set_media(&mut self, catalog: MediaCatalog) {
        self.violations = violation_set(&self.model, Some(&catalog));
        self.media = Some(catalog);
    }

    /// The media library's items, as last set.
    pub fn media(&self) -> Option<&MediaCatalog> {
        self.media.as_ref()
    }

    /// Sets the intent note carried by the next action's record. It is kept
    /// through refusals, so a layout action called again with its
    /// confirmation still carries it, and cleared once an action succeeds or
    /// changes nothing.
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

    /// Every violation in `phase`, with `primary` as the primary language
    /// for rule 10.
    pub fn validate(&self, phase: Phase, primary: Option<&Lang>) -> Vec<Violation> {
        check::violations(&self.model, primary, self.media.as_ref(), phase)
    }

    /// The document's roots, walked into deep values.
    pub fn document_roots(&self) -> std::result::Result<DocumentRoots, StateError> {
        crdt::document_roots(&self.doc, DocumentType::Vocabulary)
    }

    /// The draft's state hash.
    pub fn state_hash(&self) -> std::result::Result<StateHash, StateError> {
        crdt::state_hash(&self.doc, DocumentType::Vocabulary)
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
                self.violations = violation_set(&model, self.media.as_ref());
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

    fn board(&self) -> Result<&Board> {
        self.model.board.as_ref().ok_or(ActionError::NotCreated)
    }

    fn fresh(&self, id: Id) -> Result<()> {
        if self.model.id_in_use(&id) {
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
        kind: Kind,
        confirm: Option<&LayoutImpact>,
        change: impl FnOnce(&mut Vocabulary) -> Result<()>,
    ) -> Result<()> {
        if let Some(e) = &self.unreadable {
            return Err(ActionError::Unreadable(e.clone()));
        }
        let mut next = self.model.clone();
        change(&mut next)?;
        if next == self.model {
            self.note = None;
            return Ok(());
        }
        let violations = violation_set(&next, self.media.as_ref());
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
        let impact = layout::impact(&self.model, &next, &self.established);
        if !impact.is_empty() {
            if kind == Kind::Content {
                return Err(refused(&ESTABLISHED_POSITIONS, Vec::new()));
            }
            if confirm != Some(&impact) {
                return Err(ActionError::NeedsConfirmation(impact));
            }
        }
        self.commit(action, items, &next, false)?;
        self.model = next;
        self.violations = violations;
        Ok(())
    }

    /// Writes the difference between the model and `next`, split into
    /// commits by an upper bound on their encoded size.
    ///
    /// Each entity write is charged its size bound plus the commit message
    /// once per 4 KiB of that bound, because Loro stores a commit as changes
    /// of about 4 KiB and repeats the message in each. A part closes before
    /// it would pass [`PART_BUDGET`]; a single write that couldn't fit
    /// [`MAX_COMMIT_BYTES`] on its own refuses the action with
    /// [`ActionError::TooLarge`] before anything is written.
    ///
    /// If Loro reports an error part way through, the operations already
    /// written stay committed under the current part's record, and the
    /// action returns [`ActionError::Loro`] with the model re-read.
    fn commit(
        &mut self,
        action: &'static str,
        items: Vec<Id>,
        next: &Vocabulary,
        meta: bool,
    ) -> Result<()> {
        let writes = write::diff(&self.model, next);
        // The longest record any part carries: with the note and a part
        // number.
        let message = ActionRecord {
            action,
            items: items.clone(),
            note: self.note.clone(),
            part: Some((u32::MAX, u32::MAX)),
        }
        .to_json()
        .len();
        let part_overhead = message + 1024;
        let mut parts: Vec<Vec<EntityWrite>> = vec![Vec::new()];
        let mut size = part_overhead;
        for w in writes {
            let cost = write_cost(write::estimate(w, &self.model, next), message);
            if cost + part_overhead > MAX_COMMIT_BYTES {
                return Err(ActionError::TooLarge);
            }
            if size + cost > PART_BUDGET && !parts.last().is_some_and(Vec::is_empty) {
                parts.push(Vec::new());
                size = part_overhead;
            }
            size += cost;
            parts.last_mut().expect("never empty").push(w);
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
                for w in part {
                    write::apply(&self.doc, w, &self.model, next)?;
                }
                Ok(())
            })();
            self.doc.commit();
            if let Err(e) = written {
                // Loro has no way to drop uncommitted operations, so what
                // this part wrote before the error is committed, under this
                // part's record, and later parts are not written. The record
                // then describes more than happened; history (chunk D7)
                // shows the operations, which are the truth. This only
                // follows a bug: every write was checked before it started.
                // Re-read so the model matches the document again.
                let _ = self.refresh();
                return Err(ActionError::Loro(e));
            }
        }
        Ok(())
    }

    // ----- Creating the draft -----

    /// Creates the draft (`vocab.create`): `meta`, the board, and the given
    /// zones and pages, with `home` as the home page and the pages in the
    /// order given as the authors' page list. A large starter set is split
    /// into commits like any large action.
    pub fn create(
        &mut self,
        home: Id,
        zones: Vec<(Id, Zone)>,
        pages: Vec<(Id, Page)>,
    ) -> Result<()> {
        if self.model.board.is_some() {
            return Err(ActionError::AlreadyCreated);
        }
        check_new(
            &zones.iter().map(|(_, z)| z).collect::<Vec<_>>(),
            &pages.iter().map(|(_, p)| p).collect::<Vec<_>>(),
        )?;
        let mut seen = BTreeSet::new();
        for id in new_ids(&zones, &pages) {
            if !seen.insert(*id) {
                return Err(ActionError::IdInUse(*id));
            }
        }
        let mut next = self.model.clone();
        let order = pages.iter().map(|(id, _)| *id).collect();
        next.zones.extend(zones);
        next.pages.extend(pages);
        next.board = Some(Board {
            home_page: home,
            keyboard_page: None,
            colour_scheme: ColourScheme::Builtin(super::model::BuiltinScheme::None),
            auto_return: AutoReturn::Home,
            page_order: order,
            schemes: Default::default(),
        });
        let violations = violation_set(&next, self.media.as_ref());
        if !violations.is_empty() {
            return Err(ActionError::Refused(
                violations
                    .into_iter()
                    .map(|(i, p)| Violation {
                        invariant: i,
                        path: p,
                    })
                    .collect(),
            ));
        }
        self.commit("vocab.create", vec![home], &next, true)?;
        self.model = next;
        self.violations = violations;
        Ok(())
    }

    // ----- Pages -----

    /// Adds a page at the end of the authors' page list (`page.add`).
    pub fn add_page(&mut self, id: Id, page: Page) -> Result<()> {
        self.board()?;
        check_new(&[], &[&page])?;
        self.fresh(id)?;
        for cid in page.cells.keys() {
            self.fresh(*cid)?;
        }
        self.run("page.add", vec![id], Kind::Content, None, |v| {
            v.pages.insert(id, page);
            if let Some(b) = v.board.as_mut() {
                b.page_order.push(id);
            }
            Ok(())
        })
    }

    /// Replaces a page's content (`page.edit`).
    pub fn edit_page(&mut self, id: Id, content: PageContent) -> Result<()> {
        self.run("page.edit", vec![id], Kind::Content, None, |v| {
            live_page(v, id)?.content = content;
            Ok(())
        })
    }

    /// Moves a page to `index` in the authors' page list (`page.reorder`).
    pub fn reorder_page(&mut self, id: Id, index: usize) -> Result<()> {
        self.run("page.reorder", vec![id], Kind::Content, None, |v| {
            let b = v.board.as_mut().ok_or(ActionError::NotCreated)?;
            let from = b
                .page_order
                .iter()
                .position(|p| *p == id)
                .ok_or(ActionError::NotFound(id))?;
            let page = b.page_order.remove(from);
            b.page_order.insert(index.min(b.page_order.len()), page);
            Ok(())
        })
    }

    // ----- Board -----

    /// Sets the home page (`board.edit`).
    pub fn set_home_page(&mut self, page: Id) -> Result<()> {
        self.edit_board(|b| b.home_page = page)
    }

    /// Sets or clears the keyboard page (`board.edit`).
    pub fn set_keyboard_page(&mut self, page: Option<Id>) -> Result<()> {
        self.edit_board(|b| b.keyboard_page = page)
    }

    /// Sets the board's colour scheme (`board.edit`).
    pub fn set_colour_scheme(&mut self, scheme: ColourScheme) -> Result<()> {
        self.edit_board(|b| b.colour_scheme = scheme)
    }

    /// Sets the board's auto-return (`board.edit`).
    pub fn set_auto_return(&mut self, auto_return: AutoReturn) -> Result<()> {
        self.edit_board(|b| b.auto_return = auto_return)
    }

    /// Adds, replaces or removes a custom colour scheme (`board.edit`).
    pub fn set_custom_scheme(&mut self, id: Id, scheme: Option<CustomScheme>) -> Result<()> {
        let exists = self.board()?.schemes.contains_key(&id);
        if !exists && scheme.is_some() {
            self.fresh(id)?;
        }
        self.edit_board(move |b| match scheme {
            Some(s) => {
                b.schemes.insert(id, s);
            }
            None => {
                b.schemes.remove(&id);
            }
        })
    }

    fn edit_board(&mut self, f: impl FnOnce(&mut Board)) -> Result<()> {
        self.board()?;
        self.run("board.edit", vec![], Kind::Content, None, |v| {
            f(v.board.as_mut().ok_or(ActionError::NotCreated)?);
            Ok(())
        })
    }

    // ----- Zones -----

    /// Adds a zone (`zone.add`). Place it on pages with
    /// [`place_zone`](Self::place_zone).
    pub fn add_zone(&mut self, id: Id, zone: Zone) -> Result<()> {
        self.board()?;
        check_new(&[&zone], &[])?;
        self.fresh(id)?;
        for cid in zone.cells.keys() {
            self.fresh(*cid)?;
        }
        self.run("zone.add", vec![id], Kind::Content, None, |v| {
            v.zones.insert(id, zone);
            Ok(())
        })
    }

    /// Replaces a zone's content (`zone.edit`).
    pub fn edit_zone(&mut self, id: Id, content: ZoneContent) -> Result<()> {
        self.run("zone.edit", vec![id], Kind::Content, None, |v| {
            live_zone(v, id)?.content = content;
            Ok(())
        })
    }

    /// Places a zone on a page, or moves it there (`zone.place`). A layout
    /// action: moving a zone that holds established cells needs
    /// confirmation.
    pub fn place_zone(
        &mut self,
        page: Id,
        zone: Id,
        at: ZonePlacement,
        confirm: Option<&LayoutImpact>,
    ) -> Result<()> {
        self.run("zone.place", vec![zone, page], Kind::Layout, confirm, |v| {
            live_zone(v, zone)?;
            live_page(v, page)?.zones.insert(zone, at);
            Ok(())
        })
    }

    /// Removes a zone from a page (`zone.remove`). A layout action.
    pub fn remove_zone(
        &mut self,
        page: Id,
        zone: Id,
        confirm: Option<&LayoutImpact>,
    ) -> Result<()> {
        self.run(
            "zone.remove",
            vec![zone, page],
            Kind::Layout,
            confirm,
            |v| {
                live_page(v, page)?
                    .zones
                    .remove(&zone)
                    .map(|_| ())
                    .ok_or(ActionError::NotFound(zone))
            },
        )
    }

    /// Resizes a zone (`zone.resize`). A layout action; refused if the new
    /// size would exclude a placed cell (rule 6).
    pub fn resize_zone(
        &mut self,
        zone: Id,
        size: GridSize,
        confirm: Option<&LayoutImpact>,
    ) -> Result<()> {
        self.run("zone.resize", vec![zone], Kind::Layout, confirm, |v| {
            let z = live_zone(v, zone)?;
            if check::excluded_by_zone(z, size) {
                return Err(refused(
                    &GRID_NO_SHRINK,
                    vec![
                        Segment::Field("zones"),
                        Segment::Key(zone.to_base32()),
                        Segment::Field("size"),
                    ],
                ));
            }
            z.size = size;
            Ok(())
        })
    }

    // ----- Grid -----

    /// Changes a grid page's size (`grid.resize`). A layout action: it
    /// rescales every cell on the page, so a page showing established cells
    /// needs confirmation. Refused if the new size would exclude a placed
    /// cell or zone (rule 6).
    pub fn resize_grid(
        &mut self,
        page: Id,
        size: GridSize,
        confirm: Option<&LayoutImpact>,
    ) -> Result<()> {
        self.run("grid.resize", vec![page], Kind::Layout, confirm, |v| {
            let p = v
                .pages
                .get(&page)
                .filter(|p| !p.trashed)
                .ok_or(ActionError::NotFound(page))?;
            if p.grid.is_none() {
                return Err(ActionError::InvalidArgument("a scene page has no grid"));
            }
            if check::excluded_by_grid(v, p, size) {
                return Err(refused(
                    &GRID_NO_SHRINK,
                    vec![
                        Segment::Field("pages"),
                        Segment::Key(page.to_base32()),
                        Segment::Field("grid"),
                    ],
                ));
            }
            live_page(v, page)?.grid = Some(size);
            Ok(())
        })
    }

    // ----- Cells -----

    /// Adds a cell (`cell.add`). The cell must not carry a suggestion; use
    /// [`suggest_cell`](Self::suggest_cell).
    pub fn add_cell(&mut self, at: CellRef, cell: Cell) -> Result<()> {
        if cell.suggestion.is_some() {
            return Err(ActionError::InvalidArgument(
                "use suggest_cell for suggestions",
            ));
        }
        self.insert_cell("cell.add", at, cell)
    }

    /// Adds a suggested cell (`cell.suggest`). It goes only into an empty
    /// position, and blocks publishing until accepted.
    pub fn suggest_cell(&mut self, at: CellRef, mut cell: Cell) -> Result<()> {
        match cell.suggestion.as_mut() {
            Some(s) => s.settled = false,
            None => return Err(ActionError::InvalidArgument("a suggestion is required")),
        }
        self.insert_cell("cell.suggest", at, cell)
    }

    /// Adds a reserved cell: a kept-empty position for personal words
    /// (`cell.reserve`).
    pub fn reserve(&mut self, at: CellRef, placement: Placement) -> Result<()> {
        let cell = Cell::new(placement, CellState::Reserved, CellContent::default());
        self.insert_cell("cell.reserve", at, cell)
    }

    fn insert_cell(&mut self, action: &'static str, at: CellRef, cell: Cell) -> Result<()> {
        self.board()?;
        if cell.trashed {
            return Err(ActionError::InvalidArgument(NEW_TRASHED));
        }
        self.fresh(at.cell)?;
        self.run(action, vec![at.cell], Kind::Content, None, |v| {
            live_cells(v, at.home)?.insert(at.cell, cell);
            Ok(())
        })
    }

    /// Accepts suggestions, so the cells can be published (`cell.accept`).
    pub fn accept_suggestions(&mut self, cells: &[CellRef]) -> Result<()> {
        let items = cells.iter().map(|c| c.cell).collect();
        self.run("cell.accept", items, Kind::Content, None, |v| {
            for at in cells {
                if let Some(s) = live_cell(v, *at)?.suggestion.as_mut() {
                    s.settled = true;
                }
            }
            Ok(())
        })
    }

    /// Replaces a cell's content (`cell.edit`). Never changes its position or
    /// visibility.
    pub fn edit_cell(&mut self, at: CellRef, content: CellContent) -> Result<()> {
        self.run("cell.edit", vec![at.cell], Kind::Content, None, |v| {
            live_cell(v, at)?.content = content;
            Ok(())
        })
    }

    /// Hides cells; each keeps its position (`cell.hide`).
    pub fn hide(&mut self, cells: &[CellRef]) -> Result<()> {
        self.set_state("cell.hide", cells, CellState::Hidden)
    }

    /// Shows cells (`cell.show`).
    pub fn show(&mut self, cells: &[CellRef]) -> Result<()> {
        self.set_state("cell.show", cells, CellState::Visible)
    }

    fn set_state(
        &mut self,
        action: &'static str,
        cells: &[CellRef],
        state: CellState,
    ) -> Result<()> {
        let items = cells.iter().map(|c| c.cell).collect();
        self.run(action, items, Kind::Content, None, |v| {
            for at in cells {
                live_cell(v, *at)?.state = state;
            }
            Ok(())
        })
    }

    /// Moves a cell (`cell.move`). A layout action: moving an established
    /// cell, or a zone cell shown on pages as established, needs
    /// confirmation.
    pub fn move_cell(
        &mut self,
        at: CellRef,
        to: Placement,
        confirm: Option<&LayoutImpact>,
    ) -> Result<()> {
        if to == Placement::Unplaced {
            return Err(ActionError::InvalidArgument("move to a position"));
        }
        self.run("cell.move", vec![at.cell], Kind::Layout, confirm, |v| {
            live_cell(v, at)?.set_placement(to);
            Ok(())
        })
    }

    // ----- Trash -----

    /// Moves items to the trash (`trash`). Trashed items stay in the draft,
    /// restorable, and are never published. Refused while a live reference
    /// points at an item (rules 2 and 9).
    pub fn trash(&mut self, items: &[Item]) -> Result<()> {
        self.set_trashed("trash", items, true)
    }

    /// Restores trashed items (`restore`). Refused if a restored cell's
    /// position is now taken.
    pub fn restore(&mut self, items: &[Item]) -> Result<()> {
        self.set_trashed("restore", items, false)
    }

    fn set_trashed(&mut self, action: &'static str, items: &[Item], trashed: bool) -> Result<()> {
        let ids = items.iter().map(Item::id).collect();
        self.run(action, ids, Kind::Content, None, |v| {
            for item in items {
                match *item {
                    Item::Page(id) => {
                        v.pages
                            .get_mut(&id)
                            .ok_or(ActionError::NotFound(id))?
                            .trashed = trashed;
                    }
                    Item::Zone(id) => {
                        v.zones
                            .get_mut(&id)
                            .ok_or(ActionError::NotFound(id))?
                            .trashed = trashed;
                    }
                    Item::Cell(at) => {
                        v.cell_mut(at)
                            .ok_or(ActionError::NotFound(at.cell))?
                            .trashed = trashed;
                    }
                }
            }
            Ok(())
        })
    }

    // ----- Large actions -----

    /// Adds many zones and pages as one action named `action` (for example
    /// `vocab.import`, `copy.in` or `link.adopt`), split into commits of at
    /// most [`MAX_COMMIT_BYTES`], each carrying the record with
    /// `"part":[i,n]`. New pages join the end of the authors' page list.
    pub fn add_many(
        &mut self,
        action: &'static str,
        zones: Vec<(Id, Zone)>,
        pages: Vec<(Id, Page)>,
    ) -> Result<()> {
        self.board()?;
        check_new(
            &zones.iter().map(|(_, z)| z).collect::<Vec<_>>(),
            &pages.iter().map(|(_, p)| p).collect::<Vec<_>>(),
        )?;
        let mut seen = BTreeSet::new();
        for id in new_ids(&zones, &pages) {
            self.fresh(*id)?;
            if !seen.insert(*id) {
                return Err(ActionError::IdInUse(*id));
            }
        }
        let items = pages.iter().map(|(id, _)| *id).collect();
        self.run(action, items, Kind::Content, None, |v| {
            v.zones.extend(zones);
            for (id, page) in pages {
                v.pages.insert(id, page);
                if let Some(b) = v.board.as_mut() {
                    b.page_order.push(id);
                }
            }
            Ok(())
        })
    }
}

impl VocabularyDraft {
    /// Re-applies an author's quarantined work (`changes.reapply`, data
    /// model "Holds and quarantine"): every page, zone, cell and board that
    /// the quarantined changes touched ([`crate::reapply::prepare`]) is
    /// copied from the fork into the draft, and the difference is committed
    /// as one action under this device's peer. It is checked like any
    /// action, and as a layout action: if it changes established positions
    /// it fails with [`ActionError::NeedsConfirmation`], and succeeds when
    /// called again with that impact.
    ///
    /// A page or zone the fork holds and the draft doesn't is copied whole;
    /// a touched page or zone field copies the page's or zone's own fields
    /// and keeps the draft's cells; a touched cell copies that cell.
    pub fn reapply(
        &mut self,
        from: &crate::reapply::Reapply,
        confirm: Option<&LayoutImpact>,
    ) -> Result<()> {
        let theirs = read::read(&from.fork).map_err(ActionError::Unreadable)?;
        let items: BTreeSet<Touched> = from.touched.iter().filter_map(|p| touched(p)).collect();
        let ids: Vec<Id> = items.iter().filter_map(Touched::id).collect();
        self.run(
            crate::reapply::REAPPLY_ACTION,
            ids,
            Kind::Layout,
            confirm,
            |v| {
                for t in &items {
                    copy_touched(v, &theirs, t);
                }
                Ok(())
            },
        )
    }
}

impl crate::replica::WorkingCopy for VocabularyDraft {
    fn doc(&self) -> &LoroDoc {
        &self.doc
    }

    fn imported(&mut self) {
        // An unreadable result is kept in `unreadable` and refuses actions.
        let _ = self.refresh();
    }

    fn replace(&mut self, doc: LoroDoc) {
        self.doc = doc;
        let _ = self.refresh();
    }
}

/// An item of the vocabulary that quarantined changes touched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Touched {
    Board,
    /// A page added or removed as a whole.
    Page(Id),
    /// One of a page's own fields.
    PageFields(Id),
    Zone(Id),
    ZoneFields(Id),
    Cell(CellHome, Id),
}

impl Touched {
    fn id(&self) -> Option<Id> {
        match self {
            Touched::Board => None,
            Touched::Page(id)
            | Touched::PageFields(id)
            | Touched::Zone(id)
            | Touched::ZoneFields(id) => Some(*id),
            Touched::Cell(_, id) => Some(*id),
        }
    }
}

/// The item a written key belongs to, from its path.
fn touched(path: &[String]) -> Option<Touched> {
    let id = |s: &String| Id::from_base32(s);
    match path {
        [root, ..] if root == "board" => Some(Touched::Board),
        [root, page] if root == "pages" => Some(Touched::Page(id(page)?)),
        [root, page, cells, cell, ..] if root == "pages" && cells == "cells" => {
            Some(Touched::Cell(CellHome::Page(id(page)?), id(cell)?))
        }
        [root, page, ..] if root == "pages" => Some(Touched::PageFields(id(page)?)),
        [root, zone] if root == "zones" => Some(Touched::Zone(id(zone)?)),
        [root, zone, cells, cell, ..] if root == "zones" && cells == "cells" => {
            Some(Touched::Cell(CellHome::Zone(id(zone)?), id(cell)?))
        }
        [root, zone, ..] if root == "zones" => Some(Touched::ZoneFields(id(zone)?)),
        // meta, and the library links chunk D11 defines.
        _ => None,
    }
}

/// Copies one touched item from `theirs` into `v`.
fn copy_touched(v: &mut Vocabulary, theirs: &Vocabulary, t: &Touched) {
    match *t {
        Touched::Board => {
            if let Some(b) = &theirs.board {
                v.board = Some(b.clone());
            }
        }
        Touched::Page(id) => {
            if let Some(p) = theirs.pages.get(&id) {
                v.pages.insert(id, p.clone());
            }
        }
        Touched::PageFields(id) => match (v.pages.get_mut(&id), theirs.pages.get(&id)) {
            (Some(mine), Some(p)) => {
                let cells = std::mem::take(&mut mine.cells);
                *mine = p.clone();
                mine.cells = cells;
            }
            (None, Some(p)) => {
                v.pages.insert(id, p.clone());
            }
            _ => {}
        },
        Touched::Zone(id) => {
            if let Some(z) = theirs.zones.get(&id) {
                v.zones.insert(id, z.clone());
            }
        }
        Touched::ZoneFields(id) => match (v.zones.get_mut(&id), theirs.zones.get(&id)) {
            (Some(mine), Some(z)) => {
                let cells = std::mem::take(&mut mine.cells);
                *mine = z.clone();
                mine.cells = cells;
            }
            (None, Some(z)) => {
                v.zones.insert(id, z.clone());
            }
            _ => {}
        },
        Touched::Cell(home, cell) => {
            let theirs_cell = match home {
                CellHome::Page(p) => theirs.pages.get(&p).and_then(|x| x.cells.get(&cell)),
                CellHome::Zone(z) => theirs.zones.get(&z).and_then(|x| x.cells.get(&cell)),
            };
            let Some(c) = theirs_cell else { return };
            match home {
                CellHome::Page(p) => match v.pages.get_mut(&p) {
                    Some(page) => {
                        page.cells.insert(cell, c.clone());
                    }
                    None => {
                        if let Some(page) = theirs.pages.get(&p) {
                            v.pages.insert(p, page.clone());
                        }
                    }
                },
                CellHome::Zone(z) => match v.zones.get_mut(&z) {
                    Some(zone) => {
                        zone.cells.insert(cell, c.clone());
                    }
                    None => {
                        if let Some(zone) = theirs.zones.get(&z) {
                            v.zones.insert(z, zone.clone());
                        }
                    }
                },
            }
        }
    }
}

/// What a write of size bound `est` costs in a commit whose message is
/// `message` bytes long.
fn write_cost(est: usize, message: usize) -> usize {
    est + est.div_ceil(write::LORO_BLOCK).max(1) * message
}

const NEW_TRASHED: &str = "a new item can't be trashed";
const NEW_SUGGESTION: &str = "an unsettled suggestion comes only from suggest_cell";

/// Refuses new zones and pages that are trashed or hold trashed cells or
/// unsettled suggestions.
fn check_new<'a>(zones: &[&'a Zone], pages: &[&'a Page]) -> Result<()> {
    if zones.iter().any(|z| z.trashed) || pages.iter().any(|p| p.trashed) {
        return Err(ActionError::InvalidArgument(NEW_TRASHED));
    }
    let cells = zones
        .iter()
        .flat_map(|z| z.cells.values())
        .chain(pages.iter().flat_map(|p| p.cells.values()));
    for c in cells {
        if c.trashed {
            return Err(ActionError::InvalidArgument(NEW_TRASHED));
        }
        if c.suggestion.as_ref().is_some_and(|s| !s.settled) {
            return Err(ActionError::InvalidArgument(NEW_SUGGESTION));
        }
    }
    Ok(())
}

/// Every Id a batch of new zones and pages introduces.
fn new_ids<'a>(zones: &'a [(Id, Zone)], pages: &'a [(Id, Page)]) -> impl Iterator<Item = &'a Id> {
    zones
        .iter()
        .flat_map(|(id, z)| std::iter::once(id).chain(z.cells.keys()))
        .chain(
            pages
                .iter()
                .flat_map(|(id, p)| std::iter::once(id).chain(p.cells.keys())),
        )
}

fn live_page(v: &mut Vocabulary, id: Id) -> Result<&mut Page> {
    v.pages
        .get_mut(&id)
        .filter(|p| !p.trashed)
        .ok_or(ActionError::NotFound(id))
}

fn live_zone(v: &mut Vocabulary, id: Id) -> Result<&mut Zone> {
    v.zones
        .get_mut(&id)
        .filter(|z| !z.trashed)
        .ok_or(ActionError::NotFound(id))
}

fn live_cells(
    v: &mut Vocabulary,
    home: CellHome,
) -> Result<&mut std::collections::BTreeMap<Id, Cell>> {
    match home {
        CellHome::Page(p) => Ok(&mut live_page(v, p)?.cells),
        CellHome::Zone(z) => Ok(&mut live_zone(v, z)?.cells),
    }
}

fn live_cell(v: &mut Vocabulary, at: CellRef) -> Result<&mut Cell> {
    live_cells(v, at.home)?
        .get_mut(&at.cell)
        .filter(|c| !c.trashed)
        .ok_or(ActionError::NotFound(at.cell))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::values::{Licence, Provenance, ProvenanceKind};
    use crate::vocab::fixture::{IdSource, generate};
    use crate::vocab::model::{Action, CellContent, CellState, GridSize, Page, PageContent};
    use crate::{ImageRef, Rect};

    fn draft() -> (VocabularyDraft, Id, IdSource) {
        let mut ids = IdSource::new(3);
        let home = ids.next_id();
        let mut d = VocabularyDraft::new(PeerId::new(3).unwrap());
        let page = Page::grid(GridSize { rows: 8, cols: 8 }, PageContent::default());
        d.create(home, vec![], vec![(home, page)]).unwrap();
        (d, home, ids)
    }

    /// Adds `cell`, then checks that its encoded update is within the bound
    /// the commit split uses.
    fn check_bound(d: &mut VocabularyDraft, home: Id, id: Id, cell: Cell) -> Result<()> {
        let at = CellRef {
            home: CellHome::Page(home),
            cell: id,
        };
        let before_model = d.model().clone();
        let before = d.version();
        d.add_cell(at, cell)?;
        let actual = d.export_updates(&before).len();
        let message = ActionRecord::new("cell.add", vec![id]).to_json().len();
        let bound = write_cost(
            write::estimate(EntityWrite::Cell(at), &before_model, d.model()),
            message,
        );
        assert!(actual <= bound, "{actual} > {bound}");
        assert!(actual <= MAX_COMMIT_BYTES);
        Ok(())
    }

    fn at(n: u32) -> Placement {
        Placement::Rect(Rect {
            row: n / 8,
            col: n % 8,
            rows: 1,
            cols: 1,
        })
    }

    #[test]
    fn the_bound_covers_real_encodings() {
        let (mut d, home, mut ids) = draft();
        let f = generate(2, 60, 9);
        let cells: Vec<Cell> = f.pages[0].1.cells.values().cloned().collect();
        for (n, mut cell) in cells.into_iter().take(30).enumerate() {
            cell.content.actions.clear();
            cell.set_placement(at(n as u32));
            check_bound(&mut d, home, ids.next_id(), cell).unwrap();
        }
        // Large strings in every kind of field, under the limit.
        let big = "x".repeat(200 * 1024);
        let mut image = ImageRef::new(ids.next_id());
        image.crop = Some(crate::Area {
            x: 0,
            y: 0,
            w: 10,
            h: 10,
        });
        let content = CellContent {
            actions: vec![Action::Unknown(big.clone()), Action::Letters("abc".into())],
            image: Some(image),
            origin: Some(Provenance {
                kind: ProvenanceKind::Import,
                label: big.clone(),
                source_id: Some("s".repeat(1000)),
                licence: Some(Licence {
                    text: Some(big.clone()),
                    ..Licence::default()
                }),
                obf_id: None,
            }),
            ..CellContent::default()
        };
        let cell = Cell::new(at(40), CellState::Visible, content);
        check_bound(&mut d, home, ids.next_id(), cell).unwrap();
    }

    #[test]
    fn one_item_over_the_limit_is_refused() {
        let (mut d, home, mut ids) = draft();
        let huge = "x".repeat(2 << 20);
        let cases = [
            CellContent {
                actions: vec![Action::Unknown(huge.clone())],
                ..CellContent::default()
            },
            CellContent {
                origin: Some(Provenance {
                    kind: ProvenanceKind::Copy,
                    label: huge.clone(),
                    source_id: None,
                    licence: None,
                    obf_id: None,
                }),
                ..CellContent::default()
            },
            CellContent {
                pos: Some(huge.clone()),
                ..CellContent::default()
            },
        ];
        let version = d.version();
        for content in cases {
            let cell = Cell::new(at(0), CellState::Visible, content);
            let e = check_bound(&mut d, home, ids.next_id(), cell).unwrap_err();
            assert!(matches!(e, ActionError::TooLarge), "{e:?}");
        }
        assert_eq!(d.version(), version);
    }
}
