// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The vocabulary draft's entities, as read from the Loro document (data
//! model, "Vocabulary document").
//!
//! Each entity separates the fields that decide where it appears (layout)
//! from its content, so content edits can't move anything: a [`Cell`]'s
//! [`CellContent`], a [`Page`]'s [`PageContent`] and a [`Zone`]'s
//! [`ZoneContent`] are what the edit actions replace.

use std::collections::{BTreeMap, BTreeSet};

use crate::enumerated;
use crate::ids::Id;
use crate::values::{Area, Colour, ImageRef, Lang, LocalText, Provenance, Rect};

/// The largest grid or zone dimension.
pub const MAX_GRID: u32 = 24;

enumerated! {
    /// Whether a cell is shown.
    pub enum CellState {
        /// Shown to the communicator.
        Visible = 1 => "visible",
        /// Keeps its position and isn't shown.
        Hidden = 2 => "hidden",
        /// A kept-empty position for personal words, shown as blank.
        Reserved = 3 => "reserved",
    }
}

enumerated! {
    /// A page's kind.
    pub enum PageKind {
        /// A grid of cells.
        Grid = 1 => "grid",
        /// A visual scene: a background image with hotspots.
        Scene = 2 => "scene",
    }
}

enumerated! {
    /// Where the board goes after a selection.
    pub enum AutoReturn {
        /// Back to the home page.
        Home = 1 => "home",
        /// Stay on the page.
        Stay = 2 => "stay",
    }
}

enumerated! {
    /// A page's auto-return setting.
    pub enum PageAutoReturn {
        /// Back to the home page.
        Home = 1 => "home",
        /// Stay on the page.
        Stay = 2 => "stay",
        /// Use the board's setting.
        Inherit = 3 => "inherit",
    }
}

enumerated! {
    /// A built-in colour scheme.
    pub enum BuiltinScheme {
        /// No colour coding.
        None = 1 => "none",
        /// The Fitzgerald key.
        Fitzgerald = 2 => "fitzgerald",
        /// The Goossens scheme.
        Goossens = 3 => "goossens",
    }
}

/// A colour scheme: built in, or a custom scheme in `board.schemes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColourScheme {
    /// A built-in scheme.
    Builtin(BuiltinScheme),
    /// A custom scheme, by Id.
    Custom(Id),
}

/// A page's colour scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageColourScheme {
    /// Use the board's scheme.
    Inherit,
    /// This scheme.
    Scheme(ColourScheme),
}

enumerated! {
    /// How a link action navigates.
    pub enum LinkMode {
        /// Go to the page.
        Go = 1 => "go",
        /// Go, then return after the next selection.
        Visit = 2 => "visit",
    }
}

enumerated! {
    /// A zone's kind.
    pub enum ZoneKind {
        /// Cells defined once and shown identically on every page.
        Shared = 1 => "shared",
        /// Filled from the current calendar item's words.
        Activity = 2 => "activity",
    }
}

enumerated! {
    /// When a cell's recording plays.
    pub enum AudioMode {
        /// Instead of speech.
        Instead = 1 => "instead",
        /// After speech.
        After = 2 => "after",
    }
}

enumerated! {
    /// Where a suggested cell came from.
    pub enum SuggestionSource {
        /// An AI suggestion.
        Ai = 1 => "ai",
        /// A template.
        Template = 2 => "template",
    }
}

/// Rows and columns of a grid or zone, each 1 to 24.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GridSize {
    /// Rows.
    pub rows: u32,
    /// Columns.
    pub cols: u32,
}

/// Where a zone's top-left cell sits on a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ZonePlacement {
    /// Row, from 0.
    pub row: u32,
    /// Column, from 0.
    pub col: u32,
}

/// A cell action (data model, "Action").
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Add the word to the message bar (tag 1).
    Word,
    /// Speak without adding to the message bar (tag 2).
    SpeakNow,
    /// Go to a page (tag 3).
    Link {
        /// The target page.
        page: Id,
        /// Go, or visit and return.
        mode: LinkMode,
    },
    /// Home (tag 4).
    Home,
    /// Back (tag 5).
    Back,
    /// Clear the message (tag 6).
    Clear,
    /// Backspace (tag 7).
    Backspace,
    /// Speak the message (tag 8).
    SpeakMessage,
    /// Space (tag 9).
    Space,
    /// Open the keyboard (tag 10).
    OpenKeyboard,
    /// Type letters (tag 11).
    Letters(String),
    /// Apply a word form to the next word (tag 12).
    FormModifier(String),
    /// An unknown OBF action, preserved and ignored (tag 13).
    Unknown(String),
}

impl Action {
    /// The action's tag.
    pub fn tag(&self) -> u64 {
        match self {
            Action::Word => 1,
            Action::SpeakNow => 2,
            Action::Link { .. } => 3,
            Action::Home => 4,
            Action::Back => 5,
            Action::Clear => 6,
            Action::Backspace => 7,
            Action::SpeakMessage => 8,
            Action::Space => 9,
            Action::OpenKeyboard => 10,
            Action::Letters(_) => 11,
            Action::FormModifier(_) => 12,
            Action::Unknown(_) => 13,
        }
    }
}

/// A word form: `{tag, label, speak}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WordForm {
    /// `plural`, `past`, `ing`, `er`, `est`, `3sg` or an author-defined tag.
    pub tag: String,
    /// The label shown.
    pub label: String,
    /// What is spoken, if different from the label.
    pub speak: Option<String>,
}

/// A recording on a cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CellAudio {
    /// The media item.
    pub media: Id,
    /// Instead of, or after, speech.
    pub mode: AudioMode,
}

/// Explicit cell colours; each overrides the colour scheme.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CellStyle {
    /// Background.
    pub bg: Option<Colour>,
    /// Border.
    pub border: Option<Colour>,
    /// Text.
    pub text: Option<Colour>,
}

/// A draft-only marker on a suggested cell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suggestion {
    /// AI or template.
    pub source: SuggestionSource,
    /// The model, for AI suggestions.
    pub model: Option<String>,
    /// True once a person has accepted it. An unsettled suggestion blocks
    /// publishing the cell.
    pub settled: bool,
}

/// An author-defined scanning region.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanGroup {
    /// Name.
    pub name: String,
    /// Scan order.
    pub order: u64,
}

/// A custom colour scheme.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustomScheme {
    /// Name.
    pub name: LocalText,
    /// Part of speech to colour.
    pub colours: BTreeMap<String, Colour>,
}

/// A cell's content: everything but where it is and whether it is shown.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CellContent {
    /// Shown while explore mode is on, if hidden.
    pub explore: bool,
    /// The accessible name.
    pub label: LocalText,
    /// What is spoken, if different from the label.
    pub speak: LocalText,
    /// Word forms per language.
    pub forms: BTreeMap<Lang, Vec<WordForm>>,
    /// Part of speech.
    pub pos: Option<String>,
    /// Image.
    pub image: Option<ImageRef>,
    /// Recording.
    pub audio: Option<CellAudio>,
    /// Actions, in order. Empty means the default (Word).
    pub actions: Vec<Action>,
    /// Explicit colours.
    pub style: Option<CellStyle>,
    /// Scan group on the same page.
    pub scan_group: Option<Id>,
    /// Provenance.
    pub origin: Option<Provenance>,
    /// Unknown OBF fields, as JSON text.
    pub obf: BTreeMap<String, String>,
    /// Author note (draft only).
    pub note: Option<String>,
}

/// Where a cell is: a rectangle on a grid page or in a zone, or an area on a
/// scene page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// Grid pages and zones.
    Rect(Rect),
    /// Scene pages: the hotspot.
    Area(Area),
    /// Kept but not shown, for example after a conflict.
    Unplaced,
}

/// A button, or a deliberately empty or reserved position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cell {
    /// Grid pages and zones: row, column and span together.
    pub rect: Option<Rect>,
    /// Scene pages: the hotspot.
    pub area: Option<Area>,
    /// Visible, hidden or reserved.
    pub state: CellState,
    /// Everything else a person edits.
    pub content: CellContent,
    /// Draft only.
    pub suggestion: Option<Suggestion>,
    /// Draft only.
    pub trashed: bool,
}

impl Cell {
    /// A cell at `placement` with `content`.
    pub fn new(placement: Placement, state: CellState, content: CellContent) -> Self {
        let mut cell = Self {
            rect: None,
            area: None,
            state,
            content,
            suggestion: None,
            trashed: false,
        };
        cell.set_placement(placement);
        cell
    }

    /// The cell's placement.
    pub fn placement(&self) -> Placement {
        match (self.rect, self.area) {
            (Some(r), _) => Placement::Rect(r),
            (None, Some(a)) => Placement::Area(a),
            (None, None) => Placement::Unplaced,
        }
    }

    /// Sets the placement, clearing the other kind.
    pub fn set_placement(&mut self, placement: Placement) {
        (self.rect, self.area) = match placement {
            Placement::Rect(r) => (Some(r), None),
            Placement::Area(a) => (None, Some(a)),
            Placement::Unplaced => (None, None),
        };
    }
}

/// A page's content: everything but its grid, zones, cells and library link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageContent {
    /// Name, shown to authors.
    pub name: LocalText,
    /// Background image; required for scene pages.
    pub background: Option<ImageRef>,
    /// Overrides the board's auto-return.
    pub auto_return: PageAutoReturn,
    /// Overrides the board's colour scheme.
    pub colour_scheme: PageColourScheme,
    /// Author-defined scanning regions.
    pub scan_groups: BTreeMap<Id, ScanGroup>,
    /// OBF description, as plain text.
    pub description: LocalText,
    /// Provenance.
    pub origin: Option<Provenance>,
    /// Unknown OBF fields.
    pub obf: BTreeMap<String, String>,
}

impl Default for PageContent {
    fn default() -> Self {
        Self {
            name: LocalText::new(),
            background: None,
            auto_return: PageAutoReturn::Inherit,
            colour_scheme: PageColourScheme::Inherit,
            scan_groups: BTreeMap::new(),
            description: LocalText::new(),
            origin: None,
            obf: BTreeMap::new(),
        }
    }
}

/// A board page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    /// Grid or scene.
    pub kind: PageKind,
    /// Grid pages.
    pub grid: Option<GridSize>,
    /// Zones placed on this page.
    pub zones: BTreeMap<Id, ZonePlacement>,
    /// Cells.
    pub cells: BTreeMap<Id, Cell>,
    /// The library link the page was adopted from (set by chunk D11). Draft
    /// only.
    pub link: Option<Id>,
    /// Everything a person edits.
    pub content: PageContent,
    /// Draft only.
    pub trashed: bool,
}

impl Page {
    /// An empty grid page.
    pub fn grid(size: GridSize, content: PageContent) -> Self {
        Self {
            kind: PageKind::Grid,
            grid: Some(size),
            zones: BTreeMap::new(),
            cells: BTreeMap::new(),
            link: None,
            content,
            trashed: false,
        }
    }

    /// An empty scene page.
    pub fn scene(background: ImageRef, mut content: PageContent) -> Self {
        content.background = Some(background);
        Self {
            kind: PageKind::Scene,
            grid: None,
            zones: BTreeMap::new(),
            cells: BTreeMap::new(),
            link: None,
            content,
            trashed: false,
        }
    }
}

/// A zone's content.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZoneContent {
    /// Name.
    pub name: LocalText,
    /// Provenance.
    pub origin: Option<Provenance>,
}

/// A fixed region placed on pages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone {
    /// Shared or activity.
    pub kind: ZoneKind,
    /// Rows and columns.
    pub size: GridSize,
    /// Cells, with rectangles relative to the zone.
    pub cells: BTreeMap<Id, Cell>,
    /// Everything a person edits.
    pub content: ZoneContent,
    /// Draft only.
    pub trashed: bool,
}

/// The board settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Board {
    /// The home page.
    pub home_page: Id,
    /// The keyboard page.
    pub keyboard_page: Option<Id>,
    /// The board's colour scheme.
    pub colour_scheme: ColourScheme,
    /// Where the board goes after a selection.
    pub auto_return: AutoReturn,
    /// The authors' page list. Draft only.
    pub page_order: Vec<Id>,
    /// Custom colour schemes.
    pub schemes: BTreeMap<Id, CustomScheme>,
}

/// Where a cell lives: on a page or in a zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CellHome {
    /// In a page's `cells`.
    Page(Id),
    /// In a zone's `cells`.
    Zone(Id),
}

impl CellHome {
    /// The page or zone Id.
    pub fn id(&self) -> Id {
        match self {
            CellHome::Page(id) | CellHome::Zone(id) => *id,
        }
    }
}

/// A cell, by where it lives and its Id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CellRef {
    /// The page or zone.
    pub home: CellHome,
    /// The cell Id.
    pub cell: Id,
}

/// An item that can be trashed and restored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Item {
    /// A page.
    Page(Id),
    /// A zone.
    Zone(Id),
    /// A cell.
    Cell(CellRef),
}

impl Item {
    /// The item's own Id.
    pub fn id(&self) -> Id {
        match self {
            Item::Page(id) | Item::Zone(id) => *id,
            Item::Cell(c) => c.cell,
        }
    }
}

/// The whole vocabulary draft.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vocabulary {
    /// The board settings, absent until the draft's first change.
    pub board: Option<Board>,
    /// Pages.
    pub pages: BTreeMap<Id, Page>,
    /// Zones.
    pub zones: BTreeMap<Id, Zone>,
    /// Ids of the library links (chunk D11 builds their content). Draft only.
    pub links: BTreeSet<Id>,
}

impl Vocabulary {
    /// The cells of a page or zone.
    pub fn cells(&self, home: CellHome) -> Option<&BTreeMap<Id, Cell>> {
        match home {
            CellHome::Page(p) => self.pages.get(&p).map(|p| &p.cells),
            CellHome::Zone(z) => self.zones.get(&z).map(|z| &z.cells),
        }
    }

    /// The cells of a page or zone, mutably.
    pub fn cells_mut(&mut self, home: CellHome) -> Option<&mut BTreeMap<Id, Cell>> {
        match home {
            CellHome::Page(p) => self.pages.get_mut(&p).map(|p| &mut p.cells),
            CellHome::Zone(z) => self.zones.get_mut(&z).map(|z| &mut z.cells),
        }
    }

    /// A cell.
    pub fn cell(&self, at: CellRef) -> Option<&Cell> {
        self.cells(at.home)?.get(&at.cell)
    }

    /// A cell, mutably.
    pub fn cell_mut(&mut self, at: CellRef) -> Option<&mut Cell> {
        self.cells_mut(at.home)?.get_mut(&at.cell)
    }

    /// The media Ids that live pages and cells refer to: page backgrounds,
    /// cell images and recordings. The media library refuses to trash them.
    pub fn media_references(&self) -> BTreeSet<Id> {
        let mut out = BTreeSet::new();
        let cells = |cells: &BTreeMap<Id, Cell>, out: &mut BTreeSet<Id>| {
            for c in cells.values().filter(|c| !c.trashed) {
                out.extend(c.content.image.as_ref().map(|i| i.media));
                out.extend(c.content.audio.as_ref().map(|a| a.media));
            }
        };
        for p in self.pages.values().filter(|p| !p.trashed) {
            out.extend(p.content.background.as_ref().map(|b| b.media));
            cells(&p.cells, &mut out);
        }
        for z in self.zones.values().filter(|z| !z.trashed) {
            cells(&z.cells, &mut out);
        }
        out
    }

    /// True if any page, zone or cell uses `id`, trashed or not.
    pub fn id_in_use(&self, id: &Id) -> bool {
        self.pages.contains_key(id)
            || self.zones.contains_key(id)
            || self.links.contains(id)
            || self
                .pages
                .values()
                .any(|p| p.cells.contains_key(id) || p.content.scan_groups.contains_key(id))
            || self.zones.values().any(|z| z.cells.contains_key(id))
            || self
                .board
                .as_ref()
                .is_some_and(|b| b.schemes.contains_key(id))
    }
}
