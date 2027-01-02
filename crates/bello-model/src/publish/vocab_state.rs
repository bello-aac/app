// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The published vocabulary state (data model wire format, section 3).
//!
//! [`VocabularyState`] is what a vocabulary publish carries and what a
//! communicator's device renders: the board, pages and zones as the
//! communicator's screen needs them. It holds a [`Vocabulary`] whose
//! draft-only parts are always empty, so the vocabulary's invariants
//! (`vocab::check`) and on-screen positions (`vocab::layout`) apply to it
//! unchanged.
//!
//! [`VocabularyState::from_draft`] leaves out what a publish never carries:
//! trashed pages, zones and cells, unplaced cells, cells with an unsettled
//! suggestion, author notes, and the authors' navigation aids (the page
//! list, library links and each page's link). Hidden and reserved cells
//! stay, because the communicator's device needs their positions.
//!
//! The encoding follows the CDDL exactly; the decoder is strict and checks
//! in section 9's order.

use std::collections::{BTreeMap, BTreeSet};

use bello_cbor::Value;

use crate::codec::{
    Decode, Encode, MapReader, MapWriter, decode_pairs_with, expect_fixed_array, expect_text,
    expect_uint, type_error, uint_in,
};
use crate::error::DecodeError;
use crate::ids::Id;
use crate::values::{Area, Colour, ImageRef, Lang, LocalText, Provenance, Rect};
use crate::vocab::model::{
    Action, AudioMode, AutoReturn, Board, BuiltinScheme, Cell, CellAudio, CellContent, CellState,
    CellStyle, ColourScheme, CustomScheme, GridSize, LinkMode, MAX_GRID, Page, PageAutoReturn,
    PageColourScheme, PageContent, PageKind, Placement, ScanGroup, Vocabulary, WordForm, Zone,
    ZoneContent, ZoneKind, ZonePlacement,
};

/// A published vocabulary state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VocabularyState {
    vocab: Vocabulary,
}

impl VocabularyState {
    /// The published state of `draft`: everything the communicator's screen
    /// needs and nothing else. `None` if the draft has no board yet (it
    /// hasn't been created).
    pub fn from_draft(draft: &Vocabulary) -> Option<Self> {
        let mut board = draft.board.clone()?;
        board.page_order.clear();
        let pages = draft
            .pages
            .iter()
            .filter(|(_, p)| !p.trashed)
            .map(|(id, p)| {
                let mut page = p.clone();
                page.link = None;
                page.cells = published_cells(&p.cells);
                (*id, page)
            })
            .collect();
        let zones = draft
            .zones
            .iter()
            .filter(|(_, z)| !z.trashed)
            .map(|(id, z)| {
                let mut zone = z.clone();
                zone.cells = published_cells(&z.cells);
                (*id, zone)
            })
            .collect();
        Some(Self {
            vocab: Vocabulary {
                board: Some(board),
                pages,
                zones,
                links: BTreeSet::new(),
            },
        })
    }

    /// The state as a [`Vocabulary`] whose draft-only parts are empty, for
    /// the vocabulary's checks and layout functions.
    pub fn vocabulary(&self) -> &Vocabulary {
        &self.vocab
    }

    /// The board settings.
    pub fn board(&self) -> &Board {
        self.vocab
            .board
            .as_ref()
            .expect("a published state always has a board")
    }

    /// The established cells this state fixes on the communicator's screen:
    /// every cell, on a page or in a zone, that is visible or hidden (data
    /// model, "Moves and the stable core"). Reserved cells are blank
    /// positions, not buttons, so they are not established.
    pub fn established(&self) -> BTreeSet<Id> {
        let pages = self.vocab.pages.values().flat_map(|p| p.cells.iter());
        let zones = self.vocab.zones.values().flat_map(|z| z.cells.iter());
        pages
            .chain(zones)
            .filter(|(_, c)| matches!(c.state, CellState::Visible | CellState::Hidden))
            .map(|(id, _)| *id)
            .collect()
    }

    /// The media items the state refers to directly: page backgrounds, cell
    /// images and recordings. A publish carries a MediaRecord for each, and
    /// for each one's rendition and thumbnail.
    pub fn media_references(&self) -> BTreeSet<Id> {
        self.vocab.media_references()
    }
}

/// The cells of a page or zone as published: live, placed, and not an
/// unsettled suggestion, with draft-only fields cleared and values that
/// have no encoding of their own (an empty form list, a style with no
/// colours) normalised to absent.
fn published_cells(cells: &BTreeMap<Id, Cell>) -> BTreeMap<Id, Cell> {
    cells
        .iter()
        .filter(|(_, c)| !c.trashed && c.placement() != Placement::Unplaced)
        .filter(|(_, c)| c.suggestion.as_ref().is_none_or(|s| s.settled))
        .map(|(id, c)| {
            let mut cell = c.clone();
            cell.suggestion = None;
            cell.content.note = None;
            cell.content.forms.retain(|_, forms| !forms.is_empty());
            cell.content.style = cell.content.style.filter(|s| !style_empty(s));
            (*id, cell)
        })
        .collect()
}

fn style_empty(s: &CellStyle) -> bool {
    s.bg.is_none() && s.border.is_none() && s.text.is_none()
}

// --- Encoding ---------------------------------------------------------------

/// An `id-map` of values encoded by `f`, or `None` when empty (omitted).
fn id_map<V>(m: &BTreeMap<Id, V>, f: impl Fn(&V) -> Value) -> Option<Value> {
    (!m.is_empty()).then(|| {
        Value::Array(
            m.iter()
                .map(|(k, v)| Value::Array(vec![k.to_value(), f(v)]))
                .collect(),
        )
    })
}

fn omittable<T: Encode>(v: &T) -> Option<Value> {
    (!v.is_omitted()).then(|| v.to_value())
}

fn size_value(s: &GridSize) -> Value {
    Value::Array(vec![s.rows.to_value(), s.cols.to_value()])
}

fn scheme_value(s: &ColourScheme) -> Value {
    match s {
        ColourScheme::Builtin(b) => b.to_value(),
        ColourScheme::Custom(id) => id.to_value(),
    }
}

/// `inherit` is numbered after the base list (section 1): 4.
const SCHEME_INHERIT: u64 = 4;

fn page_scheme_value(s: &PageColourScheme) -> Value {
    match s {
        PageColourScheme::Inherit => Value::Uint(SCHEME_INHERIT),
        PageColourScheme::Scheme(s) => scheme_value(s),
    }
}

fn action_value(a: &Action) -> Value {
    let tag = Value::Uint(a.tag());
    Value::Array(match a {
        Action::Link { page, mode } => vec![tag, page.to_value(), mode.to_value()],
        Action::Letters(t) | Action::FormModifier(t) | Action::Unknown(t) => {
            vec![tag, Value::Text(t.clone())]
        }
        _ => vec![tag],
    })
}

fn word_form_value(f: &WordForm) -> Value {
    MapWriter::new()
        .field(1, &f.tag)
        .field(2, &f.label)
        .optional(3, f.speak.as_ref())
        .finish()
}

fn style_value(s: &CellStyle) -> Option<Value> {
    (!style_empty(s)).then(|| {
        MapWriter::new()
            .optional(1, s.bg.as_ref())
            .optional(2, s.border.as_ref())
            .optional(3, s.text.as_ref())
            .finish()
    })
}

fn cell_value(c: &Cell) -> Value {
    let k = &c.content;
    let forms = (!k.forms.is_empty()).then(|| {
        Value::Array(
            k.forms
                .iter()
                .map(|(lang, forms)| {
                    Value::Array(vec![
                        lang.to_value(),
                        Value::Array(forms.iter().map(word_form_value).collect()),
                    ])
                })
                .collect(),
        )
    });
    let audio = k.audio.as_ref().map(|a| {
        MapWriter::new()
            .field(1, &a.media)
            .field(2, &a.mode)
            .finish()
    });
    let actions =
        (!k.actions.is_empty()).then(|| Value::Array(k.actions.iter().map(action_value).collect()));
    MapWriter::new()
        .optional(1, c.rect.as_ref())
        .optional(2, c.area.as_ref())
        .field(3, &c.state)
        .field(4, &k.explore)
        .omittable(5, &k.label)
        .omittable(6, &k.speak)
        .item(7, forms)
        .optional(8, k.pos.as_ref())
        .optional(9, k.image.as_ref())
        .item(10, audio)
        .item(11, actions)
        .item(12, k.style.as_ref().and_then(style_value))
        .optional(13, k.scan_group.as_ref())
        .optional(14, k.origin.as_ref())
        .omittable(15, &k.obf)
        .finish()
}

fn page_value(p: &Page) -> Value {
    let k = &p.content;
    let zones = id_map(&p.zones, |z| {
        Value::Array(vec![z.row.to_value(), z.col.to_value()])
    });
    let scan_groups = id_map(&k.scan_groups, |g| {
        MapWriter::new()
            .field(1, &g.name)
            .field(2, &g.order)
            .finish()
    });
    MapWriter::new()
        .omittable(1, &k.name)
        .field(2, &p.kind)
        .item(3, p.grid.as_ref().map(size_value))
        .optional(4, k.background.as_ref())
        .field(5, &k.auto_return)
        .item(6, Some(page_scheme_value(&k.colour_scheme)))
        .item(7, zones)
        .item(8, id_map(&p.cells, cell_value))
        .item(9, scan_groups)
        .omittable(10, &k.description)
        .optional(11, k.origin.as_ref())
        .omittable(12, &k.obf)
        .finish()
}

fn zone_value(z: &Zone) -> Value {
    MapWriter::new()
        .omittable(1, &z.content.name)
        .field(2, &z.kind)
        .item(3, Some(size_value(&z.size)))
        .item(4, id_map(&z.cells, cell_value))
        .optional(5, z.content.origin.as_ref())
        .finish()
}

fn custom_scheme_value(s: &CustomScheme) -> Value {
    MapWriter::new()
        .omittable(1, &s.name)
        .item(2, omittable(&s.colours))
        .finish()
}

fn board_value(b: &Board) -> Value {
    MapWriter::new()
        .field(1, &b.home_page)
        .optional(2, b.keyboard_page.as_ref())
        .item(3, Some(scheme_value(&b.colour_scheme)))
        .field(4, &b.auto_return)
        .item(5, id_map(&b.schemes, custom_scheme_value))
        .finish()
}

impl Encode for VocabularyState {
    fn to_value(&self) -> Value {
        MapWriter::new()
            .item(1, Some(board_value(self.board())))
            .item(2, id_map(&self.vocab.pages, page_value))
            .item(3, id_map(&self.vocab.zones, zone_value))
            .finish()
    }
}

impl crate::codec::Required for VocabularyState {}

// --- Decoding ---------------------------------------------------------------

fn id_map_with<V>(
    value: &Value,
    f: impl Fn(&Value) -> Result<V, DecodeError>,
) -> Result<BTreeMap<Id, V>, DecodeError> {
    decode_pairs_with(value, f)
}

fn optional_with<T>(
    r: &MapReader<'_>,
    key: u64,
    f: impl FnOnce(&Value) -> Result<T, DecodeError>,
) -> Result<Option<T>, DecodeError> {
    r.optional_value(key).map(f).transpose()
}

fn size(value: &Value) -> Result<GridSize, DecodeError> {
    let [rows, cols] = expect_fixed_array::<2>(value)?;
    let dim = |v: &Value| uint_in(v, 1, u64::from(MAX_GRID)).map(|n| n as u32);
    Ok(GridSize {
        rows: dim(rows)?,
        cols: dim(cols)?,
    })
}

fn placement(value: &Value) -> Result<ZonePlacement, DecodeError> {
    let [row, col] = expect_fixed_array::<2>(value)?;
    Ok(ZonePlacement {
        row: u32::from_value(row)?,
        col: u32::from_value(col)?,
    })
}

fn scheme(value: &Value) -> Result<ColourScheme, DecodeError> {
    match value {
        Value::Uint(n) => BuiltinScheme::from_code(*n)
            .map(ColourScheme::Builtin)
            .ok_or(DecodeError::BadEnum),
        Value::Bytes(_) => Id::from_value(value).map(ColourScheme::Custom),
        other => Err(type_error(other)),
    }
}

fn page_scheme(value: &Value) -> Result<PageColourScheme, DecodeError> {
    match value {
        Value::Uint(SCHEME_INHERIT) => Ok(PageColourScheme::Inherit),
        _ => scheme(value).map(PageColourScheme::Scheme),
    }
}

/// An Action: a non-empty array whose first element is a tag from 1 to 13,
/// then exactly the fields that tag has (section 9.6).
fn action(value: &Value) -> Result<Action, DecodeError> {
    let items = match value {
        Value::Array(items) => items,
        other => return Err(type_error(other)),
    };
    let tag = items.first().ok_or(DecodeError::WrongLength)?;
    let tag = expect_uint(tag)?;
    let fields = match tag {
        3 => 2,
        11..=13 => 1,
        1..=13 => 0,
        _ => return Err(DecodeError::BadEnum),
    };
    if items.len() != 1 + fields {
        return Err(DecodeError::WrongLength);
    }
    let text = || expect_text(&items[1]).map(str::to_owned);
    Ok(match tag {
        1 => Action::Word,
        2 => Action::SpeakNow,
        3 => Action::Link {
            page: Id::from_value(&items[1])?,
            mode: LinkMode::from_value(&items[2])?,
        },
        4 => Action::Home,
        5 => Action::Back,
        6 => Action::Clear,
        7 => Action::Backspace,
        8 => Action::SpeakMessage,
        9 => Action::Space,
        10 => Action::OpenKeyboard,
        11 => Action::Letters(text()?),
        12 => Action::FormModifier(text()?),
        _ => Action::Unknown(text()?),
    })
}

fn word_form(value: &Value) -> Result<WordForm, DecodeError> {
    let r = MapReader::new(value, &[1, 2, 3])?;
    Ok(WordForm {
        tag: r.field(1)?,
        label: r.field(2)?,
        speak: r.optional(3)?,
    })
}

fn cell_audio(value: &Value) -> Result<CellAudio, DecodeError> {
    let r = MapReader::new(value, &[1, 2])?;
    Ok(CellAudio {
        media: r.field(1)?,
        mode: r.field::<AudioMode>(2)?,
    })
}

fn cell_style(value: &Value) -> Result<CellStyle, DecodeError> {
    let r = MapReader::new_omittable(value, &[1, 2, 3])?;
    Ok(CellStyle {
        bg: r.optional::<Colour>(1)?,
        border: r.optional(2)?,
        text: r.optional(3)?,
    })
}

fn list_with<T>(
    value: &Value,
    f: impl Fn(&Value) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    match value {
        Value::Array(items) if items.is_empty() => Err(DecodeError::EmptyList),
        Value::Array(items) => items.iter().map(f).collect(),
        other => Err(type_error(other)),
    }
}

fn cell(value: &Value) -> Result<Cell, DecodeError> {
    let r = MapReader::new(value, &(1..=15).collect::<Vec<_>>())?;
    let rect: Option<Rect> = r.optional(1)?;
    let area: Option<Area> = r.optional(2)?;
    let state: CellState = r.field(3)?;
    let explore: bool = r.field(4)?;
    let label: LocalText = r.omittable(5)?;
    let speak: LocalText = r.omittable(6)?;
    let forms = optional_with(&r, 7, |v| {
        decode_pairs_with::<Lang, _>(v, |l| list_with(l, word_form))
    })?
    .unwrap_or_default();
    let pos: Option<String> = r.optional(8)?;
    let image: Option<ImageRef> = r.optional(9)?;
    let audio = optional_with(&r, 10, cell_audio)?;
    let actions = optional_with(&r, 11, |v| list_with(v, action))?.unwrap_or_default();
    let style = optional_with(&r, 12, cell_style)?;
    let scan_group: Option<Id> = r.optional(13)?;
    let origin: Option<Provenance> = r.optional(14)?;
    let obf: BTreeMap<String, String> = r.omittable(15)?;
    Ok(Cell {
        rect,
        area,
        state,
        content: CellContent {
            explore,
            label,
            speak,
            forms,
            pos,
            image,
            audio,
            actions,
            style,
            scan_group,
            origin,
            obf,
            note: None,
        },
        suggestion: None,
        trashed: false,
    })
}

fn scan_group(value: &Value) -> Result<ScanGroup, DecodeError> {
    let r = MapReader::new(value, &[1, 2])?;
    Ok(ScanGroup {
        name: r.field(1)?,
        order: r.field(2)?,
    })
}

fn page(value: &Value) -> Result<Page, DecodeError> {
    let r = MapReader::new(value, &(1..=12).collect::<Vec<_>>())?;
    let name: LocalText = r.omittable(1)?;
    let kind: PageKind = r.field(2)?;
    let grid = optional_with(&r, 3, size)?;
    let background: Option<ImageRef> = r.optional(4)?;
    let auto_return: PageAutoReturn = r.field(5)?;
    let colour_scheme = r.field_with(6, page_scheme)?;
    let zones = optional_with(&r, 7, |v| id_map_with(v, placement))?.unwrap_or_default();
    let cells = optional_with(&r, 8, |v| id_map_with(v, cell))?.unwrap_or_default();
    let scan_groups = optional_with(&r, 9, |v| id_map_with(v, scan_group))?.unwrap_or_default();
    let description: LocalText = r.omittable(10)?;
    let origin: Option<Provenance> = r.optional(11)?;
    let obf: BTreeMap<String, String> = r.omittable(12)?;
    Ok(Page {
        kind,
        grid,
        zones,
        cells,
        link: None,
        content: PageContent {
            name,
            background,
            auto_return,
            colour_scheme,
            scan_groups,
            description,
            origin,
            obf,
        },
        trashed: false,
    })
}

fn zone(value: &Value) -> Result<Zone, DecodeError> {
    let r = MapReader::new(value, &[1, 2, 3, 4, 5])?;
    let name: LocalText = r.omittable(1)?;
    let kind: ZoneKind = r.field(2)?;
    let size = r.field_with(3, size)?;
    let cells = optional_with(&r, 4, |v| id_map_with(v, cell))?.unwrap_or_default();
    let origin: Option<Provenance> = r.optional(5)?;
    Ok(Zone {
        kind,
        size,
        cells,
        content: ZoneContent { name, origin },
        trashed: false,
    })
}

fn custom_scheme(value: &Value) -> Result<CustomScheme, DecodeError> {
    let r = MapReader::new(value, &[1, 2])?;
    Ok(CustomScheme {
        name: r.omittable(1)?,
        colours: r.omittable::<BTreeMap<String, Colour>>(2)?,
    })
}

fn board(value: &Value) -> Result<Board, DecodeError> {
    let r = MapReader::new(value, &[1, 2, 3, 4, 5])?;
    Ok(Board {
        home_page: r.field(1)?,
        keyboard_page: r.optional(2)?,
        colour_scheme: r.field_with(3, scheme)?,
        auto_return: r.field::<AutoReturn>(4)?,
        page_order: Vec::new(),
        schemes: optional_with(&r, 5, |v| id_map_with(v, custom_scheme))?.unwrap_or_default(),
    })
}

impl Decode for VocabularyState {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let r = MapReader::new(value, &[1, 2, 3])?;
        let board = r.field_with(1, board)?;
        let pages = optional_with(&r, 2, |v| id_map_with(v, page))?.unwrap_or_default();
        let zones = optional_with(&r, 3, |v| id_map_with(v, zone))?.unwrap_or_default();
        Ok(Self {
            vocab: Vocabulary {
                board: Some(board),
                pages,
                zones,
                links: BTreeSet::new(),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{from_bytes, to_bytes};
    use crate::vocab::model::{Suggestion, SuggestionSource};

    fn id(n: u8) -> Id {
        Id([n; 16])
    }

    fn en() -> Lang {
        Lang::parse("en").unwrap()
    }

    fn cell_at(row: u32, col: u32, label: &str) -> Cell {
        Cell::new(
            Placement::Rect(Rect {
                row,
                col,
                rows: 1,
                cols: 1,
            }),
            CellState::Visible,
            CellContent {
                label: LocalText::new().with(en(), label),
                ..CellContent::default()
            },
        )
    }

    fn draft() -> Vocabulary {
        let mut home = Page::grid(GridSize { rows: 4, cols: 6 }, PageContent::default());
        home.cells.insert(id(10), cell_at(0, 0, "more"));
        let mut trashed = cell_at(0, 1, "gone");
        trashed.trashed = true;
        home.cells.insert(id(11), trashed);
        let mut unplaced = cell_at(0, 2, "waiting");
        unplaced.set_placement(Placement::Unplaced);
        home.cells.insert(id(12), unplaced);
        let mut suggested = cell_at(0, 3, "maybe");
        suggested.suggestion = Some(Suggestion {
            source: SuggestionSource::Ai,
            model: None,
            settled: false,
        });
        home.cells.insert(id(13), suggested);
        let mut hidden = cell_at(1, 0, "later");
        hidden.state = CellState::Hidden;
        hidden.content.note = Some("for swimming".into());
        hidden.content.forms.insert(en(), Vec::new());
        hidden.content.style = Some(CellStyle::default());
        home.cells.insert(id(14), hidden);
        let mut reserved = cell_at(1, 1, "");
        reserved.state = CellState::Reserved;
        home.cells.insert(id(15), reserved);
        home.link = Some(id(90));
        let mut old = Page::grid(GridSize { rows: 2, cols: 2 }, PageContent::default());
        old.trashed = true;
        Vocabulary {
            board: Some(Board {
                home_page: id(1),
                keyboard_page: None,
                colour_scheme: ColourScheme::Builtin(BuiltinScheme::Fitzgerald),
                auto_return: AutoReturn::Stay,
                page_order: vec![id(1), id(2)],
                schemes: BTreeMap::new(),
            }),
            pages: [(id(1), home), (id(2), old)].into(),
            zones: BTreeMap::new(),
            links: [id(90)].into(),
        }
    }

    #[test]
    fn projection_leaves_out_draft_only_parts() {
        let s = VocabularyState::from_draft(&draft()).unwrap();
        let v = s.vocabulary();
        assert!(v.links.is_empty());
        assert!(v.board.as_ref().unwrap().page_order.is_empty());
        assert_eq!(v.pages.keys().copied().collect::<Vec<_>>(), vec![id(1)]);
        let home = &v.pages[&id(1)];
        assert_eq!(home.link, None);
        assert_eq!(
            home.cells.keys().copied().collect::<Vec<_>>(),
            vec![id(10), id(14), id(15)]
        );
        let hidden = &home.cells[&id(14)];
        assert_eq!(hidden.content.note, None);
        assert!(hidden.content.forms.is_empty());
        assert_eq!(hidden.content.style, None);
        assert_eq!(s.established(), [id(10), id(14)].into());
        assert!(VocabularyState::from_draft(&Vocabulary::default()).is_none());
    }

    #[test]
    fn round_trip() {
        let mut v = draft();
        let home = v.pages.get_mut(&id(1)).unwrap();
        let c = home.cells.get_mut(&id(10)).unwrap();
        c.content.actions = vec![
            Action::Link {
                page: id(1),
                mode: LinkMode::Visit,
            },
            Action::Letters("ab".into()),
            Action::Clear,
        ];
        c.content.forms.insert(
            en(),
            vec![WordForm {
                tag: "plural".into(),
                label: "mores".into(),
                speak: None,
            }],
        );
        c.content.style = Some(CellStyle {
            bg: Some(Colour(0xffcc00ff)),
            border: None,
            text: None,
        });
        c.content.audio = Some(CellAudio {
            media: id(40),
            mode: AudioMode::After,
        });
        home.content.colour_scheme = PageColourScheme::Inherit;
        home.zones.insert(id(30), ZonePlacement { row: 3, col: 5 });
        v.zones.insert(
            id(30),
            Zone {
                kind: ZoneKind::Shared,
                size: GridSize { rows: 1, cols: 1 },
                cells: [(id(31), cell_at(0, 0, "yes"))].into(),
                content: ZoneContent::default(),
                trashed: false,
            },
        );
        v.board.as_mut().unwrap().schemes.insert(
            id(50),
            CustomScheme {
                name: LocalText::new(),
                colours: [("noun".to_string(), Colour(7))].into(),
            },
        );
        v.board.as_mut().unwrap().colour_scheme = ColourScheme::Custom(id(50));
        let s = VocabularyState::from_draft(&v).unwrap();
        let bytes = to_bytes(&s).unwrap();
        let back: VocabularyState = from_bytes(&bytes).unwrap();
        assert_eq!(back, s);
        assert_eq!(to_bytes(&back).unwrap(), bytes);
    }

    #[test]
    fn strict_actions() {
        let arr = |items: Vec<Value>| Value::Array(items);
        let u = Value::Uint;
        assert_eq!(action(&arr(vec![])), Err(DecodeError::WrongLength));
        assert_eq!(action(&arr(vec![u(14)])), Err(DecodeError::BadEnum));
        assert_eq!(action(&arr(vec![u(0)])), Err(DecodeError::BadEnum));
        assert_eq!(
            action(&arr(vec![u(1), u(1)])),
            Err(DecodeError::WrongLength)
        );
        assert_eq!(action(&arr(vec![u(11)])), Err(DecodeError::WrongLength));
        assert_eq!(
            action(&arr(vec![Value::Text("x".into())])),
            Err(DecodeError::WrongType)
        );
        assert_eq!(
            action(&arr(vec![u(3), id(1).to_value(), u(3)])),
            Err(DecodeError::BadEnum)
        );
        assert_eq!(action(&arr(vec![u(8)])), Ok(Action::SpeakMessage));
    }
}
