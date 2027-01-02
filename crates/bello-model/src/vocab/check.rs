// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The vocabulary's invariants: rules 2 to 10 of the data model's
//! "Validation rules and invariants".
//!
//! [`VocabularyCheck`] runs every invariant that applies in the checker's
//! phase over a whole [`Vocabulary`]. Trashed pages, zones and cells are not
//! live: they are skipped, except as the target of a reference, which must
//! not be trashed. Rules 6 ([`GRID_NO_SHRINK`]) and 7
//! ([`ESTABLISHED_POSITIONS`]) compare two states, so the action layer checks
//! them itself and reports them through these invariants.
//!
//! Media references (page backgrounds, cell images and recordings) are
//! checked against the media library's [`MediaCatalog`] under
//! [`MEDIA_REFERENCES`]: each must name a live original of the right kind.
//! Without a catalog they are skipped while editing and fail at publish.
//! Not checked here: WordRefs (chunk D8), library link contents (chunk
//! D11) and the publisher's position confirmations (chunk D5).

use crate::ids::Id;
use crate::invariants::{Checker, Invariant, Phase, Segment, Validate};
use crate::media::check::MEDIA_REFERENCES;
use crate::media::{MediaCatalog, MediaKind};
use crate::values::{Lang, Rect};

use super::MAX_GRID;
use super::model::{
    Action, Cell, CellState, ColourScheme, GridSize, Page, PageColourScheme, PageKind, Vocabulary,
    Zone,
};

use Phase::{Merge as M, Publish as P, Receive as R, Write as W};

/// Rule 2: references resolve to items that exist and aren't trashed.
pub static REFERENCES_RESOLVE: Invariant = Invariant {
    id: "references-resolve",
    rule: Some(2),
    summary: "every reference (home and keyboard page, link target, zone placement, scan group, colour scheme, library link) resolves to a non-trashed item",
    phases: &[W, M, P, R],
};

/// Rule 3: grid and scene pages are well formed; sizes are 1 to 24.
pub static GRID_SIZE: Invariant = Invariant {
    id: "grid-size",
    rule: Some(3),
    summary: "grid pages have a grid and scene pages a background and no grid; grid and zone sizes are 1 to 24 each way",
    phases: &[W, P, R],
};

/// Rule 4: placed cells and zones lie inside their page or zone.
pub static CELL_INSIDE: Invariant = Invariant {
    id: "cell-inside",
    rule: Some(4),
    summary: "a placed cell lies inside its page grid or zone, with a rectangle on grid pages and zones and an area on scene pages; a placed zone lies inside a grid page",
    phases: &[W, M, P, R],
};

/// Rule 5: no overlaps.
pub static NO_OVERLAP: Invariant = Invariant {
    id: "no-overlap",
    rule: Some(5),
    summary: "no two placed, live cells overlap, and no cell or zone overlaps a zone placed on its page",
    phases: &[W, M, P, R],
};

/// Rule 6: a grid or zone can't shrink to exclude a placed cell.
pub static GRID_NO_SHRINK: Invariant = Invariant {
    id: "grid-no-shrink",
    rule: Some(6),
    summary: "a page grid or zone can't shrink to exclude a placed cell or zone",
    phases: &[W, M],
};

/// Rule 7: established cells move only by confirmed layout actions.
pub static ESTABLISHED_POSITIONS: Invariant = Invariant {
    id: "established-positions",
    rule: Some(7),
    summary: "only an explicit, confirmed layout action changes an established cell's on-screen positions",
    phases: &[W, P],
};

/// Rule 8, at the write: suggestions go only into empty positions.
pub static SUGGESTION_EMPTY_POSITION: Invariant = Invariant {
    id: "suggestion-empty-position",
    rule: Some(8),
    summary: "an unsettled suggestion occupies only a position no other live cell occupies",
    phases: &[W],
};

/// Rule 8, at publish: suggestions are settled.
pub static SUGGESTION_SETTLED: Invariant = Invariant {
    id: "suggestion-settled",
    rule: Some(8),
    summary: "a published cell carries no unsettled suggestion",
    phases: &[P],
};

/// Rule 9: link targets and the home page exist.
pub static LINK_TARGETS: Invariant = Invariant {
    id: "link-targets",
    rule: Some(9),
    summary: "a link action names a page in the same vocabulary, and board.home_page exists",
    phases: &[W, M, P],
};

/// Rule 10: every cell can be seen or is reserved.
pub static CELL_LABELLED: Invariant = Invariant {
    id: "cell-labelled",
    rule: Some(10),
    summary: "every cell has a label in the primary language, or an image, or is reserved",
    phases: &[P],
};

/// The vocabulary with what its checks need from other documents.
#[derive(Clone, Copy, Debug)]
pub struct VocabularyCheck<'a> {
    /// The draft.
    pub vocab: &'a Vocabulary,
    /// The communicator's primary language, from the settings document.
    /// Rule 10 is checked only when it is known.
    pub primary: Option<&'a Lang>,
    /// The media library's items. Media references are checked only when
    /// it is known.
    pub media: Option<&'a MediaCatalog>,
}

fn in_size(size: GridSize) -> bool {
    (1..=MAX_GRID).contains(&size.rows) && (1..=MAX_GRID).contains(&size.cols)
}

/// True if `r` lies within a grid of `size`.
pub(crate) fn rect_inside(r: &Rect, size: GridSize) -> bool {
    r.row.checked_add(r.rows).is_some_and(|b| b <= size.rows)
        && r.col.checked_add(r.cols).is_some_and(|e| e <= size.cols)
}

fn unsettled(c: &Cell) -> bool {
    c.suggestion.as_ref().is_some_and(|s| !s.settled)
}

impl Validate for VocabularyCheck<'_> {
    fn validate(&self, c: &mut Checker) {
        let v = self.vocab;
        if let Some(board) = &v.board {
            c.within("board", |c| {
                c.within("home_page", |c| match v.pages.get(&board.home_page) {
                    None => c.report(&LINK_TARGETS),
                    Some(p) if p.trashed => c.report(&REFERENCES_RESOLVE),
                    Some(_) => {}
                });
                if let Some(k) = &board.keyboard_page {
                    c.within("keyboard_page", |c| {
                        c.check(&REFERENCES_RESOLVE, || live_page(v, k));
                    });
                }
                c.within("colour_scheme", |c| {
                    check_scheme(c, v, board.colour_scheme);
                });
            });
        }
        c.within("zones", |c| {
            for (id, z) in v.zones.iter().filter(|(_, z)| !z.trashed) {
                c.within(Segment::Key(id.to_base32()), |c| self.zone(c, z));
            }
        });
        c.within("pages", |c| {
            for (id, p) in v.pages.iter().filter(|(_, p)| !p.trashed) {
                c.within(Segment::Key(id.to_base32()), |c| self.page(c, p));
            }
        });
    }
}

fn live_page(v: &Vocabulary, id: &Id) -> bool {
    v.pages.get(id).is_some_and(|p| !p.trashed)
}

fn check_scheme(c: &mut Checker, v: &Vocabulary, scheme: ColourScheme) {
    if let ColourScheme::Custom(id) = scheme {
        c.check(&REFERENCES_RESOLVE, || {
            v.board
                .as_ref()
                .is_some_and(|b| b.schemes.contains_key(&id))
        });
    }
}

/// Something occupying grid positions, for the overlap check: a zone
/// placement (no cell) or a cell.
#[derive(Clone, Copy)]
struct Occupant<'a> {
    id: Id,
    cell: Option<&'a Cell>,
}

impl Occupant<'_> {
    fn unsettled(&self) -> bool {
        self.cell.is_some_and(unsettled)
    }
}

/// Reports an overlap between the value at the current path and each of
/// `others`, one violation per pair, at the current path followed by the
/// other occupant's Id. A new overlapping pair is therefore always a new
/// violation, even when the same item already overlapped something else.
fn report_overlaps<'a>(
    c: &mut Checker,
    who: Occupant<'a>,
    others: impl IntoIterator<Item = Occupant<'a>>,
) {
    for other in others {
        c.within(Segment::Key(other.id.to_base32()), |c| {
            c.report(&NO_OVERLAP);
            if who.unsettled() || other.unsettled() {
                c.report(&SUGGESTION_EMPTY_POSITION);
            }
        });
    }
}

impl VocabularyCheck<'_> {
    /// A media reference resolves in the catalog. Without a catalog it isn't
    /// checked while editing, but a publish can't be checked without one, so
    /// it fails.
    fn media_ref(&self, c: &mut Checker, id: &Id, kind: MediaKind) {
        match self.media {
            Some(m) => c.check(&MEDIA_REFERENCES, || m.resolves(id, kind)),
            None if c.phase() == Phase::Publish => c.report(&MEDIA_REFERENCES),
            None => {}
        }
    }

    fn zone(&self, c: &mut Checker, z: &Zone) {
        c.within("size", |c| c.check(&GRID_SIZE, || in_size(z.size)));
        c.within("cells", |c| {
            let mut grid = Occupancy::new(z.size);
            for (id, cell) in z.cells.iter().filter(|(_, x)| !x.trashed) {
                c.within(Segment::Key(id.to_base32()), |c| {
                    self.cell(c, cell, None);
                    if cell.area.is_some() {
                        c.within("area", |c| c.report(&CELL_INSIDE));
                    }
                    if let Some(r) = &cell.rect {
                        c.within("rect", |c| {
                            c.check(&CELL_INSIDE, || rect_inside(r, z.size));
                            grid.place(
                                c,
                                r,
                                Occupant {
                                    id: *id,
                                    cell: Some(cell),
                                },
                            );
                        });
                    }
                });
            }
        });
    }

    fn page(&self, c: &mut Checker, p: &Page) {
        let v = self.vocab;
        match p.kind {
            PageKind::Grid => {
                c.within("grid", |c| {
                    c.check(&GRID_SIZE, || p.grid.is_some_and(in_size));
                });
            }
            PageKind::Scene => {
                c.within("grid", |c| c.check(&GRID_SIZE, || p.grid.is_none()));
                c.within("background", |c| {
                    c.check(&GRID_SIZE, || p.content.background.is_some());
                });
            }
        }
        c.nested("background", &p.content.background);
        if let Some(bg) = &p.content.background {
            c.within("background", |c| {
                self.media_ref(c, &bg.media, MediaKind::Image)
            });
        }
        c.within("colour_scheme", |c| {
            if let PageColourScheme::Scheme(s) = p.content.colour_scheme {
                check_scheme(c, v, s);
            }
        });
        if let Some(link) = &p.link {
            c.within("link", |c| {
                c.check(&REFERENCES_RESOLVE, || v.links.contains(link));
            });
        }
        // Overlap: placed zones first, in Id order, then cells.
        let size = p.grid.unwrap_or(GridSize { rows: 0, cols: 0 });
        let mut grid = Occupancy::new(size);
        c.within("zones", |c| {
            for (zid, at) in &p.zones {
                c.within(Segment::Key(zid.to_base32()), |c| {
                    let zone = v.zones.get(zid).filter(|z| !z.trashed);
                    c.check(&REFERENCES_RESOLVE, || zone.is_some());
                    let Some(zone) = zone else { return };
                    let r = Rect {
                        row: at.row,
                        col: at.col,
                        rows: zone.size.rows,
                        cols: zone.size.cols,
                    };
                    c.check(&CELL_INSIDE, || {
                        p.kind == PageKind::Grid && rect_inside(&r, size)
                    });
                    grid.place(
                        c,
                        &r,
                        Occupant {
                            id: *zid,
                            cell: None,
                        },
                    );
                });
            }
        });
        let mut areas: Vec<(&crate::values::Area, Occupant<'_>)> = Vec::new();
        c.within("cells", |c| {
            for (id, cell) in p.cells.iter().filter(|(_, x)| !x.trashed) {
                c.within(Segment::Key(id.to_base32()), |c| {
                    self.cell(c, cell, Some(p));
                    match p.kind {
                        PageKind::Grid => {
                            if cell.area.is_some() {
                                c.within("area", |c| c.report(&CELL_INSIDE));
                            }
                            if let Some(r) = &cell.rect {
                                c.within("rect", |c| {
                                    c.check(&CELL_INSIDE, || rect_inside(r, size));
                                    grid.place(
                                        c,
                                        r,
                                        Occupant {
                                            id: *id,
                                            cell: Some(cell),
                                        },
                                    );
                                });
                            }
                        }
                        PageKind::Scene => {
                            if cell.rect.is_some() {
                                c.within("rect", |c| c.report(&CELL_INSIDE));
                            }
                            if let Some(a) = &cell.area {
                                let me = Occupant {
                                    id: *id,
                                    cell: Some(cell),
                                };
                                c.within("area", |c| {
                                    let others = areas
                                        .iter()
                                        .filter(|(other, _)| areas_overlap(a, other))
                                        .map(|(_, o)| *o);
                                    report_overlaps(c, me, others);
                                });
                                areas.push((a, me));
                            }
                        }
                    }
                });
            }
        });
    }

    fn cell(&self, c: &mut Checker, cell: &Cell, page: Option<&Page>) {
        let v = self.vocab;
        c.nested("rect", &cell.rect);
        c.nested("area", &cell.area);
        c.nested("image", &cell.content.image);
        if let Some(image) = &cell.content.image {
            c.within("image", |c| {
                self.media_ref(c, &image.media, MediaKind::Image)
            });
        }
        if let Some(audio) = &cell.content.audio {
            c.within("audio", |c| {
                self.media_ref(c, &audio.media, MediaKind::Audio)
            });
        }
        c.nested("origin", &cell.content.origin);
        if let (Some(page), Some(g)) = (page, &cell.content.scan_group) {
            c.within("scan_group", |c| {
                c.check(&REFERENCES_RESOLVE, || {
                    page.content.scan_groups.contains_key(g)
                });
            });
        }
        c.within("actions", |c| {
            for (i, a) in cell.content.actions.iter().enumerate() {
                if let Action::Link { page, .. } = a {
                    c.within(i, |c| match v.pages.get(page) {
                        None => c.report(&LINK_TARGETS),
                        Some(p) if p.trashed => c.report(&REFERENCES_RESOLVE),
                        Some(_) => {}
                    });
                }
            }
        });
        c.within("suggestion", |c| {
            c.check(&SUGGESTION_SETTLED, || !unsettled(cell))
        });
        if c.applies(&CELL_LABELLED)
            && let Some(lang) = self.primary
        {
            let ok = cell.state == CellState::Reserved
                || cell.content.image.is_some()
                || cell.content.label.get(lang).is_some_and(|s| !s.is_empty());
            c.within("label", |c| c.check(&CELL_LABELLED, || ok));
        }
    }
}

fn areas_overlap(a: &crate::values::Area, b: &crate::values::Area) -> bool {
    let (ax2, ay2) = (
        u64::from(a.x) + u64::from(a.w),
        u64::from(a.y) + u64::from(a.h),
    );
    let (bx2, by2) = (
        u64::from(b.x) + u64::from(b.w),
        u64::from(b.y) + u64::from(b.h),
    );
    u64::from(a.x) < bx2 && u64::from(b.x) < ax2 && u64::from(a.y) < by2 && u64::from(b.y) < ay2
}

/// Which positions of a grid are taken, and by what. Positions outside the
/// grid are ignored here (rule 4 reports them).
struct Occupancy<'a> {
    cols: usize,
    slots: Vec<Vec<Occupant<'a>>>,
}

impl<'a> Occupancy<'a> {
    fn new(size: GridSize) -> Self {
        let rows = size.rows.min(MAX_GRID) as usize;
        let cols = size.cols.min(MAX_GRID) as usize;
        Self {
            cols,
            slots: vec![Vec::new(); rows * cols],
        }
    }

    /// Marks `r`, reporting an overlap with every earlier occupant of any
    /// of its positions.
    fn place(&mut self, c: &mut Checker, r: &Rect, who: Occupant<'a>) {
        let rows = self.slots.len() / self.cols.max(1);
        let mut clash: Vec<Occupant<'a>> = Vec::new();
        let row_end = (r.row as usize).saturating_add(r.rows as usize).min(rows);
        let col_end = (r.col as usize)
            .saturating_add(r.cols as usize)
            .min(self.cols);
        for row in (r.row as usize)..row_end {
            for col in (r.col as usize)..col_end {
                let slot = &mut self.slots[row * self.cols + col];
                for other in slot.iter() {
                    if !clash.iter().any(|o| o.id == other.id) {
                        clash.push(*other);
                    }
                }
                slot.push(who);
            }
        }
        clash.sort_by_key(|o| o.id);
        report_overlaps(c, who, clash);
    }
}

/// Every violation of the vocabulary invariants in `phase`, with
/// `primary` as the primary language for rule 10 and `media` as the media
/// library for media references.
pub fn violations(
    vocab: &Vocabulary,
    primary: Option<&Lang>,
    media: Option<&MediaCatalog>,
    phase: Phase,
) -> Vec<crate::invariants::Violation> {
    let mut c = Checker::new(phase);
    VocabularyCheck {
        vocab,
        primary,
        media,
    }
    .validate(&mut c);
    c.finish().err().unwrap_or_default()
}

/// Rule 6 for a page: true if `size` would exclude a placed cell or zone.
pub(crate) fn excluded_by_grid(v: &Vocabulary, p: &Page, size: GridSize) -> bool {
    let cells = p
        .cells
        .values()
        .filter(|c| !c.trashed)
        .filter_map(|c| c.rect)
        .any(|r| !rect_inside(&r, size));
    let zones = p.zones.iter().any(|(zid, at)| {
        v.zones.get(zid).is_some_and(|z| {
            !z.trashed
                && !rect_inside(
                    &Rect {
                        row: at.row,
                        col: at.col,
                        rows: z.size.rows,
                        cols: z.size.cols,
                    },
                    size,
                )
        })
    });
    cells || zones
}

/// Rule 6 for a zone: true if `size` would exclude a placed cell.
pub(crate) fn excluded_by_zone(z: &Zone, size: GridSize) -> bool {
    z.cells
        .values()
        .filter(|c| !c.trashed)
        .filter_map(|c| c.rect)
        .any(|r| !rect_inside(&r, size))
}
