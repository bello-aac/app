// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Property tests over random action sequences: the invariants always hold,
//! refused actions change nothing, the model always matches the document,
//! established cells move only by confirmed layout actions, and two peers
//! always converge.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use bello_model::Id;
use bello_model::peer::PeerId;
use bello_model::vocab::layout::on_screen_positions;
use bello_model::vocab::{
    Action, ActionError, CellHome, CellRef, CellState, GridSize, Item, LayoutImpact, LinkMode,
    VocabularyDraft, Zone, ZoneContent, ZoneKind, ZonePlacement,
};
use common::*;
use loro::VersionVector;
use proptest::prelude::*;

#[derive(Clone, Debug)]
enum Op {
    AddCell {
        zone: bool,
        row: u32,
        col: u32,
        rows: u32,
        cols: u32,
    },
    Reserve {
        row: u32,
        col: u32,
    },
    Relabel {
        cell: usize,
        n: u8,
    },
    Link {
        cell: usize,
        page: usize,
    },
    Hide {
        cell: usize,
    },
    Show {
        cell: usize,
    },
    Trash {
        cell: usize,
    },
    Restore {
        cell: usize,
    },
    Move {
        cell: usize,
        row: u32,
        col: u32,
        rows: u32,
        cols: u32,
        confirm: bool,
    },
    ResizeGrid {
        page: usize,
        rows: u32,
        cols: u32,
        confirm: bool,
    },
    AddPage {
        rows: u32,
        cols: u32,
    },
    TrashPage {
        page: usize,
    },
    RestorePage {
        page: usize,
    },
    SetHome {
        page: usize,
    },
    PlaceZone {
        page: usize,
        row: u32,
        col: u32,
        confirm: bool,
    },
    RemoveZone {
        page: usize,
        confirm: bool,
    },
    Publish,
}

fn op() -> impl Strategy<Value = Op> {
    let small = 0u32..5;
    let span = 1u32..3;
    let pick = 0usize..16;
    prop_oneof![
        4 => (any::<bool>(), small.clone(), small.clone(), span.clone(), span.clone())
            .prop_map(|(zone, row, col, rows, cols)| Op::AddCell { zone, row, col, rows, cols }),
        1 => (small.clone(), small.clone()).prop_map(|(row, col)| Op::Reserve { row, col }),
        2 => (pick.clone(), any::<u8>()).prop_map(|(cell, n)| Op::Relabel { cell, n }),
        1 => (pick.clone(), pick.clone()).prop_map(|(cell, page)| Op::Link { cell, page }),
        1 => pick.clone().prop_map(|cell| Op::Hide { cell }),
        1 => pick.clone().prop_map(|cell| Op::Show { cell }),
        1 => pick.clone().prop_map(|cell| Op::Trash { cell }),
        1 => pick.clone().prop_map(|cell| Op::Restore { cell }),
        3 => (pick.clone(), small.clone(), small.clone(), span.clone(), span.clone(), any::<bool>())
            .prop_map(|(cell, row, col, rows, cols, confirm)| Op::Move { cell, row, col, rows, cols, confirm }),
        2 => (pick.clone(), 1u32..8, 1u32..8, any::<bool>())
            .prop_map(|(page, rows, cols, confirm)| Op::ResizeGrid { page, rows, cols, confirm }),
        1 => (1u32..6, 1u32..6).prop_map(|(rows, cols)| Op::AddPage { rows, cols }),
        1 => pick.clone().prop_map(|page| Op::TrashPage { page }),
        1 => pick.clone().prop_map(|page| Op::RestorePage { page }),
        1 => pick.clone().prop_map(|page| Op::SetHome { page }),
        2 => (pick.clone(), small.clone(), small.clone(), any::<bool>())
            .prop_map(|(page, row, col, confirm)| Op::PlaceZone { page, row, col, confirm }),
        1 => (pick.clone(), any::<bool>()).prop_map(|(page, confirm)| Op::RemoveZone { page, confirm }),
        1 => Just(Op::Publish),
    ]
}

/// A draft with a home page and one small shared zone.
fn setup(peer: u64) -> (Setup, Id) {
    let mut s = Setup::new(peer);
    let z = s.id();
    s.draft
        .add_zone(
            z,
            Zone {
                kind: ZoneKind::Shared,
                size: GridSize { rows: 2, cols: 1 },
                cells: BTreeMap::new(),
                content: ZoneContent::default(),
                trashed: false,
            },
        )
        .unwrap();
    (s, z)
}

fn all_cells(d: &VocabularyDraft) -> Vec<CellRef> {
    let m = d.model();
    let mut out = Vec::new();
    for (pid, p) in &m.pages {
        out.extend(p.cells.keys().map(|c| CellRef {
            home: CellHome::Page(*pid),
            cell: *c,
        }));
    }
    for (zid, z) in &m.zones {
        out.extend(z.cells.keys().map(|c| CellRef {
            home: CellHome::Zone(*zid),
            cell: *c,
        }));
    }
    out
}

fn pages(d: &VocabularyDraft) -> Vec<Id> {
    d.model().pages.keys().copied().collect()
}

/// Whether the op was a layout action that passed a confirmation.
fn apply(s: &mut Setup, zone: Id, op: &Op) -> (Result<(), ActionError>, bool) {
    let cells = all_cells(&s.draft);
    let pages = pages(&s.draft);
    let cell = |i: usize| cells.get(i % cells.len().max(1)).copied();
    let page = |i: usize| pages[i % pages.len()];
    // Layout actions confirm by echoing the impact the first call reports.
    macro_rules! layout {
        ($confirm:expr, |$c:ident| $call:expr) => {{
            let $c: Option<&LayoutImpact> = None;
            match $call {
                Err(ActionError::NeedsConfirmation(i)) if $confirm => {
                    let $c = Some(&i);
                    ($call, true)
                }
                other => (other, false),
            }
        }};
    }
    match op.clone() {
        Op::AddCell {
            zone: in_zone,
            row,
            col,
            rows,
            cols,
        } => {
            let home = if in_zone {
                CellHome::Zone(zone)
            } else {
                CellHome::Page(s.home)
            };
            let at = CellRef { home, cell: s.id() };
            (
                s.draft.add_cell(at, word("w", span(row, col, rows, cols))),
                false,
            )
        }
        Op::Reserve { row, col } => {
            let at = CellRef {
                home: CellHome::Page(s.home),
                cell: s.id(),
            };
            (s.draft.reserve(at, rect(row, col)), false)
        }
        Op::Relabel { cell: i, n } => match cell(i) {
            Some(c) => match s.draft.model().cell(c) {
                Some(x) => {
                    let mut content = x.content.clone();
                    content.label = text(&format!("word {n}"));
                    (s.draft.edit_cell(c, content), false)
                }
                None => (Ok(()), false),
            },
            None => (Ok(()), false),
        },
        Op::Link { cell: i, page: p } => {
            match cell(i).and_then(|c| s.draft.model().cell(c).map(|x| (c, x.content.clone()))) {
                Some((c, mut content)) => {
                    content.actions = vec![Action::Link {
                        page: page(p),
                        mode: LinkMode::Go,
                    }];
                    (s.draft.edit_cell(c, content), false)
                }
                None => (Ok(()), false),
            }
        }
        Op::Hide { cell: i } => (cell(i).map_or(Ok(()), |c| s.draft.hide(&[c])), false),
        Op::Show { cell: i } => (cell(i).map_or(Ok(()), |c| s.draft.show(&[c])), false),
        Op::Trash { cell: i } => (
            cell(i).map_or(Ok(()), |c| s.draft.trash(&[Item::Cell(c)])),
            false,
        ),
        Op::Restore { cell: i } => (
            cell(i).map_or(Ok(()), |c| s.draft.restore(&[Item::Cell(c)])),
            false,
        ),
        Op::Move {
            cell: i,
            row,
            col,
            rows,
            cols,
            confirm,
        } => match cell(i) {
            Some(c) => layout!(confirm, |conf| s.draft.move_cell(
                c,
                span(row, col, rows, cols),
                conf
            )),
            None => (Ok(()), false),
        },
        Op::ResizeGrid {
            page: p,
            rows,
            cols,
            confirm,
        } => {
            layout!(confirm, |conf| s.draft.resize_grid(
                page(p),
                GridSize { rows, cols },
                conf
            ))
        }
        Op::AddPage { rows, cols } => {
            let id = s.id();
            (s.draft.add_page(id, grid_page("P", rows, cols)), false)
        }
        Op::TrashPage { page: p } => (s.draft.trash(&[Item::Page(page(p))]), false),
        Op::RestorePage { page: p } => (s.draft.restore(&[Item::Page(page(p))]), false),
        Op::SetHome { page: p } => (s.draft.set_home_page(page(p)), false),
        Op::PlaceZone {
            page: p,
            row,
            col,
            confirm,
        } => {
            layout!(confirm, |conf| s.draft.place_zone(
                page(p),
                zone,
                ZonePlacement { row, col },
                conf
            ))
        }
        Op::RemoveZone { page: p, confirm } => {
            layout!(confirm, |conf| s.draft.remove_zone(page(p), zone, conf))
        }
        Op::Publish => {
            // Stand in for a publish: every live, placed cell becomes
            // established.
            let established = all_cells(&s.draft)
                .into_iter()
                .filter(|c| {
                    s.draft
                        .model()
                        .cell(*c)
                        .is_some_and(|x| !x.trashed && x.state != CellState::Reserved)
                })
                .map(|c| c.cell)
                .collect();
            s.draft.set_established(established);
            (Ok(()), false)
        }
    }
}

/// Independent check of the stable core: every established position that
/// existed before still exists unchanged, unless its cell, zone or page was
/// trashed.
fn positions_kept(
    before: &bello_model::vocab::Vocabulary,
    after: &bello_model::vocab::Vocabulary,
    est: &BTreeSet<Id>,
) -> bool {
    let old = on_screen_positions(before, est);
    let new = on_screen_positions(after, est);
    old.iter()
        .all(|((cell, page), at)| match new.get(&(*cell, *page)) {
            Some(now) => now == at,
            None => {
                let page_trashed = after.pages.get(page).is_none_or(|p| p.trashed);
                let cell_trashed = after
                    .pages
                    .get(page)
                    .and_then(|p| p.cells.get(cell))
                    .map(|c| c.trashed)
                    .or_else(|| {
                        after
                            .zones
                            .values()
                            .find_map(|z| z.cells.get(cell).map(|c| c.trashed || z.trashed))
                    })
                    .unwrap_or(true);
                page_trashed || cell_trashed
            }
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    #[test]
    fn random_actions_keep_every_invariant(ops in prop::collection::vec(op(), 1..60)) {
        let (mut s, zone) = setup(80);
        for op in &ops {
            let before = s.draft.model().clone();
            let hash = s.draft.state_hash().unwrap();
            let (result, confirmed) = apply(&mut s, zone, op);
            if result.is_err() {
                prop_assert_eq!(s.draft.model(), &before);
                prop_assert_eq!(s.draft.state_hash().unwrap(), hash);
            }
            // A single device never breaks a write-time invariant.
            prop_assert!(s.draft.current_violations().is_empty(), "{:?}", s.draft.current_violations());
            prop_assert!(s.draft.validate(bello_model::Phase::Write, None).is_empty());
            let reread = bello_model::vocab::read::read(s.draft.doc()).unwrap();
            prop_assert_eq!(&reread, s.draft.model());
            if !confirmed {
                prop_assert!(positions_kept(&before, s.draft.model(), s.draft.established()), "{:?}", op);
            }
        }
    }

    #[test]
    fn two_peers_converge(
        shared in prop::collection::vec(op(), 0..10),
        mine in prop::collection::vec(op(), 0..15),
        theirs in prop::collection::vec(op(), 0..15),
    ) {
        let (mut a, zone) = setup(81);
        for op in &shared {
            let _ = apply(&mut a, zone, op);
        }
        let mut b = Setup {
            draft: VocabularyDraft::new(PeerId::new(82).unwrap()),
            ids: std::cell::RefCell::new(bello_model::vocab::fixture::IdSource::new(82)),
            home: a.home,
        };
        b.draft.import(&a.draft.export_updates(&VersionVector::new())).unwrap();
        b.draft.set_established(a.draft.established().clone());
        let established = a.draft.established().clone();
        let base = a.draft.model().clone();
        for op in &mine {
            if !matches!(op, Op::Move { confirm: true, .. } | Op::ResizeGrid { confirm: true, .. } | Op::PlaceZone { confirm: true, .. } | Op::RemoveZone { confirm: true, .. } | Op::Publish) {
                let _ = apply(&mut a, zone, op);
            }
        }
        for op in &theirs {
            if !matches!(op, Op::Move { confirm: true, .. } | Op::ResizeGrid { confirm: true, .. } | Op::PlaceZone { confirm: true, .. } | Op::RemoveZone { confirm: true, .. } | Op::Publish) {
                let _ = apply(&mut b, zone, op);
            }
        }
        let from_a = a.draft.export_updates(&b.draft.version());
        let from_b = b.draft.export_updates(&a.draft.version());
        a.draft.import(&from_b).unwrap();
        b.draft.import(&from_a).unwrap();
        prop_assert_eq!(a.draft.model(), b.draft.model());
        prop_assert_eq!(a.draft.state_hash().unwrap(), b.draft.state_hash().unwrap());
        // Without confirmations on either side, the merge moved no
        // established cell.
        prop_assert!(positions_kept(&base, a.draft.model(), &established));
    }
}
