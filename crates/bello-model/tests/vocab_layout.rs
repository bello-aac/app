// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Layout actions and the stable core: established cells move only by an
//! explicit layout action with the UI's confirmation.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use bello_model::vocab::layout::on_screen_positions;
use bello_model::vocab::{
    ActionError, CellHome, CellRef, GridSize, Item, LayoutImpact, Zone, ZoneContent, ZoneKind,
    ZonePlacement,
};
use common::*;

fn keys(i: &LayoutImpact) -> BTreeSet<(bello_model::Id, bello_model::Id)> {
    i.moved.keys().copied().collect()
}

fn needs(e: ActionError) -> LayoutImpact {
    match e {
        ActionError::NeedsConfirmation(i) => i,
        other => panic!("expected a confirmation request, got {other:?}"),
    }
}

#[test]
fn moving_an_established_cell_needs_confirmation() {
    let mut s = Setup::new(21);
    let more = s.add_word("more", rect(0, 0));
    s.draft.set_established(BTreeSet::from([more.cell]));
    let impact = needs(s.draft.move_cell(more, rect(2, 2), None).unwrap_err());
    assert_eq!(
        impact.moved,
        BTreeMap::from([((more.cell, s.home), (rect(0, 0), Some(rect(2, 2))))])
    );
    assert!(impact.rescaled.is_empty());
    // A confirmation for some other change doesn't count.
    let wrong = LayoutImpact {
        moved: BTreeMap::from([((s.id(), s.home), (rect(0, 0), Some(rect(2, 2))))]),
        ..LayoutImpact::default()
    };
    assert!(matches!(
        s.draft.move_cell(more, rect(2, 2), Some(&wrong)),
        Err(ActionError::NeedsConfirmation(_))
    ));
    // Nor does one for the same cell going somewhere else.
    let elsewhere = needs(
        s.draft
            .move_cell(more, rect(3, 5), Some(&impact))
            .unwrap_err(),
    );
    assert_eq!(
        elsewhere.moved[&(more.cell, s.home)],
        (rect(0, 0), Some(rect(3, 5)))
    );
    assert_eq!(s.draft.model().cell(more).unwrap().placement(), rect(0, 0));
    s.draft.move_cell(more, rect(2, 2), Some(&impact)).unwrap();
    assert_eq!(s.draft.model().cell(more).unwrap().placement(), rect(2, 2));
    s.assert_consistent();
}

#[test]
fn content_actions_never_need_confirmation_and_never_move() {
    let mut s = Setup::new(22);
    let more = s.add_word("more", rect(0, 0));
    let stop = s.add_word("stop", rect(0, 1));
    s.draft
        .set_established(BTreeSet::from([more.cell, stop.cell]));
    let before = on_screen_positions(s.draft.model(), s.draft.established());
    let mut c = s.draft.model().cell(more).unwrap().content.clone();
    c.label = text("more please");
    s.draft.edit_cell(more, c).unwrap();
    s.draft.hide(&[more]).unwrap();
    s.draft.show(&[more]).unwrap();
    s.add_word("new", rect(3, 3));
    let p = s.id();
    s.draft.add_page(p, grid_page("Food", 2, 2)).unwrap();
    assert_eq!(
        on_screen_positions(s.draft.model(), s.draft.established()),
        before
    );
    // Trashing an established cell is not a layout change at the write; the
    // publisher confirms it (chunk D5).
    s.draft.trash(&[Item::Cell(stop)]).unwrap();
}

#[test]
fn grid_resize_confirms_pages_showing_established_cells() {
    let mut s = Setup::new(23);
    let more = s.add_word("more", rect(0, 0));
    let bigger = GridSize { rows: 5, cols: 7 };
    // No established cells: no confirmation.
    s.draft.resize_grid(s.home, bigger, None).unwrap();
    s.draft.set_established(BTreeSet::from([more.cell]));
    let back = GridSize { rows: 4, cols: 6 };
    let impact = needs(s.draft.resize_grid(s.home, back, None).unwrap_err());
    assert_eq!(
        impact.rescaled,
        BTreeMap::from([(s.home, (Some(bigger), Some(back)))])
    );
    assert!(impact.moved.is_empty());
    // The same page at another size asks again.
    let other = GridSize { rows: 24, cols: 24 };
    assert!(matches!(
        s.draft.resize_grid(s.home, other, Some(&impact)),
        Err(ActionError::NeedsConfirmation(_))
    ));
    s.draft.resize_grid(s.home, back, Some(&impact)).unwrap();
    // Growing needs it too: every cell on the page is rescaled.
    let impact = needs(s.draft.resize_grid(s.home, bigger, None).unwrap_err());
    s.draft.resize_grid(s.home, bigger, Some(&impact)).unwrap();
    // Another page without established cells resizes freely.
    let other = s.id();
    s.draft.add_page(other, grid_page("Other", 2, 2)).unwrap();
    s.draft.resize_grid(other, bigger, None).unwrap();
}

fn zone_with(s: &Setup, words: &[(&str, u32)]) -> (bello_model::Id, Zone, Vec<CellRef>) {
    let z = s.id();
    let mut cells = BTreeMap::new();
    let mut refs = Vec::new();
    for (label, row) in words {
        let id = s.id();
        cells.insert(id, word(label, rect(*row, 0)));
        refs.push(CellRef {
            home: CellHome::Zone(z),
            cell: id,
        });
    }
    let zone = Zone {
        kind: ZoneKind::Shared,
        size: GridSize { rows: 4, cols: 1 },
        cells,
        content: ZoneContent {
            name: text("Questions"),
            origin: None,
        },
        trashed: false,
    };
    (z, zone, refs)
}

#[test]
fn zone_layout_actions_list_every_affected_page() {
    let mut s = Setup::new(24);
    let (z, zone, refs) = zone_with(&s, &[("what", 0), ("where", 1)]);
    s.draft.add_zone(z, zone).unwrap();
    let food = s.id();
    s.draft.add_page(food, grid_page("Food", 4, 6)).unwrap();
    for p in [s.home, food] {
        s.draft
            .place_zone(p, z, ZonePlacement { row: 0, col: 5 }, None)
            .unwrap();
    }
    s.draft
        .set_established(refs.iter().map(|r| r.cell).collect());
    // Editing a shared zone's cell rectangle moves it on every page.
    let impact = needs(s.draft.move_cell(refs[0], rect(2, 0), None).unwrap_err());
    assert_eq!(
        keys(&impact),
        BTreeSet::from([(refs[0].cell, s.home), (refs[0].cell, food)])
    );
    s.draft
        .move_cell(refs[0], rect(2, 0), Some(&impact))
        .unwrap();
    // Moving the zone on one page moves both cells there.
    let impact = needs(
        s.draft
            .place_zone(food, z, ZonePlacement { row: 0, col: 0 }, None)
            .unwrap_err(),
    );
    assert_eq!(
        keys(&impact),
        BTreeSet::from([(refs[0].cell, food), (refs[1].cell, food)])
    );
    s.draft
        .place_zone(food, z, ZonePlacement { row: 0, col: 0 }, Some(&impact))
        .unwrap();
    // Removing it from a page takes both cells off that page.
    let impact = needs(s.draft.remove_zone(s.home, z, None).unwrap_err());
    assert_eq!(
        keys(&impact),
        BTreeSet::from([(refs[0].cell, s.home), (refs[1].cell, s.home)])
    );
    assert!(impact.moved.values().all(|(_, after)| after.is_none()));
    s.draft.remove_zone(s.home, z, Some(&impact)).unwrap();
    // Placing a zone on a new page adds positions and moves nothing.
    let drinks = s.id();
    s.draft.add_page(drinks, grid_page("Drinks", 4, 6)).unwrap();
    s.draft
        .place_zone(drinks, z, ZonePlacement { row: 0, col: 5 }, None)
        .unwrap();
    // Resizing the zone keeps every cell where it is.
    s.draft
        .resize_zone(z, GridSize { rows: 3, cols: 1 }, None)
        .unwrap();
    s.assert_consistent();
}

#[test]
fn a_merge_between_prompt_and_confirmation_asks_again() {
    use bello_model::peer::PeerId;
    use bello_model::vocab::VocabularyDraft;
    use loro::VersionVector;
    let mut s = Setup::new(25);
    let (z, zone, refs) = zone_with(&s, &[("what", 0)]);
    s.draft.add_zone(z, zone).unwrap();
    s.draft
        .place_zone(s.home, z, ZonePlacement { row: 0, col: 5 }, None)
        .unwrap();
    let established: BTreeSet<_> = refs.iter().map(|r| r.cell).collect();
    s.draft.set_established(established.clone());
    let mut b = VocabularyDraft::new(PeerId::new(26).unwrap());
    b.import(&s.draft.export_updates(&VersionVector::new()))
        .unwrap();
    // The UI asks to move the zone cell down one row...
    let impact = needs(s.draft.move_cell(refs[0], rect(1, 0), None).unwrap_err());
    // ...while another device, confirming its own prompt, moves the zone.
    b.set_established(established);
    let theirs = needs(
        b.place_zone(s.home, z, ZonePlacement { row: 0, col: 4 }, None)
            .unwrap_err(),
    );
    b.place_zone(s.home, z, ZonePlacement { row: 0, col: 4 }, Some(&theirs))
        .unwrap();
    s.draft
        .import(&b.export_updates(&s.draft.version()))
        .unwrap();
    // The first confirmation no longer names the result: ask again.
    let again = needs(
        s.draft
            .move_cell(refs[0], rect(1, 0), Some(&impact))
            .unwrap_err(),
    );
    assert_ne!(again, impact);
    s.draft
        .move_cell(refs[0], rect(1, 0), Some(&again))
        .unwrap();
}
