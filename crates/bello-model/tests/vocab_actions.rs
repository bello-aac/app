// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Each action of the vocabulary draft, its action record, and each
//! write-time invariant refusing a change.

mod common;

use std::collections::BTreeMap;

use bello_model::Phase;
use bello_model::peer::PeerId;
use bello_model::vocab::{
    Action, ActionError, AutoReturn, BuiltinScheme, CellHome, CellRef, CellState, ColourScheme,
    CustomScheme, GridSize, Item, LinkMode, Page, PageContent, Placement, ScanGroup, Suggestion,
    SuggestionSource, VocabularyDraft, Zone, ZoneContent, ZoneKind, ZonePlacement,
};
use bello_model::{Area, Colour, DocumentType, ImageRef, Rect};
use common::*;
use loro::{ID, ToJson};

/// The commit message of the draft's latest change.
fn last_record(d: &VocabularyDraft) -> String {
    let peer = d.peer().get();
    let end = *d.version().get(&peer).unwrap();
    d.doc()
        .get_change(ID::new(peer, end - 1))
        .unwrap()
        .message()
        .to_string()
}

#[test]
fn create_writes_meta_board_and_home() {
    let mut s = Setup::new(1);
    let meta = s.draft.doc().get_map("meta").get_deep_value();
    assert_eq!(
        meta.to_json_value(),
        serde_json::json!({"type": 1, "schema": [1, 0]})
    );
    let board = s.draft.model().board.clone().unwrap();
    assert_eq!(board.home_page, s.home);
    assert_eq!(board.page_order, vec![s.home]);
    assert_eq!(
        last_record(&s.draft),
        format!(r#"{{"v":1,"a":"vocab.create","items":["{}"]}}"#, s.home)
    );
    let again = s.id();
    assert!(matches!(
        s.draft
            .create(again, vec![], vec![(again, grid_page("Other", 2, 2))]),
        Err(ActionError::AlreadyCreated)
    ));
    s.assert_consistent();
    // The state hash covers exactly the vocabulary's roots.
    let roots = s.draft.document_roots().unwrap();
    assert_eq!(roots.doc_type, DocumentType::Vocabulary);
    assert!(s.draft.state_hash().is_ok());
}

#[test]
fn actions_need_a_created_draft() {
    let mut d = VocabularyDraft::new(PeerId::new(5).unwrap());
    let id = bello_model::Id([1; 16]);
    assert!(matches!(
        d.add_page(id, grid_page("P", 2, 2)),
        Err(ActionError::NotCreated)
    ));
    assert!(matches!(d.set_home_page(id), Err(ActionError::NotCreated)));
}

#[test]
fn pages_add_edit_reorder() {
    let mut s = Setup::new(2);
    let p = s.id();
    s.draft.add_page(p, grid_page("Food", 3, 3)).unwrap();
    assert_eq!(
        last_record(&s.draft),
        format!(r#"{{"v":1,"a":"page.add","items":["{p}"]}}"#)
    );
    let mut content = s.draft.model().pages[&p].content.clone();
    content.name = text("Snacks");
    content.description = text("Things to eat");
    content.auto_return = bello_model::vocab::PageAutoReturn::Stay;
    s.draft.set_next_note("renamed for the picnic");
    s.draft.edit_page(p, content.clone()).unwrap();
    assert_eq!(s.draft.model().pages[&p].content, content);
    assert!(last_record(&s.draft).contains(r#""note":"renamed for the picnic""#));
    s.draft.reorder_page(p, 0).unwrap();
    assert_eq!(
        s.draft.model().board.as_ref().unwrap().page_order,
        vec![p, s.home]
    );
    // A page's content edit can't touch its grid or cells: the type has no
    // such fields. A no-op edit writes nothing.
    let before = s.draft.version();
    s.draft.edit_page(p, content).unwrap();
    assert_eq!(s.draft.version(), before);
    s.assert_consistent();
}

#[test]
fn board_settings() {
    let mut s = Setup::new(3);
    let kb = s.id();
    s.draft.add_page(kb, grid_page("Keyboard", 4, 8)).unwrap();
    s.draft.set_keyboard_page(Some(kb)).unwrap();
    s.draft.set_auto_return(AutoReturn::Stay).unwrap();
    let scheme = s.id();
    let mut colours = BTreeMap::new();
    colours.insert("verb".to_string(), Colour(0x00ff_00ff));
    s.draft
        .set_custom_scheme(
            scheme,
            Some(CustomScheme {
                name: text("Ours"),
                colours,
            }),
        )
        .unwrap();
    s.draft
        .set_colour_scheme(ColourScheme::Custom(scheme))
        .unwrap();
    let b = s.draft.model().board.clone().unwrap();
    assert_eq!(b.keyboard_page, Some(kb));
    assert_eq!(b.auto_return, AutoReturn::Stay);
    assert_eq!(b.colour_scheme, ColourScheme::Custom(scheme));
    assert_eq!(last_record(&s.draft), r#"{"v":1,"a":"board.edit"}"#);
    // Removing a scheme in use is refused (rule 2).
    let e = s.draft.set_custom_scheme(scheme, None).unwrap_err();
    assert_eq!(refused(e), vec!["references-resolve"]);
    s.draft
        .set_colour_scheme(ColourScheme::Builtin(BuiltinScheme::Fitzgerald))
        .unwrap();
    s.draft.set_custom_scheme(scheme, None).unwrap();
    s.assert_consistent();
}

#[test]
fn cells_add_edit_hide_show_reserve() {
    let mut s = Setup::new(4);
    let more = s.add_word("more", rect(0, 0));
    assert_eq!(
        last_record(&s.draft),
        format!(r#"{{"v":1,"a":"cell.add","items":["{}"]}}"#, more.cell)
    );
    let mut content = s.draft.model().cell(more).unwrap().content.clone();
    content.label = text("more please");
    content.speak = text("more, please");
    content.pos = Some("social".into());
    content.actions = vec![Action::SpeakNow];
    content.image = Some(ImageRef::new(s.id()));
    content.note = Some("model at snack time".into());
    s.draft.edit_cell(more, content.clone()).unwrap();
    let cell = s.draft.model().cell(more).unwrap().clone();
    assert_eq!(cell.content, content);
    assert_eq!(cell.placement(), rect(0, 0));

    s.draft.hide(&[more]).unwrap();
    assert_eq!(s.draft.model().cell(more).unwrap().state, CellState::Hidden);
    assert_eq!(s.draft.model().cell(more).unwrap().placement(), rect(0, 0));
    s.draft.show(&[more]).unwrap();
    assert_eq!(
        s.draft.model().cell(more).unwrap().state,
        CellState::Visible
    );

    let spot = CellRef {
        home: CellHome::Page(s.home),
        cell: s.id(),
    };
    s.draft.reserve(spot, rect(1, 1)).unwrap();
    assert_eq!(
        s.draft.model().cell(spot).unwrap().state,
        CellState::Reserved
    );
    assert!(last_record(&s.draft).contains("cell.reserve"));
    // A reserved position is taken: nothing else may go there.
    let e = s
        .draft
        .add_cell(
            CellRef {
                home: CellHome::Page(s.home),
                cell: s.id(),
            },
            word("juice", rect(1, 1)),
        )
        .unwrap_err();
    assert_eq!(refused(e), vec!["no-overlap"]);
    s.assert_consistent();
}

#[test]
fn ids_are_never_reused() {
    let mut s = Setup::new(5);
    let more = s.add_word("more", rect(0, 0));
    let e = s
        .draft
        .add_cell(
            CellRef {
                home: CellHome::Page(s.home),
                cell: more.cell,
            },
            word("again", rect(0, 1)),
        )
        .unwrap_err();
    assert!(matches!(e, ActionError::IdInUse(id) if id == more.cell));
    let e = s
        .draft
        .add_page(s.home, grid_page("Dup", 2, 2))
        .unwrap_err();
    assert!(matches!(e, ActionError::IdInUse(_)));
    // Trashed items keep their Ids.
    s.draft.trash(&[Item::Cell(more)]).unwrap();
    assert!(matches!(
        s.draft.add_page(more.cell, grid_page("Dup", 2, 2)),
        Err(ActionError::IdInUse(_))
    ));
}

#[test]
fn trash_and_restore() {
    let mut s = Setup::new(6);
    let more = s.add_word("more", rect(0, 0));
    s.draft.trash(&[Item::Cell(more)]).unwrap();
    assert!(s.draft.model().cell(more).unwrap().trashed);
    assert!(last_record(&s.draft).contains(r#""a":"trash""#));
    // A trashed cell can't be edited, and its position is free.
    assert!(matches!(
        s.draft.hide(&[more]),
        Err(ActionError::NotFound(_))
    ));
    let other = s.add_word("other", rect(0, 0));
    // Restoring it now would overlap.
    let e = s.draft.restore(&[Item::Cell(more)]).unwrap_err();
    assert_eq!(refused(e), vec!["no-overlap"]);
    s.draft.trash(&[Item::Cell(other)]).unwrap();
    s.draft.restore(&[Item::Cell(more)]).unwrap();
    assert!(!s.draft.model().cell(more).unwrap().trashed);

    // Pages: a page a link points to can't be trashed (rule 2), nor the
    // home page.
    let food = s.id();
    s.draft.add_page(food, grid_page("Food", 2, 2)).unwrap();
    let folder = s.add_word("food", rect(1, 0));
    let mut c = s.draft.model().cell(folder).unwrap().content.clone();
    c.actions = vec![Action::Link {
        page: food,
        mode: LinkMode::Go,
    }];
    s.draft.edit_cell(folder, c).unwrap();
    let e = s.draft.trash(&[Item::Page(food)]).unwrap_err();
    assert_eq!(refused(e), vec!["references-resolve"]);
    // Trashing the link with it is fine.
    s.draft
        .trash(&[Item::Page(food), Item::Cell(folder)])
        .unwrap();
    s.draft
        .restore(&[Item::Page(food), Item::Cell(folder)])
        .unwrap();
    let e = s.draft.trash(&[Item::Page(s.home)]).unwrap_err();
    assert_eq!(refused(e), vec!["references-resolve"]);
    s.assert_consistent();
}

#[test]
fn suggestions_go_only_into_empty_positions() {
    let mut s = Setup::new(7);
    s.add_word("more", rect(0, 0));
    let spot = CellRef {
        home: CellHome::Page(s.home),
        cell: s.id(),
    };
    s.draft.reserve(spot, rect(0, 1)).unwrap();
    let suggestion = || Suggestion {
        source: SuggestionSource::Ai,
        model: Some("example-model".into()),
        settled: true,
    };
    let mut suggested = word("swing", rect(0, 0));
    suggested.suggestion = Some(suggestion());
    let at = CellRef {
        home: CellHome::Page(s.home),
        cell: s.id(),
    };
    // Into an occupied or reserved position: refused (rules 5 and 8).
    let e = s.draft.suggest_cell(at, suggested.clone()).unwrap_err();
    assert_eq!(refused(e), vec!["no-overlap", "suggestion-empty-position"]);
    suggested.set_placement(rect(0, 1));
    let e = s.draft.suggest_cell(at, suggested.clone()).unwrap_err();
    assert_eq!(refused(e), vec!["no-overlap", "suggestion-empty-position"]);
    // add_cell refuses suggestions outright.
    assert!(matches!(
        s.draft.add_cell(at, suggested.clone()),
        Err(ActionError::InvalidArgument(_))
    ));
    suggested.set_placement(rect(2, 2));
    s.draft.suggest_cell(at, suggested).unwrap();
    // Always stored unsettled, whatever the caller passed.
    let cell = s.draft.model().cell(at).unwrap();
    assert!(!cell.suggestion.as_ref().unwrap().settled);
    // It blocks publishing until accepted.
    let p = s.draft.validate(Phase::Publish, Some(&en()));
    assert!(p.iter().any(|v| v.invariant == "suggestion-settled"));
    s.draft.accept_suggestions(&[at]).unwrap();
    let p = s.draft.validate(Phase::Publish, Some(&en()));
    assert!(!p.iter().any(|v| v.invariant == "suggestion-settled"));
    s.assert_consistent();
}

#[test]
fn rule_2_references_resolve() {
    let mut s = Setup::new(8);
    // A scan group that doesn't exist.
    let w = s.add_word("go", rect(0, 0));
    let mut c = s.draft.model().cell(w).unwrap().content.clone();
    c.scan_group = Some(s.id());
    let e = s.draft.edit_cell(w, c.clone()).unwrap_err();
    assert_eq!(refused(e), vec!["references-resolve"]);
    // One that does.
    let g = s.id();
    let mut pc = s.draft.model().pages[&s.home].content.clone();
    pc.scan_groups.insert(
        g,
        ScanGroup {
            name: "Top row".into(),
            order: 1,
        },
    );
    s.draft.edit_page(s.home, pc.clone()).unwrap();
    c.scan_group = Some(g);
    s.draft.edit_cell(w, c).unwrap();
    // Removing the group in use is refused.
    pc.scan_groups.clear();
    let e = s.draft.edit_page(s.home, pc).unwrap_err();
    assert_eq!(refused(e), vec!["references-resolve"]);
    // A keyboard page that doesn't exist.
    let e = s.draft.set_keyboard_page(Some(s.id())).unwrap_err();
    assert_eq!(refused(e), vec!["references-resolve"]);
}

#[test]
fn rule_3_grid_sizes() {
    let mut s = Setup::new(9);
    let big = s.id();
    let e = s.draft.add_page(big, grid_page("Big", 25, 4)).unwrap_err();
    assert_eq!(refused(e), vec!["grid-size"]);
    let e = s.draft.add_page(big, grid_page("Empty", 0, 4)).unwrap_err();
    assert_eq!(refused(e), vec!["grid-size"]);
    let mut scene = Page::scene(
        ImageRef::new(s.id()),
        PageContent {
            name: text("Playground"),
            ..PageContent::default()
        },
    );
    scene.content.background = None;
    let e = s.draft.add_page(big, scene.clone()).unwrap_err();
    assert_eq!(refused(e), vec!["grid-size"]);
    scene.content.background = Some(ImageRef::new(s.id()));
    s.draft.add_page(big, scene).unwrap();
    // And a zone of 0 columns.
    let z = s.id();
    let e = s
        .draft
        .add_zone(
            z,
            Zone {
                kind: ZoneKind::Shared,
                size: GridSize { rows: 2, cols: 0 },
                cells: BTreeMap::new(),
                content: ZoneContent::default(),
                trashed: false,
            },
        )
        .unwrap_err();
    assert_eq!(refused(e), vec!["grid-size"]);
    // Growing a grid past 24 is refused too.
    let e = s
        .draft
        .resize_grid(s.home, GridSize { rows: 4, cols: 30 }, None)
        .unwrap_err();
    assert_eq!(refused(e), vec!["grid-size"]);
}

#[test]
fn rule_4_cells_inside() {
    let mut s = Setup::new(10);
    let at = CellRef {
        home: CellHome::Page(s.home),
        cell: s.id(),
    };
    let e = s.draft.add_cell(at, word("far", rect(4, 0))).unwrap_err();
    assert_eq!(refused(e), vec!["cell-inside"]);
    let e = s
        .draft
        .add_cell(at, word("wide", span(0, 4, 1, 3)))
        .unwrap_err();
    assert_eq!(refused(e), vec!["cell-inside"]);
    let e = s
        .draft
        .add_cell(at, word("flat", span(0, 0, 0, 1)))
        .unwrap_err();
    assert_eq!(refused(e), vec!["rect-spans"]);
    let area = Placement::Area(Area {
        x: 0,
        y: 0,
        w: 100,
        h: 100,
    });
    let e = s.draft.add_cell(at, word("hotspot", area)).unwrap_err();
    assert_eq!(refused(e), vec!["cell-inside"]);
    // Scene pages take areas, within bounds.
    let scene = s.id();
    s.draft
        .add_page(
            scene,
            Page::scene(ImageRef::new(s.id()), PageContent::default()),
        )
        .unwrap();
    let on_scene = CellRef {
        home: CellHome::Page(scene),
        cell: s.id(),
    };
    let e = s
        .draft
        .add_cell(on_scene, word("slide", rect(0, 0)))
        .unwrap_err();
    assert_eq!(refused(e), vec!["cell-inside"]);
    let outside = Placement::Area(Area {
        x: 9_990,
        y: 0,
        w: 100,
        h: 100,
    });
    let e = s
        .draft
        .add_cell(on_scene, word("slide", outside))
        .unwrap_err();
    assert_eq!(refused(e), vec!["area-bounds"]);
    s.draft.add_cell(on_scene, word("slide", area)).unwrap();
    // Overlapping hotspots are refused.
    let e = s
        .draft
        .add_cell(
            CellRef {
                home: CellHome::Page(scene),
                cell: s.id(),
            },
            word("swing", area),
        )
        .unwrap_err();
    assert_eq!(refused(e), vec!["no-overlap"]);
}

fn column_zone(rows: u32) -> Zone {
    Zone {
        kind: ZoneKind::Shared,
        size: GridSize { rows, cols: 1 },
        cells: BTreeMap::new(),
        content: ZoneContent {
            name: text("Core"),
            origin: None,
        },
        trashed: false,
    }
}

#[test]
fn rule_5_no_overlap_with_cells_or_zones() {
    let mut s = Setup::new(11);
    s.add_word("big", span(0, 0, 2, 2));
    let at = CellRef {
        home: CellHome::Page(s.home),
        cell: s.id(),
    };
    let e = s.draft.add_cell(at, word("in", rect(1, 1))).unwrap_err();
    assert_eq!(refused(e), vec!["no-overlap"]);
    // A zone placed over the cell is refused, and so is a cell under a zone.
    let z = s.id();
    s.draft.add_zone(z, column_zone(4)).unwrap();
    let e = s
        .draft
        .place_zone(s.home, z, ZonePlacement { row: 0, col: 1 }, None)
        .unwrap_err();
    assert_eq!(refused(e), vec!["no-overlap"]);
    s.draft
        .place_zone(s.home, z, ZonePlacement { row: 0, col: 5 }, None)
        .unwrap();
    let e = s.draft.add_cell(at, word("under", rect(3, 5))).unwrap_err();
    assert_eq!(refused(e), vec!["no-overlap"]);
    // A zone that doesn't fit the page is refused (rule 4).
    let e = s
        .draft
        .place_zone(s.home, z, ZonePlacement { row: 1, col: 5 }, None)
        .unwrap_err();
    assert_eq!(refused(e), vec!["cell-inside"]);
    // Cells inside a zone can't overlap each other either.
    let zc = CellRef {
        home: CellHome::Zone(z),
        cell: s.id(),
    };
    s.draft.add_cell(zc, word("not", rect(0, 0))).unwrap();
    let e = s
        .draft
        .add_cell(
            CellRef {
                home: CellHome::Zone(z),
                cell: s.id(),
            },
            word("no", rect(0, 0)),
        )
        .unwrap_err();
    assert_eq!(refused(e), vec!["no-overlap"]);
    // A placed zone can't be trashed (its placement would dangle).
    let e = s.draft.trash(&[Item::Zone(z)]).unwrap_err();
    assert_eq!(refused(e), vec!["references-resolve"]);
    s.assert_consistent();
}

#[test]
fn rule_6_grid_resize() {
    let mut s = Setup::new(12);
    s.add_word("edge", rect(3, 5));
    // Growing is fine; shrinking past a placed cell is refused.
    s.draft
        .resize_grid(s.home, GridSize { rows: 5, cols: 8 }, None)
        .unwrap();
    assert!(last_record(&s.draft).contains("grid.resize"));
    let e = s
        .draft
        .resize_grid(s.home, GridSize { rows: 3, cols: 8 }, None)
        .unwrap_err();
    assert_eq!(refused(e), vec!["grid-no-shrink"]);
    // Shrinking to exactly fit is fine.
    s.draft
        .resize_grid(s.home, GridSize { rows: 4, cols: 6 }, None)
        .unwrap();
    // Zones count as well.
    let z = s.id();
    s.draft.add_zone(z, column_zone(2)).unwrap();
    s.draft
        .place_zone(s.home, z, ZonePlacement { row: 0, col: 5 }, None)
        .unwrap();
    let e = s
        .draft
        .resize_grid(s.home, GridSize { rows: 4, cols: 5 }, None)
        .unwrap_err();
    assert_eq!(refused(e), vec!["grid-no-shrink"]);
    // A zone can't shrink past its cells.
    s.draft
        .add_cell(
            CellRef {
                home: CellHome::Zone(z),
                cell: s.id(),
            },
            word("yes", rect(1, 0)),
        )
        .unwrap();
    let e = s
        .draft
        .resize_zone(z, GridSize { rows: 1, cols: 1 }, None)
        .unwrap_err();
    assert_eq!(refused(e), vec!["grid-no-shrink"]);
    // Growing the zone into the page's cell is an overlap.
    let e = s
        .draft
        .resize_zone(z, GridSize { rows: 4, cols: 1 }, None)
        .unwrap_err();
    assert_eq!(refused(e), vec!["no-overlap"]);
    // A trashed cell doesn't hold the grid, but can't be restored outside it.
    let edge = s.draft.model().pages[&s.home]
        .cells
        .iter()
        .find(|(_, c)| c.placement() == rect(3, 5))
        .map(|(id, _)| CellRef {
            home: CellHome::Page(s.home),
            cell: *id,
        })
        .unwrap();
    s.draft.trash(&[Item::Cell(edge)]).unwrap();
    s.draft.remove_zone(s.home, z, None).unwrap();
    s.draft
        .resize_grid(s.home, GridSize { rows: 2, cols: 2 }, None)
        .unwrap();
    let e = s.draft.restore(&[Item::Cell(edge)]).unwrap_err();
    assert_eq!(refused(e), vec!["cell-inside"]);
    // A scene page has no grid to resize.
    let scene = s.id();
    s.draft
        .add_page(
            scene,
            Page::scene(ImageRef::new(s.id()), PageContent::default()),
        )
        .unwrap();
    assert!(matches!(
        s.draft
            .resize_grid(scene, GridSize { rows: 2, cols: 2 }, None),
        Err(ActionError::InvalidArgument(_))
    ));
    s.assert_consistent();
}

#[test]
fn rule_9_link_targets_and_home() {
    let mut s = Setup::new(13);
    let w = s.add_word("food", rect(0, 0));
    let mut c = s.draft.model().cell(w).unwrap().content.clone();
    c.actions = vec![Action::Link {
        page: s.id(),
        mode: LinkMode::Visit,
    }];
    let e = s.draft.edit_cell(w, c).unwrap_err();
    assert_eq!(refused(e), vec!["link-targets"]);
    let e = s.draft.set_home_page(s.id()).unwrap_err();
    assert_eq!(refused(e), vec!["link-targets"]);
    let other = s.id();
    s.draft.add_page(other, grid_page("Other", 2, 2)).unwrap();
    s.draft.set_home_page(other).unwrap();
    // Link to a trashed page: rule 2.
    let gone = s.id();
    s.draft.add_page(gone, grid_page("Gone", 2, 2)).unwrap();
    s.draft.trash(&[Item::Page(gone)]).unwrap();
    let mut c = s.draft.model().cell(w).unwrap().content.clone();
    c.actions = vec![Action::Link {
        page: gone,
        mode: LinkMode::Go,
    }];
    let e = s.draft.edit_cell(w, c).unwrap_err();
    assert_eq!(refused(e), vec!["references-resolve"]);
}

#[test]
fn rule_10_is_checked_at_publish() {
    let mut s = Setup::new(14);
    let blank = s.add_word("", rect(0, 0));
    let mut c = s.draft.model().cell(blank).unwrap().content.clone();
    c.label = bello_model::LocalText::new();
    // Allowed while drafting.
    s.draft.edit_cell(blank, c.clone()).unwrap();
    let at_publish = s.draft.validate(Phase::Publish, Some(&en()));
    assert_eq!(
        at_publish.iter().map(|v| v.invariant).collect::<Vec<_>>(),
        vec!["cell-labelled"]
    );
    assert!(s.draft.validate(Phase::Write, Some(&en())).is_empty());
    // An image is enough, and so is being reserved. (The image must be in
    // the media library for the publish check to pass.)
    let picture = s.id();
    let entry = bello_model::media::CatalogEntry {
        kind: bello_model::media::MediaKind::Image,
        live: true,
        original: true,
    };
    s.draft
        .set_media(bello_model::media::MediaCatalog([(picture, entry)].into()));
    c.image = Some(ImageRef::new(picture));
    s.draft.edit_cell(blank, c).unwrap();
    assert!(s.draft.validate(Phase::Publish, Some(&en())).is_empty());
    let spot = CellRef {
        home: CellHome::Page(s.home),
        cell: s.id(),
    };
    s.draft.reserve(spot, rect(1, 0)).unwrap();
    assert!(s.draft.validate(Phase::Publish, Some(&en())).is_empty());
    // A label only in another language doesn't count.
    let es = bello_model::Lang::parse("es").unwrap();
    let mut c = s.draft.model().cell(blank).unwrap().content.clone();
    c.image = None;
    c.label = bello_model::LocalText::new().with(es, "más");
    s.draft.edit_cell(blank, c).unwrap();
    assert_eq!(s.draft.validate(Phase::Publish, Some(&en())).len(), 1);
}

#[test]
fn zones_add_place_edit_remove() {
    let mut s = Setup::new(15);
    let z = s.id();
    s.draft.add_zone(z, column_zone(3)).unwrap();
    s.draft
        .place_zone(s.home, z, ZonePlacement { row: 0, col: 5 }, None)
        .unwrap();
    assert!(last_record(&s.draft).contains("zone.place"));
    s.draft
        .edit_zone(
            z,
            ZoneContent {
                name: text("Questions"),
                origin: None,
            },
        )
        .unwrap();
    // Move it on the page, then remove it.
    s.draft
        .place_zone(s.home, z, ZonePlacement { row: 1, col: 5 }, None)
        .unwrap();
    assert_eq!(
        s.draft.model().pages[&s.home].zones[&z],
        ZonePlacement { row: 1, col: 5 }
    );
    s.draft.remove_zone(s.home, z, None).unwrap();
    assert!(s.draft.model().pages[&s.home].zones.is_empty());
    s.draft.trash(&[Item::Zone(z)]).unwrap();
    // A trashed zone can't be placed.
    assert!(matches!(
        s.draft
            .place_zone(s.home, z, ZonePlacement { row: 0, col: 0 }, None),
        Err(ActionError::NotFound(_))
    ));
    s.assert_consistent();
}

#[test]
fn moving_an_unestablished_cell_needs_no_confirmation() {
    let mut s = Setup::new(16);
    let w = s.add_word("new", rect(0, 0));
    s.draft.move_cell(w, span(1, 1, 2, 2), None).unwrap();
    assert_eq!(
        s.draft.model().cell(w).unwrap().rect,
        Some(Rect {
            row: 1,
            col: 1,
            rows: 2,
            cols: 2
        })
    );
    assert!(last_record(&s.draft).contains("cell.move"));
    assert!(matches!(
        s.draft.move_cell(w, Placement::Unplaced, None),
        Err(ActionError::InvalidArgument(_))
    ));
}

#[test]
fn refused_actions_change_nothing() {
    let mut s = Setup::new(17);
    s.add_word("a", rect(0, 0));
    let hash = s.draft.state_hash().unwrap();
    let vv = s.draft.version();
    let at = CellRef {
        home: CellHome::Page(s.home),
        cell: s.id(),
    };
    assert!(s.draft.add_cell(at, word("b", rect(0, 0))).is_err());
    assert!(
        s.draft
            .resize_grid(s.home, GridSize { rows: 0, cols: 0 }, None)
            .is_err()
    );
    assert_eq!(s.draft.state_hash().unwrap(), hash);
    assert_eq!(s.draft.version(), vv);
    s.assert_consistent();
}

#[test]
fn new_items_cant_arrive_trashed_or_as_unsettled_suggestions() {
    let mut s = Setup::new(18);
    let mut trashed = word("gone", rect(0, 0));
    trashed.trashed = true;
    let at = CellRef {
        home: CellHome::Page(s.home),
        cell: s.id(),
    };
    assert!(matches!(
        s.draft.add_cell(at, trashed.clone()),
        Err(ActionError::InvalidArgument(_))
    ));
    let mut page = grid_page("Food", 2, 2);
    page.cells.insert(s.id(), trashed);
    assert!(matches!(
        s.draft.add_page(s.id(), page),
        Err(ActionError::InvalidArgument(_))
    ));
    let mut page = grid_page("Food", 2, 2);
    page.trashed = true;
    assert!(matches!(
        s.draft
            .add_many("vocab.import", vec![], vec![(s.id(), page)]),
        Err(ActionError::InvalidArgument(_))
    ));
    let mut suggested = word("swing", rect(0, 0));
    suggested.suggestion = Some(Suggestion {
        source: SuggestionSource::Ai,
        model: None,
        settled: false,
    });
    let mut page = grid_page("Play", 2, 2);
    page.cells.insert(s.id(), suggested.clone());
    assert!(matches!(
        s.draft
            .add_many("vocab.import", vec![], vec![(s.id(), page)]),
        Err(ActionError::InvalidArgument(_))
    ));
    // A settled suggestion, for example copied from another board, may come
    // in with a page.
    suggested.suggestion.as_mut().unwrap().settled = true;
    let mut page = grid_page("Play", 2, 2);
    page.cells.insert(s.id(), suggested);
    s.draft
        .add_many("vocab.import", vec![], vec![(s.id(), page)])
        .unwrap();
}
