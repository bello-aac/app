// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Concurrent edits from two peers merge deterministically, and a merge
//! never moves an established cell to a position nobody chose.

mod common;

use std::collections::BTreeSet;

use bello_model::peer::PeerId;
use bello_model::vocab::layout::on_screen_positions;
use bello_model::vocab::{CellHome, CellRef, VocabularyDraft};
use bello_model::{Lang, Rect};
use common::*;
use loro::VersionVector;

/// A second device's draft, loaded from the first's updates.
fn second(s: &Setup, peer: u64) -> VocabularyDraft {
    let mut d = VocabularyDraft::new(PeerId::new(peer).unwrap());
    d.import(&s.draft.export_updates(&VersionVector::new()))
        .unwrap();
    d
}

/// Exchanges all updates both ways.
fn sync(a: &mut VocabularyDraft, b: &mut VocabularyDraft) {
    let from_a = a.export_updates(&b.version());
    let from_b = b.export_updates(&a.version());
    b.import(&from_a).unwrap();
    a.import(&from_b).unwrap();
}

fn assert_same(a: &VocabularyDraft, b: &VocabularyDraft) {
    assert_eq!(a.model(), b.model());
    assert_eq!(a.state_hash().unwrap(), b.state_hash().unwrap());
    assert_eq!(a.version(), b.version());
}

#[test]
fn a_move_and_a_relabel_both_survive() {
    let mut s = Setup::new(31);
    let park = s.add_word("park", rect(0, 0));
    let mut b = second(&s, 32);
    s.draft.move_cell(park, rect(2, 3), None).unwrap();
    let mut c = b.model().cell(park).unwrap().content.clone();
    c.label = text("the park");
    b.edit_cell(park, c).unwrap();
    sync(&mut s.draft, &mut b);
    assert_same(&s.draft, &b);
    let cell = b.model().cell(park).unwrap();
    assert_eq!(cell.placement(), rect(2, 3));
    assert_eq!(cell.content.label, text("the park"));
}

#[test]
fn concurrent_moves_keep_one_whole_rectangle() {
    let mut s = Setup::new(33);
    let park = s.add_word("park", rect(0, 0));
    let mut b = second(&s, 34);
    s.draft.move_cell(park, span(1, 1, 2, 2), None).unwrap();
    b.move_cell(park, span(3, 4, 1, 2), None).unwrap();
    sync(&mut s.draft, &mut b);
    assert_same(&s.draft, &b);
    let r = b.model().cell(park).unwrap().rect.unwrap();
    let mine = Rect {
        row: 1,
        col: 1,
        rows: 2,
        cols: 2,
    };
    let theirs = Rect {
        row: 3,
        col: 4,
        rows: 1,
        cols: 2,
    };
    assert!(
        r == mine || r == theirs,
        "merged to a rectangle nobody wrote: {r:?}"
    );
}

#[test]
fn labels_in_different_languages_merge() {
    let mut s = Setup::new(35);
    let w = s.add_word("water", rect(0, 0));
    let mut b = second(&s, 36);
    let mut c = s.draft.model().cell(w).unwrap().content.clone();
    c.label = c.label.with(Lang::parse("es").unwrap(), "agua");
    s.draft.edit_cell(w, c).unwrap();
    let mut c = b.model().cell(w).unwrap().content.clone();
    c.label = c.label.with(Lang::parse("fr").unwrap(), "eau");
    b.edit_cell(w, c).unwrap();
    sync(&mut s.draft, &mut b);
    assert_same(&s.draft, &b);
    assert_eq!(b.model().cell(w).unwrap().content.label.0.len(), 3);
}

#[test]
fn two_words_in_one_position_are_kept_and_reported() {
    let mut s = Setup::new(37);
    let mut b = second(&s, 38);
    let mine = s.add_word("swing", rect(1, 1));
    let theirs = CellRef {
        home: CellHome::Page(s.home),
        cell: s.id(),
    };
    b.add_cell(theirs, word("slide", rect(1, 1))).unwrap();
    sync(&mut s.draft, &mut b);
    assert_same(&s.draft, &b);
    // Both cells survive; the overlap is a merge-time violation that chunk
    // D7 shows as a conflict.
    assert!(b.model().cell(mine).is_some() && b.model().cell(theirs).is_some());
    let current: Vec<_> = b
        .current_violations()
        .into_iter()
        .map(|v| v.invariant)
        .collect();
    assert_eq!(current, vec!["no-overlap"]);
    // Unrelated edits still work on both devices...
    b.add_word_at(s.home, s.id(), "apple", rect(3, 3));
    // ...but nothing may add a new overlap, and resolving it is allowed.
    let e = b
        .add_cell(
            CellRef {
                home: CellHome::Page(s.home),
                cell: s.id(),
            },
            word("third", rect(1, 1)),
        )
        .unwrap_err();
    // One violation per new pair: the third word against each of the two.
    assert_eq!(refused(e), vec!["no-overlap", "no-overlap"]);
    b.move_cell(theirs, rect(2, 2), None).unwrap();
    assert!(b.current_violations().is_empty());
}

trait AddWordAt {
    fn add_word_at(
        &mut self,
        page: bello_model::Id,
        id: bello_model::Id,
        label: &str,
        at: bello_model::vocab::Placement,
    );
}

impl AddWordAt for VocabularyDraft {
    fn add_word_at(
        &mut self,
        page: bello_model::Id,
        id: bello_model::Id,
        label: &str,
        at: bello_model::vocab::Placement,
    ) {
        self.add_cell(
            CellRef {
                home: CellHome::Page(page),
                cell: id,
            },
            word(label, at),
        )
        .unwrap();
    }
}

#[test]
fn concurrent_page_reorders_never_duplicate() {
    let mut s = Setup::new(39);
    let pages: Vec<_> = (0..4).map(|_| s.id()).collect();
    for (i, p) in pages.iter().enumerate() {
        s.draft
            .add_page(*p, grid_page(&format!("P{i}"), 2, 2))
            .unwrap();
    }
    let mut b = second(&s, 40);
    s.draft.reorder_page(pages[3], 0).unwrap();
    b.reorder_page(pages[3], 2).unwrap();
    b.reorder_page(pages[0], 4).unwrap();
    sync(&mut s.draft, &mut b);
    assert_same(&s.draft, &b);
    let order = &b.model().board.as_ref().unwrap().page_order;
    assert_eq!(order.len(), 5);
    assert_eq!(order.iter().collect::<BTreeSet<_>>().len(), 5);
}

#[test]
fn merge_order_doesnt_matter() {
    let mut s = Setup::new(41);
    let w = s.add_word("more", rect(0, 0));
    let mut b = second(&s, 42);
    let mut c3 = second(&s, 43);
    s.draft.hide(&[w]).unwrap();
    let mut c = b.model().cell(w).unwrap().content.clone();
    c.pos = Some("social".into());
    b.edit_cell(w, c).unwrap();
    c3.move_cell(w, rect(3, 5), None).unwrap();
    let base = VersionVector::new();
    let updates = [
        s.draft.export_updates(&base),
        b.export_updates(&base),
        c3.export_updates(&base),
    ];
    let mut hashes = BTreeSet::new();
    for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
        let mut d = VocabularyDraft::new(PeerId::new(99).unwrap());
        for i in order {
            d.import(&updates[i]).unwrap();
        }
        hashes.insert(d.state_hash().unwrap().0);
    }
    assert_eq!(hashes.len(), 1);
}

#[test]
fn a_merge_never_moves_an_established_cell() {
    let mut s = Setup::new(44);
    let core: Vec<_> = (0..4)
        .map(|i| s.add_word(&format!("core {i}"), rect(0, i)))
        .collect();
    let established: BTreeSet<_> = core.iter().map(|c| c.cell).collect();
    s.draft.set_established(established.clone());
    let mut b = second(&s, 45);
    b.set_established(established.clone());
    let before = on_screen_positions(s.draft.model(), &established);
    // Both devices do every kind of content edit concurrently; neither may
    // move an established cell without confirmation.
    s.draft.hide(&[core[0]]).unwrap();
    let mut c = b.model().cell(core[1]).unwrap().content.clone();
    c.label = text("changed");
    b.edit_cell(core[1], c).unwrap();
    assert!(b.move_cell(core[2], rect(3, 3), None).is_err());
    b.add_word_at(s.home, s.id(), "new", rect(2, 2));
    sync(&mut s.draft, &mut b);
    assert_eq!(on_screen_positions(b.model(), &established), before);
    assert_same(&s.draft, &b);
}

#[test]
fn a_conflicted_cell_cant_move_onto_another_cell() {
    // After a merge leaves L overlapping F, moving L onto G adds a new
    // overlapping pair, which is refused even though L already overlapped
    // something. G's Id sorts below L's, the case a single report per cell
    // would miss.
    let mut s = Setup::new(46);
    let mut b = second(&s, 47);
    s.add_word("swing", rect(1, 1));
    let l = CellRef {
        home: CellHome::Page(s.home),
        cell: bello_model::Id([0xff; 16]),
    };
    b.add_cell(l, word("slide", rect(1, 1))).unwrap();
    sync(&mut s.draft, &mut b);
    let g = CellRef {
        home: CellHome::Page(s.home),
        cell: bello_model::Id([0; 16]),
    };
    b.add_cell(g, word("ball", rect(2, 2))).unwrap();
    assert_eq!(b.current_violations().len(), 1);
    let e = b.move_cell(l, rect(2, 2), None).unwrap_err();
    assert_eq!(refused(e), vec!["no-overlap"]);
    // Also when G is established: refused, not merely a confirmation.
    b.set_established(BTreeSet::from([g.cell]));
    let e = b.move_cell(l, rect(2, 2), None).unwrap_err();
    assert_eq!(refused(e), vec!["no-overlap"]);
    assert_eq!(b.model().cell(l).unwrap().placement(), rect(1, 1));
}
