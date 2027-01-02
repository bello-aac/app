// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Helpers shared by the vocabulary draft tests. Every word is invented.

#![allow(dead_code)]

use bello_model::peer::PeerId;
use bello_model::vocab::fixture::IdSource;
use bello_model::vocab::{
    Cell, CellContent, CellHome, CellRef, CellState, GridSize, Page, PageContent, Placement,
    VocabularyDraft,
};
use bello_model::{Id, Lang, LocalText, Rect};

pub fn en() -> Lang {
    Lang::parse("en-GB").unwrap()
}

pub fn text(s: &str) -> LocalText {
    LocalText::new().with(en(), s)
}

pub fn rect(row: u32, col: u32) -> Placement {
    Placement::Rect(Rect {
        row,
        col,
        rows: 1,
        cols: 1,
    })
}

pub fn span(row: u32, col: u32, rows: u32, cols: u32) -> Placement {
    Placement::Rect(Rect {
        row,
        col,
        rows,
        cols,
    })
}

pub fn word(label: &str, at: Placement) -> Cell {
    Cell::new(
        at,
        CellState::Visible,
        CellContent {
            label: text(label),
            ..CellContent::default()
        },
    )
}

pub fn grid_page(name: &str, rows: u32, cols: u32) -> Page {
    Page::grid(
        GridSize { rows, cols },
        PageContent {
            name: text(name),
            ..PageContent::default()
        },
    )
}

/// A draft with a 4 by 6 home page, and an Id source.
pub struct Setup {
    pub draft: VocabularyDraft,
    pub ids: std::cell::RefCell<IdSource>,
    pub home: Id,
}

impl Setup {
    pub fn new(peer: u64) -> Self {
        let mut ids = IdSource::new(peer);
        let home = ids.next_id();
        let mut draft = VocabularyDraft::new(PeerId::new(peer).unwrap());
        draft
            .create(home, vec![], vec![(home, grid_page("Home", 4, 6))])
            .unwrap();
        Self {
            draft,
            ids: std::cell::RefCell::new(ids),
            home,
        }
    }

    pub fn id(&self) -> Id {
        self.ids.borrow_mut().next_id()
    }

    /// Adds a word on the home page and returns where it is.
    pub fn add_word(&mut self, label: &str, at: Placement) -> CellRef {
        let at_ref = CellRef {
            home: CellHome::Page(self.home),
            cell: self.id(),
        };
        self.draft.add_cell(at_ref, word(label, at)).unwrap();
        at_ref
    }

    /// Checks that the draft re-read from Loro equals the model.
    pub fn assert_consistent(&self) {
        let reread = bello_model::vocab::read::read(self.draft.doc()).unwrap();
        assert_eq!(&reread, self.draft.model());
    }
}

/// The invariant ids in a refusal.
pub fn refused(e: bello_model::vocab::ActionError) -> Vec<&'static str> {
    match e {
        bello_model::vocab::ActionError::Refused(v) => v.into_iter().map(|x| x.invariant).collect(),
        other => panic!("expected a refusal, got {other:?}"),
    }
}
