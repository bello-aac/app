// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A generated board set for tests and benchmarks (data model, "Testing").
//!
//! [`generate`] builds a deterministic board set with invented words: a
//! shared zone of six cells in the right-hand column of every page, and the
//! rest of the cells spread over grid pages of 6 rows by 8 columns. Every
//! page after the first is reached by a link cell on an earlier page. Cells
//! carry labels (some in two languages), images, parts of speech, and some
//! have spoken text and word forms, so sizes are realistic.

use std::collections::BTreeMap;

use crate::ids::Id;
use crate::values::{ImageRef, Lang, LocalText, Rect};

use super::model::{
    Action, Cell, CellContent, CellState, GridSize, LinkMode, Page, PageContent, Placement,
    WordForm, Zone, ZoneContent, ZoneKind, ZonePlacement,
};

/// A generated board set.
#[derive(Clone, Debug)]
pub struct Fixture {
    /// The home page's Id.
    pub home: Id,
    /// The shared zone.
    pub zones: Vec<(Id, Zone)>,
    /// Every page, home first.
    pub pages: Vec<(Id, Page)>,
}

impl Fixture {
    /// The number of cells, in pages and zones.
    pub fn cell_count(&self) -> usize {
        self.zones.iter().map(|(_, z)| z.cells.len()).sum::<usize>()
            + self.pages.iter().map(|(_, p)| p.cells.len()).sum::<usize>()
    }
}

/// A deterministic Id source.
#[derive(Clone, Debug)]
pub struct IdSource(u64);

impl IdSource {
    /// A source seeded with `seed`.
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// The next Id.
    pub fn next_id(&mut self) -> Id {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&self.next_u64().to_be_bytes());
        b[8..].copy_from_slice(&self.next_u64().to_be_bytes());
        Id(b)
    }
}

const ROWS: u32 = 6;
const COLS: u32 = 8;
const WORDS: &[&str] = &[
    "more", "stop", "go", "help", "want", "like", "play", "eat", "drink", "look", "big", "little",
    "happy", "sad", "outside", "inside", "ball", "book", "music", "swing", "apple", "water",
    "friend", "home", "school", "park", "red", "blue", "open", "close",
];

fn lang(tag: &str) -> Lang {
    Lang::parse(tag).expect("fixture language tags are valid")
}

fn word_cell(ids: &mut IdSource, n: usize, rect: Rect, link: Option<Id>) -> Cell {
    let word = WORDS[n % WORDS.len()];
    let mut label = LocalText::new().with(lang("en-GB"), format!("{word} {n}"));
    if n % 3 == 0 {
        label = label.with(lang("es"), format!("palabra {n}"));
    }
    let mut content = CellContent {
        label,
        pos: Some(["noun", "verb", "adjective", "social"][n % 4].to_string()),
        image: Some(ImageRef::new(ids.next_id())),
        ..CellContent::default()
    };
    if n % 5 == 0 {
        content.speak = LocalText::new().with(lang("en-GB"), format!("I want {word}"));
    }
    if n % 7 == 0 {
        let mut forms = BTreeMap::new();
        forms.insert(
            lang("en-GB"),
            vec![
                WordForm {
                    tag: "plural".into(),
                    label: format!("{word}s"),
                    speak: None,
                },
                WordForm {
                    tag: "past".into(),
                    label: format!("{word}ed"),
                    speak: None,
                },
            ],
        );
        content.forms = forms;
    }
    if let Some(page) = link {
        content.actions = vec![Action::Link {
            page,
            mode: LinkMode::Go,
        }];
    }
    let state = if n % 11 == 0 {
        CellState::Hidden
    } else {
        CellState::Visible
    };
    Cell::new(Placement::Rect(rect), state, content)
}

/// A board set with `pages` pages and `cells` cells in all (six of them in
/// the shared zone), generated from `seed`. 120 pages and 5,000 cells is the
/// design's test fixture.
///
/// # Panics
///
/// If the cells don't fit: each page holds 42 cells beside the zone.
pub fn generate(pages: usize, cells: usize, seed: u64) -> Fixture {
    let mut ids = IdSource::new(seed);
    let zone_id = ids.next_id();
    let mut zone_cells = BTreeMap::new();
    for row in 0..ROWS {
        let rect = Rect {
            row,
            col: 0,
            rows: 1,
            cols: 1,
        };
        zone_cells.insert(ids.next_id(), word_cell(&mut ids, row as usize, rect, None));
    }
    let zone = Zone {
        kind: ZoneKind::Shared,
        size: GridSize {
            rows: ROWS,
            cols: 1,
        },
        cells: zone_cells,
        content: ZoneContent {
            name: LocalText::new().with(lang("en-GB"), "Core column"),
            origin: None,
        },
        trashed: false,
    };
    let page_ids: Vec<Id> = (0..pages).map(|_| ids.next_id()).collect();
    let per_page = (ROWS * (COLS - 1)) as usize;
    let page_cells = cells.saturating_sub(ROWS as usize);
    assert!(page_cells <= per_page * pages, "cells don't fit the pages");
    let mut out = Vec::with_capacity(pages);
    let mut next_link = 1;
    let mut n = 0;
    for (i, pid) in page_ids.iter().enumerate() {
        let here = (page_cells * (i + 1)) / pages - (page_cells * i) / pages;
        let mut page_cells_map = BTreeMap::new();
        for slot in 0..here {
            let slot = slot as u32;
            let rect = Rect {
                row: slot / (COLS - 1),
                col: slot % (COLS - 1),
                rows: 1,
                cols: 1,
            };
            let link = if slot % 6 == 0 && next_link < pages {
                next_link += 1;
                Some(page_ids[next_link - 1])
            } else {
                None
            };
            page_cells_map.insert(ids.next_id(), word_cell(&mut ids, n, rect, link));
            n += 1;
        }
        let mut page = Page::grid(
            GridSize {
                rows: ROWS,
                cols: COLS,
            },
            PageContent {
                name: LocalText::new().with(lang("en-GB"), format!("Page {i}")),
                ..PageContent::default()
            },
        );
        page.cells = page_cells_map;
        page.zones.insert(
            zone_id,
            ZonePlacement {
                row: 0,
                col: COLS - 1,
            },
        );
        out.push((*pid, page));
    }
    Fixture {
        home: page_ids[0],
        zones: vec![(zone_id, zone)],
        pages: out,
    }
}
