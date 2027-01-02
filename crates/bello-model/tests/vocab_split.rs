// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Commit splitting: a large action becomes several commits of at most
//! 1 MiB of encoded updates, each carrying the action record with its part
//! number, and every prefix of the parts is a valid draft.

use bello_model::Phase;
use bello_model::peer::PeerId;
use bello_model::vocab::fixture::generate;
use bello_model::vocab::{MAX_COMMIT_BYTES, VocabularyDraft};
use loro::{ID, IdSpan};

#[test]
fn the_fixture_splits_into_parts_under_the_limit() {
    let fixture = generate(120, 5_000, 7);
    assert_eq!(fixture.cell_count(), 5_000);
    let mut d = VocabularyDraft::new(PeerId::new(70).unwrap());
    d.create(fixture.home, fixture.zones.clone(), fixture.pages.clone())
        .unwrap();
    let peer = d.peer().get();
    let end = *d.version().get(&peer).unwrap();
    // Walk the changes in order, grouping them into commits: Loro stores a
    // commit larger than about 4 KiB as several changes with the same
    // message, and each part's record is distinct.
    let mut spans: Vec<(IdSpan, String)> = Vec::new();
    let mut counter = 0;
    while counter < end {
        let change = d.doc().get_change(ID::new(peer, counter)).unwrap();
        let next = counter + change.len as i32;
        let message = change.message().to_string();
        match spans.last_mut() {
            Some((span, m)) if *m == message => span.counter.end = next,
            _ => spans.push((IdSpan::new(peer, counter, next), message)),
        }
        counter = next;
    }
    let n = spans.len();
    assert!(n > 1, "the fixture should need several commits");
    let mut prefix = VocabularyDraft::new(PeerId::new(71).unwrap());
    for (i, (span, message)) in spans.iter().enumerate() {
        let record: serde_json::Value = serde_json::from_str(message).unwrap();
        assert_eq!(record["v"], 1);
        assert_eq!(record["a"], "vocab.create");
        assert_eq!(record["part"], serde_json::json!([i + 1, n]));
        let bytes = d.export_spans(&[*span]);
        assert!(
            bytes.len() <= MAX_COMMIT_BYTES,
            "part {i} is {} bytes",
            bytes.len()
        );
        // Each prefix reads as a valid draft.
        prefix.import(&bytes).unwrap();
        assert!(
            prefix.validate(Phase::Write, None).is_empty(),
            "after part {i}"
        );
    }
    assert_eq!(prefix.model(), d.model());
    assert_eq!(prefix.state_hash().unwrap(), d.state_hash().unwrap());
    let reread = bello_model::vocab::read::read(d.doc()).unwrap();
    assert_eq!(&reread, d.model());
    // A small action is one commit with no part number.
    let before = d.version();
    let first = *d.model().pages[&fixture.home]
        .cells
        .iter()
        .find(|(_, c)| c.state == bello_model::vocab::CellState::Visible)
        .unwrap()
        .0;
    d.hide(&[bello_model::vocab::CellRef {
        home: bello_model::vocab::CellHome::Page(fixture.home),
        cell: first,
    }])
    .unwrap();
    let after = d.version();
    assert_eq!(after.get(&peer).unwrap() - before.get(&peer).unwrap(), 1);
}

#[test]
fn a_large_import_leaves_items_out_of_its_records_and_stays_under_the_limit() {
    // add_many lists every page in its record, which Loro repeats in each
    // stored change; the split accounts for it.
    let fixture = generate(120, 5_000, 8);
    let mut d = VocabularyDraft::new(PeerId::new(72).unwrap());
    let start = bello_model::vocab::fixture::IdSource::new(1).next_id();
    d.create(
        start,
        vec![],
        vec![(
            start,
            bello_model::vocab::Page::grid(
                bello_model::vocab::GridSize { rows: 2, cols: 2 },
                Default::default(),
            ),
        )],
    )
    .unwrap();
    let before = d.version();
    d.add_many("vocab.import", fixture.zones.clone(), fixture.pages.clone())
        .unwrap();
    let peer = d.peer().get();
    let mut counter = *before.get(&peer).unwrap();
    let end = *d.version().get(&peer).unwrap();
    let mut spans: Vec<(IdSpan, String)> = Vec::new();
    while counter < end {
        let change = d.doc().get_change(ID::new(peer, counter)).unwrap();
        let next = counter + change.len as i32;
        let message = change.message().to_string();
        match spans.last_mut() {
            Some((span, m)) if *m == message => span.counter.end = next,
            _ => spans.push((IdSpan::new(peer, counter, next), message)),
        }
        counter = next;
    }
    assert!(spans.len() > 1);
    for (span, message) in &spans {
        // 120 pages are more than a record lists (MAX_RECORD_ITEMS).
        assert!(!message.contains("items"), "{message}");
        let bytes = d.export_spans(&[*span]).len();
        assert!(bytes <= MAX_COMMIT_BYTES, "{bytes}");
    }
}

#[test]
fn an_item_too_large_for_one_commit_is_refused() {
    let fixture = generate(1, 10, 9);
    let mut d = VocabularyDraft::new(PeerId::new(73).unwrap());
    let (home, mut page) = fixture.pages[0].clone();
    page.zones.clear();
    d.create(home, vec![], vec![(home, page)]).unwrap();
    let version = d.version();
    let at = bello_model::vocab::CellRef {
        home: bello_model::vocab::CellHome::Page(home),
        cell: bello_model::Id([9; 16]),
    };
    let cell = bello_model::vocab::Cell::new(
        bello_model::vocab::Placement::Rect(bello_model::Rect {
            row: 5,
            col: 7,
            rows: 1,
            cols: 1,
        }),
        bello_model::vocab::CellState::Visible,
        bello_model::vocab::CellContent {
            actions: vec![bello_model::vocab::Action::Unknown("x".repeat(2 << 20))],
            ..Default::default()
        },
    );
    assert!(matches!(
        d.add_cell(at, cell),
        Err(bello_model::vocab::ActionError::TooLarge)
    ));
    assert_eq!(d.version(), version);
}
