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
    let mut d = VocabularyDraft::new(PeerId(70));
    d.create(fixture.home, fixture.zones.clone(), fixture.pages.clone())
        .unwrap();
    let peer = d.peer().0;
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
    let mut prefix = VocabularyDraft::new(PeerId(71));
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
