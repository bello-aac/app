// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Benchmarks for the vocabulary draft on the design's fixture: 5,000 cells
//! over 120 pages (data model, "Testing" and "Envelope sizes").
//!
//! Run with `cargo bench -p bello-model --bench vocab`. It prints Markdown
//! tables: timings (median of several runs), encoded sizes of commits as a
//! change envelope would carry them, snapshot sizes, and how the number of
//! peers grows with devices and sessions. It is a plain binary rather than
//! a statistics harness, so it adds no dependencies; treat timings as
//! indicative for the machine it ran on.

use std::collections::BTreeSet;
use std::hint::black_box;
use std::time::{Duration, Instant};

use bello_model::peer::{PeerId, derive_peer};
use bello_model::vocab::fixture::{Fixture, IdSource, generate};
use bello_model::vocab::{
    Cell, CellContent, CellHome, CellRef, CellState, Placement, VocabularyDraft,
};
use bello_model::{DeviceKeyId, DocumentId, Lang, LocalText, Phase, Rect, SpaceId};
use loro::{ExportMode, IdSpan, VersionVector};

fn median(mut runs: Vec<Duration>) -> Duration {
    runs.sort();
    runs[runs.len() / 2]
}

fn time<T>(runs: usize, mut f: impl FnMut() -> T) -> Duration {
    median(
        (0..runs)
            .map(|_| {
                let start = Instant::now();
                black_box(f());
                start.elapsed()
            })
            .collect(),
    )
}

fn ms(d: Duration) -> String {
    format!("{:.2} ms", d.as_secs_f64() * 1e3)
}

fn kib(n: usize) -> String {
    if n < 1024 {
        format!("{n} B")
    } else {
        format!("{:.1} KiB", n as f64 / 1024.0)
    }
}

fn built(f: &Fixture, peer: u64) -> VocabularyDraft {
    let mut d = VocabularyDraft::new(PeerId::new(peer).unwrap());
    d.create(f.home, f.zones.clone(), f.pages.clone()).unwrap();
    d
}

/// The encoded size of the updates added by the last action.
fn last_action_bytes(d: &VocabularyDraft, before: &VersionVector) -> usize {
    d.export_updates(before).len()
}

/// Commits of the draft's own peer, by commit message, as `(span, bytes)`.
fn commits(d: &VocabularyDraft) -> Vec<usize> {
    let peer = d.peer().get();
    let end = *d.version().get(&peer).unwrap_or(&0);
    let mut spans: Vec<(IdSpan, String)> = Vec::new();
    let mut counter = 0;
    while counter < end {
        let change = d.doc().get_change(loro::ID::new(peer, counter)).unwrap();
        let next = counter + change.len as i32;
        let message = change.message().to_string();
        match spans.last_mut() {
            Some((span, m)) if *m == message => span.counter.end = next,
            _ => spans.push((IdSpan::new(peer, counter, next), message)),
        }
        counter = next;
    }
    spans
        .into_iter()
        .map(|(s, _)| d.export_spans(&[s]).len())
        .collect()
}

fn main() {
    let en = Lang::parse("en-GB").unwrap();
    println!("## Vocabulary draft benchmarks\n");
    println!("Fixture: 120 pages, 5,000 cells (6 in a shared zone), release build.\n");

    let gen_time = time(5, || generate(120, 5_000, 1));
    let fixture = generate(120, 5_000, 1);
    assert_eq!(fixture.cell_count(), 5_000);

    let create_time = time(5, || built(&fixture, 1));
    let d = built(&fixture, 1);
    let sizes = commits(&d);
    let total: usize = d.export_updates(&VersionVector::new()).len();
    let snapshot = d.export_snapshot();
    let state_only = d.doc().export(ExportMode::StateOnly(None)).unwrap();
    let updates = d.export_updates(&VersionVector::new());

    let snapshot_load = time(5, || {
        VocabularyDraft::from_snapshot(PeerId::new(2).unwrap(), &snapshot).unwrap()
    });
    let rebuild = time(5, || {
        let mut r = VocabularyDraft::new(PeerId::new(3).unwrap());
        r.import(&updates).unwrap();
        r
    });
    let read = time(9, || bello_model::vocab::read::read(d.doc()).unwrap());
    let hash = time(9, || d.state_hash().unwrap());
    let validate = time(9, || d.validate(Phase::Publish, Some(&en)));

    println!("### Whole document\n");
    println!("| Measure | Result |");
    println!("| --- | --- |");
    println!("| Generate the fixture in memory | {} |", ms(gen_time));
    println!(
        "| Create the draft from the fixture (one `vocab.create` action, {} commits) | {} |",
        sizes.len(),
        ms(create_time)
    );
    println!(
        "| Commit sizes (encoded updates per commit) | max {}, min {}, mean {} |",
        kib(*sizes.iter().max().unwrap()),
        kib(*sizes.iter().min().unwrap()),
        kib(sizes.iter().sum::<usize>() / sizes.len())
    );
    println!("| All updates, exported at once | {} |", kib(total));
    println!(
        "| Full snapshot (`ExportMode::Snapshot`) | {} |",
        kib(snapshot.len())
    );
    println!("| State-only snapshot | {} |", kib(state_only.len()));
    println!(
        "| Load from the full snapshot (import, state hash, read, check) | {} |",
        ms(snapshot_load)
    );
    println!(
        "| Rebuild from all updates (import, read, check) | {} |",
        ms(rebuild)
    );
    println!("| Read the whole draft into the model | {} |", ms(read));
    println!("| State hash (walk and SHA-256) | {} |", ms(hash));
    println!(
        "| Validate every invariant (publish phase) | {} |",
        ms(validate)
    );
    println!();

    // Single actions on the full draft.
    let mut d = built(&fixture, 1);
    let mut ids = IdSource::new(99);
    let home = fixture.home;
    let cells: Vec<CellRef> = d.model().pages[&home]
        .cells
        .keys()
        .map(|c| CellRef {
            home: CellHome::Page(home),
            cell: *c,
        })
        .collect();
    let n = 30;
    let mut edit_times = Vec::new();
    let mut edit_bytes = 0;
    for i in 0..n {
        let at = cells[i % cells.len()];
        let mut c = d.model().cell(at).unwrap().content.clone();
        c.label = LocalText::new().with(en.clone(), format!("relabelled {i}"));
        let before = d.version();
        let start = Instant::now();
        d.edit_cell(at, c).unwrap();
        edit_times.push(start.elapsed());
        edit_bytes = last_action_bytes(&d, &before);
    }
    let mut hide_times = Vec::new();
    let mut hide_bytes = 0;
    for i in 0..n {
        let at = cells[i % cells.len()];
        let before = d.version();
        let start = Instant::now();
        if d.model().cell(at).unwrap().state == CellState::Hidden {
            d.show(&[at]).unwrap();
        } else {
            d.hide(&[at]).unwrap();
        }
        hide_times.push(start.elapsed());
        hide_bytes = last_action_bytes(&d, &before);
    }
    // Moves of unestablished cells into the free column beside the zone is
    // taken, so move within a new page instead.
    let page = ids.next_id();
    let mut p = bello_model::vocab::Page::grid(
        bello_model::vocab::GridSize { rows: 6, cols: 8 },
        Default::default(),
    );
    let mover = ids.next_id();
    p.cells.insert(
        mover,
        Cell::new(
            Placement::Rect(Rect {
                row: 0,
                col: 0,
                rows: 1,
                cols: 1,
            }),
            CellState::Visible,
            CellContent {
                label: LocalText::new().with(en.clone(), "mover"),
                ..Default::default()
            },
        ),
    );
    d.add_page(page, p).unwrap();
    let mover = CellRef {
        home: CellHome::Page(page),
        cell: mover,
    };
    let mut move_times = Vec::new();
    let mut move_bytes = 0;
    for i in 0..n as u32 {
        let before = d.version();
        let start = Instant::now();
        d.move_cell(
            mover,
            Placement::Rect(Rect {
                row: (i + 1) % 6,
                col: (i / 6) % 8,
                rows: 1,
                cols: 1,
            }),
            None,
        )
        .unwrap();
        move_times.push(start.elapsed());
        move_bytes = last_action_bytes(&d, &before);
    }
    // A new 42-cell page, as one action.
    let extra = generate(1, 48, 5);
    let (pid, mut page) = extra.pages[0].clone();
    // Its own zone isn't in the draft.
    page.zones.clear();
    let before = d.version();
    let start = Instant::now();
    d.add_page(pid, page).unwrap();
    let add_page_time = start.elapsed();
    let add_page_bytes = last_action_bytes(&d, &before);
    // Establishing every cell makes each action compute on-screen positions.
    let established: BTreeSet<_> = d
        .model()
        .pages
        .values()
        .flat_map(|p| p.cells.keys().copied())
        .collect();
    d.set_established(established);
    let mut est_times = Vec::new();
    for i in 0..n {
        let at = cells[i % cells.len()];
        let mut c = d.model().cell(at).unwrap().content.clone();
        c.pos = Some(format!("pos {i}"));
        let start = Instant::now();
        d.edit_cell(at, c).unwrap();
        est_times.push(start.elapsed());
    }

    println!("### Single actions on the 5,000-cell draft\n");
    println!(
        "Latency is the median over {n} runs and includes the invariant and position checks; size is the encoded update a change envelope would carry.\n"
    );
    println!("| Action | Latency | Update size |");
    println!("| --- | --- | --- |");
    println!(
        "| `cell.edit` (relabel) | {} | {} |",
        ms(median(edit_times)),
        kib(edit_bytes)
    );
    println!(
        "| `cell.hide` or `cell.show` | {} | {} |",
        ms(median(hide_times)),
        kib(hide_bytes)
    );
    println!(
        "| `cell.move` | {} | {} |",
        ms(median(move_times)),
        kib(move_bytes)
    );
    println!(
        "| `page.add` with 42 cells | {} | {} |",
        ms(add_page_time),
        kib(add_page_bytes)
    );
    println!(
        "| `cell.edit` with all 5,000 cells established | {} | |",
        ms(median(est_times))
    );
    println!();

    // Concurrent edits from two peers.
    let mut a = built(&fixture, 10);
    let mut b = VocabularyDraft::new(PeerId::new(11).unwrap());
    b.import(&a.export_updates(&VersionVector::new())).unwrap();
    let base = a.version();
    for (i, at) in cells.iter().enumerate().take(40) {
        let mut c = a.model().cell(*at).unwrap().content.clone();
        c.label = LocalText::new().with(en.clone(), format!("a {i}"));
        a.edit_cell(*at, c).unwrap();
        let mut c = b.model().cell(*at).unwrap().content.clone();
        c.speak = LocalText::new().with(en.clone(), format!("b {i}"));
        b.edit_cell(*at, c).unwrap();
    }
    let from_a = a.export_updates(&base);
    let from_b = b.export_updates(&base);
    let start = Instant::now();
    a.import(&from_b).unwrap();
    let merge_time = start.elapsed();
    b.import(&from_a).unwrap();
    assert_eq!(a.state_hash().unwrap(), b.state_hash().unwrap());

    println!("### Merge\n");
    println!("| Measure | Result |");
    println!("| --- | --- |");
    println!(
        "| Import 40 concurrent edits ({}) into the 5,000-cell draft, re-read and check | {} |",
        kib(from_b.len()),
        ms(merge_time)
    );
    println!();

    // Peer count: devices times sessions.
    println!("### Peers\n");
    println!(
        "Each session of each device writes under its own derived peer. The table shows the version vector and snapshot growth after 20 edits per session on the 5,000-cell draft.\n"
    );
    println!(
        "| Devices | Sessions each | Peers in the version vector | Snapshot | Growth over the unedited fixture |"
    );
    println!("| --- | --- | --- | --- | --- |");
    let space = SpaceId([1; 16]);
    let document = DocumentId([2; 16]);
    let one_peer = built(&fixture, 1).export_snapshot().len();
    for (devices, sessions) in [(1usize, 1usize), (4, 1), (4, 3), (10, 5)] {
        let mut main = built(&fixture, 1);
        let mut k = 0;
        for dev in 0..devices {
            for sess in 0..sessions {
                let peer = derive_peer(
                    &space,
                    &document,
                    &DeviceKeyId([dev as u8 + 10; 16]),
                    sess as u64,
                );
                let mut w = VocabularyDraft::new(PeerId::new(peer).unwrap());
                w.import(&main.export_updates(&VersionVector::new()))
                    .unwrap();
                for _ in 0..20 {
                    let at = cells[k % cells.len()];
                    k += 1;
                    let mut c = w.model().cell(at).unwrap().content.clone();
                    c.note = Some(format!("note {k}"));
                    w.edit_cell(at, c).unwrap();
                }
                main.import(&w.export_updates(&main.version())).unwrap();
            }
        }
        let snap = main.export_snapshot().len();
        println!(
            "| {devices} | {sessions} | {} | {} | {} |",
            main.version().len(),
            kib(snap),
            kib(snap.saturating_sub(one_peer))
        );
    }
    println!();
}
