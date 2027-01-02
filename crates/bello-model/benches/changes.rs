// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The cost of receiving change envelopes on the 5,000-cell fixture (data
//! model, "Peer binding and attribution", check 2, and chunk D4): the
//! scratch copy the checks import into, one envelope at a time and in
//! batches, against importing into the working copy directly, and a
//! rebuild from every envelope.
//!
//! Run with `cargo bench -p bello-model --bench changes`. It prints
//! Markdown tables; timings are medians on the machine it ran on, in a
//! release build.

use std::hint::black_box;
use std::time::{Duration, Instant};

use bello_crypto::{EnvelopeHash, Zeroizing};
use bello_model::change::ChangePayload;
use bello_model::crdt;
use bello_model::outbox;
use bello_model::peer::{PeerId, derive_peer};
use bello_model::replica::{CheckMode, ReceivedChange, Replica, Status};
use bello_model::vocab::fixture::generate;
use bello_model::vocab::{CellHome, CellRef, VocabularyDraft};
use bello_model::{DeviceKeyId, DocumentId, DocumentType, Lang, LocalText, SpaceId};
use loro::{LoroDoc, VersionVector};

const SPACE: SpaceId = SpaceId([0x5a; 16]);
const DOC: DocumentId = DocumentId([0x0d; 16]);
const EDITS: usize = 300;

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
    format!("{:.1} KiB", n as f64 / 1024.0)
}

fn peer(dev: u8) -> PeerId {
    PeerId::new(derive_peer(&SPACE, &DOC, &DeviceKeyId([dev; 16]), 0)).unwrap()
}

fn received(dev: u8, seq: u64, payload: &ChangePayload) -> ReceivedChange {
    let plaintext = payload.encode().unwrap();
    let mut input = vec![dev];
    input.extend_from_slice(&seq.to_be_bytes());
    ReceivedChange {
        envelope_hash: EnvelopeHash(bello_crypto::hash::sha256(&input)),
        sender: DeviceKeyId([dev; 16]),
        device_seq: seq,
        plaintext: Zeroizing::new(plaintext),
    }
}

/// Seals everything `draft` hasn't sealed, as device `dev`.
fn seal(
    draft: &VocabularyDraft,
    dev: u8,
    sealed: &mut VersionVector,
    seq: &mut u64,
    budget: usize,
) -> Vec<ReceivedChange> {
    let sessions = outbox::own_sessions(&SPACE, &DOC, &DeviceKeyId([dev; 16]), 0);
    outbox::plan_with_budget(
        draft.doc(),
        DocumentType::Vocabulary,
        &sessions,
        sealed,
        budget,
    )
    .into_iter()
    .map(|o| {
        *sealed = o.sealed.clone();
        *seq += 1;
        received(dev, *seq, &o.payload)
    })
    .collect()
}

fn replica(mode: CheckMode) -> Replica<LoroDoc> {
    Replica::new(
        SPACE,
        DOC,
        DocumentType::Vocabulary,
        crdt::new_doc(peer(9)),
        [peer(9)],
        mode,
    )
}

fn main() {
    let en = Lang::parse("en-GB").unwrap();
    let f = generate(120, 5_000, 1);

    // Device 1 creates the fixture: 17 commits, sealed at most 64 KiB per
    // envelope so the history has several envelopes.
    let mut a = VocabularyDraft::new(peer(1));
    a.create(f.home, f.zones.clone(), f.pages.clone()).unwrap();
    let (mut a_sealed, mut a_seq) = (VersionVector::new(), 0);
    let creation = seal(&a, 1, &mut a_sealed, &mut a_seq, 64 * 1024);

    // Device 2 makes typical edits, one relabel per envelope.
    let mut b = VocabularyDraft::new(peer(2));
    b.import(&a.export_updates(&VersionVector::new())).unwrap();
    let (mut b_sealed, mut b_seq) = (VersionVector::new(), 0);
    let home = f.home;
    let cells: Vec<CellRef> = b.model().pages[&home]
        .cells
        .keys()
        .map(|c| CellRef {
            home: CellHome::Page(home),
            cell: *c,
        })
        .collect();
    let mut edits = Vec::new();
    for i in 0..EDITS {
        let at = cells[i % cells.len()];
        let mut c = b.model().cell(at).unwrap().content.clone();
        c.label = LocalText::new().with(en.clone(), format!("relabelled {i}"));
        b.edit_cell(at, c).unwrap();
        edits.extend(seal(
            &b,
            2,
            &mut b_sealed,
            &mut b_seq,
            outbox::MAX_PAYLOAD_UPDATES,
        ));
    }
    assert_eq!(edits.len(), EDITS);
    let all: Vec<ReceivedChange> = creation.iter().chain(&edits).cloned().collect();
    let edit_bytes: Vec<usize> = edits
        .iter()
        .map(|c| ChangePayload::decode(&c.plaintext).unwrap().updates.len())
        .collect();

    println!("## Receiving change envelopes\n");
    println!(
        "Fixture: 120 pages, 5,000 cells, created by one device as {} envelopes of at most 64 KiB; then {} envelopes of one relabel each from another device. Release build.\n",
        creation.len(),
        EDITS
    );

    // The scratch copy itself.
    let mut full = replica(CheckMode::Scratch);
    full.add(all.clone());
    assert!(
        all.iter()
            .all(|c| full.status(&c.envelope_hash) == Some(&Status::Applied))
    );
    let fork = time(15, || full.working().fork());

    // One envelope at a time, on top of the fixture, in each mode.
    let mut per_envelope = Vec::new();
    for mode in [CheckMode::Scratch, CheckMode::Direct] {
        let mut r = replica(mode);
        r.add(creation.clone());
        let mut runs = Vec::new();
        for c in &edits {
            let start = Instant::now();
            r.add([c.clone()]);
            runs.push(start.elapsed());
        }
        assert!(
            edits
                .iter()
                .all(|c| r.status(&c.envelope_hash) == Some(&Status::Applied))
        );
        per_envelope.push((mode, median(runs)));
    }

    // Everything in one batch, in each mode, and a rebuild.
    let batch: Vec<(CheckMode, Duration)> = [CheckMode::Scratch, CheckMode::Direct]
        .into_iter()
        .map(|mode| {
            (
                mode,
                time(5, || {
                    let mut r = replica(mode);
                    r.add(all.clone());
                    r
                }),
            )
        })
        .collect();
    let rebuild = time(5, || full.rebuild());
    let plain = time(5, || {
        let doc = crdt::new_doc(peer(8));
        let blobs: Vec<Vec<u8>> = all
            .iter()
            .map(|c| ChangePayload::decode(&c.plaintext).unwrap().updates)
            .collect();
        doc.import_batch(&blobs).unwrap();
        doc
    });

    println!("| Measure | Result |");
    println!("| --- | --- |");
    println!(
        "| Scratch copy of the whole document (`LoroDoc::fork`) | {} |",
        ms(fork)
    );
    for (mode, t) in &per_envelope {
        println!(
            "| One relabel envelope, checked and applied ({mode:?}) | {} |",
            ms(*t)
        );
    }
    for (mode, t) in &batch {
        println!(
            "| All {} envelopes in one batch into an empty replica ({mode:?}) | {} |",
            all.len(),
            ms(*t)
        );
    }
    println!(
        "| Rebuild from all {} envelopes | {} |",
        all.len(),
        ms(rebuild)
    );
    println!(
        "| For comparison: `import_batch` of the same updates, no checks | {} |",
        ms(plain)
    );
    println!(
        "| Relabel envelope updates | median {} |",
        kib(median_usize(edit_bytes))
    );

    history_length();
}

/// How the cost grows with the number of envelopes: two devices taking
/// turns, each building on the other's last envelope, on a small document.
fn history_length() {
    println!("\n### History length\n");
    println!("Two devices taking turns, one small edit per envelope, each on the other's last.\n");
    println!("| Envelopes | All in one call | Rebuild | One call per envelope, in total |");
    println!("| --- | --- | --- | --- |");
    for n in [500usize, 1_000, 2_000, 4_000] {
        let devices = [peer(1), peer(2)];
        let docs: Vec<LoroDoc> = devices.iter().map(|p| crdt::new_doc(*p)).collect();
        let mut sealed = [VersionVector::new(), VersionVector::new()];
        let mut seqs = [0u64, 0];
        let mut all = Vec::new();
        for i in 0..n {
            let (w, r) = (i % 2, (i + 1) % 2);
            docs[w]
                .get_map("pages")
                .insert(&format!("k{}", i % 50), i as i64)
                .unwrap();
            docs[w].commit();
            let sessions = outbox::own_sessions(&SPACE, &DOC, &DeviceKeyId([w as u8 + 1; 16]), 0);
            for o in outbox::plan(&docs[w], DocumentType::Vocabulary, &sessions, &sealed[w]) {
                sealed[w] = o.sealed.clone();
                seqs[w] += 1;
                docs[r].import(&o.payload.updates).unwrap();
                all.push(received(w as u8 + 1, seqs[w], &o.payload));
            }
        }
        let add = time(3, || {
            let mut r = replica(CheckMode::Direct);
            r.add(all.clone());
            r
        });
        let mut full = replica(CheckMode::Direct);
        full.add(all.clone());
        assert!(
            all.iter()
                .all(|c| full.status(&c.envelope_hash) == Some(&Status::Applied))
        );
        let rebuild = time(3, || full.rebuild());
        let one = time(3, || {
            let mut r = replica(CheckMode::Direct);
            for c in &all {
                r.add([c.clone()]);
            }
            r
        });
        println!("| {n} | {} | {} | {} |", ms(add), ms(rebuild), ms(one));
    }
}

fn median_usize(mut v: Vec<usize>) -> usize {
    v.sort_unstable();
    v[v.len() / 2]
}
