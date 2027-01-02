// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! "Re-apply my changes" (data model chunk D4): an author's honest edit
//! that built on an envelope later found to equivocate is
//! dependent-quarantined, and the author re-applies it from a new device
//! as a fresh, checked change. Every word is invented.

mod media_util;
mod replica_util;

use bello_model::change::ChangePayload;
use bello_model::media::{
    ImageIds, MediaDetails, MediaEdit, MediaLibraryDraft, Source, SourceKind,
};
use bello_model::peer::{PeerId, derive_peer};
use bello_model::reapply::{self, ReapplyError};
use bello_model::replica::{CheckMode, ReceivedChange, Replica, Status};
use bello_model::vocab::fixture::{IdSource, generate};
use bello_model::vocab::{CellContent, CellHome, CellRef, PageContent, VocabularyDraft};
use bello_model::{DeviceKeyId, DocumentType, Lang, LocalText};
use loro::VersionVector;
use media_util::fake_jpeg;
use replica_util::{DOC, SPACE, received};

fn text(s: &str) -> LocalText {
    LocalText::new().with(Lang::parse("en-GB").unwrap(), s)
}

fn peer(dev: u8) -> PeerId {
    PeerId::new(derive_peer(&SPACE, &DOC, &DeviceKeyId([dev; 16]), 0)).unwrap()
}

/// Everything in `draft` since `from`, as a received change from `dev`.
fn sealed(draft: &VocabularyDraft, from: &VersionVector, dev: u8, seq: u64) -> ReceivedChange {
    let payload = ChangePayload {
        doc_type: DocumentType::Vocabulary,
        sessions: vec![0],
        updates: draft.export_updates(from),
    };
    received(DeviceKeyId([dev; 16]), seq, payload.encode().unwrap())
}

#[test]
fn an_author_re_applies_work_caught_in_a_quarantine() {
    let f = generate(3, 40, 11);
    let (page_a, page_b) = (f.pages[0].0, f.pages[1].0);
    let cell = *f.pages[1].1.cells.keys().next().unwrap();
    let at = CellRef {
        home: CellHome::Page(page_b),
        cell,
    };

    // Device 1 creates the board.
    let mut x = VocabularyDraft::new(peer(1));
    x.create(f.home, f.zones.clone(), f.pages.clone()).unwrap();
    let e0 = sealed(&x, &VersionVector::new(), 1, 1);
    let v0 = x.version();

    // Device 1 then signs two different histories under the same peer.
    let mut twin = VocabularyDraft::new(peer(1));
    twin.import(&x.export_updates(&VersionVector::new()))
        .unwrap();
    let rename = |d: &mut VocabularyDraft, name: &str| {
        let content = PageContent {
            name: text(name),
            ..d.model().pages[&page_a].content.clone()
        };
        d.edit_page(page_a, content).unwrap();
    };
    rename(&mut x, "Outside");
    rename(&mut twin, "Garden");
    let e1 = sealed(&x, &v0, 1, 2);
    let e1_twin = sealed(&twin, &v0, 1, 3);

    // Device 2, an honest author, saw the first history and relabelled a
    // word on another page.
    let mut y = VocabularyDraft::new(peer(2));
    y.import(&x.export_updates(&VersionVector::new())).unwrap();
    let before = y.version();
    let content = CellContent {
        label: text("swing"),
        ..y.model().pages[&page_b].cells[&cell].content.clone()
    };
    y.edit_cell(at, content).unwrap();
    let e2 = sealed(&y, &before, 2, 1);

    // The author's new device, device 3, builds the vocabulary.
    let mut r = Replica::new(
        SPACE,
        DOC,
        DocumentType::Vocabulary,
        VocabularyDraft::new(peer(3)),
        [peer(3)],
        CheckMode::Scratch,
    );
    r.add([e0.clone(), e1.clone(), e1_twin.clone(), e2.clone()]);
    assert_eq!(r.status(&e0.envelope_hash), Some(&Status::Applied));
    assert!(matches!(
        r.status(&e2.envelope_hash),
        Some(Status::DependentQuarantined { .. })
    ));
    let label = |d: &VocabularyDraft| d.model().pages[&page_b].cells[&cell].content.label.clone();
    let name = |d: &VocabularyDraft| d.model().pages[&page_a].content.name.clone();
    let original_label = label(r.working());
    let original_name = name(r.working());
    assert_ne!(original_label, text("swing"));

    // The app offers device 2's quarantined work to its author.
    let offered = reapply::quarantined_from(&r, &[DeviceKeyId([2; 16])]);
    assert_eq!(offered, vec![e2.envelope_hash]);
    assert_eq!(
        reapply::prepare(&r, &[DeviceKeyId([2; 16])], &[e0.envelope_hash]).unwrap_err(),
        ReapplyError::NotQuarantined(e0.envelope_hash)
    );
    // Another author can't re-apply device 2's work, nor device 2 the
    // equivocating device's.
    assert_eq!(
        reapply::prepare(&r, &[DeviceKeyId([1; 16])], &offered).unwrap_err(),
        ReapplyError::NotTheAuthors(e2.envelope_hash)
    );
    assert_eq!(
        reapply::prepare(&r, &[DeviceKeyId([2; 16])], &[e1.envelope_hash]).unwrap_err(),
        ReapplyError::NotTheAuthors(e1.envelope_hash)
    );
    let work = reapply::prepare(&r, &[DeviceKeyId([2; 16])], &offered).unwrap();
    assert!(work.touched.iter().any(|p| p[0] == "pages" && p.len() > 3));

    let before = r.working().version();
    r.working_mut().reapply(&work, None).unwrap();
    // The relabel is back, as device 3's own change; the page name from the
    // equivocating envelope isn't.
    assert_eq!(label(r.working()), text("swing"));
    assert_eq!(name(r.working()), original_name);
    let after = r.working().version();
    let grew: Vec<u64> = after
        .iter()
        .filter(|(p, end)| before.get(p).copied().unwrap_or(0) < **end)
        .map(|(p, _)| *p)
        .collect();
    assert_eq!(grew, vec![peer(3).get()]);
    let change = r
        .working()
        .doc()
        .get_change(loro::ID::new(peer(3).get(), 0))
        .unwrap();
    assert!(change.message().contains("changes.reapply"));

    // The new change survives a rebuild, as the device's own.
    r.rebuild();
    assert_eq!(label(r.working()), text("swing"));
}

fn media_sealed(
    draft: &MediaLibraryDraft,
    from: &VersionVector,
    dev: u8,
    seq: u64,
) -> ReceivedChange {
    let payload = ChangePayload {
        doc_type: DocumentType::MediaLibrary,
        sessions: vec![0],
        updates: draft.export_updates(from),
    };
    received(DeviceKeyId([dev; 16]), seq, payload.encode().unwrap())
}

#[test]
fn media_re_apply_adds_new_items_and_copies_editable_fields() {
    let details = MediaDetails::new(Source::new(SourceKind::Camera));
    let mut ids = IdSource::new(5);
    let mut image_ids = || ImageIds {
        original: ids.next_id(),
        rendition: ids.next_id(),
        thumb: ids.next_id(),
    };
    // Device 1 adds a photo, then equivocates over a second one.
    let mut x = MediaLibraryDraft::new(peer(1));
    x.create().unwrap();
    let first = image_ids();
    x.add_image(first, &fake_jpeg(1), &details).unwrap();
    let e0 = media_sealed(&x, &VersionVector::new(), 1, 1);
    let v0 = x.version();
    let mut twin = MediaLibraryDraft::new(peer(1));
    twin.import(&x.export_updates(&VersionVector::new()))
        .unwrap();
    let theirs = image_ids();
    x.add_image(theirs, &fake_jpeg(2), &details).unwrap();
    twin.add_image(image_ids(), &fake_jpeg(3), &details)
        .unwrap();
    let e1 = media_sealed(&x, &v0, 1, 2);
    let e1_twin = media_sealed(&twin, &v0, 1, 3);

    // Device 2 saw the first history, described the first photo and added
    // one of its own.
    let mut y = MediaLibraryDraft::new(peer(2));
    y.import(&x.export_updates(&VersionVector::new())).unwrap();
    let before = y.version();
    let described = MediaEdit {
        alt: text("a red ball"),
        licence: None,
        personal: true,
    };
    y.edit(first.original, described).unwrap();
    let mine = image_ids();
    y.add_image(mine, &fake_jpeg(4), &details).unwrap();
    let e2 = media_sealed(&y, &before, 2, 1);

    let mut r = Replica::new(
        SPACE,
        DOC,
        DocumentType::MediaLibrary,
        MediaLibraryDraft::new(peer(3)),
        [peer(3)],
        CheckMode::Direct,
    );
    r.add([e0.clone(), e1, e1_twin, e2.clone()]);
    assert!(matches!(
        r.status(&e2.envelope_hash),
        Some(Status::DependentQuarantined { .. })
    ));
    let work = reapply::prepare(&r, &[DeviceKeyId([2; 16])], &[e2.envelope_hash]).unwrap();
    r.working_mut().reapply(&work).unwrap();
    let lib = r.working().model();
    assert_eq!(lib.items[&first.original].alt, text("a red ball"));
    assert!(lib.items.contains_key(&mine.original));
    assert!(lib.items.contains_key(&mine.thumb) || lib.items[&mine.original].thumb.is_none());
    // The equivocating envelope's photo isn't brought back.
    assert!(!lib.items.contains_key(&theirs.original));
}

#[test]
fn work_waiting_on_a_held_envelope_is_refused() {
    // Device 2's edit builds on device 1's second envelope, which never
    // arrives, and device 2 also equivocates on a later envelope that
    // builds on the edit, so the edit's envelope is still quarantined
    // only through its dependency: held, not re-appliable.
    let f = generate(2, 20, 3);
    let mut x = VocabularyDraft::new(peer(1));
    x.create(f.home, f.zones.clone(), f.pages.clone()).unwrap();
    let e0 = sealed(&x, &VersionVector::new(), 1, 1);
    let v0 = x.version();
    let rename = |d: &mut VocabularyDraft, name: &str| {
        let page = f.pages[0].0;
        let content = PageContent {
            name: text(name),
            ..d.model().pages[&page].content.clone()
        };
        d.edit_page(page, content).unwrap();
    };
    rename(&mut x, "Later");
    let _never = sealed(&x, &v0, 1, 2);
    let mut y = VocabularyDraft::new(peer(2));
    y.import(&x.export_updates(&VersionVector::new())).unwrap();
    let before = y.version();
    rename(&mut y, "Mine");
    let mine = sealed(&y, &before, 2, 1);
    let mut r = Replica::new(
        SPACE,
        DOC,
        DocumentType::Vocabulary,
        VocabularyDraft::new(peer(3)),
        [peer(3)],
        CheckMode::Direct,
    );
    r.add([e0, mine.clone()]);
    assert!(matches!(
        r.status(&mine.envelope_hash),
        Some(Status::Held { .. })
    ));
    // Held work isn't offered: it may still apply.
    assert!(reapply::quarantined_from(&r, &[DeviceKeyId([2; 16])]).is_empty());
    assert_eq!(
        reapply::prepare(&r, &[DeviceKeyId([2; 16])], &[mine.envelope_hash]).unwrap_err(),
        ReapplyError::NotQuarantined(mine.envelope_hash)
    );
}
