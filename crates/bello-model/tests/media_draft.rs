// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The media library draft: every action, the media invariants at write
//! time, merges, snapshots, large actions, and media references from the
//! vocabulary.

mod media_util;

use std::collections::BTreeSet;

use bello_model::invariants::Phase;
use bello_model::media::draft::{
    ImageIds, MediaDetails, MediaEdit, MediaLibraryDraft, VIDEO_REFUSED,
};
use bello_model::media::model::{MediaKind, Source, SourceKind};
use bello_model::media::seal::SealedImage;
use bello_model::peer::PeerId;
use bello_model::vocab::draft::{ActionError, LoadError};
use bello_model::vocab::fixture::IdSource;
use bello_model::vocab::{
    AudioMode, Cell, CellAudio, CellContent, CellHome, CellRef, CellState, GridSize, Item, Page,
    PageContent, Placement, VocabularyDraft,
};
use bello_model::{Id, ImageRef, Lang, Licence, LocalText, Rect, StateError};
use media_util::*;
use proptest::prelude::*;

fn en() -> Lang {
    Lang::parse("en-GB").unwrap()
}

struct Setup {
    draft: MediaLibraryDraft,
    ids: IdSource,
}

impl Setup {
    fn new(peer: u64) -> Self {
        let mut draft = MediaLibraryDraft::new(PeerId::new(peer).unwrap());
        draft.create().unwrap();
        Self {
            draft,
            ids: IdSource::new(peer),
        }
    }

    fn image_ids(&mut self) -> ImageIds {
        ImageIds {
            original: self.ids.next_id(),
            rendition: self.ids.next_id(),
            thumb: self.ids.next_id(),
        }
    }

    fn add(&mut self, image: &SealedImage, kind: SourceKind) -> ImageIds {
        let ids = self.image_ids();
        self.draft
            .add_image(ids, image, &MediaDetails::new(Source::new(kind)))
            .unwrap();
        ids
    }
}

fn refused(e: ActionError) -> Vec<&'static str> {
    match e {
        ActionError::Refused(v) => v.iter().map(|x| x.invariant).collect(),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn last_message(d: &MediaLibraryDraft) -> String {
    let frontiers = d.doc().oplog_frontiers();
    let id = frontiers.iter().next().unwrap();
    d.doc().get_change(id).unwrap().message().to_string()
}

#[test]
fn create_once() {
    let mut d = MediaLibraryDraft::new(PeerId::new(1).unwrap());
    let ids = ImageIds {
        original: Id([1; 16]),
        rendition: Id([2; 16]),
        thumb: Id([3; 16]),
    };
    let details = MediaDetails::new(Source::new(SourceKind::File));
    assert!(matches!(
        d.add_image(ids, &fake_jpeg(1), &details),
        Err(ActionError::NotCreated)
    ));
    d.create().unwrap();
    assert!(matches!(d.create(), Err(ActionError::AlreadyCreated)));
    assert!(d.model().created);
    assert_eq!(last_message(&d), r#"{"v":1,"a":"media.create"}"#);
}

#[test]
fn add_image_links_renditions_and_thumbnails() {
    let mut s = Setup::new(1);
    let jpeg = s.add(&fake_jpeg(1), SourceKind::Camera);
    let heic = s.add(&fake_heic(2), SourceKind::SymbolSet);
    let lib = s.draft.model();
    let j = &lib.items[&jpeg.original];
    assert_eq!(j.kind, MediaKind::Image);
    assert_eq!((j.width, j.height), (Some(1024), Some(768)));
    assert!(j.personal, "camera photos are personal by default");
    assert_eq!(j.rendition, None);
    assert_eq!(j.thumb, Some(jpeg.thumb));
    assert!(!lib.items.contains_key(&jpeg.rendition));
    let t = &lib.items[&jpeg.thumb];
    assert_eq!(t.derived_from, Some(jpeg.original));
    assert!(t.personal);
    let h = &lib.items[&heic.original];
    assert!(!h.personal, "symbols are not personal by default");
    assert_eq!(h.rendition, Some(heic.rendition));
    assert_eq!(lib.items[&heic.rendition].mime, "image/jpeg");
    assert!(last_message(&s.draft).contains(r#""a":"media.add""#));
    assert!(s.draft.validate(Phase::Publish).is_empty());
    // The display item for a cell: the thumbnail when it is big enough.
    assert_eq!(lib.display_item(&heic.original, 256), Some(heic.thumb));
    assert_eq!(lib.display_item(&heic.original, 1024), Some(heic.rendition));
    assert_eq!(lib.display_item(&jpeg.original, 1024), Some(jpeg.original));
}

#[test]
fn details_are_recorded() {
    let mut s = Setup::new(1);
    let ids = s.image_ids();
    let details = MediaDetails {
        source: Source {
            kind: SourceKind::SymbolSet,
            set: Some("an open symbol set".into()),
            set_item: Some("apple".into()),
            url: None,
        },
        licence: Some(Licence {
            spdx: Some("CC-BY-SA-4.0".into()),
            ..Licence::default()
        }),
        personal: Some(true),
        ai_model: None,
        alt: LocalText::new().with(en(), "A red apple"),
    };
    s.draft.add_image(ids, &fake_jpeg(3), &details).unwrap();
    let i = &s.draft.model().items[&ids.original];
    assert_eq!(i.source, details.source);
    assert_eq!(i.licence, details.licence);
    assert!(i.personal);
    assert_eq!(i.alt.get(&en()), Some("A red apple"));
    assert_eq!(s.draft.model().items[&ids.thumb].licence, details.licence);
    // An all-null licence is stored as unknown.
    let ids = s.image_ids();
    let unknown = MediaDetails {
        licence: Some(Licence::default()),
        ..MediaDetails::new(Source::new(SourceKind::File))
    };
    s.draft.add_image(ids, &fake_jpeg(4), &unknown).unwrap();
    assert_eq!(s.draft.model().items[&ids.original].licence, None);
}

#[test]
fn write_time_invariants_refuse_bad_items() {
    let mut s = Setup::new(1);
    let file = MediaDetails::new(Source::new(SourceKind::File));
    // A HEIC without a rendition.
    let mut heic = fake_heic(1);
    heic.rendition = None;
    let ids = s.image_ids();
    assert_eq!(
        refused(s.draft.add_image(ids, &heic, &file).unwrap_err()),
        vec!["media-rendition"]
    );
    // A rendition in a format platforms can't show.
    let mut bad = fake_heic(1);
    bad.rendition.as_mut().unwrap().mime = "image/gif".into();
    assert_eq!(
        refused(s.draft.add_image(ids, &bad, &file).unwrap_err()),
        vec!["media-rendition"]
    );
    // A MIME type that doesn't match the kind.
    let mut wrong = fake_jpeg(1);
    wrong.original.mime = "video/mp4".into();
    assert_eq!(
        refused(s.draft.add_image(ids, &wrong, &file).unwrap_err()),
        vec!["media-fields", "media-rendition"]
    );
    // A MediaRef whose padded length doesn't match the length.
    let mut lying = fake_jpeg(1);
    lying.original.file.len += 1000;
    assert_eq!(
        refused(s.draft.add_image(ids, &lying, &file).unwrap_err()),
        vec!["media-fields"]
    );
    // Over the size limit.
    let mut huge = fake_jpeg(1);
    huge.original.file = fake_file(1, (32 << 20) + 1);
    assert_eq!(
        refused(s.draft.add_image(ids, &huge, &file).unwrap_err()),
        vec!["media-size"]
    );
    // AI sources need a model, and only they have one.
    let ai = MediaDetails::new(Source::new(SourceKind::Ai));
    assert!(matches!(
        s.draft.add_image(ids, &fake_jpeg(1), &ai),
        Err(ActionError::InvalidArgument(_))
    ));
    let mislabelled = MediaDetails {
        ai_model: Some("example-model".into()),
        ..file.clone()
    };
    assert!(matches!(
        s.draft.add_image(ids, &fake_jpeg(1), &mislabelled),
        Err(ActionError::InvalidArgument(_))
    ));
    // Nothing was written.
    assert!(s.draft.model().items.is_empty());
    // Ids can't be reused.
    s.draft.add_image(ids, &fake_jpeg(1), &file).unwrap();
    assert!(matches!(
        s.draft.add_image(ids, &fake_jpeg(2), &file),
        Err(ActionError::IdInUse(_))
    ));
}

#[test]
fn audio_and_video() {
    let mut s = Setup::new(1);
    let rec = s.ids.next_id();
    let details = MediaDetails::new(Source::new(SourceKind::Recording));
    s.draft
        .add_audio(rec, &fake_file(5, 20_000), "audio/mp4", 1_500, &details)
        .unwrap();
    let a = &s.draft.model().items[&rec];
    assert_eq!(a.kind, MediaKind::Audio);
    assert_eq!(a.duration_ms, Some(1_500));
    assert!(a.personal, "recordings are personal by default");
    let bad = s.ids.next_id();
    assert_eq!(
        refused(
            s.draft
                .add_audio(bad, &fake_file(6, 100), "image/png", 10, &details)
                .unwrap_err()
        ),
        vec!["media-fields"]
    );
    // Speech and imported audio files are recorded too: import_audio
    // strips imported files before they reach the draft (tested in
    // media_audio).
    let speech = s.ids.next_id();
    s.draft
        .add_audio(
            speech,
            &fake_file(8, 900),
            "audio/mp4",
            600,
            &MediaDetails::new(Source::new(SourceKind::Speech)),
        )
        .unwrap();
    assert!(
        !s.draft.model().items[&speech].personal,
        "rendered speech isn't personal"
    );
    // Imported audio (a voice memo, a sound file) is personal by default,
    // like a recording; an image from a file is not.
    for (n, kind) in [
        SourceKind::File,
        SourceKind::Import,
        SourceKind::Copy,
        SourceKind::PhotoLibrary,
        SourceKind::SymbolSet,
    ]
    .into_iter()
    .enumerate()
    {
        let id = s.ids.next_id();
        s.draft
            .add_audio(
                id,
                &fake_file(9 + n as u8, 900),
                "audio/mp4",
                600,
                &MediaDetails::new(Source::new(kind)),
            )
            .unwrap();
        assert!(
            s.draft.model().items[&id].personal,
            "imported audio is personal by default"
        );
    }
    assert!(!SourceKind::File.personal_by_default(MediaKind::Image));
    assert!(SourceKind::File.personal_by_default(MediaKind::Audio));
    // The author can untick it.
    let unticked = s.ids.next_id();
    let mut details = MediaDetails::new(Source::new(SourceKind::File));
    details.personal = Some(false);
    s.draft
        .add_audio(unticked, &fake_file(20, 900), "audio/mp4", 600, &details)
        .unwrap();
    assert!(!s.draft.model().items[&unticked].personal);
    // Video is a later feature.
    let video = s.ids.next_id();
    assert!(matches!(
        s.draft.add_video(
            video,
            &fake_file(7, 5 << 20),
            "video/mp4",
            (1920, 1080),
            30_000,
            &MediaDetails::new(Source::new(SourceKind::Camera)),
        ),
        Err(ActionError::InvalidArgument(VIDEO_REFUSED))
    ));
    assert!(!s.draft.model().items.contains_key(&video));
    assert!(s.draft.validate(Phase::Publish).is_empty());
}

#[test]
fn edit_reaches_renditions_and_thumbnails() {
    let mut s = Setup::new(1);
    let ids = s.add(&fake_heic(1), SourceKind::PhotoLibrary);
    let licence = Some(Licence {
        author: Some("A parent".into()),
        ..Licence::default()
    });
    s.draft
        .edit(
            ids.original,
            MediaEdit {
                alt: LocalText::new().with(en(), "Our garden"),
                licence: licence.clone(),
                personal: false,
            },
        )
        .unwrap();
    let lib = s.draft.model();
    for id in [ids.original, ids.rendition, ids.thumb] {
        assert_eq!(lib.items[&id].licence, licence);
        assert!(!lib.items[&id].personal);
    }
    assert!(lib.items[&ids.thumb].alt.is_empty());
    assert!(last_message(&s.draft).contains("media.edit"));
    // Renditions aren't edited directly.
    let edit = MediaEdit {
        alt: LocalText::new(),
        licence: None,
        personal: true,
    };
    assert!(matches!(
        s.draft.edit(ids.thumb, edit),
        Err(ActionError::NotFound(_))
    ));
}

#[test]
fn trash_and_restore_follow_the_original() {
    let mut s = Setup::new(1);
    let ids = s.add(&fake_heic(1), SourceKind::File);
    assert!(matches!(
        s.draft.trash(&[ids.thumb]),
        Err(ActionError::InvalidArgument(_))
    ));
    s.draft.set_in_use(BTreeSet::from([ids.original]));
    assert_eq!(
        refused(s.draft.trash(&[ids.original]).unwrap_err()),
        vec!["media-references"]
    );
    s.draft.set_in_use(BTreeSet::new());
    s.draft.trash(&[ids.original]).unwrap();
    let lib = s.draft.model();
    assert!(
        [ids.original, ids.rendition, ids.thumb]
            .iter()
            .all(|id| lib.items[id].trashed)
    );
    assert!(lib.live(&ids.original).is_none());
    assert!(!lib.catalog().resolves(&ids.original, MediaKind::Image));
    s.draft.restore(&[ids.original]).unwrap();
    assert!(s.draft.model().live(&ids.thumb).is_some());
    assert!(last_message(&s.draft).contains(r#""a":"restore""#));
}

#[test]
fn approve_marks_only_ai_images() {
    let mut s = Setup::new(1);
    let photo = s.add(&fake_jpeg(1), SourceKind::Camera);
    assert!(matches!(
        s.draft.approve_ai(&[photo.original]),
        Err(ActionError::InvalidArgument(_))
    ));
    let ids = s.image_ids();
    let ai = MediaDetails {
        ai_model: Some("example-model".into()),
        ..MediaDetails::new(Source::new(SourceKind::Ai))
    };
    s.draft.add_image(ids, &fake_jpeg(2), &ai).unwrap();
    let item = &s.draft.model().items[&ids.original];
    assert!(!item.ai.as_ref().unwrap().approved);
    assert!(!item.personal);
    assert_eq!(s.draft.model().items[&ids.thumb].ai, None);
    s.draft.approve_ai(&[ids.original]).unwrap();
    assert!(
        s.draft.model().items[&ids.original]
            .ai
            .as_ref()
            .unwrap()
            .approved
    );
    assert!(last_message(&s.draft).contains("media.approve"));
}

#[test]
fn notes_travel_in_the_record() {
    let mut s = Setup::new(1);
    s.draft.set_next_note("for the farm visit");
    let ids = s.add(&fake_jpeg(1), SourceKind::Camera);
    assert!(last_message(&s.draft).contains(r#""note":"for the farm visit""#));
    assert!(last_message(&s.draft).contains(&ids.original.to_base32()));
}

#[test]
fn round_trip_merge_and_snapshot() {
    let mut a = Setup::new(1);
    let mut b = MediaLibraryDraft::new(PeerId::new(2).unwrap());
    b.import(&a.draft.export_updates(&Default::default()))
        .unwrap();
    let ia = a.add(&fake_heic(1), SourceKind::Camera);
    let mut bids = IdSource::new(2);
    let ib = ImageIds {
        original: bids.next_id(),
        rendition: bids.next_id(),
        thumb: bids.next_id(),
    };
    b.add_image(
        ib,
        &fake_jpeg(9),
        &MediaDetails::new(Source::new(SourceKind::Drawing)),
    )
    .unwrap();
    let from_a = a.draft.export_updates(&b.version());
    let from_b = b.export_updates(&a.draft.version());
    a.draft.import(&from_b).unwrap();
    b.import(&from_a).unwrap();
    assert_eq!(a.draft.model(), b.model());
    assert_eq!(a.draft.state_hash().unwrap(), b.state_hash().unwrap());
    assert!(a.draft.model().items.contains_key(&ia.thumb));
    assert!(a.draft.model().items.contains_key(&ib.original));
    assert!(a.draft.current_violations().is_empty());

    let snap = a.draft.export_snapshot();
    let c = MediaLibraryDraft::from_snapshot(PeerId::new(3).unwrap(), &snap).unwrap();
    assert_eq!(c.model(), a.draft.model());
    assert_eq!(c.state_hash().unwrap(), a.draft.state_hash().unwrap());
}

#[test]
fn snapshots_with_foreign_roots_are_refused() {
    let s = Setup::new(1);
    s.draft
        .doc()
        .get_map("pages")
        .insert("x", "not a media root")
        .unwrap();
    s.draft.doc().commit();
    let snap = s.draft.export_snapshot();
    assert!(matches!(
        MediaLibraryDraft::from_snapshot(PeerId::new(2).unwrap(), &snap),
        Err(LoadError::Invalid(StateError::UnknownRoot))
    ));
}

#[test]
fn large_imports_split_and_stay_valid() {
    // The data model's fixture: a media library of 2,000 items: 800 images,
    // each with a thumbnail and half with renditions, added as one action.
    let mut s = Setup::new(1);
    let images: Vec<_> = (0..800u32)
        .map(|n| {
            let image = if n % 2 == 0 {
                fake_heic((n % 200) as u8)
            } else {
                fake_jpeg((n % 200) as u8)
            };
            let details = MediaDetails {
                alt: LocalText::new().with(en(), format!("Picture number {n}")),
                ..MediaDetails::new(Source::new(SourceKind::SymbolSet))
            };
            (s.image_ids(), image, details)
        })
        .collect();
    let before = s.draft.version();
    s.draft.add_images("media.import", &images).unwrap();
    let items = s.draft.model().items.len();
    assert_eq!(items, 2_000);
    let updates = s.draft.export_updates(&before);
    let snapshot = s.draft.export_snapshot();
    // Every change of the action carries a part of its record.
    let mut parts = BTreeSet::new();
    let doc = s.draft.doc();
    let vv = doc.oplog_vv();
    let (peer, end) = vv.iter().next().unwrap();
    let mut counter = 0;
    while counter < *end {
        let change = doc.get_change(loro::ID::new(*peer, counter)).unwrap();
        let message = change.message().to_string();
        counter += change.len as i32;
        if message.contains("media.create") {
            continue;
        }
        assert!(message.contains("media.import"), "{message}");
        parts.insert(message[message.find("\"part\"").unwrap()..].to_string());
    }
    assert!(parts.len() > 1, "a 2,000-item import is split");
    eprintln!(
        "media fixture: {items} items, {} parts, updates {} KiB, snapshot {} KiB",
        parts.len(),
        updates.len() / 1024,
        snapshot.len() / 1024
    );
    assert!(updates.len() < 4 << 20);
    // A device that imports the changes sees a valid library.
    let mut other = MediaLibraryDraft::new(PeerId::new(2).unwrap());
    other
        .import(&s.draft.export_updates(&Default::default()))
        .unwrap();
    assert_eq!(other.model().items.len(), items);
    assert!(other.current_violations().is_empty());
}

// ----- Media references from the vocabulary -----

struct Both {
    vocab: VocabularyDraft,
    media: Setup,
    home: Id,
    ids: IdSource,
}

fn both() -> Both {
    let mut ids = IdSource::new(7);
    let home = ids.next_id();
    let mut vocab = VocabularyDraft::new(PeerId::new(7).unwrap());
    let page = Page::grid(GridSize { rows: 4, cols: 4 }, PageContent::default());
    vocab.create(home, vec![], vec![(home, page)]).unwrap();
    let media = Setup::new(8);
    vocab.set_media(media.draft.model().catalog());
    Both {
        vocab,
        media,
        home,
        ids,
    }
}

fn cell_at(n: u32, image: Option<Id>, audio: Option<Id>) -> Cell {
    Cell::new(
        Placement::Rect(Rect {
            row: 0,
            col: n,
            rows: 1,
            cols: 1,
        }),
        CellState::Visible,
        CellContent {
            label: LocalText::new().with(en(), "word"),
            image: image.map(ImageRef::new),
            audio: audio.map(|media| CellAudio {
                media,
                mode: AudioMode::After,
            }),
            ..CellContent::default()
        },
    )
}

#[test]
fn vocabulary_image_refs_must_name_media_items() {
    let mut b = both();
    let photo = b.media.add(&fake_heic(1), SourceKind::Camera);
    let rec = b.media.ids.next_id();
    b.media
        .draft
        .add_audio(
            rec,
            &fake_file(9, 900),
            "audio/mp4",
            800,
            &MediaDetails::new(Source::new(SourceKind::Recording)),
        )
        .unwrap();
    b.vocab.set_media(b.media.draft.model().catalog());
    let home = CellHome::Page(b.home);
    let at = |ids: &mut IdSource| CellRef {
        home,
        cell: ids.next_id(),
    };
    // A picture that isn't in the library.
    let e = b
        .vocab
        .add_cell(at(&mut b.ids), cell_at(0, Some(Id([9; 16])), None))
        .unwrap_err();
    assert_eq!(refused(e), vec!["media-references"]);
    // A rendition instead of the original, and a recording as a picture.
    for wrong in [photo.rendition, rec] {
        let e = b
            .vocab
            .add_cell(at(&mut b.ids), cell_at(0, Some(wrong), None))
            .unwrap_err();
        assert_eq!(refused(e), vec!["media-references"]);
    }
    // A picture as a recording.
    let e = b
        .vocab
        .add_cell(at(&mut b.ids), cell_at(0, None, Some(photo.original)))
        .unwrap_err();
    assert_eq!(refused(e), vec!["media-references"]);
    // The right kinds.
    let good = at(&mut b.ids);
    b.vocab
        .add_cell(good, cell_at(0, Some(photo.original), Some(rec)))
        .unwrap();
    assert_eq!(
        b.vocab.model().media_references(),
        BTreeSet::from([photo.original, rec])
    );
    // A scene page's background too.
    let scene = b.ids.next_id();
    let e = b
        .vocab
        .add_page(
            scene,
            Page::scene(ImageRef::new(Id([9; 16])), PageContent::default()),
        )
        .unwrap_err();
    assert_eq!(refused(e), vec!["media-references"]);
    b.vocab
        .add_page(
            scene,
            Page::scene(ImageRef::new(photo.original), PageContent::default()),
        )
        .unwrap();

    // The media library won't trash what the vocabulary uses.
    b.media.draft.set_in_use(b.vocab.model().media_references());
    assert_eq!(
        refused(b.media.draft.trash(&[photo.original]).unwrap_err()),
        vec!["media-references"]
    );
    // Once the vocabulary stops using it, it can go; a later merge that
    // trashes media still in use shows up as a violation, not a crash.
    b.vocab
        .trash(&[Item::Cell(good), Item::Page(scene)])
        .unwrap();
    b.media.draft.set_in_use(b.vocab.model().media_references());
    b.media.draft.trash(&[photo.original]).unwrap();
    b.vocab.set_media(b.media.draft.model().catalog());
    assert!(b.vocab.current_violations().is_empty());
    // Restoring the cell now would point at trashed media.
    let e = b.vocab.restore(&[Item::Cell(good)]).unwrap_err();
    assert_eq!(refused(e), vec!["media-references"]);
}

#[test]
fn without_the_library_media_references_are_not_checked() {
    let mut ids = IdSource::new(3);
    let home = ids.next_id();
    let mut vocab = VocabularyDraft::new(PeerId::new(3).unwrap());
    let page = Page::grid(GridSize { rows: 2, cols: 2 }, PageContent::default());
    vocab.create(home, vec![], vec![(home, page)]).unwrap();
    let at = CellRef {
        home: CellHome::Page(home),
        cell: ids.next_id(),
    };
    vocab
        .add_cell(at, cell_at(0, Some(Id([9; 16])), None))
        .unwrap();
    // Setting the library surfaces the dangling reference as a present
    // violation, which doesn't block unrelated edits.
    vocab.set_media(Default::default());
    assert_eq!(vocab.current_violations().len(), 1);
    let other = CellRef {
        home: CellHome::Page(home),
        cell: ids.next_id(),
    };
    vocab.add_cell(other, cell_at(1, None, None)).unwrap();
    assert_eq!(
        vocab.validate(Phase::Publish, None)[0].invariant,
        "media-references"
    );
}

// ----- Property: any sequence of actions keeps the invariants -----

#[derive(Clone, Debug)]
enum Op {
    AddJpeg(u8),
    AddHeic(u8),
    AddAi(u8),
    AddAudio(u8),
    Edit(usize, bool),
    Approve(usize),
    Trash(usize),
    Restore(usize),
    Sync,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        any::<u8>().prop_map(Op::AddJpeg),
        any::<u8>().prop_map(Op::AddHeic),
        any::<u8>().prop_map(Op::AddAi),
        any::<u8>().prop_map(Op::AddAudio),
        (any::<usize>(), any::<bool>()).prop_map(|(i, p)| Op::Edit(i, p)),
        any::<usize>().prop_map(Op::Approve),
        any::<usize>().prop_map(Op::Trash),
        any::<usize>().prop_map(Op::Restore),
        Just(Op::Sync),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn actions_keep_invariants_and_round_trip(ops in proptest::collection::vec((any::<bool>(), op()), 1..24)) {
        let mut devices = [Setup::new(1), Setup::new(2)];
        devices[1].draft = MediaLibraryDraft::new(PeerId::new(2).unwrap());
        let init = devices[0].draft.export_updates(&Default::default());
        devices[1].draft.import(&init).unwrap();
        let mut originals: Vec<Id> = Vec::new();
        for (which, op) in ops {
            let s = &mut devices[usize::from(which)];
            let pick = |i: usize| originals.get(i % originals.len().max(1)).copied();
            let result = match op {
                Op::AddJpeg(n) | Op::AddHeic(n) | Op::AddAi(n) => {
                    let ids = s.image_ids();
                    let (image, details) = match op {
                        Op::AddJpeg(_) => (fake_jpeg(n), MediaDetails::new(Source::new(SourceKind::Camera))),
                        Op::AddHeic(_) => (fake_heic(n), MediaDetails::new(Source::new(SourceKind::File))),
                        _ => (fake_jpeg(n), MediaDetails {
                            ai_model: Some("example-model".into()),
                            ..MediaDetails::new(Source::new(SourceKind::Ai))
                        }),
                    };
                    originals.push(ids.original);
                    s.draft.add_image(ids, &image, &details)
                }
                Op::AddAudio(n) => {
                    let id = s.ids.next_id();
                    originals.push(id);
                    s.draft.add_audio(id, &fake_file(n, 500), "audio/mp4", 300,
                        &MediaDetails::new(Source::new(SourceKind::Speech)))
                }
                Op::Edit(i, personal) => match pick(i) {
                    Some(id) => s.draft.edit(id, MediaEdit { alt: LocalText::new(), licence: None, personal }),
                    None => Ok(()),
                },
                Op::Approve(i) => pick(i).map_or(Ok(()), |id| s.draft.approve_ai(&[id])),
                Op::Trash(i) => pick(i).map_or(Ok(()), |id| s.draft.trash(&[id])),
                Op::Restore(i) => pick(i).map_or(Ok(()), |id| s.draft.restore(&[id])),
                Op::Sync => {
                    let [a, b] = &mut devices;
                    let to_b = a.draft.export_updates(&b.draft.version());
                    let to_a = b.draft.export_updates(&a.draft.version());
                    a.draft.import(&to_a).unwrap();
                    b.draft.import(&to_b).unwrap();
                    Ok(())
                }
            };
            // Refusals are fine (unknown ids on the other device, approving
            // a non-AI item); refusals for invariants never happen for these
            // well-formed actions.
            if let Err(ActionError::Refused(v)) = &result {
                prop_assert!(false, "refused: {v:?}");
            }
            for d in &devices {
                prop_assert!(d.draft.current_violations().is_empty(), "{:?}", d.draft.current_violations());
                // What was written reads back as the model.
                let reread = bello_model::media::read::read(d.draft.doc()).unwrap();
                prop_assert_eq!(&reread, d.draft.model());
            }
        }
        let [a, b] = &mut devices;
        let to_b = a.draft.export_updates(&b.draft.version());
        let to_a = b.draft.export_updates(&a.draft.version());
        a.draft.import(&to_a).unwrap();
        b.draft.import(&to_b).unwrap();
        prop_assert_eq!(a.draft.model(), b.draft.model());
        prop_assert_eq!(a.draft.state_hash().unwrap(), b.draft.state_hash().unwrap());
    }
}

#[test]
fn large_actions_leave_items_out_of_their_record() {
    let mut s = Setup::new(1);
    let images: Vec<_> = (0..800u32)
        .map(|n| {
            (
                s.image_ids(),
                fake_jpeg((n % 200) as u8),
                MediaDetails::new(Source::new(SourceKind::SymbolSet)),
            )
        })
        .collect();
    s.draft.add_images("media.import", &images).unwrap();
    let originals: Vec<Id> = images.iter().map(|(ids, _, _)| ids.original).collect();
    let before = s.draft.version();
    s.draft.trash(&originals).unwrap();
    let updates = s.draft.export_updates(&before);
    assert!(
        updates.len() < 200 * 1024,
        "trashing 800 images took {} KiB",
        updates.len() / 1024
    );
    assert!(!last_message(&s.draft).contains("items"));
    let before = s.draft.version();
    s.draft.restore(&originals[..2]).unwrap();
    assert!(last_message(&s.draft).contains(&originals[0].to_base32()));
    assert!(s.draft.export_updates(&before).len() < 4096);
}

#[test]
fn a_publish_refers_only_to_live_originals() {
    struct Anyone;
    impl bello_model::media::ApprovalAuthority for Anyone {
        fn could_publish(&self, _: &bello_model::media::ApprovalChange) -> bool {
            true
        }
    }
    let mut s = Setup::new(1);
    let ids = s.add(&fake_heic(1), SourceKind::File);
    assert!(
        s.draft
            .publish_check(&BTreeSet::from([ids.original]), &Anyone)
            .is_empty()
    );
    let v = s
        .draft
        .publish_check(&BTreeSet::from([ids.thumb, Id([9; 16])]), &Anyone);
    let names: Vec<_> = v.iter().map(|x| x.invariant).collect();
    assert_eq!(names, vec!["media-references", "media-references"]);
}

#[test]
fn publishing_without_the_library_fails_media_references() {
    let mut ids = IdSource::new(3);
    let home = ids.next_id();
    let mut vocab = VocabularyDraft::new(PeerId::new(3).unwrap());
    let page = Page::grid(GridSize { rows: 2, cols: 2 }, PageContent::default());
    vocab.create(home, vec![], vec![(home, page)]).unwrap();
    let at = CellRef {
        home: CellHome::Page(home),
        cell: ids.next_id(),
    };
    vocab
        .add_cell(at, cell_at(0, Some(Id([9; 16])), None))
        .unwrap();
    assert!(vocab.validate(Phase::Write, None).is_empty());
    let p = vocab.validate(Phase::Publish, None);
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].invariant, "media-references");
}
