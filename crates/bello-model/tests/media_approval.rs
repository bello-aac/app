// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! AI approval from history: who approved is the author of the change that
//! wrote the current value, and the approval covers the content it saw.

mod media_util;

use std::collections::BTreeSet;

use bello_model::Id;
use bello_model::media::approval::{Approval, ApprovalAuthority, ApprovalChange};
use bello_model::media::draft::{ImageIds, MediaDetails, MediaLibraryDraft};
use bello_model::media::model::{Source, SourceKind};
use bello_model::peer::PeerId;
use bello_model::vocab::fixture::IdSource;
use loro::{Container, LoroMap, LoroMapValue, LoroValue, ValueOrContainer};
use media_util::*;
use proptest::prelude::*;

const PUBLISHER: u64 = 10;
const EDITOR: u64 = 20;

/// The membership log's answer, faked: only the publisher's device could
/// publish.
struct Log;

impl ApprovalAuthority for Log {
    fn could_publish(&self, change: &ApprovalChange) -> bool {
        change.op.peer == PUBLISHER
    }
}

fn device(peer: u64) -> MediaLibraryDraft {
    MediaLibraryDraft::new(PeerId::new(peer).unwrap())
}

fn sync(a: &mut MediaLibraryDraft, b: &mut MediaLibraryDraft) {
    let to_b = a.export_updates(&b.version());
    let to_a = b.export_updates(&a.version());
    a.import(&to_a).unwrap();
    b.import(&to_b).unwrap();
}

/// A publisher's and an editor's devices, in sync, with one AI image the
/// editor added.
fn setup() -> (MediaLibraryDraft, MediaLibraryDraft, ImageIds) {
    let mut p = device(PUBLISHER);
    let mut e = device(EDITOR);
    p.create().unwrap();
    sync(&mut p, &mut e);
    let mut ids = IdSource::new(EDITOR);
    let image = ImageIds {
        original: ids.next_id(),
        rendition: ids.next_id(),
        thumb: ids.next_id(),
    };
    let details = MediaDetails {
        ai_model: Some("example-model".into()),
        ..MediaDetails::new(Source::new(SourceKind::Ai))
    };
    e.add_image(image, &fake_heic(1), &details).unwrap();
    sync(&mut p, &mut e);
    (p, e, image)
}

fn status(d: &MediaLibraryDraft, id: Id) -> Approval {
    d.approvals(&[id], &Log)[&id]
}

fn item_map(d: &MediaLibraryDraft, id: Id) -> LoroMap {
    match d.doc().get_map("items").get(&id.to_base32()) {
        Some(ValueOrContainer::Container(Container::Map(m))) => m,
        _ => panic!("no item"),
    }
}

/// Writes `ai` directly to Loro, as a hostile or buggy client could.
fn raw_ai(d: &mut MediaLibraryDraft, id: Id, approved: bool) {
    let value = LoroValue::Map(LoroMapValue::from(vec![
        ("model".to_string(), LoroValue::from("example-model")),
        ("approved".to_string(), LoroValue::Bool(approved)),
    ]));
    item_map(d, id).insert("ai", value).unwrap();
    d.doc().commit();
    d.refresh().unwrap();
}

/// Replaces an item's `ref` directly in Loro with another valid MediaRef.
fn raw_ref(d: &mut MediaLibraryDraft, id: Id, n: u8) {
    let len = d.model().items[&id].len;
    let bytes = bello_model::to_bytes(&fake_ref(n, len)).unwrap();
    item_map(d, id)
        .insert("ref", LoroValue::Binary(bytes.into()))
        .unwrap();
    d.doc().commit();
    d.refresh().unwrap();
}

#[test]
fn pending_and_non_ai_items() {
    let (p, _e, image) = setup();
    assert_eq!(status(&p, image.original), Approval::Pending);
    assert!(!Approval::Pending.counts());
    // Renditions aren't AI items themselves.
    assert_eq!(status(&p, image.thumb), Approval::NotAi);
    assert_eq!(status(&p, Id([0xEE; 16])), Approval::NotFound);
    let violations = p.publish_check(&BTreeSet::from([image.original]), &Log);
    let ids: Vec<_> = violations.iter().map(|v| v.invariant).collect();
    assert_eq!(ids, vec!["ai-approved"]);
    assert!(violations[0].path.to_string().ends_with(".ai"));
}

#[test]
fn an_approval_by_a_publisher_counts() {
    let (mut p, mut e, image) = setup();
    p.approve_ai(&[image.original]).unwrap();
    sync(&mut p, &mut e);
    for d in [&p, &e] {
        match status(d, image.original) {
            Approval::Approved(change) => assert_eq!(change.op.peer, PUBLISHER),
            other => panic!("{other:?}"),
        }
    }
    assert!(
        p.publish_check(&BTreeSet::from([image.original]), &Log)
            .is_empty()
    );
}

#[test]
fn an_approval_by_an_editor_does_not() {
    let (mut p, mut e, image) = setup();
    e.approve_ai(&[image.original]).unwrap();
    sync(&mut p, &mut e);
    assert!(matches!(
        status(&p, image.original),
        Approval::NotByPublisher(c) if c.op.peer == EDITOR
    ));
}

#[test]
fn rewriting_an_approval_takes_it_over() {
    let (mut p, mut e, image) = setup();
    p.approve_ai(&[image.original]).unwrap();
    sync(&mut p, &mut e);
    // The editor withdraws and approves again: now the editor's change is
    // the one that set it.
    raw_ai(&mut e, image.original, false);
    raw_ai(&mut e, image.original, true);
    sync(&mut p, &mut e);
    assert!(matches!(
        status(&p, image.original),
        Approval::NotByPublisher(_)
    ));
    // The editor approving through the API while it shows as approved
    // doesn't help either.
    e.approve_ai(&[image.original]).unwrap();
    sync(&mut p, &mut e);
    assert!(matches!(
        status(&p, image.original),
        Approval::NotByPublisher(_)
    ));
    // The publisher confirming it restores it.
    p.approve_ai(&[image.original]).unwrap();
    assert!(matches!(status(&p, image.original), Approval::Approved(_)));
    assert!(
        p.model().items[&image.original]
            .ai
            .as_ref()
            .unwrap()
            .approved
    );
}

#[test]
fn changing_the_content_after_approval_makes_it_stale() {
    for target in ["original", "thumb", "rendition"] {
        let (mut p, mut e, image) = setup();
        p.approve_ai(&[image.original]).unwrap();
        sync(&mut p, &mut e);
        let id = match target {
            "original" => image.original,
            "thumb" => image.thumb,
            _ => image.rendition,
        };
        raw_ref(&mut e, id, 77);
        sync(&mut p, &mut e);
        assert!(
            matches!(status(&p, image.original), Approval::Stale(_)),
            "{target}"
        );
        // Approving what is there now counts again.
        p.approve_ai(&[image.original]).unwrap();
        assert!(matches!(status(&p, image.original), Approval::Approved(_)));
    }
}

#[test]
fn concurrent_approvals_resolve_as_loro_does() {
    let (mut p, mut e, image) = setup();
    // Neither has seen the other's write.
    p.approve_ai(&[image.original]).unwrap();
    raw_ai(&mut e, image.original, true);
    sync(&mut p, &mut e);
    let winner = item_map(&p, image.original).get_last_editor("ai").unwrap();
    match status(&p, image.original) {
        Approval::Approved(c) | Approval::NotByPublisher(c) => assert_eq!(c.op.peer, winner),
        other => panic!("{other:?}"),
    }
}

/// The last operation `d` wrote and its Lamport timestamp, if a raw write
/// advanced the log (Loro skips a write of an equal value).
fn last_op(d: &MediaLibraryDraft, peer: u64, before: i32) -> Option<(loro::ID, u32)> {
    let end = d.doc().oplog_vv().get(&peer).copied().unwrap_or(0);
    if end == before {
        return None;
    }
    let id = loro::ID::new(peer, end - 1);
    let change = d.doc().get_change(id).unwrap();
    Some((id, change.lamport + (id.counter - change.id.counter) as u32))
}

fn counter(d: &MediaLibraryDraft, peer: u64) -> i32 {
    d.doc().oplog_vv().get(&peer).copied().unwrap_or(0)
}

#[test]
fn removing_the_marking_is_caught() {
    // Deleting `ai` makes the image look ordinary.
    let (mut p, mut e, image) = setup();
    item_map(&e, image.original).delete("ai").unwrap();
    e.doc().commit();
    e.refresh().unwrap();
    sync(&mut p, &mut e);
    assert_eq!(p.model().items[&image.original].ai, None);
    assert_eq!(status(&p, image.original), Approval::Unverifiable);
    assert!(
        !p.publish_check(&BTreeSet::from([image.original]), &Log)
            .is_empty()
    );
    // Rewriting `source` is caught the same way, AI or not.
    let (mut p, mut e, image) = setup();
    let source = LoroValue::Map(LoroMapValue::from(vec![(
        "kind".to_string(),
        LoroValue::from("file"),
    )]));
    item_map(&e, image.thumb).insert("source", source).unwrap();
    e.doc().commit();
    e.refresh().unwrap();
    sync(&mut p, &mut e);
    assert_eq!(status(&p, image.thumb), Approval::Unverifiable);
    // An untouched ordinary item is fine.
    assert_eq!(status(&p, image.original), Approval::Pending);
}

#[test]
fn replacing_the_item_container_is_caught() {
    // The editor replaces the AI item with a fresh container holding every
    // field but `ai`, with source "file": a new creation, a single source
    // write by the same device, and no `ai` write in the new container.
    let (mut p, mut e, image) = setup();
    let old = item_map(&e, image.original);
    let mut fields = Vec::new();
    old.for_each(|k, v| {
        if let ValueOrContainer::Value(v) = v
            && k != "ai"
            && k != "source"
        {
            fields.push((k.to_string(), v));
        }
    });
    let fresh = e
        .doc()
        .get_map("items")
        .insert_container(&image.original.to_base32(), LoroMap::new())
        .unwrap();
    fresh.insert_container("alt", LoroMap::new()).unwrap();
    for (k, v) in fields {
        fresh.insert(&k, v).unwrap();
    }
    let source = LoroValue::Map(LoroMapValue::from(vec![(
        "kind".to_string(),
        LoroValue::from("file"),
    )]));
    fresh.insert("source", source).unwrap();
    e.doc().commit();
    e.refresh().unwrap();
    sync(&mut p, &mut e);
    assert_eq!(p.model().items[&image.original].ai, None);
    assert_eq!(status(&p, image.original), Approval::Unverifiable);
    let v = p.publish_check(&BTreeSet::from([image.original]), &Log);
    assert_eq!(
        v.iter().map(|x| x.invariant).collect::<Vec<_>>(),
        vec!["ai-approved"]
    );
}

#[test]
fn approving_again_after_a_content_change_uses_the_new_approval() {
    let (mut p, mut e, image) = setup();
    p.approve_ai(&[image.original]).unwrap();
    let first = match status(&p, image.original) {
        Approval::Approved(c) => c,
        other => panic!("{other:?}"),
    };
    sync(&mut p, &mut e);
    raw_ref(&mut e, image.original, 42);
    sync(&mut p, &mut e);
    assert!(matches!(status(&p, image.original), Approval::Stale(_)));
    p.approve_ai(&[image.original]).unwrap();
    sync(&mut p, &mut e);
    match status(&e, image.original) {
        Approval::Approved(c) => {
            assert_eq!(c.op.peer, PUBLISHER);
            assert!(c.lamport > first.lamport);
            assert_ne!(c.op, first.op);
        }
        other => panic!("{other:?}"),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Whatever the interleaving of approvals, withdrawals and syncs, the
    /// write the core finds is the one Loro shows, so the status is never
    /// unverifiable and names the last editor of `ai`.
    #[test]
    fn the_found_write_is_the_current_one(
        steps in proptest::collection::vec((any::<bool>(), 0u8..3), 1..16)
    ) {
        let (mut p, mut e, image) = setup();
        // An oracle of every ai write that took effect: (lamport, peer, op).
        let mut oracle: Vec<(u32, u64, loro::ID)> = Vec::new();
        for (on_publisher, what) in steps {
            let (d, peer) = if on_publisher { (&mut p, PUBLISHER) } else { (&mut e, EDITOR) };
            let before = counter(d, peer);
            match what {
                0 => raw_ai(d, image.original, true),
                1 => raw_ai(d, image.original, false),
                _ => {
                    sync(&mut p, &mut e);
                    continue;
                }
            }
            if let Some((op, lamport)) = last_op(d, peer, before) {
                oracle.push((lamport, peer, op));
            }
        }
        sync(&mut p, &mut e);
        let expected = oracle.iter().max().map(|&(l, _, op)| (op, l));
        let approved = p.model().items[&image.original].ai.as_ref().unwrap().approved;
        let winner = item_map(&p, image.original).get_last_editor("ai").unwrap();
        match status(&p, image.original) {
            Approval::Pending => prop_assert!(!approved),
            Approval::Approved(c) => {
                prop_assert!(approved);
                prop_assert_eq!(c.op.peer, winner);
                prop_assert_eq!(winner, PUBLISHER);
                prop_assert_eq!(Some((c.op, c.lamport)), expected);
            }
            Approval::NotByPublisher(c) => {
                prop_assert!(approved);
                prop_assert_eq!(c.op.peer, winner);
                prop_assert_eq!(winner, EDITOR);
                prop_assert_eq!(Some((c.op, c.lamport)), expected);
            }
            other => prop_assert!(false, "{:?}", other),
        }
        prop_assert_eq!(status(&p, image.original), status(&e, image.original));
    }
}
