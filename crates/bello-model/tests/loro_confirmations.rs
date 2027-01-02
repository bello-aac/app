// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Loro 1.21.4 behaviour the data model relies on, confirmed by test (data
//! model, "How the core uses Loro" and "Peer binding and attribution").
//! A Loro upgrade that changes any of these fails here first.

use bello_model::crdt::{NO_CHANGE_MERGING, configure, new_doc};
use bello_model::peer::PeerId;
use loro::{ExportMode, ID, IdSpan, LoroDoc, LoroError};

fn three_commits(doc: &LoroDoc, message: &str) {
    for i in 0..3 {
        doc.set_next_commit_message(message);
        doc.get_map("m").insert(&format!("k{i}"), 1).unwrap();
        doc.commit();
    }
}

#[test]
fn only_a_negative_interval_stops_local_change_merging() {
    for (interval, changes) in [(1000, 1), (0, 1), (NO_CHANGE_MERGING, 3)] {
        let doc = LoroDoc::new();
        doc.set_peer_id(7).unwrap();
        doc.set_record_timestamp(true);
        doc.set_change_merge_interval(interval);
        three_commits(&doc, "same");
        assert_eq!(doc.len_changes(), changes, "interval {interval}");
    }
    // Different messages never merge, whatever the interval.
    let doc = LoroDoc::new();
    doc.set_peer_id(7).unwrap();
    for i in 0..3 {
        doc.set_next_commit_message(&format!("m{i}"));
        doc.get_map("m").insert("k", i).unwrap();
        doc.commit();
    }
    assert_eq!(doc.len_changes(), 3);
}

/// Three commits with the same message, at the given timestamps.
fn timed_commits(peer: u64, times: [i64; 3]) -> LoroDoc {
    let doc = LoroDoc::new();
    doc.set_peer_id(peer).unwrap();
    doc.set_change_merge_interval(NO_CHANGE_MERGING);
    for (i, t) in times.into_iter().enumerate() {
        doc.set_next_commit_message("same");
        doc.set_next_commit_timestamp(t);
        doc.get_map("m").insert(&format!("k{i}"), 1).unwrap();
        doc.commit();
    }
    assert_eq!(doc.len_changes(), 3);
    doc
}

#[test]
fn imported_changes_merge_when_message_and_second_match() {
    // On import Loro merges a peer's consecutive changes with the same
    // message and the same timestamp second, whatever the receiver's
    // interval. Nothing is lost: every operation and ID span is kept.
    let doc = timed_commits(7, [1_000, 1_000, 1_000]);
    let receiver = new_doc(PeerId::new(8).unwrap());
    receiver
        .import(&doc.export(ExportMode::all_updates()).unwrap())
        .unwrap();
    assert_eq!(receiver.len_changes(), 1);
    assert_eq!(receiver.oplog_vv(), doc.oplog_vv());
    // A span inside the merged change still exports exactly.
    let one = receiver
        .export(ExportMode::updates_in_range(vec![IdSpan::new(7, 1, 2)]))
        .unwrap();
    let meta = LoroDoc::decode_import_blob_meta(&one, true).unwrap();
    assert_eq!(meta.change_num, 1);
    // One second apart, they stay apart.
    let apart = timed_commits(9, [1_000, 1_001, 1_002]);
    let receiver = new_doc(PeerId::new(10).unwrap());
    receiver
        .import(&apart.export(ExportMode::all_updates()).unwrap())
        .unwrap();
    assert_eq!(receiver.len_changes(), 3);
    // A snapshot keeps the changes as stored.
    let snapshot = LoroDoc::new();
    configure(&snapshot);
    snapshot
        .import(&doc.export(ExportMode::Snapshot).unwrap())
        .unwrap();
    assert_eq!(snapshot.len_changes(), 3);
    // Distinct messages keep changes apart on import too.
    let distinct = new_doc(PeerId::new(11).unwrap());
    for i in 0..3 {
        distinct.set_next_commit_message(&format!("m{i}"));
        distinct.set_next_commit_timestamp(1_000);
        distinct.get_map("m").insert("k", i).unwrap();
        distinct.commit();
    }
    let receiver = new_doc(PeerId::new(12).unwrap());
    receiver
        .import(&distinct.export(ExportMode::all_updates()).unwrap())
        .unwrap();
    assert_eq!(receiver.len_changes(), 3);
    assert_eq!(receiver.get_change(ID::new(11, 1)).unwrap().message(), "m1");
}

#[test]
fn roots_sharing_a_name_depend_on_import_order() {
    // A map root and a list root both named "pages": which one get_value
    // shows depends on import order, so the deep value is only defined when
    // every root name has one kind. check_roots refuses such a document.
    use bello_model::DocumentType;
    use bello_model::crdt::{check_roots, document_roots};
    let a = new_doc(PeerId::new(1).unwrap());
    a.get_map("pages").insert("x", 1).unwrap();
    a.commit();
    let b = new_doc(PeerId::new(2).unwrap());
    b.get_list("pages").push(1).unwrap();
    b.commit();
    let (ua, ub) = (
        a.export(ExportMode::all_updates()).unwrap(),
        b.export(ExportMode::all_updates()).unwrap(),
    );
    let walk = |first: &[u8], second: &[u8]| {
        let d = new_doc(PeerId::new(3).unwrap());
        d.import(first).unwrap();
        d.import(second).unwrap();
        assert_eq!(
            check_roots(&d, DocumentType::Vocabulary),
            Err(bello_model::StateError::RootKind)
        );
        document_roots(&d, DocumentType::Vocabulary).and_then(|r| r.state_hash())
    };
    assert_ne!(walk(&ua, &ub).is_ok(), walk(&ub, &ua).is_ok());
    // Loro's mergeable child containers live under synthetic roots that
    // get_value hides; check_roots still sees them.
    let m = new_doc(PeerId::new(4).unwrap());
    m.get_map("pages")
        .ensure_mergeable_map("x")
        .unwrap()
        .insert("k", 1)
        .unwrap();
    m.commit();
    assert_eq!(m.get_value().as_map().unwrap().len(), 1);
    assert_eq!(
        check_roots(&m, DocumentType::Vocabulary),
        Err(bello_model::StateError::UnknownRoot)
    );
}

#[test]
fn a_large_commit_is_stored_as_several_changes() {
    // Loro stores a commit whose operations exceed its 4 KiB block size as
    // several consecutive changes with the same message. Commits, not
    // changes, are the unit the core splits and seals, tracked by ID span.
    let doc = new_doc(PeerId::new(11).unwrap());
    doc.set_next_commit_message("big");
    let m = doc.get_map("m");
    for i in 0..2_000 {
        m.insert(&format!("key {i}"), "a value of some length")
            .unwrap();
    }
    doc.commit();
    assert!(doc.len_changes() > 1);
    let first = doc.get_change(ID::new(11, 0)).unwrap();
    let next = doc.get_change(ID::new(11, first.len as i32)).unwrap();
    assert_eq!(first.message(), "big");
    assert_eq!(next.message(), "big");
}

#[test]
fn reserved_peer_ids() {
    let doc = LoroDoc::new();
    assert!(matches!(
        doc.set_peer_id(u64::MAX),
        Err(LoroError::InvalidPeerID)
    ));
    // u64::MAX - 2 is accepted by set_peer_id but used internally as a
    // placeholder element id in movable-list import; Bello reserves it.
    assert!(doc.set_peer_id(u64::MAX - 2).is_ok());
    assert!(bello_model::peer::is_reserved(u64::MAX - 2));
}

#[test]
fn roots_are_created_on_access() {
    let doc = LoroDoc::new();
    let _ = doc.get_map("accessed");
    let _ = doc.get_text("accessed_text");
    let value = doc.get_value();
    let roots = value.as_map().unwrap();
    assert!(roots.contains_key("accessed") && roots.contains_key("accessed_text"));
    // get_container with a root id creates the root too, and has_container
    // is true for every root id.
    let id = loro::ContainerID::new_root("never", loro::ContainerType::Map);
    assert!(doc.has_container(&id));
    assert!(doc.get_container(id).is_some());
    assert!(doc.get_value().as_map().unwrap().contains_key("never"));
    // A snapshot carries empty roots; an update export carries only roots
    // with operations.
    doc.get_map("real").insert("a", 1).unwrap();
    doc.commit();
    let from_snapshot = LoroDoc::new();
    from_snapshot
        .import(&doc.export(ExportMode::Snapshot).unwrap())
        .unwrap();
    let from_updates = LoroDoc::new();
    from_updates
        .import(&doc.export(ExportMode::all_updates()).unwrap())
        .unwrap();
    let snap = from_snapshot.get_value();
    let upd = from_updates.get_value();
    assert!(snap.as_map().unwrap().contains_key("accessed_text"));
    assert!(!upd.as_map().unwrap().contains_key("accessed_text"));
    assert_eq!(upd.as_map().unwrap().len(), 1);
}

/// The Lamport value of the operation `id` in `doc`.
fn lamport_at(doc: &LoroDoc, id: ID) -> u32 {
    let change = doc.get_change(id).unwrap();
    change.lamport + (id.counter - change.id.counter) as u32
}

#[test]
fn lamport_values_are_recomputed_on_import() {
    // Chunk D4 (peer binding check 3): Loro ignores the Lamport value an
    // update blob carries and recomputes it from the change's dependencies,
    // whether the change applies at once or waits for a dependency first.
    // A blob with an inflated value is made with export_pending_updates,
    // which keeps a parked change's value as given.
    let a = new_doc(PeerId::new(1).unwrap());
    a.get_map("m").insert("a", 1).unwrap();
    a.commit();
    let first = a.export(ExportMode::all_updates()).unwrap();
    let before = a.oplog_vv();
    a.get_map("m").insert("b", 2).unwrap();
    a.commit();
    let mut json = a.export_json_updates(&before, &a.oplog_vv()).unwrap();
    json.changes[0].lamport = 1_000_000;
    let holder = new_doc(PeerId::new(2).unwrap());
    holder.import_json_updates(json).unwrap();
    let inflated = holder.export_pending_updates().unwrap().unwrap();

    let direct = new_doc(PeerId::new(3).unwrap());
    direct.import(&first).unwrap();
    direct.import(&inflated).unwrap();
    assert_eq!(lamport_at(&direct, ID::new(1, 1)), 1);

    let parked = new_doc(PeerId::new(4).unwrap());
    assert!(parked.import(&inflated).unwrap().pending.is_some());
    parked.import(&first).unwrap();
    assert_eq!(lamport_at(&parked, ID::new(1, 1)), 1);

    // The batch imports, in either order.
    for blobs in [
        vec![first.clone(), inflated.clone()],
        vec![inflated.clone(), first.clone()],
    ] {
        let batch = new_doc(PeerId::new(5).unwrap());
        batch.import_batch(&blobs).unwrap();
        assert_eq!(lamport_at(&batch, ID::new(1, 1)), 1);
        let detailed = new_doc(PeerId::new(6).unwrap());
        let d = detailed.import_batch_detailed(&blobs).unwrap();
        assert!(d.rollback_error.is_none());
        assert_eq!(lamport_at(&detailed, ID::new(1, 1)), 1);
    }
}

#[test]
fn blob_metadata_lists_spans_and_outside_dependencies() {
    // Chunk D4 reads an envelope's spans and the changes it depends on
    // outside itself from decode_import_blob_meta, before importing:
    // partial_start_vv and partial_end_vv bound each peer's span, and
    // start_frontiers lists every dependency outside those spans. A hole
    // inside a peer's span is not listed; an import then leaves the rest
    // pending.
    let a = new_doc(PeerId::new(1).unwrap());
    for i in 0..3 {
        a.set_next_commit_message(&format!("m{i}"));
        a.get_map("m").insert(&format!("k{i}"), i).unwrap();
        a.commit();
    }
    let b = new_doc(PeerId::new(2).unwrap());
    b.import(&a.export(ExportMode::all_updates()).unwrap())
        .unwrap();
    b.get_map("m").insert("x", 1).unwrap();
    b.commit();
    let tail = a
        .export(ExportMode::updates_in_range(vec![IdSpan::new(1, 1, 3)]))
        .unwrap();
    let meta = LoroDoc::decode_import_blob_meta(&tail, true).unwrap();
    assert_eq!(meta.partial_start_vv.get(&1), Some(&1));
    assert_eq!(meta.partial_end_vv.get(&1), Some(&3));
    assert_eq!(
        meta.start_frontiers.iter().collect::<Vec<_>>(),
        vec![ID::new(1, 0)]
    );
    let cross = b
        .export(ExportMode::updates_in_range(vec![IdSpan::new(2, 0, 1)]))
        .unwrap();
    let meta = LoroDoc::decode_import_blob_meta(&cross, true).unwrap();
    assert_eq!(
        meta.start_frontiers.iter().collect::<Vec<_>>(),
        vec![ID::new(1, 2)]
    );

    let gap = a
        .export(ExportMode::updates_in_range(vec![
            IdSpan::new(1, 0, 1),
            IdSpan::new(1, 2, 3),
        ]))
        .unwrap();
    let meta = LoroDoc::decode_import_blob_meta(&gap, true).unwrap();
    assert_eq!(meta.partial_start_vv.get(&1), Some(&0));
    assert_eq!(meta.partial_end_vv.get(&1), Some(&3));
    assert!(meta.start_frontiers.is_empty());
    let c = new_doc(PeerId::new(3).unwrap());
    let status = c.import(&gap).unwrap();
    assert!(status.pending.is_some());
    assert_eq!(c.oplog_vv().get(&1), Some(&1));
}
