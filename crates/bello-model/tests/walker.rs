// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The walker from a Loro document to its deep value and state hash, and
//! the container-kind check on snapshot import.

mod common;

use bello_model::crdt::{document_roots, new_doc, state_hash};
use bello_model::peer::PeerId;
use bello_model::vocab::{LoadError, ReadErrorKind, VocabularyDraft};
use bello_model::{DeepValue, DocumentType, StateError};
use common::*;
use loro::{
    ExportMode, LoroCounter, LoroDoc, LoroList, LoroMap, LoroMovableList, LoroText, LoroTree,
    LoroValue, ToJson, VersionVector,
};

/// Converts Loro's own deep value, for documents without text or counter
/// containers, to compare with the walker.
fn from_loro(v: &LoroValue) -> DeepValue {
    match v {
        LoroValue::Null => DeepValue::Null,
        LoroValue::Bool(b) => DeepValue::Bool(*b),
        LoroValue::Double(d) => DeepValue::Double(*d),
        LoroValue::I64(n) => DeepValue::I64(*n),
        LoroValue::Binary(b) => DeepValue::Binary(b.to_vec()),
        LoroValue::String(s) => DeepValue::String(s.to_string()),
        LoroValue::List(l) => DeepValue::List(l.iter().map(from_loro).collect()),
        LoroValue::Map(m) => DeepValue::Map(
            m.iter()
                .map(|(k, v)| (k.to_string(), from_loro(v)))
                .collect(),
        ),
        LoroValue::Container(_) => unreachable!("deep values hold no container ids"),
    }
}

#[test]
fn walking_matches_loros_deep_value_for_supported_containers() {
    let mut s = Setup::new(51);
    for i in 0..5 {
        s.add_word(&format!("w{i}"), rect(i % 4, i));
    }
    s.draft.reorder_page(s.home, 0).unwrap();
    let roots = document_roots(s.draft.doc(), DocumentType::Vocabulary).unwrap();
    let DeepValue::Map(loro_roots) = from_loro(&s.draft.doc().get_deep_value()) else {
        panic!()
    };
    assert_eq!(roots.roots, loro_roots);
}

#[test]
fn depth_limit_stops_at_level_17() {
    // The root map is level 1 and each root container level 2, so a root
    // holding 14 nested maps reaches level 16.
    fn nested(depth: usize) -> LoroDoc {
        let doc = new_doc(PeerId::new(1).unwrap());
        let mut m = doc.get_map("pages");
        for _ in 0..depth {
            m = m.insert_container("x", LoroMap::new()).unwrap();
        }
        doc.commit();
        doc
    }
    let ok = nested(14);
    let roots = document_roots(&ok, DocumentType::Vocabulary).unwrap();
    assert_eq!(roots.deep_value().unwrap().depth(), 16);
    assert!(roots.state_hash().is_ok());
    let deep = nested(15);
    assert_eq!(
        document_roots(&deep, DocumentType::Vocabulary),
        Err(StateError::TooDeep)
    );
    // Plain nested values count the same way.
    let doc = new_doc(PeerId::new(1).unwrap());
    let mut v = LoroValue::Null;
    for _ in 0..15 {
        v = LoroValue::from(vec![v]);
    }
    doc.get_map("pages").insert("x", v.clone()).unwrap();
    doc.commit();
    assert_eq!(
        document_roots(&doc, DocumentType::Vocabulary),
        Err(StateError::TooDeep)
    );
    let doc = new_doc(PeerId::new(1).unwrap());
    let LoroValue::List(inner) = v else { panic!() };
    doc.get_map("pages").insert("x", inner[0].clone()).unwrap();
    doc.commit();
    assert!(document_roots(&doc, DocumentType::Vocabulary).is_ok());
}

#[test]
fn unsupported_containers_are_reported_not_flattened() {
    let doc = new_doc(PeerId::new(1).unwrap());
    let pages = doc.get_map("pages");
    pages
        .insert_container("t", LoroText::new())
        .unwrap()
        .insert(0, "hi")
        .unwrap();
    pages
        .insert_container("c", LoroCounter::new())
        .unwrap()
        .increment(1.0)
        .unwrap();
    pages.insert_container("tree", LoroTree::new()).unwrap();
    doc.commit();
    let roots = document_roots(&doc, DocumentType::Vocabulary).unwrap();
    let DeepValue::Map(p) = &roots.roots["pages"] else {
        panic!()
    };
    assert_eq!(p["t"], DeepValue::UnsupportedContainer);
    assert_eq!(p["c"], DeepValue::UnsupportedContainer);
    assert_eq!(p["tree"], DeepValue::UnsupportedContainer);
    assert_eq!(roots.state_hash(), Err(StateError::UnsupportedContainer));
    // Loro's own deep value would have hidden them as a string and a float.
    let json = doc.get_deep_value().to_json_value();
    assert_eq!(json["pages"]["t"], "hi");
    assert_eq!(json["pages"]["c"], 1.0);
}

#[test]
fn lists_and_movable_lists_hash_alike() {
    let a = new_doc(PeerId::new(1).unwrap());
    let l = a
        .get_map("board")
        .insert_container("x", LoroList::new())
        .unwrap();
    l.push("p").unwrap();
    a.commit();
    let b = new_doc(PeerId::new(1).unwrap());
    let l = b
        .get_map("board")
        .insert_container("x", LoroMovableList::new())
        .unwrap();
    l.push("p").unwrap();
    b.commit();
    assert_eq!(
        state_hash(&a, DocumentType::Vocabulary).unwrap(),
        state_hash(&b, DocumentType::Vocabulary).unwrap()
    );
}

#[test]
fn rebuild_from_updates_and_snapshot_import_agree() {
    let mut s = Setup::new(52);
    for i in 0..6 {
        s.add_word(&format!("w{i}"), rect(i % 4, i));
    }
    let mut b = VocabularyDraft::new(PeerId::new(53).unwrap());
    b.import(&s.draft.export_updates(&VersionVector::new()))
        .unwrap();
    // Concurrent work: a new word here, a relabel there.
    s.add_word("late", rect(3, 5));
    let other = bello_model::vocab::CellRef {
        home: bello_model::vocab::CellHome::Page(s.home),
        cell: *b.model().pages[&s.home].cells.keys().next().unwrap(),
    };
    let mut c = b.model().cell(other).unwrap().content.clone();
    c.label = text("relabelled");
    b.edit_cell(other, c).unwrap();
    s.draft
        .import(&b.export_updates(&VersionVector::new()))
        .unwrap();
    // A root that was only accessed doesn't change the hash, even though
    // the snapshot carries it.
    let _ = s.draft.doc().get_map("scratch");
    let expected = s.draft.state_hash().unwrap();

    let mut rebuilt = VocabularyDraft::new(PeerId::new(60).unwrap());
    rebuilt
        .import(&s.draft.export_updates(&VersionVector::new()))
        .unwrap();
    let snapshot = s.draft.export_snapshot();
    let loaded = VocabularyDraft::from_snapshot(PeerId::new(61).unwrap(), &snapshot).unwrap();
    assert_eq!(rebuilt.state_hash().unwrap(), expected);
    assert_eq!(loaded.state_hash().unwrap(), expected);
    assert_eq!(loaded.model(), rebuilt.model());
    assert!(
        loaded
            .doc()
            .get_value()
            .as_map()
            .unwrap()
            .contains_key("scratch")
    );
    assert!(
        !rebuilt
            .doc()
            .get_value()
            .as_map()
            .unwrap()
            .contains_key("scratch")
    );
}

#[test]
fn an_accessed_text_root_travels_in_snapshots_only() {
    // This is why core code never accesses a root of another kind: the
    // snapshot would carry an empty text root, which counts as content in
    // an unknown root, while a rebuild from updates wouldn't have it.
    let s = Setup::new(54);
    let _ = s.draft.doc().get_text("oops");
    let snapshot = s.draft.export_snapshot();
    assert!(matches!(
        VocabularyDraft::from_snapshot(PeerId::new(62).unwrap(), &snapshot),
        Err(LoadError::Invalid(StateError::UnknownRoot))
    ));
    let mut rebuilt = VocabularyDraft::new(PeerId::new(63).unwrap());
    rebuilt
        .import(&s.draft.export_updates(&VersionVector::new()))
        .unwrap();
    assert!(rebuilt.state_hash().is_ok());
}

#[test]
fn snapshot_import_checks_container_kinds() {
    // The same values with a different container kind hash alike, so the
    // reader checks kinds: here a page's name is a plain value, not a map.
    let s = Setup::new(55);
    let doc = LoroDoc::new();
    doc.import(&s.draft.export_snapshot()).unwrap();
    let page = doc.get_map("pages").get(&s.home.to_base32()).unwrap();
    let loro::ValueOrContainer::Container(loro::Container::Map(page)) = page else {
        panic!()
    };
    page.insert("name", "Home").unwrap();
    doc.commit();
    let snapshot = doc.export(ExportMode::Snapshot).unwrap();
    match VocabularyDraft::from_snapshot(PeerId::new(64).unwrap(), &snapshot) {
        Err(LoadError::Unreadable(e)) => {
            assert_eq!(e.kind, ReadErrorKind::ContainerKind);
            assert!(e.path.ends_with(".name"), "{}", e.path);
        }
        other => panic!("expected a container kind error, got {other:?}"),
    }
    // And the cells map as a list.
    let doc = LoroDoc::new();
    doc.import(&s.draft.export_snapshot()).unwrap();
    let loro::ValueOrContainer::Container(loro::Container::Map(page)) =
        doc.get_map("pages").get(&s.home.to_base32()).unwrap()
    else {
        panic!()
    };
    page.insert_container("cells", LoroList::new()).unwrap();
    doc.commit();
    let snapshot = doc.export(ExportMode::Snapshot).unwrap();
    assert!(matches!(
        VocabularyDraft::from_snapshot(PeerId::new(65).unwrap(), &snapshot),
        Err(LoadError::Unreadable(e)) if e.kind == ReadErrorKind::ContainerKind
    ));
}

#[test]
fn state_hash_is_the_labelled_hash() {
    // Written out from the formula with plain SHA-256; bello-crypto's own
    // vectors check its `state_hash` against the independent Python
    // implementation.
    let s = Setup::new(56);
    let roots = s.draft.document_roots().unwrap();
    let encoding = bello_model::deep::encode(&roots.deep_value().unwrap()).unwrap();
    let mut input = b"bello/state/v1\0".to_vec();
    input.extend_from_slice(&encoding);
    assert_eq!(
        s.draft.state_hash().unwrap().0,
        bello_crypto::hash::sha256(&input)
    );
}

#[test]
fn snapshot_import_checks_every_root_in_history() {
    let s = Setup::new(57);
    let with = |f: &dyn Fn(&LoroDoc)| {
        let doc = LoroDoc::new();
        doc.import(&s.draft.export_snapshot()).unwrap();
        f(&doc);
        doc.commit();
        VocabularyDraft::from_snapshot(
            PeerId::new(66).unwrap(),
            &doc.export(ExportMode::Snapshot).unwrap(),
        )
    };
    // A second "pages" root of another kind.
    assert!(matches!(
        with(&|d| d.get_list("pages").push(1).unwrap()),
        Err(LoadError::Invalid(StateError::RootKind))
    ));
    // A mergeable child container, whose synthetic root get_value hides.
    assert!(matches!(
        with(&|d| {
            d.get_map("board")
                .ensure_mergeable_map("extra")
                .unwrap()
                .insert("k", 1)
                .unwrap();
        }),
        Err(LoadError::Invalid(StateError::UnknownRoot))
    ));
    // A shallow snapshot can't be checked yet.
    let shallow = s
        .draft
        .doc()
        .export(ExportMode::shallow_snapshot(
            &s.draft.doc().oplog_frontiers(),
        ))
        .unwrap();
    assert!(matches!(
        VocabularyDraft::from_snapshot(PeerId::new(67).unwrap(), &shallow),
        Err(LoadError::ShallowSnapshot)
    ));
}
