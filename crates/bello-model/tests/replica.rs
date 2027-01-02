// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Building a document from accepted change envelopes: the peer binding
//! checks, holds, quarantine, dependent quarantine and rebuilds (data
//! model chunk D4).

mod replica_util;

use std::collections::BTreeSet;

use bello_model::change::ChangePayload;
use bello_model::crdt;
use bello_model::peer::PeerId;
use bello_model::replica::{CheckMode, Hostile, Quarantine, ReceivedChange, Status, Unreadable};
use bello_model::{DeviceKeyId, DocumentType, StateError};
use loro::{ExportMode, ID, IdSpan};
use proptest::prelude::*;
use replica_util::*;

const MODES: [CheckMode; 2] = [CheckMode::Scratch, CheckMode::Direct];

/// Three devices writing concurrently and building on each other.
fn history() -> Vec<ReceivedChange> {
    let mut a = Device::new(1);
    let mut b = Device::new(2);
    let mut c = Device::new(3);
    a.put("a1", 1);
    let ea = a.seal();
    b.learn(&ea);
    b.put("b1", 2);
    b.put("shared", 1);
    let eb = b.seal();
    c.put("c1", 3);
    c.put("shared", 2);
    let ec = c.seal();
    a.learn(&eb);
    a.learn(&ec);
    a.put("shared", 3);
    let ea2 = a.seal();
    [ea, eb, ec, ea2].concat()
}

fn status(r: &bello_model::replica::Replica, c: &ReceivedChange) -> Status {
    r.status(&c.envelope_hash).unwrap().clone()
}

#[test]
fn any_order_gives_the_same_document() {
    let changes = history();
    let mut forward = replica(CheckMode::Scratch);
    forward.add(changes.clone());
    let mut backward = replica(CheckMode::Direct);
    for c in changes.iter().rev() {
        backward.add([c.clone()]);
    }
    assert_eq!(hash(&forward), hash(&backward));
    for c in &changes {
        assert_eq!(status(&forward, c), Status::Applied);
        assert_eq!(status(&backward, c), Status::Applied);
    }
    assert_eq!(
        forward.working().get_deep_value(),
        backward.working().get_deep_value()
    );
}

#[test]
fn an_envelope_waits_for_its_dependencies() {
    let changes = history();
    let last = changes.last().unwrap().clone();
    for mode in MODES {
        let mut r = replica(mode);
        let report = r.add([last.clone()]);
        let Status::Held { missing } = status(&r, &last) else {
            panic!("held")
        };
        assert!(!missing.is_empty());
        assert_eq!(report.changed.len(), 1);
        r.add(changes[..changes.len() - 1].to_vec());
        assert_eq!(status(&r, &last), Status::Applied);
    }
}

#[test]
fn peers_must_be_the_senders() {
    let a = Device::new(1);
    a.put("x", 1);
    let payload = a.payload(vec![IdSpan::new(a.peer().get(), 0, 1)]);
    // Device 2 sends device 1's changes.
    let forged = received(DeviceKeyId([2; 16]), 1, payload.encode().unwrap());
    // Device 1 lists a session it didn't write under.
    let mut wrong_session = payload.clone();
    wrong_session.sessions = vec![0, 1];
    let extra = received(a.id, 2, wrong_session.encode().unwrap());
    for mode in MODES {
        let mut r = replica(mode);
        r.add([forged.clone(), extra.clone()]);
        assert_eq!(status(&r, &forged), Status::Quarantined(Quarantine::Peers));
        assert_eq!(status(&r, &extra), Status::Quarantined(Quarantine::Peers));
        assert_eq!(r.working().oplog_vv().len(), 0);
    }
}

#[test]
fn payloads_are_checked_before_import() {
    let a = Device::new(1);
    a.put("x", 1);
    let good = a.payload(vec![IdSpan::new(a.peer().get(), 0, 1)]);
    let mut wrong_type = good.clone();
    wrong_type.doc_type = DocumentType::Voice;
    let mut snapshot = good.clone();
    snapshot.updates = a.doc.export(ExportMode::Snapshot).unwrap();
    let mut garbage = good.clone();
    garbage.updates = b"not loro".to_vec();
    let cases = [
        (
            received(a.id, 1, b"\xa0".to_vec()),
            Quarantine::Payload(bello_model::DecodeError::MissingKey),
        ),
        (
            received(a.id, 2, wrong_type.encode().unwrap()),
            Quarantine::WrongDocumentType(DocumentType::Voice),
        ),
        (
            received(a.id, 3, snapshot.encode().unwrap()),
            Quarantine::Hostile(Hostile::NotUpdates),
        ),
    ];
    let mut r = replica(CheckMode::Scratch);
    for (c, q) in &cases {
        r.add([c.clone()]);
        assert_eq!(status(&r, c), Status::Quarantined(q.clone()));
    }
    let g = received(a.id, 4, garbage.encode().unwrap());
    r.add([g.clone()]);
    assert!(matches!(
        status(&r, &g),
        Status::Quarantined(Quarantine::Hostile(Hostile::Loro(_)))
    ));
    assert_eq!(r.working().oplog_vv().len(), 0);
}

#[test]
fn roots_outside_the_schema_are_quarantined() {
    type Write = fn(&loro::LoroDoc);
    let cases: [(&str, Write, StateError); 3] = [
        (
            "unknown root",
            |d| {
                d.get_map("evil").insert("k", 1).unwrap();
            },
            StateError::UnknownRoot,
        ),
        (
            "schema root of another kind",
            |d| {
                d.get_list("events").push(1).unwrap();
            },
            StateError::RootKind,
        ),
        (
            "mergeable child container",
            |d| {
                d.get_map("events")
                    .ensure_mergeable_map("x")
                    .unwrap()
                    .insert("k", 1)
                    .unwrap();
            },
            StateError::UnknownRoot,
        ),
    ];
    for (name, write, error) in cases {
        for mode in MODES {
            let mut a = Device::new(1);
            a.put("fine", 1);
            let first = a.seal();
            write(&a.doc);
            a.doc.commit();
            let bad = a.seal();
            a.put("after", 2);
            let dependent = a.seal();
            let mut r = replica(mode);
            r.add([first.clone(), bad.clone(), dependent.clone()].concat());
            assert_eq!(status(&r, &first[0]), Status::Applied, "{name}");
            assert_eq!(
                status(&r, &bad[0]),
                Status::Quarantined(Quarantine::Roots(error)),
                "{name}"
            );
            assert_eq!(
                status(&r, &dependent[0]),
                Status::DependentQuarantined {
                    on: BTreeSet::from([bad[0].envelope_hash])
                },
                "{name}"
            );
            // The working copy holds only the first commit, and is valid.
            let vv = r.working().oplog_vv();
            assert_eq!(vv.get(&a.peer().get()), Some(&1), "{name}");
            crdt::check_roots(r.working(), TYPE).unwrap();
        }
    }
}

#[test]
fn overlapping_spans_are_equivocation_unless_identical() {
    // Device 1 writes two different histories under the same peer.
    let mut a = Device::new(1);
    a.put("x", 1);
    let one = a.seal();
    let mut twin = Device::new(1);
    twin.put("x", 2);
    let other = twin.seal();
    // A third device builds on the first history.
    let mut b = Device::new(2);
    b.learn(&one);
    b.put("y", 1);
    let builds = b.seal();
    // The same updates again at another device seq: a duplicate.
    let p = ChangePayload::decode(&one[0].plaintext).unwrap();
    let again = received(a.id, 7, p.encode().unwrap());
    for mode in MODES {
        let mut r = replica(mode);
        r.add([one.clone(), builds.clone(), vec![again.clone()]].concat());
        assert_eq!(status(&r, &one[0]), Status::Applied);
        let dup = status(&r, &again);
        let earlier = one[0].envelope_hash;
        assert_eq!(dup, Status::Duplicate { of: earlier });
        assert_eq!(status(&r, &builds[0]), Status::Applied);
        // The conflicting history arrives: both are equivocation, the
        // document is rebuilt and what built on them is quarantined too.
        let report = r.add(other.clone());
        assert!(report.rebuilt);
        assert!(report.equivocations.contains(&other[0].envelope_hash));
        assert!(matches!(
            status(&r, &one[0]),
            Status::Quarantined(Quarantine::Equivocation(_))
        ));
        assert!(matches!(
            status(&r, &again),
            Status::Quarantined(Quarantine::Equivocation(_))
        ));
        assert!(matches!(
            status(&r, &other[0]),
            Status::Quarantined(Quarantine::Equivocation(_))
        ));
        assert!(matches!(
            status(&r, &builds[0]),
            Status::DependentQuarantined { .. }
        ));
        assert_eq!(r.working().oplog_vv().len(), 0);
    }
}

#[test]
fn dependents_of_an_unreadable_envelope_are_quarantined() {
    let mut a = Device::new(1);
    a.put("x", 1);
    let first = a.seal();
    a.put("y", 2);
    let second = a.seal();
    for mode in MODES {
        let mut r = replica(mode);
        r.add(second.clone());
        assert!(matches!(status(&r, &second[0]), Status::Held { .. }));
        // The envelope layer quarantined device 1's first envelope (say it
        // was above a cut): the second can never be applied.
        let lost = Unreadable {
            envelope_hash: first[0].envelope_hash,
            sender: a.id,
        };
        r.add_unreadable([lost]);
        assert_eq!(
            status(&r, &second[0]),
            Status::DependentQuarantined {
                on: BTreeSet::from([lost.envelope_hash])
            }
        );
    }
}

#[test]
fn a_gap_inside_an_envelope_waits_for_the_gap() {
    let a = Device::new(1);
    for i in 0..3 {
        a.put(&format!("k{i}"), i);
    }
    let peer = a.peer().get();
    let gap = a.payload(vec![IdSpan::new(peer, 0, 1), IdSpan::new(peer, 2, 3)]);
    let middle = a.payload(vec![IdSpan::new(peer, 1, 2)]);
    let gap = received(a.id, 1, gap.encode().unwrap());
    let middle = received(a.id, 2, middle.encode().unwrap());
    // Alone, the gapped envelope waits for the change in its hole, and
    // nothing of it reaches the working copy.
    for mode in MODES {
        let mut r = replica(mode);
        r.add([gap.clone()]);
        assert_eq!(
            status(&r, &gap),
            Status::Held {
                missing: vec![ID::new(peer, 1)]
            }
        );
        assert_eq!(r.working().oplog_vv().get(&peer), None);
        assert!(r.orphaned_own_changes().is_none());
    }
    // Its metadata claims the whole range 0 to 3, so the envelope that
    // fills the hole overlaps it with different updates: equivocation, in
    // either order.
    for mode in MODES {
        for order in [[gap.clone(), middle.clone()], [middle.clone(), gap.clone()]] {
            let mut r = replica(mode);
            r.add([order[0].clone()]);
            r.add([order[1].clone()]);
            for c in [&gap, &middle] {
                assert!(matches!(
                    status(&r, c),
                    Status::Quarantined(Quarantine::Equivocation(_))
                ));
            }
            assert_eq!(r.working().oplog_vv().get(&peer), None);
        }
    }
}

#[test]
fn removal_rebuilds_from_the_rest() {
    let changes = history();
    for mode in MODES {
        let mut r = replica(mode);
        r.add(changes.clone());
        let removed = changes[1].clone();
        let report = r.remove(&[removed.envelope_hash]);
        assert!(report.rebuilt);
        assert!(r.status(&removed.envelope_hash).is_none());
        // The same as building from the remaining envelopes.
        let rest: Vec<ReceivedChange> = changes
            .iter()
            .filter(|c| c.envelope_hash != removed.envelope_hash)
            .cloned()
            .collect();
        let mut fresh = replica(mode);
        fresh.add(rest.clone());
        assert_eq!(hash(&r), hash(&fresh));
        for c in &rest {
            assert_eq!(status(&r, c), status(&fresh, c));
        }
        // Device 1's last envelope built on the removed one: held now.
        assert!(matches!(
            status(&r, changes.last().unwrap()),
            Status::Held { .. }
        ));
        // sync to the full set again brings everything back.
        let report = r.sync(changes.clone(), []);
        assert!(!report.rebuilt);
        assert_eq!(status(&r, changes.last().unwrap()), Status::Applied);
    }
}

#[test]
fn own_changes_survive_a_rebuild() {
    let changes = history();
    let mut r = replica(CheckMode::Scratch);
    r.add(changes.clone());
    // This device edits locally on top of everything.
    let mine = r.working().peer_id();
    r.working().get_map("events").insert("mine", 9).unwrap();
    r.working().commit();
    r.rebuild();
    assert_eq!(
        r.working()
            .get_map("events")
            .get("mine")
            .unwrap()
            .into_value()
            .unwrap(),
        loro::LoroValue::I64(9)
    );
    assert_eq!(r.working().peer_id(), mine);
    // If what it built on is removed, its change waits for it.
    r.remove(&[changes.last().unwrap().envelope_hash]);
    assert!(r.working().get_map("events").get("mine").is_none());
    assert!(r.orphaned_own_changes().is_some());
}

#[test]
fn lamport_values_in_a_blob_are_recomputed() {
    // A change whose blob claims a huge Lamport value, made with Loro's
    // export of parked changes, which keeps the value as given.
    let mut a = Device::new(1);
    a.put("x", 1);
    let first = a.seal();
    let before = a.doc.oplog_vv();
    a.put("y", 2);
    let mut json = a
        .doc
        .export_json_updates(&before, &a.doc.oplog_vv())
        .unwrap();
    json.changes[0].lamport = 1_000_000;
    let holder = crdt::new_doc(PeerId::new(99).unwrap());
    holder.import_json_updates(json).unwrap();
    let inflated = holder.export_pending_updates().unwrap().unwrap();
    let payload = ChangePayload {
        doc_type: TYPE,
        sessions: vec![0],
        updates: inflated,
    };
    let second = received(a.id, 2, payload.encode().unwrap());
    let mut r = replica(CheckMode::Scratch);
    r.add([first, vec![second.clone()]].concat());
    assert_eq!(status(&r, &second), Status::Applied);
    let id = ID::new(a.peer().get(), 1);
    let change = r.working().get_change(id).unwrap();
    let lamport = change.lamport + (id.counter - change.id.counter) as u32;
    assert_eq!(lamport, 1);
}

fn statuses(r: &bello_model::replica::Replica) -> Vec<(bello_crypto::EnvelopeHash, Status)> {
    r.statuses().map(|(h, s)| (h, s.clone())).collect()
}

/// A history with every kind of outcome: applied, held, quarantined,
/// dependent-quarantined, duplicate and equivocation.
fn mixed() -> Vec<ReceivedChange> {
    let mut out = history();
    let mut d = Device::new(4);
    d.put("d", 1);
    let d1 = d.seal();
    d.doc.get_map("evil").insert("k", 1).unwrap();
    d.doc.commit();
    let d2 = d.seal();
    d.put("d3", 3);
    let d3 = d.seal();
    // Device 5's two envelopes, and a twin writing another history under
    // the same peer over both: equivocation.
    let mut e = Device::new(5);
    e.put("e", 1);
    let e1 = e.seal();
    e.put("e2", 2);
    let e2 = e.seal();
    let mut twin = Device::new(5);
    twin.put("e", 7);
    twin.put("e2", 8);
    let twin1 = twin.seal();
    // Device 6's second envelope, whose first never arrives: held.
    let mut f = Device::new(6);
    f.put("f", 1);
    let _f1 = f.seal();
    f.put("f2", 2);
    let f2 = f.seal();
    let p = ChangePayload::decode(&d1[0].plaintext).unwrap();
    let dup = received(d.id, 50, p.encode().unwrap());
    // Device 7's envelope with a hole in its own spans, built on device 1's
    // first envelope: held.
    let g = Device::new(7);
    g.learn(&out[..1]);
    for i in 0..3 {
        g.put(&format!("g{i}"), i);
    }
    let peer = g.peer().get();
    let gap = g.payload(vec![IdSpan::new(peer, 0, 1), IdSpan::new(peer, 2, 3)]);
    let gap = received(g.id, 1, gap.encode().unwrap());
    out.extend([d1, d2, d3, e1, e2, twin1, f2, vec![dup, gap]].concat());
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Any arrival order and batching gives the same statuses and document,
    /// in both modes, and a rebuild from any subset equals building that
    /// subset from scratch.
    #[test]
    fn statuses_are_a_function_of_the_set(
        order in Just(mixed()).prop_shuffle(),
        cut in 0usize..15,
        direct in any::<bool>(),
    ) {
        let mode = if direct { CheckMode::Direct } else { CheckMode::Scratch };
        // The same envelopes in a fixed order (calling mixed() again would
        // record other timestamps).
        let mut all = order.clone();
        all.sort_by_key(|c| c.envelope_hash);
        let mut reference = replica(CheckMode::Scratch);
        reference.add(all.clone());
        let mut r = replica(mode);
        let cut = cut.min(order.len());
        r.add(order[..cut].to_vec());
        for c in &order[cut..] {
            r.add([c.clone()]);
        }
        prop_assert_eq!(statuses(&r), statuses(&reference));
        prop_assert_eq!(hash(&r), hash(&reference));

        // Remove a prefix of the shuffled order: the rest, rebuilt, equals
        // a fresh build of the rest.
        let gone: Vec<_> = order[..cut].iter().map(|c| c.envelope_hash).collect();
        r.remove(&gone);
        let mut fresh = replica(mode);
        fresh.add(order[cut..].to_vec());
        prop_assert_eq!(statuses(&r), statuses(&fresh));
        prop_assert_eq!(hash(&r), hash(&fresh));
    }
}

#[test]
fn the_mixed_history_has_every_outcome() {
    let mut r = replica(CheckMode::Scratch);
    r.add(mixed());
    let kinds: BTreeSet<&str> = r
        .statuses()
        .map(|(_, s)| match s {
            Status::Applied => "applied",
            Status::Duplicate { .. } => "duplicate",
            Status::Held { .. } => "held",
            Status::Quarantined(Quarantine::Equivocation(_)) => "equivocation",
            Status::Quarantined(_) => "quarantined",
            Status::DependentQuarantined { .. } => "dependent",
        })
        .collect();
    assert_eq!(
        kinds,
        BTreeSet::from([
            "applied",
            "duplicate",
            "held",
            "equivocation",
            "quarantined",
            "dependent"
        ])
    );
}

#[test]
fn guarded_catches_panics() {
    let r: Result<(), _> = crdt::guarded(|| panic!("hostile"));
    assert!(matches!(r, Err(crdt::Guarded::Panicked)));
}

/// Found by the `change_import` fuzz target: update bytes on which Loro
/// 1.21.4 panics while importing (an assertion that a peer's consecutive
/// changes never go back in time). The panic is caught, the envelope is
/// quarantined, and the working copy is rebuilt without it.
#[test]
fn a_loro_panic_quarantines_the_envelope() {
    let updates = hex::decode(concat!(
        "6c6f726f0000000000000000000000005598757d00044601010101011101063b",
        "59cc752fea4a00010100000000000901a0a0c9b30d0001000601040100000209",
        "0163066576656e7473000e010402010002010002010b02010100020303",
    ))
    .unwrap();
    // Device 1's first commit, with no record (as in the fuzz target), so
    // Loro tries to merge the hostile change into it.
    let mut a = Device::new(1);
    a.doc.get_map("events").insert("a", 1).unwrap();
    a.doc.commit();
    let first = a.seal();
    let hostile = received(
        a.id,
        2,
        ChangePayload {
            doc_type: TYPE,
            sessions: vec![0],
            updates,
        }
        .encode()
        .unwrap(),
    );
    for mode in MODES {
        let mut r = replica(mode);
        r.add(first.clone());
        let before = hash(&r);
        r.add([hostile.clone()]);
        let got = status(&r, &hostile);
        assert!(
            matches!(got, Status::Quarantined(Quarantine::Hostile(_))),
            "{mode:?}: {got:?}"
        );
        assert_eq!(status(&r, &first[0]), Status::Applied);
        assert_eq!(hash(&r), before);
        // Still usable.
        r.working().get_map("events").insert("local", 1).unwrap();
        r.working().commit();
    }
}
