// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The multi-device harness with an adversarial server (encryption.md,
//! testing and assurance), for the attacks the membership log chunk can
//! detect. Every attack must be rejected or detected, or match a stated
//! limitation in the threat model.
//!
//! Not yet here, because later chunks implement what they attack: key
//! substitution in pairing (chunk 8) and invitations (chunk 9), and wrap
//! contents (chunk 6): a member's wrap addressed to a device that doesn't
//! decrypt. A server can't change wraps without breaking the signed wraps
//! hash, and a member leaving a device out of the recipients is decided
//! from the plaintext ids; both are covered below.

mod common;
mod harness;

use bello_cbor::Value;
use bello_envelope::{Kind, OpenError};
use bello_log::accept::{Hold, Quarantine};
use bello_log::body::{EntryType, LogBody, Role, TranscriptKind};
use bello_log::entry::EntryDraft;
use bello_log::rules::RuleError;
use bello_log::wire::{AccessOp, AddOp, Flag};
use bello_log::{Alert, EntryStatus, Forgery, Rejection};
use common::*;
use harness::*;

const PUBLISH: Kind = Kind::Publish { counter: 1 };

/// Admin, an editor with two devices, a viewer and the communicator's own
/// device.
fn family() -> (Net, [u8; 16]) {
    let mut net = Net::new(Dev::author());
    let (editor, e2, viewer, panel) = (
        Dev::author(),
        Dev::author(),
        Dev::author(),
        Dev::device_only(),
    );
    let e = random();
    // An editor without the publish flag.
    let mut author = add_author(e, Role::Editor, &editor);
    author.author.as_mut().unwrap().can_publish = false;
    net.act("admin", author);
    let mut body = add_device(e, &e2, TranscriptKind::Pairing);
    let entry = net.world.build(
        &editor,
        std::mem::replace(&mut body, LogBody::new(EntryType::Rotate)),
    );
    net.world.submit(entry).unwrap();
    net.act("admin", add_author(random(), Role::Viewer, &viewer));
    net.act("admin", add_device_only(&panel));
    net.join("editor", editor);
    net.join("editor2", e2);
    net.join("viewer", viewer);
    net.join("panel", panel);
    (net, e)
}

fn names(net: &Net) -> Vec<&'static str> {
    net.nodes.keys().copied().collect()
}

#[test]
fn honest_members_agree_and_roles_are_enforced() {
    let (mut net, _) = family();
    // Editors write drafts; only those who may publish publish.
    let change = net.seal("editor", 1, Kind::Change, b"draft edit");
    net.upload(change.clone()).unwrap();
    let publish = net.seal("admin", 1, PUBLISH, b"published board");
    net.upload(publish.clone()).unwrap();
    let editor_publish = net.seal("editor", 1, PUBLISH, b"not allowed");
    net.upload(editor_publish.clone()).unwrap();
    // The server can't tell a viewer from an editor.
    let viewer_change = net.seal("viewer", 1, Kind::Change, b"not allowed either");
    net.upload(viewer_change.clone()).unwrap();
    let mut results = Vec::new();
    for n in names(&net) {
        net.deliver_all(n);
        let ev = net.evaluate(n);
        assert!(ev.accepted.contains_key(&change.hash()));
        assert!(ev.accepted.contains_key(&publish.hash()));
        assert_eq!(
            ev.quarantined.get(&editor_publish.hash()),
            Some(&Quarantine::Check(OpenError::KindNotPermitted))
        );
        assert_eq!(
            ev.quarantined.get(&viewer_change.hash()),
            Some(&Quarantine::Check(OpenError::KindNotPermitted))
        );
        results.push(ev.accepted.keys().copied().collect::<Vec<_>>());
    }
    assert!(results.windows(2).all(|w| w[0] == w[1]));
    // The communicator's device is device-only: the server refuses its
    // uploads, and one a hostile server slips in is not accepted.
    let panel = net.seal("panel", 1, PUBLISH, b"from the panel");
    assert_eq!(net.upload(panel.clone()), Err("not a writer"));
    net.deliver("admin", panel.clone());
    assert!(
        net.evaluate("admin")
            .quarantined
            .contains_key(&panel.hash())
    );
}

#[test]
fn a_forged_entry_naming_an_honest_key_removes_nobody() {
    let (mut net, _) = family();
    let editor_id = net.node("editor").id();
    let mut body = LogBody::new(EntryType::Remove);
    body.removed = Some(vec![editor_id]);
    body.cuts = Some(cuts(&[editor_id]));
    let mut forged = net.world.build(&net.nodes["admin"].dev, body);
    forged.signature[10] ^= 0x40;
    let mut served = net.world.served.clone();
    served.push((forged, net.world.now));
    for n in names(&net) {
        let r = net.serve_entries(n, &served);
        assert_eq!(
            r.last(),
            Some(&Err(Rejection::Forgery(Forgery::Rule(
                RuleError::BadLogSignature
            ))))
        );
        assert!(
            net.node(n)
                .log
                .membership()
                .devices
                .contains_key(&editor_id)
        );
        assert!(matches!(
            net.alerts(n).as_slice(),
            [.., Alert::Forgery { .. }]
        ));
    }
}

#[test]
fn entries_from_removed_keys_and_forged_keys_are_forgeries() {
    let (mut net, _) = family();
    let editor2 = net.node("editor2").id();
    let mut body = LogBody::new(EntryType::Remove);
    body.removed = Some(vec![editor2]);
    body.cuts = Some(cuts(&[editor2]));
    net.act("admin", body);
    // A removed device still holds its signing key; the server accepts its
    // entry anyway.
    let s = net.world.client.membership().settings.clone().unwrap();
    let key = net.world.key(net.world.server.as_ref().unwrap().epoch);
    let entry = net
        .world
        .draft(false, settings_body(s))
        .seal(&key, net.node("editor2").dev.signer())
        .unwrap();
    let mut served = net.world.served.clone();
    served.push((entry, net.world.now));
    assert_eq!(
        net.serve_entries("admin", &served).last(),
        Some(&Err(Rejection::Forgery(Forgery::Rule(
            RuleError::UnknownSigner
        ))))
    );
    // The server invents a key, adds it in an entry it signs itself, and
    // wraps the epoch key to it.
    let rogue = Dev::author();
    let mut d: EntryDraft = net.world.draft(false, add_device_only(&rogue));
    d.ops = vec![AccessOp::Add(AddOp {
        content: rogue.record().content,
        log: None,
        flag: Flag::Device,
    })];
    d.wraps = Some(placeholder_wraps(&[rogue.record().kem_key_id()]));
    let forged = d.seal(&key, rogue.signer()).unwrap();
    let mut served = net.world.served.clone();
    served.push((forged.clone(), net.world.now));
    assert_eq!(
        net.serve_entries("viewer", &served).last(),
        Some(&Err(Rejection::Forgery(Forgery::Rule(
            RuleError::UnknownSigner
        ))))
    );
    // Or it swaps the wraps of an honest entry for its own.
    let (mut honest, _) = net.world.served[3].clone();
    honest.wraps_bytes = Some(placeholder_wraps(&[rogue.record().kem_key_id()]));
    let mut fresh = bello_log::MembershipLog::new(net.world.space);
    let keys = net.keys_of("admin");
    for (e, t) in net.world.served.iter().take(3) {
        fresh
            .append(
                e.clone(),
                bello_log::Arrival {
                    received_at: *t,
                    local_time: None,
                },
                &keys,
            )
            .unwrap();
    }
    assert_eq!(
        fresh.append(honest, bello_log::Arrival::default(), &keys),
        Err(Rejection::Forgery(Forgery::Rule(RuleError::WrapsHash)))
    );
}

#[test]
fn forged_log_positions_cause_no_fork_alert_or_hold_warning() {
    let (mut net, _) = family();
    let honest = net.seal("editor", 1, Kind::Change, b"an edit");
    // The server rewrites the position: a mismatched hash at a verified
    // seq, or a far-future seq. It can't re-sign.
    let wrong_hash = rewrite_header(&honest, |f| {
        f[9].1 = Value::Bytes(vec![0xee; 32]);
    });
    let far_future = rewrite_header(&honest, |f| {
        f[8].1 = Value::Uint(1_000_000);
    });
    net.deliver("admin", wrong_hash.clone());
    net.deliver("admin", far_future.clone());
    let ev = net.evaluate("admin");
    assert_eq!(
        ev.dropped.get(&wrong_hash.hash()),
        Some(&OpenError::Fork {
            log_seq: honest.header().log_position.seq
        })
    );
    assert!(ev.fork_evidence.is_empty());
    assert_eq!(
        ev.held.get(&far_future.hash()),
        Some(&Hold::ForLog {
            seq: 1_000_000,
            warn: false
        })
    );
    assert!(net.alerts("admin").is_empty());
    // A current member that really is ahead counts towards the warning.
    let ahead = seal_as(
        &net.node("editor").dev,
        &net.keys_of("editor"),
        net.world.space,
        50,
        [1; 32],
        0,
        99,
        1,
        Kind::Change,
        b"ahead",
    );
    net.deliver("admin", ahead.clone());
    assert_eq!(
        net.evaluate("admin").held.get(&ahead.hash()),
        Some(&Hold::ForLog {
            seq: 50,
            warn: true
        })
    );
}

#[test]
fn a_removed_device_signing_a_mismatched_head_causes_no_alert() {
    let (mut net, _) = family();
    let editor2 = net.node("editor2").id();
    let mut body = LogBody::new(EntryType::Remove);
    body.removed = Some(vec![editor2]);
    body.cuts = Some(cuts(&[editor2]));
    let keys_before = net.keys_of("editor2");
    net.act("admin", body);
    // It names a position it claims was at seq 2, with its own hash.
    let lie = seal_as(
        &net.node("editor2").dev,
        &keys_before,
        net.world.space,
        2,
        [7; 32],
        0,
        1,
        1,
        Kind::Change,
        b"from another branch, it says",
    );
    net.deliver("admin", lie.clone());
    let ev = net.evaluate("admin");
    assert!(ev.dropped.contains_key(&lie.hash()));
    assert!(ev.fork_evidence.is_empty());
    assert!(
        net.alerts("admin")
            .iter()
            .all(|a| !matches!(a, Alert::EnvelopeFork { .. }))
    );
}

#[test]
fn a_forked_log_is_detected_by_devices_on_either_branch() {
    let (mut net, e) = family();
    // Two admins append at once; the server accepts both, serving each
    // branch to a different group.
    net.act(
        "admin",
        change_role(
            e,
            Role::Admin,
            &[net.node("editor").id(), net.node("editor2").id()],
        ),
    );
    let base = net.world.served.clone();
    let s = net.world.client.membership().settings.clone().unwrap();
    let mut s1 = s.clone();
    s1.publish_rules.calendar_live_add = true;
    let branch_a = net.world.build(&net.nodes["admin"].dev, settings_body(s1));
    // Build branch B against the same head in a second world.
    let mut side = World {
        space: net.world.space,
        server: None,
        served: Vec::new(),
        now: net.world.now,
        keys: net.world.keys.clone(),
        client: bello_log::MembershipLog::new(net.world.space),
    };
    for (entry, _) in &base {
        side.submit(entry.clone()).unwrap();
    }
    let branch_b = side.build(&net.node("editor").dev, settings_body(s.clone()));
    let t = net.world.now;
    let mut a = base.clone();
    a.push((branch_a.clone(), t));
    let mut b = base.clone();
    b.push((branch_b.clone(), t));
    net.serve_entries("admin", &a);
    net.serve_entries("editor", &b);
    // The editor writes on branch B; the admin, on branch A, receives it.
    let on_b = net.seal("editor", 1, Kind::Change, b"branch b");
    net.deliver("admin", on_b.clone());
    let ev = net.evaluate("admin");
    let editor = net.node("editor").id();
    assert_eq!(
        ev.fork_evidence.get(&on_b.hash()),
        Some(&(editor, branch_b.header.seq))
    );
    assert!(net.alerts("admin").iter().any(|al| matches!(
        al,
        Alert::EnvelopeFork { device, .. } if *device == editor
    )));
    // Comparing logs directly also shows it.
    let keys = net.keys_of("admin");
    assert_eq!(
        net.node_mut("admin")
            .log
            .append(branch_b, bello_log::Arrival::default(), &keys),
        Err(Rejection::Fork)
    );
}

#[test]
fn equivocation_quarantines_both_and_reseals_keep_one() {
    let (mut net, _) = family();
    let keys = net.keys_of("editor");
    let (seq, hash) = net.node("editor").log.head().unwrap();
    let dev = &net.node("editor").dev;
    let one = seal_as(
        dev,
        &keys,
        net.world.space,
        seq,
        hash,
        0,
        5,
        1,
        Kind::Change,
        b"one",
    );
    let two = seal_as(
        dev,
        &keys,
        net.world.space,
        seq,
        hash,
        0,
        5,
        1,
        Kind::Change,
        b"two",
    );
    // A crash re-seal in the same epoch: same plaintext, new nonce.
    let a = seal_as(
        dev,
        &keys,
        net.world.space,
        seq,
        hash,
        0,
        6,
        2,
        Kind::Change,
        b"same",
    );
    let b = seal_as(
        dev,
        &keys,
        net.world.space,
        seq,
        hash,
        0,
        6,
        2,
        Kind::Change,
        b"same",
    );
    for order in [[&one, &two, &a, &b], [&b, &a, &two, &one]] {
        let mut node_store = bello_log::accept::EnvelopeSet::new();
        for env in order {
            node_store.insert((*env).clone());
        }
        net.node_mut("admin").store = node_store;
        let ev = net.evaluate("admin");
        assert_eq!(
            ev.quarantined.get(&one.hash()),
            Some(&Quarantine::Equivocation)
        );
        assert_eq!(
            ev.quarantined.get(&two.hash()),
            Some(&Quarantine::Equivocation)
        );
        assert!(ev.equivocations.contains(&(net.node("editor").id(), 5)));
        // Raised at most once per log, however often it is evaluated.
        let equivocation_alerts = net
            .alerts("admin")
            .iter()
            .filter(|a| matches!(a, Alert::Equivocation { device_seq: 5, .. }))
            .count();
        assert!(equivocation_alerts <= 1);
        net.evaluate("admin");
        assert!(net.alerts("admin").is_empty());
        let (keep, lose) = if a.hash() < b.hash() {
            (&a, &b)
        } else {
            (&b, &a)
        };
        assert!(ev.accepted.contains_key(&keep.hash()));
        assert!(ev.superseded.contains(&lose.hash()));
    }
}

#[test]
fn a_reseal_after_a_stale_epoch_keeps_the_newer_epoch() {
    let (mut net, _) = family();
    let first = net.seal("editor", 1, Kind::Change, b"queued edit");
    // An admin rotates before the upload; the server refuses the stale
    // epoch, and the editor re-seals the same plaintext under the same seq.
    let mut rotate = LogBody::new(EntryType::Rotate);
    rotate.key_link = Some(net.world.link());
    net.act("admin", rotate);
    assert_eq!(net.upload(first.clone()), Err("stale epoch"));
    net.node_mut("editor").next_seq -= 1;
    let resealed = net.seal("editor", 1, Kind::Change, b"queued edit");
    assert_eq!(first.header().device_seq, resealed.header().device_seq);
    net.upload(resealed.clone()).unwrap();
    // A hostile server shows receivers both, in either order.
    for pair in [[&first, &resealed], [&resealed, &first]] {
        let mut store = bello_log::accept::EnvelopeSet::new();
        for env in pair {
            store.insert((*env).clone());
        }
        net.node_mut("viewer").store = store;
        let ev = net.evaluate("viewer");
        assert!(ev.accepted.contains_key(&resealed.hash()));
        assert!(ev.superseded.contains(&first.hash()));
        assert!(ev.equivocations.is_empty());
    }
}

#[test]
fn a_replayed_old_publish_never_replaces_a_newer_one() {
    let (mut net, _) = family();
    let v1 = net.seal("admin", 3, PUBLISH, b"version 1");
    let v2 = net.seal("admin", 3, Kind::Publish { counter: 2 }, b"version 2");
    net.upload(v1.clone()).unwrap();
    net.upload(v2.clone()).unwrap();
    net.deliver_all("panel");
    let shown = net.evaluate("panel").shown_publishes()[&[3; 16]];
    assert_eq!(shown.envelope_hash, v2.hash());
    // Replayed again, the same bytes are one envelope; v1 still orders
    // lower.
    net.deliver("panel", v1.clone());
    let shown = net.evaluate("panel").shown_publishes()[&[3; 16]];
    assert_eq!(shown.envelope_hash, v2.hash());
    // A publish naming a later log position wins over both.
    let s = net.world.client.membership().settings.clone().unwrap();
    net.act("admin", settings_body(s));
    let v3 = net.seal("admin", 3, PUBLISH, b"version 3");
    net.deliver("panel", v3.clone());
    assert_eq!(
        net.evaluate("panel").shown_publishes()[&[3; 16]].envelope_hash,
        v3.hash()
    );
}

#[test]
fn a_withheld_removal_shows_as_a_stale_device() {
    let (mut net, _) = family();
    let viewer = net.node("viewer").id();
    let mut body = LogBody::new(EntryType::Remove);
    body.removed = Some(vec![viewer]);
    body.cuts = Some(cuts(&[viewer]));
    // The server withholds the removal from editor2, which keeps writing at
    // its old position, under the old epoch. That content is readable by
    // the removed viewer: a stated limitation. Admins see the stale device.
    let e = net.world.build(&net.nodes["admin"].dev, body);
    net.world.submit(e).unwrap();
    net.sync("admin");
    let stale = net.seal("editor2", 1, Kind::Change, b"still on the old epoch");
    net.deliver("admin", stale.clone());
    let ev = net.evaluate("admin");
    assert!(ev.accepted.contains_key(&stale.hash()));
    let editor2 = net.node("editor2").id();
    assert!(
        ev.stale_senders(&net.node("admin").log)
            .contains_key(&editor2)
    );
    // Once it syncs and writes again, it is no longer stale, although its
    // earlier envelope named the old position.
    net.sync("editor2");
    let fresh = net.seal("editor2", 1, Kind::Change, b"caught up");
    net.deliver("admin", fresh);
    let ev = net.evaluate("admin");
    assert!(
        !ev.stale_senders(&net.node("admin").log)
            .contains_key(&editor2)
    );
}

#[test]
fn backdated_envelopes_above_a_late_cut_are_rejected_on_re_evaluation() {
    let (mut net, _) = family();
    let editor2 = net.node("editor2").id();
    let early: Vec<_> = (0..3)
        .map(|i| net.seal("editor2", 1, Kind::Change, &[i]))
        .collect();
    for e in &early {
        net.deliver("viewer", e.clone());
    }
    let before = net.evaluate("viewer");
    assert_eq!(before.contiguous(&editor2), 3);
    // The admin removes editor2 having accepted only 1 and 2: cut 2.
    let mut body = LogBody::new(EntryType::Remove);
    body.removed = Some(vec![editor2]);
    body.cuts = Some(vec![bello_log::body::Cut {
        device: editor2,
        seq: 2,
    }]);
    net.act("admin", body);
    let after = net.evaluate("viewer");
    let (now, gone) = after.changes(&before);
    assert!(now.is_empty());
    assert_eq!(gone, vec![early[2].hash()]);
    assert_eq!(
        after.quarantined.get(&early[2].hash()),
        Some(&Quarantine::Check(OpenError::AboveCut))
    );
    // Backdated to an old position, still above the cut.
    let keys = net.keys_of("editor2");
    let (seq, hash) = (2, net.world.client.entry_hash(2).unwrap());
    let backdated = seal_as(
        &net.node("editor2").dev,
        &keys,
        net.world.space,
        seq,
        hash,
        0,
        4,
        1,
        Kind::Change,
        b"late",
    );
    net.deliver("viewer", backdated.clone());
    assert_eq!(
        net.evaluate("viewer").quarantined.get(&backdated.hash()),
        Some(&Quarantine::Check(OpenError::AboveCut))
    );
}

#[test]
fn a_demoted_editor_above_the_cut_is_judged_with_the_new_role() {
    let (mut net, e) = family();
    let editor = net.node("editor").id();
    let editor2 = net.node("editor2").id();
    let allowed = net.seal("editor", 1, Kind::Change, b"while an editor");
    let mut body = change_role(e, Role::Viewer, &[editor, editor2]);
    body.cuts = Some(vec![
        bello_log::body::Cut {
            device: editor.min(editor2),
            seq: 1,
        },
        bello_log::body::Cut {
            device: editor.max(editor2),
            seq: 1,
        },
    ]);
    body.can_publish = Some(false);
    let keys = net.keys_of("editor");
    let (seq, hash) = net.node("editor").log.head().unwrap();
    net.act("admin", body);
    // Sealed at the old position but above the cut.
    let backdated = seal_as(
        &net.node("editor").dev,
        &keys,
        net.world.space,
        seq,
        hash,
        0,
        2,
        1,
        Kind::Change,
        b"backdated",
    );
    net.deliver("admin", allowed.clone());
    net.deliver("admin", backdated.clone());
    let ev = net.evaluate("admin");
    assert!(ev.accepted.contains_key(&allowed.hash()));
    assert_eq!(
        ev.quarantined.get(&backdated.hash()),
        Some(&Quarantine::Check(OpenError::KindNotPermitted))
    );
}

#[test]
fn members_cannot_freeze_the_log() {
    let (mut net, _) = family();
    let editor = &net.nodes["editor"].dev;
    // A signed header with a body that doesn't match it: the honest server
    // refuses it; served by a colluding server it is a forgery, and the log
    // goes on with honest entries.
    let s = net.world.client.membership().settings.clone().unwrap();
    let key = net.world.key(net.world.server.as_ref().unwrap().epoch);
    let mut bad = net
        .world
        .draft(false, settings_body(s.clone()))
        .seal(&key, editor.signer())
        .unwrap();
    bad.body.push(1);
    assert_eq!(
        net.world.server_check(&bad).err(),
        Some(RuleError::BodyHash)
    );
    let mut served = net.world.served.clone();
    served.push((bad, net.world.now));
    assert!(matches!(
        net.serve_entries("viewer", &served).last(),
        Some(Err(Rejection::Forgery(_)))
    ));
    net.act("admin", settings_body(s.clone()));
    assert_eq!(net.node("viewer").log.len(), net.world.client.len());
    // A no-op entry that adds a key, which then signs the next entry: a
    // non-member signer, with no effect.
    let stray = Dev::author();
    let mut d = net.world.draft(false, settings_body(s.clone()));
    d.ops = vec![AccessOp::Add(AddOp {
        content: stray.record().content,
        log: stray.record().log,
        flag: Flag::Member,
    })];
    let entry = d.seal(&key, net.nodes["editor"].dev.signer()).unwrap();
    assert!(matches!(
        net.world.submit(entry).unwrap(),
        EntryStatus::InvalidByMember(_)
    ));
    let entry = net
        .world
        .draft(false, settings_body(s))
        .seal(&key, stray.signer())
        .unwrap();
    assert_eq!(
        net.world.submit(entry).unwrap(),
        EntryStatus::NonMemberSigner
    );
    for n in names(&net) {
        net.sync(n);
        assert!(
            !net.node(n)
                .log
                .membership()
                .devices
                .contains_key(&stray.id())
        );
    }
}

#[test]
fn a_rollback_is_detected() {
    let (mut net, _) = family();
    let head = net.node("viewer").log.head().unwrap().0;
    assert_eq!(
        net.node_mut("viewer").log.check_served_head(head - 1),
        Err(Rejection::Rollback)
    );
    assert!(matches!(
        net.alerts("viewer").as_slice(),
        [.., Alert::Rollback { .. }]
    ));
}

#[test]
fn opening_one_envelope_at_a_time_sees_accepted_seqs() {
    use bello_envelope::{OpenContext, SeqStatus, open_envelope};
    let (mut net, _) = family();
    let first = net.seal("editor", 1, Kind::Change, b"first");
    net.node_mut("editor").next_seq -= 1;
    let again = net.seal("editor", 1, Kind::Change, b"first");
    net.deliver("admin", first.clone());
    let ev = net.evaluate("admin");
    let seqs = ev.seqs();
    let keys = net.keys_of("admin");
    let ctx = OpenContext {
        space_id: bello_crypto::SpaceId(net.world.space),
        log: &net.node("admin").log,
        keys: &keys,
        seqs: &seqs,
    };
    // The same envelope again is a duplicate.
    assert_eq!(
        open_envelope(first.clone(), &ctx).err(),
        Some(OpenError::Duplicate)
    );
    // Another at the same seq opens as reused, for the caller to compare.
    let opened = open_envelope(again, &ctx).unwrap();
    assert_eq!(
        opened.seq_status,
        SeqStatus::Reused {
            accepted: first.hash()
        }
    );
    assert_eq!(ev.contiguous(&net.node("editor").id()), 1);
    assert!(ev.gaps().is_empty());
}

#[test]
fn a_dishonest_self_removal_header_does_not_make_a_device_unremovable() {
    let (mut net, _) = family();
    let editor2 = net.node("editor2").id();
    // editor2's header removes its own key; its body doesn't decode. The
    // server drops the key; every device still counts it as a member.
    let mut d = net.world.draft(false, LogBody::new(EntryType::SelfRemoval));
    d.ops = vec![AccessOp::Remove(editor2)];
    let key = net.world.key(net.world.server.as_ref().unwrap().epoch);
    let entry = d
        .seal_plaintext(
            &[0xa0],
            &key,
            net.nodes["editor2"].dev.signer(),
            bello_crypto::aead::FreshNonce::generate().unwrap(),
        )
        .unwrap();
    assert!(matches!(
        net.world.submit(entry).unwrap(),
        EntryStatus::InvalidByMember(_)
    ));
    for n in names(&net) {
        net.sync(n);
        assert!(net.node(n).log.membership().devices.contains_key(&editor2));
    }
    // An admin removes it anyway, with no op for the key the server
    // already dropped; its later envelopes are above the cut.
    let late = net.seal("editor2", 1, Kind::Change, b"after its removal");
    let mut body = LogBody::new(EntryType::Remove);
    body.removed = Some(vec![editor2]);
    body.cuts = Some(cuts(&[editor2]));
    assert_eq!(net.act("admin", body), EntryStatus::Valid);
    for n in names(&net) {
        if n == "editor2" {
            continue;
        }
        assert!(!net.node(n).log.membership().devices.contains_key(&editor2));
        net.deliver(n, late.clone());
        assert_eq!(
            net.evaluate(n).quarantined.get(&late.hash()),
            Some(&Quarantine::Check(OpenError::AboveCut))
        );
    }
}

#[test]
fn leaving_a_member_out_of_the_wraps_does_not_stall_it() {
    let (mut net, _) = family();
    // The admin starts an epoch whose wraps leave the viewer out.
    let mut rotate = LogBody::new(EntryType::Rotate);
    rotate.key_link = Some(net.world.link());
    let mut d = net.world.draft(true, rotate);
    let viewer_id = net.nodes["viewer"].dev.id();
    let mut recipients: Vec<_> = net
        .world
        .client
        .membership()
        .devices
        .iter()
        .filter(|(id, _)| **id != viewer_id)
        .map(|(_, dev)| dev.kem_key_id)
        .collect();
    recipients.sort();
    d.wraps = Some(placeholder_wraps(&recipients));
    let key = net.world.key(d.body_epoch);
    let entry = d.seal(&key, net.nodes["admin"].dev.signer()).unwrap();
    assert_eq!(
        net.world.submit(entry.clone()).unwrap(),
        EntryStatus::InvalidByMember(bello_log::Invalid::Wraps)
    );
    // The viewer, without the new key, reaches the same verdict and goes on.
    let mut old_keys = bello_envelope::memory::MemoryEpochKeys::new();
    old_keys.insert(
        0,
        bello_crypto::kdf::EpochKey::from_secret_bytes(&net.world.keys[&0]),
    );
    let viewer = net.node_mut("viewer");
    assert_eq!(
        viewer
            .log
            .append(entry, bello_log::Arrival::default(), &old_keys),
        Ok(EntryStatus::InvalidByMember(bello_log::Invalid::Wraps))
    );
}

#[test]
fn a_promotion_never_applies_to_an_earlier_position() {
    let (mut net, _) = family();
    let viewer = net.node("viewer").id();
    let author = match &net.world.client.membership().devices[&viewer].owner {
        bello_log::membership::Owner::Author(a) => *a,
        _ => unreachable!(),
    };
    let keys = net.keys_of("viewer");
    let (seq, hash) = net.node("viewer").log.head().unwrap();
    net.act("admin", change_role(author, Role::Editor, &[viewer]));
    // Named at the position before the promotion, above its cut (0): still
    // judged as a viewer. Named after it: allowed.
    let early = seal_as(
        &net.node("viewer").dev,
        &keys,
        net.world.space,
        seq,
        hash,
        0,
        1,
        1,
        Kind::Change,
        b"early",
    );
    let now = net.seal("viewer", 1, Kind::Change, b"now");
    net.deliver("admin", early.clone());
    net.deliver("admin", now.clone());
    let ev = net.evaluate("admin");
    assert_eq!(
        ev.quarantined.get(&early.hash()),
        Some(&Quarantine::Check(OpenError::KindNotPermitted))
    );
    assert!(ev.accepted.contains_key(&now.hash()));
}
