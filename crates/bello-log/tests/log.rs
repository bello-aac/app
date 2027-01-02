// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The client's verified log, entry type by entry type: the permission
//! matrix, the invariants, the forgery test and no-op classification,
//! forks, rollbacks, anchors and automatic repair.

mod common;

use bello_crypto::aead::FreshNonce;
use bello_log::body::{EntryType, LogBody, Role, TranscriptKind};
use bello_log::membership::Owner;
use bello_log::rules::RuleError;
use bello_log::wire::{AccessOp, Flag, InnerOp};
use bello_log::{
    AccessDifference, Alert, Anchor, Arrival, EntryStatus, Forgery, Invalid, MembershipLog, Notice,
    Rejection,
};
use common::*;

fn invalid(status: EntryStatus) -> Invalid {
    match status {
        EntryStatus::InvalidByMember(r) => r,
        other => panic!("expected an invalid entry, got {other:?}"),
    }
}

/// A space with an admin and an editor.
fn two_authors() -> (World, Dev, Dev, [u8; 16], [u8; 16]) {
    let (admin, editor) = (Dev::author(), Dev::author());
    let (a, e) = (random(), random());
    let mut w = World::create(&admin, a);
    assert_eq!(
        w.act(&admin, add_author(e, Role::Editor, &editor)),
        EntryStatus::Valid
    );
    (w, admin, editor, a, e)
}

#[test]
fn genesis_creates_one_admin_in_a_trusted_epoch() {
    let admin = Dev::author();
    let a = random();
    let w = World::create(&admin, a);
    let m = w.client.membership();
    assert_eq!(m.authors[&a].role, Role::Admin);
    assert_eq!(m.admin_count(), 1);
    assert!(m.trusted_epoch);
    assert_eq!(m.last_valid_epoch.unwrap().epoch, 0);
    assert_eq!(w.client.history().epoch_at(0).unwrap().0, 0);
    assert!(
        w.client
            .access_differences(&w.client.server_access_list())
            .is_empty()
    );
}

#[test]
fn invalid_genesis_refuses_the_space() {
    let admin = Dev::author();
    let mut w = World::new();
    let mut body = genesis_body(&admin, random());
    // Live add on at genesis breaks settings rule 1.
    body.settings
        .as_mut()
        .unwrap()
        .publish_rules
        .calendar_live_add = true;
    let mut d = w.draft(true, body.clone());
    d.ops = vec![AccessOp::Add(bello_log::wire::AddOp {
        content: admin.record().content,
        log: admin.record().log,
        flag: Flag::Admin,
    })];
    d.wraps = Some(placeholder_wraps(&[admin.record().kem_key_id()]));
    let key = w.key(0);
    let e = d.seal(&key, admin.signer()).unwrap();
    assert!(w.server_check(&e).is_ok(), "the server can't see bodies");
    assert_eq!(
        w.serve_only(e.clone()),
        Err(Rejection::GenesisInvalid(Invalid::Settings))
    );
    assert!(matches!(
        w.client.take_alerts().as_slice(),
        [Alert::GenesisInvalid { .. }]
    ));
    assert_eq!(w.serve_only(e), Err(Rejection::Refused));
}

#[test]
fn authors_and_devices_are_added_by_the_right_signers() {
    let (mut w, admin, editor, _a, e) = two_authors();
    // The editor pairs a second device of its own.
    let e2 = Dev::author();
    assert_eq!(
        w.act(&editor, add_device(e, &e2, TranscriptKind::Pairing)),
        EntryStatus::Valid
    );
    // The admin adds a device for the editor through an invitation.
    let e3 = Dev::author();
    assert_eq!(
        w.act(&admin, add_device(e, &e3, TranscriptKind::Invitation)),
        EntryStatus::Valid
    );
    let m = w.client.membership();
    assert_eq!(m.authors[&e].devices.len(), 3);
    assert_eq!(m.devices[&e2.id()].sponsor, Some(editor.id()));
    assert_eq!(m.flag_of(&e3.id()), Some(Flag::Member));
    // A device-only member, by an admin.
    let panel = Dev::device_only();
    assert_eq!(w.act(&admin, add_device_only(&panel)), EntryStatus::Valid);
    assert_eq!(
        w.client.membership().devices[&panel.id()].owner,
        Owner::DeviceOnly("Wall panel".into())
    );
    // A viewer adds its own device by pairing.
    let (viewer, v) = (Dev::author(), random());
    w.act(&admin, add_author(v, Role::Viewer, &viewer));
    let v2 = Dev::author();
    assert_eq!(
        w.act(&viewer, add_device(v, &v2, TranscriptKind::Pairing)),
        EntryStatus::Valid
    );
}

#[test]
fn an_editor_adding_a_device_for_another_author_is_invalid_and_repaired() {
    let (mut w, admin, editor, a, _e) = two_authors();
    let stray = Dev::author();
    // The server lets a member add a member key, so it accepts this.
    let mut body = add_device(a, &stray, TranscriptKind::Pairing);
    assert_eq!(
        w.client.prepare(editor.id(), &body),
        Err(Invalid::NotPermitted)
    );
    let mut d = w.draft(false, body.clone());
    d.ops = vec![AccessOp::Add(bello_log::wire::AddOp {
        content: stray.record().content,
        log: stray.record().log,
        flag: Flag::Member,
    })];
    d.wraps = Some(placeholder_wraps(&[stray.record().kem_key_id()]));
    let key = w.key(0);
    let entry = d.seal(&key, editor.signer()).unwrap();
    assert_eq!(invalid(w.submit(entry).unwrap()), Invalid::NotPermitted);
    assert!(!w.client.membership().devices.contains_key(&stray.id()));
    // The stray key is on the server's list but not a member.
    let list = w.client.server_access_list();
    assert!(
        w.client
            .access_differences(&list)
            .contains(&AccessDifference::Stray(stray.id()))
    );
    // The stray key can sign; its entries are non-member no-ops.
    body = LogBody::new(EntryType::Rotate);
    body.key_link = Some(w.link());
    let mut d = w.draft(true, body);
    d.wraps = Some(placeholder_wraps(&[admin.record().kem_key_id()]));
    let key = w.key(1);
    let entry = d.seal(&key, stray.signer()).unwrap();
    assert_eq!(w.submit(entry).unwrap(), EntryStatus::NonMemberSigner);
    // The epoch it started has no trusted key.
    assert!(!w.client.membership().trusted_epoch);
    // Automatic repair: remove the editor's device and the stray key.
    let plans = w.client.pending_repairs();
    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].remove, editor.id());
    assert_eq!(plans[0].strays, vec![stray.id()]);
    let mut repair = LogBody::new(EntryType::Remove);
    let mut removed = vec![editor.id(), stray.id()];
    removed.sort();
    repair.removed = Some(removed.clone());
    repair.cuts = Some(cuts(&removed));
    assert_eq!(w.act(&admin, repair), EntryStatus::Valid);
    assert!(w.client.membership().trusted_epoch);
    assert!(w.client.pending_repairs().is_empty());
    assert!(
        w.client
            .access_differences(&w.client.server_access_list())
            .is_empty()
    );
    let _ = a;
}

#[test]
fn removal_starts_an_epoch_and_records_the_cut() {
    let (mut w, admin, editor, _a, e) = two_authors();
    let mut body = LogBody::new(EntryType::Remove);
    body.removed = Some(vec![editor.id()]);
    body.cuts = Some(vec![bello_log::body::Cut {
        device: editor.id(),
        seq: 7,
    }]);
    let seq = w.client.len();
    assert_eq!(w.act(&admin, body), EntryStatus::Valid);
    let m = w.client.membership();
    assert!(!m.devices.contains_key(&editor.id()));
    // The author stays, with no devices, when field 3 is absent.
    assert!(m.authors[&e].devices.is_empty());
    assert_eq!(m.last_valid_epoch.unwrap().epoch, 1);
    let h = &w.client.history().devices[&editor.id()];
    assert_eq!(h.removed, Some((seq, 7)));
    assert!(matches!(
        w.client.take_alerts().as_slice(),
        [
            ..,
            Alert::Notice {
                notice: Notice::Removed { .. },
                ..
            }
        ]
    ));
}

#[test]
fn non_admins_remove_only_devices_they_sponsored() {
    let (mut w, admin, editor, a, e) = two_authors();
    let e2 = Dev::author();
    w.act(&editor, add_device(e, &e2, TranscriptKind::Pairing));
    // e2 removes e1? e1 was sponsored by the admin: the server refuses.
    let mut body = LogBody::new(EntryType::Remove);
    body.removed = Some(vec![editor.id()]);
    body.cuts = Some(cuts(&[editor.id()]));
    body.key_link = Some(w.link());
    assert_eq!(w.client.prepare(e2.id(), &body), Err(Invalid::NotPermitted));
    // The editor removes e2, which it sponsored.
    let mut body = LogBody::new(EntryType::Remove);
    body.removed = Some(vec![e2.id()]);
    body.cuts = Some(cuts(&[e2.id()]));
    assert_eq!(w.act(&editor, body), EntryStatus::Valid);
    // The admin removes a whole non-admin author at once.
    let mut body = LogBody::new(EntryType::Remove);
    body.subject = Some(e);
    body.removed = Some(vec![editor.id()]);
    body.cuts = Some(cuts(&[editor.id()]));
    assert_eq!(w.act(&admin, body), EntryStatus::Valid);
    assert!(!w.client.membership().authors.contains_key(&e));
    let _ = a;
}

#[test]
fn self_removal_needs_a_rotate_from_a_remaining_device() {
    let (mut w, admin, editor, _a, e) = two_authors();
    let viewer = Dev::author();
    let v = random();
    w.act(&admin, add_author(v, Role::Viewer, &viewer));
    // An editor can't rotate while the epoch is trusted.
    let mut rotate = LogBody::new(EntryType::Rotate);
    rotate.key_link = Some(w.link());
    assert_eq!(
        w.client.prepare(viewer.id(), &rotate),
        Err(Invalid::NotPermitted)
    );
    // The editor leaves.
    assert_eq!(
        w.act(&editor, self_removal(&[editor.id()], Some(e))),
        EntryStatus::Valid
    );
    assert!(!w.client.membership().trusted_epoch);
    assert!(!w.client.membership().authors.contains_key(&e));
    // The server requires the next entry to start an epoch from another
    // device; a viewer's rotate does.
    assert_eq!(w.act(&viewer, rotate), EntryStatus::Valid);
    assert!(w.client.membership().trusted_epoch);
    // The epoch in effect just after the self-removal has no trusted key.
    let removal_seq = w.client.len() - 2;
    assert_eq!(w.client.history().epoch_at(removal_seq), None);
    assert!(w.client.history().epoch_at(removal_seq + 1).is_some());
}

#[test]
fn the_last_admin_cannot_leave() {
    let (w, admin, _editor, a, _e) = two_authors();
    let body = self_removal(&[admin.id()], Some(a));
    assert_eq!(w.client.prepare(admin.id(), &body), Err(Invalid::LastAdmin));
}

#[test]
fn promotion_and_direct_demotion() {
    let (mut w, admin, editor, a, e) = two_authors();
    let promote = change_role(e, Role::Admin, &[editor.id()]);
    assert_eq!(w.act(&admin, promote), EntryStatus::Valid);
    assert_eq!(
        w.client.membership().flag_of(&editor.id()),
        Some(Flag::Admin)
    );
    // Demoting an admin directly is valid only as an action. The server
    // refuses the set-flag, so a header without it is what a member could
    // get accepted: it is invalid.
    let demote = change_role(e, Role::Editor, &[editor.id()]);
    assert_eq!(
        w.client.prepare(admin.id(), &demote),
        Err(Invalid::OnlyAsAction)
    );
    let d = w.draft(false, demote);
    let key = w.key(0);
    let entry = d.seal(&key, admin.signer()).unwrap();
    assert_eq!(invalid(w.submit(entry).unwrap()), Invalid::OnlyAsAction);
    // A header whose ops don't match the body is invalid (invariant 8).
    let (viewer, v) = (Dev::author(), random());
    w.act(&admin, add_author(v, Role::Viewer, &viewer));
    let mut d = w.draft(false, change_role(v, Role::Editor, &[viewer.id()]));
    d.ops = vec![AccessOp::SetFlag(viewer.id(), Flag::Admin)];
    let entry = d.seal(&key, admin.signer()).unwrap();
    assert_eq!(invalid(w.submit(entry).unwrap()), Invalid::OpsMismatch);
    let _ = a;
}

#[test]
fn delayed_demotion_propose_cancel_execute() {
    let (mut w, admin, editor, a, e) = two_authors();
    w.act(&admin, change_role(e, Role::Admin, &[editor.id()]));
    let (third, t) = (Dev::author(), random());
    w.act(&admin, add_author(t, Role::Admin, &third));
    // Propose demoting the editor.
    let mut action = change_role(e, Role::Editor, &[]);
    action.cuts = None;
    assert_eq!(w.act(&admin, propose(action.clone())), EntryStatus::Valid);
    let r = w.head_ref();
    assert!(w.client.membership().proposals.contains_key(&r));
    // A second device of the proposer's author can't cancel it: the server
    // sees a different device and accepts, clients refuse.
    let a2 = Dev::author();
    w.act(&admin, add_device(a, &a2, TranscriptKind::Pairing));
    let c = w.draft(false, cancel(r));
    let mut c = c;
    c.ops = vec![AccessOp::Cancel(r)];
    let key = w.key(0);
    let entry = c.seal(&key, a2.signer()).unwrap();
    assert_eq!(invalid(w.submit(entry).unwrap()), Invalid::NotPermitted);
    // The server cancelled it, so it can never be executed: it is no
    // longer pending in the valid log either. Admin devices repair by
    // removing the device that cancelled it, and propose again.
    assert!(!w.client.membership().proposals.contains_key(&r));
    assert_eq!(w.client.pending_repairs()[0].remove, a2.id());
    let mut repair = LogBody::new(EntryType::Remove);
    repair.removed = Some(vec![a2.id()]);
    repair.cuts = Some(cuts(&[a2.id()]));
    assert_eq!(w.act(&third, repair), EntryStatus::Valid);
    assert_eq!(w.act(&admin, propose(action.clone())), EntryStatus::Valid);
    let r = w.head_ref();
    // After 72 hours another admin executes it, with the cut.
    w.wait_proposal_delay();
    let mut with_cut = action.clone();
    with_cut.cuts = Some(cuts(&[editor.id()]));
    assert_eq!(w.act(&third, execute(r, with_cut)), EntryStatus::Valid);
    assert_eq!(w.client.membership().authors[&e].role, Role::Editor);
    assert_eq!(
        w.client.membership().flag_of(&editor.id()),
        Some(Flag::Member)
    );
    assert!(w.client.membership().proposals.is_empty());
}

#[test]
fn an_execute_must_carry_the_proposed_action() {
    let (mut w, admin, editor, _a, e) = two_authors();
    w.act(&admin, change_role(e, Role::Admin, &[editor.id()]));
    let mut action = change_role(e, Role::Editor, &[]);
    action.cuts = None;
    w.act(&admin, propose(action.clone()));
    let r = w.head_ref();
    w.wait_proposal_delay();
    let mut other = change_role(e, Role::Viewer, &[editor.id()]);
    other.can_publish = Some(false);
    assert_eq!(
        w.client.prepare(editor.id(), &execute(r, other)),
        Err(Invalid::ActionMismatch)
    );
}

#[test]
fn early_execute_raises_an_alert() {
    let (mut w, admin, editor, _a, e) = two_authors();
    w.act(&admin, change_role(e, Role::Admin, &[editor.id()]));
    let mut action = change_role(e, Role::Editor, &[]);
    action.cuts = None;
    w.act(&admin, propose(action.clone()));
    let r = w.head_ref();
    w.client.take_alerts();
    // A hostile server skips the delay; the client sees it by its clock.
    let mut with_cut = action;
    with_cut.cuts = Some(cuts(&[editor.id()]));
    let entry = w.build(&editor, execute(r, with_cut));
    assert_eq!(
        w.server_check(&entry).err(),
        Some(RuleError::ProposalTooEarly)
    );
    assert_eq!(w.serve_only(entry), Ok(EntryStatus::Valid));
    assert!(
        w.client
            .take_alerts()
            .iter()
            .any(|a| matches!(a, Alert::EarlyExecute { .. }))
    );
}

#[test]
fn kit_recovery_cancel_and_activation() {
    let (mut w, admin, _editor, _a, _e) = two_authors();
    let kit = Kit::new();
    assert_eq!(w.act(&admin, add_recovery(&kit)), EntryStatus::Valid);
    assert_eq!(w.client.membership().recovery, Some(kit.id()));
    // The kit is used.
    let (found, p) = (Dev::author(), random());
    assert_eq!(
        w.act(&kit.as_dev(), recovery_add_device(p, &found)),
        EntryStatus::Valid
    );
    let r = w.head_ref();
    assert!(w.client.take_alerts().iter().any(|a| matches!(
        a,
        Alert::Notice {
            notice: Notice::KitUsed { .. },
            ..
        }
    )));
    // An admin cancels: the pending author and device go, a new epoch
    // starts.
    let mut c = cancel(r);
    c.subject = Some(p);
    c.removed = Some(vec![found.id()]);
    c.cuts = Some(cuts(&[found.id()]));
    assert_eq!(w.act(&admin, c), EntryStatus::Valid);
    assert!(!w.client.membership().authors.contains_key(&p));
    // Used again; this time nobody cancels and the device activates itself.
    let (found2, p2) = (Dev::author(), random());
    w.act(&kit.as_dev(), recovery_add_device(p2, &found2));
    let r2 = w.head_ref();
    w.wait_proposal_delay();
    let mut activation = change_role(p2, Role::Admin, &[found2.id()]);
    activation.can_publish = Some(true);
    assert_eq!(w.act(&found2, execute(r2, activation)), EntryStatus::Valid);
    assert_eq!(w.client.membership().authors[&p2].role, Role::Admin);
    assert_eq!(
        w.client.membership().flag_of(&found2.id()),
        Some(Flag::Admin)
    );
}

#[test]
fn kit_replacement_during_a_recovery_ends_it() {
    let (mut w, admin, _editor, _a, _e) = two_authors();
    let (kit, new_kit) = (Kit::new(), Kit::new());
    w.act(&admin, add_recovery(&kit));
    let mut replace = LogBody::new(EntryType::ReplaceRecovery);
    replace.recovery = Some(new_kit.record());
    w.act(&admin, propose(replace.clone()));
    let r = w.head_ref();
    let (found, p) = (Dev::author(), random());
    w.act(&kit.as_dev(), recovery_add_device(p, &found));
    w.wait_proposal_delay();
    // Executing the replacement must also remove the pending author.
    let mut ex = execute(r, replace.clone());
    assert_eq!(
        w.client
            .prepare(admin.id(), &{
                let mut b = ex.clone();
                b.action.as_mut().unwrap().key_link = Some(w.link());
                b
            })
            .err(),
        Some(Invalid::Fields)
    );
    ex.subject = Some(p);
    ex.removed = Some(vec![found.id()]);
    ex.cuts = Some(cuts(&[found.id()]));
    assert_eq!(w.act(&admin, ex), EntryStatus::Valid);
    let m = w.client.membership();
    assert_eq!(m.recovery, Some(new_kit.id()));
    assert!(!m.authors.contains_key(&p));
    assert!(m.proposals.is_empty());
    assert!(
        w.client
            .access_differences(&w.client.server_access_list())
            .is_empty()
    );
}

#[test]
fn removing_an_admin_author_is_delayed() {
    let (mut w, admin, editor, _a, e) = two_authors();
    w.act(&admin, change_role(e, Role::Admin, &[editor.id()]));
    let mut direct = LogBody::new(EntryType::Remove);
    direct.subject = Some(e);
    direct.removed = Some(vec![editor.id()]);
    direct.cuts = Some(cuts(&[editor.id()]));
    direct.key_link = Some(w.link());
    assert_eq!(
        w.client.prepare(admin.id(), &direct),
        Err(Invalid::OnlyAsAction)
    );
    // Removing the device alone is immediate.
    let mut device_only = direct.clone();
    device_only.subject = None;
    assert!(w.client.prepare(admin.id(), &device_only).is_ok());
    // As a delayed action.
    let mut action = LogBody::new(EntryType::Remove);
    action.subject = Some(e);
    action.removed = Some(vec![editor.id()]);
    w.act(&admin, propose(action.clone()));
    let r = w.head_ref();
    w.wait_proposal_delay();
    let mut with = action;
    with.cuts = Some(cuts(&[editor.id()]));
    assert_eq!(w.act(&admin, execute(r, with)), EntryStatus::Valid);
    assert!(!w.client.membership().authors.contains_key(&e));
}

#[test]
fn delete_space_as_an_action_stops_the_log() {
    let (mut w, admin, editor, _a, e) = two_authors();
    w.act(&admin, change_role(e, Role::Admin, &[editor.id()]));
    w.act(&admin, propose(LogBody::new(EntryType::DeleteSpace)));
    let r = w.head_ref();
    w.wait_proposal_delay();
    assert_eq!(
        w.act(&editor, execute(r, LogBody::new(EntryType::DeleteSpace))),
        EntryStatus::Valid
    );
    assert!(w.client.membership().deleted);
    // Nothing more can be appended: a client won't build it, and the
    // honest server refuses it, so a served one is a forgery.
    let body = settings_body(w.client.membership().settings.clone().unwrap());
    assert_eq!(w.client.prepare(admin.id(), &body), Err(Invalid::Deleted));
    let key = w.key(0);
    let entry = w.draft(false, body).seal(&key, admin.signer()).unwrap();
    assert_eq!(w.server_check(&entry).err(), Some(RuleError::Deleted));
    assert_eq!(
        w.serve_only(entry),
        Err(Rejection::Forgery(Forgery::Rule(RuleError::Deleted)))
    );
}

#[test]
fn settings_validity() {
    let (mut w, admin, editor, _a, _e) = two_authors();
    let mut s = w.client.membership().settings.clone().unwrap();
    s.publish_rules.calendar_live_add = true;
    assert_eq!(w.act(&admin, settings_body(s.clone())), EntryStatus::Valid);
    assert!(
        w.client
            .history()
            .settings_at(w.client.len() - 1)
            .unwrap()
            .publish_rules
            .calendar_live_add
    );
    assert!(
        !w.client
            .history()
            .settings_at(1)
            .unwrap()
            .publish_rules
            .calendar_live_add
    );
    // A changed directory entry is invalid.
    let mut bad = s.clone();
    *bad.directory.get_mut(&1).unwrap() = random();
    assert_eq!(
        w.client.prepare(admin.id(), &settings_body(bad)),
        Err(Invalid::Settings)
    );
    // A type code suite 1 doesn't define can't be added.
    let mut bad = s.clone();
    bad.directory.insert(6, random());
    assert_eq!(
        w.client.prepare(admin.id(), &settings_body(bad)),
        Err(Invalid::Settings)
    );
    // Only admins change settings.
    assert_eq!(
        w.client.prepare(editor.id(), &settings_body(s)),
        Err(Invalid::NotPermitted)
    );
}

#[test]
fn a_body_that_does_not_decode_is_invalid_by_a_member() {
    let (mut w, admin, editor, _a, _e) = two_authors();
    let d = w.draft(false, LogBody::new(EntryType::Rotate));
    let key = w.key(0);
    let entry = d
        .seal_plaintext(
            b"not cbor",
            &key,
            editor.signer(),
            FreshNonce::generate().unwrap(),
        )
        .unwrap();
    assert!(matches!(
        invalid(w.submit(entry).unwrap()),
        Invalid::BodyDecode(_)
    ));
    // A body encrypted under another key doesn't decrypt.
    let other = bello_crypto::kdf::EpochKey::generate().unwrap();
    let d = w.draft(
        false,
        settings_body(w.client.membership().settings.clone().unwrap()),
    );
    let mut entry = d.seal(&other, admin.signer()).unwrap();
    // Keep the right commitment so only the body is wrong.
    entry.header.epoch_key_id = w.server.as_ref().unwrap().epoch_key_id;
    let entry =
        bello_log::entry::sign_entry(entry.header, entry.body, entry.wraps_bytes, admin.signer())
            .unwrap();
    assert_eq!(invalid(w.submit(entry).unwrap()), Invalid::BodyDecrypt);
}

#[test]
fn a_forged_entry_is_rejected_without_removing_anyone() {
    let (mut w, admin, editor, _a, _e) = two_authors();
    // A hostile server inserts an entry naming the admin's key with a bad
    // signature: removing the editor.
    let mut body = LogBody::new(EntryType::Remove);
    body.removed = Some(vec![editor.id()]);
    body.cuts = Some(cuts(&[editor.id()]));
    let honest = w.build(&admin, body);
    let mut forged = honest.clone();
    forged.signature[0] ^= 1;
    assert_eq!(
        w.serve_only(forged),
        Err(Rejection::Forgery(Forgery::Rule(
            RuleError::BadLogSignature
        )))
    );
    assert!(w.client.membership().devices.contains_key(&editor.id()));
    assert!(matches!(
        w.client.take_alerts().as_slice(),
        [Alert::Forgery { .. }]
    ));
    // Bytes that don't decode are a forgery too.
    let keys = w.epoch_keys();
    assert!(matches!(
        w.client.append_bytes(b"\x00", Arrival::default(), &keys),
        Err(Rejection::Forgery(Forgery::Decode(_)))
    ));
    // The honest entry at that seq is still accepted.
    assert_eq!(w.submit(honest).unwrap(), EntryStatus::Valid);
}

#[test]
fn a_body_that_does_not_match_its_hash_is_a_forgery() {
    let (mut w, admin, _editor, _a, _e) = two_authors();
    let s = w.client.membership().settings.clone().unwrap();
    let mut entry = w.build(&admin, settings_body(s));
    entry.body.push(0);
    assert_eq!(w.server_check(&entry).err(), Some(RuleError::BodyHash));
    assert_eq!(
        w.serve_only(entry),
        Err(Rejection::Forgery(Forgery::Rule(RuleError::BodyHash)))
    );
}

#[test]
fn rollback_and_forks() {
    let (mut w, admin, editor, _a, _e) = two_authors();
    let s = w.client.membership().settings.clone().unwrap();
    w.act(&admin, settings_body(s.clone()));
    // A shorter served log is a rollback.
    assert!(w.client.check_served_head(1).is_err());
    assert!(matches!(
        w.client.take_alerts().as_slice(),
        [Alert::Rollback {
            verified_head: 2,
            served_head: 1
        }]
    ));
    // The same entry again is a duplicate.
    let (e2, _) = w.served[2].clone();
    let keys = w.epoch_keys();
    assert_eq!(
        w.client.append(e2, Arrival::default(), &keys),
        Ok(EntryStatus::Valid)
    );
    // A different, validly signed entry at a verified seq is a fork.
    let mut side = World {
        space: w.space,
        server: None,
        served: Vec::new(),
        now: w.now,
        keys: w.keys.clone(),
        client: MembershipLog::new(w.space),
    };
    for (e, _) in w.served.iter().take(2) {
        side.submit(e.clone()).unwrap();
    }
    let mut s2 = s.clone();
    s2.publish_rules.calendar_live_add = true;
    let fork = side.build(&admin, settings_body(s2));
    assert_eq!(
        w.client.append(fork.clone(), Arrival::default(), &keys),
        Err(Rejection::Fork)
    );
    assert!(matches!(
        w.client.take_alerts().as_slice(),
        [Alert::Fork { seq: 2, .. }]
    ));
    // With a bad signature it is a forgery instead.
    let mut forged = fork;
    forged.signature[5] ^= 1;
    assert_eq!(
        w.client.append(forged, Arrival::default(), &keys),
        Err(Rejection::Forgery(Forgery::Rule(
            RuleError::BadLogSignature
        )))
    );
    let _ = editor;
}

#[test]
fn anchors_are_checked() {
    let (w, admin, _editor, _a, _e) = two_authors();
    let keys = w.epoch_keys();
    let genesis = w.client.entry_hash(0).unwrap();
    let head = w.client.head().unwrap();
    let mut good = MembershipLog::with_anchor(Anchor {
        space_id: w.space,
        genesis_hash: genesis,
        head: Some(head),
    });
    for (e, t) in &w.served {
        good.append(
            e.clone(),
            Arrival {
                received_at: *t,
                local_time: None,
            },
            &keys,
        )
        .unwrap();
    }
    let mut bad = MembershipLog::with_anchor(Anchor {
        space_id: w.space,
        genesis_hash: genesis,
        head: Some((head.0, [9; 32])),
    });
    bad.append(w.served[0].0.clone(), Arrival::default(), &keys)
        .unwrap();
    assert_eq!(
        bad.append(w.served[1].0.clone(), Arrival::default(), &keys),
        Err(Rejection::AnchorMismatch)
    );
    let _ = admin;
}

#[test]
fn a_missing_key_holds_the_log() {
    let (w, _admin, _editor, _a, _e) = two_authors();
    let mut c = MembershipLog::new(w.space);
    let none = bello_envelope::memory::MemoryEpochKeys::new();
    assert_eq!(
        c.append(w.served[0].0.clone(), Arrival::default(), &none),
        Err(Rejection::NeedKey { epoch: 0 })
    );
    assert!(c.is_empty());
    // Out of order entries are not taken.
    let keys = w.epoch_keys();
    assert_eq!(
        c.append(w.served[1].0.clone(), Arrival::default(), &keys),
        Err(Rejection::OutOfOrder { expected: 0 })
    );
}

#[test]
fn a_no_op_removal_is_repaired_by_restoring_the_key() {
    let (mut w, admin, editor, _a, e) = two_authors();
    let e2 = Dev::author();
    w.act(&editor, add_device(e, &e2, TranscriptKind::Pairing));
    // The editor removes its sponsored device, but its body doesn't decode:
    // the server removes the key, the valid log doesn't.
    let mut d = w.draft(true, LogBody::new(EntryType::Remove));
    d.ops = vec![AccessOp::Remove(e2.id())];
    let mut wraps = vec![admin.record().kem_key_id(), editor.record().kem_key_id()];
    wraps.sort();
    d.wraps = Some(placeholder_wraps(&wraps));
    let epoch = d.body_epoch;
    let key = w.key(epoch);
    let entry = d
        .seal_plaintext(
            &[0xa0],
            &key,
            editor.signer(),
            FreshNonce::generate().unwrap(),
        )
        .unwrap();
    assert!(matches!(
        invalid(w.submit(entry).unwrap()),
        Invalid::BodyDecode(_)
    ));
    assert!(w.client.membership().devices.contains_key(&e2.id()));
    let plans = w.client.pending_repairs();
    assert_eq!(plans[0].remove, editor.id());
    assert_eq!(plans[0].restore, vec![e2.id()]);
    // The repair: remove the editor's device, restore e2's key.
    let mut repair = LogBody::new(EntryType::Remove);
    repair.removed = Some(vec![editor.id()]);
    repair.cuts = Some(cuts(&[editor.id()]));
    repair.restored = Some(vec![e2.id()]);
    assert_eq!(w.act(&admin, repair), EntryStatus::Valid);
    assert!(w.client.pending_repairs().is_empty());
    assert!(
        w.client
            .access_differences(&w.client.server_access_list())
            .is_empty()
    );
    // e2 is back on the server's list and can sign.
    let mut rotate = LogBody::new(EntryType::Rotate);
    rotate.key_link = Some(w.link());
    let entry = w.build(&admin, rotate);
    assert_eq!(w.submit(entry).unwrap(), EntryStatus::Valid);
    let _ = InnerOp::DeleteSpace;
}

#[test]
fn every_device_replaying_the_log_reaches_the_same_membership() {
    let (mut w, admin, editor, _a, e) = two_authors();
    let e2 = Dev::author();
    w.act(&editor, add_device(e, &e2, TranscriptKind::Pairing));
    w.act(&admin, add_device_only(&Dev::device_only()));
    let fresh = w.fresh_client();
    assert_eq!(fresh.membership(), w.client.membership());
    assert_eq!(fresh.history(), w.client.history());
    assert_eq!(fresh.server_view(), w.client.server_view());
}

#[test]
fn a_member_cannot_make_its_own_device_unremovable() {
    let (mut w, admin, editor, _a, _e) = two_authors();
    // The editor's header removes its own key, but its body doesn't
    // decode: the server takes the key off its list, the valid log keeps
    // the device.
    let mut d = w.draft(false, LogBody::new(EntryType::SelfRemoval));
    d.ops = vec![AccessOp::Remove(editor.id())];
    let key = w.key(0);
    let entry = d
        .seal_plaintext(
            &[0xa0],
            &key,
            editor.signer(),
            FreshNonce::generate().unwrap(),
        )
        .unwrap();
    assert!(matches!(
        invalid(w.submit(entry).unwrap()),
        Invalid::BodyDecode(_)
    ));
    assert!(w.client.membership().devices.contains_key(&editor.id()));
    let plans = w.client.pending_repairs();
    assert_eq!(plans[0].remove, editor.id());
    assert!(
        plans[0].restore.is_empty(),
        "never restore the device being removed"
    );
    // The repair removes it from the valid log with no op for it (the
    // server no longer lists it), and starts the epoch the server requires.
    let mut repair = LogBody::new(EntryType::Remove);
    repair.removed = Some(vec![editor.id()]);
    repair.cuts = Some(cuts(&[editor.id()]));
    let p = w.client.prepare(admin.id(), &{
        let mut b = repair.clone();
        b.key_link = Some(w.link());
        b
    });
    assert_eq!(p.unwrap().ops, vec![]);
    assert_eq!(w.act(&admin, repair), EntryStatus::Valid);
    assert!(!w.client.membership().devices.contains_key(&editor.id()));
    assert!(w.client.pending_repairs().is_empty());
    assert!(
        w.client
            .access_differences(&w.client.server_access_list())
            .is_empty()
    );
}

#[test]
fn a_demoted_admin_cannot_remove_the_panel_it_paired() {
    let (mut w, admin, editor, a, e) = two_authors();
    // The editor becomes an admin and pairs the communicator's device.
    w.act(&admin, change_role(e, Role::Admin, &[editor.id()]));
    let panel = Dev::device_only();
    w.act(&editor, add_device_only(&panel));
    assert_eq!(
        w.client.membership().devices[&panel.id()].sponsor,
        Some(editor.id())
    );
    // The first admin demotes it by an executed proposal.
    let mut action = change_role(e, Role::Editor, &[]);
    action.cuts = None;
    w.act(&admin, propose(action.clone()));
    let r = w.head_ref();
    w.wait_proposal_delay();
    action.cuts = Some(cuts(&[editor.id()]));
    assert_eq!(w.act(&admin, execute(r, action)), EntryStatus::Valid);
    // The server still lets it remove a key it sponsored; clients don't.
    let mut body = LogBody::new(EntryType::Remove);
    body.removed = Some(vec![panel.id()]);
    body.cuts = Some(cuts(&[panel.id()]));
    body.key_link = Some(w.link());
    assert_eq!(
        w.client.prepare(editor.id(), &body),
        Err(Invalid::NotPermitted)
    );
    let mut d = w.draft(true, body);
    d.ops = vec![AccessOp::Remove(panel.id())];
    let mut recipients = vec![admin.record().kem_key_id(), editor.record().kem_key_id()];
    recipients.sort();
    d.wraps = Some(placeholder_wraps(&recipients));
    let epoch = d.body_epoch;
    let key = w.key(epoch);
    let entry = d.seal(&key, editor.signer()).unwrap();
    assert_eq!(invalid(w.submit(entry).unwrap()), Invalid::NotPermitted);
    assert!(w.client.membership().devices.contains_key(&panel.id()));
    let _ = a;
}

#[test]
fn a_served_head_below_the_anchor_is_a_rollback() {
    let (w, _admin, _editor, _a, _e) = two_authors();
    let keys = w.epoch_keys();
    let head = w.client.head().unwrap();
    let mut c = MembershipLog::with_anchor(Anchor {
        space_id: w.space,
        genesis_hash: w.client.entry_hash(0).unwrap(),
        head: Some(head),
    });
    assert!(!c.anchored_head_reached());
    assert_eq!(c.check_served_head(head.0 - 1), Err(Rejection::Rollback));
    assert!(matches!(
        c.take_alerts().as_slice(),
        [Alert::Rollback { .. }]
    ));
    for (e, t) in &w.served {
        c.append(
            e.clone(),
            Arrival {
                received_at: *t,
                local_time: None,
            },
            &keys,
        )
        .unwrap();
    }
    assert!(c.anchored_head_reached());
    assert!(c.check_served_head(head.0).is_ok());
}

#[test]
fn an_epoch_without_a_wrap_for_a_member_is_invalid_without_its_key() {
    let (mut w, admin, editor, _a, _e) = two_authors();
    // The editor's device verifies the log as itself.
    let mut victim = MembershipLog::new(w.space);
    victim.set_own_device(editor.id());
    let keys = w.epoch_keys();
    for (e, t) in &w.served {
        victim
            .append(
                e.clone(),
                Arrival {
                    received_at: *t,
                    local_time: None,
                },
                &keys,
            )
            .unwrap();
    }
    // The admin rotates but wraps only to itself.
    let mut rotate = LogBody::new(EntryType::Rotate);
    rotate.key_link = Some(w.link());
    let mut d = w.draft(true, rotate);
    d.wraps = Some(placeholder_wraps(&[admin.record().kem_key_id()]));
    let epoch = d.body_epoch;
    let key = w.key(epoch);
    let entry = d.seal(&key, admin.signer()).unwrap();
    assert_eq!(invalid(w.submit(entry.clone()).unwrap()), Invalid::Wraps);
    // The editor never gets the new key, but doesn't stall: it reaches the
    // same verdict from the plaintext recipients.
    let old_keys = {
        let mut k = bello_envelope::memory::MemoryEpochKeys::new();
        k.insert(
            0,
            bello_crypto::kdf::EpochKey::from_secret_bytes(&w.keys[&0]),
        );
        k
    };
    assert_eq!(
        victim.append(entry, Arrival::default(), &old_keys),
        Ok(EntryStatus::InvalidByMember(Invalid::Wraps))
    );
    assert_eq!(victim.membership(), w.client.membership());
}
