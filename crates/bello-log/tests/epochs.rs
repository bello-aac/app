// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Epoch keys (encryption chunk 6): generation, wraps, the key history
//! chain, rotation, the concurrent epoch rules and provisional keys, over
//! the multi-device harness, where every device opens its own wraps. The
//! adversarial cases give devices corrupted, mismatched or missing wraps and
//! keys, and check every device reaches the same verdict.

mod common;
mod harness;

use bello_crypto::kdf::EpochKey;
use bello_envelope::{EpochKeys, Kind};
use bello_log::body::{EntryType, LogBody, Role};
use bello_log::entry::{Wrap, build_wraps, decode_wraps, encode_wraps, open_body};
use bello_log::epochs::{
    BuildFailure, JoinError, LogKeys, Received, WrapFault, needs_rotation, open_wrap,
    rotate_if_needed,
};
use bello_log::epochs::{ConfirmError, JoinState};
use bello_log::rules::RuleError;
use bello_log::wire::{AccessOp, KeyId, LogEntry};
use bello_log::{
    Alert, Anchor, Arrival, EntryStatus, Forgery, Invalid, Keyring, MembershipLog, Rejection,
    build_entry,
};
use common::*;
use harness::*;

const PUBLISH: Kind = Kind::Publish { counter: 1 };

/// Admin, an editor (who may publish) and a viewer.
fn family() -> Net {
    let mut net = Net::new(Dev::author());
    let (editor, viewer) = (Dev::author(), Dev::author());
    net.act("admin", add_author(random(), Role::Editor, &editor));
    net.act("admin", add_author(random(), Role::Viewer, &viewer));
    net.join("editor", editor);
    net.join("viewer", viewer);
    net
}

fn names(net: &Net) -> Vec<&'static str> {
    net.nodes.keys().copied().collect()
}

/// Every member device's KEM key, as a new-epoch entry must wrap to.
fn every_device(net: &Net) -> Vec<(KeyId, bello_crypto::hpke::KemPublicKey)> {
    net.world
        .client
        .membership()
        .devices
        .values()
        .map(|d| (d.kem_key_id, (*d.kem_key).clone()))
        .collect()
}

/// An entry signed by `signer`'s node key over `body`, sealed under `key`,
/// with wraps of `key` to `recipients` that `tamper` may change. The header
/// commits to whatever wraps result, so the server accepts it if its
/// other checks pass; only the wraps' contents are wrong.
fn signed_with_wraps(
    net: &Net,
    signer: &Dev,
    body: LogBody,
    key: &EpochKey,
    recipients: &[(KeyId, bello_crypto::hpke::KemPublicKey)],
    tamper: impl FnOnce(&mut Vec<Wrap>),
) -> LogEntry {
    let mut draft = net.world.draft(true, body);
    let refs: Vec<_> = recipients.iter().map(|(id, k)| (*id, k)).collect();
    let wraps = build_wraps(
        &net.world.space,
        draft.seq,
        &draft.prev_hash,
        draft.body_epoch,
        key,
        &refs,
    )
    .unwrap();
    let mut wraps = decode_wraps(&wraps).unwrap();
    tamper(&mut wraps);
    draft.wraps = Some(encode_wraps(wraps).unwrap());
    draft.seal(key, signer.signer()).unwrap()
}

/// A rotate by `signer` with the right link, under a fresh key.
fn rotate_body(net: &Net) -> LogBody {
    let mut b = LogBody::new(EntryType::Rotate);
    b.key_link = Some(net.world.link());
    b
}

/// Serves `e` through the honest server to every node. The reference
/// client is told `key`, the key `e` commits to.
fn serve(net: &mut Net, e: LogEntry, key: &EpochKey) -> EntryStatus {
    net.world
        .keys
        .insert(e.header.body_epoch, *key.expose_secret());
    let status = net.world.submit(e).unwrap();
    net.sync_all();
    status
}

/// The status every node gave the entry at `seq`.
fn statuses(net: &Net, seq: u64) -> Vec<EntryStatus> {
    names(net)
        .iter()
        .map(|n| net.node(n).log.entries()[seq as usize].status)
        .collect()
}

#[test]
fn keys_reach_members_only_through_their_wraps() {
    let mut net = family();
    let before: Vec<_> = names(&net)
        .iter()
        .map(|n| net.node(n).keyring.epochs())
        .collect();
    assert!(before.iter().all(|e| e == &[0].into()));

    // The admin removes the viewer: a new epoch with a fresh key, wrapped to
    // the remaining devices only.
    let viewer = net.node("viewer").id();
    let mut remove = LogBody::new(EntryType::Remove);
    remove.removed = Some(vec![viewer]);
    remove.cuts = Some(cuts(&[viewer]));
    assert_eq!(net.act("admin", remove), EntryStatus::Valid);
    let removal = net.world.served.last().unwrap().0.clone();
    assert!(removal.header.new_epoch);
    for n in ["admin", "editor"] {
        assert_eq!(net.node(n).keyring.epochs(), [0, 1].into(), "{n}");
        assert_eq!(net.node(n).log.len(), net.world.served.len() as u64);
    }
    // The removed device has no wrap in the removal and stops there.
    assert!(
        !removal
            .wraps_bytes
            .as_deref()
            .map(|w| bello_log::entry::wrap_recipients(w).unwrap())
            .unwrap()
            .contains(&net.node("viewer").dev.kem_id())
    );
    assert_eq!(net.node("viewer").keyring.epochs(), [0].into());
    assert_eq!(
        net.sync("viewer").first().cloned(),
        Some(Err(Rejection::NeedKey { epoch: 1 }))
    );

    // Content sealed afterwards opens for members and not for the removed
    // device, which still opens what it had.
    let old = {
        let keys = net.keys_of("viewer");
        assert!(keys.epoch_key(0).is_some());
        keys
    };
    let after = net.seal("editor", 1, Kind::Change, b"after the removal");
    assert_eq!(after.header().epoch, 1);
    net.upload(after.clone()).unwrap();
    for n in ["admin", "editor"] {
        net.deliver_all(n);
        assert!(net.evaluate(n).accepted.contains_key(&after.hash()), "{n}");
    }
    assert!(old.epoch_key(1).is_none());
    assert!(net.keys_of("viewer").epoch_key(1).is_none());
}

#[test]
fn an_admin_rotates_at_any_time_and_everyone_gets_the_key() {
    let mut net = family();
    let signer_before = net.node("admin").keyring.epochs();
    assert_eq!(
        net.act("admin", LogBody::new(EntryType::Rotate)),
        EntryStatus::Valid
    );
    assert_eq!(signer_before, [0].into());
    for n in names(&net) {
        assert_eq!(net.node(n).keyring.epochs(), [0, 1].into(), "{n}");
        assert_eq!(
            net.node(n).keyring.sealing_key(&net.node(n).log).unwrap().0,
            1
        );
    }
    // An editor may not rotate while the epoch is trusted.
    assert_eq!(
        net.build("editor", LogBody::new(EntryType::Rotate)).err(),
        Some(BuildFailure::Invalid(Invalid::NotPermitted))
    );
}

#[test]
fn a_joining_device_walks_the_chain_back_to_genesis() {
    let mut net = family();
    let early = net.seal("editor", 1, Kind::Change, b"in epoch 0");
    net.upload(early.clone()).unwrap();
    // Three more epochs: a rotate, a removal, a rotate.
    net.act("admin", LogBody::new(EntryType::Rotate));
    let viewer = net.node("viewer").id();
    let mut remove = LogBody::new(EntryType::Remove);
    remove.removed = Some(vec![viewer]);
    remove.cuts = Some(cuts(&[viewer]));
    net.act("admin", remove);
    net.act("admin", LogBody::new(EntryType::Rotate));
    let late = net.seal("editor", 1, Kind::Change, b"in epoch 3");
    net.upload(late.clone()).unwrap();

    let newcomer = Dev::author();
    net.act("admin", add_author(random(), Role::Viewer, &newcomer));
    net.join("newcomer", newcomer);
    let n = net.node("newcomer");
    assert_eq!(n.keyring.epochs(), [0, 1, 2, 3].into());
    assert_eq!(n.log.len(), net.world.served.len() as u64);
    assert_eq!(n.log.membership(), net.node("admin").log.membership());
    // History access: it opens content from every epoch.
    net.deliver_all("newcomer");
    let ev = net.evaluate("newcomer");
    assert!(ev.accepted.contains_key(&early.hash()));
    assert!(ev.accepted.contains_key(&late.hash()));
}

#[test]
fn a_joining_device_passes_over_an_epoch_a_no_op_started() {
    let mut net = family();
    // An editor rotates while the epoch is trusted: not permitted, but the
    // server accepts it. Everyone holding the key finds it invalid.
    let key = EpochKey::generate().unwrap();
    let recipients = every_device(&net);
    let editor = net.node("editor");
    let e = signed_with_wraps(
        &net,
        &editor.dev,
        rotate_body(&net),
        &key,
        &recipients,
        |_| {},
    );
    let seq = e.header.seq;
    assert_eq!(
        serve(&mut net, e, &key),
        EntryStatus::InvalidByMember(Invalid::NotPermitted)
    );
    assert!(
        statuses(&net, seq)
            .iter()
            .all(|s| *s == EntryStatus::InvalidByMember(Invalid::NotPermitted))
    );
    assert!(needs_rotation(&net.node("admin").log));
    // The admin's repair removes the editor's device and starts an epoch
    // whose link skips the no-op one.
    let plan = net.node("admin").log.pending_repairs().remove(0);
    let mut repair = LogBody::new(EntryType::Remove);
    repair.removed = Some(vec![plan.remove]);
    repair.cuts = Some(cuts(&[plan.remove]));
    assert_eq!(net.act("admin", repair), EntryStatus::Valid);
    let repair_entry = net.world.served.last().unwrap().0.clone();
    assert_eq!(repair_entry.header.body_epoch, 2);

    // A device joining now never gets epoch 1's key: the chain links epoch 2
    // to epoch 0. It classifies the no-op entry as a no-op, but can't check
    // it, so it alerts and acts on nothing until its user confirms.
    let newcomer = Dev::author();
    net.act("admin", add_author(random(), Role::Editor, &newcomer));
    net.join_unconfirmed("newcomer", newcomer);
    let n = net.node("newcomer");
    assert_eq!(n.keyring.epochs(), [0, 2].into());
    assert!(n.keyring.skipped(1));
    assert_eq!(n.keyring.passed_over(), &[1].into());
    assert_eq!(
        n.keyring.join_state(&n.log),
        JoinState::NeedsConfirmation {
            passed_over: vec![1]
        }
    );
    assert!(n.keyring.envelope_keys(&n.log).epoch_key(2).is_none());
    assert!(n.keyring.sealing_key(&n.log).is_none());
    assert_eq!(
        net.build("newcomer", LogBody::new(EntryType::Rotate)).err(),
        Some(BuildFailure::NotReady)
    );
    let alerts = net.alerts("newcomer");
    assert_eq!(
        alerts
            .iter()
            .filter(|a| matches!(a, Alert::JoinNeedsConfirmation { .. }))
            .count(),
        1
    );
    // A second device joins the same way. Two devices that both need
    // confirmation can't confirm each other.
    let other = Dev::author();
    net.act("admin", add_author(random(), Role::Viewer, &other));
    net.join_unconfirmed("other", other);
    let other_scan = net.scan("other");
    assert!(!other_scan.joined);
    let n = net.node_mut("newcomer");
    assert_eq!(
        n.keyring.confirm_join(&n.log, &other_scan),
        Err(ConfirmError::ConfirmerNotJoined)
    );
    // A scan from another head asks for a sync and a new scan.
    let stale = net.scan("admin");
    net.act("admin", LogBody::new(EntryType::Rotate));
    let n = net.node_mut("newcomer");
    assert_eq!(
        n.keyring.confirm_join(&n.log, &stale),
        Err(ConfirmError::DifferentHead)
    );
    // Its user compares with the admin's device at the same head: the
    // digests match, and the device acts as a member. The admin's author
    // added it, which the app warns about.
    let scan = net.scan("admin");
    let n = net.node_mut("newcomer");
    let confirmed = n.keyring.confirm_join(&n.log, &scan).unwrap();
    assert!(confirmed.by_adder);
    assert_eq!(n.keyring.confirmation(), Some(confirmed.record));
    assert_eq!(n.keyring.join_state(&n.log), JoinState::Joined);
    assert!(n.keyring.sealing_key(&n.log).is_some());
    // Now joined, it can vouch for the other device.
    let scan = net.scan("newcomer");
    assert!(scan.joined);
    let o = net.node_mut("other");
    assert!(!o.keyring.confirm_join(&o.log, &scan).unwrap().by_adder);

    // After a restart the device rebuilds its keyring, verifies the log
    // again and re-confirms against its stored record, without a scan.
    let stored = confirmed.record;
    let newcomer_dev = &net.node("newcomer").dev;
    let served: Vec<LogEntry> = net.world.served.iter().map(|(e, _)| e.clone()).collect();
    let mut keyring = Keyring::new(net.world.space, newcomer_dev.kem_id());
    keyring.join(&served, &newcomer_dev.kem_private).unwrap();
    let mut log = MembershipLog::new(net.world.space);
    for (e, t) in &net.world.served {
        let arrival = Arrival {
            received_at: *t,
            local_time: None,
        };
        keyring
            .append(&mut log, e.clone(), arrival, &newcomer_dev.kem_private)
            .unwrap();
    }
    assert!(matches!(
        keyring.join_state(&log),
        JoinState::NeedsConfirmation { .. }
    ));
    let forged = bello_log::epochs::JoinRecord {
        digest: [7; 32],
        ..stored
    };
    assert_eq!(
        keyring.confirm_with_record(&log, &forged),
        Err(ConfirmError::Mismatch)
    );
    let too_early = bello_log::epochs::JoinRecord {
        head_seq: seq - 1,
        digest: log.verdict_digest_at(seq - 1).unwrap(),
    };
    assert_eq!(
        keyring.confirm_with_record(&log, &too_early),
        Err(ConfirmError::NotCovered)
    );
    keyring.confirm_with_record(&log, &stored).unwrap();
    assert_eq!(keyring.join_state(&log), JoinState::Joined);
    // Confirming only after the replay, as above, has already raised the
    // alert again.
    assert!(
        log.take_alerts()
            .iter()
            .any(|a| matches!(a, Alert::JoinNeedsConfirmation { .. }))
    );

    // Given back before the replay, the stored record confirms the join as
    // soon as the log reaches its head, with no alert (issue 39, F1).
    let replay = |record: bello_log::epochs::JoinRecord| {
        let mut keyring = Keyring::new(net.world.space, newcomer_dev.kem_id());
        keyring.restore_confirmation(record);
        keyring.join(&served, &newcomer_dev.kem_private).unwrap();
        let mut log = MembershipLog::new(net.world.space);
        let mut states = Vec::new();
        for (e, t) in &net.world.served {
            let arrival = Arrival {
                received_at: *t,
                local_time: None,
            };
            keyring
                .append(&mut log, e.clone(), arrival, &newcomer_dev.kem_private)
                .unwrap();
            states.push(keyring.join_state(&log));
        }
        let alerted = log
            .take_alerts()
            .iter()
            .any(|a| matches!(a, Alert::JoinNeedsConfirmation { .. }));
        (keyring, log, states, alerted)
    };
    let (keyring, log, states, alerted) = replay(stored);
    assert!(!alerted);
    assert_eq!(keyring.join_state(&log), JoinState::Joined);
    assert_eq!(keyring.confirmation(), Some(stored));
    assert!(keyring.sealing_key(&log).is_some());
    // It acted on nothing before reaching the record's head.
    assert!(
        states[..stored.head_seq as usize]
            .iter()
            .all(|s| *s != JoinState::Joined)
    );
    // A stored record that doesn't confirm the view (altered, or from a
    // misled run) alerts once the log reaches it, and the device stays
    // unconfirmed.
    let (keyring, log, _, alerted) = replay(forged);
    assert!(alerted);
    assert!(matches!(
        keyring.join_state(&log),
        JoinState::NeedsConfirmation { .. }
    ));
    assert_eq!(keyring.confirmation(), None);
    let (keyring, log, _, alerted) = replay(too_early);
    assert!(alerted);
    assert!(matches!(
        keyring.join_state(&log),
        JoinState::NeedsConfirmation { .. }
    ));
    let n = net.node("newcomer");
    assert_eq!(
        n.log.entries()[seq as usize].status,
        EntryStatus::InvalidByMember(Invalid::Unreadable)
    );
    assert_eq!(n.log.len(), net.world.served.len() as u64);
    assert_eq!(n.log.membership(), net.node("admin").log.membership());
    assert_eq!(n.log.history(), net.node("admin").log.history());
    assert_eq!(
        n.log.pending_repairs(),
        net.node("admin").log.pending_repairs()
    );
}

/// One device's wrap is corrupted in an entry that starts an epoch. It
/// can't open it; everyone else finds it isn't the derivation. All agree the
/// entry is invalid, and an automatic rotate restores a trusted epoch.
#[test]
fn a_corrupted_wrap_is_invalid_on_every_device_and_cannot_stall_one() {
    let mut net = family();
    let viewer_kem = net.node("viewer").dev.kem_id();
    let key = EpochKey::generate().unwrap();
    let recipients = every_device(&net);
    let admin = &net.node("admin").dev;
    let e = signed_with_wraps(&net, admin, rotate_body(&net), &key, &recipients, |w| {
        let mine = w.iter_mut().find(|w| w.recipient == viewer_kem).unwrap();
        mine.ct[0] ^= 1;
    });
    let seq = e.header.seq;
    assert_eq!(
        open_wrap(&e, &viewer_kem, &net.node("viewer").dev.kem_private).err(),
        Some(WrapFault::Open)
    );
    assert_eq!(
        serve(&mut net, e, &key),
        EntryStatus::InvalidByMember(Invalid::Wraps)
    );
    assert!(
        statuses(&net, seq)
            .iter()
            .all(|s| *s == EntryStatus::InvalidByMember(Invalid::Wraps))
    );
    // Nobody is stalled, and nobody uses the key of the no-op epoch.
    for n in names(&net) {
        let node = net.node(n);
        assert_eq!(node.log.len(), net.world.served.len() as u64, "{n}");
        assert!(node.keyring.sealing_key(&node.log).is_none(), "{n}");
    }
    assert!(net.try_seal("editor", 1, Kind::Change, b"waits").is_none());

    // Any remaining author device rotates; the admin's is dropped as moot.
    let editor = net.node("editor");
    let rotate = rotate_if_needed(
        &editor.log,
        &editor.keyring,
        editor.id(),
        editor.dev.signer(),
    )
    .unwrap()
    .unwrap();
    let admin = net.node("admin");
    let late = rotate_if_needed(&admin.log, &admin.keyring, admin.id(), admin.dev.signer())
        .unwrap()
        .unwrap();
    assert_eq!(net.submit("editor", rotate).unwrap(), EntryStatus::Valid);
    assert_eq!(net.submit("admin", late), Err(RuleError::Conflict));
    net.sync_all();
    let admin = net.node("admin");
    assert!(
        rotate_if_needed(&admin.log, &admin.keyring, admin.id(), admin.dev.signer())
            .unwrap()
            .is_none()
    );
    for n in names(&net) {
        let node = net.node(n);
        assert_eq!(node.keyring.sealing_key(&node.log).unwrap().0, 2, "{n}");
    }
}

#[test]
fn a_wrap_that_opens_but_is_not_the_derivation_is_invalid_everywhere() {
    let mut net = family();
    let viewer_kem = net.node("viewer").dev.kem_id();
    let viewer_pk = net.node("viewer").dev.kem.clone();
    let key = EpochKey::generate().unwrap();
    let recipients = every_device(&net);
    let admin = &net.node("admin").dev;
    let body = rotate_body(&net);
    let draft = net.world.draft(true, body.clone());
    let e = signed_with_wraps(&net, admin, body, &key, &recipients, |w| {
        let info = bello_log::entry::wrap_info(
            &draft.space_id,
            draft.seq,
            &draft.prev_hash,
            draft.body_epoch,
            &bello_crypto::kdf::epoch_key_id(
                &key,
                &bello_crypto::SpaceId(draft.space_id),
                draft.body_epoch,
            )
            .0,
            &viewer_kem,
        );
        let (enc, ct) = bello_crypto::hpke::wrap_with_seed_for_known_answer_tests(
            &viewer_pk, &info, &key, &[7; 64],
        )
        .unwrap();
        let mine = w.iter_mut().find(|w| w.recipient == viewer_kem).unwrap();
        mine.enc = enc.as_bytes().to_vec();
        mine.ct = ct;
    });
    // The viewer's wrap opens to the right key: only the derivation check
    // finds it, and every device runs it.
    assert!(matches!(
        open_wrap(&e, &viewer_kem, &net.node("viewer").dev.kem_private),
        Ok(Some(_))
    ));
    let seq = e.header.seq;
    serve(&mut net, e, &key);
    assert!(
        statuses(&net, seq)
            .iter()
            .all(|s| *s == EntryStatus::InvalidByMember(Invalid::Wraps))
    );
}

#[test]
fn wraps_of_another_key_or_under_a_wrong_commitment_are_invalid_everywhere() {
    // Every wrap carries a key other than the one the header commits to.
    let mut net = family();
    let key = EpochKey::generate().unwrap();
    let other = EpochKey::generate().unwrap();
    let recipients = every_device(&net);
    let admin = &net.node("admin").dev;
    let body = rotate_body(&net);
    let draft = net.world.draft(true, body.clone());
    let refs: Vec<_> = recipients.iter().map(|(id, k)| (*id, k)).collect();
    let commitment =
        bello_crypto::kdf::epoch_key_id(&key, &bello_crypto::SpaceId(draft.space_id), 1).0;
    // Wraps of `other` made with the info naming `key`'s commitment: they
    // open, but to a key that fails the commitment.
    let wraps: Vec<Wrap> = refs
        .iter()
        .map(|(id, pk)| {
            let info = bello_log::entry::wrap_info(
                &draft.space_id,
                draft.seq,
                &draft.prev_hash,
                1,
                &commitment,
                id,
            );
            let (enc, ct) = bello_crypto::hpke::wrap_epoch_key(pk, &info, &other).unwrap();
            Wrap {
                recipient: *id,
                enc: enc.as_bytes().to_vec(),
                ct,
            }
        })
        .collect();
    let mut d = draft;
    d.wraps = Some(encode_wraps(wraps).unwrap());
    let e = d.seal(&key, admin.signer()).unwrap();
    let viewer = net.node("viewer");
    assert_eq!(
        open_wrap(&e, &viewer.dev.kem_id(), &viewer.dev.kem_private).err(),
        Some(WrapFault::Commitment)
    );
    let seq = e.header.seq;
    serve(&mut net, e, &key);
    assert!(
        statuses(&net, seq)
            .iter()
            .all(|s| *s == EntryStatus::InvalidByMember(Invalid::Wraps))
    );

    // Wraps of the right key, but derived for a different commitment than
    // the header's: nobody's wrap opens under the header's info.
    let mut net = family();
    let key = EpochKey::generate().unwrap();
    let recipients = every_device(&net);
    let mut d = net.world.draft(true, rotate_body(&net));
    let refs: Vec<_> = recipients.iter().map(|(id, k)| (*id, k)).collect();
    // Wrapped as if at another position, so the derivation and info differ.
    d.wraps = Some(build_wraps(&net.world.space, d.seq + 1, &d.prev_hash, 1, &key, &refs).unwrap());
    let e = d.seal(&key, net.node("admin").dev.signer()).unwrap();
    let seq = e.header.seq;
    serve(&mut net, e, &key);
    assert!(
        statuses(&net, seq)
            .iter()
            .all(|s| *s == EntryStatus::InvalidByMember(Invalid::Wraps))
    );
}

#[test]
fn corrupting_every_wrap_cannot_freeze_the_space() {
    let mut net = family();
    let key = EpochKey::generate().unwrap();
    let recipients = every_device(&net);
    let viewer = &net.node("viewer").dev;
    // A viewer may not rotate, so this is invalid twice over; nobody can
    // read its body, and nobody needs to.
    let e = signed_with_wraps(&net, viewer, rotate_body(&net), &key, &recipients, |w| {
        for x in w.iter_mut() {
            x.ct[5] ^= 0x40;
        }
    });
    let seq = e.header.seq;
    serve(&mut net, e, &key);
    for n in names(&net) {
        assert_eq!(
            net.node(n).log.entries()[seq as usize].status,
            EntryStatus::InvalidByMember(Invalid::Wraps),
            "{n}"
        );
    }
    // The space goes on: a rotate, then content.
    let editor = net.node("editor");
    let rotate = rotate_if_needed(
        &editor.log,
        &editor.keyring,
        editor.id(),
        editor.dev.signer(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(net.submit("editor", rotate).unwrap(), EntryStatus::Valid);
    net.sync_all();
    let env = net.seal("admin", 1, PUBLISH, b"still going");
    net.upload(env.clone()).unwrap();
    for n in names(&net) {
        net.deliver_all(n);
        assert!(net.evaluate(n).accepted.contains_key(&env.hash()), "{n}");
    }
}

#[test]
fn wraps_the_server_changes_are_forgeries() {
    let mut net = family();
    net.act("admin", LogBody::new(EntryType::Rotate));
    let (entry, _) = net.world.served.last().unwrap().clone();
    // Swap the viewer's wrap for a corrupted one without re-signing.
    let viewer_kem = net.node("viewer").dev.kem_id();
    let mut wraps = decode_wraps(entry.wraps_bytes.as_ref().unwrap()).unwrap();
    wraps
        .iter_mut()
        .find(|w| w.recipient == viewer_kem)
        .unwrap()
        .ct[0] ^= 1;
    let mut forged = entry.clone();
    forged.wraps_bytes = Some(encode_wraps(wraps).unwrap());
    let fresh = Dev::author();
    let mut log = MembershipLog::new(net.world.space);
    let mut keyring = Keyring::new(net.world.space, fresh.kem_id());
    let keys = net.world.epoch_keys();
    for (e, t) in &net.world.served[..entry.header.seq as usize] {
        log.append(
            e.clone(),
            Arrival {
                received_at: *t,
                local_time: None,
            },
            &keys,
        )
        .unwrap();
    }
    let r = keyring.append(&mut log, forged, Arrival::default(), &fresh.kem_private);
    assert_eq!(
        r,
        Err(Rejection::Forgery(Forgery::Rule(RuleError::WrapsHash)))
    );
    assert!(
        log.take_alerts()
            .iter()
            .any(|a| matches!(a, Alert::Forgery { .. }))
    );
}

#[test]
fn leaving_needs_a_rotate_before_anyone_seals_again() {
    let mut net = family();
    let viewer = net.node("viewer").id();
    net.act("viewer", self_removal(&[viewer], None));
    for n in ["admin", "editor"] {
        assert!(needs_rotation(&net.node(n).log), "{n}");
        assert!(
            net.try_seal(n, 1, Kind::Change, b"not yet").is_none(),
            "{n}"
        );
    }
    // Both remaining author devices try; one wins, the other is moot.
    let a = {
        let n = net.node("admin");
        rotate_if_needed(&n.log, &n.keyring, n.id(), n.dev.signer())
            .unwrap()
            .unwrap()
    };
    let e = {
        let n = net.node("editor");
        rotate_if_needed(&n.log, &n.keyring, n.id(), n.dev.signer())
            .unwrap()
            .unwrap()
    };
    assert_ne!(a.header.epoch_key_id, e.header.epoch_key_id);
    assert_eq!(net.submit("editor", e.clone()).unwrap(), EntryStatus::Valid);
    assert_eq!(net.submit("admin", a.clone()), Err(RuleError::Conflict));
    net.sync_all();
    let n = net.node("admin");
    assert!(
        rotate_if_needed(&n.log, &n.keyring, n.id(), n.dev.signer())
            .unwrap()
            .is_none()
    );
    // The dropped entry's key was never stored anywhere.
    for name in names(&net) {
        let k = &net.node(name).keyring;
        assert!(
            k.body_key(a.header.body_epoch, &a.header.epoch_key_id)
                .is_none()
        );
    }
    // The leaver can't read what is sealed now.
    let after = net.seal("admin", 1, PUBLISH, b"after the leave");
    assert_eq!(after.header().epoch, 1);
    assert!(net.node("viewer").keyring.epochs() == [0].into());
    net.upload(after.clone()).unwrap();
    net.deliver_all("editor");
    assert!(net.evaluate("editor").accepted.contains_key(&after.hash()));
}

#[test]
fn a_rebuilt_entry_gets_a_fresh_key_and_a_current_link() {
    let mut net = family();
    let viewer = net.node("viewer").id();
    // The admin's device builds a removal, but another entry starting an
    // epoch lands first.
    let mut remove = LogBody::new(EntryType::Remove);
    remove.removed = Some(vec![viewer]);
    remove.cuts = Some(cuts(&[viewer]));
    let first = net.build("admin", remove.clone()).unwrap();
    net.act("admin", LogBody::new(EntryType::Rotate));
    assert_eq!(net.submit("admin", first.clone()), Err(RuleError::Conflict));
    // The body still carries the link the first build needed (epoch 0);
    // the rebuild replaces it instead of keeping a stale one.
    remove.key_link = Some(bello_log::body::KeyHistoryLink {
        epoch: 0,
        key: bello_crypto::Zeroizing::new(net.world.keys[&0]),
    });
    let rebuilt = net.build("admin", remove).unwrap();
    assert_eq!(rebuilt.header.seq, first.header.seq + 1);
    assert_eq!(rebuilt.header.body_epoch, 2);
    assert_ne!(rebuilt.header.epoch_key_id, first.header.epoch_key_id);
    // Its link names epoch 1, the last valid epoch as of the new head.
    let key = open_wrap(
        &rebuilt,
        &net.node("admin").dev.kem_id(),
        &net.node("admin").dev.kem_private,
    )
    .unwrap()
    .unwrap();
    let body = LogBody::decode(&open_body(&rebuilt, &key).unwrap()).unwrap();
    assert_eq!(body.key_link.unwrap().epoch, 1);
    assert_eq!(net.submit("admin", rebuilt).unwrap(), EntryStatus::Valid);
    net.sync_all();
    // A rebuild that became moot is dropped: the viewer is already gone.
    let mut again = LogBody::new(EntryType::Remove);
    again.removed = Some(vec![viewer]);
    again.cuts = Some(cuts(&[viewer]));
    assert_eq!(
        net.build("admin", again).err(),
        Some(BuildFailure::Invalid(Invalid::NoSuchDevice))
    );
}

#[test]
fn keys_after_the_anchored_head_are_provisional() {
    let mut net = family();
    // An invitation's anchor is a head from before the admin adds the new
    // author.
    let anchor_head = net.world.client.head().unwrap();
    let genesis = net.world.served[0].0.hash();
    let invitee = Dev::author();
    net.act("admin", add_author(random(), Role::Editor, &invitee));
    let add_seq = net.world.client.head().unwrap().0;
    let sealed = net.seal("admin", 1, PUBLISH, b"for the invitee");
    net.upload(sealed.clone()).unwrap();

    let served: Vec<LogEntry> = net.world.served.iter().map(|(e, _)| e.clone()).collect();
    let mut keyring = Keyring::new(net.world.space, invitee.kem_id());
    let start = keyring.join(&served, &invitee.kem_private).unwrap();
    assert_eq!(start.seq, add_seq);
    let mut log = MembershipLog::with_anchor(Anchor {
        space_id: net.world.space,
        genesis_hash: genesis,
        head: Some(anchor_head),
    });
    log.set_own_device(invitee.id());
    // Verified up to the anchored head only: the key decrypts log bodies
    // but isn't offered for envelopes.
    for (e, t) in &net.world.served[..=anchor_head.0 as usize] {
        let arrival = Arrival {
            received_at: *t,
            local_time: None,
        };
        keyring
            .append(&mut log, e.clone(), arrival, &invitee.kem_private)
            .unwrap();
    }
    assert!(log.anchored_head_reached());
    assert!(keyring.epochs().contains(&0));
    assert!(keyring.envelope_keys(&log).epoch_key(0).is_none());
    assert!(keyring.sealing_key(&log).is_none());
    assert!(keyring.link(&log).is_none());
    assert_eq!(
        build_entry(
            &log,
            &keyring,
            invitee.id(),
            invitee.signer(),
            LogBody::new(EntryType::Rotate)
        )
        .err(),
        Some(BuildFailure::NotReady)
    );
    // Once its own addition is verified, the key is usable.
    for (e, t) in &net.world.served[anchor_head.0 as usize + 1..] {
        let arrival = Arrival {
            received_at: *t,
            local_time: None,
        };
        keyring
            .append(&mut log, e.clone(), arrival, &invitee.kem_private)
            .unwrap();
    }
    assert!(keyring.envelope_keys(&log).epoch_key(0).is_some());
    assert!(!keyring.join_failed(&log));
    let mut store = bello_log::accept::EnvelopeSet::new();
    store.insert(sealed.clone());
    let ev = bello_log::accept::evaluate(&log, &keyring.envelope_keys(&log), &store);
    assert!(ev.accepted.contains_key(&sealed.hash()));
}

#[test]
fn a_device_added_by_an_invalid_entry_is_not_a_member_and_gets_no_keys() {
    let mut net = family();
    // A viewer adds an author: the server allows a member to add member
    // keys; the permission matrix doesn't.
    let stranger = Dev::author();
    let key = net.world.key(0);
    let viewer = &net.node("viewer").dev;
    let body = add_author(random(), Role::Editor, &stranger);
    assert_eq!(
        net.world.client.prepare(viewer.id(), &body).err(),
        Some(Invalid::NotPermitted)
    );
    let mut d = net.world.draft(false, body);
    d.ops = vec![AccessOp::Add(bello_log::wire::AddOp {
        content: stranger.content.verifying_key().to_bytes(),
        log: stranger.log.as_ref().map(|k| k.verifying_key().to_bytes()),
        flag: bello_log::wire::Flag::Member,
    })];
    d.wraps = Some(
        build_wraps(
            &net.world.space,
            d.seq,
            &d.prev_hash,
            0,
            &key,
            &[(stranger.kem_id(), &stranger.kem)],
        )
        .unwrap(),
    );
    let e = d.seal(&key, viewer.signer()).unwrap();
    let seq = e.header.seq;
    assert_eq!(
        serve(&mut net, e, &key),
        EntryStatus::InvalidByMember(Invalid::NotPermitted)
    );
    // The stranger's wrap opens (it really is the current key), but its
    // join fails once the entry is verified, and no key is offered.
    let served: Vec<LogEntry> = net.world.served.iter().map(|(e, _)| e.clone()).collect();
    let mut keyring = Keyring::new(net.world.space, stranger.kem_id());
    assert_eq!(
        keyring.join(&served, &stranger.kem_private).unwrap().seq,
        seq
    );
    let mut log = MembershipLog::new(net.world.space);
    for (e, t) in &net.world.served {
        let arrival = Arrival {
            received_at: *t,
            local_time: None,
        };
        keyring
            .append(&mut log, e.clone(), arrival, &stranger.kem_private)
            .unwrap();
    }
    assert!(keyring.join_failed(&log));
    assert!(keyring.envelope_keys(&log).epoch_key(0).is_none());
    assert_eq!(
        keyring.retry_join(&served, &stranger.kem_private, &log),
        Err(JoinError::NoWrap)
    );

    // The admin repairs (removing the viewer's device and the stranger's
    // stray key) and then adds the same device keys properly: a no-op
    // claimed none of them. The stranger joins again from that wrap and
    // verifies the log afresh.
    let plan = net.node("admin").log.pending_repairs().remove(0);
    assert_eq!(plan.strays, vec![stranger.id()]);
    let mut removed = vec![plan.remove, stranger.id()];
    removed.sort();
    let mut repair = LogBody::new(EntryType::Remove);
    repair.cuts = Some(cuts(&removed));
    repair.removed = Some(removed);
    assert_eq!(net.act("admin", repair), EntryStatus::Valid);
    assert_eq!(
        net.act("admin", add_author(random(), Role::Editor, &stranger)),
        EntryStatus::Valid
    );
    let served: Vec<LogEntry> = net.world.served.iter().map(|(e, _)| e.clone()).collect();
    let start = keyring
        .retry_join(&served, &stranger.kem_private, &log)
        .unwrap();
    assert_eq!(start.seq, net.world.served.len() as u64 - 1);
    let mut fresh = MembershipLog::new(net.world.space);
    for (e, t) in &net.world.served {
        let arrival = Arrival {
            received_at: *t,
            local_time: None,
        };
        keyring
            .append(&mut fresh, e.clone(), arrival, &stranger.kem_private)
            .unwrap();
    }
    assert_eq!(keyring.join_state(&fresh), JoinState::Joined);
    assert!(keyring.sealing_key(&fresh).is_some());
    assert_eq!(fresh.membership(), net.node("admin").log.membership());
}

/// A stated limitation (encryption.md, receiving epoch keys, rules 4 and 7;
/// threat model): a joining device trusts the key history chain from its
/// first wrap. An admin signs a rotate whose link skips a valid removal and
/// adds a device under it. Every other device finds the rotate and the
/// addition invalid; the new device finds the removal unreadable, itself a
/// member and the removed device still one. It alerts and acts on nothing,
/// and the verdict digest of an honest member doesn't match, so it never
/// confirms, never seals a key the removed device holds, and opens nothing.
#[test]
fn a_chain_that_skips_a_valid_epoch_misleads_a_joiner_until_it_confirms() {
    use bello_log::body::KeyHistoryLink;
    let mut net = family();
    // Epoch 1: a valid removal of the viewer.
    let viewer = net.node("viewer").id();
    let mut rm = LogBody::new(EntryType::Remove);
    rm.removed = Some(vec![viewer]);
    rm.cuts = Some(cuts(&[viewer]));
    assert_eq!(net.act("admin", rm), EntryStatus::Valid);
    let rm_seq = net.world.served.len() as u64 - 1;
    // Epoch 2: a rotate whose link passes over epoch 1 (it names epoch 0),
    // wrapped to everyone including the removed viewer.
    let k0 = net.world.keys[&0];
    let mut rot = LogBody::new(EntryType::Rotate);
    rot.key_link = Some(KeyHistoryLink {
        epoch: 0,
        key: bello_crypto::Zeroizing::new(k0),
    });
    let key2 = EpochKey::generate().unwrap();
    let mut recipients = every_device(&net);
    let v = &net.node("viewer").dev;
    recipients.push((v.kem_id(), v.kem.clone()));
    recipients.sort_by_key(|(id, _)| *id);
    let e = signed_with_wraps(
        &net,
        &net.node("admin").dev,
        rot,
        &key2,
        &recipients,
        |_| {},
    );
    let rot_seq = e.header.seq;
    assert_eq!(
        serve(&mut net, e, &key2),
        EntryStatus::InvalidByMember(Invalid::Wraps)
    );
    // The same admin adds a victim under epoch 2.
    let victim = Dev::author();
    let mut d = net
        .world
        .draft(false, add_author(random(), Role::Editor, &victim));
    assert_eq!(d.body_epoch, 2);
    d.ops = vec![AccessOp::Add(bello_log::wire::AddOp {
        content: victim.content.verifying_key().to_bytes(),
        log: victim.log.as_ref().map(|k| k.verifying_key().to_bytes()),
        flag: bello_log::wire::Flag::Member,
    })];
    d.wraps = Some(
        build_wraps(
            &net.world.space,
            d.seq,
            &d.prev_hash,
            2,
            &key2,
            &[(victim.kem_id(), &victim.kem)],
        )
        .unwrap(),
    );
    let e = d.seal(&key2, net.node("admin").dev.signer()).unwrap();
    let add_seq = e.header.seq;
    assert_eq!(
        serve(&mut net, e, &key2),
        EntryStatus::InvalidByMember(Invalid::BodyEpochUntrusted)
    );

    // The victim's view diverges: that is the limitation.
    let served: Vec<LogEntry> = net.world.served.iter().map(|(e, _)| e.clone()).collect();
    let mut keyring = Keyring::new(net.world.space, victim.kem_id());
    keyring.join(&served, &victim.kem_private).unwrap();
    assert_eq!(keyring.passed_over(), &[1].into());
    let mut log = MembershipLog::new(net.world.space);
    log.set_own_device(victim.id());
    for (e, t) in &net.world.served {
        let arrival = Arrival {
            received_at: *t,
            local_time: None,
        };
        keyring
            .append(&mut log, e.clone(), arrival, &victim.kem_private)
            .unwrap();
    }
    let honest = &net.node("admin").log;
    assert_eq!(
        log.entries()[rm_seq as usize].status,
        EntryStatus::InvalidByMember(Invalid::Unreadable)
    );
    assert_eq!(log.entries()[rot_seq as usize].status, EntryStatus::Valid);
    assert_eq!(log.entries()[add_seq as usize].status, EntryStatus::Valid);
    assert_eq!(honest.entries()[rm_seq as usize].status, EntryStatus::Valid);
    assert!(log.membership().devices.contains_key(&viewer));
    assert!(!honest.membership().devices.contains_key(&viewer));

    // What keeps it from acting on that view.
    assert!(!keyring.join_failed(&log));
    assert_eq!(
        keyring.join_state(&log),
        JoinState::NeedsConfirmation {
            passed_over: vec![1]
        }
    );
    assert!(log.take_alerts().contains(&Alert::JoinNeedsConfirmation {
        passed_over: vec![1]
    }));
    assert!(keyring.sealing_key(&log).is_none());
    assert!(keyring.envelope_keys(&log).epoch_key(2).is_none());
    assert!(keyring.envelope_keys(&log).epoch_key(0).is_none());
    assert_eq!(
        build_entry(
            &log,
            &keyring,
            victim.id(),
            victim.signer(),
            LogBody::new(EntryType::Rotate)
        )
        .err(),
        Some(BuildFailure::NotReady)
    );
    // Comparing with an honest member's device exposes it: the digests
    // differ, and the device stays unconfirmed.
    let scan = net.scan("admin");
    assert_eq!(log.head(), Some((scan.head_seq, scan.head_hash)));
    assert_ne!(log.verdict_digest().unwrap(), scan.digest);
    assert_eq!(
        keyring.confirm_join(&log, &scan),
        Err(ConfirmError::Mismatch)
    );
    assert!(keyring.sealing_key(&log).is_none());
}

#[test]
fn a_bad_first_wrap_means_the_device_was_not_added() {
    let mut net = family();
    let newcomer = Dev::author();
    let body = add_author(random(), Role::Viewer, &newcomer);
    let good = net.build("admin", body.clone()).unwrap();
    // The admin's device (or a hostile one) corrupts the newcomer's wrap and
    // signs that.
    let mut wraps = decode_wraps(good.wraps_bytes.as_ref().unwrap()).unwrap();
    wraps[0].ct[1] ^= 1;
    let mut d = net.world.draft(false, body);
    d.ops = good.header.ops.clone();
    d.wraps = Some(encode_wraps(wraps).unwrap());
    let key = net.world.key(0);
    let admin = &net.node("admin").dev;
    let e = d.seal(&key, admin.signer()).unwrap();
    let seq = e.header.seq;
    serve(&mut net, e, &key);
    assert!(
        statuses(&net, seq)
            .iter()
            .all(|s| *s == EntryStatus::InvalidByMember(Invalid::Wraps))
    );
    let served: Vec<LogEntry> = net.world.served.iter().map(|(e, _)| e.clone()).collect();
    let mut keyring = Keyring::new(net.world.space, newcomer.kem_id());
    assert_eq!(
        keyring.join(&served, &newcomer.kem_private),
        Err(JoinError::BadWrap(WrapFault::Open))
    );
}

#[test]
fn replacing_the_kit_starts_an_epoch_the_old_kit_never_gets() {
    let mut net = family();
    let (kit, new_kit) = (Kit::new(), Kit::new());
    net.act("admin", add_recovery(&kit));
    let mut replace = LogBody::new(EntryType::ReplaceRecovery);
    replace.recovery = Some(new_kit.record());
    net.act("admin", propose(replace.clone()));
    let r = net.world.head_ref();
    net.world.wait_proposal_delay();
    assert_eq!(net.act("admin", execute(r, replace)), EntryStatus::Valid);
    let executed = net.world.served.last().unwrap().0.clone();
    assert!(executed.header.new_epoch);

    let served: Vec<LogEntry> = net.world.served.iter().map(|(e, _)| e.clone()).collect();
    // The new kit reads everything, back to genesis.
    let mut new_ring = Keyring::new(net.world.space, new_kit.as_dev().kem_id());
    new_ring.join(&served, &new_kit.kem_private).unwrap();
    assert_eq!(new_ring.epochs(), [0, 1].into());
    // The old kit holds epoch 0 only, and can't open the new epoch's wraps.
    let mut old_ring = Keyring::new(net.world.space, kit.as_dev().kem_id());
    old_ring.join(&served, &kit.kem_private).unwrap();
    assert_eq!(old_ring.epochs(), [0].into());
    assert_eq!(
        old_ring.receive(&executed, &kit.kem_private),
        Received::NoWrap
    );
    // A kit holder can verify the whole log and read content with it.
    let mut log = MembershipLog::new(net.world.space);
    for (e, t) in &net.world.served {
        let arrival = Arrival {
            received_at: *t,
            local_time: None,
        };
        new_ring
            .append(&mut log, e.clone(), arrival, &new_kit.kem_private)
            .unwrap();
    }
    assert!(new_ring.envelope_keys(&log).epoch_key(1).is_some());
}

/// The device's KEM key comes from the platform `KeyWrapper` (here the
/// insecure test wrapper): the keyring holds no KEM key, so each use
/// unwraps it for the length of the call.
#[test]
fn a_device_opens_its_wraps_with_its_keywrapper_protected_kem_key() {
    use bello_core::keys::insecure::MemoryKeyWrapper;
    use bello_core::keys::{ProtectionClass, SpaceKeys};

    let mut net = family();
    let space = net.world.space;
    let wrapper = MemoryKeyWrapper::new();
    let wrapped = {
        let keys = SpaceKeys::generate(bello_crypto::SpaceId(space), true).unwrap();
        let dev = Dev {
            content: bello_crypto::sign::SigningKey::from_secret_bytes(
                &keys.content_signing_key().to_secret_bytes(),
            ),
            log: keys
                .log_signing_key()
                .map(|k| bello_crypto::sign::SigningKey::from_secret_bytes(&k.to_secret_bytes())),
            kem_private: bello_crypto::hpke::KemPrivateKey::from_secret_bytes(
                &keys.kem_key().to_secret_bytes(),
            ),
            kem: keys.kem_key().public_key().unwrap(),
            label: None,
        };
        net.act("admin", add_author(random(), Role::Editor, &dev));
        keys.wrap(&wrapper).unwrap()
    };
    let kem_id = {
        let k = wrapped.unwrap_device_keys(&wrapper).unwrap();
        bello_crypto::hash::key_id_xwing(&k.kem_key().public_key().unwrap()).0
    };
    let served: Vec<LogEntry> = net.world.served.iter().map(|(e, _)| e.clone()).collect();
    let mut keyring = Keyring::new(space, kem_id);
    let calls = wrapper.calls(ProtectionClass::Device);
    {
        let k = wrapped.unwrap_device_keys(&wrapper).unwrap();
        keyring.join(&served, k.kem_key()).unwrap();
    }
    let mut log = MembershipLog::new(space);
    for (e, t) in &net.world.served {
        let k = wrapped.unwrap_device_keys(&wrapper).unwrap();
        let arrival = Arrival {
            received_at: *t,
            local_time: None,
        };
        keyring
            .append(&mut log, e.clone(), arrival, k.kem_key())
            .unwrap();
    }
    assert!(wrapper.calls(ProtectionClass::Device) > calls);
    assert_eq!(log.membership(), net.world.client.membership());
    assert!(keyring.sealing_key(&log).is_some());
}

#[test]
fn keyring_debug_shows_no_keys() {
    let net = family();
    let node = net.node("admin");
    let text = format!("{:?}", node.keyring);
    let key = node
        .keyring
        .body_key(0, &net.world.served[0].0.header.epoch_key_id)
        .unwrap();
    assert!(!text.contains(&format!("{:?}", key.expose_secret())));
    assert!(!text.contains(&hex::encode(key.expose_secret())));
    assert!(text.contains("epochs"));
}

// --- Property: random epoch histories -----------------------------------------

use proptest::prelude::*;

/// `PROPTEST_CASES` overrides the default case count.
fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

const NAMES: [&str; 8] = ["m0", "m1", "m2", "m3", "m4", "m5", "m6", "m7"];

/// Brings the space back to a trusted epoch after a step that left it
/// waiting, as the first remaining author device would.
fn auto_rotate(net: &mut Net, members: &[&'static str]) {
    for n in members {
        let node = net.node(n);
        if node.log.membership().author_of(&node.id()).is_none() {
            continue;
        }
        if let Some(e) =
            rotate_if_needed(&node.log, &node.keyring, node.id(), node.dev.signer()).unwrap()
        {
            net.submit(n, e).unwrap();
            net.sync_all();
        }
        return;
    }
}

fn run_epochs(steps: Vec<(u8, u8)>) {
    let mut net = Net::new(Dev::author());
    let mut members: Vec<&'static str> = vec!["admin"];
    let mut removed: Vec<(&'static str, u64)> = Vec::new();
    let mut envelopes = Vec::new();
    let mut added = 0usize;
    for (op, pick) in steps {
        let non_admins: Vec<&'static str> =
            members.iter().copied().filter(|n| *n != "admin").collect();
        match op % 6 {
            // The admin rotates.
            0 => {
                net.act("admin", LogBody::new(EntryType::Rotate));
            }
            // The admin adds an editor or a viewer, who joins from its wrap.
            1 if added < NAMES.len() => {
                let dev = Dev::author();
                let role = if pick % 2 == 0 {
                    Role::Editor
                } else {
                    Role::Viewer
                };
                net.act("admin", add_author(random(), role, &dev));
                net.join(NAMES[added], dev);
                members.push(NAMES[added]);
                added += 1;
            }
            // The admin removes a member: a new epoch it never gets.
            2 if !non_admins.is_empty() => {
                let victim = non_admins[pick as usize % non_admins.len()];
                let id = net.node(victim).id();
                let mut b = LogBody::new(EntryType::Remove);
                b.removed = Some(vec![id]);
                b.cuts = Some(cuts(&[id]));
                net.act("admin", b);
                members.retain(|n| *n != victim);
                removed.push((victim, net.world.served.len() as u64 - 1));
            }
            // A member leaves; a remaining author device rotates.
            3 if !non_admins.is_empty() => {
                let leaver = non_admins[pick as usize % non_admins.len()];
                let id = net.node(leaver).id();
                net.act(leaver, self_removal(&[id], None));
                members.retain(|n| *n != leaver);
                removed.push((leaver, net.world.served.len() as u64 - 1));
                assert!(
                    members
                        .iter()
                        .all(|n| net.try_seal(n, 9, Kind::Change, b"x").is_none())
                );
                auto_rotate(&mut net, &members);
            }
            // The admin's device corrupts one member's wrap in a rotate:
            // invalid everywhere, then an automatic rotate.
            4 => {
                let victim = members[pick as usize % members.len()];
                let kem = net.node(victim).dev.kem_id();
                let key = EpochKey::generate().unwrap();
                let recipients = every_device(&net);
                let admin = &net.node("admin").dev;
                let e = signed_with_wraps(&net, admin, rotate_body(&net), &key, &recipients, |w| {
                    w.iter_mut().find(|w| w.recipient == kem).unwrap().enc[3] ^= 0x10;
                });
                let seq = e.header.seq;
                assert_eq!(
                    serve(&mut net, e, &key),
                    EntryStatus::InvalidByMember(Invalid::Wraps)
                );
                for n in &members {
                    assert_eq!(
                        net.node(n).log.entries()[seq as usize].status,
                        EntryStatus::InvalidByMember(Invalid::Wraps)
                    );
                }
                auto_rotate(&mut net, &members);
            }
            // A writer seals a change at its head.
            _ => {
                let writers: Vec<&'static str> = members
                    .iter()
                    .copied()
                    .filter(|n| {
                        let node = net.node(n);
                        node.log
                            .membership()
                            .author_of(&node.id())
                            .is_some_and(|(_, a)| a.role != Role::Viewer)
                    })
                    .collect();
                let w = writers[pick as usize % writers.len()];
                let env = net.seal(w, 1 + pick % 3, Kind::Change, &[pick; 7]);
                net.upload(env.clone()).unwrap();
                envelopes.push((w, env));
            }
        }

        // Every member verified the whole log, agrees with the reference
        // client (membership and verdict digest), and holds a key for every valid epoch up to the current
        // one; sealing works whenever an epoch with a trusted key is in
        // effect.
        let reference = net.world.client.membership().clone();
        let valid_epochs: Vec<u64> = net
            .world
            .client
            .history()
            .epochs
            .iter()
            .filter_map(|(_, e)| e.map(|(n, _)| n))
            .collect();
        for n in &members {
            let node = net.node(n);
            assert_eq!(node.log.len(), net.world.served.len() as u64, "{n}");
            assert_eq!(node.log.membership(), &reference, "{n}");
            assert_eq!(
                node.log.verdict_digest(),
                net.world.client.verdict_digest(),
                "{n}"
            );
            let usable = node.keyring.envelope_keys(&node.log);
            for e in &valid_epochs {
                assert!(usable.epoch_key(*e).is_some(), "{n} epoch {e}");
            }
            assert!(node.keyring.sealing_key(&node.log).is_some(), "{n}");
        }
        // A device that left or was removed holds no key for an epoch
        // started after that.
        for (n, at) in &removed {
            let node = net.node(n);
            for (seq, e) in &net.world.client.history().epochs {
                if *seq >= *at
                    && let Some((epoch, c)) = e
                {
                    assert!(
                        node.keyring.body_key(*epoch, &c.0).is_none(),
                        "{n} epoch {epoch}"
                    );
                }
            }
        }
    }
    // Every member accepts the same envelopes: those of writers still in
    // the space (removals here record cut 0, so a removed writer's
    // envelopes are rejected).
    let expected: Vec<_> = envelopes
        .iter()
        .filter(|(w, _)| members.contains(w))
        .map(|(_, e)| e.hash())
        .collect();
    let mut accepted = Vec::new();
    for n in &members {
        net.deliver_all(n);
        let ev = net.evaluate(n);
        for h in &expected {
            assert!(ev.accepted.contains_key(h), "{n}");
        }
        assert_eq!(ev.accepted.len(), expected.len(), "{n}");
        accepted.push(ev.accepted.keys().copied().collect::<Vec<_>>());
    }
    assert!(accepted.windows(2).all(|w| w[0] == w[1]));
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(12), failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn every_member_holds_every_valid_epoch_and_removed_devices_none_after(
        steps in proptest::collection::vec(any::<(u8, u8)>(), 1..14)
    ) {
        run_epochs(steps);
    }
}

/// A fresh device joining with only its keyring and the served log.
fn join_alone(
    net: &Net,
    recipient: KeyId,
    kem: &bello_crypto::hpke::KemPrivateKey,
) -> (Keyring, MembershipLog) {
    let served: Vec<LogEntry> = net.world.served.iter().map(|(e, _)| e.clone()).collect();
    let mut keyring = Keyring::new(net.world.space, recipient);
    keyring.join(&served, kem).unwrap();
    let mut log = MembershipLog::new(net.world.space);
    for (e, t) in &net.world.served {
        let arrival = Arrival {
            received_at: *t,
            local_time: None,
        };
        keyring.append(&mut log, e.clone(), arrival, kem).unwrap();
    }
    (keyring, log)
}

/// A kit replaced after an invalid entry started an epoch: the recovery
/// key's chain passes over that epoch. The recovering device, with no other
/// member to scan, confirms against the kit's record, appends its recovery
/// entry, and the recovered device confirms the same way and activates.
#[test]
fn a_kit_recovery_after_a_passed_over_epoch_confirms_from_the_kit() {
    let mut net = family();
    net.act("admin", add_recovery(&Kit::new()));
    // An editor's rotate while the epoch is trusted: a no-op epoch.
    let key = EpochKey::generate().unwrap();
    let recipients = every_device(&net);
    let editor = &net.node("editor").dev;
    let e = signed_with_wraps(&net, editor, rotate_body(&net), &key, &recipients, |_| {});
    let no_op_seq = e.header.seq;
    serve(&mut net, e, &key);
    let rotate = {
        let n = net.node("admin");
        rotate_if_needed(&n.log, &n.keyring, n.id(), n.dev.signer())
            .unwrap()
            .unwrap()
    };
    net.submit("admin", rotate).unwrap();
    net.sync_all();

    // The admin's device prints a new kit: its record is the verdict digest
    // at the head it has verified. Then it proposes the replacement.
    let new_kit = Kit::new();
    let admin_log = &net.node("admin").log;
    let kit_record = bello_log::epochs::JoinRecord {
        head_seq: admin_log.head().unwrap().0,
        digest: admin_log.verdict_digest().unwrap(),
    };
    assert!(kit_record.head_seq > no_op_seq);
    let mut replace = LogBody::new(EntryType::ReplaceRecovery);
    replace.recovery = Some(new_kit.record());
    net.act("admin", propose(replace.clone()));
    let r = net.world.head_ref();
    net.world.wait_proposal_delay();
    assert_eq!(net.act("admin", execute(r, replace)), EntryStatus::Valid);

    // Every member device is lost. The kit holder recovers on a new device.
    let kit_dev = new_kit.as_dev();
    let (mut ring, log) = join_alone(&net, kit_dev.kem_id(), &new_kit.kem_private);
    assert_eq!(
        ring.join_state(&log),
        JoinState::NeedsConfirmation {
            passed_over: vec![1]
        }
    );
    assert_eq!(
        build_entry(
            &log,
            &ring,
            new_kit.id(),
            &new_kit.sign,
            recovery_add_device(random(), &Dev::author())
        )
        .err(),
        Some(BuildFailure::NotReady)
    );
    ring.confirm_with_record(&log, &kit_record).unwrap();
    assert_eq!(ring.join_state(&log), JoinState::Joined);
    let (found, author) = (Dev::author(), random());
    let entry = build_entry(
        &log,
        &ring,
        new_kit.id(),
        &new_kit.sign,
        recovery_add_device(author, &found),
    )
    .unwrap();
    assert_eq!(net.world.submit(entry).unwrap(), EntryStatus::Valid);
    let proposal = net.world.head_ref();

    // The recovered device inherits the confirmation from the same record.
    let (mut found_ring, found_log) = join_alone(&net, found.kem_id(), &found.kem_private);
    assert!(matches!(
        found_ring.join_state(&found_log),
        JoinState::NeedsConfirmation { .. }
    ));
    found_ring
        .confirm_with_record(&found_log, &kit_record)
        .unwrap();
    assert!(found_ring.envelope_keys(&found_log).epoch_key(3).is_some());
    // After 72 hours it activates itself as an admin.
    net.world.wait_proposal_delay();
    let mut activation = change_role(author, Role::Admin, &[found.id()]);
    activation.can_publish = Some(true);
    let entry = build_entry(
        &found_log,
        &found_ring,
        found.id(),
        found.signer(),
        execute(proposal, activation),
    )
    .unwrap();
    assert_eq!(net.world.submit(entry).unwrap(), EntryStatus::Valid);
    let m = net.world.client.membership();
    assert_eq!(m.authors[&author].role, Role::Admin);
}
