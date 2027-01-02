// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Property tests for the membership log (encryption.md, testing):
//!
//! - any sequence of entries gives the same membership on every device
//!   that verifies it, however the entries arrive;
//! - entries that break the permission matrix or an invariant are no-ops
//!   (membership unchanged) or, if the honest server refuses them, never
//!   reach the log;
//! - every entry the valid log would accept is accepted by the honest
//!   server while the server's list matches the valid log;
//! - the invariants hold at every position.

mod common;

use std::collections::BTreeSet;

use bello_crypto::aead::FreshNonce;
use bello_log::body::{EntryType, LogBody, Role, TranscriptKind};
use bello_log::membership::Owner;
use bello_log::wire::AccessOp;
use bello_log::{Arrival, EntryStatus, MembershipLog, Rejection};
use common::*;
use proptest::prelude::*;

struct Actor {
    dev: Dev,
    author: Option<[u8; 16]>,
}

fn roles(r: u8) -> Role {
    match r % 3 {
        0 => Role::Admin,
        1 => Role::Editor,
        _ => Role::Viewer,
    }
}

/// One random step: a body some actor tries to append.
fn body_for(
    w: &mut World,
    actors: &mut Vec<Actor>,
    kit: &Kit,
    step: (u8, u8, u8, u8),
) -> (usize, LogBody) {
    let (kind, who, target, r) = step;
    let members: Vec<usize> = (0..actors.len())
        .filter(|i| {
            w.client
                .membership()
                .devices
                .contains_key(&actors[*i].dev.id())
        })
        .collect();
    let signer = if members.is_empty() {
        0
    } else {
        members[who as usize % members.len()]
    };
    let pick = |n: u8| members.get(n as usize % members.len().max(1)).copied();
    let pending: Vec<_> = w.client.membership().proposals.values().cloned().collect();
    let body = match kind % 14 {
        0 => {
            let dev = Dev::author();
            let id = random();
            let b = add_author(id, roles(r), &dev);
            actors.push(Actor {
                dev,
                author: Some(id),
            });
            b
        }
        1 => {
            let dev = Dev::author();
            let author = pick(target)
                .and_then(|i| actors[i].author)
                .unwrap_or_default();
            let kind = if r % 2 == 0 {
                TranscriptKind::Pairing
            } else {
                TranscriptKind::Invitation
            };
            let b = add_device(author, &dev, kind);
            actors.push(Actor {
                dev,
                author: Some(author),
            });
            b
        }
        2 => {
            let dev = Dev::device_only();
            let b = add_device_only(&dev);
            actors.push(Actor { dev, author: None });
            b
        }
        3 => {
            let t = pick(target).unwrap_or(0);
            let id = actors[t].dev.id();
            let mut b = LogBody::new(EntryType::Remove);
            b.removed = Some(vec![id]);
            b.cuts = Some(cuts(&[id]));
            if r % 4 == 0 {
                b.subject = actors[t].author;
            }
            b
        }
        4 => {
            let me = actors[signer].dev.id();
            self_removal(
                &[me],
                if r % 2 == 0 {
                    actors[signer].author
                } else {
                    None
                },
            )
        }
        5 => LogBody::new(EntryType::Rotate),
        6 => {
            let author = pick(target)
                .and_then(|i| actors[i].author)
                .unwrap_or_default();
            let devices: Vec<_> = w
                .client
                .membership()
                .authors
                .get(&author)
                .map(|a| a.devices.iter().copied().collect())
                .unwrap_or_default();
            change_role(author, roles(r), &devices)
        }
        7 => {
            let mut s = w.client.membership().settings.clone().unwrap();
            s.publish_rules.calendar_live_add = r % 2 == 0;
            settings_body(s)
        }
        9 => {
            // Propose demoting or removing an admin author, or deleting.
            let author = pick(target)
                .and_then(|i| actors[i].author)
                .unwrap_or_default();
            let devices: Vec<_> = w
                .client
                .membership()
                .authors
                .get(&author)
                .map(|a| a.devices.iter().copied().collect())
                .unwrap_or_default();
            let action = match r % 3 {
                0 => {
                    let mut a = change_role(author, Role::Editor, &devices);
                    a.cuts = None;
                    a
                }
                1 => {
                    let mut a = LogBody::new(EntryType::Remove);
                    a.subject = Some(author);
                    let mut d = devices;
                    d.sort();
                    a.removed = (!d.is_empty()).then_some(d);
                    a
                }
                _ => LogBody::new(EntryType::DeleteSpace),
            };
            propose(action)
        }
        10 => match pending.get(target as usize % pending.len().max(1)) {
            Some(p) if p.recovery_target.is_none() => cancel(p.reference),
            Some(p) => {
                let mut c = cancel(p.reference);
                let t = p.recovery_target.unwrap();
                if let Some(Owner::Author(a)) =
                    w.client.membership().devices.get(&t).map(|d| &d.owner)
                {
                    c.subject = Some(*a);
                }
                c.removed = Some(vec![t]);
                c.cuts = Some(cuts(&[t]));
                c
            }
            None => LogBody::new(EntryType::Rotate),
        },
        11 => match pending.get(target as usize % pending.len().max(1)) {
            Some(p) => {
                if r % 2 == 0 {
                    w.wait_proposal_delay();
                }
                let mut action = p.action.clone();
                let subject_devices: Vec<_> = action
                    .subject
                    .and_then(|a| w.client.membership().authors.get(&a))
                    .map(|a| a.devices.iter().copied().collect())
                    .unwrap_or_default();
                if matches!(action.entry_type, EntryType::ChangeRole | EntryType::Remove)
                    && !subject_devices.is_empty()
                {
                    action.cuts = Some(cuts(&subject_devices));
                }
                execute(p.reference, action)
            }
            None => LogBody::new(EntryType::Rotate),
        },
        12 => add_recovery(kit),
        13 => {
            let dev = Dev::author();
            let id = random();
            let b = recovery_add_device(id, &dev);
            actors.push(Actor {
                dev,
                author: Some(id),
            });
            // Signed by the kit.
            return (usize::MAX, b);
        }
        // A member appends garbage the server may accept.
        _ => LogBody::new(EntryType::Rotate),
    };
    (signer, body)
}

type Core = (
    std::collections::BTreeMap<[u8; 16], bello_log::membership::Author>,
    std::collections::BTreeMap<[u8; 16], bello_log::membership::Device>,
    Option<bello_log::body::SpaceSettings>,
    Option<[u8; 16]>,
    Option<bello_log::membership::ValidEpoch>,
);

fn membership_core(m: &MembershipLog) -> Core {
    let mm = m.membership();
    (
        mm.authors.clone(),
        mm.devices.clone(),
        mm.settings.clone(),
        mm.recovery,
        mm.last_valid_epoch,
    )
}

fn check_invariants(w: &World) {
    let m = w.client.membership();
    // Invariant 2.
    assert!(m.admin_count() >= 1);
    // Invariant 4: every device has exactly one owner, and key ids are
    // unique.
    let mut ids = BTreeSet::new();
    for (id, d) in &m.devices {
        assert!(ids.insert(*id));
        assert!(ids.insert(d.kem_key_id));
        if let Some(l) = d.log_signer_id(id)
            && l != *id
        {
            assert!(ids.insert(l));
        }
        if let Owner::Author(a) = &d.owner {
            assert!(m.authors[a].devices.contains(id));
        }
    }
    for a in m.authors.values() {
        for d in &a.devices {
            assert!(m.devices.contains_key(d));
        }
    }
}

/// `PROPTEST_CASES` overrides the default case count.
fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn run(steps: Vec<(u8, u8, u8, u8)>) {
    let admin = Dev::author();
    let a = random();
    let mut w = World::create(&admin, a);
    let mut actors = vec![Actor {
        dev: admin,
        author: Some(a),
    }];
    let kit = Kit::new();
    let kit_dev = kit.as_dev();
    let mut diverged = false;
    for step in steps {
        let (signer, mut body) = body_for(&mut w, &mut actors, &kit, step);
        let signer_dev = if signer == usize::MAX {
            &kit_dev
        } else {
            &actors[signer].dev
        };
        let before = membership_core(&w.client);
        let garbage = step.0 % 14 == 8;
        let honest = if garbage {
            None
        } else {
            w.try_build(signer_dev, &mut body).ok()
        };
        match honest {
            Some(entry) => {
                let in_sync = w
                    .client
                    .access_differences(&w.client.server_access_list())
                    .is_empty();
                match w.submit(entry) {
                    Ok(status) => assert_eq!(status, EntryStatus::Valid),
                    // While the server's list matches the valid log, every
                    // entry the valid log accepts passes the server's rules.
                    // The 72-hour delay is the server's alone.
                    Err(bello_log::rules::RuleError::ProposalTooEarly) => {}
                    Err(e) => assert!(!in_sync || diverged, "server refused a valid entry: {e:?}"),
                }
            }
            None => {
                // A dishonest entry: the body as the signer wrote it, with
                // no ops, or a body that doesn't decode.
                let new_epoch = matches!(body.entry_type, EntryType::Remove | EntryType::Rotate);
                let mut d = w.draft(new_epoch, body.clone());
                if new_epoch {
                    d.body.key_link = Some(w.link());
                }
                // Sometimes the garbage entry's header also removes its
                // own signer from the server's list (the valid log keeps
                // it, and must still be able to remove it later).
                if garbage && step.2 % 2 == 0 {
                    d.ops = vec![AccessOp::Remove(signer_dev.id())];
                }
                let key = w.key(d.body_epoch);
                let signer_key = signer_dev.signer();
                let entry = if garbage {
                    d.seal_plaintext(&[step.3], &key, signer_key, FreshNonce::generate().unwrap())
                } else {
                    d.seal(&key, signer_key)
                };
                let Ok(entry) = entry else { continue };
                if let Ok(status) = w.submit(entry) {
                    assert_ne!(status, EntryStatus::Valid, "{body:?}");
                    assert_eq!(membership_core(&w.client), before);
                    diverged = true;
                }
            }
        }
        check_invariants(&w);
        let view = w.client.server_view().unwrap();
        let epochs = w
            .client
            .entries()
            .iter()
            .filter(|e| e.entry.header.new_epoch)
            .count();
        assert_eq!(view.epoch + 1, epochs as u64);
    }

    // Every device that verifies the log gets the same result, whether it
    // replays it at once or stalls on a missing key and resumes.
    let fresh = w.fresh_client();
    assert_eq!(fresh.membership(), w.client.membership());
    assert_eq!(fresh.history(), w.client.history());
    assert_eq!(fresh.server_view(), w.client.server_view());

    let mut stalled = MembershipLog::new(w.space);
    let all = w.epoch_keys();
    let mut partial = bello_envelope::memory::MemoryEpochKeys::new();
    let mut given = BTreeSet::new();
    let mut i = 0;
    while i < w.served.len() {
        let (e, t) = &w.served[i];
        let arrival = Arrival {
            received_at: *t,
            local_time: None,
        };
        match stalled.append(e.clone(), arrival, &partial) {
            Ok(_) => i += 1,
            Err(Rejection::NeedKey { epoch }) => {
                assert!(given.insert(epoch), "asked twice for epoch {epoch}");
                partial.insert(
                    epoch,
                    bello_crypto::kdf::EpochKey::from_secret_bytes(&w.keys[&epoch]),
                );
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    let _ = all;
    assert_eq!(stalled.membership(), w.client.membership());
    assert_eq!(stalled.history(), w.client.history());
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(48), failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn any_sequence_gives_one_membership(steps in proptest::collection::vec(any::<(u8, u8, u8, u8)>(), 1..24)) {
        run(steps);
    }
}

#[test]
fn ops_in_a_dishonest_header_never_change_membership() {
    // A member's header claims to add a key its body doesn't mention.
    let admin = Dev::author();
    let mut w = World::create(&admin, random());
    let (editor, e) = (Dev::author(), random());
    w.act(&admin, add_author(e, Role::Editor, &editor));
    let stray = Dev::author();
    let s = w.client.membership().settings.clone().unwrap();
    let mut d = w.draft(false, settings_body(s));
    d.ops = vec![AccessOp::Add(bello_log::wire::AddOp {
        content: stray.record().content,
        log: stray.record().log,
        flag: bello_log::wire::Flag::Member,
    })];
    let key = w.key(0);
    let entry = d.seal(&key, editor.signer()).unwrap();
    let before = membership_core(&w.client);
    assert!(matches!(
        w.submit(entry).unwrap(),
        EntryStatus::InvalidByMember(_)
    ));
    assert_eq!(membership_core(&w.client), before);
}
