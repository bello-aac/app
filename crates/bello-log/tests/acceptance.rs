// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Deterministic acceptance (encryption.md, testing): when the same
//! envelopes and log entries arrive interleaved in different orders, with
//! holds, cuts arriving late, quarantines, and re-seals in the same or a
//! newer epoch in either order, every device ends with the same decisions.

mod common;
mod harness;

use std::collections::{BTreeMap, BTreeSet};

use bello_crypto::EnvelopeHash;
use bello_envelope::{Envelope, Kind};
use bello_log::accept::{EnvelopeSet, Evaluation, Hold, Quarantine, evaluate};
use bello_log::body::{Cut, EntryType, LogBody, Role, TranscriptKind};
use bello_log::{Arrival, MembershipLog};
use common::*;
use harness::*;
use proptest::prelude::*;

/// Everything an evaluation decided, comparable.
#[derive(Debug, PartialEq, Eq)]
struct Decisions {
    accepted: BTreeSet<EnvelopeHash>,
    superseded: BTreeSet<EnvelopeHash>,
    quarantined: BTreeMap<EnvelopeHash, Quarantine>,
    held: BTreeMap<EnvelopeHash, Hold>,
    dropped: BTreeSet<EnvelopeHash>,
    forks: BTreeSet<EnvelopeHash>,
    equivocations: BTreeSet<([u8; 16], u64)>,
}

fn decisions(ev: &Evaluation) -> Decisions {
    Decisions {
        accepted: ev.accepted.keys().copied().collect(),
        superseded: ev.superseded.clone(),
        quarantined: ev.quarantined.clone(),
        held: ev.held.clone(),
        dropped: ev.dropped.keys().copied().collect(),
        forks: ev.fork_evidence.keys().copied().collect(),
        equivocations: ev.equivocations.clone(),
    }
}

/// A scenario: a log that grows through removals, demotions, rotations
/// and a self-removal, and envelopes sealed along the way, including
/// re-seals, equivocations, writes a role doesn't allow, and envelopes
/// naming positions not yet reached.
fn scenario(choices: &[u8]) -> (Net, Vec<Envelope>) {
    let mut net = Net::new(Dev::author());
    let (e1, e2, viewer) = (Dev::author(), Dev::author(), Dev::author());
    let e = random();
    net.act("admin", add_author(e, Role::Editor, &e1));
    let entry = net
        .world
        .build(&e1, add_device(e, &e2, TranscriptKind::Pairing));
    net.world.submit(entry).unwrap();
    let v = random();
    net.act("admin", add_author(v, Role::Viewer, &viewer));
    net.join("e1", e1);
    net.join("e2", e2);
    net.join("viewer", viewer);
    let mut envelopes = Vec::new();
    let mut removed = BTreeSet::new();
    for (i, c) in choices.iter().enumerate() {
        let writer = ["e1", "e2", "viewer", "admin"][(*c as usize) % 4];
        let writer_id = net.node(writer).id();
        match c / 4 % 8 {
            // Plain writes, and a publish.
            0..=2 if !removed.contains(writer) => {
                let kind = if c % 3 == 0 {
                    Kind::Publish { counter: 1 }
                } else {
                    Kind::Change
                };
                envelopes.push(net.seal(writer, c % 5, kind, &[i as u8, *c]));
            }
            // A re-seal of the last envelope at the same seq, same epoch.
            3 if !removed.contains(writer) => {
                let (seq, hash) = net.node(writer).log.head().unwrap();
                let (epoch, _) = net.node(writer).log.history().epoch_at(seq).unwrap();
                let keys = net.keys_of(writer);
                let device_seq = net.node(writer).next_seq;
                net.node_mut(writer).next_seq += 1;
                let dev = &net.node(writer).dev;
                let plaintext = [i as u8];
                let a = seal_as(
                    dev,
                    &keys,
                    net.world.space,
                    seq,
                    hash,
                    epoch,
                    device_seq,
                    1,
                    Kind::Change,
                    &plaintext,
                );
                let b = seal_as(
                    dev,
                    &keys,
                    net.world.space,
                    seq,
                    hash,
                    epoch,
                    device_seq,
                    1,
                    Kind::Change,
                    &plaintext,
                );
                // Equivocation every other time.
                let other = [i as u8, 1];
                let x = seal_as(
                    dev,
                    &keys,
                    net.world.space,
                    seq,
                    hash,
                    epoch,
                    device_seq,
                    1,
                    Kind::Change,
                    if c % 2 == 0 { &plaintext } else { &other },
                );
                envelopes.extend([a, b, x]);
            }
            // An envelope naming a position not reached yet.
            4 if !removed.contains(writer) => {
                let keys = net.keys_of(writer);
                let (seq, _) = net.node(writer).log.head().unwrap();
                let epoch = net.node(writer).log.history().epoch_at(seq).unwrap().0;
                let device_seq = net.node(writer).next_seq;
                net.node_mut(writer).next_seq += 1;
                envelopes.push(seal_as(
                    &net.node(writer).dev,
                    &keys,
                    net.world.space,
                    seq + 1 + (*c as u64 % 3),
                    [*c; 32],
                    epoch,
                    device_seq,
                    2,
                    Kind::Change,
                    b"ahead",
                ));
            }
            // Remove e2 with a cut below what it sent.
            5 if !removed.contains("e2") => {
                let id = net.node("e2").id();
                let mut body = LogBody::new(EntryType::Remove);
                body.removed = Some(vec![id]);
                body.cuts = Some(vec![Cut {
                    device: id,
                    seq: (*c as u64) % 3,
                }]);
                net.act("admin", body);
                removed.insert("e2");
            }
            // Demote or promote the editor, with cuts.
            6 => {
                let devices: Vec<_> = net
                    .world
                    .client
                    .membership()
                    .authors
                    .get(&e)
                    .map(|a| a.devices.iter().copied().collect())
                    .unwrap_or_default();
                if devices.is_empty() {
                    continue;
                }
                let current = net.world.client.membership().authors[&e].role;
                let role = if current == Role::Editor {
                    Role::Viewer
                } else {
                    Role::Editor
                };
                let mut body = change_role(e, role, &devices);
                body.cuts = Some(
                    devices
                        .iter()
                        .map(|d| Cut {
                            device: *d,
                            seq: (*c as u64) % 4,
                        })
                        .collect(),
                );
                net.act("admin", body);
            }
            // A rotate, or the viewer leaving and the editor rotating.
            7 => {
                if c % 2 == 0 || removed.contains("viewer") || removed.contains("e1") {
                    let mut rotate = LogBody::new(EntryType::Rotate);
                    rotate.key_link = Some(net.world.link());
                    net.act("admin", rotate);
                } else {
                    net.act("viewer", self_removal(&[net.node("viewer").id()], Some(v)));
                    removed.insert("viewer");
                    let mut rotate = LogBody::new(EntryType::Rotate);
                    rotate.key_link = Some(net.world.link());
                    net.act("e1", rotate);
                }
            }
            _ => {}
        }
        let _ = writer_id;
    }
    (net, envelopes)
}

/// `PROPTEST_CASES` overrides the default case count.
fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Feeds a fresh receiver the log and the envelopes interleaved as
/// `order` says, evaluating along the way, and returns its final
/// decisions.
fn receive(net: &Net, envelopes: &[Envelope], order: &[u8]) -> Decisions {
    let keys = net.keys_of("admin");
    let mut log = MembershipLog::new(net.world.space);
    let mut store = EnvelopeSet::new();
    let mut pending: Vec<usize> = (0..envelopes.len()).collect();
    let mut next_entry = 0;
    let served = &net.world.served;
    for o in order
        .iter()
        .chain(std::iter::repeat_n(&0u8, served.len() + envelopes.len()))
    {
        if next_entry >= served.len() && pending.is_empty() {
            break;
        }
        let take_entry = pending.is_empty() || (next_entry < served.len() && o % 3 == 0);
        if take_entry {
            let (e, t) = &served[next_entry];
            log.append(
                e.clone(),
                Arrival {
                    received_at: *t,
                    local_time: None,
                },
                &keys,
            )
            .unwrap();
            next_entry += 1;
        } else {
            let i = pending.remove(*o as usize % pending.len());
            store.insert(envelopes[i].clone());
        }
        if o % 5 == 0 {
            // Intermediate evaluations must not disturb the outcome.
            let _ = evaluate(&log, &keys, &store);
        }
    }
    decisions(&evaluate(&log, &keys, &store))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(24), failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn acceptance_is_deterministic(
        choices in proptest::collection::vec(any::<u8>(), 4..20),
        orders in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..80), 3),
    ) {
        let (net, envelopes) = scenario(&choices);
        let all_at_once = receive(&net, &envelopes, &[]);
        for order in &orders {
            prop_assert_eq!(&receive(&net, &envelopes, order), &all_at_once);
        }
        // Re-seals and equivocations came out the same way on every device;
        // every envelope got exactly one decision.
        let total = all_at_once.accepted.len()
            + all_at_once.superseded.len()
            + all_at_once.quarantined.len()
            + all_at_once.held.len()
            + all_at_once.dropped.len()
            + all_at_once.forks.len();
        let distinct: BTreeSet<_> = envelopes.iter().map(|e| e.hash()).collect();
        prop_assert_eq!(total, distinct.len());
    }
}
