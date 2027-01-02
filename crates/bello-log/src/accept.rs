// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which envelopes a device accepts (encryption.md, "Authorisation by log
//! position" and "Device sequence numbers").
//!
//! [`evaluate`] is a pure function of the envelopes received and the
//! verified membership log: every device with the same log and envelopes
//! accepts exactly the same ones, whatever order they arrived in, and a
//! device that learns of a new cut simply evaluates again (re-evaluation).
//! It opens every envelope with `bello-envelope`'s [`open_envelope`] against
//! the log ([`LogView`](bello_envelope::LogView)), then resolves envelopes
//! that share a device and device seq:
//!
//! - the same envelope twice is one envelope (the set is keyed by envelope
//!   hash);
//! - a **re-seal** (same kind, document id and plaintext) keeps the one
//!   with the newer epoch, or with the lower envelope hash when the epochs
//!   are equal, and drops the others without an alert;
//! - anything else is **equivocation**: all of them are quarantined and
//!   admins are alerted to remove the device.
//!
//! Quarantining envelopes whose CRDT changes depend on a quarantined one is
//! the data model's part: it builds documents from the accepted set.

use std::collections::{BTreeMap, BTreeSet};

use bello_crypto::{EnvelopeHash, EnvelopeKind, KeyId, Zeroizing};
use bello_envelope::{
    DecodeError, DeviceSeqs, Disposition, Envelope, EnvelopeHeader, EpochKeys, OpenContext,
    OpenError, PublishOrder, SeqStatus, open_envelope,
};

use crate::log::{Alert, MembershipLog};
use crate::wire::DeviceId;

/// Every envelope a device has received for one space, once each.
#[derive(Clone, Debug, Default)]
pub struct EnvelopeSet {
    envelopes: BTreeMap<EnvelopeHash, Envelope>,
}

impl EnvelopeSet {
    /// No envelopes.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an envelope; returns `false` if it was already here (a
    /// duplicate, dropped).
    pub fn insert(&mut self, envelope: Envelope) -> bool {
        self.envelopes.insert(envelope.hash(), envelope).is_none()
    }

    /// Decodes and adds an envelope.
    pub fn insert_bytes(&mut self, bytes: &[u8]) -> Result<bool, DecodeError> {
        Ok(self.insert(Envelope::decode(bytes)?))
    }

    /// The number of distinct envelopes.
    pub fn len(&self) -> usize {
        self.envelopes.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.envelopes.is_empty()
    }

    /// The envelopes, by hash.
    pub fn iter(&self) -> impl Iterator<Item = &Envelope> {
        self.envelopes.values()
    }
}

/// An accepted envelope, with its plaintext for the CRDT layer.
pub struct Accepted {
    /// The decoded header.
    pub header: EnvelopeHeader,
    /// For a publish, its ordering key.
    pub publish_order: Option<PublishOrder>,
    /// The plaintext.
    pub plaintext: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for Accepted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Accepted")
            .field("header", &self.header)
            .field("publish_order", &self.publish_order)
            .field("plaintext_len", &self.plaintext.len())
            .finish()
    }
}

/// Why an envelope is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// It names a log seq beyond the verified head. `warn` says whether it
    /// counts towards the 7-day warning (its sender is a member device at
    /// the head and its signature verifies); the caller keeps the clock.
    ForLog {
        /// The seq it names.
        seq: u64,
        /// Whether it counts towards the warning.
        warn: bool,
    },
    /// This device doesn't hold the epoch key yet, or its key store
    /// disagrees with the log.
    ForKey,
    /// It is from a later suite: tell the user to update.
    UpdateNotice,
}

/// Why an envelope is kept but not applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quarantine {
    /// It failed a check after its signature verified (cuts, permission,
    /// epoch, decryption, padding).
    Check(OpenError),
    /// Its device signed something different at the same device seq.
    Equivocation,
}

/// What [`evaluate`] decided for every envelope.
#[derive(Debug, Default)]
pub struct Evaluation {
    /// Accepted envelopes, by hash.
    pub accepted: BTreeMap<EnvelopeHash, Accepted>,
    /// Re-seals that lost to another copy with the same plaintext: dropped
    /// with no alert.
    pub superseded: BTreeSet<EnvelopeHash>,
    /// Kept, not applied; admins are told.
    pub quarantined: BTreeMap<EnvelopeHash, Quarantine>,
    /// Kept, to try again later.
    pub held: BTreeMap<EnvelopeHash, Hold>,
    /// Discarded: nothing authenticated them.
    pub dropped: BTreeMap<EnvelopeHash, OpenError>,
    /// Envelopes that are fork evidence, with the signing device and the
    /// log seq they name. They are rejected too.
    pub fork_evidence: BTreeMap<EnvelopeHash, (DeviceId, u64)>,
    /// Devices that equivocated, with the device seq.
    pub equivocations: BTreeSet<(DeviceId, u64)>,
}

/// A device seq store that reports every seq as new, so opening runs the
/// same checks for every envelope and [`evaluate`] resolves reused seqs
/// itself, after decryption.
struct Unseen;

impl DeviceSeqs for Unseen {
    fn status(&self, _: &KeyId, _: u64, _: &EnvelopeHash) -> SeqStatus {
        SeqStatus::New
    }
}

/// Decides every envelope in `envelopes` against `log`, with epoch keys from
/// `keys`. A pure function of its inputs.
pub fn evaluate(log: &MembershipLog, keys: &dyn EpochKeys, envelopes: &EnvelopeSet) -> Evaluation {
    let ctx = OpenContext {
        space_id: bello_crypto::SpaceId(log.space_id()),
        log,
        keys,
        seqs: &Unseen,
    };
    let mut out = Evaluation::default();
    type Opened = (
        EnvelopeHash,
        EnvelopeHeader,
        Option<PublishOrder>,
        Zeroizing<Vec<u8>>,
    );
    let mut by_seq: BTreeMap<(KeyId, u64), Vec<Opened>> = BTreeMap::new();
    for envelope in envelopes.iter() {
        let hash = envelope.hash();
        match open_envelope(envelope.clone(), &ctx) {
            Ok(o) => {
                by_seq
                    .entry((o.header().sender, o.header().device_seq))
                    .or_default()
                    .push((hash, *o.header(), o.publish_order, o.plaintext));
            }
            Err(e) => match e.disposition() {
                Disposition::UpdateNotice => {
                    out.held.insert(hash, Hold::UpdateNotice);
                }
                Disposition::Hold => {
                    let hold = match e {
                        OpenError::HoldForLog { log_seq } => Hold::ForLog {
                            seq: log_seq,
                            warn: log.hold_counts_towards_warning(envelope),
                        },
                        _ => Hold::ForKey,
                    };
                    out.held.insert(hash, hold);
                }
                Disposition::ForkAlertCandidate => {
                    if log.is_fork_evidence(envelope) {
                        let h = envelope.header();
                        out.fork_evidence
                            .insert(hash, (h.sender.0, h.log_position.seq));
                    } else {
                        out.dropped.insert(hash, e);
                    }
                }
                Disposition::Quarantine => {
                    out.quarantined.insert(hash, Quarantine::Check(e));
                }
                // Drop, and anything a later version adds.
                _ => {
                    out.dropped.insert(hash, e);
                }
            },
        }
    }
    for ((sender, device_seq), mut group) in by_seq {
        let same = |a: &Opened, b: &Opened| {
            a.1.kind.envelope_kind() == b.1.kind.envelope_kind()
                && a.1.document_id == b.1.document_id
                && *a.3 == *b.3
        };
        if group.iter().all(|o| same(o, &group[0])) {
            // Newer epoch first, then the lower envelope hash.
            group.sort_by(|a, b| b.1.epoch.cmp(&a.1.epoch).then(a.0.cmp(&b.0)));
            let mut group = group.into_iter();
            if let Some((hash, header, publish_order, plaintext)) = group.next() {
                out.accepted.insert(
                    hash,
                    Accepted {
                        header,
                        publish_order,
                        plaintext,
                    },
                );
            }
            out.superseded.extend(group.map(|o| o.0));
        } else {
            for o in group {
                out.quarantined.insert(o.0, Quarantine::Equivocation);
            }
            out.equivocations.insert((sender.0, device_seq));
        }
    }
    out
}

/// A publish shown on a communicator's screen (encryption.md, publishing
/// and freshness).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShownPublish {
    /// The publish's envelope hash.
    pub envelope_hash: EnvelopeHash,
    /// Its ordering key.
    pub order: PublishOrder,
}

impl Evaluation {
    /// The accepted seqs, as `bello-envelope`'s opening check 7 asks for
    /// them.
    pub fn seqs(&self) -> AcceptedSeqs {
        AcceptedSeqs {
            seen: self
                .accepted
                .iter()
                .map(|(hash, a)| ((a.header.sender, a.header.device_seq), *hash))
                .collect(),
        }
    }

    /// The accepted device seqs of each device, in order.
    pub fn device_seqs(&self) -> BTreeMap<DeviceId, Vec<u64>> {
        let mut out: BTreeMap<DeviceId, Vec<u64>> = BTreeMap::new();
        for a in self.accepted.values() {
            out.entry(a.header.sender.0)
                .or_default()
                .push(a.header.device_seq);
        }
        for seqs in out.values_mut() {
            seqs.sort_unstable();
            seqs.dedup();
        }
        out
    }

    /// The highest n such that every envelope 1 to n from `device` was
    /// accepted, 0 if none: the cut a removal or role change records.
    pub fn contiguous(&self, device: &DeviceId) -> u64 {
        let seqs = self.device_seqs();
        let mut n = 0;
        for s in seqs.get(device).into_iter().flatten() {
            if *s == n + 1 {
                n = *s;
            } else {
                break;
            }
        }
        n
    }

    /// Device seqs missing below the highest accepted one, per device:
    /// withheld or lost envelopes. The app flags a gap that persists for
    /// more than a day.
    pub fn gaps(&self) -> BTreeMap<DeviceId, Vec<u64>> {
        let mut out = BTreeMap::new();
        for (device, seqs) in self.device_seqs() {
            let have: BTreeSet<u64> = seqs.iter().copied().collect();
            let max = seqs.last().copied().unwrap_or(0);
            let missing: Vec<u64> = (1..max).filter(|s| !have.contains(s)).collect();
            if !missing.is_empty() {
                out.insert(device, missing);
            }
        }
        out
    }

    /// For each document (by id) with an accepted publish, the one a communicator's
    /// device shows: the highest in publish order. A device never moves to
    /// a publish that orders lower than the one it shows, so callers keep
    /// the higher of this and what they already show.
    pub fn shown_publishes(&self) -> BTreeMap<[u8; 16], ShownPublish> {
        let mut out: BTreeMap<[u8; 16], ShownPublish> = BTreeMap::new();
        for (hash, a) in &self.accepted {
            if a.header.kind.envelope_kind() != EnvelopeKind::Publish {
                continue;
            }
            let Some(order) = a.publish_order else {
                continue;
            };
            let shown = ShownPublish {
                envelope_hash: *hash,
                order,
            };
            out.entry(a.header.document_id.0)
                .and_modify(|s| {
                    if order > s.order {
                        *s = shown;
                    }
                })
                .or_insert(shown);
        }
        out
    }

    /// Member devices that haven't learned of the latest removal: each
    /// device is judged by its newest accepted envelope (highest device
    /// seq), and listed if that still names a log position before the
    /// latest entry that removed a device, with that position. What such a
    /// device writes is still readable by the removed device. Admin devices
    /// show a device that stays on this list for more than a day.
    pub fn stale_senders(&self, log: &MembershipLog) -> BTreeMap<DeviceId, u64> {
        let latest_removal = log
            .history()
            .devices
            .values()
            .filter_map(|d| d.removed.map(|(seq, _)| seq))
            .max();
        let mut out: BTreeMap<DeviceId, u64> = BTreeMap::new();
        let Some(removal) = latest_removal else {
            return out;
        };
        // Each device's newest envelope: (device seq, named position).
        let mut newest: BTreeMap<DeviceId, (u64, u64)> = BTreeMap::new();
        for a in self.accepted.values() {
            let entry = (a.header.device_seq, a.header.log_position.seq);
            newest
                .entry(a.header.sender.0)
                .and_modify(|n| *n = (*n).max(entry))
                .or_insert(entry);
        }
        for (device, (_, named)) in newest {
            if named < removal && log.member_at_head(&bello_crypto::KeyId(device)) {
                out.insert(device, named);
            }
        }
        out
    }

    /// Raises this evaluation's alerts on `log`: a fork alert for each
    /// device that gave fork evidence, and an equivocation alert for each
    /// device and device seq that equivocated. Each is raised once per log,
    /// however often the envelopes are evaluated again.
    pub fn raise_alerts(&self, log: &mut MembershipLog) {
        let mut seen = BTreeSet::new();
        for (device, seq) in self.fork_evidence.values() {
            if seen.insert(*device) {
                log.raise_once(Alert::EnvelopeFork {
                    seq: *seq,
                    device: *device,
                });
            }
        }
        for (device, device_seq) in &self.equivocations {
            log.raise_once(Alert::Equivocation {
                device: *device,
                device_seq: *device_seq,
            });
        }
    }

    /// The envelopes whose decision changed from `before` to `self`: newly
    /// accepted, and no longer accepted. After a new cut, the documents
    /// these touch are rebuilt from the accepted set.
    pub fn changes(&self, before: &Evaluation) -> (Vec<EnvelopeHash>, Vec<EnvelopeHash>) {
        let now: Vec<EnvelopeHash> = self
            .accepted
            .keys()
            .filter(|h| !before.accepted.contains_key(h))
            .copied()
            .collect();
        let gone: Vec<EnvelopeHash> = before
            .accepted
            .keys()
            .filter(|h| !self.accepted.contains_key(h))
            .copied()
            .collect();
        (now, gone)
    }
}

/// The device seqs of an accepted set, for opening check 7 when opening one
/// envelope at a time against an evaluation.
#[derive(Clone, Debug, Default)]
pub struct AcceptedSeqs {
    seen: BTreeMap<(KeyId, u64), EnvelopeHash>,
}

impl DeviceSeqs for AcceptedSeqs {
    fn status(&self, sender: &KeyId, device_seq: u64, envelope_hash: &EnvelopeHash) -> SeqStatus {
        match self.seen.get(&(*sender, device_seq)) {
            None => SeqStatus::New,
            Some(h) if h == envelope_hash => SeqStatus::Duplicate,
            Some(h) => SeqStatus::Reused { accepted: *h },
        }
    }
}
