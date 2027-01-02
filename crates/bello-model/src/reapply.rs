// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! "Re-apply my changes" for an author's quarantined work (data model,
//! "Holds and quarantine").
//!
//! When an envelope is quarantined, envelopes that build on it are
//! dependent-quarantined, and honest work can be caught with it. The app
//! offers each affected author to re-apply their changes:
//!
//! 1. [`prepare`] forks the working copy and imports the chosen envelopes
//!    into the fork, with the quarantined envelopes they depend on, so
//!    they import. It lists the map keys the chosen envelopes' own
//!    operations wrote ([`Reapply::touched`]), read from the operations
//!    (`export_json_in_id_span`), never from the action records.
//! 2. The document's draft copies those items from the fork into the
//!    current draft and commits the difference as one new action,
//!    `changes.reapply`, attributed to the author's current device and
//!    checked like any action:
//!    [`VocabularyDraft::reapply`](crate::vocab::VocabularyDraft::reapply)
//!    (which asks for layout confirmation like any layout action) and
//!    [`MediaLibraryDraft::reapply`](crate::media::MediaLibraryDraft::reapply).
//!    The calendar, settings and voice drafts (chunks D8 and D9) add theirs.
//!
//! Only what the chosen envelopes touched is copied, so the content of the
//! envelope that caused the quarantine comes along only where the author's
//! own changes are about the same item.

use std::collections::BTreeSet;

use bello_crypto::EnvelopeHash;
use loro::json::{JsonOpContent, MapOp};
use loro::{ContainerID, Index, LoroDoc};

use crate::crdt::guarded;
use crate::ids::DeviceKeyId;
use crate::replica::{Hostile, Replica, WorkingCopy};

/// The action record of a re-apply.
pub const REAPPLY_ACTION: &str = "changes.reapply";

/// A fork holding quarantined work, and what that work touched.
pub struct Reapply {
    /// The working copy with the chosen envelopes, and the quarantined
    /// envelopes they depend on, imported.
    pub fork: LoroDoc,
    /// Each map key the chosen envelopes wrote, as its path: the root's
    /// name, then the keys down to the map, then the key. A write to a list
    /// lists the list's own path.
    pub touched: BTreeSet<Vec<String>>,
}

impl core::fmt::Debug for Reapply {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reapply")
            .field("touched", &self.touched.len())
            .finish_non_exhaustive()
    }
}

/// Why quarantined work couldn't be prepared.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReapplyError {
    /// The replica has no readable, quarantined or dependent-quarantined
    /// envelope with this hash.
    NotQuarantined(EnvelopeHash),
    /// Importing the envelopes into the fork failed.
    Import(Hostile),
}

impl core::fmt::Display for ReapplyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ReapplyError::NotQuarantined(_) => f.write_str("no such quarantined envelope"),
            ReapplyError::Import(h) => write!(f, "importing quarantined work failed: {h:?}"),
        }
    }
}

impl std::error::Error for ReapplyError {}

/// The readable quarantined and dependent-quarantined envelopes sent by
/// `devices` (an author's devices, resolved through the log): what the app
/// offers that author to re-apply.
pub fn quarantined_from<W: WorkingCopy>(
    replica: &Replica<W>,
    devices: &[DeviceKeyId],
) -> Vec<EnvelopeHash> {
    replica
        .not_applied()
        .into_iter()
        .filter(|h| replica.sender_of(h).is_some_and(|s| devices.contains(&s)))
        .collect()
}

/// Whether one of an envelope's spans holds `id`.
fn holds<W: WorkingCopy>(replica: &Replica<W>, h: &EnvelopeHash, id: loro::ID) -> bool {
    replica.spans_of(h).is_some_and(|spans| {
        spans.iter().any(|s| {
            s.peer == id.peer && s.counter.start <= id.counter && id.counter < s.counter.end
        })
    })
}

/// Forks the working copy with `envelopes` imported, and lists what they
/// touched.
pub fn prepare<W: WorkingCopy>(
    replica: &Replica<W>,
    envelopes: &[EnvelopeHash],
) -> Result<Reapply, ReapplyError> {
    let candidates = replica.not_applied();
    for h in envelopes {
        if !candidates.contains(h) {
            return Err(ReapplyError::NotQuarantined(*h));
        }
    }
    // The chosen envelopes plus, for each change they (transitively)
    // depend on that the working copy lacks, the first readable quarantined
    // envelope in canonical order that holds it and overlaps none already
    // chosen. Equivocating envelopes hold the same ids with different
    // content; only one of them can be imported.
    let mut chosen: BTreeSet<EnvelopeHash> = envelopes.iter().copied().collect();
    let overlaps = |a: &EnvelopeHash, b: &EnvelopeHash| {
        let (Some(x), Some(y)) = (replica.spans_of(a), replica.spans_of(b)) else {
            return false;
        };
        x.iter().any(|s| {
            y.iter().any(|t| {
                s.peer == t.peer
                    && s.counter.start < t.counter.end
                    && t.counter.start < s.counter.end
            })
        })
    };
    let vv = replica.working().doc().oplog_vv();
    loop {
        let mut added = false;
        let deps: Vec<loro::ID> = chosen
            .iter()
            .flat_map(|h| replica.deps_of(h))
            .filter(|d| !vv.includes_id(*d))
            .collect();
        for dep in deps {
            if chosen.iter().any(|h| holds(replica, h, dep)) {
                continue;
            }
            let pick = candidates.iter().find(|c| {
                !chosen.contains(*c)
                    && !chosen.iter().any(|h| overlaps(h, c))
                    && holds(replica, c, dep)
            });
            if let Some(c) = pick {
                chosen.insert(*c);
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    let fork = replica.working().doc().fork();
    crate::crdt::configure(&fork);
    let blobs: Vec<Vec<u8>> = candidates
        .iter()
        .filter(|h| chosen.contains(h))
        .filter_map(|h| replica.updates_of(h).map(<[u8]>::to_vec))
        .collect();
    guarded(|| fork.import_batch(&blobs)).map_err(|g| ReapplyError::Import(g.into()))?;

    let mut touched = BTreeSet::new();
    for h in envelopes {
        for span in replica.spans_of(h).unwrap_or_default() {
            for change in fork.export_json_in_id_span(*span) {
                for op in change.ops {
                    let Some(mut path) = path_of(&fork, &op.container) else {
                        continue;
                    };
                    match op.content {
                        JsonOpContent::Map(MapOp::Insert { key, .. })
                        | JsonOpContent::Map(MapOp::Delete { key }) => path.push(key),
                        _ => {}
                    }
                    touched.insert(path);
                }
            }
        }
    }
    Ok(Reapply { fork, touched })
}

/// The path of a container in `doc`: its root's name, then the map keys
/// down to it. `None` for a container no longer attached, or reached
/// through a list.
fn path_of(doc: &LoroDoc, id: &ContainerID) -> Option<Vec<String>> {
    if let ContainerID::Root { name, .. } = id {
        return Some(vec![name.to_string()]);
    }
    // Loro lists the path from the root down: each container with the key
    // it sits under in its parent (a root, under its own name).
    let steps = doc.get_path_to_container(id)?;
    let mut out = Vec::with_capacity(steps.len());
    for (_, index) in &steps {
        match index {
            Index::Key(k) => out.push(k.to_string()),
            _ => return None,
        }
    }
    Some(out)
}
