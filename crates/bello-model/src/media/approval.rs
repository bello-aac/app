// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! AI approval from history (data model, "Media library document", and rule
//! 8).
//!
//! An AI image can't be published until `ai.approved` is true, and an
//! approval counts only if the change that set it was signed by a device of
//! an author who could publish at that change's log position. Who approved
//! is never a stored field: it is the author of the change whose write to
//! `ai` is the current value.
//!
//! [`approvals`] finds that write in the document's history. Loro resolves
//! concurrent writes to a map key by the highest Lamport timestamp, then the
//! highest peer id, so the core reads every write to the item's `ai` key
//! (`export_json_in_id_span`) and takes the greatest; a test confirms it is
//! the value Loro shows, and a mismatch counts as not approved. The
//! membership log decides whether the writing device could publish, so the
//! caller answers that through [`ApprovalAuthority`] (chunk D4 resolves a
//! change to its envelope, signer and log position).
//!
//! **The approval covers the content the approver saw.** Otherwise an editor
//! could swap the pixels of an approved image by rewriting its `ref`, or its
//! rendition or thumbnail, after the approval. So the approving change must
//! have in its causal past the current writes of the item's `ref`,
//! `rendition` and `thumb`, and of its rendition's and thumbnail's `ref`.

use std::collections::{BTreeMap, HashMap, HashSet};

use loro::{
    ContainerID, ContainerTrait, Frontiers, ID, IdSpan, JsonMapOp, JsonOpContent, LoroDoc,
    LoroValue, ValueOrContainer,
};

use crate::ids::Id;
use crate::vocab::value::LoroConv;

use super::model::{AiInfo, MediaLibrary};

/// The change that wrote the current approval, for [`ApprovalAuthority`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalChange {
    /// The id of the operation that set `ai`: its peer identifies the device
    /// and session, and the id its change envelope.
    pub op: ID,
    /// The Lamport timestamp of the operation.
    pub lamport: u32,
    /// The change's claimed time, in seconds (display only).
    pub timestamp: i64,
}

/// Answers whether a change was signed by a device of an author who could
/// publish at that change's log position. Chunk D4 implements it from the
/// accepted envelopes and the membership log.
pub trait ApprovalAuthority {
    /// True if `change` counts as an approval.
    fn could_publish(&self, change: &ApprovalChange) -> bool;
}

/// Whether an item may be published as far as rule 8 is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval {
    /// Not an AI image: nothing to approve.
    NotAi,
    /// `ai.approved` is false.
    Pending,
    /// Approved by a device of an author who could publish, after the
    /// content was last set.
    Approved(ApprovalChange),
    /// Approved by a device whose author couldn't publish at that position.
    NotByPublisher(ApprovalChange),
    /// Approved before the item's content, rendition or thumbnail was last
    /// changed.
    Stale(ApprovalChange),
    /// The write could not be found or doesn't match the current value, for
    /// example because the history is trimmed.
    Unverifiable,
    /// No such item.
    NotFound,
}

impl Approval {
    /// True if the item may be published.
    pub fn counts(&self) -> bool {
        matches!(self, Approval::NotAi | Approval::Approved(_))
    }
}

/// The winning write to one key of one container.
#[derive(Clone, Debug)]
struct Write {
    lamport: u32,
    op: ID,
    timestamp: i64,
    value: Option<LoroValue>,
}

impl Write {
    fn beats(&self, other: &Write) -> bool {
        (self.lamport, self.op.peer) > (other.lamport, other.op.peer)
    }
}

fn item_container(doc: &LoroDoc, id: &Id) -> Option<ContainerID> {
    match doc.get_map("items").get(&id.to_base32())? {
        ValueOrContainer::Container(c) => Some(c.id()),
        ValueOrContainer::Value(_) => None,
    }
}

/// The winning write of each `(container, key)` in `targets`, from the whole
/// history.
fn winning_writes(
    doc: &LoroDoc,
    targets: &HashSet<(ContainerID, &'static str)>,
) -> HashMap<(ContainerID, &'static str), Write> {
    let mut out: HashMap<(ContainerID, &'static str), Write> = HashMap::new();
    let containers: HashSet<&ContainerID> = targets.iter().map(|(c, _)| c).collect();
    for (peer, end) in doc.oplog_vv().iter() {
        for change in doc.export_json_in_id_span(IdSpan::new(*peer, 0, *end)) {
            for op in &change.ops {
                if !containers.contains(&op.container) {
                    continue;
                }
                let JsonOpContent::Map(map_op) = &op.content else {
                    continue;
                };
                let (key, value) = match map_op {
                    JsonMapOp::Insert { key, value } => (key.as_str(), Some(value.clone())),
                    JsonMapOp::Delete { key } => (key.as_str(), None),
                };
                let Some(target) = ["ai", "ref", "rendition", "thumb"]
                    .into_iter()
                    .find(|k| *k == key)
                    .map(|k| (op.container.clone(), k))
                    .filter(|t| targets.contains(t))
                else {
                    continue;
                };
                let offset = u32::try_from(op.counter - change.id.counter).unwrap_or(0);
                let write = Write {
                    lamport: change.lamport.saturating_add(offset),
                    op: ID::new(change.id.peer, op.counter),
                    timestamp: change.timestamp,
                    value,
                };
                match out.get(&target) {
                    Some(current) if !write.beats(current) => {}
                    _ => {
                        out.insert(target, write);
                    }
                }
            }
        }
    }
    out
}

/// True if the operation `op` is in the causal past of (or is) `at`.
fn includes(doc: &LoroDoc, at: ID, op: ID) -> bool {
    doc.frontiers_to_vv(&Frontiers::from_id(at))
        .and_then(|vv| vv.get(&op.peer).copied())
        .is_some_and(|end| end > op.counter)
}

/// The approval status of each item in `ids`, read from `doc`, whose current
/// state is `lib`.
pub fn approvals(
    doc: &LoroDoc,
    lib: &MediaLibrary,
    ids: &[Id],
    authority: &dyn ApprovalAuthority,
) -> BTreeMap<Id, Approval> {
    let mut out = BTreeMap::new();
    let mut targets = HashSet::new();
    let mut pending = Vec::new();
    for id in ids {
        let Some(item) = lib.items.get(id) else {
            out.insert(*id, Approval::NotFound);
            continue;
        };
        match &item.ai {
            None => {
                out.insert(*id, Approval::NotAi);
            }
            Some(AiInfo {
                approved: false, ..
            }) => {
                out.insert(*id, Approval::Pending);
            }
            Some(_) => {
                let Some(c) = item_container(doc, id) else {
                    out.insert(*id, Approval::Unverifiable);
                    continue;
                };
                let mut content = vec![
                    (c.clone(), "ref"),
                    (c.clone(), "rendition"),
                    (c.clone(), "thumb"),
                ];
                for d in [item.rendition, item.thumb].into_iter().flatten() {
                    if let Some(dc) = item_container(doc, &d) {
                        content.push((dc, "ref"));
                    }
                }
                targets.insert((c.clone(), "ai"));
                targets.extend(content.iter().cloned());
                pending.push((*id, c, content));
            }
        }
    }
    if pending.is_empty() {
        return out;
    }
    let writes = winning_writes(doc, &targets);
    for (id, c, content) in pending {
        let current = lib.items.get(&id).and_then(|i| i.ai.clone());
        let status = match writes.get(&(c, "ai")) {
            Some(w) if w.value.as_ref().and_then(|v| AiInfo::from_loro(v).ok()) == current => {
                let change = ApprovalChange {
                    op: w.op,
                    lamport: w.lamport,
                    timestamp: w.timestamp,
                };
                let seen = content.iter().all(|target| match writes.get(target) {
                    Some(cw) => includes(doc, w.op, cw.op),
                    None => true,
                });
                if !authority.could_publish(&change) {
                    Approval::NotByPublisher(change)
                } else if !seen {
                    Approval::Stale(change)
                } else {
                    Approval::Approved(change)
                }
            }
            _ => Approval::Unverifiable,
        };
        out.insert(id, status);
    }
    out
}
