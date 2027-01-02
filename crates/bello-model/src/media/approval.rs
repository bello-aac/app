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
//! **The marking can't be removed either.** An editor could otherwise make
//! an unapproved AI image look like an ordinary one by deleting its `ai`
//! field, rewriting its `source`, or replacing the whole item with a fresh
//! container. The container is inserted once and `source` written once, when
//! the item is added, and never again, so an item whose container was
//! inserted more than once, whose `source` was written more than once or by
//! another device, or whose `ai` was written at all when it has none now, is
//! [`Approval::Unverifiable`] and blocks a publish. An editor
//! who imports AI pixels with source "file" in the first place is a stated
//! limitation: the core can't tell where pixels came from.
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
    /// The write could not be found or doesn't match the current value (for
    /// example because the history is trimmed), or the item's AI marking
    /// (`ai`, `source`) was changed after it was added.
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

/// A map key of one container.
type Target = (ContainerID, String);

/// Every write to each `(container, key)` in `targets`, from the whole
/// history, in no particular order.
///
/// This converts the whole history to Loro's JSON form on every call, which
/// is fine for the media library (a few operations per item) and for chunk
/// D3's tests. Publishing (chunk D5) should read the persisted heads index
/// that chunk D7 builds instead, or at least limit the scan to the spans
/// that touched the items' containers.
fn all_writes(doc: &LoroDoc, targets: &HashSet<Target>) -> HashMap<Target, Vec<Write>> {
    let mut out: HashMap<Target, Vec<Write>> = HashMap::new();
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
                    JsonMapOp::Insert { key, value } => (key, Some(value.clone())),
                    JsonMapOp::Delete { key } => (key, None),
                };
                let target = (op.container.clone(), key.clone());
                if !targets.contains(&target) {
                    continue;
                }
                let offset = u32::try_from(op.counter - change.id.counter).unwrap_or(0);
                out.entry(target).or_default().push(Write {
                    lamport: change.lamport.saturating_add(offset),
                    op: ID::new(change.id.peer, op.counter),
                    timestamp: change.timestamp,
                    value,
                });
            }
        }
    }
    out
}

/// The write Loro shows: the highest Lamport timestamp, then peer.
fn winner(writes: &[Write]) -> Option<&Write> {
    writes
        .iter()
        .reduce(|best, w| if w.beats(best) { w } else { best })
}

/// True if the operation `op` is in the causal past of (or is) `at`.
fn includes(doc: &LoroDoc, at: ID, op: ID) -> bool {
    doc.frontiers_to_vv(&Frontiers::from_id(at))
        .and_then(|vv| vv.get(&op.peer).copied())
        .is_some_and(|end| end > op.counter)
}

fn target(c: &ContainerID, key: &str) -> Target {
    (c.clone(), key.to_string())
}

/// True if the item's AI marking is as it was added: its container was
/// inserted into `items` once and never replaced, `source` was written once,
/// by the device that added the item, after creating it, and `ai` was never
/// written if it is absent now. An editor who removed `ai` or
/// changed `source` to make an AI image look like an ordinary one is caught
/// here. (An editor who imports AI pixels with source "file" in the first
/// place is not: the core can't tell where pixels came from.)
fn marking_intact(
    writes: &HashMap<Target, Vec<Write>>,
    created: &Target,
    c: &ContainerID,
    ai_now: bool,
) -> bool {
    // The item's container was inserted once and never replaced: replacing
    // it would give a fresh container whose `source` and `ai` look untouched.
    let creation = match writes.get(created).map(Vec::as_slice) {
        Some([w]) if matches!(w.value, Some(LoroValue::Container(_))) => w,
        _ => return false,
    };
    let source_ok = match writes.get(&target(c, "source")).map(Vec::as_slice) {
        Some([w]) => {
            w.value.is_some() && w.op.peer == creation.op.peer && w.op.counter > creation.op.counter
        }
        _ => false,
    };
    let ai_ok = ai_now || writes.get(&target(c, "ai")).is_none_or(Vec::is_empty);
    source_ok && ai_ok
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
    let items_root = doc.get_map("items").id();
    let mut targets = HashSet::new();
    let mut pending = Vec::new();
    for id in ids {
        let Some(item) = lib.items.get(id) else {
            out.insert(*id, Approval::NotFound);
            continue;
        };
        let Some(c) = item_container(doc, id) else {
            out.insert(*id, Approval::Unverifiable);
            continue;
        };
        let created = target(&items_root, &id.to_base32());
        targets.insert(created.clone());
        targets.insert(target(&c, "source"));
        targets.insert(target(&c, "ai"));
        let mut content = vec![
            target(&c, "ref"),
            target(&c, "rendition"),
            target(&c, "thumb"),
        ];
        for d in [item.rendition, item.thumb].into_iter().flatten() {
            if let Some(dc) = item_container(doc, &d) {
                content.push(target(&dc, "ref"));
            }
        }
        targets.extend(content.iter().cloned());
        pending.push((*id, c, created, content));
    }
    if pending.is_empty() {
        return out;
    }
    let writes = all_writes(doc, &targets);
    for (id, c, created, content) in pending {
        let current = lib.items.get(&id).and_then(|i| i.ai.clone());
        if !marking_intact(&writes, &created, &c, current.is_some()) {
            out.insert(id, Approval::Unverifiable);
            continue;
        }
        let status = match &current {
            None => Approval::NotAi,
            Some(AiInfo {
                approved: false, ..
            }) => Approval::Pending,
            Some(_) => match writes.get(&target(&c, "ai")).and_then(|w| winner(w)) {
                Some(w) if w.value.as_ref().and_then(|v| AiInfo::from_loro(v).ok()) == current => {
                    let change = ApprovalChange {
                        op: w.op,
                        lamport: w.lamport,
                        timestamp: w.timestamp,
                    };
                    let seen = content.iter().all(|t| {
                        writes
                            .get(t)
                            .and_then(|cw| winner(cw))
                            .is_none_or(|cw| includes(doc, w.op, cw.op))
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
            },
        };
        out.insert(id, status);
    }
    out
}
