// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The permission matrix and invariants (encryption.md, "Permission
//! matrix" and "Invariants"; wire format section 5.8), checked for one
//! entry at its own position.
//!
//! [`validate`] takes the valid log's membership just before the entry and
//! the entry's decrypted body, and returns the membership just after it, or
//! why the entry is invalid. It also derives the access operations the body
//! implies and requires the header's to equal them exactly (invariant 8),
//! checks the epoch flag, who the wraps are addressed to, and the key
//! history link. Permissions are judged at author level, as the matrix
//! states them; the server's coarser device-level rules were already
//! checked by the forgery test.

use std::collections::BTreeSet;
use std::sync::Arc;

use bello_crypto::hpke::KemPublicKey;
use bello_crypto::kdf::{self, EpochKey};

use crate::body::{
    AuthorId, AuthorRecord, Cut, DeviceRecord, EntryType, LogBody, MAX_DOCUMENT_TYPE, Role,
    SpaceSettings, TranscriptKind,
};
use crate::membership::{Author, Device, Membership, Owner, RoleSpan, ValidEpoch, ValidProposal};
use crate::state::SpaceState;
use crate::wire::{
    AccessOp, AddOp, DeviceId, Flag, Hash32, InnerOp, KeyId, LogHeader, ProposalRef, SpaceId,
};

/// Why an entry that passed the forgery test is invalid. Every case is a
/// membership no-op (encryption.md, forged and invalid entries).
///
/// The reason is a per-device diagnostic: every device reaches the same
/// verdict, membership, history and repair plans, but not always the same
/// reason (a device left out of the wraps reports [`Invalid::Wraps`] where
/// others may report [`Invalid::OpsMismatch`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Invalid {
    /// The body epoch has no trusted key: a no-op entry started it, or a
    /// self-removal is waiting for its new epoch. No device seals under it.
    BodyEpochUntrusted,
    /// The body matches its hash but doesn't decrypt or isn't padded.
    BodyDecrypt,
    /// The body decrypts but doesn't decode (wire format sections 5.6, 5.7).
    BodyDecode(&'static str),
    /// A field the entry type requires is absent, or one it forbids is
    /// present (section 5.8).
    Fields,
    /// The signer's role doesn't allow this entry (the permission matrix).
    NotPermitted,
    /// The entry is valid only as the action of an executed proposal.
    OnlyAsAction,
    /// A proposal's action is not one of the delayed actions.
    NotAnAction,
    /// The entry names an author that is not a member.
    NoSuchAuthor,
    /// The entry names a device that is not a member.
    NoSuchDevice,
    /// The entry names a proposal that is not pending in the valid log.
    NoSuchProposal,
    /// A device record is missing a key or label its kind requires, or an
    /// author record doesn't hold exactly one device.
    DeviceRecord,
    /// A key id or author id was used before (invariant 4).
    KeyReused,
    /// A role, or a role with a publish flag, that the entry can't set.
    Role,
    /// The transcript kind doesn't match how the device was added
    /// (invariant 3).
    Transcript,
    /// The cuts don't name exactly the devices they must.
    Cuts,
    /// The removed devices are not ones this signer may remove in this
    /// entry.
    Removal,
    /// The space settings break the validity rules of section 5.8.
    Settings,
    /// A recovery key entry that doesn't fit the recovery key's state.
    Recovery,
    /// An execute whose action differs from the proposal's, or whose
    /// implied access operations no longer match what the server recorded.
    ActionMismatch,
    /// The header's access operations differ from those the body implies
    /// (invariant 8).
    OpsMismatch,
    /// Header field 8 doesn't match the entry type.
    EpochFlag,
    /// The wraps are absent, present, or addressed to other recipients than
    /// the entry type requires; or a wrap doesn't match its derivation from
    /// the epoch key, or this device's own wrap doesn't open to the committed
    /// key (wire format section 5.3).
    Wraps,
    /// This device can't read the body: the entry starts an epoch that the
    /// key history chain it walked when joining passes over, so a no-op
    /// entry started it, and no key for it reaches this device. Devices that
    /// hold the key report the actual reason.
    Unreadable,
    /// The key history link doesn't carry the last valid epoch's key.
    KeyHistory,
    /// The entry would leave no admin (invariant 2).
    LastAdmin,
    /// A kit recovery is already pending.
    RecoveryPending,
    /// The entry would remove its own signer in an entry that starts a new
    /// epoch (invariant 5: the new epoch comes from a device that remains).
    SignerRemoved,
    /// The space was deleted: nothing more can be appended. (The server
    /// refuses such an entry, so a served one is a forgery; this is what
    /// [`crate::MembershipLog::prepare`] reports.)
    Deleted,
}

impl Invalid {
    /// A stable code, for alerts, logs and test vectors.
    pub fn code(&self) -> &'static str {
        match self {
            Invalid::BodyEpochUntrusted => "body-epoch-untrusted",
            Invalid::BodyDecrypt => "body-decrypt",
            Invalid::BodyDecode(_) => "body-decode",
            Invalid::Fields => "fields",
            Invalid::NotPermitted => "not-permitted",
            Invalid::OnlyAsAction => "only-as-action",
            Invalid::NotAnAction => "not-an-action",
            Invalid::NoSuchAuthor => "no-such-author",
            Invalid::NoSuchDevice => "no-such-device",
            Invalid::NoSuchProposal => "no-such-proposal",
            Invalid::DeviceRecord => "device-record",
            Invalid::KeyReused => "key-reused",
            Invalid::Role => "role",
            Invalid::Transcript => "transcript",
            Invalid::Cuts => "cuts",
            Invalid::Removal => "removal",
            Invalid::Settings => "settings",
            Invalid::Recovery => "recovery",
            Invalid::ActionMismatch => "action-mismatch",
            Invalid::OpsMismatch => "ops-mismatch",
            Invalid::EpochFlag => "epoch-flag",
            Invalid::Wraps => "wraps",
            Invalid::Unreadable => "unreadable",
            Invalid::KeyHistory => "key-history",
            Invalid::LastAdmin => "last-admin",
            Invalid::RecoveryPending => "recovery-pending",
            Invalid::SignerRemoved => "signer-removed",
            Invalid::Deleted => "deleted",
        }
    }
}

/// A change to the history that a valid entry makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    DeviceAdded {
        id: DeviceId,
        content_key: [u8; 32],
        owner: Owner,
    },
    DeviceRemoved {
        id: DeviceId,
        cut: u64,
    },
    Role {
        author: AuthorId,
        span: RoleSpan,
    },
    Settings(SpaceSettings),
    EpochStarted {
        epoch: u64,
        key_id: Hash32,
    },
    EpochUntrusted,
}

/// Something every admin device shows, naming the signing device
/// (encryption.md, delayed actions).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// Devices were removed.
    Removed {
        /// The removed devices.
        devices: Vec<DeviceId>,
        /// The signing device.
        by: DeviceId,
    },
    /// A delayed action was proposed.
    Proposed {
        /// The proposal.
        proposal: ProposalRef,
        /// Its action's entry type.
        action: EntryType,
        /// The signing device.
        by: DeviceId,
    },
    /// A proposal was cancelled.
    Cancelled {
        /// The proposal.
        proposal: ProposalRef,
        /// The signing device.
        by: DeviceId,
    },
    /// A proposal was executed.
    Executed {
        /// The proposal.
        proposal: ProposalRef,
        /// The signing device.
        by: DeviceId,
    },
    /// The recovery kit was used: a kit recovery started.
    KitUsed {
        /// The proposal that activates the recovered device.
        proposal: ProposalRef,
        /// The recovered device.
        device: DeviceId,
    },
}

/// The entry being validated, besides its body.
pub(crate) struct Ctx<'a> {
    pub space_id: SpaceId,
    /// The entry's seq.
    pub seq: u64,
    pub hash: Hash32,
    /// The entry's header, or `None` to work out what an entry with this
    /// body must carry (its ops, epoch flag and wraps recipients) before
    /// building it.
    pub header: Option<&'a LogHeader>,
    /// The signing device (found by the caller in the valid log).
    pub signer: DeviceId,
    /// Recipients of the wraps, if the entry has any.
    pub wraps: Option<Vec<KeyId>>,
    /// The server view just before the entry.
    pub server_view: &'a SpaceState,
}

/// A valid entry's effect.
pub(crate) struct Outcome {
    pub next: Membership,
    pub events: Vec<Event>,
    pub notices: Vec<Notice>,
    /// For an execute, the proposal it executed (for the early execute
    /// alert).
    pub executed: Option<ValidProposal>,
    /// The access operations the body implies.
    pub ops: Vec<AccessOp>,
    /// Whether the entry type starts a new epoch.
    pub new_epoch: bool,
    /// Who the wraps must be addressed to, if the entry has wraps.
    pub wraps: Option<BTreeSet<KeyId>>,
    /// The KEM public key of each wrap recipient, in recipient order, from
    /// the membership just after the entry.
    pub wrap_keys: Option<Vec<(KeyId, Arc<KemPublicKey>)>>,
}

/// Who signed, in the valid log.
#[derive(Clone, Copy)]
enum Who {
    Author { id: AuthorId, role: Role },
    Recovery,
}

/// What the wraps must be addressed to.
enum Wraps {
    None,
    To(BTreeSet<KeyId>),
    /// Every device remaining after the entry, the recovery key included.
    EveryRemaining,
}

struct V<'a> {
    before: &'a Membership,
    ctx: &'a Ctx<'a>,
    next: Membership,
    ops: Vec<AccessOp>,
    events: Vec<Event>,
    notices: Vec<Notice>,
    new_epoch: bool,
    wraps: Wraps,
    key_link: Option<&'a crate::body::KeyHistoryLink>,
    executed: Option<ValidProposal>,
    who: Who,
}

/// Checks `body` as the entry at `ctx.seq`, against the valid log's
/// membership `before` just before it.
pub(crate) fn validate<'a>(
    before: &'a Membership,
    ctx: &'a Ctx<'a>,
    body: &'a LogBody,
) -> Result<Outcome, Invalid> {
    if before.deleted {
        return Err(Invalid::Deleted);
    }
    let who = match &before.devices.get(&ctx.signer).map(|d| &d.owner) {
        Some(Owner::Author(a)) => Who::Author {
            id: *a,
            role: before.authors.get(a).ok_or(Invalid::NoSuchAuthor)?.role,
        },
        Some(Owner::Recovery) => Who::Recovery,
        _ => return Err(Invalid::NotPermitted),
    };
    let mut v = V {
        before,
        ctx,
        next: before.clone(),
        ops: Vec::new(),
        events: Vec::new(),
        notices: Vec::new(),
        new_epoch: false,
        wraps: Wraps::None,
        key_link: None,
        executed: None,
        who,
    };
    match body.entry_type {
        EntryType::Genesis => return Err(Invalid::NotPermitted),
        EntryType::AddAuthor => v.add_author(body)?,
        EntryType::ChangeRole => {
            fields(body, &[3, 4, 5, 10], &[])?;
            v.require_admin()?;
            v.change_role(body, false)?;
        }
        EntryType::AddDevice => v.add_device(body)?,
        EntryType::AddDeviceOnly => v.add_device_only(body)?,
        EntryType::Remove => {
            fields(body, &[9, 10, 11], &[3, 16])?;
            let inner = v.remove(body, false)?;
            v.ops.extend(inner.iter().filter_map(top_level));
            v.restore(body)?;
            v.key_link = body.key_link.as_ref();
        }
        EntryType::SelfRemoval => v.self_removal(body)?,
        EntryType::Rotate => v.rotate(body)?,
        EntryType::ChangeSettings => v.change_settings(body)?,
        EntryType::AddRecovery => v.add_recovery(body)?,
        EntryType::ReplaceRecovery | EntryType::DeleteSpace => return Err(Invalid::OnlyAsAction),
        EntryType::RecoveryAddDevice => v.recovery_add_device(body)?,
        EntryType::Propose => v.propose(body)?,
        EntryType::Cancel => v.cancel(body)?,
        EntryType::Execute => v.execute(body)?,
    }
    v.finish()
}

/// Checks a genesis entry's body (wire format section 5.8, type 1, and the
/// settings rule 1) and returns the membership it creates. The forgery test
/// has already checked the header's shape and signature.
pub(crate) fn validate_genesis<'a>(
    ctx: &'a Ctx<'a>,
    body: &'a LogBody,
) -> Result<Outcome, Invalid> {
    if body.entry_type != EntryType::Genesis {
        return Err(Invalid::Fields);
    }
    fields(body, &[2, 12], &[])?;
    let author = body.author.as_ref().ok_or(Invalid::Fields)?;
    if author.role != Role::Admin || !author.can_publish {
        return Err(Invalid::Role);
    }
    let settings = body.settings.as_ref().ok_or(Invalid::Fields)?;
    let codes: Vec<u64> = settings.directory.keys().copied().collect();
    let ids: BTreeSet<[u8; 16]> = settings.directory.values().copied().collect();
    if codes != (1..=MAX_DOCUMENT_TYPE).collect::<Vec<_>>()
        || ids.len() != codes.len()
        || settings.publish_rules.calendar_live_add
    {
        return Err(Invalid::Settings);
    }
    let empty = Membership::default();
    let mut v = V {
        before: &empty,
        ctx,
        next: Membership::default(),
        ops: Vec::new(),
        events: Vec::new(),
        notices: Vec::new(),
        new_epoch: true,
        wraps: Wraps::None,
        key_link: None,
        executed: None,
        who: Who::Recovery,
    };
    let (_, record) = v.new_author(author, None)?;
    if ctx
        .header
        .is_some_and(|h| record.log_key_id() != Some(h.signer))
    {
        return Err(Invalid::NotPermitted);
    }
    v.ops.push(AccessOp::Add(add_op(record, Flag::Admin)));
    v.wraps = Wraps::To([record.kem_key_id()].into());
    v.next.settings = Some(settings.clone());
    v.events.push(Event::Settings(settings.clone()));
    v.finish()
}

/// Checks that exactly the fields `required` and any of `optional` are
/// present, besides field 1.
fn fields(body: &LogBody, required: &[u64], optional: &[u64]) -> Result<(), Invalid> {
    let present = body.present_fields();
    let ok = required.iter().all(|f| present.contains(f))
        && present
            .iter()
            .all(|f| *f == 1 || required.contains(f) || optional.contains(f));
    if ok { Ok(()) } else { Err(Invalid::Fields) }
}

fn add_op(record: &DeviceRecord, flag: Flag) -> AddOp {
    AddOp {
        content: record.content,
        log: record.log,
        flag,
    }
}

fn author_flag(role: Role) -> Flag {
    if role == Role::Admin {
        Flag::Admin
    } else {
        Flag::Member
    }
}

/// The top-level form of an inner op that a direct entry carries itself:
/// `remove` and `set-flag` (a `delete-space` is only ever inside a
/// `propose`, and an `add` here is never built from an inner op).
fn top_level(op: &InnerOp) -> Option<AccessOp> {
    match op {
        InnerOp::Remove(d) => Some(AccessOp::Remove(*d)),
        InnerOp::SetFlag(d, f) => Some(AccessOp::SetFlag(*d, *f)),
        InnerOp::Add(_) | InnerOp::DeleteSpace => None,
    }
}

impl<'a> V<'a> {
    fn signer_author(&self) -> Option<AuthorId> {
        match self.who {
            Who::Author { id, .. } => Some(id),
            Who::Recovery => None,
        }
    }

    fn role(&self) -> Option<Role> {
        match self.who {
            Who::Author { role, .. } => Some(role),
            Who::Recovery => None,
        }
    }

    fn require_admin(&self) -> Result<(), Invalid> {
        if self.role() == Some(Role::Admin) {
            Ok(())
        } else {
            Err(Invalid::NotPermitted)
        }
    }

    fn seq(&self) -> u64 {
        self.ctx.seq
    }

    /// Whether `d` is on the server's list just before the entry. Ops that
    /// remove or re-flag a device are emitted only for listed devices: a
    /// member a no-op entry took off the list has no key there to remove,
    /// and the server would refuse the op, so the valid log removes or
    /// re-flags it with no op.
    fn listed(&self, d: &DeviceId) -> bool {
        self.ctx.server_view.device(d).is_some()
    }

    /// `remove(d)` for each device in `devices` that is on the server's
    /// list.
    fn remove_ops(&self, devices: &[DeviceId]) -> Vec<InnerOp> {
        devices
            .iter()
            .filter(|d| self.listed(d))
            .map(|d| InnerOp::Remove(*d))
            .collect()
    }

    /// Registers a new device's key ids, refusing any used before or shared
    /// between its keys (invariant 4).
    fn claim_ids(&mut self, ids: &[[u8; 16]]) -> Result<(), Invalid> {
        let distinct: BTreeSet<_> = ids.iter().collect();
        if distinct.len() != ids.len() || ids.iter().any(|id| self.before.used.contains(id)) {
            return Err(Invalid::KeyReused);
        }
        self.next.used.extend(ids.iter().copied());
        Ok(())
    }

    /// Adds a device from its record.
    fn new_device(
        &mut self,
        record: &DeviceRecord,
        owner: Owner,
        sponsor: Option<DeviceId>,
    ) -> Result<DeviceId, Invalid> {
        let author_device = matches!(owner, Owner::Author(_));
        if record.log.is_some() != author_device {
            return Err(Invalid::DeviceRecord);
        }
        let id = record.device_id();
        let mut ids = vec![id, record.kem_key_id()];
        ids.extend(record.log_key_id());
        self.claim_ids(&ids)?;
        if let Owner::Author(a) = &owner
            && let Some(author) = self.next.authors.get_mut(a)
        {
            author.devices.insert(id);
        }
        self.events.push(Event::DeviceAdded {
            id,
            content_key: record.content,
            owner: owner.clone(),
        });
        self.next.devices.insert(
            id,
            Device {
                content_key: record.content,
                log_key: record.log,
                kem_key_id: record.kem_key_id(),
                kem_key: std::sync::Arc::new(record.kem.clone()),
                owner,
                sponsor,
                added_seq: self.seq(),
            },
        );
        Ok(id)
    }

    /// Adds an author and its one device.
    fn new_author<'r>(
        &mut self,
        record: &'r AuthorRecord,
        sponsor: Option<DeviceId>,
    ) -> Result<(DeviceId, &'r DeviceRecord), Invalid> {
        let [device] = record.devices.as_slice() else {
            return Err(Invalid::DeviceRecord);
        };
        if !record.role.allows_publish_flag(record.can_publish) {
            return Err(Invalid::Role);
        }
        if self.before.used.contains(&record.id) {
            return Err(Invalid::KeyReused);
        }
        self.next.used.insert(record.id);
        self.next.authors.insert(
            record.id,
            Author {
                name: record.name.clone(),
                role: record.role,
                can_publish: record.can_publish,
                end_date: record.end_date,
                devices: BTreeSet::new(),
            },
        );
        self.events.push(Event::Role {
            author: record.id,
            span: RoleSpan {
                seq: self.seq(),
                role: record.role,
                can_publish: record.can_publish,
                cuts: Default::default(),
            },
        });
        let id = self.new_device(device, Owner::Author(record.id), sponsor)?;
        Ok((id, device))
    }

    /// Type 2.
    fn add_author(&mut self, body: &LogBody) -> Result<(), Invalid> {
        fields(body, &[2, 8], &[])?;
        self.require_admin()?;
        let record = body.author.as_ref().ok_or(Invalid::Fields)?;
        if record.role == Role::PendingAdmin {
            return Err(Invalid::Role);
        }
        if body.transcript.map(|t| t.kind) != Some(TranscriptKind::Invitation) {
            return Err(Invalid::Transcript);
        }
        let signer = self.ctx.signer;
        let (_, device) = self.new_author(record, Some(signer))?;
        self.ops
            .push(AccessOp::Add(add_op(device, author_flag(record.role))));
        self.wraps = Wraps::To([device.kem_key_id()].into());
        Ok(())
    }

    /// Type 4.
    fn add_device(&mut self, body: &LogBody) -> Result<(), Invalid> {
        fields(body, &[3, 7, 8], &[])?;
        let target = body.subject.ok_or(Invalid::Fields)?;
        let author = self
            .before
            .authors
            .get(&target)
            .ok_or(Invalid::NoSuchAuthor)?;
        if author.role == Role::PendingAdmin {
            return Err(Invalid::Role);
        }
        let kind = body.transcript.ok_or(Invalid::Fields)?.kind;
        let own = self.signer_author() == Some(target);
        let admin = self.role() == Some(Role::Admin);
        match (self.role(), own, kind) {
            (None | Some(Role::PendingAdmin), _, _) => return Err(Invalid::NotPermitted),
            (_, true, TranscriptKind::Pairing) => {}
            (_, _, TranscriptKind::Invitation) if admin => {}
            (_, false, TranscriptKind::Pairing) if admin => return Err(Invalid::Transcript),
            (_, true, TranscriptKind::Invitation) => return Err(Invalid::Transcript),
            _ => return Err(Invalid::NotPermitted),
        }
        let record = body.device.as_ref().ok_or(Invalid::Fields)?;
        let flag = author_flag(author.role);
        self.new_device(record, Owner::Author(target), Some(self.ctx.signer))?;
        self.ops.push(AccessOp::Add(add_op(record, flag)));
        self.wraps = Wraps::To([record.kem_key_id()].into());
        Ok(())
    }

    /// Type 5.
    fn add_device_only(&mut self, body: &LogBody) -> Result<(), Invalid> {
        fields(body, &[7, 8], &[])?;
        self.require_admin()?;
        if body.transcript.map(|t| t.kind) != Some(TranscriptKind::Pairing) {
            return Err(Invalid::Transcript);
        }
        let record = body.device.as_ref().ok_or(Invalid::Fields)?;
        let label = record.label.clone().ok_or(Invalid::DeviceRecord)?;
        self.new_device(record, Owner::DeviceOnly(label), Some(self.ctx.signer))?;
        self.ops.push(AccessOp::Add(add_op(record, Flag::Device)));
        self.wraps = Wraps::To([record.kem_key_id()].into());
        Ok(())
    }

    /// Checks that `cuts` names exactly `devices`.
    fn check_cuts(cuts: Option<&Vec<Cut>>, devices: &BTreeSet<DeviceId>) -> Result<(), Invalid> {
        let named: BTreeSet<DeviceId> = cuts
            .ok_or(Invalid::Fields)?
            .iter()
            .map(|c| c.device)
            .collect();
        if named == *devices {
            Ok(())
        } else {
            Err(Invalid::Cuts)
        }
    }

    /// Removes member devices with their cuts and records the events.
    fn remove_members(&mut self, devices: &[DeviceId], cuts: Option<&Vec<Cut>>) {
        let mut removed = Vec::new();
        for d in devices {
            if !self.next.devices.contains_key(d) {
                continue;
            }
            let cut = cuts
                .and_then(|c| c.iter().find(|c| c.device == *d))
                .map_or(0, |c| c.seq);
            self.next.remove_device(d);
            self.events.push(Event::DeviceRemoved { id: *d, cut });
            removed.push(*d);
        }
        if !removed.is_empty() {
            self.notices.push(Notice::Removed {
                devices: removed,
                by: self.ctx.signer,
            });
        }
    }

    /// A role change, directly (type 3) or as an action: the change of the
    /// action's subject to its role, with the cuts. Returns the implied
    /// inner ops, and for a direct change pushes them as header ops.
    fn change_role(&mut self, body: &LogBody, as_action: bool) -> Result<Vec<InnerOp>, Invalid> {
        let target = body.subject.ok_or(Invalid::Fields)?;
        let role = body.role.ok_or(Invalid::Fields)?;
        let can_publish = body.can_publish.ok_or(Invalid::Fields)?;
        let author = self
            .before
            .authors
            .get(&target)
            .ok_or(Invalid::NoSuchAuthor)?;
        if !role.allows_publish_flag(can_publish) || role == Role::PendingAdmin {
            return Err(Invalid::Role);
        }
        let activation = author.role == Role::PendingAdmin;
        let demotion = author.role == Role::Admin && role != Role::Admin;
        if activation && !(as_action && role == Role::Admin) {
            return Err(Invalid::Role);
        }
        if demotion && !as_action {
            return Err(Invalid::OnlyAsAction);
        }
        if !activation && self.signer_author() == Some(target) && !as_action {
            return Err(Invalid::NotPermitted);
        }
        Self::check_cuts(body.cuts.as_ref(), &author.devices)?;
        let flag = if author.role != Role::Admin && role == Role::Admin {
            Some(Flag::Admin)
        } else if demotion {
            Some(Flag::Member)
        } else {
            None
        };
        let inner: Vec<InnerOp> = flag
            .map(|f| {
                author
                    .devices
                    .iter()
                    .filter(|d| self.listed(d))
                    .map(|d| InnerOp::SetFlag(*d, f))
                    .collect()
            })
            .unwrap_or_default();
        let cuts = body
            .cuts
            .iter()
            .flatten()
            .map(|c| (c.device, c.seq))
            .collect();
        let next_author = self
            .next
            .authors
            .get_mut(&target)
            .ok_or(Invalid::NoSuchAuthor)?;
        next_author.role = role;
        next_author.can_publish = can_publish;
        self.events.push(Event::Role {
            author: target,
            span: RoleSpan {
                seq: self.seq(),
                role,
                can_publish,
                cuts,
            },
        });
        if !as_action {
            self.ops.extend(inner.iter().filter_map(top_level));
        }
        Ok(inner)
    }

    /// Removal of devices, directly (type 6) or as an action: checks who
    /// may remove each device, the subject author, and the cuts, removes
    /// them, and returns the implied `remove` ops. Starts a new epoch.
    fn remove(&mut self, body: &LogBody, as_action: bool) -> Result<Vec<InnerOp>, Invalid> {
        let removed = body.removed.as_ref().ok_or(Invalid::Fields)?;
        let admin = as_action || self.role() == Some(Role::Admin);
        let signer = self.ctx.signer;
        if self.role().is_none() || self.role() == Some(Role::PendingAdmin) {
            return Err(Invalid::NotPermitted);
        }
        let mut members = BTreeSet::new();
        for d in removed {
            if *d == signer {
                return Err(Invalid::SignerRemoved);
            }
            match self.before.devices.get(d) {
                Some(dev) => {
                    if dev.owner == Owner::Recovery {
                        return Err(Invalid::Removal);
                    }
                    // A non-admin removes only its own author's devices
                    // that it sponsored: device-only members and other
                    // authors' devices are removed by admins, whoever
                    // sponsored them.
                    let own_author = matches!((&dev.owner, self.signer_author()), (Owner::Author(a), Some(me)) if *a == me);
                    if !admin && (dev.sponsor != Some(signer) || !own_author) {
                        return Err(Invalid::NotPermitted);
                    }
                    members.insert(*d);
                }
                // A key on the server's list that no valid entry added (a
                // repair removes it); only an admin removes one.
                None if admin && self.ctx.server_view.device(d).is_some() => {}
                None => return Err(Invalid::NoSuchDevice),
            }
        }
        if let Some(target) = body.subject {
            if !admin {
                return Err(Invalid::NotPermitted);
            }
            let author = self
                .before
                .authors
                .get(&target)
                .ok_or(Invalid::NoSuchAuthor)?;
            if self.signer_author() == Some(target) {
                return Err(Invalid::NotPermitted);
            }
            if author.role == Role::Admin && !as_action {
                return Err(Invalid::OnlyAsAction);
            }
            let all: BTreeSet<DeviceId> = removed.iter().copied().collect();
            if author.devices != all {
                return Err(Invalid::Removal);
            }
        } else if as_action {
            return Err(Invalid::Fields);
        }
        let all: BTreeSet<DeviceId> = removed.iter().copied().collect();
        Self::check_cuts(body.cuts.as_ref(), &all)?;
        self.remove_members(removed, body.cuts.as_ref());
        if let Some(target) = body.subject {
            self.next.authors.remove(&target);
        }
        self.new_epoch = true;
        self.wraps = Wraps::EveryRemaining;
        Ok(self.remove_ops(removed))
    }

    /// Field 16 of a type 6 entry: keys a no-op entry removed from the
    /// server's list are restored with their keys and flag from the valid
    /// log (automatic repair).
    fn restore(&mut self, body: &LogBody) -> Result<(), Invalid> {
        let Some(restored) = &body.restored else {
            return Ok(());
        };
        self.require_admin()?;
        let removed = body.removed.as_deref().unwrap_or_default();
        for d in restored {
            let dev = self.next.devices.get(d).ok_or(Invalid::NoSuchDevice)?;
            if removed.contains(d) || self.ctx.server_view.device(d).is_some() {
                return Err(Invalid::Removal);
            }
            let flag = self.next.flag_of(d).ok_or(Invalid::NoSuchDevice)?;
            let log = match flag {
                Flag::Admin | Flag::Member => dev.log_key,
                Flag::Device | Flag::Recovery => None,
            };
            self.ops.push(AccessOp::Add(AddOp {
                content: dev.content_key,
                log,
                flag,
            }));
        }
        Ok(())
    }

    /// Type 7.
    fn self_removal(&mut self, body: &LogBody) -> Result<(), Invalid> {
        fields(body, &[9, 10], &[3])?;
        let signer = self.ctx.signer;
        let Some(me) = self.signer_author() else {
            return Err(Invalid::NotPermitted);
        };
        let removed = body.removed.as_ref().ok_or(Invalid::Fields)?;
        if !removed.contains(&signer) {
            return Err(Invalid::Removal);
        }
        for d in removed.iter().filter(|d| **d != signer) {
            let dev = self.before.devices.get(d).ok_or(Invalid::NoSuchDevice)?;
            // Besides itself, only its own author's devices that it
            // sponsored (device-only members and other authors' devices
            // are removed by admins).
            let own_author = matches!(&dev.owner, Owner::Author(a) if *a == me);
            if dev.sponsor != Some(signer) || !own_author {
                return Err(Invalid::Removal);
            }
        }
        let all: BTreeSet<DeviceId> = removed.iter().copied().collect();
        if let Some(target) = body.subject {
            let author = self.before.authors.get(&me).ok_or(Invalid::NoSuchAuthor)?;
            if target != me || !author.devices.is_subset(&all) {
                return Err(Invalid::Removal);
            }
        }
        Self::check_cuts(body.cuts.as_ref(), &all)?;
        self.remove_members(removed, body.cuts.as_ref());
        if body.subject.is_some() {
            self.next.authors.remove(&me);
        }
        let ops = self.remove_ops(removed);
        self.ops.extend(ops.iter().filter_map(top_level));
        // No trusted epoch until a remaining device starts one.
        self.next.trusted_epoch = false;
        self.events.push(Event::EpochUntrusted);
        Ok(())
    }

    /// Type 8.
    fn rotate(&mut self, body: &'a LogBody) -> Result<(), Invalid> {
        fields(body, &[11], &[])?;
        match self.role() {
            Some(Role::Admin) => {}
            Some(Role::Editor | Role::Viewer) if !self.before.trusted_epoch => {}
            _ => return Err(Invalid::NotPermitted),
        }
        self.new_epoch = true;
        self.wraps = Wraps::EveryRemaining;
        self.key_link = body.key_link.as_ref();
        Ok(())
    }

    /// Type 9.
    fn change_settings(&mut self, body: &LogBody) -> Result<(), Invalid> {
        fields(body, &[12], &[])?;
        self.require_admin()?;
        let new = body.settings.as_ref().ok_or(Invalid::Fields)?;
        let current = self.before.settings.as_ref().ok_or(Invalid::Settings)?;
        let used: BTreeSet<[u8; 16]> = current.directory.values().copied().collect();
        let kept = current
            .directory
            .iter()
            .all(|(code, id)| new.directory.get(code) == Some(id));
        let added_ok = new
            .directory
            .iter()
            .filter(|(code, _)| !current.directory.contains_key(code))
            .all(|(code, id)| (1..=MAX_DOCUMENT_TYPE).contains(code) && !used.contains(id));
        let distinct: BTreeSet<_> = new.directory.values().collect();
        if new.kind != current.kind || !kept || !added_ok || distinct.len() != new.directory.len() {
            return Err(Invalid::Settings);
        }
        self.next.settings = Some(new.clone());
        self.events.push(Event::Settings(new.clone()));
        Ok(())
    }

    /// Type 10.
    fn add_recovery(&mut self, body: &LogBody) -> Result<(), Invalid> {
        fields(body, &[13], &[])?;
        self.require_admin()?;
        if self.before.recovery.is_some() {
            return Err(Invalid::Recovery);
        }
        let record = body.recovery.as_ref().ok_or(Invalid::Fields)?;
        self.add_recovery_key(record)?;
        self.wraps = Wraps::To([record.kem_key_id()].into());
        self.ops.push(AccessOp::Add(AddOp {
            content: record.sign,
            log: None,
            flag: Flag::Recovery,
        }));
        Ok(())
    }

    fn add_recovery_key(&mut self, record: &crate::body::RecoveryRecord) -> Result<(), Invalid> {
        let id = record.device_id();
        self.claim_ids(&[id, record.kem_key_id()])?;
        self.next.devices.insert(
            id,
            Device {
                content_key: record.sign,
                log_key: None,
                kem_key_id: record.kem_key_id(),
                kem_key: std::sync::Arc::new(record.kem.clone()),
                owner: Owner::Recovery,
                sponsor: Some(self.ctx.signer),
                added_seq: self.seq(),
            },
        );
        self.next.recovery = Some(id);
        self.events.push(Event::DeviceAdded {
            id,
            content_key: record.sign,
            owner: Owner::Recovery,
        });
        Ok(())
    }

    /// The pending kit recovery, if any.
    fn pending_recovery(&self) -> Option<&ValidProposal> {
        self.before
            .proposals
            .values()
            .find(|p| p.recovery_target.is_some())
    }

    /// Type 12.
    fn recovery_add_device(&mut self, body: &LogBody) -> Result<(), Invalid> {
        fields(body, &[2], &[])?;
        if !matches!(self.who, Who::Recovery) {
            return Err(Invalid::NotPermitted);
        }
        if self.pending_recovery().is_some() {
            return Err(Invalid::RecoveryPending);
        }
        let record = body.author.as_ref().ok_or(Invalid::Fields)?;
        if record.role != Role::PendingAdmin {
            return Err(Invalid::Role);
        }
        let signer = self.ctx.signer;
        let (device, device_record) = self.new_author(record, Some(signer))?;
        let inner = vec![InnerOp::SetFlag(device, Flag::Admin)];
        self.ops
            .push(AccessOp::Add(add_op(device_record, Flag::Member)));
        self.ops.push(AccessOp::Propose(inner.clone()));
        self.wraps = Wraps::To([device_record.kem_key_id()].into());
        let reference = ProposalRef {
            seq: self.seq(),
            hash: self.ctx.hash,
        };
        let mut action = LogBody::new(EntryType::ChangeRole);
        action.subject = Some(record.id);
        action.role = Some(Role::Admin);
        action.can_publish = Some(true);
        self.next.proposals.insert(
            reference,
            ValidProposal {
                reference,
                proposer: signer,
                proposer_author: None,
                action,
                ops: inner,
                recovery_target: Some(device),
            },
        );
        self.notices.push(Notice::KitUsed {
            proposal: reference,
            device,
        });
        Ok(())
    }

    /// The inner ops a proposed action implies, checked against the state
    /// at the proposal's position. Executing re-checks everything.
    fn proposed_ops(&self, action: &LogBody) -> Result<Vec<InnerOp>, Invalid> {
        let admin_target = |target: &AuthorId| -> Result<&Author, Invalid> {
            let author = self
                .before
                .authors
                .get(target)
                .ok_or(Invalid::NoSuchAuthor)?;
            if author.role != Role::Admin || self.signer_author() == Some(*target) {
                return Err(Invalid::NotAnAction);
            }
            Ok(author)
        };
        Ok(match action.entry_type {
            EntryType::ChangeRole => {
                fields(action, &[3, 4, 5], &[])?;
                let author = admin_target(&action.subject.ok_or(Invalid::Fields)?)?;
                let role = action.role.ok_or(Invalid::Fields)?;
                let can_publish = action.can_publish.ok_or(Invalid::Fields)?;
                if !matches!(role, Role::Editor | Role::Viewer)
                    || !role.allows_publish_flag(can_publish)
                {
                    return Err(Invalid::Role);
                }
                author
                    .devices
                    .iter()
                    .filter(|d| self.listed(d))
                    .map(|d| InnerOp::SetFlag(*d, Flag::Member))
                    .collect()
            }
            EntryType::Remove => {
                fields(action, &[3, 9], &[])?;
                let author = admin_target(&action.subject.ok_or(Invalid::Fields)?)?;
                let removed = action.removed.as_ref().ok_or(Invalid::Fields)?;
                if author.devices != removed.iter().copied().collect() {
                    return Err(Invalid::Removal);
                }
                self.remove_ops(removed)
            }
            EntryType::ReplaceRecovery => {
                fields(action, &[], &[13])?;
                self.recovery_ops(action)?
            }
            EntryType::DeleteSpace => {
                fields(action, &[], &[])?;
                vec![InnerOp::DeleteSpace]
            }
            _ => return Err(Invalid::NotAnAction),
        })
    }

    /// `remove(old recovery)`, then `add(new)` if the action carries new
    /// keys, checking them.
    fn recovery_ops(&self, action: &LogBody) -> Result<Vec<InnerOp>, Invalid> {
        let old = self.before.recovery.ok_or(Invalid::Recovery)?;
        let mut ops = vec![InnerOp::Remove(old)];
        if let Some(new) = &action.recovery {
            let ids = [new.device_id(), new.kem_key_id()];
            if ids[0] == ids[1] || ids.iter().any(|id| self.before.used.contains(id)) {
                return Err(Invalid::KeyReused);
            }
            ops.push(InnerOp::Add(AddOp {
                content: new.sign,
                log: None,
                flag: Flag::Recovery,
            }));
        }
        Ok(ops)
    }

    /// Type 13.
    fn propose(&mut self, body: &LogBody) -> Result<(), Invalid> {
        fields(body, &[15], &[])?;
        self.require_admin()?;
        let action = body.action.as_deref().ok_or(Invalid::Fields)?;
        let inner = self.proposed_ops(action)?;
        self.ops.push(AccessOp::Propose(inner.clone()));
        let reference = ProposalRef {
            seq: self.seq(),
            hash: self.ctx.hash,
        };
        self.next.proposals.insert(
            reference,
            ValidProposal {
                reference,
                proposer: self.ctx.signer,
                proposer_author: self.signer_author(),
                action: action.clone(),
                ops: inner,
                recovery_target: None,
            },
        );
        self.notices.push(Notice::Proposed {
            proposal: reference,
            action: action.entry_type,
            by: self.ctx.signer,
        });
        Ok(())
    }

    /// Removes the pending author of a kit recovery and its devices, as a
    /// cancel (type 14) or a kit replacement (type 11 executed) requires.
    fn end_recovery(&mut self, body: &LogBody, target: DeviceId) -> Result<Vec<DeviceId>, Invalid> {
        let Some(Owner::Author(pending)) = self.before.devices.get(&target).map(|d| &d.owner)
        else {
            return Err(Invalid::NoSuchDevice);
        };
        let pending = *pending;
        let devices = self
            .before
            .authors
            .get(&pending)
            .ok_or(Invalid::NoSuchAuthor)?
            .devices
            .clone();
        let removed = body.removed.as_ref().ok_or(Invalid::Fields)?;
        if body.subject != Some(pending) || devices != removed.iter().copied().collect() {
            return Err(Invalid::Removal);
        }
        if devices.contains(&self.ctx.signer) {
            return Err(Invalid::SignerRemoved);
        }
        Self::check_cuts(body.cuts.as_ref(), &devices)?;
        self.remove_members(removed, body.cuts.as_ref());
        self.next.authors.remove(&pending);
        Ok(removed.clone())
    }

    /// Type 14.
    fn cancel(&mut self, body: &'a LogBody) -> Result<(), Invalid> {
        self.require_admin()?;
        let reference = body.proposal.ok_or(Invalid::Fields)?;
        let proposal = self
            .before
            .proposals
            .get(&reference)
            .ok_or(Invalid::NoSuchProposal)?
            .clone();
        if proposal.proposer_author.is_some() && proposal.proposer_author == self.signer_author() {
            return Err(Invalid::NotPermitted);
        }
        self.ops.push(AccessOp::Cancel(reference));
        if let Some(target) = proposal.recovery_target {
            fields(body, &[3, 9, 10, 11, 14], &[])?;
            let removed = self.end_recovery(body, target)?;
            let ops = self.remove_ops(&removed);
            self.ops.extend(ops.iter().filter_map(top_level));
            self.new_epoch = true;
            self.wraps = Wraps::EveryRemaining;
            self.key_link = body.key_link.as_ref();
        } else {
            fields(body, &[14], &[])?;
        }
        self.next.proposals.remove(&reference);
        self.notices.push(Notice::Cancelled {
            proposal: reference,
            by: self.ctx.signer,
        });
        Ok(())
    }

    /// Type 15.
    fn execute(&mut self, body: &'a LogBody) -> Result<(), Invalid> {
        fields(body, &[14, 15], &[3, 9, 10])?;
        let reference = body.proposal.ok_or(Invalid::Fields)?;
        let proposal = self
            .before
            .proposals
            .get(&reference)
            .ok_or(Invalid::NoSuchProposal)?
            .clone();
        let own_activation = proposal.recovery_target == Some(self.ctx.signer);
        if self.role() != Some(Role::Admin) && !own_activation {
            return Err(Invalid::NotPermitted);
        }
        let action = body.action.as_deref().ok_or(Invalid::Fields)?;
        let mut stripped = action.clone();
        stripped.cuts = None;
        stripped.key_link = None;
        if stripped != proposal.action {
            return Err(Invalid::ActionMismatch);
        }
        self.ops.push(AccessOp::Execute(reference));
        // The proposal is consumed first, so a kit replacement doesn't see
        // itself as the pending recovery it ends.
        self.next.proposals.remove(&reference);
        let has_top_level = body.subject.is_some() || body.removed.is_some() || body.cuts.is_some();
        let inner = match action.entry_type {
            EntryType::ChangeRole => {
                fields(action, &[3, 4, 5, 10], &[])?;
                self.change_role(action, true)?
            }
            EntryType::Remove => {
                fields(action, &[3, 9, 10, 11], &[])?;
                let inner = self.remove(action, true)?;
                self.key_link = action.key_link.as_ref();
                inner
            }
            EntryType::ReplaceRecovery => {
                fields(action, &[11], &[13])?;
                let inner = self.recovery_ops(action)?;
                // The old key goes; a pending kit recovery ends with it,
                // removing the pending author and device.
                if let Some(old) = self.before.recovery {
                    self.next.remove_device(&old);
                    self.events.push(Event::DeviceRemoved { id: old, cut: 0 });
                }
                if let Some(new) = &action.recovery {
                    self.add_recovery_key(new)?;
                }
                let pending = self
                    .before
                    .proposals
                    .values()
                    .find(|p| p.recovery_target.is_some() && p.reference != reference)
                    .and_then(|p| p.recovery_target);
                match pending {
                    Some(target) => {
                        let removed = self.end_recovery(body, target)?;
                        let ops = self.remove_ops(&removed);
                        self.ops.extend(ops.iter().filter_map(top_level));
                    }
                    None if has_top_level => return Err(Invalid::Fields),
                    None => {}
                }
                self.new_epoch = true;
                self.wraps = Wraps::EveryRemaining;
                self.key_link = action.key_link.as_ref();
                inner
            }
            EntryType::DeleteSpace => {
                fields(action, &[], &[])?;
                self.next.deleted = true;
                vec![InnerOp::DeleteSpace]
            }
            _ => return Err(Invalid::NotAnAction),
        };
        if has_top_level && action.entry_type != EntryType::ReplaceRecovery {
            return Err(Invalid::Fields);
        }
        if inner != proposal.ops {
            return Err(Invalid::ActionMismatch);
        }
        self.notices.push(Notice::Executed {
            proposal: reference,
            by: self.ctx.signer,
        });
        self.executed = Some(proposal);
        Ok(())
    }

    /// The checks every entry type shares, then the outcome.
    fn finish(mut self) -> Result<Outcome, Invalid> {
        let expected: Option<BTreeSet<KeyId>> = match &self.wraps {
            Wraps::None => None,
            Wraps::To(set) => Some(set.clone()),
            Wraps::EveryRemaining => {
                Some(self.next.devices.values().map(|d| d.kem_key_id).collect())
            }
        };
        if let Some(h) = self.ctx.header {
            if h.new_epoch != self.new_epoch {
                return Err(Invalid::EpochFlag);
            }
            if h.ops != self.ops {
                return Err(Invalid::OpsMismatch);
            }
            let actual: Option<BTreeSet<KeyId>> =
                self.ctx.wraps.as_ref().map(|w| w.iter().copied().collect());
            if expected != actual {
                return Err(Invalid::Wraps);
            }
        }
        if self.new_epoch && self.ctx.seq > 0 {
            let link = self.key_link.ok_or(Invalid::Fields)?;
            let last = self.before.last_valid_epoch.ok_or(Invalid::KeyHistory)?;
            let key = EpochKey::from_secret_bytes(&link.key);
            let commitment =
                kdf::epoch_key_id(&key, &bello_crypto::SpaceId(self.ctx.space_id), link.epoch);
            if link.epoch != last.epoch || commitment.0 != last.key_id {
                return Err(Invalid::KeyHistory);
            }
        }
        if self.next.admin_count() == 0 {
            return Err(Invalid::LastAdmin);
        }
        if self.new_epoch
            && let Some(h) = self.ctx.header
        {
            self.next.last_valid_epoch = Some(ValidEpoch {
                epoch: h.body_epoch,
                key_id: h.epoch_key_id,
            });
            self.next.trusted_epoch = true;
            self.events.push(Event::EpochStarted {
                epoch: h.body_epoch,
                key_id: h.epoch_key_id,
            });
        }
        self.next.lapse_proposals();
        let wrap_keys = expected.as_ref().map(|ids| {
            ids.iter()
                .filter_map(|id| {
                    self.next
                        .by_kem_key_id(id)
                        .map(|(_, d)| (*id, d.kem_key.clone()))
                })
                .collect()
        });
        Ok(Outcome {
            next: self.next,
            events: self.events,
            notices: self.notices,
            executed: self.executed,
            ops: self.ops,
            new_epoch: self.new_epoch,
            wraps: expected,
            wrap_keys,
        })
    }
}
