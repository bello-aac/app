// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Membership in the valid log: who is in the space and with what role, as
//! valid entries left it ([`Membership`]), and the history that answers
//! questions about any earlier position ([`History`]).
//!
//! No-op entries change neither. The server's picture, which no-ops do
//! change, is the separate server view ([`crate::state::SpaceState`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bello_crypto::hpke::KemPublicKey;
use bello_crypto::kdf::EpochKeyId;

use crate::body::{AuthorId, LogBody, Role, SpaceSettings};
use crate::wire::{DeviceId, Flag, Hash32, InnerOp, KeyId, ProposalRef};

/// Who a device belongs to (invariant 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    /// One of an author's devices.
    Author(AuthorId),
    /// A device-only member, with its label.
    DeviceOnly(String),
    /// The space's recovery key.
    Recovery,
}

/// A current member device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// Content signing key (Ed25519); for the recovery key, its one key.
    pub content_key: [u8; 32],
    /// Log signing key, for author devices.
    pub log_key: Option<[u8; 32]>,
    /// Key id of the KEM key, which wraps are addressed to.
    pub kem_key_id: KeyId,
    /// The KEM key itself, which every holder of an epoch key needs to check
    /// the wraps addressed to this device (wire format section 5.3). Shared,
    /// because membership is copied at every entry.
    pub kem_key: Arc<KemPublicKey>,
    /// Whose device it is.
    pub owner: Owner,
    /// The device whose valid entry added it: for the recovery key, the
    /// admin device that added it (the recovery key is never removed by its
    /// sponsor); `None` for the genesis device.
    pub sponsor: Option<DeviceId>,
    /// Seq of the entry that added it.
    pub added_seq: u64,
}

impl Device {
    /// The key id it signs log headers with: its log signing key id, or for
    /// the recovery key its device id.
    pub fn log_signer_id(&self, id: &DeviceId) -> Option<KeyId> {
        match self.owner {
            Owner::Recovery => Some(*id),
            _ => self.log_key.as_ref().map(crate::wire::ed25519_key_id),
        }
    }
}

/// A current author.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Author {
    /// Display name.
    pub name: String,
    /// Role.
    pub role: Role,
    /// Publish flag.
    pub can_publish: bool,
    /// End date, informational only: access ends only with a removal.
    pub end_date: Option<u64>,
    /// Current devices.
    pub devices: BTreeSet<DeviceId>,
}

/// A delayed action in the valid log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidProposal {
    /// The proposing entry.
    pub reference: ProposalRef,
    /// The signing device of the proposing entry.
    pub proposer: DeviceId,
    /// The proposer's author; `None` for a kit recovery, whose proposer is
    /// the recovery key.
    pub proposer_author: Option<AuthorId>,
    /// The action (field 15 of the proposal; for a kit recovery, the implied
    /// activation `{1: 3, 3: pending author, 4: 1, 5: true}`).
    pub action: LogBody,
    /// The inner ops the server recorded, which it applies on execute.
    pub ops: Vec<InnerOp>,
    /// For a kit recovery, the pending admin's device.
    pub recovery_target: Option<DeviceId>,
}

/// The last epoch started by a valid entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidEpoch {
    /// Its number.
    pub epoch: u64,
    /// Its commitment (header field 7 of the entry that started it).
    pub key_id: Hash32,
}

/// Membership as the valid log stands at the head.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Membership {
    /// Current authors.
    pub authors: BTreeMap<AuthorId, Author>,
    /// Current member devices, the recovery key included.
    pub devices: BTreeMap<DeviceId, Device>,
    /// Every key id any valid entry ever introduced: device ids, log key
    /// ids, KEM key ids, author ids (invariant 4: never added again).
    pub used: BTreeSet<[u8; 16]>,
    /// Current space settings.
    pub settings: Option<SpaceSettings>,
    /// The recovery key's device id.
    pub recovery: Option<DeviceId>,
    /// Pending delayed actions.
    pub proposals: BTreeMap<ProposalRef, ValidProposal>,
    /// The last epoch a valid entry started.
    pub last_valid_epoch: Option<ValidEpoch>,
    /// Whether an epoch with a trusted key is in effect: false after a
    /// no-op entry started the current epoch, and after a self-removal until
    /// the next valid entry starts one (invariant 5).
    pub trusted_epoch: bool,
    /// Whether a `delete-space` was executed.
    pub deleted: bool,
}

impl Membership {
    /// The device whose log signer id is `id`.
    pub fn log_signer(&self, id: &KeyId) -> Option<(DeviceId, &Device)> {
        self.devices
            .iter()
            .find(|(d, dev)| dev.log_signer_id(d).as_ref() == Some(id))
            .map(|(d, dev)| (*d, dev))
    }

    /// The member device (the recovery key included) whose KEM key id is
    /// `id`.
    pub fn by_kem_key_id(&self, id: &KeyId) -> Option<(DeviceId, &Device)> {
        self.devices
            .iter()
            .find(|(_, dev)| dev.kem_key_id == *id)
            .map(|(d, dev)| (*d, dev))
    }

    /// The author of a device, if it is an author device.
    pub fn author_of(&self, device: &DeviceId) -> Option<(AuthorId, &Author)> {
        match &self.devices.get(device)?.owner {
            Owner::Author(a) => self.authors.get(a).map(|author| (*a, author)),
            _ => None,
        }
    }

    /// The flag the server should hold for a member device: admin for an
    /// admin author's device, member for other author devices (pending
    /// admins included), device for device-only members, recovery for the
    /// recovery key.
    pub fn flag_of(&self, device: &DeviceId) -> Option<Flag> {
        let dev = self.devices.get(device)?;
        Some(match &dev.owner {
            Owner::Author(a) => match self.authors.get(a)?.role {
                Role::Admin => Flag::Admin,
                _ => Flag::Member,
            },
            Owner::DeviceOnly(_) => Flag::Device,
            Owner::Recovery => Flag::Recovery,
        })
    }

    /// Number of admin authors with at least one device (invariant 2;
    /// pending admins don't count). Counting authors with devices matches
    /// the server's rule that an admin key remains.
    pub fn admin_count(&self) -> usize {
        self.authors
            .values()
            .filter(|a| a.role == Role::Admin && !a.devices.is_empty())
            .count()
    }

    /// Removes a device from its owner and the device list.
    pub(crate) fn remove_device(&mut self, d: &DeviceId) {
        if let Some(dev) = self.devices.remove(d) {
            match dev.owner {
                Owner::Author(a) => {
                    if let Some(author) = self.authors.get_mut(&a) {
                        author.devices.remove(d);
                    }
                }
                Owner::Recovery => self.recovery = None,
                Owner::DeviceOnly(_) => {}
            }
        }
    }

    /// Marks proposals lapsed, and drops them, when their proposer is
    /// removed or no longer an admin, or for a kit recovery when the
    /// recovery key or the pending device is removed.
    pub(crate) fn lapse_proposals(&mut self) {
        let devices = &self.devices;
        let authors = &self.authors;
        self.proposals.retain(|_, p| {
            let proposer_ok = devices.contains_key(&p.proposer)
                && match p.proposer_author {
                    Some(a) => authors.get(&a).is_some_and(|a| a.role == Role::Admin),
                    None => true,
                };
            let target_ok = p.recovery_target.is_none_or(|t| devices.contains_key(&t));
            proposer_ok && target_ok
        });
    }
}

/// A device as the history records it: when it was a member, its content
/// key and owner, and its removal cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceHistory {
    /// Content signing key.
    pub content_key: [u8; 32],
    /// Owner.
    pub owner: Owner,
    /// Seq of the entry that added it: a member at positions from here.
    pub added_seq: u64,
    /// Seq of the entry that removed it, and the cut that entry recorded.
    pub removed: Option<(u64, u64)>,
}

/// One of an author's roles, from the entry at `seq` on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleSpan {
    /// Seq of the entry that set it.
    pub seq: u64,
    /// The role.
    pub role: Role,
    /// The publish flag.
    pub can_publish: bool,
    /// Cuts recorded by the change, by device: envelopes from that device
    /// above its cut are judged with this role.
    pub cuts: BTreeMap<DeviceId, u64>,
}

/// What the valid log said at every position.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct History {
    /// Every device ever added by a valid entry.
    pub devices: BTreeMap<DeviceId, DeviceHistory>,
    /// Each author's roles in log order.
    pub roles: BTreeMap<AuthorId, Vec<RoleSpan>>,
    /// Epochs by the seq of the entry that changed what is in effect:
    /// `Some` for a valid entry starting an epoch, `None` for a no-op entry
    /// starting one or a self-removal (no trusted key until the next).
    pub epochs: Vec<(u64, Option<(u64, EpochKeyId)>)>,
    /// Space settings by the seq of the entry that set them.
    pub settings: Vec<(u64, SpaceSettings)>,
}

impl History {
    /// The role and publish flag of `author` at position `seq`.
    pub fn role_at(&self, author: &AuthorId, seq: u64) -> Option<&RoleSpan> {
        self.roles
            .get(author)?
            .iter()
            .rev()
            .find(|span| span.seq <= seq)
    }

    /// The space settings in effect at position `seq`.
    pub fn settings_at(&self, seq: u64) -> Option<&SpaceSettings> {
        self.settings
            .iter()
            .rev()
            .find(|(s, _)| *s <= seq)
            .map(|(_, settings)| settings)
    }

    /// The epoch with a trusted key in effect at position `seq`, if any.
    pub fn epoch_at(&self, seq: u64) -> Option<(u64, EpochKeyId)> {
        self.epochs
            .iter()
            .rev()
            .find(|(s, _)| *s <= seq)
            .and_then(|(_, e)| *e)
    }
}
