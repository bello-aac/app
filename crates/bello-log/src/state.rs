// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the honest server keeps about each space to check appends: the log
//! head, the current epoch and its commitment, the access list and the
//! proposals. None of it is user content.
//!
//! Clients rebuild the same state from every header in the chain, no-op
//! entries included: that is the **server view** their forgery test judges
//! entries against (encryption.md, forged and invalid entries).

use bello_cbor::{Limits, MAX_DEPTH, Value};

use crate::wire::{
    DeviceId, Flag, Hash32, InnerOp, KeyId, ProposalRef, WireError, decode_signing_key,
    ed25519_key_id, signing_key_value,
};

/// One key on a space's access list (encryption.md, access list).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessEntry {
    /// Key id of the content signing key.
    pub device_id: DeviceId,
    /// Content signing key (Ed25519). For the recovery key it also serves
    /// as the log signing key.
    pub content_key: [u8; 32],
    /// Log signing key, for admin and member keys.
    pub log_key: Option<[u8; 32]>,
    /// Key id of the log signing key.
    pub log_key_id: Option<KeyId>,
    /// The key's flag.
    pub flag: Flag,
    /// The device whose entry added this key; `None` for the genesis
    /// device.
    pub sponsor: Option<DeviceId>,
    /// Seq of the entry that added it.
    pub added_seq: u64,
    /// Server time it was added.
    pub added_at: u64,
}

impl AccessEntry {
    /// The key id this entry signs log headers with: the log signing key
    /// id, or for the recovery key its device id.
    pub fn log_signer_id(&self) -> Option<KeyId> {
        match self.flag {
            Flag::Recovery => Some(self.device_id),
            _ => self.log_key_id,
        }
    }

    /// The Ed25519 key that verifies this entry's log signatures.
    pub fn log_verifying_key(&self) -> Option<[u8; 32]> {
        match self.flag {
            Flag::Recovery => Some(self.content_key),
            _ => self.log_key,
        }
    }
}

/// A proposal's state, as `ProposalState` field 3 reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalStatus {
    /// 1.
    Pending,
    /// 2.
    Cancelled,
    /// 3.
    Executed,
    /// 4: its proposer, or the device a recovery would promote, left the
    /// list or changed flag.
    Lapsed,
}

impl ProposalStatus {
    /// The wire value.
    pub fn code(self) -> u64 {
        match self {
            ProposalStatus::Pending => 1,
            ProposalStatus::Cancelled => 2,
            ProposalStatus::Executed => 3,
            ProposalStatus::Lapsed => 4,
        }
    }

    fn from_code(c: u64) -> Result<Self, WireError> {
        Ok(match c {
            1 => ProposalStatus::Pending,
            2 => ProposalStatus::Cancelled,
            3 => ProposalStatus::Executed,
            4 => ProposalStatus::Lapsed,
            _ => return Err(WireError::Malformed("unknown proposal status")),
        })
    }
}

/// A delayed action (wire format section 5.4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    /// `[seq, entry hash]` of the proposing entry.
    pub reference: ProposalRef,
    /// The signer's device of the proposing entry.
    pub proposer: DeviceId,
    /// The proposer's flag when it proposed.
    pub proposer_flag: Flag,
    /// Server receive time of the proposing entry.
    pub received_at: u64,
    /// Current state.
    pub status: ProposalStatus,
    /// The operations applied on execute.
    pub ops: Vec<InnerOp>,
    /// For a recovery proposal, the device its entry added.
    pub recovery_target: Option<DeviceId>,
}

/// Everything the server tracks about one space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceState {
    /// Seq of the log head.
    pub head_seq: u64,
    /// Entry hash of the log head.
    pub head_hash: Hash32,
    /// Current epoch: the number of entries with header field 8 `true`,
    /// minus one.
    pub epoch: u64,
    /// Header field 7 of the entry that started the current epoch.
    pub epoch_key_id: Hash32,
    /// Seq of the entry that started the current epoch.
    pub epoch_started_seq: u64,
    /// The access list, in the order keys were added.
    pub access: Vec<AccessEntry>,
    /// Every proposal ever made, in log order.
    pub proposals: Vec<Proposal>,
    /// Set when the head entry's ops removed its own signer's device: the
    /// next entry must start a new epoch and be signed by another device.
    pub self_removed: Option<DeviceId>,
    /// Server time `delete-space` was executed.
    pub deleted_at: Option<u64>,
}

impl SpaceState {
    /// The access entry for a device id.
    pub fn device(&self, id: &DeviceId) -> Option<&AccessEntry> {
        self.access.iter().find(|e| e.device_id == *id)
    }

    /// The access entry whose log signing key id (or recovery device id)
    /// is `id`.
    pub fn log_signer(&self, id: &KeyId) -> Option<&AccessEntry> {
        self.access
            .iter()
            .find(|e| e.log_signer_id().as_ref() == Some(id))
    }

    /// Whether `id` equals any device id or log signing key id on the list.
    pub fn key_id_in_use(&self, id: &KeyId) -> bool {
        self.access
            .iter()
            .any(|e| e.device_id == *id || e.log_key_id.as_ref() == Some(id))
    }

    /// Number of keys with flags admin, member or device.
    pub fn device_key_count(&self) -> usize {
        self.access
            .iter()
            .filter(|e| e.flag != Flag::Recovery)
            .count()
    }

    /// The recovery key, if any.
    pub fn recovery(&self) -> Option<&AccessEntry> {
        self.access.iter().find(|e| e.flag == Flag::Recovery)
    }

    /// Whether any admin key is on the list.
    pub fn has_admin(&self) -> bool {
        self.access.iter().any(|e| e.flag == Flag::Admin)
    }

    /// Serialises the state for storage. This is a storage format private
    /// to this implementation (the sync server stores it), not part of the
    /// wire format.
    pub fn encode(&self) -> Vec<u8> {
        let opt_bytes = |b: Option<&[u8]>| b.map_or(Value::Null, |b| Value::Bytes(b.to_vec()));
        let access = self
            .access
            .iter()
            .map(|e| {
                Value::Array(vec![
                    signing_key_value(&e.content_key),
                    e.log_key.as_ref().map_or(Value::Null, signing_key_value),
                    Value::Uint(e.flag.code()),
                    opt_bytes(e.sponsor.as_ref().map(|s| s.as_slice())),
                    Value::Uint(e.added_seq),
                    Value::Uint(e.added_at),
                ])
            })
            .collect();
        let proposals = self
            .proposals
            .iter()
            .map(|p| {
                Value::Array(vec![
                    p.reference.to_value(),
                    Value::Bytes(p.proposer.to_vec()),
                    Value::Uint(p.proposer_flag.code()),
                    Value::Uint(p.received_at),
                    Value::Uint(p.status.code()),
                    Value::Array(p.ops.iter().map(InnerOp::to_value).collect()),
                    opt_bytes(p.recovery_target.as_ref().map(|s| s.as_slice())),
                ])
            })
            .collect();
        bello_cbor::encode(&Value::Array(vec![
            Value::Uint(1),
            Value::Uint(self.head_seq),
            Value::Bytes(self.head_hash.to_vec()),
            Value::Uint(self.epoch),
            Value::Bytes(self.epoch_key_id.to_vec()),
            Value::Uint(self.epoch_started_seq),
            Value::Array(access),
            Value::Array(proposals),
            opt_bytes(self.self_removed.as_ref().map(|s| s.as_slice())),
            self.deleted_at.map_or(Value::Null, Value::Uint),
        ]))
        .expect("no maps, and nesting is shallow")
    }

    /// Reads a state written by [`SpaceState::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        fn opt16(v: Value) -> Result<Option<[u8; 16]>, WireError> {
            match v {
                Value::Null => Ok(None),
                v => Ok(Some(v.into_fixed()?)),
            }
        }
        // Written by this implementation itself; its size is bounded by the
        // key and proposal caps, well inside this limit.
        let limits = Limits {
            max_items: 1 << 20,
            max_depth: MAX_DEPTH,
        };
        let mut it = bello_cbor::decode_with_limits(bytes, limits)?
            .into_array_n(10)?
            .into_iter();
        let mut next = || it.next().ok_or(WireError::Malformed("short state"));
        if next()?.into_uint()? != 1 {
            return Err(WireError::Malformed("unknown state version"));
        }
        let head_seq = next()?.into_uint()?;
        let head_hash = next()?.into_fixed()?;
        let epoch = next()?.into_uint()?;
        let epoch_key_id = next()?.into_fixed()?;
        let epoch_started_seq = next()?.into_uint()?;
        let mut access = Vec::new();
        for e in next()?.into_array()? {
            let mut f = e.into_array_n(6)?.into_iter();
            let mut n = || f.next().ok_or(WireError::Malformed("short entry"));
            let content_key = decode_signing_key(n()?)?;
            let log_key = match n()? {
                Value::Null => None,
                v => Some(decode_signing_key(v)?),
            };
            let flag = Flag::from_code(n()?.into_uint()?)?;
            access.push(AccessEntry {
                device_id: ed25519_key_id(&content_key),
                content_key,
                log_key_id: log_key.as_ref().map(ed25519_key_id),
                log_key,
                flag,
                sponsor: opt16(n()?)?,
                added_seq: n()?.into_uint()?,
                added_at: n()?.into_uint()?,
            });
        }
        let mut proposals = Vec::new();
        for p in next()?.into_array()? {
            let mut f = p.into_array_n(7)?.into_iter();
            let mut n = || f.next().ok_or(WireError::Malformed("short proposal"));
            let mut r = n()?.into_array_n(2)?.into_iter();
            let reference = ProposalRef {
                seq: r
                    .next()
                    .ok_or(WireError::Malformed("short ref"))?
                    .into_uint()?,
                hash: r
                    .next()
                    .ok_or(WireError::Malformed("short ref"))?
                    .into_fixed()?,
            };
            let proposer = n()?.into_fixed()?;
            let proposer_flag = Flag::from_code(n()?.into_uint()?)?;
            let received_at = n()?.into_uint()?;
            let status = ProposalStatus::from_code(n()?.into_uint()?)?;
            let ops = n()?
                .into_array()?
                .into_iter()
                .map(InnerOp::from_value)
                .collect::<Result<_, _>>()?;
            let recovery_target = opt16(n()?)?;
            proposals.push(Proposal {
                reference,
                proposer,
                proposer_flag,
                received_at,
                status,
                ops,
                recovery_target,
            });
        }
        let self_removed = opt16(next()?)?;
        let deleted_at = match next()? {
            Value::Null => None,
            v => Some(v.into_uint()?),
        };
        Ok(Self {
            head_seq,
            head_hash,
            epoch,
            epoch_key_id,
            epoch_started_seq,
            access,
            proposals,
            self_removed,
            deleted_at,
        })
    }
}
