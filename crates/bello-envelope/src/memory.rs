// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! In-memory implementations of the opening traits, for tests.
//!
//! They stand in for the membership log (`bello-log` implements the real
//! `LogView` and `DeviceSeqs`) and the key hierarchy (chunk 6), so tests
//! here and in the data model (chunk D4) can run real envelopes without a
//! log. They hold whatever the test tells them; none of the log's rules are
//! applied here.

use std::collections::BTreeMap;

use bello_crypto::kdf::{EpochKey, EpochKeyId};
use bello_crypto::sign::VerifyingKey;
use bello_crypto::{EntryHash, EnvelopeHash, EnvelopeKind, KeyId};

use crate::header::{EnvelopeHeader, LogPosition};
use crate::open::{Authorisation, DeviceSeqs, EpochCommitment, EpochKeys, LogView, SeqStatus};

/// One member device, as the log would describe it.
#[derive(Clone, Debug)]
pub struct MemoryMember {
    /// Its content signing key.
    pub key: VerifyingKey,
    /// The seq of the entry that added it: it is a member at positions from
    /// this seq on.
    pub added_at: u64,
    /// The seq of the entry that removed it, if any: it is not a member at
    /// positions from this seq on.
    pub removed_at: Option<u64>,
    /// The cut recorded for it, if any: device seqs above this are refused
    /// as above the cut.
    pub cut: Option<u64>,
    /// The kinds its role allows.
    pub kinds: Vec<EnvelopeKind>,
}

/// A membership log: entry hashes by seq, members and epochs.
#[derive(Clone, Debug, Default)]
pub struct MemoryLog {
    entries: Vec<EntryHash>,
    members: BTreeMap<KeyId, MemoryMember>,
    /// Epochs by the seq of the entry that started them; `None` for an epoch
    /// with no trusted key.
    epochs: BTreeMap<u64, Option<EpochCommitment>>,
}

impl MemoryLog {
    /// An empty log.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends an entry with hash `hash` and returns its seq.
    pub fn push_entry(&mut self, hash: EntryHash) -> u64 {
        self.entries.push(hash);
        self.entries.len() as u64 - 1
    }

    /// Adds or replaces a member.
    pub fn set_member(&mut self, id: KeyId, member: MemoryMember) {
        self.members.insert(id, member);
    }

    /// The member with device id `id`, to change it in place.
    pub fn member_mut(&mut self, id: &KeyId) -> Option<&mut MemoryMember> {
        self.members.get_mut(id)
    }

    /// Records that the entry at `seq` started `epoch` with commitment
    /// `key_id`, or an epoch with no trusted key if `key_id` is `None` (a
    /// no-op entry started it).
    pub fn start_epoch(&mut self, seq: u64, epoch: u64, key_id: Option<EpochKeyId>) {
        self.epochs
            .insert(seq, key_id.map(|key_id| EpochCommitment { epoch, key_id }));
    }

    /// Records that the entry at `seq` removed a device without starting a
    /// new epoch (a self-removal): from that position until the next
    /// [`MemoryLog::start_epoch`], no epoch with a trusted key is in effect
    /// (invariant 5).
    pub fn removal_pending_new_epoch(&mut self, seq: u64) {
        self.epochs.insert(seq, None);
    }
}

impl LogView for MemoryLog {
    fn entry_hash(&self, seq: u64) -> Option<EntryHash> {
        usize::try_from(seq)
            .ok()
            .and_then(|i| self.entries.get(i))
            .copied()
    }

    fn sender_key(&self, position: &LogPosition, sender: &KeyId) -> Option<VerifyingKey> {
        let m = self.members.get(sender)?;
        let member = m.added_at <= position.seq && m.removed_at.is_none_or(|r| position.seq < r);
        member.then_some(m.key)
    }

    fn authorise(&self, header: &EnvelopeHeader) -> Authorisation {
        let Some(m) = self.members.get(&header.sender) else {
            return Authorisation::KindNotPermitted;
        };
        if m.cut.is_some_and(|cut| header.device_seq > cut) {
            return Authorisation::AboveCut;
        }
        if !m.kinds.contains(&header.kind.envelope_kind()) {
            return Authorisation::KindNotPermitted;
        }
        Authorisation::Allowed
    }

    fn epoch_at(&self, position: &LogPosition) -> Option<EpochCommitment> {
        self.epochs
            .range(..=position.seq)
            .next_back()
            .and_then(|(_, e)| *e)
    }
}

/// Epoch keys by epoch number.
#[derive(Debug, Default)]
pub struct MemoryEpochKeys {
    keys: BTreeMap<u64, EpochKey>,
}

impl MemoryEpochKeys {
    /// No keys.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the key of `epoch`.
    pub fn insert(&mut self, epoch: u64, key: EpochKey) {
        self.keys.insert(epoch, key);
    }
}

impl EpochKeys for MemoryEpochKeys {
    fn epoch_key(&self, epoch: u64) -> Option<EpochKey> {
        self.keys
            .get(&epoch)
            .map(|k| EpochKey::from_secret_bytes(k.expose_secret()))
    }
}

/// Accepted envelopes by sender and device seq.
#[derive(Clone, Debug, Default)]
pub struct MemoryDeviceSeqs {
    seen: BTreeMap<(KeyId, u64), EnvelopeHash>,
}

impl MemoryDeviceSeqs {
    /// Nothing seen.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an accepted envelope.
    pub fn record(&mut self, sender: KeyId, device_seq: u64, envelope_hash: EnvelopeHash) {
        self.seen.insert((sender, device_seq), envelope_hash);
    }
}

impl DeviceSeqs for MemoryDeviceSeqs {
    fn status(&self, sender: &KeyId, device_seq: u64, envelope_hash: &EnvelopeHash) -> SeqStatus {
        match self.seen.get(&(*sender, device_seq)) {
            None => SeqStatus::New,
            Some(h) if h == envelope_hash => SeqStatus::Duplicate,
            Some(h) => SeqStatus::Reused { accepted: *h },
        }
    }
}
