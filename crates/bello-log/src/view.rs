// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Authorisation by log position (encryption.md, "Authorisation by log
//! position"): the verified log as `bello-envelope`'s [`LogView`], and the
//! rules that decide whether an unauthenticated log position an envelope
//! names is fork evidence or counts towards the hold warning.

use bello_crypto::kdf::EpochKeyId;
use bello_crypto::sign::{SignedPayload, VerifyingKey};
use bello_crypto::{EntryHash, EnvelopeKind, KeyId, hash};
use bello_envelope::{Authorisation, EnvelopeHeader, EpochCommitment, LogPosition, LogView};

use crate::body::{AuthorId, Role};
use crate::log::MembershipLog;
use crate::membership::{DeviceHistory, Owner};

impl MembershipLog {
    /// The device's history, if `sender` was ever a member.
    fn device_history(&self, sender: &KeyId) -> Option<&DeviceHistory> {
        self.history().devices.get(&sender.0)
    }

    /// Whether `sender` is a member device in the membership just after the
    /// entry at `seq`.
    pub fn member_at(&self, sender: &KeyId, seq: u64) -> bool {
        self.device_history(sender).is_some_and(|d| {
            d.added_seq <= seq && d.removed.is_none_or(|(removed, _)| seq < removed)
        })
    }

    /// Whether `sender` is a member device at the verified head: no removal
    /// of it is recorded in this device's log.
    pub fn member_at_head(&self, sender: &KeyId) -> bool {
        self.device_history(sender)
            .is_some_and(|d| d.removed.is_none())
    }

    /// Whether `envelope`'s signature verifies with the content key of
    /// `sender` (`verify_strict`, over the opening check 4 payload).
    fn signature_verifies(&self, envelope: &bello_envelope::Envelope) -> bool {
        let Some(d) = self.device_history(&envelope.header().sender) else {
            return false;
        };
        let Ok(key) = VerifyingKey::from_bytes(&d.content_key) else {
            return false;
        };
        let payload = SignedPayload::Envelope {
            header_hash: hash::sha256(envelope.header_bytes()),
            ciphertext_hash: hash::sha256(envelope.ciphertext()),
        };
        key.verify(&payload, envelope.signature()).is_ok()
    }

    /// Whether an envelope whose named log position doesn't match this
    /// device's log (opening check 2) is fork evidence (encryption.md,
    /// forks and stale devices; wire format 6.4): in this device's own log,
    /// the sender names a member device just after the entry at the named
    /// seq, that device has not been removed since, and the signature
    /// verifies. Otherwise neither a server nor a removed device can cause
    /// an alert, and the envelope is rejected silently.
    pub fn is_fork_evidence(&self, envelope: &bello_envelope::Envelope) -> bool {
        let h = envelope.header();
        self.entry_hash(h.log_position.seq)
            .is_some_and(|local| local != h.log_position.entry_hash.0)
            && self.member_at(&h.sender, h.log_position.seq)
            && self.member_at_head(&h.sender)
            && self.signature_verifies(envelope)
    }

    /// Whether an envelope held for a log position beyond the verified
    /// head counts towards the 7-day warning (encryption.md, hold): its
    /// sender names a member device at the verified head and its signature
    /// verifies with that device's content key.
    pub fn hold_counts_towards_warning(&self, envelope: &bello_envelope::Envelope) -> bool {
        let h = envelope.header();
        self.entry_hash(h.log_position.seq).is_none()
            && self.member_at_head(&h.sender)
            && self.signature_verifies(envelope)
    }

    /// The role an author device's envelope is judged with: the author's
    /// role at the named position, then, for each later change that lowers
    /// what the role may send and whose cut for this device is below the
    /// envelope's device seq, the lower role (encryption.md, cuts). A
    /// change that raises the role never applies to an envelope naming an
    /// earlier position: a promotion takes effect only from positions at or
    /// after it, so a pending admin's waiting period gates its writes.
    fn effective_role(
        &self,
        author: &AuthorId,
        device: &[u8; 16],
        header: &EnvelopeHeader,
    ) -> Option<(Role, bool)> {
        let spans = self.history().roles.get(author)?;
        let position = header.log_position.seq;
        let at = self.history().role_at(author, position)?;
        let mut role = (at.role, at.can_publish);
        for span in spans.iter().filter(|s| s.seq > position) {
            if rank(span.role, span.can_publish) < rank(role.0, role.1)
                && span
                    .cuts
                    .get(device)
                    .is_some_and(|cut| header.device_seq > *cut)
            {
                role = (span.role, span.can_publish);
            }
        }
        Some(role)
    }
}

/// What a role may send: 2 publishes, 1 draft writes only, 0 nothing.
fn rank(role: Role, can_publish: bool) -> u8 {
    match role {
        Role::Admin => 2,
        Role::Editor if can_publish => 2,
        Role::Editor => 1,
        Role::Viewer | Role::PendingAdmin => 0,
    }
}

fn allows(role: Role, can_publish: bool, kind: EnvelopeKind) -> bool {
    match kind {
        EnvelopeKind::Change | EnvelopeKind::Snapshot => matches!(role, Role::Admin | Role::Editor),
        EnvelopeKind::Publish => role == Role::Admin || (role == Role::Editor && can_publish),
    }
}

impl LogView for MembershipLog {
    fn entry_hash(&self, seq: u64) -> Option<EntryHash> {
        MembershipLog::entry_hash(self, seq).map(EntryHash)
    }

    fn sender_key(&self, position: &LogPosition, sender: &KeyId) -> Option<VerifyingKey> {
        if !self.member_at(sender, position.seq) {
            return None;
        }
        VerifyingKey::from_bytes(&self.device_history(sender)?.content_key).ok()
    }

    fn authorise(&self, header: &EnvelopeHeader) -> Authorisation {
        let Some(d) = self.device_history(&header.sender) else {
            return Authorisation::KindNotPermitted;
        };
        // A removed device's envelopes above its cut are refused, whatever
        // position they name.
        if d.removed.is_some_and(|(_, cut)| header.device_seq > cut) {
            return Authorisation::AboveCut;
        }
        let Owner::Author(author) = &d.owner else {
            // Device-only members and the recovery key never write.
            return Authorisation::KindNotPermitted;
        };
        match self.effective_role(author, &header.sender.0, header) {
            Some((role, can_publish)) if allows(role, can_publish, header.kind.envelope_kind()) => {
                Authorisation::Allowed
            }
            _ => Authorisation::KindNotPermitted,
        }
    }

    fn epoch_at(&self, position: &LogPosition) -> Option<EpochCommitment> {
        self.history()
            .epoch_at(position.seq)
            .map(|(epoch, key_id): (u64, EpochKeyId)| EpochCommitment { epoch, key_id })
    }
}
