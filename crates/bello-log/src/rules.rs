// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The honest server's checks on log entries: genesis (wire format section
//! 11.3, apart from the `CreateSpace` connection signature, which is the
//! server's own), append checks 1 to 8 (section 11.5) and the access list
//! rules (section 5.4.1).
//!
//! The sync server runs these to accept entries, and clients run the very
//! same code to classify an entry as a forgery: exactly when these checks
//! would refuse it, leaving out only the 72-hour delay, which clients can't
//! check ([`Delay::Unchecked`]). So every check here must be one the wire
//! format states, and none may be skipped. The functions are pure: they
//! take the current state and return the next one, and the caller stores it
//! atomically with the entry.

use bello_crypto::sign::{Signature, SignedPayload, VerifyingKey};

use crate::state::{AccessEntry, Proposal, ProposalStatus, SpaceState};
use crate::wire::{
    AccessOp, AddOp, DeviceId, Flag, InnerOp, LogEntry, ProposalRef, SpaceId, ed25519_key_id,
    sha256, wraps_hash,
};

/// Protocol cap on keys with flags admin, member or device.
pub const MAX_DEVICE_KEYS: usize = 199;
/// The delay before a proposal may be executed, in seconds.
pub const PROPOSAL_DELAY: u64 = 259_200;
/// Most admin proposals pending at once (wire format section 5.4.1). A
/// recovery proposal doesn't count, so pending admin proposals can never
/// block a kit recovery.
pub const MAX_PENDING_PROPOSALS: usize = 64;
/// Most cancelled, executed or lapsed proposals the server keeps, the
/// latest by proposing seq, besides the latest recovery proposal (kept for
/// the over-quota recovery limit). Older ones are dropped: no rule needs
/// them.
pub const KEPT_RESOLVED_PROPOSALS: usize = 64;

/// Limits an operator may tighten.
#[derive(Clone, Copy, Debug)]
pub struct KeyLimits {
    /// Keys with flags admin, member or device, at most
    /// [`MAX_DEVICE_KEYS`].
    pub max_device_keys: usize,
}

impl Default for KeyLimits {
    fn default() -> Self {
        Self {
            max_device_keys: MAX_DEVICE_KEYS,
        }
    }
}

/// Whether the 72-hour delay of section 5.4.1 (rule 2 of executing a
/// proposal) is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delay {
    /// The honest server: `now` is its own receive time, and an `execute`
    /// sooner than [`PROPOSAL_DELAY`] after the proposal is refused.
    Enforced,
    /// A client's forgery test: receive times are the server's and
    /// untrusted, so the delay is left out (wire format section 5.9).
    /// Clients alert on early executes by their own clock instead.
    Unchecked,
}

/// Why the honest server refuses an entry. Each variant is one check of
/// sections 11.3, 11.5 and 5.4.1; [`RuleError::kind`] groups them the way
/// the server reports them. Deliberately exhaustive: the server maps every
/// variant to its own detail code, so a new rule must be mapped there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleError {
    /// Check 2: `seq` or `prev hash` is not the head's (a lost
    /// compare-and-swap).
    Conflict,
    /// Check 1: the space was deleted.
    Deleted,
    /// Check 1: the header names another space.
    WrongSpace,
    /// Check 3: field 5 names no log signing key on the list.
    UnknownSigner,
    /// Check 3: the signature fails `verify_strict`.
    BadLogSignature,
    /// Check 4: `H(body)` is not field 10.
    BodyHash,
    /// Check 4: field 11 and `wraps_bytes` disagree.
    WrapsHash,
    /// Genesis: the entry carries no wraps.
    WrapsRequired,
    /// Check 5: body epoch is not the current epoch (or the next one, for
    /// an entry starting an epoch).
    EpochNumber,
    /// Check 6: field 7 differs from the current epoch's commitment.
    EpochKeyId,
    /// Check 8: after a self-removal, the entry doesn't start a new epoch
    /// or is signed by the same device.
    SelfRemovalNeedsNewEpoch,
    /// Check 7: the signer's flag doesn't allow an op.
    OpNotAllowed,
    /// Check 7: an `add` key is not a valid Ed25519 key.
    InvalidKey,
    /// Check 7: an `add` key id is already on the list.
    KeyInUse,
    /// Check 7: an `add` has a log key where its flag forbids one, or lacks
    /// one where its flag requires it.
    LogKeyPresence,
    /// Check 7: an `add` uses one key as both content and log key.
    SameContentAndLogKey,
    /// Check 7: the list would exceed its key cap.
    KeyCap,
    /// Check 7: a `remove` or `set-flag` names a device not on the list.
    NoSuchDevice,
    /// Check 7: a `cancel` or `execute` names no known proposal.
    NoSuchProposal,
    /// Check 7: the proposal is cancelled, executed or lapsed.
    ProposalNotPending,
    /// Check 7: an `execute` comes sooner than 72 hours after the proposal
    /// (only with [`Delay::Enforced`]).
    ProposalTooEarly,
    /// Check 7: the proposer is no longer on the list with its flag.
    ProposerChanged,
    /// Check 7: the list would be left with no admin key.
    LastAdmin,
    /// Genesis: not exactly one admin `add`, or the wrong seq, previous
    /// hash or epoch.
    GenesisShape,
    /// Check 7: a recovery key's entry is not exactly the recovery shape.
    RecoveryShape,
    /// Check 7: a recovery proposal is already pending.
    RecoveryPending,
    /// Check 7: too many admin proposals pending.
    TooManyProposals,
}

/// How the server reports a [`RuleError`] (wire format section 11.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleErrorKind {
    /// Status 1: the log head moved.
    Conflict,
    /// Status 4: the signer is unknown, its signature fails, or its flag
    /// doesn't allow what the entry does.
    Unauthorised,
    /// Status 5: any other broken rule.
    Malformed,
}

impl RuleError {
    /// How the server reports it.
    pub fn kind(self) -> RuleErrorKind {
        match self {
            RuleError::Conflict => RuleErrorKind::Conflict,
            RuleError::UnknownSigner
            | RuleError::BadLogSignature
            | RuleError::OpNotAllowed
            | RuleError::RecoveryShape => RuleErrorKind::Unauthorised,
            _ => RuleErrorKind::Malformed,
        }
    }

    /// A stable code, for alerts, logs and test vectors.
    pub fn code(self) -> &'static str {
        match self {
            RuleError::Conflict => "conflict",
            RuleError::Deleted => "deleted",
            RuleError::WrongSpace => "wrong-space",
            RuleError::UnknownSigner => "unknown-signer",
            RuleError::BadLogSignature => "bad-log-signature",
            RuleError::BodyHash => "body-hash",
            RuleError::WrapsHash => "wraps-hash",
            RuleError::WrapsRequired => "wraps-required",
            RuleError::EpochNumber => "epoch-number",
            RuleError::EpochKeyId => "epoch-key-id",
            RuleError::SelfRemovalNeedsNewEpoch => "self-removal-needs-new-epoch",
            RuleError::OpNotAllowed => "op-not-allowed",
            RuleError::InvalidKey => "invalid-key",
            RuleError::KeyInUse => "key-in-use",
            RuleError::LogKeyPresence => "log-key-presence",
            RuleError::SameContentAndLogKey => "same-content-and-log-key",
            RuleError::KeyCap => "key-cap",
            RuleError::NoSuchDevice => "no-such-device",
            RuleError::NoSuchProposal => "no-such-proposal",
            RuleError::ProposalNotPending => "proposal-not-pending",
            RuleError::ProposalTooEarly => "proposal-too-early",
            RuleError::ProposerChanged => "proposer-changed",
            RuleError::LastAdmin => "last-admin",
            RuleError::GenesisShape => "genesis-shape",
            RuleError::RecoveryShape => "recovery-shape",
            RuleError::RecoveryPending => "recovery-pending",
            RuleError::TooManyProposals => "too-many-proposals",
        }
    }
}

impl core::fmt::Display for RuleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "log entry refused: {}", self.code())
    }
}

impl std::error::Error for RuleError {}

/// Verifies an Ed25519 signature with `verify_strict`, the key given as its
/// encoding.
pub fn verify(key: &[u8; 32], payload: &SignedPayload, sig: &[u8; 64]) -> bool {
    VerifyingKey::from_bytes(key)
        .and_then(|k| k.verify(payload, &Signature::from_bytes(sig)))
        .is_ok()
}

/// Whether `entry`'s `bello/log/v1` signature verifies with `key`.
pub fn log_signature_ok(key: &[u8; 32], entry: &LogEntry) -> bool {
    let payload = SignedPayload::Log {
        header_hash: sha256(&entry.header_bytes),
    };
    verify(key, &payload, &entry.signature)
}

/// Step 4: the body and wraps match the header's hashes. The wraps' shape
/// was checked when the entry was decoded.
fn check_hashes(entry: &LogEntry) -> Result<(), RuleError> {
    if sha256(&entry.body) != entry.header.body_hash {
        return Err(RuleError::BodyHash);
    }
    match (&entry.wraps_bytes, &entry.header.wraps_hash) {
        (None, None) => Ok(()),
        (Some(w), Some(h)) if wraps_hash(w) == *h => Ok(()),
        _ => Err(RuleError::WrapsHash),
    }
}

/// Checks the keys of an `add` and builds the new access entry.
fn new_key(
    state: &SpaceState,
    add: &AddOp,
    sponsor: DeviceId,
    seq: u64,
    now: u64,
    limits: KeyLimits,
) -> Result<AccessEntry, RuleError> {
    match (add.flag, add.log.is_some()) {
        (Flag::Admin | Flag::Member, true) | (Flag::Device | Flag::Recovery, false) => {}
        _ => return Err(RuleError::LogKeyPresence),
    }
    if add.log.as_ref() == Some(&add.content) {
        return Err(RuleError::SameContentAndLogKey);
    }
    // Each key must be the canonical encoding of a prime-order point, so a
    // key has exactly one encoding and one key id.
    for key in std::iter::once(&add.content).chain(add.log.iter()) {
        if VerifyingKey::from_bytes(key).is_err() {
            return Err(RuleError::InvalidKey);
        }
    }
    let device_id = add.device_id();
    let log_key_id = add.log.as_ref().map(ed25519_key_id);
    if state.key_id_in_use(&device_id) || log_key_id.is_some_and(|id| state.key_id_in_use(&id)) {
        return Err(RuleError::KeyInUse);
    }
    let full = match add.flag {
        Flag::Recovery => state.recovery().is_some(),
        _ => state.device_key_count() >= limits.max_device_keys.min(MAX_DEVICE_KEYS),
    };
    if full {
        return Err(RuleError::KeyCap);
    }
    Ok(AccessEntry {
        device_id,
        content_key: add.content,
        log_key: add.log,
        log_key_id,
        flag: add.flag,
        sponsor: Some(sponsor),
        added_seq: seq,
        added_at: now,
    })
}

/// The state after a valid genesis entry, or why it was refused: the
/// genesis rules of section 11.3. The sync server also checks the
/// `CreateSpace` connection signature, after these, with the genesis
/// device's content key ([`genesis_content_key`]).
pub fn check_genesis(
    space_id: &SpaceId,
    entry: &LogEntry,
    now: u64,
) -> Result<SpaceState, RuleError> {
    let h = &entry.header;
    if h.space_id != *space_id {
        return Err(RuleError::WrongSpace);
    }
    let add = match h.ops.as_slice() {
        [AccessOp::Add(add)] if add.flag == Flag::Admin => add,
        _ => return Err(RuleError::GenesisShape),
    };
    let Some(log) = add.log else {
        return Err(RuleError::LogKeyPresence);
    };
    if h.seq != 0 || h.prev_hash != [0; 32] || !h.new_epoch || h.body_epoch != 0 {
        return Err(RuleError::GenesisShape);
    }
    if entry.wraps_bytes.is_none() {
        return Err(RuleError::WrapsRequired);
    }
    if h.signer != ed25519_key_id(&log) {
        return Err(RuleError::UnknownSigner);
    }
    let empty = SpaceState {
        head_seq: 0,
        head_hash: [0; 32],
        epoch: 0,
        epoch_key_id: h.epoch_key_id,
        epoch_started_seq: 0,
        access: Vec::new(),
        proposals: Vec::new(),
        self_removed: None,
        deleted_at: None,
    };
    let mut genesis = new_key(&empty, add, [0; 16], 0, now, KeyLimits::default())?;
    genesis.sponsor = None;
    if !log_signature_ok(&log, entry) {
        return Err(RuleError::BadLogSignature);
    }
    check_hashes(entry)?;
    Ok(SpaceState {
        head_hash: entry.hash(),
        access: vec![genesis],
        ..empty
    })
}

/// The content signing key a genesis entry's single `add` registers, if the
/// entry has that shape.
pub fn genesis_content_key(entry: &LogEntry) -> Option<[u8; 32]> {
    match entry.header.ops.as_slice() {
        [AccessOp::Add(add)] => Some(add.content),
        _ => None,
    }
}

/// The state after appending `entry`, or why the honest server refuses it
/// (section 11.5, checks 1 to 8, in that order). `now` is the server
/// receive time; a client passes the receive time the server reported,
/// which it doesn't trust, with [`Delay::Unchecked`]. A client passes
/// [`KeyLimits::default`]: operators may only tighten the caps, and a
/// tighter cap refuses entries the protocol allows, which is not evidence of
/// tampering.
pub fn check_append(
    state: &SpaceState,
    space_id: &SpaceId,
    entry: &LogEntry,
    now: u64,
    limits: KeyLimits,
    delay: Delay,
) -> Result<SpaceState, RuleError> {
    let h = &entry.header;

    // 1. Decoded strictly by the caller; space and deletion here.
    if h.space_id != *space_id {
        return Err(RuleError::WrongSpace);
    }
    if state.deleted_at.is_some() {
        return Err(RuleError::Deleted);
    }

    // 2. Compare-and-swap.
    if state.head_seq.checked_add(1) != Some(h.seq) || h.prev_hash != state.head_hash {
        return Err(RuleError::Conflict);
    }

    // 3. Signer and signature.
    let signer = state
        .log_signer(&h.signer)
        .ok_or(RuleError::UnknownSigner)?
        .clone();
    let key = signer.log_verifying_key().ok_or(RuleError::UnknownSigner)?;
    if !log_signature_ok(&key, entry) {
        return Err(RuleError::BadLogSignature);
    }

    // 4. Body and wraps hashes.
    check_hashes(entry)?;

    // 5. Epoch number.
    let expected_epoch = if h.new_epoch {
        state.epoch.checked_add(1)
    } else {
        Some(state.epoch)
    };
    if Some(h.body_epoch) != expected_epoch {
        return Err(RuleError::EpochNumber);
    }

    // 6. Epoch commitment.
    if !h.new_epoch && h.epoch_key_id != state.epoch_key_id {
        return Err(RuleError::EpochKeyId);
    }

    // 7. Access operations.
    let entry_hash = entry.hash();
    let mut next = state.clone();
    let removed_self = apply_ops(&mut next, &signer, entry, entry_hash, now, limits, delay)?;

    // 8. After a self-removal, a new epoch from a different device.
    if let Some(removed) = state.self_removed
        && (!h.new_epoch || signer.device_id == removed)
    {
        return Err(RuleError::SelfRemovalNeedsNewEpoch);
    }

    next.head_seq = h.seq;
    next.head_hash = entry_hash;
    if h.new_epoch {
        next.epoch = h.body_epoch;
        next.epoch_key_id = h.epoch_key_id;
        next.epoch_started_seq = h.seq;
    }
    next.self_removed = removed_self.then_some(signer.device_id);
    prune_proposals(&mut next);
    Ok(next)
}

/// Applies the entry's ops to `state` in order, judging permission by the
/// signer's flag before the entry. Returns whether the signer's own device
/// was removed.
fn apply_ops(
    state: &mut SpaceState,
    signer: &AccessEntry,
    entry: &LogEntry,
    entry_hash: [u8; 32],
    now: u64,
    limits: KeyLimits,
    delay: Delay,
) -> Result<bool, RuleError> {
    let ops = &entry.header.ops;
    let seq = entry.header.seq;
    let me = signer.device_id;
    let denied = RuleError::OpNotAllowed;
    let mut removed_self = false;

    match signer.flag {
        Flag::Device => {
            if !ops.is_empty() {
                return Err(denied);
            }
        }
        Flag::Recovery => {
            // Exactly [add(content, log, 2), propose([set-flag(that device, 1)])].
            let add = match ops.as_slice() {
                [AccessOp::Add(add), AccessOp::Propose(inner)]
                    if add.flag == Flag::Member
                        && matches!(inner.as_slice(),
                            [InnerOp::SetFlag(d, Flag::Admin)] if *d == add.device_id()) =>
                {
                    add
                }
                _ => return Err(RuleError::RecoveryShape),
            };
            if state
                .proposals
                .iter()
                .any(|p| p.proposer == me && p.status == ProposalStatus::Pending)
            {
                return Err(RuleError::RecoveryPending);
            }
            let added = new_key(state, add, me, seq, now, limits)?;
            let target = added.device_id;
            state.access.push(added);
            state.proposals.push(Proposal {
                reference: ProposalRef {
                    seq,
                    hash: entry_hash,
                },
                proposer: me,
                proposer_flag: Flag::Recovery,
                received_at: now,
                status: ProposalStatus::Pending,
                ops: vec![InnerOp::SetFlag(target, Flag::Admin)],
                recovery_target: Some(target),
            });
        }
        Flag::Admin | Flag::Member => {
            let admin = signer.flag == Flag::Admin;
            for op in ops {
                match op {
                    AccessOp::Add(add) => {
                        let allowed = match add.flag {
                            Flag::Member => true,
                            Flag::Admin | Flag::Device => admin,
                            Flag::Recovery => admin && state.recovery().is_none(),
                        };
                        if !allowed {
                            return Err(denied);
                        }
                        let added = new_key(state, add, me, seq, now, limits)?;
                        state.access.push(added);
                    }
                    AccessOp::Remove(d) => {
                        let target = state.device(d).ok_or(RuleError::NoSuchDevice)?;
                        // Admins remove any key but the recovery key. Members
                        // remove themselves, or a key with flag 1, 2 or 3 that
                        // they sponsored; the recovery key is removed only by
                        // an executed proposal.
                        let allowed = if admin {
                            target.flag != Flag::Recovery
                        } else {
                            *d == me
                                || (target.sponsor == Some(me) && target.flag != Flag::Recovery)
                        };
                        if !allowed {
                            return Err(denied);
                        }
                        state.access.retain(|e| e.device_id != *d);
                        removed_self |= *d == me;
                    }
                    AccessOp::SetFlag(d, flag) => {
                        let target = state.device(d).ok_or(RuleError::NoSuchDevice)?;
                        if !(admin && *flag == Flag::Admin && target.flag == Flag::Member) {
                            return Err(denied);
                        }
                        set_flag(state, d, *flag);
                    }
                    AccessOp::Propose(inner) => {
                        if !admin {
                            return Err(denied);
                        }
                        let pending = state
                            .proposals
                            .iter()
                            .filter(|p| {
                                p.status == ProposalStatus::Pending
                                    && p.proposer_flag != Flag::Recovery
                            })
                            .count();
                        if pending >= MAX_PENDING_PROPOSALS {
                            return Err(RuleError::TooManyProposals);
                        }
                        state.proposals.push(Proposal {
                            reference: ProposalRef {
                                seq,
                                hash: entry_hash,
                            },
                            proposer: me,
                            proposer_flag: Flag::Admin,
                            received_at: now,
                            status: ProposalStatus::Pending,
                            ops: inner.clone(),
                            recovery_target: None,
                        });
                    }
                    AccessOp::Cancel(r) => {
                        if !admin {
                            return Err(denied);
                        }
                        let p = pending_proposal(state, r)?;
                        if state.proposals[p].proposer == me {
                            return Err(denied);
                        }
                        state.proposals[p].status = ProposalStatus::Cancelled;
                    }
                    AccessOp::Execute(r) => {
                        let p = pending_proposal(state, r)?;
                        let proposal = state.proposals[p].clone();
                        let allowed = admin
                            || (proposal.proposer_flag == Flag::Recovery
                                && proposal.recovery_target == Some(me));
                        if !allowed {
                            return Err(denied);
                        }
                        if delay == Delay::Enforced
                            && now < proposal.received_at.saturating_add(PROPOSAL_DELAY)
                        {
                            return Err(RuleError::ProposalTooEarly);
                        }
                        if state.device(&proposal.proposer).map(|e| e.flag)
                            != Some(proposal.proposer_flag)
                        {
                            return Err(RuleError::ProposerChanged);
                        }
                        for inner in &proposal.ops {
                            removed_self |=
                                apply_inner(state, &proposal, inner, me, seq, now, limits)?;
                            lapse_proposals(state, Some(p));
                        }
                        state.proposals[p].status = ProposalStatus::Executed;
                    }
                }
                // Each op is judged against the list as the preceding ops
                // left it, proposals' lapses included.
                lapse_proposals(state, None);
            }
        }
    }

    lapse_proposals(state, None);
    if !state.has_admin() {
        return Err(RuleError::LastAdmin);
    }
    Ok(removed_self)
}

fn set_flag(state: &mut SpaceState, d: &DeviceId, flag: Flag) {
    if let Some(e) = state.access.iter_mut().find(|e| e.device_id == *d) {
        e.flag = flag;
    }
}

fn pending_proposal(state: &SpaceState, r: &ProposalRef) -> Result<usize, RuleError> {
    let i = state
        .proposals
        .iter()
        .position(|p| p.reference == *r)
        .ok_or(RuleError::NoSuchProposal)?;
    if state.proposals[i].status != ProposalStatus::Pending {
        return Err(RuleError::ProposalNotPending);
    }
    Ok(i)
}

/// Applies one inner op of an executed proposal, authorised by the
/// proposer's flag. Returns whether it removed the executing device.
fn apply_inner(
    state: &mut SpaceState,
    proposal: &Proposal,
    op: &InnerOp,
    executor: DeviceId,
    seq: u64,
    now: u64,
    limits: KeyLimits,
) -> Result<bool, RuleError> {
    let denied = RuleError::OpNotAllowed;
    if proposal.proposer_flag == Flag::Recovery {
        // Only the activation of the device its entry added.
        return match op {
            InnerOp::SetFlag(d, Flag::Admin)
                if Some(*d) == proposal.recovery_target
                    && state.device(d).map(|e| e.flag) == Some(Flag::Member) =>
            {
                set_flag(state, d, Flag::Admin);
                Ok(false)
            }
            _ => Err(denied),
        };
    }
    // An admin proposer may use any inner op.
    match op {
        InnerOp::Add(add) => {
            let added = new_key(state, add, proposal.proposer, seq, now, limits)?;
            state.access.push(added);
            Ok(false)
        }
        InnerOp::Remove(d) => {
            if state.device(d).is_none() {
                return Err(RuleError::NoSuchDevice);
            }
            state.access.retain(|e| e.device_id != *d);
            Ok(*d == executor)
        }
        InnerOp::SetFlag(d, flag) => {
            let current = state.device(d).ok_or(RuleError::NoSuchDevice)?.flag;
            let ok = matches!(
                (current, flag),
                (Flag::Member, Flag::Admin) | (Flag::Admin, Flag::Member)
            );
            if !ok {
                return Err(denied);
            }
            set_flag(state, d, *flag);
            Ok(false)
        }
        InnerOp::DeleteSpace => {
            state.deleted_at = Some(now);
            Ok(false)
        }
    }
}

/// Marks pending proposals lapsed when their proposer left the list or
/// changed flag, or when the device a recovery would promote was removed.
/// Runs after every op, so a lapse takes effect for the rest of the entry
/// and can't be undone by re-adding or re-flagging a key. `executing` is
/// the proposal whose inner ops are being applied; it is not lapsed by its
/// own ops.
fn lapse_proposals(state: &mut SpaceState, executing: Option<usize>) {
    let access = state.access.clone();
    let flag_of = |d: &DeviceId| access.iter().find(|e| e.device_id == *d).map(|e| e.flag);
    for (_, p) in state
        .proposals
        .iter_mut()
        .enumerate()
        .filter(|(i, p)| p.status == ProposalStatus::Pending && Some(*i) != executing)
    {
        let proposer_gone = flag_of(&p.proposer) != Some(p.proposer_flag);
        let target_gone = p.recovery_target.is_some_and(|t| flag_of(&t).is_none());
        if proposer_gone || target_gone {
            p.status = ProposalStatus::Lapsed;
        }
    }
}

/// Keeps every pending proposal, the latest recovery proposal whatever its
/// state, and the [`KEPT_RESOLVED_PROPOSALS`] latest other resolved ones, so
/// the state stays bounded. Proposals are held in log order, so the latest
/// are at the end.
fn prune_proposals(state: &mut SpaceState) {
    // The latest recovery proposal is always kept: the server uses its
    // receive time to limit kit recoveries on a space over quota.
    let latest_recovery = state
        .proposals
        .iter()
        .rposition(|p| p.proposer_flag == Flag::Recovery);
    let droppable =
        |i: usize, p: &Proposal| p.status != ProposalStatus::Pending && Some(i) != latest_recovery;
    let resolved = state
        .proposals
        .iter()
        .enumerate()
        .filter(|(i, p)| droppable(*i, p))
        .count();
    let mut drop = resolved.saturating_sub(KEPT_RESOLVED_PROPOSALS);
    let mut i = 0;
    state.proposals.retain(|p| {
        let keep = !(drop > 0 && droppable(i, p));
        if !keep {
            drop -= 1;
        }
        i += 1;
        keep
    });
}
