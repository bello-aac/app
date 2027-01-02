// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The honest server's checks on log entries: genesis (wire format section
//! 11.3), append checks 1 to 8 (section 11.5) and the access list rules
//! (section 5.4.1).
//!
//! Clients classify an entry as a forgery exactly when these checks would
//! refuse it, leaving out only the 72-hour delay. So every check here must
//! be one the wire format states, and none may be skipped. The functions
//! are pure: they take the current state and return the next one, and the
//! caller stores it atomically with the entry.

use bello_crypto::SpaceId as CryptoSpaceId;
use bello_crypto::sign::{Signature, SignedPayload, VerifyingKey};

use crate::state::{AccessEntry, Proposal, ProposalStatus, SpaceState};
use crate::status::{Detail, Refusal, Status};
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

fn verify(key: &[u8; 32], payload: &SignedPayload, sig: &[u8; 64]) -> bool {
    VerifyingKey::from_bytes(key)
        .and_then(|k| k.verify(payload, &Signature::from_bytes(sig)))
        .is_ok()
}

/// Verifies a `bello/conn/v1` signature.
pub fn verify_connection(
    key: &[u8; 32],
    origin: &str,
    space_id: &SpaceId,
    challenge: &[u8; 32],
    exporter: &[u8; 32],
    sig: &[u8; 64],
) -> bool {
    let payload = SignedPayload::Connection {
        origin_hash: sha256(origin.as_bytes()),
        space_id: CryptoSpaceId(*space_id),
        challenge: *challenge,
        tls_exporter: *exporter,
    };
    verify(key, &payload, sig)
}

fn log_signature_ok(key: &[u8; 32], entry: &LogEntry) -> bool {
    let payload = SignedPayload::Log {
        header_hash: sha256(&entry.header_bytes),
    };
    verify(key, &payload, &entry.signature)
}

/// Step 4: the body and wraps match the header's hashes. The wraps' shape
/// was checked when the entry was decoded.
fn check_hashes(entry: &LogEntry) -> Result<(), Refusal> {
    if sha256(&entry.body) != entry.header.body_hash {
        return Err(Refusal::malformed(Detail::BodyHash));
    }
    match (&entry.wraps_bytes, &entry.header.wraps_hash) {
        (None, None) => Ok(()),
        (Some(w), Some(h)) if wraps_hash(w) == *h => Ok(()),
        _ => Err(Refusal::malformed(Detail::WrapsHash)),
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
) -> Result<AccessEntry, Refusal> {
    match (add.flag, add.log.is_some()) {
        (Flag::Admin | Flag::Member, true) | (Flag::Device | Flag::Recovery, false) => {}
        _ => return Err(Refusal::malformed(Detail::LogKeyPresence)),
    }
    if add.log.as_ref() == Some(&add.content) {
        return Err(Refusal::malformed(Detail::SameContentAndLogKey));
    }
    // Each key must be the canonical encoding of a prime-order point, so a
    // key has exactly one encoding and one key id.
    for key in std::iter::once(&add.content).chain(add.log.iter()) {
        if VerifyingKey::from_bytes(key).is_err() {
            return Err(Refusal::malformed(Detail::InvalidKey));
        }
    }
    let device_id = add.device_id();
    let log_key_id = add.log.as_ref().map(ed25519_key_id);
    if state.key_id_in_use(&device_id) || log_key_id.is_some_and(|id| state.key_id_in_use(&id)) {
        return Err(Refusal::malformed(Detail::KeyInUse));
    }
    let full = match add.flag {
        Flag::Recovery => state.recovery().is_some(),
        _ => state.device_key_count() >= limits.max_device_keys.min(MAX_DEVICE_KEYS),
    };
    if full {
        return Err(Refusal::malformed(Detail::KeyCap));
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

/// The state after a valid genesis entry, or why it was refused. Checks the
/// genesis rules of section 11.3 and the `CreateSpace` connection signature.
pub fn check_genesis(
    space_id: &SpaceId,
    entry: &LogEntry,
    conn_sig: &[u8; 64],
    origin: &str,
    challenge: &[u8; 32],
    exporter: &[u8; 32],
    now: u64,
) -> Result<SpaceState, Refusal> {
    let h = &entry.header;
    if h.space_id != *space_id {
        return Err(Refusal::malformed(Detail::WrongSpace));
    }
    let add = match h.ops.as_slice() {
        [AccessOp::Add(add)] if add.flag == Flag::Admin => add,
        _ => return Err(Refusal::malformed(Detail::GenesisShape)),
    };
    let Some(log) = add.log else {
        return Err(Refusal::malformed(Detail::LogKeyPresence));
    };
    if h.seq != 0 || h.prev_hash != [0; 32] || !h.new_epoch || h.body_epoch != 0 {
        return Err(Refusal::malformed(Detail::GenesisShape));
    }
    if entry.wraps_bytes.is_none() {
        return Err(Refusal::malformed(Detail::WrapsRequired));
    }
    if h.signer != ed25519_key_id(&log) {
        return Err(Refusal::unauthorised(Detail::UnknownSigner));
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
        return Err(Refusal::unauthorised(Detail::BadLogSignature));
    }
    check_hashes(entry)?;
    if !verify_connection(
        &add.content,
        origin,
        space_id,
        challenge,
        exporter,
        conn_sig,
    ) {
        return Err(Refusal::unauthorised(Detail::BadConnectionSignature));
    }
    Ok(SpaceState {
        head_hash: entry.hash(),
        access: vec![genesis],
        ..empty
    })
}

/// The state after appending `entry`, or why the honest server refuses it
/// (section 11.5, checks 1 to 8, in that order). `now` is the server
/// receive time.
pub fn check_append(
    state: &SpaceState,
    space_id: &SpaceId,
    entry: &LogEntry,
    now: u64,
    limits: KeyLimits,
) -> Result<SpaceState, Refusal> {
    let h = &entry.header;

    // 1. Decoded strictly by the caller; space and deletion here.
    if h.space_id != *space_id {
        return Err(Refusal::malformed(Detail::WrongSpace));
    }
    if state.deleted_at.is_some() {
        return Err(Refusal::malformed(Detail::Deleted));
    }

    // 2. Compare-and-swap.
    if state.head_seq.checked_add(1) != Some(h.seq) || h.prev_hash != state.head_hash {
        return Err(Refusal::new(Status::Conflict, Detail::Conflict));
    }

    // 3. Signer and signature.
    let signer = state
        .log_signer(&h.signer)
        .ok_or(Refusal::unauthorised(Detail::UnknownSigner))?
        .clone();
    let key = signer
        .log_verifying_key()
        .ok_or(Refusal::unauthorised(Detail::UnknownSigner))?;
    if !log_signature_ok(&key, entry) {
        return Err(Refusal::unauthorised(Detail::BadLogSignature));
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
        return Err(Refusal::malformed(Detail::EpochNumber));
    }

    // 6. Epoch commitment.
    if !h.new_epoch && h.epoch_key_id != state.epoch_key_id {
        return Err(Refusal::malformed(Detail::EpochKeyId));
    }

    // 7. Access operations.
    let entry_hash = entry.hash();
    let mut next = state.clone();
    let removed_self = apply_ops(&mut next, &signer, entry, entry_hash, now, limits)?;

    // 8. After a self-removal, a new epoch from a different device.
    if let Some(removed) = state.self_removed
        && (!h.new_epoch || signer.device_id == removed)
    {
        return Err(Refusal::malformed(Detail::SelfRemovalNeedsNewEpoch));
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
) -> Result<bool, Refusal> {
    let ops = &entry.header.ops;
    let seq = entry.header.seq;
    let me = signer.device_id;
    let denied = Refusal::unauthorised(Detail::OpNotAllowed);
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
                _ => return Err(Refusal::unauthorised(Detail::RecoveryShape)),
            };
            if state
                .proposals
                .iter()
                .any(|p| p.proposer == me && p.status == ProposalStatus::Pending)
            {
                return Err(Refusal::malformed(Detail::RecoveryPending));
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
                        let target = state
                            .device(d)
                            .ok_or(Refusal::malformed(Detail::NoSuchDevice))?;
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
                        let target = state
                            .device(d)
                            .ok_or(Refusal::malformed(Detail::NoSuchDevice))?;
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
                            return Err(Refusal::malformed(Detail::TooManyProposals));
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
                        if now < proposal.received_at.saturating_add(PROPOSAL_DELAY) {
                            return Err(Refusal::malformed(Detail::ProposalTooEarly));
                        }
                        if state.device(&proposal.proposer).map(|e| e.flag)
                            != Some(proposal.proposer_flag)
                        {
                            return Err(Refusal::malformed(Detail::ProposerChanged));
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
        return Err(Refusal::malformed(Detail::LastAdmin));
    }
    Ok(removed_self)
}

fn set_flag(state: &mut SpaceState, d: &DeviceId, flag: Flag) {
    if let Some(e) = state.access.iter_mut().find(|e| e.device_id == *d) {
        e.flag = flag;
    }
}

fn pending_proposal(state: &SpaceState, r: &ProposalRef) -> Result<usize, Refusal> {
    let i = state
        .proposals
        .iter()
        .position(|p| p.reference == *r)
        .ok_or(Refusal::malformed(Detail::NoSuchProposal))?;
    if state.proposals[i].status != ProposalStatus::Pending {
        return Err(Refusal::malformed(Detail::ProposalNotPending));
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
) -> Result<bool, Refusal> {
    let denied = Refusal::unauthorised(Detail::OpNotAllowed);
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
                return Err(Refusal::malformed(Detail::NoSuchDevice));
            }
            state.access.retain(|e| e.device_id != *d);
            Ok(*d == executor)
        }
        InnerOp::SetFlag(d, flag) => {
            let current = state
                .device(d)
                .ok_or(Refusal::malformed(Detail::NoSuchDevice))?
                .flag;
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
