// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The honest server's checks on log entries: genesis (wire format section
//! 11.3), append checks 1 to 8 (section 11.5) and the access list rules
//! (section 5.4.1).
//!
//! The checks themselves are `bello-log`'s [`bello_log::rules`], the code
//! clients run for their forgery test, so the server refuses exactly the
//! entries clients would call forgeries (apart from the 72-hour delay, which
//! only the server can check). This module adds what is the server's own:
//! the `CreateSpace` connection signature and the mapping of each refusal to
//! a status and detail code.
//!
//! The server must append only through this module's [`check_append`],
//! which enforces the 72-hour delay (`Delay::Enforced`). Calling
//! `bello_log::rules::check_append` directly with `Delay::Unchecked`, the
//! clients' mode, would let a proposal execute early.

use bello_crypto::SpaceId as CryptoSpaceId;
use bello_crypto::sign::SignedPayload;
use bello_log::rules::{self as shared, Delay, RuleError, RuleErrorKind};

pub use bello_log::rules::{
    KEPT_RESOLVED_PROPOSALS, KeyLimits, MAX_DEVICE_KEYS, MAX_PENDING_PROPOSALS, PROPOSAL_DELAY,
};

use crate::state::SpaceState;
use crate::status::{Detail, Refusal, Status};
use crate::wire::{LogEntry, SpaceId, sha256};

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
    shared::verify(key, &payload, sig)
}

/// The status and detail code the server reports for a refused entry.
impl From<RuleError> for Refusal {
    fn from(e: RuleError) -> Self {
        let detail = match e {
            RuleError::Conflict => Detail::Conflict,
            RuleError::Deleted => Detail::Deleted,
            RuleError::WrongSpace => Detail::WrongSpace,
            RuleError::UnknownSigner => Detail::UnknownSigner,
            RuleError::BadLogSignature => Detail::BadLogSignature,
            RuleError::BodyHash => Detail::BodyHash,
            RuleError::WrapsHash => Detail::WrapsHash,
            RuleError::WrapsRequired => Detail::WrapsRequired,
            RuleError::EpochNumber => Detail::EpochNumber,
            RuleError::EpochKeyId => Detail::EpochKeyId,
            RuleError::SelfRemovalNeedsNewEpoch => Detail::SelfRemovalNeedsNewEpoch,
            RuleError::OpNotAllowed => Detail::OpNotAllowed,
            RuleError::InvalidKey => Detail::InvalidKey,
            RuleError::KeyInUse => Detail::KeyInUse,
            RuleError::LogKeyPresence => Detail::LogKeyPresence,
            RuleError::SameContentAndLogKey => Detail::SameContentAndLogKey,
            RuleError::KeyCap => Detail::KeyCap,
            RuleError::NoSuchDevice => Detail::NoSuchDevice,
            RuleError::NoSuchProposal => Detail::NoSuchProposal,
            RuleError::ProposalNotPending => Detail::ProposalNotPending,
            RuleError::ProposalTooEarly => Detail::ProposalTooEarly,
            RuleError::ProposerChanged => Detail::ProposerChanged,
            RuleError::LastAdmin => Detail::LastAdmin,
            RuleError::GenesisShape => Detail::GenesisShape,
            RuleError::RecoveryShape => Detail::RecoveryShape,
            RuleError::RecoveryPending => Detail::RecoveryPending,
            RuleError::TooManyProposals => Detail::TooManyProposals,
        };
        let status = match e.kind() {
            RuleErrorKind::Conflict => Status::Conflict,
            RuleErrorKind::Unauthorised => Status::Unauthorised,
            RuleErrorKind::Malformed => Status::Malformed,
        };
        Refusal::new(status, detail)
    }
}

/// The state after a valid genesis entry, or why it was refused. Checks the
/// genesis rules of section 11.3, then the `CreateSpace` connection
/// signature with the genesis device's content key.
pub fn check_genesis(
    space_id: &SpaceId,
    entry: &LogEntry,
    conn_sig: &[u8; 64],
    origin: &str,
    challenge: &[u8; 32],
    exporter: &[u8; 32],
    now: u64,
) -> Result<SpaceState, Refusal> {
    let state = shared::check_genesis(space_id, entry, now)?;
    let content =
        shared::genesis_content_key(entry).ok_or(Refusal::malformed(Detail::GenesisShape))?;
    if !verify_connection(&content, origin, space_id, challenge, exporter, conn_sig) {
        return Err(Refusal::unauthorised(Detail::BadConnectionSignature));
    }
    Ok(state)
}

/// The state after appending `entry`, or why the honest server refuses it
/// (section 11.5, checks 1 to 8, in that order). `now` is the server
/// receive time, and the 72-hour delay is enforced.
pub fn check_append(
    state: &SpaceState,
    space_id: &SpaceId,
    entry: &LogEntry,
    now: u64,
    limits: KeyLimits,
) -> Result<SpaceState, Refusal> {
    Ok(shared::check_append(
        state,
        space_id,
        entry,
        now,
        limits,
        Delay::Enforced,
    )?)
}
