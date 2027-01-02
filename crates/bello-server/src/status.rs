// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Response statuses (wire format section 11.2) and the server's detail
//! codes.
//!
//! Detail codes go in the optional field 1 of a refusal's body. They are
//! this implementation's own, for logs and tests; they are not part of the
//! wire format and clients must not depend on them.

/// A response status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// 0.
    Ok = 0,
    /// 1: log head moved.
    Conflict = 1,
    /// 2: envelope epoch is not the current epoch.
    StaleEpoch = 2,
    /// 3: not found, or an empty slot.
    NotFound = 3,
    /// 4.
    Unauthorised = 4,
    /// 5: malformed, or a rule was broken.
    Malformed = 5,
    /// 6.
    TooLarge = 6,
    /// 7.
    RateLimited = 7,
    /// 8: unsupported version or suite.
    Unsupported = 8,
    /// 9: slot or id already taken.
    Taken = 9,
    /// 10.
    Expired = 10,
    /// 11.
    QuotaExceeded = 11,
    /// 12: the server failed; the request may be retried.
    ServerError = 12,
}

impl Status {
    /// The wire value.
    pub fn code(self) -> u64 {
        self as u64
    }
}

/// Why a request was refused: a status and a detail code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The response status.
    pub status: Status,
    /// The detail code.
    pub detail: Detail,
}

/// Detail codes. Numbers are stable within this implementation only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Detail {
    // Decoding and framing.
    Malformed = 1,
    TooLarge = 2,
    Unsupported = 3,
    UnknownRequest = 4,
    WrongEndpoint = 5,
    // Connection authentication.
    NotAuthenticated = 10,
    /// Every `Auth` failure: unknown space, key not on the list or bad
    /// signature, so `Auth` reveals nothing about which spaces exist.
    AuthFailed = 12,
    BadConnectionSignature = 13,
    AlreadyAuthenticated = 14,
    SpaceExists = 15,
    TokenRequired = 16,
    NoLongerOnList = 17,
    // Log appends.
    Conflict = 20,
    Deleted = 21,
    WrongSpace = 22,
    UnknownSigner = 23,
    BadLogSignature = 24,
    BodyHash = 25,
    WrapsHash = 26,
    WrapsRequired = 27,
    EpochNumber = 28,
    EpochKeyId = 29,
    SelfRemovalNeedsNewEpoch = 30,
    OpNotAllowed = 31,
    InvalidKey = 32,
    KeyInUse = 33,
    LogKeyPresence = 34,
    SameContentAndLogKey = 35,
    KeyCap = 36,
    NoSuchDevice = 37,
    NoSuchProposal = 38,
    ProposalNotPending = 39,
    ProposalTooEarly = 40,
    ProposerChanged = 41,
    LastAdmin = 42,
    GenesisShape = 43,
    RecoveryShape = 44,
    RecoveryPending = 45,
    TooManyProposals = 46,
    // Envelopes.
    SenderMismatch = 50,
    NotAWriter = 51,
    StaleEpoch = 52,
    DeviceSeq = 53,
    LogSeqAhead = 54,
    LogHash = 55,
    BadEnvelopeSignature = 56,
    EpochBeforeLogPosition = 57,
    // Media.
    MediaOffset = 60,
    MediaLength = 61,
    MediaHash = 62,
    // Mailboxes.
    NoSuchMailbox = 70,
    SlotTaken = 71,
    SlotEmpty = 72,
    MailboxExpired = 73,
    BadPurpose = 74,
    BadLifetime = 75,
    BadSlot = 76,
    MailboxExists = 77,
    NoSuchNameplate = 78,
    NameplatesExhausted = 79,
    // Limits.
    RateLimited = 90,
    Quota = 91,
    // Server failure.
    Internal = 99,
}

impl Detail {
    /// The detail code.
    pub fn code(self) -> u64 {
        self as u64
    }
}

impl Refusal {
    /// A refusal with this status and detail.
    pub const fn new(status: Status, detail: Detail) -> Self {
        Self { status, detail }
    }

    /// Status 5 with a detail.
    pub const fn malformed(detail: Detail) -> Self {
        Self::new(Status::Malformed, detail)
    }

    /// Status 4 with a detail.
    pub const fn unauthorised(detail: Detail) -> Self {
        Self::new(Status::Unauthorised, detail)
    }
}

impl From<crate::wire::WireError> for Refusal {
    fn from(e: crate::wire::WireError) -> Self {
        match e {
            crate::wire::WireError::Malformed(_) => Refusal::malformed(Detail::Malformed),
            crate::wire::WireError::Unsupported => {
                Refusal::new(Status::Unsupported, Detail::Unsupported)
            }
            crate::wire::WireError::TooLarge => Refusal::new(Status::TooLarge, Detail::TooLarge),
        }
    }
}

impl From<crate::cbor::DecodeError> for Refusal {
    fn from(_: crate::cbor::DecodeError) -> Self {
        Refusal::malformed(Detail::Malformed)
    }
}
