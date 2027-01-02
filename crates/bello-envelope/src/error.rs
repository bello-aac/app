// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Errors, each with a stable code for test vectors.
//!
//! Unlike `bello-crypto`, opening reports which check failed: the receiver
//! needs to know whether to hold, drop, quarantine or raise a fork alert, and
//! none of these results is secret from the sender. Cryptographic failures
//! themselves stay coarse ([`OpenError::BadSignature`],
//! [`OpenError::Decryption`]).

use core::fmt;

use bello_cbor::FieldError;

/// Why bytes are not a well-formed envelope (check 1, decoding).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// The encoded envelope is larger than 4 MiB.
    TooLarge,
    /// The envelope or its header breaks the deterministic CBOR profile.
    Cbor(bello_cbor::Error),
    /// The outer structure is not `[bstr, bstr, bstr .size 64]`.
    NotAnEnvelope,
    /// `header_bytes` does not hold a map.
    HeaderNotAMap,
    /// The header's suite is not 1.
    UnsupportedSuite(u64),
    /// The header has a field this suite doesn't define.
    UnknownField(u64),
    /// A required header field is absent.
    MissingField(u64),
    /// A header field has the wrong type, the wrong size or a value outside
    /// its range (kind not 1 to 3, device seq 0, publish counter outside 1 to
    /// 2^53), or is present where the kind says it is absent.
    InvalidField(u64),
}

impl From<FieldError> for DecodeError {
    fn from(e: FieldError) -> Self {
        match e {
            FieldError::Unknown(k) => DecodeError::UnknownField(k),
            FieldError::Missing(k) => DecodeError::MissingField(k),
        }
    }
}

impl DecodeError {
    /// A stable code for test vectors (`docs/design/vectors/envelope.json`).
    pub fn code(&self) -> &'static str {
        match self {
            DecodeError::TooLarge => "too-large",
            DecodeError::Cbor(_) => "bad-cbor",
            DecodeError::UnsupportedSuite(_) => "unsupported-suite",
            DecodeError::NotAnEnvelope
            | DecodeError::HeaderNotAMap
            | DecodeError::UnknownField(_)
            | DecodeError::MissingField(_)
            | DecodeError::InvalidField(_) => "bad-envelope",
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::TooLarge => f.write_str("envelope larger than 4 MiB"),
            DecodeError::Cbor(e) => write!(f, "{e}"),
            DecodeError::NotAnEnvelope => f.write_str("not an envelope"),
            DecodeError::HeaderNotAMap => f.write_str("envelope header is not a map"),
            DecodeError::UnsupportedSuite(s) => write!(f, "unsupported suite {s}"),
            DecodeError::UnknownField(k) => write!(f, "unknown header field {k}"),
            DecodeError::MissingField(k) => write!(f, "missing header field {k}"),
            DecodeError::InvalidField(k) => write!(f, "invalid header field {k}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Why a header can't be encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeaderError {
    /// Device seqs start at 1.
    DeviceSeqZero,
    /// Publish counters are 1 to 2^53.
    PublishCounterOutOfRange,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            HeaderError::DeviceSeqZero => "device seq must be at least 1",
            HeaderError::PublishCounterOutOfRange => "publish counter must be 1 to 2^53",
        })
    }
}

impl std::error::Error for HeaderError {}

/// Why sealing failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealError {
    /// The header would be invalid.
    Header(HeaderError),
    /// The sealed envelope would be larger than 4 MiB.
    TooLarge,
    /// The operating system's random number generator failed, or another
    /// primitive refused its input.
    Crypto(bello_crypto::Error),
}

impl From<HeaderError> for SealError {
    fn from(e: HeaderError) -> Self {
        SealError::Header(e)
    }
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealError::Header(e) => write!(f, "{e}"),
            SealError::TooLarge => f.write_str("sealed envelope would be larger than 4 MiB"),
            SealError::Crypto(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SealError {}

/// Why an envelope was not opened, one variant per failed check, in the
/// order of encryption.md's opening checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenError {
    /// Check 1: the envelope doesn't decode strictly, is too large, or is
    /// from another suite. For [`DecodeError::UnsupportedSuite`] the caller
    /// holds the envelope and shows an update notice (wire format section
    /// 12); everything else is rejected.
    Decode(DecodeError),
    /// Check 1: the header names a different space.
    WrongSpace,
    /// Check 2: the envelope names a log seq beyond the local verified head.
    /// Hold it until the log catches up. The position is unauthenticated at
    /// this point (the signature is check 4), so this result alone doesn't
    /// start the design's 7-day warning: a held envelope counts towards it
    /// only if its sender is a member device at the verified head and its
    /// signature verifies (`bello-log`'s
    /// `MembershipLog::hold_counts_towards_warning`).
    HoldForLog {
        /// The log seq the envelope names.
        log_seq: u64,
    },
    /// Check 2: the local entry at the named seq has a different hash than
    /// the envelope claims. The claim is unauthenticated at this point (the
    /// signature is check 4), so this is not by itself fork evidence and the
    /// caller must not raise a fork alert on it alone. It is fork evidence
    /// only if, in the receiver's own log, the sender is a member device at
    /// that position, has not been removed since, and its signature
    /// verifies (`bello-log`'s `MembershipLog::is_fork_evidence`).
    Fork {
        /// The log seq the envelope names.
        log_seq: u64,
    },
    /// Check 3: the sender is not a member at the named position.
    UnknownSender,
    /// Check 4: the signature does not verify with `verify_strict`.
    BadSignature,
    /// Check 5: the sender's device seq is above a cut recorded for it.
    AboveCut,
    /// Check 5: the sender's role at the named position does not allow this
    /// kind of envelope.
    KindNotPermitted,
    /// Check 6: no epoch with a trusted key is in effect at the named
    /// position: a no-op entry started the current epoch, or a removal's new
    /// epoch hasn't started yet (invariant 5, for example just after a
    /// self-removal).
    UntrustedEpoch,
    /// Check 6: the header's epoch is not the one in effect at the named
    /// position.
    WrongEpoch,
    /// Check 6: the header's `epoch_key_id` is not the commitment of the
    /// epoch in effect at the named position.
    EpochKeyIdMismatch,
    /// Check 7: the same envelope was already received. Drop it.
    Duplicate,
    /// Check 9: this device doesn't hold the key for the header's epoch.
    MissingEpochKey,
    /// Check 9: the epoch key this device holds doesn't match the header's
    /// commitment. The key store is inconsistent with the log.
    EpochKeyMismatch,
    /// Check 9: authenticated decryption failed.
    Decryption,
    /// Check 9: the decrypted plaintext is not canonically padded.
    BadPadding,
}

impl OpenError {
    /// The number of the check that failed, 1 to 9, as listed in
    /// encryption.md's opening checks.
    pub fn check(&self) -> u8 {
        match self {
            OpenError::Decode(_) | OpenError::WrongSpace => 1,
            OpenError::HoldForLog { .. } | OpenError::Fork { .. } => 2,
            OpenError::UnknownSender => 3,
            OpenError::BadSignature => 4,
            OpenError::AboveCut | OpenError::KindNotPermitted => 5,
            OpenError::UntrustedEpoch | OpenError::WrongEpoch | OpenError::EpochKeyIdMismatch => 6,
            OpenError::Duplicate => 7,
            OpenError::MissingEpochKey
            | OpenError::EpochKeyMismatch
            | OpenError::Decryption
            | OpenError::BadPadding => 9,
        }
    }

    /// A stable code for test vectors (`docs/design/vectors/envelope.json`).
    pub fn code(&self) -> &'static str {
        match self {
            OpenError::Decode(e) => e.code(),
            OpenError::WrongSpace => "wrong-space",
            OpenError::HoldForLog { .. } => "hold-for-log",
            OpenError::Fork { .. } => "fork",
            OpenError::UnknownSender => "unknown-sender",
            OpenError::BadSignature => "bad-signature",
            OpenError::AboveCut => "above-cut",
            OpenError::KindNotPermitted => "kind-not-permitted",
            OpenError::UntrustedEpoch => "untrusted-epoch",
            OpenError::WrongEpoch => "wrong-epoch",
            OpenError::EpochKeyIdMismatch => "epoch-key-id-mismatch",
            OpenError::Duplicate => "duplicate",
            OpenError::MissingEpochKey => "missing-epoch-key",
            OpenError::EpochKeyMismatch => "epoch-key-mismatch",
            OpenError::Decryption => "decryption",
            OpenError::BadPadding => "bad-padding",
        }
    }
}

/// What a receiver does with an envelope that failed a check, following
/// encryption.md ("Authorisation by log position", "Device sequence numbers"
/// and wire format section 12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// Keep it and try again later: the log or a key may still arrive.
    Hold,
    /// Discard it. Nothing authenticated it, so no member vouched for it and
    /// keeping it would only let a hostile server fill storage; or it is a
    /// duplicate.
    Drop,
    /// Keep it, don't apply it, quarantine envelopes that depend on it, and
    /// tell admins. It carries a valid signature from a member at its
    /// position, so it is attributable.
    Quarantine,
    /// Possible fork evidence, not yet confirmed: rejected either way, and a
    /// fork alert only if the authenticated fork-evidence rule holds
    /// (`bello-log`'s `MembershipLog::is_fork_evidence`).
    ForkAlertCandidate,
    /// Hold it and tell the user to update: it is from a later suite.
    UpdateNotice,
}

impl OpenError {
    /// What the receiver does next.
    ///
    /// | Disposition | Errors |
    /// | --- | --- |
    /// | `UpdateNotice` | `Decode(UnsupportedSuite)` |
    /// | `Drop` | other decode errors, `WrongSpace`, `UnknownSender`, `BadSignature`, `Duplicate` |
    /// | `Hold` | `HoldForLog`, `MissingEpochKey`, `EpochKeyMismatch` |
    /// | `ForkAlertCandidate` | `Fork` |
    /// | `Quarantine` | `AboveCut`, `KindNotPermitted`, `UntrustedEpoch`, `WrongEpoch`, `EpochKeyIdMismatch`, `Decryption`, `BadPadding` |
    ///
    /// Everything failing before the signature check (apart from a hold or
    /// a possible fork) is unauthenticated, and so is dropped. From check 5
    /// on the envelope is signed by a member at its position, so a failure
    /// is attributable and quarantined. `EpochKeyMismatch` means this
    /// device's key store disagrees with its log, a local fault, so the
    /// envelope is held until the key store is repaired.
    pub fn disposition(&self) -> Disposition {
        match self {
            OpenError::Decode(DecodeError::UnsupportedSuite(_)) => Disposition::UpdateNotice,
            OpenError::Decode(_)
            | OpenError::WrongSpace
            | OpenError::UnknownSender
            | OpenError::BadSignature
            | OpenError::Duplicate => Disposition::Drop,
            OpenError::HoldForLog { .. }
            | OpenError::MissingEpochKey
            | OpenError::EpochKeyMismatch => Disposition::Hold,
            OpenError::Fork { .. } => Disposition::ForkAlertCandidate,
            OpenError::AboveCut
            | OpenError::KindNotPermitted
            | OpenError::UntrustedEpoch
            | OpenError::WrongEpoch
            | OpenError::EpochKeyIdMismatch
            | OpenError::Decryption
            | OpenError::BadPadding => Disposition::Quarantine,
        }
    }
}

impl From<DecodeError> for OpenError {
    fn from(e: DecodeError) -> Self {
        OpenError::Decode(e)
    }
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::Decode(e) => write!(f, "{e}"),
            other => write!(
                f,
                "envelope check {} failed: {}",
                other.check(),
                other.code()
            ),
        }
    }
}

impl std::error::Error for OpenError {}
