// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Opening, in the check order of encryption.md's content envelopes
//! section.
//!
//! The checks that need the membership log (`bello-log`, chunk 5) or epoch
//! keys (chunk 6) ask for what they need through small traits, [`LogView`],
//! [`EpochKeys`] and [`DeviceSeqs`], so those plug in without changing this
//! code. [`crate::memory`] has in-memory implementations for tests.

use bello_crypto::kdf::{self, EpochKey, EpochKeyId};
use bello_crypto::sign::{SignedPayload, VerifyingKey};
use bello_crypto::{EntryHash, EnvelopeHash, KeyId, SpaceId, Zeroizing};
use bello_crypto::{hash, padding};

use crate::envelope::Envelope;
use crate::error::OpenError;
use crate::header::{EnvelopeHeader, LogPosition};

/// What check 5 decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authorisation {
    /// The sender may send this kind at this position, and its device seq is
    /// not above any cut.
    Allowed,
    /// A cut recorded for the sender (by its removal, or a change of its
    /// author's role) is below this device seq, and the rules above the cut
    /// don't allow the envelope: for a removed device, nothing above its cut
    /// is allowed, whatever position it names.
    AboveCut,
    /// The sender's role, judged at the named position (or with its new role
    /// above a role-change cut), doesn't allow this kind.
    KindNotPermitted,
}

/// The epoch in effect at a log position, with its commitment: header field
/// 7 of the valid log entry that started it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochCommitment {
    /// The epoch number.
    pub epoch: u64,
    /// The commitment of its key.
    pub key_id: EpochKeyId,
}

/// The membership log as this device has verified it, for one space.
/// Provided by the membership log (`bello-log`'s `MembershipLog`).
///
/// A position means the membership state just after the entry at that seq.
/// Every method must be a pure function of the verified log, so every device
/// with the same log and envelopes accepts the same envelopes.
pub trait LogView {
    /// Check 2: the entry hash at `seq`, or `None` if `seq` is beyond the
    /// local verified head.
    ///
    /// Check 2 runs before the signature check, so the position an envelope
    /// names is unauthenticated when it is compared here. A mismatch is not
    /// by itself fork evidence: it is only if, in the receiver's own log,
    /// the sender is a member device at that position, has not been removed
    /// since, and its signature verifies (`bello-log`'s
    /// `MembershipLog::is_fork_evidence`).
    fn entry_hash(&self, seq: u64) -> Option<EntryHash>;

    /// Check 3: the content signing key of `sender` if it is a member device
    /// at `position`, otherwise `None`.
    fn sender_key(&self, position: &LogPosition, sender: &KeyId) -> Option<VerifyingKey>;

    /// Check 5: cuts, then the permission for the kind, for a sender that
    /// [`LogView::sender_key`] found. The whole header is given (position,
    /// sender, device seq, kind and document), so rules that depend on any
    /// of them, such as per-document permissions, can be added without
    /// changing this trait.
    fn authorise(&self, header: &EnvelopeHeader) -> Authorisation;

    /// Check 6: the epoch in effect at `position` and its commitment, or
    /// `None` if no epoch with a trusted key is in effect there. That is the
    /// case:
    ///
    /// - when a no-op entry started the current epoch, until a valid entry
    ///   starts a new one; and
    /// - after a removal whose new epoch hasn't started yet (invariant 5),
    ///   for example just after a self-removal, whose next entry must start
    ///   a new epoch: no content is sealed in between, so envelopes naming
    ///   such a position are refused.
    fn epoch_at(&self, position: &LogPosition) -> Option<EpochCommitment>;
}

/// The epoch keys this device holds for one space, each already checked
/// against its commitment when it was unwrapped. Provided by the key
/// hierarchy (encryption chunk 6).
pub trait EpochKeys {
    /// The key of `epoch`, or `None` if this device doesn't hold it. The key
    /// is returned owned, so an implementation can unwrap it on demand (for
    /// example through the platform `KeyWrapper`) without interior
    /// mutability. It is dropped, and zeroized, when opening returns.
    fn epoch_key(&self, epoch: u64) -> Option<EpochKey>;
}

/// What this device has already accepted from a sender at a device seq.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeqStatus {
    /// Nothing yet at this device seq.
    New,
    /// This exact envelope (same envelope hash). Dropped.
    Duplicate,
    /// A different envelope at the same device seq. Telling an honest
    /// re-seal from equivocation needs both plaintexts, so the caller
    /// compares them after decryption (wire format 6.4, check 7). If they
    /// match (same kind, document id and plaintext), it is a re-seal: the
    /// receiver keeps the envelope with the newer epoch (a re-seal after a
    /// stale-epoch rejection), or with the lower envelope hash when the
    /// epochs are equal (a re-seal after a crash between upload and
    /// recording the sealed bytes), so every device makes the same choice,
    /// and raises no alert. Anything else at the same seq is equivocation:
    /// both envelopes are quarantined and admins are alerted to remove the
    /// device. `bello-log`'s `accept::evaluate` applies this rule.
    Reused {
        /// The hash of the envelope already accepted at this device seq.
        accepted: EnvelopeHash,
    },
}

/// Device sequence numbers already seen in one space. Provided by the
/// membership log layer (`bello-log`'s `accept::AcceptedSeqs`), which
/// records an envelope only once it is accepted.
pub trait DeviceSeqs {
    /// Check 7: the status of `device_seq` from `sender` for an envelope
    /// with hash `envelope_hash`.
    fn status(&self, sender: &KeyId, device_seq: u64, envelope_hash: &EnvelopeHash) -> SeqStatus;
}

/// Everything opening needs besides the envelope, for one space.
#[derive(Clone, Copy)]
pub struct OpenContext<'a> {
    /// The space the envelope was fetched for.
    pub space_id: SpaceId,
    /// The verified membership log.
    pub log: &'a dyn LogView,
    /// The epoch keys held.
    pub keys: &'a dyn EpochKeys,
    /// The device seqs already accepted.
    pub seqs: &'a dyn DeviceSeqs,
}

/// The ordering key of a publish (wire format section 6.3):
/// `(log seq, publish counter, sender device id, envelope hash)`, compared
/// left to right, lower first, bytewise for the last two. Publishes of
/// different documents are never compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishOrder {
    /// Header field 9.
    pub log_seq: u64,
    /// Header field 12.
    pub counter: u64,
    /// Header field 7.
    pub sender: KeyId,
    /// The envelope hash.
    pub envelope_hash: EnvelopeHash,
}

/// An envelope that passed every check, with its plaintext for the CRDT
/// layer (check 10). Its `Debug` output leaves the plaintext out.
///
/// It is not yet accepted when `seq_status` is [`SeqStatus::Reused`]: the
/// caller must first compare its plaintext with the accepted envelope's to
/// tell a re-seal from equivocation.
#[must_use = "an opened envelope is not accepted until the caller records it, and resolves SeqStatus::Reused"]
pub struct Opened {
    /// The envelope as received.
    pub envelope: Envelope,
    /// Its envelope hash.
    pub envelope_hash: EnvelopeHash,
    /// What check 7 found. [`SeqStatus::Reused`] needs the caller's
    /// plaintext comparison before the envelope is accepted.
    pub seq_status: SeqStatus,
    /// Check 8: the publish ordering key, for a publish. Ordering decides
    /// which publish a communicator device shows, not whether a publish is
    /// accepted, so a publish that orders lower than the one shown is still
    /// opened, for version history.
    pub publish_order: Option<PublishOrder>,
    /// The unpadded plaintext.
    pub plaintext: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for Opened {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Opened")
            .field("header", self.envelope.header())
            .field("envelope_hash", &self.envelope_hash)
            .field("seq_status", &self.seq_status)
            .field("publish_order", &self.publish_order)
            .field("plaintext_len", &self.plaintext.len())
            .finish_non_exhaustive()
    }
}

impl Opened {
    /// The decoded header.
    pub fn header(&self) -> &EnvelopeHeader {
        self.envelope.header()
    }
}

/// Decodes and opens an envelope, running encryption.md's checks in order
/// and stopping at the first failure. Signatures are always checked before
/// decryption.
pub fn open(bytes: &[u8], ctx: &OpenContext<'_>) -> Result<Opened, OpenError> {
    // Check 1, decoding: size, the CBOR profile, structure, suite.
    let envelope = Envelope::decode(bytes)?;
    open_envelope(envelope, ctx)
}

/// Opens an envelope that is already decoded, from the space check in check
/// 1 onwards.
pub fn open_envelope(envelope: Envelope, ctx: &OpenContext<'_>) -> Result<Opened, OpenError> {
    let header = *envelope.header();

    // Check 1: the space id.
    if header.space_id != ctx.space_id {
        return Err(OpenError::WrongSpace);
    }

    // Check 2: resolve the log position.
    let position = header.log_position;
    match ctx.log.entry_hash(position.seq) {
        None => {
            return Err(OpenError::HoldForLog {
                log_seq: position.seq,
            });
        }
        Some(local) if local != position.entry_hash => {
            return Err(OpenError::Fork {
                log_seq: position.seq,
            });
        }
        Some(_) => {}
    }

    // Check 3: the sender's key at that position.
    let sender_key = ctx
        .log
        .sender_key(&position, &header.sender)
        .ok_or(OpenError::UnknownSender)?;

    // Check 4: the signature, over the bytes as received.
    let payload = SignedPayload::Envelope {
        header_hash: hash::sha256(envelope.header_bytes()),
        ciphertext_hash: hash::sha256(envelope.ciphertext()),
    };
    sender_key
        .verify(&payload, envelope.signature())
        .map_err(|_| OpenError::BadSignature)?;

    // Check 5: cuts and the permission for the kind.
    let kind = header.kind.envelope_kind();
    match ctx.log.authorise(&header) {
        Authorisation::Allowed => {}
        Authorisation::AboveCut => return Err(OpenError::AboveCut),
        Authorisation::KindNotPermitted => return Err(OpenError::KindNotPermitted),
    }

    // Check 6: the epoch in effect at that position and its commitment.
    let in_effect = ctx
        .log
        .epoch_at(&position)
        .ok_or(OpenError::UntrustedEpoch)?;
    if header.epoch != in_effect.epoch {
        return Err(OpenError::WrongEpoch);
    }
    if header.epoch_key_id != in_effect.key_id {
        return Err(OpenError::EpochKeyIdMismatch);
    }

    // Check 7: device seq.
    let envelope_hash = envelope.hash();
    let seq_status = ctx
        .seqs
        .status(&header.sender, header.device_seq, &envelope_hash);
    if matches!(seq_status, SeqStatus::Duplicate) {
        return Err(OpenError::Duplicate);
    }

    // Check 8: the publish ordering key.
    let publish_order = header.kind.publish_counter().map(|counter| PublishOrder {
        log_seq: position.seq,
        counter,
        sender: header.sender,
        envelope_hash,
    });

    // Check 9: derive the content key, decrypt and unpad.
    let epoch_key = ctx
        .keys
        .epoch_key(header.epoch)
        .ok_or(OpenError::MissingEpochKey)?;
    if kdf::epoch_key_id(&epoch_key, &header.space_id, header.epoch) != header.epoch_key_id {
        return Err(OpenError::EpochKeyMismatch);
    }
    let content_key = kdf::content_key(
        &epoch_key,
        &header.space_id,
        &header.document_id,
        kind,
        header.epoch,
    );
    let mut plaintext = content_key
        .open(
            &header.nonce,
            envelope.header_bytes(),
            envelope.ciphertext(),
        )
        .map_err(|_| OpenError::Decryption)?;
    let len = padding::unpad(&plaintext)
        .map_err(|_| OpenError::BadPadding)?
        .len();
    plaintext.truncate(len);

    Ok(Opened {
        envelope,
        envelope_hash,
        seq_status,
        publish_order,
        plaintext,
    })
}
