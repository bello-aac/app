// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A client's verified membership log (encryption.md, "Verifying the log
//! and joining" and "Forged and invalid entries").
//!
//! Each served entry goes through, in order:
//!
//! 1. **The forgery test**: the honest server's own checks
//!    ([`crate::rules`], without the 72-hour delay) against the **server
//!    view**, the access list rebuilt from every header in the chain. An
//!    entry that fails is a forgery: the served log is rejected at that
//!    point with an alert, and the log never chains past it.
//! 2. **Membership in the valid log**: a signer that is in the server view
//!    but not a member of the valid log makes the entry a no-op with an
//!    alert.
//! 3. **The body**, decrypted only now, after the signature: an entry whose
//!    body doesn't decrypt or decode, or which breaks the permission matrix
//!    or an invariant ([`crate::validate`]), is invalid by a member, a no-op
//!    that triggers automatic repair.
//!
//! No-op entries stay in the chain with no effect on membership, so no
//! member can freeze the log. Acceptance depends only on the entries, so
//! every device that verifies the same log reaches the same membership.

use std::sync::Arc;

use bello_crypto::SpaceId as CryptoSpaceId;
use bello_crypto::hpke::KemPublicKey;
use bello_crypto::kdf::{self, EpochKeyId};

use crate::body::LogBody;
use crate::entry::{open_body, wrap_recipients, wraps_match};
use crate::epochs::LogKeys;
use crate::membership::{DeviceHistory, History, Membership};
use crate::rules::{self, Delay, KeyLimits, PROPOSAL_DELAY, RuleError};
use crate::state::SpaceState;
use crate::validate::{self, Ctx, Event, Invalid, Notice, Outcome};
use crate::wire::{AccessOp, DeviceId, Flag, Hash32, InnerOp, KeyId, LogEntry, SpaceId, WireError};

/// What a device knows about a space from a channel the server doesn't
/// control: the pairing message, the invitation transcript or the recovery
/// kit (encryption.md, verifying the log and joining).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    /// The space.
    pub space_id: SpaceId,
    /// The genesis entry hash.
    pub genesis_hash: Hash32,
    /// A recent head `(seq, entry hash)`; a kit has none.
    pub head: Option<(u64, Hash32)>,
}

/// When an entry arrived.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Arrival {
    /// The server's receive time, as it reported it. Untrusted; kept only
    /// in the server view.
    pub received_at: u64,
    /// This device's clock, used for the early execute alert. `None` when
    /// replaying a log this device didn't watch grow.
    pub local_time: Option<u64>,
}

/// How an entry in the chain counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryStatus {
    /// Valid: it changed membership as its body says.
    Valid,
    /// A no-op: its signer is in the server view but not a member of the
    /// valid log.
    NonMemberSigner,
    /// A no-op: signed by a member, but invalid. Admin devices repair it.
    InvalidByMember(Invalid),
}

/// Why an entry the server served is a forgery: an honest server would
/// have refused it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forgery {
    /// The entry doesn't decode.
    Decode(WireError),
    /// One of the server's checks refuses it.
    Rule(RuleError),
    /// Its seq or previous hash breaks the chain.
    Chain,
}

impl Forgery {
    /// A stable code.
    pub fn code(&self) -> &'static str {
        match self {
            Forgery::Decode(WireError::Malformed(_)) => "malformed",
            Forgery::Decode(WireError::Unsupported) => "unsupported-suite",
            Forgery::Decode(WireError::TooLarge) => "too-large",
            Forgery::Rule(e) => e.code(),
            Forgery::Chain => "chain",
        }
    }
}

/// An alert for the user or the space's admins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alert {
    /// The server served an entry it would have refused if honest. It
    /// proves server tampering; nobody is removed.
    Forgery {
        /// The entry's seq.
        seq: u64,
        /// Why.
        reason: Forgery,
    },
    /// The server served a log shorter than the head this device verified.
    Rollback {
        /// This device's verified head.
        verified_head: u64,
        /// The head the server claimed.
        served_head: u64,
    },
    /// The server served an entry that diverges from this device's log at
    /// a seq it already verified, validly signed by a key in the server
    /// view there: two branches of the log exist.
    Fork {
        /// The seq.
        seq: u64,
        /// Header field 5 of the diverging entry.
        signer: KeyId,
    },
    /// A device signed two different envelopes with the same device seq;
    /// both are quarantined. Admins should remove the device.
    Equivocation {
        /// The device.
        device: DeviceId,
        /// The device seq.
        device_seq: u64,
    },
    /// An envelope showed, with a valid signature from a current member
    /// device, that its sender is on another branch of the log.
    EnvelopeFork {
        /// The log seq the envelope named.
        seq: u64,
        /// The signing device, which may itself have signed a false head.
        device: DeviceId,
    },
    /// A no-op entry by a signer that is not a member.
    NonMemberSigner {
        /// The entry's seq.
        seq: u64,
        /// Header field 5.
        signer: KeyId,
    },
    /// A no-op entry by a member; admin devices repair it.
    InvalidByMember {
        /// The entry's seq.
        seq: u64,
        /// The signing device.
        device: DeviceId,
        /// Why.
        reason: Invalid,
    },
    /// The genesis entry is invalid: the space is refused.
    GenesisInvalid {
        /// Why.
        reason: Invalid,
    },
    /// A proposal was executed sooner than 72 hours after this device first
    /// saw it, by this device's clock.
    EarlyExecute {
        /// The executing entry's seq.
        seq: u64,
        /// The proposal's seq.
        proposal_seq: u64,
    },
    /// The served log doesn't match the trust anchor.
    AnchorMismatch {
        /// The seq that differs.
        seq: u64,
    },
    /// An entry is from a later suite: this app must be updated to go on.
    UnsupportedSuite {
        /// The entry's seq.
        seq: u64,
    },
    /// This device joined through a key history chain that passed over
    /// these epochs. It can't check the entries that started them, so it
    /// acts on nothing until a user confirms its view with another member's
    /// verdict digest (encryption.md, receiving epoch keys, rule 7).
    JoinNeedsConfirmation {
        /// The epochs the chain passed over.
        passed_over: Vec<u64>,
    },
    /// A membership change every admin device shows.
    Notice {
        /// The entry's seq.
        seq: u64,
        /// What happened.
        notice: Notice,
    },
}

/// Why an entry was not added to the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// A forgery (an alert was raised). The log keeps its head; a
    /// different entry at that seq may still be appended.
    Forgery(Forgery),
    /// The entry diverges from this device's log at a seq it already
    /// verified (a fork alert was raised).
    Fork,
    /// The server claims a head older than this device's verified head (a
    /// rollback alert was raised).
    Rollback,
    /// The served log diverges from the trust anchor (an alert was raised).
    AnchorMismatch,
    /// The genesis entry is invalid: the space is refused for good.
    GenesisInvalid(Invalid),
    /// This device refused the space earlier (its genesis was invalid).
    Refused,
    /// The entry is from a later suite: stop and tell the user to update.
    UnsupportedSuite,
    /// The entry's seq is not the next one; fetch the entries before it.
    OutOfOrder {
        /// The seq expected next.
        expected: u64,
    },
    /// This device holds no key for the entry's body epoch yet: a joining
    /// device that hasn't walked the key history chain from its first wrap
    /// (`Keyring::join`), or a device removed by the entry, which never
    /// will. A member's own wrap, good or bad, always decides the entry.
    NeedKey {
        /// The body epoch.
        epoch: u64,
    },
    /// This device's key for the body epoch doesn't match the entry's
    /// commitment: its key store disagrees with the log.
    KeyMismatch {
        /// The body epoch.
        epoch: u64,
    },
}

/// One entry in the verified chain.
#[derive(Clone, Debug)]
pub struct StoredEntry {
    /// The entry as served.
    pub entry: LogEntry,
    /// Its entry hash.
    pub hash: Hash32,
    /// How it counts.
    pub status: EntryStatus,
    /// The server's receive time, untrusted.
    pub received_at: u64,
}

/// What an admin device's automatic repair must do about an entry invalid
/// by a member (encryption.md, forged and invalid entries).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairPlan {
    /// The invalid entry's seq.
    pub seq: u64,
    /// The signer's device, which the repair entry removes.
    pub remove: DeviceId,
    /// Member devices missing from the server's list, which the repair
    /// entry restores (body field 16); never the device it removes.
    pub restore: Vec<DeviceId>,
    /// Keys on the server's list that are not members, which the repair
    /// entry also removes.
    pub strays: Vec<DeviceId>,
}

/// A difference between an access list and the one the valid log implies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessDifference {
    /// A member device is missing from the list.
    Missing(DeviceId),
    /// A key on the list is not a member.
    Stray(DeviceId),
    /// A member device has the wrong flag.
    Flag {
        /// The device.
        device: DeviceId,
        /// The list's flag.
        listed: Flag,
        /// The flag the valid log implies.
        implied: Flag,
    },
}

/// A space's membership log as this device has verified it.
#[derive(Clone, Debug)]
pub struct MembershipLog {
    space_id: SpaceId,
    anchor: Option<Anchor>,
    entries: Vec<StoredEntry>,
    server_view: Option<SpaceState>,
    membership: Membership,
    history: History,
    alerts: Vec<Alert>,
    refused: bool,
    /// This device's clock when it first saw each proposal, for the early
    /// execute alert. Local: it never affects acceptance.
    first_seen: std::collections::BTreeMap<crate::wire::ProposalRef, u64>,
    /// This device's id in the space, if it is a member.
    own_device: Option<DeviceId>,
    /// Alerts raised with `raise_once`.
    raised: Vec<Alert>,
}

impl MembershipLog {
    /// An empty log for `space_id`, verified from genesis without an
    /// anchor (the device that creates the space, and tests).
    pub fn new(space_id: SpaceId) -> Self {
        Self {
            space_id,
            anchor: None,
            entries: Vec::new(),
            server_view: None,
            membership: Membership::default(),
            history: History::default(),
            alerts: Vec::new(),
            refused: false,
            first_seen: Default::default(),
            own_device: None,
            raised: Vec::new(),
        }
    }

    /// An empty log that will be checked against `anchor` as it grows: the
    /// genesis hash, and the anchored head once the log reaches it.
    pub fn with_anchor(anchor: Anchor) -> Self {
        Self {
            anchor: Some(anchor),
            ..Self::new(anchor.space_id)
        }
    }

    /// Tells the log which device it runs on. An entry that starts an
    /// epoch without a wrap for this member device, and doesn't remove it,
    /// is then classified as invalid without waiting for a key this device
    /// will never get.
    pub fn set_own_device(&mut self, device: DeviceId) {
        self.own_device = Some(device);
    }

    /// Whether the log has reached the anchored head (always, without one).
    /// Until it has, the app accepts and acts on nothing from the space.
    pub fn anchored_head_reached(&self) -> bool {
        match self.anchor.and_then(|a| a.head) {
            Some((seq, _)) => self.len() > seq,
            None => true,
        }
    }

    /// The space.
    pub fn space_id(&self) -> SpaceId {
        self.space_id
    }

    /// The verified head `(seq, entry hash)`, if any entry is verified.
    pub fn head(&self) -> Option<(u64, Hash32)> {
        self.entries.last().map(|e| (e.entry.header.seq, e.hash))
    }

    /// The number of verified entries: the seq expected next.
    pub fn len(&self) -> u64 {
        self.entries.len() as u64
    }

    /// Whether no entry is verified yet.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The verified entries.
    pub fn entries(&self) -> &[StoredEntry] {
        &self.entries
    }

    /// The entry hash at `seq`, if verified.
    pub fn entry_hash(&self, seq: u64) -> Option<Hash32> {
        let i = usize::try_from(seq).ok()?;
        self.entries.get(i).map(|e| e.hash)
    }

    /// Membership in the valid log at the head.
    pub fn membership(&self) -> &Membership {
        &self.membership
    }

    /// What the valid log said at every position.
    pub fn history(&self) -> &History {
        &self.history
    }

    /// The server view: the access list and proposals an honest server
    /// would hold after the verified head.
    pub fn server_view(&self) -> Option<&SpaceState> {
        self.server_view.as_ref()
    }

    /// Alerts raised since the last call.
    pub fn take_alerts(&mut self) -> Vec<Alert> {
        std::mem::take(&mut self.alerts)
    }

    /// Raises an alert.
    pub fn raise(&mut self, alert: Alert) {
        self.alerts.push(alert);
    }

    /// Raises an alert unless the same alert was raised before through this
    /// method: the envelope layer's alerts, which every evaluation finds
    /// again. The alerts raised so far are kept in a `Vec` searched
    /// linearly, which is fine for the handful a space sees; it can become
    /// a set if that ever matters.
    pub fn raise_once(&mut self, alert: Alert) {
        if !self.raised.contains(&alert) {
            self.raised.push(alert.clone());
            self.alerts.push(alert);
        }
    }

    /// Checks the head the server claims against the verified head and the
    /// anchored head: a shorter log is a rollback, which the server is
    /// provably at fault for.
    pub fn check_served_head(&mut self, served_head: u64) -> Result<(), Rejection> {
        let verified = self.head().map(|(s, _)| s);
        let anchored = self.anchor.and_then(|a| a.head).map(|(s, _)| s);
        match verified.max(anchored) {
            Some(head) if served_head < head => {
                self.alerts.push(Alert::Rollback {
                    verified_head: head,
                    served_head,
                });
                Err(Rejection::Rollback)
            }
            _ => Ok(()),
        }
    }

    /// Decodes a served entry and appends it (see [`MembershipLog::append`]).
    /// An undecodable entry is a forgery, except one from a later suite,
    /// which stops the log until the app is updated.
    pub fn append_bytes(
        &mut self,
        bytes: &[u8],
        arrival: Arrival,
        keys: &dyn LogKeys,
    ) -> Result<EntryStatus, Rejection> {
        match LogEntry::decode(bytes) {
            Ok(entry) => self.append(entry, arrival, keys),
            Err(WireError::Unsupported) => {
                let seq = self.len();
                self.alerts.push(Alert::UnsupportedSuite { seq });
                Err(Rejection::UnsupportedSuite)
            }
            Err(e) => Err(self.forgery(self.len(), Forgery::Decode(e))),
        }
    }

    fn forgery(&mut self, seq: u64, reason: Forgery) -> Rejection {
        self.alerts.push(Alert::Forgery { seq, reason });
        Rejection::Forgery(reason)
    }

    /// Appends the next served entry: the forgery test, then the valid
    /// log's membership, then the wraps and the body. `keys` supplies the
    /// body epoch's key, checked against the header's commitment before use,
    /// and what this device found in its own wrap (a device appends through
    /// [`crate::epochs::Keyring::append`], which opens the wrap first).
    pub fn append(
        &mut self,
        entry: LogEntry,
        arrival: Arrival,
        keys: &dyn LogKeys,
    ) -> Result<EntryStatus, Rejection> {
        if self.refused {
            return Err(Rejection::Refused);
        }
        let seq = entry.header.seq;
        let hash = entry.hash();
        let expected = self.len();
        if seq < expected {
            return self.compare_verified(entry, hash);
        }
        if seq > expected {
            return Err(Rejection::OutOfOrder { expected });
        }

        // 1. The forgery test, with the server's own code.
        let next_view = match &self.server_view {
            None => rules::check_genesis(&self.space_id, &entry, arrival.received_at),
            Some(view) => rules::check_append(
                view,
                &self.space_id,
                &entry,
                arrival.received_at,
                KeyLimits::default(),
                Delay::Unchecked,
            ),
        };
        let next_view = match next_view {
            Ok(v) => v,
            Err(RuleError::Conflict) => return Err(self.forgery(seq, Forgery::Chain)),
            Err(e) => return Err(self.forgery(seq, Forgery::Rule(e))),
        };
        if let Some(anchor) = self.anchor {
            let anchored = match anchor.head {
                Some((s, h)) if s == seq => Some(h),
                _ if seq == 0 => Some(anchor.genesis_hash),
                _ => None,
            };
            if (seq == 0 && hash != anchor.genesis_hash) || anchored.is_some_and(|h| h != hash) {
                self.alerts.push(Alert::AnchorMismatch { seq });
                return Err(Rejection::AnchorMismatch);
            }
        }

        // 2 and 3. Membership in the valid log, then the body.
        let classified = match self.classify(&entry, hash, keys) {
            Ok(c) => c,
            Err(Rejection::Forgery(reason)) => return Err(self.forgery(seq, reason)),
            Err(other) => return Err(other),
        };
        let status = match classified {
            Classified::Valid(outcome) => {
                self.commit(seq, *outcome, arrival);
                EntryStatus::Valid
            }
            Classified::NonMember => {
                self.alerts.push(Alert::NonMemberSigner {
                    seq,
                    signer: entry.header.signer,
                });
                self.no_op(&entry);
                EntryStatus::NonMemberSigner
            }
            Classified::Invalid(device, reason) => {
                if seq == 0 {
                    self.refused = true;
                    self.alerts.push(Alert::GenesisInvalid { reason });
                    return Err(Rejection::GenesisInvalid(reason));
                }
                self.alerts.push(Alert::InvalidByMember {
                    seq,
                    device,
                    reason,
                });
                self.no_op(&entry);
                EntryStatus::InvalidByMember(reason)
            }
        };
        // A proposal the server no longer has pending (cancelled, executed
        // or lapsed there, possibly by a no-op entry) can never be executed
        // or cancelled, so it is not pending in the valid log either.
        self.membership.proposals.retain(|r, _| {
            next_view
                .proposals
                .iter()
                .any(|p| p.reference == *r && p.status == crate::state::ProposalStatus::Pending)
        });
        self.server_view = Some(next_view);
        self.entries.push(StoredEntry {
            entry,
            hash,
            status,
            received_at: arrival.received_at,
        });
        Ok(status)
    }

    fn classify(
        &self,
        entry: &LogEntry,
        hash: Hash32,
        keys: &dyn LogKeys,
    ) -> Result<Classified, Rejection> {
        let h = &entry.header;
        let genesis = h.seq == 0;
        let signer = if genesis {
            None
        } else {
            match self.membership.log_signer(&h.signer) {
                Some((d, _)) => Some(d),
                None => return Ok(Classified::NonMember),
            }
        };
        let device = signer.unwrap_or_default();
        let invalid = |reason| Ok(Classified::Invalid(device, reason));
        if !genesis && !h.new_epoch && !self.membership.trusted_epoch {
            return invalid(Invalid::BodyEpochUntrusted);
        }
        let wraps = match &entry.wraps_bytes {
            None => None,
            // The shape was checked when the entry was decoded.
            Some(w) => {
                Some(wrap_recipients(w).map_err(|e| Rejection::Forgery(Forgery::Decode(e)))?)
            }
        };
        if !genesis && self.omits_own_wrap(entry, wraps.as_deref()) {
            return invalid(Invalid::Wraps);
        }
        // The body epoch key (wire format section 5.3): held, or opened from
        // this device's own wrap. A bad own wrap, or an entry starting an
        // epoch that the chain walked when joining passes over, decides the
        // entry without its body, exactly as devices holding the key find.
        let Some(key) = keys.body_key(h.body_epoch, &h.epoch_key_id) else {
            if keys.wrap_fault(&hash).is_some() {
                return invalid(Invalid::Wraps);
            }
            if h.new_epoch && keys.skipped(h.body_epoch) {
                return invalid(Invalid::Unreadable);
            }
            return Err(Rejection::NeedKey {
                epoch: h.body_epoch,
            });
        };
        let space = CryptoSpaceId(self.space_id);
        if kdf::epoch_key_id(&key, &space, h.body_epoch).0 != h.epoch_key_id {
            return Err(Rejection::KeyMismatch {
                epoch: h.body_epoch,
            });
        }
        let Some(plaintext) = open_body(entry, &key) else {
            return invalid(Invalid::BodyDecrypt);
        };
        let body = match LogBody::decode(&plaintext) {
            Ok(b) => b,
            Err(WireError::Malformed(r)) => return invalid(Invalid::BodyDecode(r)),
            Err(WireError::Unsupported) => return invalid(Invalid::BodyDecode("unsupported")),
            Err(WireError::TooLarge) => return invalid(Invalid::BodyDecode("too large")),
        };
        let ctx = Ctx {
            space_id: self.space_id,
            seq: h.seq,
            hash,
            header: Some(h),
            signer: device,
            wraps,
            server_view: self.server_view.as_ref().unwrap_or(&EMPTY_VIEW),
        };
        let result = if genesis {
            validate::validate_genesis(&ctx, &body)
        } else {
            validate::validate(&self.membership, &ctx, &body)
        };
        match result {
            // Every wrap must be its derivation from the key, which every
            // holder of the key checks alike (wire format section 5.3).
            Ok(outcome) => match &outcome.wrap_keys {
                Some(wrap_keys) if !wraps_match(entry, &key, wrap_keys) => invalid(Invalid::Wraps),
                _ => Ok(Classified::Valid(Box::new(outcome))),
            },
            Err(reason) => invalid(reason),
        }
    }

    /// Whether `entry` starts an epoch without a wrap for this device
    /// although this device is a member on the server's list and the
    /// entry's access operations don't remove it. Such an entry is invalid
    /// for every device: others find the wraps don't reach every remaining
    /// device, or that the body removes this device without the op invariant
    /// 8 requires. Deciding it here, from the plaintext recipient ids, keeps
    /// a member from stalling this device at a key it will never get.
    fn omits_own_wrap(&self, entry: &LogEntry, recipients: Option<&[KeyId]>) -> bool {
        let h = &entry.header;
        let Some(me) = self.own_device else {
            return false;
        };
        let Some(dev) = self.membership.devices.get(&me) else {
            return false;
        };
        let Some(view) = &self.server_view else {
            return false;
        };
        if !h.new_epoch || view.device(&me).is_none() {
            return false;
        }
        let removes_me = h.ops.iter().any(|op| match op {
            AccessOp::Remove(d) => *d == me,
            AccessOp::Execute(r) => view
                .proposals
                .iter()
                .any(|p| p.reference == *r && p.ops.contains(&InnerOp::Remove(me))),
            _ => false,
        });
        !removes_me && !recipients.is_some_and(|r| r.contains(&dev.kem_key_id))
    }

    /// A no-op's only effect: an epoch it starts has no trusted key.
    fn no_op(&mut self, entry: &LogEntry) {
        if entry.header.new_epoch {
            self.membership.trusted_epoch = false;
            self.history.epochs.push((entry.header.seq, None));
        }
    }

    fn commit(&mut self, seq: u64, outcome: Outcome, arrival: Arrival) {
        self.membership = outcome.next;
        for event in outcome.events {
            match event {
                Event::DeviceAdded {
                    id,
                    content_key,
                    owner,
                } => {
                    self.history.devices.insert(
                        id,
                        DeviceHistory {
                            content_key,
                            owner,
                            added_seq: seq,
                            removed: None,
                        },
                    );
                }
                Event::DeviceRemoved { id, cut } => {
                    if let Some(d) = self.history.devices.get_mut(&id) {
                        d.removed = Some((seq, cut));
                    }
                }
                Event::Role { author, span } => {
                    self.history.roles.entry(author).or_default().push(span);
                }
                Event::Settings(s) => self.history.settings.push((seq, s)),
                Event::EpochStarted { epoch, key_id } => {
                    self.history
                        .epochs
                        .push((seq, Some((epoch, EpochKeyId(key_id)))));
                }
                Event::EpochUntrusted => self.history.epochs.push((seq, None)),
            }
        }
        for notice in outcome.notices {
            if let (Notice::Proposed { proposal, .. } | Notice::KitUsed { proposal, .. }, Some(t)) =
                (&notice, arrival.local_time)
            {
                self.first_seen.insert(*proposal, t);
            }
            self.alerts.push(Alert::Notice { seq, notice });
        }
        if let Some(p) = outcome.executed
            && let (Some(seen), Some(now)) = (
                self.first_seen.get(&p.reference).copied(),
                arrival.local_time,
            )
            && now < seen.saturating_add(PROPOSAL_DELAY)
        {
            self.alerts.push(Alert::EarlyExecute {
                seq,
                proposal_seq: p.reference.seq,
            });
        }
    }

    /// A served entry at a seq this device already verified: the same
    /// entry is a duplicate; a different one is a fork if it passes the
    /// forgery test against the server view at that position, and a
    /// forgery otherwise.
    fn compare_verified(
        &mut self,
        entry: LogEntry,
        hash: Hash32,
    ) -> Result<EntryStatus, Rejection> {
        let seq = entry.header.seq;
        let i = usize::try_from(seq).unwrap_or(usize::MAX);
        if let Some(stored) = self.entries.get(i)
            && stored.hash == hash
        {
            return Ok(stored.status);
        }
        let Some(view) = self.server_view_before(seq) else {
            return Err(self.forgery(seq, Forgery::Chain));
        };
        let checked = match &view {
            None => rules::check_genesis(&self.space_id, &entry, 0).map(|_| ()),
            Some(v) => rules::check_append(
                v,
                &self.space_id,
                &entry,
                0,
                KeyLimits::default(),
                Delay::Unchecked,
            )
            .map(|_| ()),
        };
        match checked {
            Ok(()) => {
                self.alerts.push(Alert::Fork {
                    seq,
                    signer: entry.header.signer,
                });
                Err(Rejection::Fork)
            }
            Err(RuleError::Conflict) => Err(self.forgery(seq, Forgery::Chain)),
            Err(e) => Err(self.forgery(seq, Forgery::Rule(e))),
        }
    }

    /// The server view just before `seq` (`Some(None)` before genesis),
    /// rebuilt by replaying the verified entries.
    fn server_view_before(&self, seq: u64) -> Option<Option<SpaceState>> {
        let mut view: Option<SpaceState> = None;
        for stored in self.entries.iter().take_while(|e| e.entry.header.seq < seq) {
            let next = match &view {
                None => rules::check_genesis(&self.space_id, &stored.entry, stored.received_at),
                Some(v) => rules::check_append(
                    v,
                    &self.space_id,
                    &stored.entry,
                    stored.received_at,
                    KeyLimits::default(),
                    Delay::Unchecked,
                ),
            };
            view = Some(next.ok()?);
        }
        Some(view)
    }

    /// Works out what the next entry with `body`, signed by the member
    /// device `signer`, must carry to be valid here: its seq and previous
    /// hash, body epoch, epoch flag, access operations and wraps
    /// recipients. The body itself must already be right (cuts, key
    /// history link and so on); an error says why it isn't. Devices build
    /// their entries from this, so what they append is what every other
    /// device's validation expects.
    pub fn prepare(&self, signer: DeviceId, body: &LogBody) -> Result<Prepared, Invalid> {
        let (seq, prev_hash) = match self.head() {
            Some((s, h)) => (s + 1, h),
            None => (0, [0; 32]),
        };
        let view = self.server_view.as_ref();
        let ctx = Ctx {
            space_id: self.space_id,
            seq,
            hash: [0; 32],
            header: None,
            signer,
            wraps: None,
            server_view: view.unwrap_or(&EMPTY_VIEW),
        };
        let outcome = if seq == 0 {
            validate::validate_genesis(&ctx, body)?
        } else {
            validate::validate(&self.membership, &ctx, body)?
        };
        // As when classifying: only an entry starting an epoch may be
        // sealed while no epoch with a trusted key is in effect.
        if seq > 0 && !outcome.new_epoch && !self.membership.trusted_epoch {
            return Err(Invalid::BodyEpochUntrusted);
        }
        let epoch = view.map_or(0, |v| v.epoch);
        Ok(Prepared {
            seq,
            prev_hash,
            body_epoch: if outcome.new_epoch && seq > 0 {
                epoch + 1
            } else {
                epoch
            },
            new_epoch: outcome.new_epoch,
            ops: outcome.ops,
            wrap_recipients: outcome.wraps.map(|w| w.into_iter().collect()),
            wrap_keys: outcome.wrap_keys,
        })
    }

    /// The verdict digest at the head (`bello/verdicts/v1`): a hash over
    /// the head and whether each entry was valid, a no-op by a non-member
    /// signer, or a no-op invalid by a member. Two devices with the same log
    /// and the same verdicts have the same digest; the reasons don't count.
    /// `None` before genesis.
    pub fn verdict_digest(&self) -> Option<Hash32> {
        self.verdict_digest_at(self.head()?.0)
    }

    /// The verdict digest of the prefix ending at `seq`, as a device whose
    /// head was `seq` computed it. `None` if `seq` isn't verified.
    pub fn verdict_digest_at(&self, seq: u64) -> Option<Hash32> {
        let hash = self.entry_hash(seq)?;
        let verdicts: Vec<u8> = self
            .entries
            .iter()
            .take(usize::try_from(seq).ok()? + 1)
            .map(|e| match e.status {
                EntryStatus::Valid => 1,
                EntryStatus::NonMemberSigner => 2,
                EntryStatus::InvalidByMember(_) => 3,
            })
            .collect();
        Some(bello_crypto::hash::verdict_digest(
            &CryptoSpaceId(self.space_id),
            seq,
            &hash,
            &verdicts,
        ))
    }

    /// The flag each member device should have on the server's list.
    pub fn implied_access_list(&self) -> Vec<(DeviceId, Flag)> {
        self.membership
            .devices
            .keys()
            .filter_map(|d| self.membership.flag_of(d).map(|f| (*d, f)))
            .collect()
    }

    /// Compares an access list (the server view, or what the server reports
    /// with `GetAccessList`) with the one the valid log implies. Clients
    /// compare periodically and alert on any difference.
    pub fn access_differences(&self, listed: &[(DeviceId, Flag)]) -> Vec<AccessDifference> {
        let implied = self.implied_access_list();
        let mut out = Vec::new();
        for (d, f) in &implied {
            match listed.iter().find(|(l, _)| l == d) {
                None => out.push(AccessDifference::Missing(*d)),
                Some((_, lf)) if lf != f => out.push(AccessDifference::Flag {
                    device: *d,
                    listed: *lf,
                    implied: *f,
                }),
                Some(_) => {}
            }
        }
        for (d, _) in listed {
            if !implied.iter().any(|(i, _)| i == d) {
                out.push(AccessDifference::Stray(*d));
            }
        }
        out
    }

    /// The server view's access list as `(device, flag)` pairs.
    pub fn server_access_list(&self) -> Vec<(DeviceId, Flag)> {
        self.server_view
            .iter()
            .flat_map(|v| v.access.iter().map(|e| (e.device_id, e.flag)))
            .collect()
    }

    /// The automatic repairs an admin device should append: one for each
    /// entry invalid by a member whose signing device is still a member.
    pub fn pending_repairs(&self) -> Vec<RepairPlan> {
        let listed = self.server_access_list();
        let differences = self.access_differences(&listed);
        let restore: Vec<DeviceId> = differences
            .iter()
            .filter_map(|d| match d {
                AccessDifference::Missing(d) => Some(*d),
                _ => None,
            })
            .collect();
        let strays: Vec<DeviceId> = differences
            .iter()
            .filter_map(|d| match d {
                AccessDifference::Stray(d) => Some(*d),
                _ => None,
            })
            .collect();
        let mut plans: Vec<RepairPlan> = Vec::new();
        for stored in &self.entries {
            if let EntryStatus::InvalidByMember(_) = stored.status
                && let Some((device, _)) = self.membership.log_signer(&stored.entry.header.signer)
                && !plans.iter().any(|p| p.remove == device)
            {
                plans.push(RepairPlan {
                    seq: stored.entry.header.seq,
                    remove: device,
                    // The device being removed is never restored: if a
                    // no-op took it off the list, the repair removes it
                    // from the valid log with no op.
                    restore: restore.iter().filter(|d| **d != device).copied().collect(),
                    strays: strays.clone(),
                });
            }
        }
        plans
    }
}

/// What the next entry must carry (see [`MembershipLog::prepare`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepared {
    /// Header field 3.
    pub seq: u64,
    /// Header field 4.
    pub prev_hash: Hash32,
    /// Header field 6.
    pub body_epoch: u64,
    /// Header field 8.
    pub new_epoch: bool,
    /// Header field 12.
    pub ops: Vec<crate::wire::AccessOp>,
    /// Who the wraps must be addressed to, in order, or `None` for no wraps.
    pub wrap_recipients: Option<Vec<KeyId>>,
    /// The same recipients with their KEM public keys, which the wraps are
    /// made for.
    pub wrap_keys: Option<Vec<(KeyId, Arc<KemPublicKey>)>>,
}

static EMPTY_VIEW: SpaceState = SpaceState {
    head_seq: 0,
    head_hash: [0; 32],
    epoch: 0,
    epoch_key_id: [0; 32],
    epoch_started_seq: 0,
    access: Vec::new(),
    proposals: Vec::new(),
    self_removed: None,
    deleted_at: None,
};

enum Classified {
    Valid(Box<Outcome>),
    NonMember,
    Invalid(DeviceId, Invalid),
}
