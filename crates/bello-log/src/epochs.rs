// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Epoch keys (encryption chunk 6; encryption.md, "Receiving epoch keys",
//! and wire format sections 5.3 and 5.7).
//!
//! - [`Keyring`] holds one device's epoch keys for one space. It opens the
//!   device's wraps as entries arrive ([`Keyring::append`]), walks the key
//!   history chain back when the device joins ([`Keyring::join`]), and is
//!   the [`LogKeys`] the verified log decrypts bodies with.
//! - [`Keyring::envelope_keys`] is the real [`EpochKeys`] for opening and
//!   sealing envelopes: it offers a key only once the log has verified, in
//!   sequence, everything the key depends on (rule 5, provisional keys).
//! - A joining device trusts the chain it walks. If the chain passed over
//!   any epoch, the device can't check the entries that started them, so it
//!   alerts and acts on nothing until its view is confirmed (rule 7; a
//!   stated limitation in the threat model): by a joined member's scan
//!   ([`Keyring::confirm_join`]), by the recovery kit's record
//!   ([`Keyring::confirm_with_record`]), or by its own stored record after
//!   a restart, given back before the replay
//!   ([`Keyring::restore_confirmation`]) so the alert isn't raised again.
//! - [`build_entry`] builds the next entry for a body: a fresh epoch key
//!   when the entry starts an epoch (never stored; the signer reads it back
//!   from its own wrap once the entry is accepted), the key history link,
//!   and the wraps to the recipients the log requires.
//!
//! Keys are held by `(epoch, epoch_key_id)`: a key taken from an entry that
//! later proves a forgery can only ever decrypt what its commitment names.
//! Secrets zeroize on drop and never appear in `Debug`.

use std::collections::{BTreeMap, BTreeSet};

use bello_crypto::hpke::{self, Encapsulation, KemPrivateKey};
use bello_crypto::kdf::{self, EpochKey};
use bello_crypto::sign::SigningKey;
use bello_crypto::{SpaceId as CryptoSpaceId, Zeroizing};
use bello_envelope::EpochKeys;

use crate::body::{EntryType, KeyHistoryLink, LogBody};
use crate::entry::{BuildError, EntryDraft, build_wraps, decode_wraps, open_body, wrap_info};
use crate::log::{Alert, Arrival, EntryStatus, MembershipLog, Rejection};
use crate::membership::Membership;
use crate::validate::Invalid;
use crate::wire::{DeviceId, Hash32, KeyId, LogEntry, SpaceId};

/// The keys a verified log decrypts entry bodies with, and what this device
/// learnt from its own wraps.
///
/// Any [`EpochKeys`] is a `LogKeys` that holds keys by epoch alone and knows
/// nothing about wraps (the log checks the key against the entry's
/// commitment). [`Keyring`] is the device's real implementation.
pub trait LogKeys {
    /// A key for `epoch` whose commitment is `epoch_key_id`, if this device
    /// holds one. The log checks the commitment again before use.
    fn body_key(&self, epoch: u64, epoch_key_id: &Hash32) -> Option<EpochKey>;

    /// Whether this device's own wrap in the entry with hash `entry_hash`
    /// failed to open, or opened to a key that fails the commitment.
    fn wrap_fault(&self, entry_hash: &Hash32) -> Option<WrapFault> {
        let _ = entry_hash;
        None
    }

    /// Whether the key history chain this device walked when joining passes
    /// over `epoch`: a no-op entry started it.
    fn skipped(&self, epoch: u64) -> bool {
        let _ = epoch;
        false
    }
}

impl<T: EpochKeys> LogKeys for T {
    fn body_key(&self, epoch: u64, _epoch_key_id: &Hash32) -> Option<EpochKey> {
        self.epoch_key(epoch)
    }
}

/// What is wrong with this device's own wrap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrapFault {
    /// HPKE open fails (a changed `enc` or ciphertext, or a wrap made for
    /// another position or key).
    Open,
    /// It opens, but the key doesn't match the entry's `epoch_key_id`.
    Commitment,
}

impl WrapFault {
    /// A stable code, as in `wraps.json`.
    pub fn code(self) -> &'static str {
        match self {
            WrapFault::Open => "wrap-open",
            WrapFault::Commitment => "wrap-commitment",
        }
    }
}

/// Opens the wrap addressed to `recipient` in `entry` with `kem` and checks
/// the key against the entry's commitment. `Ok(None)` if the entry has no
/// wrap for `recipient`.
pub fn open_wrap(
    entry: &LogEntry,
    recipient: &KeyId,
    kem: &KemPrivateKey,
) -> Result<Option<EpochKey>, WrapFault> {
    let h = &entry.header;
    let Some(bytes) = &entry.wraps_bytes else {
        return Ok(None);
    };
    // The shape was checked when the entry was decoded.
    let Ok(wraps) = decode_wraps(bytes) else {
        return Ok(None);
    };
    let Some(wrap) = wraps.iter().find(|w| w.recipient == *recipient) else {
        return Ok(None);
    };
    let enc = Encapsulation::from_bytes(&wrap.enc).map_err(|_| WrapFault::Open)?;
    let info = wrap_info(
        &h.space_id,
        h.seq,
        &h.prev_hash,
        h.body_epoch,
        &h.epoch_key_id,
        recipient,
    );
    let key = hpke::unwrap_epoch_key(kem, &enc, &info, &wrap.ct).map_err(|_| WrapFault::Open)?;
    if kdf::epoch_key_id(&key, &CryptoSpaceId(h.space_id), h.body_epoch).0 != h.epoch_key_id {
        return Err(WrapFault::Commitment);
    }
    Ok(Some(key))
}

/// What [`Keyring::receive`] found in an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Received {
    /// No wrap addressed to this device.
    NoWrap,
    /// A wrap, but the key it carries was already held.
    AlreadyHeld,
    /// The wrap opened: the key of this body epoch is now held.
    Opened {
        /// The body epoch.
        epoch: u64,
    },
    /// The wrap is bad; the log classifies the entry as invalid by a member.
    Fault(WrapFault),
}

/// Why a device couldn't start from its first wrap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinError {
    /// No served entry has a wrap addressed to this device yet.
    NoWrap,
    /// The first wrap is bad: the entry holding it is invalid on every
    /// device, so this device was not added.
    BadWrap(WrapFault),
    /// The key history chain breaks at this epoch: the entry holding the
    /// first wrap is not valid (encryption.md, receiving epoch keys, rule 4).
    ChainBroken {
        /// The epoch whose link couldn't be followed.
        epoch: u64,
    },
    /// [`Keyring::retry_join`] was called although the join hasn't failed.
    NotFailed,
}

/// Where a device stands in joining (encryption.md, receiving epoch keys,
/// rules 5 and 7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinState {
    /// The log hasn't verified the entry holding the first wrap yet (or no
    /// wrap has been seen).
    Pending,
    /// The entry holding the first wrap was verified and is a no-op: the
    /// device is not a member. See [`Keyring::retry_join`].
    Failed,
    /// The device is a member by its own log, but its key history chain
    /// passed over these epochs, whose entries it can't check. It acts on
    /// nothing until [`Keyring::confirm_join`] or
    /// [`Keyring::confirm_with_record`] succeeds.
    NeedsConfirmation {
        /// The epochs the chain passed over.
        passed_over: Vec<u64>,
    },
    /// The device is a member and acts as one.
    Joined,
}

/// A verdict digest at a head (`[head seq, verdict digest]`, wire format
/// `JoinRecord`). It confirms a join when this device's own digest at that
/// seq is equal and the seq covers every entry that started a passed-over
/// epoch. It comes from a recovery kit, or from an earlier confirmation,
/// which the device keeps in its local store (`bello-store`'s
/// `LocalStore::set_join_record`) and gives back after a restart
/// ([`Keyring::restore_confirmation`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinRecord {
    /// The head seq.
    pub head_seq: u64,
    /// `MembershipLog::verdict_digest_at(head_seq)` on the recording device.
    pub digest: Hash32,
}

/// What a "check this device is up to date" scan shows of the other device
/// (wire format section 8.1, `UpToDateBody`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadScan {
    /// The displaying device.
    pub device: DeviceId,
    /// Its verified head seq.
    pub head_seq: u64,
    /// Its verified head entry hash.
    pub head_hash: Hash32,
    /// Its verdict digest at that head.
    pub digest: Hash32,
    /// Whether it is joined: it passed over no epoch, or its own join was
    /// confirmed.
    pub joined: bool,
}

/// A confirmed join.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Confirmed {
    /// The record to store, to re-confirm after a restart.
    pub record: JoinRecord,
    /// The confirming device belongs to the author whose device added this
    /// one. Such a confirmation protects nothing against a malicious adder:
    /// the app says so, and suggests another member where one exists.
    pub by_adder: bool,
}

/// Why a join wasn't confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmError {
    /// The entry holding the first wrap isn't verified and valid yet.
    NotJoined,
    /// The confirming device isn't joined itself (it needs confirmation
    /// too), so it can't vouch: two misled devices can't confirm each other.
    ConfirmerNotJoined,
    /// The scanned device is at another head: sync both and scan again.
    DifferentHead,
    /// The record's seq doesn't cover every entry that started a
    /// passed-over epoch, or this device hasn't verified that far.
    NotCovered,
    /// The verdict digests differ: the two views classify the log
    /// differently. The device stays unconfirmed; the app tells the user to
    /// ask an admin.
    Mismatch,
}

/// Where a joining device's keys come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinStart {
    /// The seq of the entry holding the first wrap.
    pub seq: u64,
    /// The epoch of the key it carries.
    pub epoch: u64,
}

struct Held {
    /// Boxed, so the map moving its entries around never copies key bytes.
    key: Box<EpochKey>,
    /// The seq of the entry the key came from: the wrap's entry, or for a
    /// key walked back along the chain, the entry of the wrap the walk
    /// started from.
    source: u64,
}

/// One device's epoch keys for one space.
///
/// Keys are opened from the device's wraps with its KEM private key, which
/// the caller loads through the platform `KeyWrapper` (device class;
/// `bello_core::keys::WrappedSpaceKeys::unwrap_device_keys`) for as long as
/// a call needs it. The keyring holds no KEM key itself.
pub struct Keyring {
    space_id: SpaceId,
    recipient: KeyId,
    keys: BTreeMap<(u64, Hash32), Held>,
    faults: BTreeMap<Hash32, WrapFault>,
    skipped: BTreeSet<u64>,
    first_wrap: Option<(u64, Hash32)>,
    confirmation: Option<JoinRecord>,
    /// A confirmation stored in an earlier run, given back before replay
    /// and not yet checked, because the log hasn't reached its head seq.
    restored: Option<JoinRecord>,
}

impl core::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keyring")
            .field("recipient", &self.recipient)
            .field(
                "epochs",
                &self.keys.keys().map(|(e, _)| e).collect::<Vec<_>>(),
            )
            .field("faults", &self.faults.len())
            .field("skipped", &self.skipped)
            .field("first_wrap", &self.first_wrap.map(|(s, _)| s))
            .field("confirmation", &self.confirmation.map(|r| r.head_seq))
            .field("restored", &self.restored.map(|r| r.head_seq))
            .finish_non_exhaustive()
    }
}

impl Keyring {
    /// An empty keyring for the device whose KEM key id is `recipient` (for
    /// a recovering device's first step, the recovery key's KEM key id).
    pub fn new(space_id: SpaceId, recipient: KeyId) -> Self {
        Self {
            space_id,
            recipient,
            keys: BTreeMap::new(),
            faults: BTreeMap::new(),
            skipped: BTreeSet::new(),
            first_wrap: None,
            confirmation: None,
            restored: None,
        }
    }

    /// The KEM key id wraps to this device name.
    pub fn recipient(&self) -> KeyId {
        self.recipient
    }

    /// The epochs this device holds a key for.
    pub fn epochs(&self) -> BTreeSet<u64> {
        self.keys.keys().map(|(e, _)| *e).collect()
    }

    /// The seq of the entry holding this device's first wrap, once seen.
    pub fn first_wrap_seq(&self) -> Option<u64> {
        self.first_wrap.map(|(s, _)| s)
    }

    /// Opens this device's wrap in `entry`, if it has one and no key with the
    /// entry's commitment is held yet. A good key is held from now on; a bad
    /// wrap is remembered so the log classifies the entry (wire format
    /// section 5.3, step 2). Call it before appending the entry; an entry the
    /// log then rejects as a forgery leaves only a key for its own
    /// commitment, or a fault for its own hash.
    pub fn receive(&mut self, entry: &LogEntry, kem: &KemPrivateKey) -> Received {
        let h = &entry.header;
        if self.keys.contains_key(&(h.body_epoch, h.epoch_key_id)) {
            return match has_wrap(entry, &self.recipient) {
                true => Received::AlreadyHeld,
                false => Received::NoWrap,
            };
        }
        let result = open_wrap(entry, &self.recipient, kem);
        if !matches!(result, Ok(None)) && self.first_wrap.is_none() {
            self.first_wrap = Some((h.seq, entry.hash()));
        }
        match result {
            Ok(None) => Received::NoWrap,
            Ok(Some(key)) => {
                self.keys.insert(
                    (h.body_epoch, h.epoch_key_id),
                    Held {
                        key: Box::new(key),
                        source: h.seq,
                    },
                );
                Received::Opened {
                    epoch: h.body_epoch,
                }
            }
            Err(fault) => {
                self.faults.insert(entry.hash(), fault);
                Received::Fault(fault)
            }
        }
    }

    /// Opens this device's wrap in `entry`, then appends it to `log`. Once
    /// the log verifies the entry holding the first wrap, a join whose chain
    /// passed over epochs raises [`Alert::JoinNeedsConfirmation`] (once),
    /// unless a record given to [`restore_confirmation`](Self::restore_confirmation)
    /// is still waiting for the log to reach its head seq, or confirms the
    /// join once it does.
    pub fn append(
        &mut self,
        log: &mut MembershipLog,
        entry: LogEntry,
        arrival: Arrival,
        kem: &KemPrivateKey,
    ) -> Result<EntryStatus, Rejection> {
        self.receive(&entry, kem);
        let status = log.append(entry, arrival, self)?;
        if let JoinState::NeedsConfirmation { passed_over } = self.join_state(log) {
            match self.restored {
                // Not reached yet: wait for it rather than alert.
                Some(r) if r.head_seq >= log.len() => {}
                Some(r) => {
                    self.restored = None;
                    if self.confirm_with_record(log, &r).is_err() {
                        log.raise_once(Alert::JoinNeedsConfirmation { passed_over });
                    }
                }
                None => log.raise_once(Alert::JoinNeedsConfirmation { passed_over }),
            }
        }
        Ok(status)
    }

    /// Gives back this device's stored confirmation record
    /// ([`confirmation`](Self::confirmation), kept in local storage) after
    /// a restart, before the log is replayed. [`append`](Self::append) then
    /// confirms the join against it once the log reaches the record's head
    /// seq, and raises [`Alert::JoinNeedsConfirmation`] only if the record
    /// doesn't confirm it, so a device whose join was confirmed isn't
    /// alerted again on every restart. Until then the device acts on
    /// nothing, as for any unconfirmed join.
    pub fn restore_confirmation(&mut self, record: JoinRecord) {
        self.restored = Some(record);
    }

    /// For a joining device: finds the first entry in `served` (the served
    /// log, from genesis) with a wrap addressed to this device, opens it, and
    /// walks the key history chain back to epoch 0 (wire format section
    /// 5.7), noting the epochs it passes over. Every key walked back is
    /// checked against the commitment of the entry that started its epoch.
    pub fn join(
        &mut self,
        served: &[LogEntry],
        kem: &KemPrivateKey,
    ) -> Result<JoinStart, JoinError> {
        self.join_from(served, kem, 0)
    }

    /// After a failed join ([`JoinState::Failed`]): forgets every key, fault
    /// and passed-over epoch, and joins again from the next entry after the
    /// failed one with a wrap addressed to this device (an admin can add the
    /// same device keys again, since a no-op claimed none of them). The
    /// device must verify the log afresh, from genesis, with a new
    /// [`MembershipLog`]: what it classified under the old chain can't be
    /// trusted. With no later wrap yet, nothing changes and the result is
    /// [`JoinError::NoWrap`]; the device waits, or pairs again with new keys.
    pub fn retry_join(
        &mut self,
        served: &[LogEntry],
        kem: &KemPrivateKey,
        log: &MembershipLog,
    ) -> Result<JoinStart, JoinError> {
        let failed = match (self.join_state(log), self.first_wrap) {
            (JoinState::Failed, Some((seq, _))) => seq,
            _ => return Err(JoinError::NotFailed),
        };
        // Nothing is forgotten until there is a wrap to join from.
        if !served
            .iter()
            .any(|e| e.header.seq > failed && has_wrap(e, &self.recipient))
        {
            return Err(JoinError::NoWrap);
        }
        *self = Keyring::new(self.space_id, self.recipient);
        self.join_from(served, kem, failed + 1)
    }

    fn join_from(
        &mut self,
        served: &[LogEntry],
        kem: &KemPrivateKey,
        from_seq: u64,
    ) -> Result<JoinStart, JoinError> {
        let entry = served
            .iter()
            .find(|e| e.header.seq >= from_seq && has_wrap(e, &self.recipient))
            .ok_or(JoinError::NoWrap)?;
        let h = &entry.header;
        match self.receive(entry, kem) {
            Received::Fault(f) => return Err(JoinError::BadWrap(f)),
            Received::NoWrap => return Err(JoinError::NoWrap),
            Received::Opened { .. } | Received::AlreadyHeld => {}
        }
        self.first_wrap = Some((h.seq, entry.hash()));
        self.walk_back(served, h.body_epoch, h.epoch_key_id, h.seq)?;
        Ok(JoinStart {
            seq: h.seq,
            epoch: h.body_epoch,
        })
    }

    fn walk_back(
        &mut self,
        served: &[LogEntry],
        mut epoch: u64,
        mut commitment: Hash32,
        source: u64,
    ) -> Result<(), JoinError> {
        let space = CryptoSpaceId(self.space_id);
        let broken = |epoch| JoinError::ChainBroken { epoch };
        while epoch > 0 {
            let start = served
                .iter()
                .find(|e| starts(e, epoch) && e.header.epoch_key_id == commitment)
                .ok_or(broken(epoch))?;
            let held = self.keys.get(&(epoch, commitment)).ok_or(broken(epoch))?;
            let plaintext = open_body(start, &held.key).ok_or(broken(epoch))?;
            let body = LogBody::decode(&plaintext).map_err(|_| broken(epoch))?;
            let link = key_link(&body).ok_or(broken(epoch))?;
            if link.epoch >= epoch {
                return Err(broken(epoch));
            }
            let key = EpochKey::from_secret_bytes(&link.key);
            let linked_commitment = kdf::epoch_key_id(&key, &space, link.epoch).0;
            if !served
                .iter()
                .any(|e| starts(e, link.epoch) && e.header.epoch_key_id == linked_commitment)
            {
                return Err(broken(epoch));
            }
            self.skipped.extend(link.epoch + 1..epoch);
            self.keys
                .entry((link.epoch, linked_commitment))
                .or_insert(Held {
                    key: Box::new(key),
                    source,
                });
            epoch = link.epoch;
            commitment = linked_commitment;
        }
        Ok(())
    }

    /// Whether this device's join failed: the log verified the entry holding
    /// its first wrap and found it a no-op, so the device is not a member.
    /// It tells the user, and joins again from its next wrap
    /// ([`Keyring::retry_join`]) or pairs again.
    pub fn join_failed(&self, log: &MembershipLog) -> bool {
        self.join_state(log) == JoinState::Failed
    }

    /// The epochs the key history chain passed over when this device joined:
    /// started, by its chain, by no-op entries it can't check.
    pub fn passed_over(&self) -> &BTreeSet<u64> {
        &self.skipped
    }

    /// Where this device stands in joining, by `log`.
    pub fn join_state(&self, log: &MembershipLog) -> JoinState {
        let Some((seq, hash)) = self.first_wrap else {
            return JoinState::Pending;
        };
        match log.entries().get(seq as usize) {
            None => JoinState::Pending,
            Some(e) if e.hash != hash || e.status != EntryStatus::Valid => JoinState::Failed,
            Some(_)
                if !self.skipped.is_empty()
                    && !self.confirmation.is_some_and(|r| self.covers(log, &r)) =>
            {
                JoinState::NeedsConfirmation {
                    passed_over: self.skipped.iter().copied().collect(),
                }
            }
            Some(_) => JoinState::Joined,
        }
    }

    /// Whether `record` confirms this device's view in `log`: it covers
    /// every entry that started a passed-over epoch, and the log's verdict
    /// digest at its seq is equal.
    fn covers(&self, log: &MembershipLog, record: &JoinRecord) -> bool {
        self.covering(log, record) == Ok(())
    }

    fn covering(&self, log: &MembershipLog, record: &JoinRecord) -> Result<(), ConfirmError> {
        if record.head_seq >= log.len() {
            return Err(ConfirmError::NotCovered);
        }
        let starts_below = self.skipped.iter().all(|epoch| {
            log.entries()
                .iter()
                .any(|e| starts(&e.entry, *epoch) && e.entry.header.seq <= record.head_seq)
        });
        if !starts_below {
            return Err(ConfirmError::NotCovered);
        }
        if log.verdict_digest_at(record.head_seq) != Some(record.digest) {
            return Err(ConfirmError::Mismatch);
        }
        Ok(())
    }

    /// What this device shows in a "check this device is up to date" scan,
    /// once it has verified an entry. `device` is its own device id.
    pub fn scan(&self, log: &MembershipLog, device: DeviceId) -> Option<HeadScan> {
        let (head_seq, head_hash) = log.head()?;
        Some(HeadScan {
            device,
            head_seq,
            head_hash,
            digest: log.verdict_digest()?,
            joined: self.join_state(log) == JoinState::Joined,
        })
    }

    /// Confirms a join whose chain passed over epochs with a second member's
    /// scan (encryption.md, receiving epoch keys, rule 7). The other device
    /// must be joined itself and at this device's head, and its verdict
    /// digest must equal this device's. A confirmation is only as good as
    /// the confirming device; see [`Confirmed::by_adder`].
    pub fn confirm_join(
        &mut self,
        log: &MembershipLog,
        scan: &HeadScan,
    ) -> Result<Confirmed, ConfirmError> {
        if matches!(self.join_state(log), JoinState::Pending | JoinState::Failed) {
            return Err(ConfirmError::NotJoined);
        }
        if !scan.joined {
            return Err(ConfirmError::ConfirmerNotJoined);
        }
        if log.head() != Some((scan.head_seq, scan.head_hash)) {
            return Err(ConfirmError::DifferentHead);
        }
        let record = JoinRecord {
            head_seq: scan.head_seq,
            digest: scan.digest,
        };
        self.confirm_with_record(log, &record)?;
        Ok(Confirmed {
            record,
            by_adder: self.adder_author(log).is_some_and(|a| {
                log.membership()
                    .author_of(&scan.device)
                    .is_some_and(|(b, _)| a == b)
            }),
        })
    }

    /// Confirms a join against a [`JoinRecord`]: the recovery kit's record
    /// for the space (trusting the kit's author, as using the kit does), or
    /// this device's own stored record after a restart. The device added
    /// through a kit recovery confirms against the same kit record.
    pub fn confirm_with_record(
        &mut self,
        log: &MembershipLog,
        record: &JoinRecord,
    ) -> Result<(), ConfirmError> {
        if matches!(self.join_state(log), JoinState::Pending | JoinState::Failed) {
            return Err(ConfirmError::NotJoined);
        }
        self.covering(log, record)?;
        self.confirmation = Some(*record);
        Ok(())
    }

    /// The record of this device's confirmation, for the app to store with
    /// its keys and give back to [`Keyring::confirm_with_record`] after a
    /// restart.
    pub fn confirmation(&self) -> Option<JoinRecord> {
        self.confirmation
    }

    /// The author of the device that signed the entry holding the first
    /// wrap, if it is still a member.
    fn adder_author(&self, log: &MembershipLog) -> Option<crate::body::AuthorId> {
        let (seq, _) = self.first_wrap?;
        let signer = log.entries().get(seq as usize)?.entry.header.signer;
        let (device, _) = log.membership().log_signer(&signer)?;
        log.membership().author_of(&device).map(|(a, _)| a)
    }

    /// Whether the device may act at all (rule 5): the anchored head is
    /// reached and the join is complete and, if need be, confirmed.
    fn ready(&self, log: &MembershipLog) -> bool {
        log.anchored_head_reached() && self.join_state(log) == JoinState::Joined
    }

    /// The keys usable for envelopes, opening and sealing (encryption.md,
    /// receiving epoch keys, rule 5). See [`EnvelopeKeys`].
    pub fn envelope_keys<'a>(&'a self, log: &'a MembershipLog) -> EnvelopeKeys<'a> {
        EnvelopeKeys { keyring: self, log }
    }

    /// The epoch and key to seal new envelopes under at the log's head:
    /// `None` while no epoch with a trusted key is in effect (after a
    /// self-removal or a no-op entry started the epoch, until a rotate), or
    /// while the key isn't usable yet.
    pub fn sealing_key(&self, log: &MembershipLog) -> Option<(u64, EpochKey)> {
        let m = log.membership();
        if !m.trusted_epoch {
            return None;
        }
        let current = m.last_valid_epoch?;
        let key = self.envelope_keys(log).epoch_key(current.epoch)?;
        Some((current.epoch, key))
    }

    /// The key history link a new epoch must carry at the log's head: the
    /// last valid epoch and its key. `None` unless the device may act
    /// (rule 5).
    pub fn link(&self, log: &MembershipLog) -> Option<KeyHistoryLink> {
        if !self.ready(log) {
            return None;
        }
        let last = log.membership().last_valid_epoch?;
        let held = self.keys.get(&(last.epoch, last.key_id))?;
        Some(KeyHistoryLink {
            epoch: last.epoch,
            key: Zeroizing::new(*held.key.expose_secret()),
        })
    }

    fn get(&self, epoch: u64, commitment: &Hash32) -> Option<EpochKey> {
        self.keys
            .get(&(epoch, *commitment))
            .map(|h| EpochKey::from_secret_bytes(h.key.expose_secret()))
    }
}

impl LogKeys for Keyring {
    fn body_key(&self, epoch: u64, epoch_key_id: &Hash32) -> Option<EpochKey> {
        self.get(epoch, epoch_key_id)
    }

    fn wrap_fault(&self, entry_hash: &Hash32) -> Option<WrapFault> {
        self.faults.get(entry_hash).copied()
    }

    fn skipped(&self, epoch: u64) -> bool {
        self.skipped.contains(&epoch)
    }
}

/// The epoch keys a device may open and seal envelopes with: the key of an
/// epoch is offered only if the log has reached its anchored head, has
/// verified in sequence and found valid the entry holding this device's
/// first wrap, the entry the key came from, and the entry that started the
/// epoch (with the key's commitment), and, if the chain passed over epochs,
/// the join is confirmed. Other keys are provisional: they decrypt log
/// bodies and nothing else.
pub struct EnvelopeKeys<'a> {
    keyring: &'a Keyring,
    log: &'a MembershipLog,
}

impl EpochKeys for EnvelopeKeys<'_> {
    fn epoch_key(&self, epoch: u64) -> Option<EpochKey> {
        let log = self.log;
        if !self.keyring.ready(log) {
            return None;
        }
        let commitment = log.history().epochs.iter().find_map(|(_, e)| match e {
            Some((n, c)) if *n == epoch => Some(c.0),
            _ => None,
        })?;
        let held = self.keyring.keys.get(&(epoch, commitment))?;
        if held.source >= log.len() {
            return None;
        }
        Some(EpochKey::from_secret_bytes(held.key.expose_secret()))
    }
}

fn has_wrap(entry: &LogEntry, recipient: &KeyId) -> bool {
    entry
        .wraps_bytes
        .as_deref()
        .and_then(|w| crate::entry::wrap_recipients(w).ok())
        .is_some_and(|r| r.contains(recipient))
}

/// Whether `entry` started `epoch` (epoch numbers count every entry with
/// header field 8 set, so one entry in a chain starts each).
fn starts(entry: &LogEntry, epoch: u64) -> bool {
    entry.header.new_epoch && entry.header.body_epoch == epoch
}

/// The key history link of a body: field 11, or field 11 of the action of
/// an execute.
fn key_link(body: &LogBody) -> Option<&KeyHistoryLink> {
    body.key_link
        .as_ref()
        .or_else(|| body.action.as_ref().and_then(|a| a.key_link.as_ref()))
}

/// Where a body that may start an epoch carries its key history link, or
/// `None` if it can't start one: top level for a removal, a rotate and the
/// cancel of a kit recovery; the action for an execute of a removal or a kit
/// replacement.
fn link_slot<'b>(
    body: &'b mut LogBody,
    membership: &Membership,
) -> Option<&'b mut Option<KeyHistoryLink>> {
    match body.entry_type {
        EntryType::Remove | EntryType::Rotate => Some(&mut body.key_link),
        EntryType::Cancel => {
            let recovery = body
                .proposal
                .and_then(|r| membership.proposals.get(&r))
                .is_some_and(|p| p.recovery_target.is_some());
            recovery.then_some(&mut body.key_link)
        }
        EntryType::Execute => body.action.as_mut().and_then(|a| {
            matches!(a.entry_type, EntryType::Remove | EntryType::ReplaceRecovery)
                .then_some(&mut a.key_link)
        }),
        _ => None,
    }
}

/// Why [`build_entry`] built nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildFailure {
    /// The entry would be invalid at the log's head (the signer lacks
    /// permission, or the action is moot); drop it.
    Invalid(Invalid),
    /// This device holds no usable key for the current epoch or for the key
    /// history link.
    NoKey,
    /// This device may not act yet (rule 5): the anchored head isn't
    /// reached, its own addition isn't verified and valid, or a join whose
    /// chain passed over epochs isn't confirmed.
    NotReady,
    /// Encoding, size or a primitive failed.
    Build(BuildError),
}

impl From<Invalid> for BuildFailure {
    fn from(e: Invalid) -> Self {
        BuildFailure::Invalid(e)
    }
}

/// Builds the next entry for `body`, signed by the member device `signer`
/// with `signing_key` (its log signing key, or the recovery key), at the
/// log's head.
///
/// - Nothing is built until the device may act (rule 5), except the
///   genesis entry of a new space.
/// - The key history link, if the body can start an epoch, is always set
///   to the last valid epoch's key at the head, replacing any link the body
///   carried, so a rebuild can't keep a stale one.
/// - The body is re-validated at the head ([`MembershipLog::prepare`]); an
///   error means drop the entry.
/// - An entry starting an epoch gets a fresh key from the operating
///   system's random number generator. It is not stored: once the server
///   has accepted the entry, the signer reads it back from its own wrap.
///   After a lost compare-and-swap, sync and call this again; the entry is
///   rebuilt with another fresh key.
/// - Otherwise the body is sealed under the current epoch's key.
/// - Wraps go to the recipients the log requires, derived from the key.
pub fn build_entry(
    log: &MembershipLog,
    keyring: &Keyring,
    signer: DeviceId,
    signing_key: &SigningKey,
    mut body: LogBody,
) -> Result<LogEntry, BuildFailure> {
    if !log.is_empty() && !keyring.ready(log) {
        return Err(BuildFailure::NotReady);
    }
    if let Some(slot) = link_slot(&mut body, log.membership()) {
        *slot = Some(keyring.link(log).ok_or(BuildFailure::NoKey)?);
    }
    let p = log.prepare(signer, &body)?;
    let key = if p.new_epoch {
        EpochKey::generate().map_err(|e| BuildFailure::Build(BuildError::Crypto(e)))?
    } else {
        let current = log
            .membership()
            .last_valid_epoch
            .ok_or(BuildFailure::NoKey)?;
        keyring
            .get(current.epoch, &current.key_id)
            .ok_or(BuildFailure::NoKey)?
    };
    let wraps = match &p.wrap_keys {
        None => None,
        Some(keys) => {
            let recipients: Vec<_> = keys.iter().map(|(id, k)| (*id, &**k)).collect();
            Some(
                build_wraps(
                    &log.space_id(),
                    p.seq,
                    &p.prev_hash,
                    p.body_epoch,
                    &key,
                    &recipients,
                )
                .map_err(BuildFailure::Build)?,
            )
        }
    };
    let draft = EntryDraft {
        space_id: log.space_id(),
        seq: p.seq,
        prev_hash: p.prev_hash,
        body_epoch: p.body_epoch,
        new_epoch: p.new_epoch,
        ops: p.ops,
        body,
        wraps,
    };
    draft.seal(&key, signing_key).map_err(BuildFailure::Build)
}

/// Whether the space is waiting for a rotate: no epoch with a trusted key is
/// in effect, after a self-removal or after a no-op entry started an epoch.
/// Until one lands, no device seals content, and any remaining author device
/// appends a rotate when it next syncs (or before it uploads).
pub fn needs_rotation(log: &MembershipLog) -> bool {
    !log.is_empty() && !log.membership().trusted_epoch
}

/// The automatic rotate: `Ok(None)` if none is needed (so a rotate that
/// lost a compare-and-swap to another device's rotate, or to any valid entry
/// starting an epoch, is dropped as moot), otherwise the rotate entry.
pub fn rotate_if_needed(
    log: &MembershipLog,
    keyring: &Keyring,
    signer: DeviceId,
    signing_key: &SigningKey,
) -> Result<Option<LogEntry>, BuildFailure> {
    if !needs_rotation(log) {
        return Ok(None);
    }
    build_entry(
        log,
        keyring,
        signer,
        signing_key,
        LogBody::new(EntryType::Rotate),
    )
    .map(Some)
}
