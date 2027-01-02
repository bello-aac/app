// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The store's tables and the typed records in them.
//!
//! | Id | Table | Natural key | Group | Value |
//! | --- | --- | --- | --- | --- |
//! | 1 | space keys | none | none | the `WrappedSpaceKeys` record (wire format 4.6) |
//! | 2 | log entry | u64(seq) | none | the entry's wire encoding |
//! | 3 | join record | none | none | u64(head seq) \|\| verdict digest (32) |
//! | 4 | envelope | envelope hash (32) | document id | the envelope's wire encoding |
//! | 5 | envelope status | envelope hash (32) | document id | u8(status) |
//! | 6 | sealed | document id | none | the sealed version vector (Loro encoding) |
//! | 7 | outbox | u64(device seq) | document id | envelope hash (32) \|\| spans \|\| bytes(plaintext) \|\| bytes(envelope) |
//! | 8 | device seq | none | none | u64(last device seq used) |
//! | 9 | own change | document id \|\| u64(peer) \|\| u32(start) | document id | u32(end) \|\| bytes(updates) |
//! | 10 | orphans | document id | none | u32(count) \|\| bytes(updates) per orphan |
//! | 11 | learned fault | envelope hash (32) | document id | the fault (below) |
//! | 12 | session | document id | none | u64(session) \|\| u8(0 open, 1 clean) |
//!
//! Spans are `u32(count) || (u64(peer) || u32(start) || u32(end))*`.
//! Table id `0xFFFF` is reserved for the insecure test key wrappers.

use std::collections::BTreeMap;

use bello_core::keys::WrappedSpaceKeys;
use bello_crypto::EnvelopeHash;
use bello_log::epochs::JoinRecord;
use bello_model::peer::{Session, first_usable_session};
use bello_model::replica::{Hostile, Quarantine, Status};
use bello_model::{DeviceKeyId, DocumentId, StateError};
use loro::{IdSpan, VersionVector};
use zeroize::Zeroizing;

use crate::codec::{Reader, Writer};
use crate::crypt::Opened;
use crate::error::{Result, StoreError};
use crate::store::LocalStore;

/// The logical tables. The id is part of every record's key derivation and
/// associated data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub(crate) enum Table {
    SpaceKeys = 1,
    LogEntry = 2,
    JoinRecord = 3,
    Envelope = 4,
    EnvelopeStatus = 5,
    Sealed = 6,
    Outbox = 7,
    DeviceSeq = 8,
    OwnChange = 9,
    Orphans = 10,
    LearnedFault = 11,
    Session = 12,
}

impl Table {
    pub(crate) fn id(self) -> u16 {
        self as u16
    }
}

const SESSION_OPEN: u8 = 0;
const SESSION_CLEAN: u8 = 1;

/// The Loro version whose panics a stored [`Hostile::Panicked`] fault
/// records. A panic is a Loro bug, so after an upgrade the envelope is
/// tried again (data model, peer binding check 5).
const LORO_VERSION: &str = bello_model::crdt::LORO_VERSION;

/// What became of an envelope in its document's replica, as last stored.
/// The replica's statuses are recomputed from the envelopes on every
/// rebuild; this is a summary for showing state before that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EnvelopeStatus {
    /// Received, not yet given to a replica.
    Received = 0,
    /// In the working copy.
    Applied = 1,
    /// A duplicate of another envelope.
    Duplicate = 2,
    /// Waiting for changes it depends on.
    Held = 3,
    /// Failed a check.
    Quarantined = 4,
    /// Depends on quarantined changes.
    DependentQuarantined = 5,
}

impl EnvelopeStatus {
    fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            0 => EnvelopeStatus::Received,
            1 => EnvelopeStatus::Applied,
            2 => EnvelopeStatus::Duplicate,
            3 => EnvelopeStatus::Held,
            4 => EnvelopeStatus::Quarantined,
            5 => EnvelopeStatus::DependentQuarantined,
            _ => return Err(StoreError::Malformed("envelope status")),
        })
    }
}

impl From<&Status> for EnvelopeStatus {
    fn from(s: &Status) -> Self {
        match s {
            Status::Applied => EnvelopeStatus::Applied,
            Status::Duplicate { .. } => EnvelopeStatus::Duplicate,
            Status::Held { .. } => EnvelopeStatus::Held,
            Status::Quarantined(_) => EnvelopeStatus::Quarantined,
            Status::DependentQuarantined { .. } => EnvelopeStatus::DependentQuarantined,
        }
    }
}

/// One of this device's own envelopes, sealed and stored before upload.
pub struct SealedChange {
    /// Its device seq.
    pub device_seq: u64,
    /// The sealed envelope, to upload.
    pub envelope: Vec<u8>,
    /// The change payload's encoding, for a re-seal after a stale-epoch
    /// rejection and for "re-apply my changes".
    pub plaintext: Zeroizing<Vec<u8>>,
    /// The ID spans of this device's changes it covers
    /// ([`bello_model::outbox::Outgoing::spans`]).
    pub spans: Vec<IdSpan>,
}

impl core::fmt::Debug for SealedChange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealedChange")
            .field("device_seq", &self.device_seq)
            .field("spans", &self.spans)
            .finish_non_exhaustive()
    }
}

/// An outbox entry as stored.
pub struct OutboxEntry {
    /// The document.
    pub document: DocumentId,
    /// The envelope's hash.
    pub envelope_hash: EnvelopeHash,
    /// The envelope and what it covers.
    pub change: SealedChange,
}

impl core::fmt::Debug for OutboxEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OutboxEntry")
            .field("document", &self.document)
            .field("envelope_hash", &self.envelope_hash)
            .field("change", &self.change)
            .finish()
    }
}

/// One of this device's own commits, stored as Loro updates before it is
/// exported (data model, "How the core uses Loro": each local commit is
/// persisted durably before it is exported).
pub struct OwnChange {
    /// The commit's ID span, on one of this device's peers.
    pub span: IdSpan,
    /// `ExportMode::updates_in_range` over the span.
    pub updates: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for OwnChange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OwnChange")
            .field("span", &self.span)
            .field("updates_len", &self.updates.len())
            .finish()
    }
}

fn write_spans(w: &mut Writer, spans: &[IdSpan]) -> Result<()> {
    w.u32(u32::try_from(spans.len()).map_err(|_| StoreError::Conflict("too many spans"))?);
    for s in spans {
        w.u64(s.peer)
            .u32(counter(s.counter.start)?)
            .u32(counter(s.counter.end)?);
    }
    Ok(())
}

fn read_spans(r: &mut Reader<'_>) -> Result<Vec<IdSpan>> {
    let n = r.u32()?;
    let mut spans = Vec::new();
    for _ in 0..n {
        let peer = r.u64()?;
        let start = read_counter(r)?;
        let end = read_counter(r)?;
        spans.push(IdSpan::new(peer, start, end));
    }
    Ok(spans)
}

/// Loro counters are `i32` and never negative.
fn counter(c: i32) -> Result<u32> {
    u32::try_from(c).map_err(|_| StoreError::Conflict("negative counter"))
}

fn read_counter(r: &mut Reader<'_>) -> Result<i32> {
    i32::try_from(r.u32()?).map_err(|_| StoreError::Malformed("counter"))
}

fn envelope_hash(key: &[u8]) -> Result<EnvelopeHash> {
    Ok(EnvelopeHash(
        key.try_into()
            .map_err(|_| StoreError::Malformed("envelope hash"))?,
    ))
}

fn document_id(bytes: &[u8]) -> Result<DocumentId> {
    Ok(DocumentId(
        bytes
            .try_into()
            .map_err(|_| StoreError::Malformed("document id"))?,
    ))
}

fn own_change_key(document: &DocumentId, span: &IdSpan) -> Result<Vec<u8>> {
    let mut key = Vec::with_capacity(28);
    key.extend_from_slice(&document.0);
    key.extend_from_slice(&span.peer.to_be_bytes());
    key.extend_from_slice(&counter(span.counter.start)?.to_be_bytes());
    Ok(key)
}

fn decode_own_change(o: &Opened) -> Result<OwnChange> {
    let mut k = Reader::new(&o.key);
    let _document: [u8; 16] = k.fixed()?;
    let peer = k.u64()?;
    let start = read_counter(&mut k)?;
    k.finish()?;
    let mut r = Reader::new(&o.value);
    let end = read_counter(&mut r)?;
    let updates = Zeroizing::new(r.bytes()?.to_vec());
    r.finish()?;
    Ok(OwnChange {
        span: IdSpan::new(peer, start, end),
        updates,
    })
}

fn encode_fault(fault: &Quarantine) -> Result<Zeroizing<Vec<u8>>> {
    let mut w = Writer::new();
    match fault {
        Quarantine::Peers => w.u8(1),
        Quarantine::UndeclaredDependency => w.u8(2),
        Quarantine::Hostile(Hostile::Loro(msg)) => w.u8(3).bytes(msg.as_bytes()),
        Quarantine::Hostile(Hostile::Panicked) => w.u8(4).bytes(LORO_VERSION.as_bytes()),
        Quarantine::Hostile(Hostile::NotUpdates) => w.u8(5),
        Quarantine::Hostile(Hostile::Empty) => w.u8(6),
        // By the error's stable code (data model vector files).
        Quarantine::Roots(e) => w.u8(7).bytes(e.code().as_bytes()),
        // Faults of the payload alone (checks 1 and 2 before importing) and
        // overlaps (check 4) are found again from the envelopes.
        _ => return Err(StoreError::Conflict("not a fault found on import")),
    };
    Ok(w.finish())
}

/// Every state error a root check can report, found by its code.
const STATE_ERRORS: [StateError; 6] = [
    StateError::NegativeI64,
    StateError::Double,
    StateError::UnsupportedContainer,
    StateError::TooDeep,
    StateError::UnknownRoot,
    StateError::RootKind,
];

/// Decodes a stored fault; `None` for a panic recorded under another Loro
/// version, which is tried again.
fn decode_fault(bytes: &[u8]) -> Result<Option<Quarantine>> {
    let mut r = Reader::new(bytes);
    let fault = match r.u8()? {
        1 => Quarantine::Peers,
        2 => Quarantine::UndeclaredDependency,
        3 => Quarantine::Hostile(Hostile::Loro(
            String::from_utf8(r.bytes()?.to_vec())
                .map_err(|_| StoreError::Malformed("fault message"))?,
        )),
        4 => {
            let version = r.bytes()?;
            r.finish()?;
            if version != LORO_VERSION.as_bytes() {
                return Ok(None);
            }
            return Ok(Some(Quarantine::Hostile(Hostile::Panicked)));
        }
        5 => Quarantine::Hostile(Hostile::NotUpdates),
        6 => Quarantine::Hostile(Hostile::Empty),
        7 => {
            let code = r.bytes()?;
            Quarantine::Roots(
                STATE_ERRORS
                    .into_iter()
                    .find(|e| e.code().as_bytes() == code)
                    .ok_or(StoreError::Malformed("fault"))?,
            )
        }
        _ => return Err(StoreError::Malformed("fault")),
    };
    r.finish()?;
    Ok(Some(fault))
}

fn decode_outbox(key: &[u8], group: Option<&[u8]>, value: &[u8]) -> Result<OutboxEntry> {
    let device_seq = u64::from_be_bytes(
        key.try_into()
            .map_err(|_| StoreError::Malformed("device seq"))?,
    );
    let document = document_id(group.ok_or(StoreError::Malformed("outbox group"))?)?;
    let mut r = Reader::new(value);
    let envelope_hash = EnvelopeHash(r.fixed()?);
    let spans = read_spans(&mut r)?;
    let plaintext = Zeroizing::new(r.bytes()?.to_vec());
    let envelope = r.bytes()?.to_vec();
    r.finish()?;
    Ok(OutboxEntry {
        document,
        envelope_hash,
        change: SealedChange {
            device_seq,
            envelope,
            plaintext,
            spans,
        },
    })
}

fn encode_outbox(
    envelope_hash: &EnvelopeHash,
    change: &SealedChange,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut w = Writer::new();
    w.fixed(&envelope_hash.0);
    write_spans(&mut w, &change.spans)?;
    w.bytes(&change.plaintext).bytes(&change.envelope);
    Ok(w.finish())
}

fn decode_u64(value: &[u8]) -> Result<u64> {
    let mut r = Reader::new(value);
    let v = r.u64()?;
    r.finish()?;
    Ok(v)
}

impl LocalStore {
    // ----- Keys -----

    /// Stores this device's wrapped keys for the space. The record must be
    /// for this store's space.
    pub fn set_space_keys(&mut self, keys: &WrappedSpaceKeys) -> Result<()> {
        if *keys.space_id() != self.space() {
            return Err(StoreError::Conflict("keys for another space"));
        }
        let bytes = Zeroizing::new(keys.to_bytes());
        self.write(|tx| tx.put(Table::SpaceKeys, &[], None, &bytes))
    }

    /// This device's wrapped keys for the space, if stored.
    pub fn space_keys(&self) -> Result<Option<WrappedSpaceKeys>> {
        self.get(Table::SpaceKeys, &[])?
            .map(|o| {
                WrappedSpaceKeys::from_bytes(&o.value)
                    .map_err(|_| StoreError::Malformed("space keys"))
            })
            .transpose()
    }

    // ----- Membership log -----

    /// Stores log entries by seq, as their wire encodings (replacing any
    /// stored at the same seq).
    pub fn put_log_entries<'a>(
        &mut self,
        entries: impl IntoIterator<Item = (u64, &'a [u8])>,
    ) -> Result<()> {
        let entries: Vec<(u64, &[u8])> = entries.into_iter().collect();
        self.write(|tx| {
            for (seq, bytes) in entries {
                tx.put(Table::LogEntry, &seq.to_be_bytes(), None, bytes)?;
            }
            Ok(())
        })
    }

    /// Every stored log entry, by seq.
    pub fn log_entries(&self) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut out: Vec<(u64, Vec<u8>)> = self
            .scan(Table::LogEntry)?
            .into_iter()
            .map(|o| Ok((decode_u64(&o.key)?, o.value.to_vec())))
            .collect::<Result<_>>()?;
        out.sort_by_key(|(seq, _)| *seq);
        Ok(out)
    }

    /// Forgets the verified log and the join record: after a failed join
    /// the device verifies the log afresh (encryption.md, receiving epoch
    /// keys, rule 5).
    pub fn clear_log(&mut self) -> Result<()> {
        self.write(|tx| {
            tx.delete_table(Table::LogEntry)?;
            tx.delete(Table::JoinRecord, &[])
        })
    }

    /// Stores this device's join confirmation (encryption.md, receiving
    /// epoch keys, rule 7), to give back to
    /// `bello_log::Keyring::restore_confirmation` before replaying the log
    /// after a restart.
    pub fn set_join_record(&mut self, record: &JoinRecord) -> Result<()> {
        let mut w = Writer::new();
        w.u64(record.head_seq).fixed(&record.digest);
        let value = w.finish();
        self.write(|tx| tx.put(Table::JoinRecord, &[], None, &value))
    }

    /// The stored join confirmation, if any.
    pub fn join_record(&self) -> Result<Option<JoinRecord>> {
        self.get(Table::JoinRecord, &[])?
            .map(|o| {
                let mut r = Reader::new(&o.value);
                let head_seq = r.u64()?;
                let digest = r.fixed()?;
                r.finish()?;
                Ok(JoinRecord { head_seq, digest })
            })
            .transpose()
    }

    // ----- Envelopes -----

    /// Stores received envelopes of `document` by hash (computed here),
    /// with the status [`EnvelopeStatus::Received`] unless one is stored.
    /// Returns their hashes.
    pub fn put_envelopes<'a>(
        &mut self,
        document: &DocumentId,
        envelopes: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Vec<EnvelopeHash>> {
        let envelopes: Vec<&[u8]> = envelopes.into_iter().collect();
        self.write(|tx| {
            let mut hashes = Vec::with_capacity(envelopes.len());
            for bytes in envelopes {
                let hash = bello_crypto::hash::envelope_hash(bytes);
                tx.put(Table::Envelope, &hash.0, Some(&document.0), bytes)?;
                if tx.get(Table::EnvelopeStatus, &hash.0)?.is_none() {
                    tx.put(
                        Table::EnvelopeStatus,
                        &hash.0,
                        Some(&document.0),
                        &[EnvelopeStatus::Received as u8],
                    )?;
                }
                hashes.push(hash);
            }
            Ok(hashes)
        })
    }

    /// The stored envelopes of `document`, by hash.
    pub fn envelopes(&self, document: &DocumentId) -> Result<BTreeMap<EnvelopeHash, Vec<u8>>> {
        self.scan_group(Table::Envelope, &document.0)?
            .into_iter()
            .map(|o| Ok((envelope_hash(&o.key)?, o.value.to_vec())))
            .collect()
    }

    /// Sets the stored status of envelopes of `document`.
    pub fn set_statuses(
        &mut self,
        document: &DocumentId,
        statuses: impl IntoIterator<Item = (EnvelopeHash, EnvelopeStatus)>,
    ) -> Result<()> {
        let statuses: Vec<_> = statuses.into_iter().collect();
        self.write(|tx| {
            for (hash, status) in statuses {
                tx.put(
                    Table::EnvelopeStatus,
                    &hash.0,
                    Some(&document.0),
                    &[status as u8],
                )?;
            }
            Ok(())
        })
    }

    /// The stored statuses of `document`'s envelopes.
    pub fn statuses(
        &self,
        document: &DocumentId,
    ) -> Result<BTreeMap<EnvelopeHash, EnvelopeStatus>> {
        self.scan_group(Table::EnvelopeStatus, &document.0)?
            .into_iter()
            .map(|o| {
                let [v] = o.value.as_slice() else {
                    return Err(StoreError::Malformed("envelope status"));
                };
                Ok((envelope_hash(&o.key)?, EnvelopeStatus::from_u8(*v)?))
            })
            .collect()
    }

    /// Removes envelopes with their statuses and learned faults (local
    /// compaction; data model, "Snapshots").
    pub fn remove_envelopes(&mut self, hashes: &[EnvelopeHash]) -> Result<()> {
        self.write(|tx| {
            for h in hashes {
                tx.delete(Table::Envelope, &h.0)?;
                tx.delete(Table::EnvelopeStatus, &h.0)?;
                tx.delete(Table::LearnedFault, &h.0)?;
            }
            Ok(())
        })
    }

    // ----- Faults learned on import -----

    /// Stores faults a replica found while importing envelopes of
    /// `document` (data model peer binding checks 2, 5 and 6), so a restart
    /// needn't import hostile envelopes again. Only those kinds are
    /// accepted: other quarantines are found again from the payload or the
    /// other envelopes.
    pub fn put_learned_faults<'a>(
        &mut self,
        document: &DocumentId,
        faults: impl IntoIterator<Item = (EnvelopeHash, &'a Quarantine)>,
    ) -> Result<()> {
        let faults: Vec<(EnvelopeHash, Zeroizing<Vec<u8>>)> = faults
            .into_iter()
            .map(|(h, q)| Ok((h, encode_fault(q)?)))
            .collect::<Result<_>>()?;
        self.write(|tx| {
            for (hash, value) in faults {
                tx.put(Table::LearnedFault, &hash.0, Some(&document.0), &value)?;
            }
            Ok(())
        })
    }

    /// The stored faults of `document`'s envelopes. A Loro panic recorded
    /// under another Loro version is left out, so the envelope is tried
    /// again after an upgrade.
    pub fn learned_faults(
        &self,
        document: &DocumentId,
    ) -> Result<BTreeMap<EnvelopeHash, Quarantine>> {
        let mut out = BTreeMap::new();
        for o in self.scan_group(Table::LearnedFault, &document.0)? {
            if let Some(fault) = decode_fault(&o.value)? {
                out.insert(envelope_hash(&o.key)?, fault);
            }
        }
        Ok(out)
    }

    // ----- Own changes, the outbox and device seqs -----

    /// Stores this device's own commits of `document`, before they are
    /// exported. Call it after each local commit.
    pub fn put_own_changes(&mut self, document: &DocumentId, changes: &[OwnChange]) -> Result<()> {
        self.write(|tx| {
            for c in changes {
                let mut w = Writer::new();
                w.u32(counter(c.span.counter.end)?).bytes(&c.updates);
                tx.put(
                    Table::OwnChange,
                    &own_change_key(document, &c.span)?,
                    Some(&document.0),
                    &w.finish(),
                )?;
            }
            Ok(())
        })
    }

    /// This device's stored own commits of `document` that aren't sealed
    /// yet, by peer and counter.
    pub fn own_changes(&self, document: &DocumentId) -> Result<Vec<OwnChange>> {
        let mut out: Vec<OwnChange> = self
            .scan_group(Table::OwnChange, &document.0)?
            .iter()
            .map(decode_own_change)
            .collect::<Result<_>>()?;
        out.sort_by_key(|c| (c.span.peer, c.span.counter.start));
        Ok(out)
    }

    /// The device seq the next sealed envelope takes: one more than the
    /// last one recorded, starting at 1.
    pub fn next_device_seq(&self) -> Result<u64> {
        let last = match self.get(Table::DeviceSeq, &[])? {
            Some(o) => decode_u64(&o.value)?,
            None => 0,
        };
        last.checked_add(1)
            .ok_or(StoreError::Conflict("device seqs exhausted"))
    }

    /// The sealed version vector of `document`: what this device has sealed
    /// of its own changes (empty if nothing).
    pub fn sealed(&self, document: &DocumentId) -> Result<VersionVector> {
        match self.get(Table::Sealed, &document.0)? {
            Some(o) => {
                VersionVector::decode(&o.value).map_err(|_| StoreError::Malformed("version vector"))
            }
            None => Ok(VersionVector::new()),
        }
    }

    /// Records sealed envelopes of `document` before upload, atomically
    /// (data model, "Change payload", persistence): each envelope with its
    /// plaintext, device seq and spans goes into the outbox, the sealed
    /// version vector becomes `sealed`, the last device seq advances, and
    /// own commits the new vector covers are dropped. Either all of it is
    /// stored or none, so a crash never seals a span twice under different
    /// device seqs.
    ///
    /// The device seqs must run on from [`next_device_seq`](Self::next_device_seq)
    /// without a gap, and `sealed` must cover the stored vector; otherwise
    /// [`StoreError::Conflict`] and nothing is written. Returns the
    /// envelopes' hashes.
    pub fn record_seal(
        &mut self,
        document: &DocumentId,
        sealed: &VersionVector,
        changes: &[SealedChange],
    ) -> Result<Vec<EnvelopeHash>> {
        let first = self.next_device_seq()?;
        let old = self.sealed(document)?;
        for (i, c) in changes.iter().enumerate() {
            if Some(c.device_seq) != first.checked_add(i as u64) {
                return Err(StoreError::Conflict("device seqs must follow the last one"));
            }
        }
        if old
            .iter()
            .any(|(peer, end)| sealed.get(peer).copied().unwrap_or(0) < *end)
        {
            return Err(StoreError::Conflict(
                "the sealed version vector can't shrink",
            ));
        }
        let sealed_bytes = sealed.encode();
        self.write(|tx| {
            let mut hashes = Vec::with_capacity(changes.len());
            for c in changes {
                let hash = bello_crypto::hash::envelope_hash(&c.envelope);
                tx.put(
                    Table::Outbox,
                    &c.device_seq.to_be_bytes(),
                    Some(&document.0),
                    &encode_outbox(&hash, c)?,
                )?;
                hashes.push(hash);
            }
            tx.put(Table::Sealed, &document.0, None, &sealed_bytes)?;
            if let Some(last) = changes.last() {
                tx.put(Table::DeviceSeq, &[], None, &last.device_seq.to_be_bytes())?;
            }
            let own: Vec<OwnChange> = tx
                .scan_group(Table::OwnChange, &document.0)?
                .iter()
                .map(decode_own_change)
                .collect::<Result<_>>()?;
            for o in &own {
                let covered = sealed.get(&o.span.peer).copied().unwrap_or(0);
                if o.span.counter.end <= covered {
                    tx.delete(Table::OwnChange, &own_change_key(document, &o.span)?)?;
                }
            }
            Ok(hashes)
        })
    }

    /// Replaces the envelope of the outbox entry with `device_seq` after a
    /// re-seal (a stale-epoch rejection), keeping its plaintext, spans and
    /// device seq. Returns the new envelope's hash.
    pub fn reseal(&mut self, device_seq: u64, envelope: Vec<u8>) -> Result<EnvelopeHash> {
        self.write(|tx| {
            let o = tx
                .get(Table::Outbox, &device_seq.to_be_bytes())?
                .ok_or(StoreError::Conflict("no outbox entry with that device seq"))?;
            let group = o.group.as_deref().map(|g| g.to_vec());
            let mut entry = decode_outbox(&o.key, group.as_deref(), &o.value)?;
            entry.change.envelope = envelope;
            let hash = bello_crypto::hash::envelope_hash(&entry.change.envelope);
            tx.put(
                Table::Outbox,
                &device_seq.to_be_bytes(),
                Some(&entry.document.0),
                &encode_outbox(&hash, &entry.change)?,
            )?;
            Ok(hash)
        })
    }

    /// The outbox entries of `document`, by device seq.
    pub fn outbox(&self, document: &DocumentId) -> Result<Vec<OutboxEntry>> {
        let mut out: Vec<OutboxEntry> = self
            .scan_group(Table::Outbox, &document.0)?
            .into_iter()
            .map(|o| decode_outbox(&o.key, o.group.as_deref().map(|g| g.as_slice()), &o.value))
            .collect::<Result<_>>()?;
        out.sort_by_key(|e| e.change.device_seq);
        Ok(out)
    }

    /// Removes outbox entries, for example once their envelopes are
    /// accepted and applied.
    pub fn remove_outbox(&mut self, device_seqs: &[u64]) -> Result<()> {
        self.write(|tx| {
            for seq in device_seqs {
                tx.delete(Table::Outbox, &seq.to_be_bytes())?;
            }
            Ok(())
        })
    }

    // ----- Replica state -----

    /// Replaces the stored orphaned own changes of `document`: own changes
    /// whose dependency no accepted envelope provides any more, as update
    /// bytes (data model, "Building a document from accepted envelopes").
    pub fn set_orphans(&mut self, document: &DocumentId, orphans: &[Vec<u8>]) -> Result<()> {
        let mut w = Writer::new();
        w.u32(u32::try_from(orphans.len()).map_err(|_| StoreError::Conflict("too many orphans"))?);
        for o in orphans {
            w.bytes(o);
        }
        let value = w.finish();
        self.write(|tx| {
            if orphans.is_empty() {
                tx.delete(Table::Orphans, &document.0)
            } else {
                tx.put(Table::Orphans, &document.0, None, &value)
            }
        })
    }

    /// The stored orphaned own changes of `document`.
    pub fn orphans(&self, document: &DocumentId) -> Result<Vec<Zeroizing<Vec<u8>>>> {
        let Some(o) = self.get(Table::Orphans, &document.0)? else {
            return Ok(Vec::new());
        };
        let mut r = Reader::new(&o.value);
        let n = r.u32()?;
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(Zeroizing::new(r.bytes()?.to_vec()));
        }
        r.finish()?;
        Ok(out)
    }

    // ----- Sessions -----

    /// Starts writing to `document`: reuses the last session if the store
    /// recorded a clean shutdown, otherwise moves to the next one, then
    /// skips sessions whose peer id is reserved (data model, "Peer binding
    /// and attribution"). The session is recorded as open, durably, before
    /// this returns, so it is persisted before the first commit.
    pub fn begin_session(
        &mut self,
        document: &DocumentId,
        device: &DeviceKeyId,
    ) -> Result<Session> {
        let from = match self.session_record(document)? {
            None => 0,
            Some((session, SESSION_CLEAN)) => session,
            Some((session, _)) => session
                .checked_add(1)
                .ok_or(StoreError::SessionsExhausted(*document))?,
        };
        let space = bello_model::SpaceId(self.space().0);
        let (session, peer) = first_usable_session(&space, document, device, from);
        self.write_session(document, session, SESSION_OPEN)?;
        Ok(Session { session, peer })
    }

    /// Records a clean shutdown of `document`'s session. Call only after
    /// every commit of the session is stored; the next
    /// [`begin_session`](Self::begin_session) then reuses it. Fails with
    /// [`StoreError::NotOpen`] unless the record holds this session, open.
    pub fn end_session(&mut self, document: &DocumentId, session: &Session) -> Result<()> {
        match self.session_record(document)? {
            Some((s, SESSION_OPEN)) if s == session.session => {
                self.write_session(document, session.session, SESSION_CLEAN)
            }
            _ => Err(StoreError::NotOpen(*document)),
        }
    }

    fn session_record(&self, document: &DocumentId) -> Result<Option<(u64, u8)>> {
        self.get(Table::Session, &document.0)?
            .map(|o| {
                let mut r = Reader::new(&o.value);
                let session = r.u64()?;
                let state = r.u8()?;
                r.finish()?;
                if state != SESSION_OPEN && state != SESSION_CLEAN {
                    return Err(StoreError::Malformed("session state"));
                }
                Ok((session, state))
            })
            .transpose()
    }

    fn write_session(&mut self, document: &DocumentId, session: u64, state: u8) -> Result<()> {
        let mut w = Writer::new();
        w.u64(session).u8(state);
        let value = w.finish();
        self.write(|tx| tx.put(Table::Session, &document.0, None, &value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn faults_round_trip() {
        let faults = [
            Quarantine::Peers,
            Quarantine::UndeclaredDependency,
            Quarantine::Hostile(Hostile::Loro("bad blob".into())),
            Quarantine::Hostile(Hostile::Panicked),
            Quarantine::Hostile(Hostile::NotUpdates),
            Quarantine::Hostile(Hostile::Empty),
            Quarantine::Roots(StateError::NegativeI64),
            Quarantine::Roots(StateError::Double),
            Quarantine::Roots(StateError::UnsupportedContainer),
            Quarantine::Roots(StateError::TooDeep),
            Quarantine::Roots(StateError::UnknownRoot),
            Quarantine::Roots(StateError::RootKind),
        ];
        for f in faults {
            let bytes = encode_fault(&f).unwrap();
            assert_eq!(decode_fault(&bytes).unwrap(), Some(f));
        }
        assert!(matches!(
            encode_fault(&Quarantine::ReservedSession(3)),
            Err(StoreError::Conflict(_))
        ));
    }

    #[test]
    fn a_panic_under_another_loro_version_is_tried_again() {
        let mut w = Writer::new();
        w.u8(4).bytes(b"0.0.1");
        assert_eq!(decode_fault(&w.finish()).unwrap(), None);
    }
}
