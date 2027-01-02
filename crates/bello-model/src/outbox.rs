// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sealing a device's own draft commits into change envelopes (data model,
//! "Change payload" and "How the core uses Loro").
//!
//! At upload time a device seals every local change of a document it hasn't
//! yet sealed, in one or more envelopes. [`plan`] finds the unsealed ID
//! spans on the device's own peers and groups them into [`Outgoing`]
//! payloads; [`seal_change`] seals one into an envelope with
//! `bello-envelope`.
//!
//! **Whole commits.** An envelope never splits a commit. Loro stores a
//! commit as one or more consecutive changes with the same commit message
//! (the action record), and the core disables change merging, so a run of
//! consecutive own changes with the same message is one commit or several
//! identical actions in a row. [`plan`] keeps each such run in one envelope.
//! Only a run larger than the [budget](MAX_PAYLOAD_UPDATES) on its own,
//! which takes several identical actions of about a mebibyte each in a row,
//! is split between changes.
//!
//! **Size.** Each payload's updates are at most [`MAX_PAYLOAD_UPDATES`]
//! (3 MiB), so the padded, sealed envelope stays under the wire format's
//! 4 MiB limit ("Envelope sizes"). A commit is at most 1 MiB.
//!
//! **Persistence.** [`Outgoing::sealed`] is the sealed version vector after
//! the payload. The caller persists it together with the plaintext and its
//! device seq, atomically, before upload, so a crash never seals a span
//! twice under different device seqs (which receivers would treat as
//! equivocation) and a re-seal reuses the same plaintext.

use bello_crypto::kdf::EpochKey;
use bello_crypto::sign::SigningKey;
use bello_envelope::{Envelope, Kind, SealError, SealParams};
use loro::{ExportMode, ID, IdSpan, LoroDoc, VersionVector};

use crate::change::{ChangePayload, MAX_SESSIONS};
use crate::deep::DocumentType;
use crate::ids::{DeviceKeyId, DocumentId, SpaceId};
use crate::peer::{PeerId, derive_peer, is_reserved};
use crate::space::Directory;

/// The most update bytes one change payload carries.
pub const MAX_PAYLOAD_UPDATES: usize = 3 * 1024 * 1024;

/// One of this device's sessions for a document, with its peer id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OwnSession {
    /// The session number.
    pub session: u64,
    /// Its derived peer id.
    pub peer: PeerId,
}

/// This device's sessions for `document` from 0 through `through` (the
/// current session), skipping sessions whose peer is reserved: every peer
/// the device may have written the document under.
pub fn own_sessions(
    space: &SpaceId,
    document: &DocumentId,
    device: &DeviceKeyId,
    through: u64,
) -> Vec<OwnSession> {
    (0..=through)
        .filter_map(|session| {
            let peer = derive_peer(space, document, device, session);
            (!is_reserved(peer)).then_some(OwnSession {
                session,
                peer: PeerId(peer),
            })
        })
        .collect()
}

/// A change payload ready to seal, with the spans it covers.
#[derive(Clone, Debug)]
pub struct Outgoing {
    /// The payload.
    pub payload: ChangePayload,
    /// The ID spans its updates cover, by session then counter.
    pub spans: Vec<IdSpan>,
    /// The sealed version vector once this payload and every earlier one
    /// from the same [`plan`] are sealed.
    pub sealed: VersionVector,
}

/// A run of consecutive own changes with one commit message: one commit or
/// several identical ones, never split unless larger than the budget.
struct Unit {
    session: u64,
    span: IdSpan,
    bytes: usize,
}

/// The unsealed changes of `doc` on the peers of `sessions`, grouped into
/// payloads of whole commits of at most [`MAX_PAYLOAD_UPDATES`] each, in
/// session and counter order. `sealed` is what earlier payloads covered
/// (peers absent from it have sealed nothing).
pub fn plan(
    doc: &LoroDoc,
    doc_type: DocumentType,
    sessions: &[OwnSession],
    sealed: &VersionVector,
) -> Vec<Outgoing> {
    plan_with_budget(doc, doc_type, sessions, sealed, MAX_PAYLOAD_UPDATES)
}

/// [`plan`] with another budget, so tests can exercise splitting.
pub fn plan_with_budget(
    doc: &LoroDoc,
    doc_type: DocumentType,
    sessions: &[OwnSession],
    sealed: &VersionVector,
    budget: usize,
) -> Vec<Outgoing> {
    let mut sessions = sessions.to_vec();
    sessions.sort();
    sessions.dedup();
    let vv = doc.oplog_vv();
    let mut units: Vec<Unit> = Vec::new();
    for s in &sessions {
        let peer = s.peer.get();
        let end = vv.get(&peer).copied().unwrap_or(0);
        let mut counter = sealed.get(&peer).copied().unwrap_or(0);
        let mut last_message: Option<String> = None;
        while counter < end {
            let Some(change) = doc.get_change(ID::new(peer, counter)) else {
                break;
            };
            let next = (change.id.counter + change.len as i32).min(end);
            let message = change.message().to_string();
            match units.last_mut() {
                Some(u) if u.session == s.session && last_message.as_ref() == Some(&message) => {
                    u.span.counter.end = next;
                }
                _ => units.push(Unit {
                    session: s.session,
                    span: IdSpan::new(peer, counter, next),
                    bytes: 0,
                }),
            }
            last_message = Some(message);
            counter = next;
        }
    }
    let export = |spans: Vec<IdSpan>| {
        doc.export(ExportMode::updates_in_range(spans))
            .expect("exporting own spans of a valid document")
    };
    // Split any run too large on its own between its changes.
    let mut sized = Vec::with_capacity(units.len());
    for mut u in units {
        u.bytes = export(vec![u.span]).len();
        if u.bytes <= budget {
            sized.push(u);
            continue;
        }
        let peer = u.span.peer;
        let mut counter = u.span.counter.start;
        while counter < u.span.counter.end {
            let change = doc
                .get_change(ID::new(peer, counter))
                .expect("the run's changes are in the log");
            let next = (change.id.counter + change.len as i32).min(u.span.counter.end);
            let span = IdSpan::new(peer, counter, next);
            sized.push(Unit {
                session: u.session,
                span,
                bytes: export(vec![span]).len(),
            });
            counter = next;
        }
    }

    let mut out = Vec::new();
    let mut covered = sealed.clone();
    let mut i = 0;
    while i < sized.len() {
        // Greedy by the units' own sizes, then confirmed by exporting.
        let mut j = i;
        let mut total = 0;
        let mut sessions_used: Vec<u64> = Vec::new();
        while j < sized.len() {
            let u = &sized[j];
            let new_session = !sessions_used.contains(&u.session);
            if j > i
                && (total + u.bytes > budget
                    || (new_session && sessions_used.len() >= MAX_SESSIONS))
            {
                break;
            }
            total += u.bytes;
            if new_session {
                sessions_used.push(u.session);
            }
            j += 1;
        }
        let (spans, updates) = loop {
            let spans = merge_spans(&sized[i..j]);
            let updates = export(spans.clone());
            if updates.len() <= budget || j == i + 1 {
                break (spans, updates);
            }
            j -= 1;
        };
        for u in &sized[i..j] {
            covered.set_end(ID::new(u.span.peer, u.span.counter.end));
        }
        let mut sessions: Vec<u64> = sized[i..j].iter().map(|u| u.session).collect();
        sessions.sort_unstable();
        sessions.dedup();
        out.push(Outgoing {
            payload: ChangePayload {
                doc_type,
                sessions,
                updates,
            },
            spans,
            sealed: covered.clone(),
        });
        i = j;
    }
    out
}

/// Adjacent units on the same peer as one span.
fn merge_spans(units: &[Unit]) -> Vec<IdSpan> {
    let mut spans: Vec<IdSpan> = Vec::new();
    for u in units {
        match spans.last_mut() {
            Some(s) if s.peer == u.span.peer && s.counter.end == u.span.counter.start => {
                s.counter.end = u.span.counter.end;
            }
            _ => spans.push(u.span),
        }
    }
    spans
}

/// Why a change couldn't be sealed.
#[derive(Debug)]
#[non_exhaustive]
pub enum SealChangeError {
    /// The parameters are not for a change envelope.
    NotAChange,
    /// The parameters name another document than the directory's entry for
    /// the payload's type.
    WrongDocument,
    /// The payload couldn't be encoded.
    Encode(crate::EncodeError),
    /// The envelope layer refused to seal it.
    Seal(SealError),
}

impl core::fmt::Display for SealChangeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SealChangeError::NotAChange => f.write_str("the envelope kind is not a change"),
            SealChangeError::WrongDocument => {
                f.write_str("the document id doesn't match the directory")
            }
            SealChangeError::Encode(e) => write!(f, "{e}"),
            SealChangeError::Seal(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SealChangeError {}

/// Seals `payload` as a kind 1 envelope for the directory's document of its
/// type. `params` carries the device seq and log position the caller chose
/// and persisted; `epoch_key` comes from the key hierarchy (through
/// `bello-envelope`'s `EpochKeys` until encryption chunk 6 lands).
pub fn seal_change(
    payload: &ChangePayload,
    directory: &Directory,
    params: &SealParams,
    epoch_key: &EpochKey,
    signer: &SigningKey,
) -> Result<Envelope, SealChangeError> {
    if params.kind != Kind::Change {
        return Err(SealChangeError::NotAChange);
    }
    if directory.id(payload.doc_type).0 != params.document_id.0 {
        return Err(SealChangeError::WrongDocument);
    }
    let plaintext = zeroize::Zeroizing::new(payload.encode().map_err(SealChangeError::Encode)?);
    bello_envelope::seal(params, epoch_key, signer, &plaintext).map_err(SealChangeError::Seal)
}
