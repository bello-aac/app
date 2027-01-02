// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Routing the accepted set to documents (data model, "Building a document
//! from accepted envelopes").
//!
//! `bello-log`'s [`accept::evaluate`](bello_log::accept::evaluate) decides
//! which envelopes a device accepts, as a pure function of the envelopes
//! and the verified membership log. [`route`] sorts its accepted change
//! envelopes by document, through the space's directory, for each
//! document's [`Replica`](crate::replica::Replica):
//!
//! - an envelope whose document id isn't in the directory is ignored and
//!   reported (data model rule 1);
//! - change envelopes the envelope layer quarantined are passed on as
//!   [`Unreadable`], so envelopes that depend on what they may hold are
//!   dependent-quarantined rather than held forever.
//!
//! Snapshot and publish envelopes are left to chunks D10 and D5.

use std::collections::BTreeMap;

use bello_crypto::{EnvelopeHash, EnvelopeKind};
use bello_envelope::EnvelopeHeader;
use bello_log::MembershipLog;
use bello_log::accept::{EnvelopeSet, Evaluation};

use crate::deep::DocumentType;
use crate::ids::{DeviceKeyId, DocumentId};
use crate::replica::{ReceivedChange, Unreadable};
use crate::space::{Directory, DirectoryError};

/// One document's share of the accepted set.
#[derive(Clone, Debug, Default)]
pub struct DocumentChanges {
    /// Accepted change envelopes, in envelope hash order.
    pub accepted: Vec<ReceivedChange>,
    /// Change envelopes the envelope layer quarantined.
    pub unreadable: Vec<Unreadable>,
}

/// The accepted set, sorted by document.
#[derive(Clone, Debug, Default)]
pub struct Routed {
    /// Each document's change envelopes.
    pub documents: BTreeMap<DocumentType, DocumentChanges>,
    /// Change envelopes naming a document id outside the directory: ignored,
    /// and reported to the user.
    pub not_in_directory: Vec<(EnvelopeHash, DocumentId)>,
}

/// The space's directory, from the space settings in the verified log. In
/// suite 1 the directory never changes after genesis (wire format section
/// 5.8, rule 2), so the settings at the head hold the same directory as at
/// any position.
pub fn directory(log: &MembershipLog) -> Result<Directory, DirectoryError> {
    let settings = log
        .membership()
        .settings
        .as_ref()
        .ok_or(DirectoryError::TypeCodes)?;
    Directory::from_settings(settings)
}

/// Sorts `evaluation`'s change envelopes by document through `directory`.
/// `envelopes` is the set `evaluation` was computed from, for the headers
/// of quarantined envelopes.
pub fn route(evaluation: &Evaluation, envelopes: &EnvelopeSet, directory: &Directory) -> Routed {
    let mut out = Routed::default();
    for (hash, a) in &evaluation.accepted {
        if a.header.kind.envelope_kind() != EnvelopeKind::Change {
            continue;
        }
        if let Some(t) = place(&mut out, *hash, &a.header, directory) {
            out.documents
                .entry(t)
                .or_default()
                .accepted
                .push(ReceivedChange {
                    envelope_hash: *hash,
                    sender: DeviceKeyId(a.header.sender.0),
                    device_seq: a.header.device_seq,
                    plaintext: a.plaintext.clone(),
                });
        }
    }
    let headers: BTreeMap<EnvelopeHash, EnvelopeHeader> =
        envelopes.iter().map(|e| (e.hash(), *e.header())).collect();
    for hash in evaluation.quarantined.keys() {
        let Some(header) = headers.get(hash) else {
            continue;
        };
        if header.kind.envelope_kind() != EnvelopeKind::Change {
            continue;
        }
        if let Some(t) = place(&mut out, *hash, header, directory) {
            out.documents
                .entry(t)
                .or_default()
                .unreadable
                .push(Unreadable {
                    envelope_hash: *hash,
                    sender: DeviceKeyId(header.sender.0),
                });
        }
    }
    out
}

/// The document type for `header`, or records it as outside the directory.
fn place(
    out: &mut Routed,
    hash: EnvelopeHash,
    header: &EnvelopeHeader,
    directory: &Directory,
) -> Option<DocumentType> {
    let document = DocumentId(header.document_id.0);
    match directory.route(&document) {
        Ok(t) => Some(t),
        Err(_) => {
            out.not_in_directory.push((hash, document));
            None
        }
    }
}
