// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Space creation and the document directory (data model, "Creating a
//! space" and "The document directory").
//!
//! Every space has exactly five documents. The device that creates a space:
//!
//! 1. draws five document ids ([`Directory::generate`]);
//! 2. puts them in the genesis entry's space settings
//!    ([`genesis_settings`]), which the membership log checks at genesis
//!    (encryption wire format section 5.8, rule 1, mirrored by
//!    [`check_genesis_settings`]);
//! 3. once the genesis entry is accepted, writes one initial change to each
//!    document ([`create_document`]), which sets its `meta` map (type and
//!    schema), and uploads it as a change envelope, so the server lists five
//!    documents for every space.
//!
//! Receivers route each envelope by its document id ([`Directory::route`]):
//! an id outside the directory is ignored and reported, so a writer can't
//! create a second, rogue document of a type.

use std::collections::BTreeMap;

use bello_log::body::{PublishRules, SpaceKind, SpaceSettings};
use loro::{LoroDoc, LoroValue};

use crate::crdt;
use crate::deep::DocumentType;
use crate::ids::DocumentId;
use crate::peer::PeerId;
use crate::record::ActionRecord;

/// The action record of a document's initial change.
pub const CREATE_ACTION: &str = "doc.create";

/// Why a directory or its space settings break the rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DirectoryError {
    /// The directory doesn't hold exactly the type codes 1 to 5.
    TypeCodes,
    /// Two document types share a document id.
    DuplicateId,
    /// Calendar live add is on at genesis.
    LiveAddAtGenesis,
    /// The operating system's random source failed.
    Random,
}

impl core::fmt::Display for DirectoryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            DirectoryError::TypeCodes => "the directory must hold exactly the type codes 1 to 5",
            DirectoryError::DuplicateId => "two document types share a document id",
            DirectoryError::LiveAddAtGenesis => "calendar live add must be off at genesis",
            DirectoryError::Random => "the random source failed",
        })
    }
}

impl std::error::Error for DirectoryError {}

/// A space's document directory: the document id of each of the five
/// document types, all distinct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directory {
    ids: BTreeMap<DocumentType, DocumentId>,
}

/// An envelope names a document id that isn't in the space's directory: it
/// is ignored and reported (data model rule 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotInDirectory(pub DocumentId);

impl core::fmt::Display for NotInDirectory {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "document {} is not in the directory", self.0)
    }
}

impl std::error::Error for NotInDirectory {}

impl Directory {
    /// A directory with these ids, by document type code 1 to 5.
    pub fn new(ids: [DocumentId; 5]) -> Result<Self, DirectoryError> {
        let map: BTreeMap<DocumentType, DocumentId> =
            DocumentType::ALL.iter().copied().zip(ids).collect();
        let distinct: std::collections::BTreeSet<_> = map.values().collect();
        if distinct.len() != 5 {
            return Err(DirectoryError::DuplicateId);
        }
        Ok(Self { ids: map })
    }

    /// Five random document ids from the operating system's random source.
    pub fn generate() -> Result<Self, DirectoryError> {
        let mut bytes = [0u8; 80];
        getrandom::fill(&mut bytes).map_err(|_| DirectoryError::Random)?;
        let ids: [DocumentId; 5] = core::array::from_fn(|i| {
            let mut id = [0u8; 16];
            id.copy_from_slice(&bytes[i * 16..(i + 1) * 16]);
            DocumentId(id)
        });
        // A repeat among 80 random bytes has probability about 2^-124.
        Self::new(ids)
    }

    /// The directory in `settings`: exactly the type codes 1 to 5 that suite
    /// 1 defines, with distinct ids. Settings the membership log accepted
    /// always pass (wire format section 5.8, rules 1 and 2).
    pub fn from_settings(settings: &SpaceSettings) -> Result<Self, DirectoryError> {
        let codes: Vec<u64> = settings.directory.keys().copied().collect();
        if codes != [1, 2, 3, 4, 5] {
            return Err(DirectoryError::TypeCodes);
        }
        let ids: Vec<DocumentId> = settings
            .directory
            .values()
            .map(|id| DocumentId(*id))
            .collect();
        Self::new(ids.try_into().expect("five codes checked above"))
    }

    /// The document id of `doc_type`.
    pub fn id(&self, doc_type: DocumentType) -> DocumentId {
        self.ids[&doc_type]
    }

    /// The document type of `document`, if it is in the directory.
    pub fn doc_type(&self, document: &DocumentId) -> Option<DocumentType> {
        self.ids
            .iter()
            .find_map(|(t, id)| (id == document).then_some(*t))
    }

    /// The document type an envelope for `document` goes to, or
    /// [`NotInDirectory`].
    pub fn route(&self, document: &DocumentId) -> Result<DocumentType, NotInDirectory> {
        self.doc_type(document).ok_or(NotInDirectory(*document))
    }

    /// Every document, by type code.
    pub fn iter(&self) -> impl Iterator<Item = (DocumentType, DocumentId)> + '_ {
        self.ids.iter().map(|(t, id)| (*t, *id))
    }
}

/// The space settings for a genesis entry: `kind`, the directory and live
/// add off.
pub fn genesis_settings(kind: SpaceKind, directory: &Directory) -> SpaceSettings {
    SpaceSettings {
        kind,
        directory: directory.iter().map(|(t, id)| (t.code(), id.0)).collect(),
        publish_rules: PublishRules {
            calendar_live_add: false,
        },
    }
}

/// Rule 1 of the space settings validity rules (wire format section 5.8):
/// in a genesis entry, the directory holds exactly the type codes 1 to 5
/// with five distinct document ids, and live add is off.
///
/// The membership log applies this rule when it verifies a genesis entry
/// (`bello-log`'s validation is the authority: a genesis that breaks it
/// makes the whole log invalid). The creating device checks it too before
/// signing, so it never creates a space no one could join.
pub fn check_genesis_settings(settings: &SpaceSettings) -> Result<(), DirectoryError> {
    Directory::from_settings(settings)?;
    if settings.publish_rules.calendar_live_add {
        return Err(DirectoryError::LiveAddAtGenesis);
    }
    Ok(())
}

/// The schema version a new document of `doc_type` is written with.
///
/// Chunks D8 and D9 define the calendar, settings and voice contents; their
/// initial schema is 1.0 like the vocabulary's and the media library's.
pub fn initial_schema(doc_type: DocumentType) -> (u32, u32) {
    match doc_type {
        DocumentType::Vocabulary => crate::vocab::SCHEMA,
        DocumentType::MediaLibrary => crate::media::SCHEMA,
        DocumentType::Calendar | DocumentType::Settings | DocumentType::Voice => (1, 0),
    }
}

/// A new document of `doc_type`, written under `peer`, holding its initial
/// change: one commit with the record `doc.create` that sets `meta.type`
/// and `meta.schema`. Seal it with [`crate::outbox`] and upload it once the
/// genesis entry is accepted.
///
/// The vocabulary and media library drafts load this document by importing
/// its updates; their own `create` actions then add the board or mark the
/// library created.
pub fn create_document(doc_type: DocumentType, peer: PeerId) -> LoroDoc {
    let doc = crdt::new_doc(peer);
    let (major, minor) = initial_schema(doc_type);
    doc.set_next_commit_message(&ActionRecord::new(CREATE_ACTION, Vec::new()).to_json());
    let meta = doc.get_map("meta");
    meta.insert("type", LoroValue::I64(doc_type.code() as i64))
        .expect("a fresh map accepts an integer");
    meta.insert(
        "schema",
        vec![
            LoroValue::I64(i64::from(major)),
            LoroValue::I64(i64::from(minor)),
        ],
    )
    .expect("a fresh map accepts a list");
    doc.commit();
    doc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> [DocumentId; 5] {
        core::array::from_fn(|i| DocumentId([i as u8 + 1; 16]))
    }

    #[test]
    fn directory_rules() {
        let d = Directory::new(ids()).unwrap();
        assert_eq!(d.id(DocumentType::Voice), DocumentId([4; 16]));
        assert_eq!(
            d.route(&DocumentId([5; 16])),
            Ok(DocumentType::MediaLibrary)
        );
        assert_eq!(
            d.route(&DocumentId([9; 16])),
            Err(NotInDirectory(DocumentId([9; 16])))
        );
        let mut dup = ids();
        dup[4] = dup[0];
        assert_eq!(Directory::new(dup), Err(DirectoryError::DuplicateId));

        let settings = genesis_settings(SpaceKind::Library, &d);
        assert_eq!(check_genesis_settings(&settings), Ok(()));
        assert_eq!(Directory::from_settings(&settings).unwrap(), d);
        let mut live = settings.clone();
        live.publish_rules.calendar_live_add = true;
        assert_eq!(
            check_genesis_settings(&live),
            Err(DirectoryError::LiveAddAtGenesis)
        );
        let mut four = settings.clone();
        four.directory.remove(&5);
        assert_eq!(
            check_genesis_settings(&four),
            Err(DirectoryError::TypeCodes)
        );
        let mut six = settings.clone();
        six.directory.insert(6, [6; 16]);
        assert_eq!(check_genesis_settings(&six), Err(DirectoryError::TypeCodes));
        let mut same = settings;
        same.directory.insert(2, [1; 16]);
        assert_eq!(
            check_genesis_settings(&same),
            Err(DirectoryError::DuplicateId)
        );

        let a = Directory::generate().unwrap();
        let b = Directory::generate().unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn initial_change_writes_meta_only() {
        for t in DocumentType::ALL {
            let doc = create_document(*t, PeerId::new(7).unwrap());
            assert_eq!(doc.len_changes(), 1);
            let change = doc.get_change(loro::ID::new(7, 0)).unwrap();
            assert_eq!(change.message(), r#"{"v":1,"a":"doc.create"}"#);
            let roots = crdt::document_roots(&doc, *t).unwrap();
            assert_eq!(roots.roots.len(), 1);
            crdt::check_roots(&doc, *t).unwrap();
            roots.state_hash().unwrap();
        }
    }
}
