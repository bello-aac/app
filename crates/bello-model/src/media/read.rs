// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Reading the media library draft from Loro.
//!
//! As for the vocabulary ([`crate::vocab::read`]), every container's kind is
//! checked against the schema: items and `alt` are map containers, every
//! other field a plain value. Unknown keys are left alone for newer minor
//! schema versions.

use loro::{LoroDoc, LoroMap};

use crate::deep::DocumentType;
use crate::vocab::read::{
    ReadError, ReadErrorKind, Result, entities, err, field, flag, local_text, required,
};
use crate::vocab::value::ValueError;

use super::SCHEMA;
use super::model::{MediaItem, MediaLibrary};

fn item(m: &LoroMap, path: &str) -> Result<MediaItem> {
    Ok(MediaItem {
        kind: required(m, "kind", path)?,
        mime: required(m, "mime", path)?,
        media_ref: required(m, "ref", path)?,
        len: required(m, "len", path)?,
        width: field(m, "width", path)?,
        height: field(m, "height", path)?,
        duration_ms: field(m, "duration_ms", path)?,
        rendition: field(m, "rendition", path)?,
        thumb: field(m, "thumb", path)?,
        source: required(m, "source", path)?,
        licence: field(m, "licence", path)?,
        personal: flag(m, "personal", path)?,
        ai: field(m, "ai", path)?,
        alt: local_text(m, "alt", path)?,
        derived_from: field(m, "derived_from", path)?,
        trashed: flag(m, "trashed", path)?,
    })
}

/// Checks `meta`; true if it has been written.
fn meta(m: &LoroMap) -> Result<bool> {
    let kind = field::<u64>(m, "type", "meta")?;
    if let Some(t) = kind
        && t != DocumentType::MediaLibrary.code()
    {
        return Err(err("meta.type", ReadErrorKind::WrongDocumentType));
    }
    if let Some(schema) = field::<Vec<u64>>(m, "schema", "meta")? {
        match schema.as_slice() {
            [major, _minor] if *major <= u64::from(SCHEMA.0) => {}
            [_, _] => return Err(err("meta.schema", ReadErrorKind::UnsupportedSchema)),
            _ => {
                return Err(err(
                    "meta.schema",
                    ReadErrorKind::Value(ValueError::WrongType),
                ));
            }
        }
    }
    Ok(kind.is_some())
}

/// Reads the whole media library draft. Accesses only the media library's
/// schema roots, each as a map.
pub fn read(doc: &LoroDoc) -> std::result::Result<MediaLibrary, ReadError> {
    Ok(MediaLibrary {
        created: meta(&doc.get_map("meta"))?,
        items: entities(Some(doc.get_map("items")), "items", item)?,
    })
}
