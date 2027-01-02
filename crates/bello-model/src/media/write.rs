// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Writing the media library draft to Loro, field by field, as the
//! vocabulary does ([`crate::vocab::write`]): only changed fields are
//! written, a field set to null, empty or false is deleted, and a new item is
//! created with its `alt` map container in the same commit.

use loro::{LoroDoc, LoroResult, LoroValue};

use crate::ids::Id;
use crate::vocab::write::{
    CONTAINER, field, flag, open_or_create, set, set_flag, set_local_text, text,
};

use super::SCHEMA;
use super::model::{MediaItem, MediaLibrary};

const ITEM_CHILDREN: &[&str] = &["alt"];

/// The items whose fields differ between `old` and `new`, in Id order.
pub(crate) fn diff(old: &MediaLibrary, new: &MediaLibrary) -> Vec<Id> {
    new.items
        .iter()
        .filter(|(id, item)| old.items.get(id) != Some(item))
        .map(|(id, _)| *id)
        .collect()
}

fn item_size(i: &MediaItem) -> usize {
    (1 + ITEM_CHILDREN.len()) * CONTAINER
        + field("kind", Some(&i.kind))
        + field("mime", Some(&i.mime))
        + field("ref", Some(&i.media_ref))
        + field("len", Some(&i.len))
        + field("width", i.width.as_ref())
        + field("height", i.height.as_ref())
        + field("duration_ms", i.duration_ms.as_ref())
        + field("rendition", i.rendition.as_ref())
        + field("thumb", i.thumb.as_ref())
        + field("source", Some(&i.source))
        + field("licence", i.licence.as_ref())
        + flag("personal", i.personal)
        + field("ai", i.ai.as_ref())
        + text(&i.alt)
        + field("derived_from", i.derived_from.as_ref())
        + flag("trashed", i.trashed)
}

/// An upper bound on the encoded size of one item's write, not counting the
/// commit message: the item's full size before and after.
pub(crate) fn estimate(id: &Id, old: &MediaLibrary, new: &MediaLibrary) -> usize {
    old.items.get(id).map_or(0, item_size) + new.items.get(id).map_or(0, item_size)
}

/// Writes `meta`: the document type and schema.
pub(crate) fn write_meta(doc: &LoroDoc) -> LoroResult<()> {
    let meta = doc.get_map("meta");
    meta.insert("type", LoroValue::I64(5))?;
    meta.insert(
        "schema",
        vec![
            LoroValue::I64(i64::from(SCHEMA.0)),
            LoroValue::I64(i64::from(SCHEMA.1)),
        ],
    )?;
    Ok(())
}

/// Writes one item's changed fields.
pub(crate) fn apply(
    doc: &LoroDoc,
    id: &Id,
    old: &MediaLibrary,
    new: &MediaLibrary,
) -> LoroResult<()> {
    let items = doc.get_map("items");
    let o = old.items.get(id);
    let n = new.items.get(id).expect("diff lists existing items");
    let m = open_or_create(&items, id, o.is_some(), ITEM_CHILDREN)?;
    set(&m, "kind", o.map(|i| &i.kind), Some(&n.kind))?;
    set(&m, "mime", o.map(|i| &i.mime), Some(&n.mime))?;
    set(&m, "ref", o.map(|i| &i.media_ref), Some(&n.media_ref))?;
    set(&m, "len", o.map(|i| &i.len), Some(&n.len))?;
    set(
        &m,
        "width",
        o.and_then(|i| i.width.as_ref()),
        n.width.as_ref(),
    )?;
    set(
        &m,
        "height",
        o.and_then(|i| i.height.as_ref()),
        n.height.as_ref(),
    )?;
    set(
        &m,
        "duration_ms",
        o.and_then(|i| i.duration_ms.as_ref()),
        n.duration_ms.as_ref(),
    )?;
    set(
        &m,
        "rendition",
        o.and_then(|i| i.rendition.as_ref()),
        n.rendition.as_ref(),
    )?;
    set(
        &m,
        "thumb",
        o.and_then(|i| i.thumb.as_ref()),
        n.thumb.as_ref(),
    )?;
    set(&m, "source", o.map(|i| &i.source), Some(&n.source))?;
    set(
        &m,
        "licence",
        o.and_then(|i| i.licence.as_ref()),
        n.licence.as_ref(),
    )?;
    set_flag(&m, "personal", o.map(|i| i.personal), n.personal)?;
    set(&m, "ai", o.and_then(|i| i.ai.as_ref()), n.ai.as_ref())?;
    set_local_text(&m, "alt", o.map(|i| &i.alt), &n.alt)?;
    set(
        &m,
        "derived_from",
        o.and_then(|i| i.derived_from.as_ref()),
        n.derived_from.as_ref(),
    )?;
    set_flag(&m, "trashed", o.map(|i| i.trashed), n.trashed)
}
