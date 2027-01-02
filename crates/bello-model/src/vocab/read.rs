// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Reading the vocabulary draft from Loro.
//!
//! The reader checks every container's kind against the schema: a field the
//! schema stores as a map container must be one, and a field stored as a
//! plain value must not be a container. The state hash covers values, not
//! container kinds, so this check is what catches a snapshot whose
//! containers differ in kind from the ones its changes would build (data
//! model wire format, section 7). Unknown keys are left alone, because a
//! newer minor schema version may add fields that an older app keeps.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use loro::{Container, LoroDoc, LoroMap, LoroValue, ValueOrContainer};

use crate::deep::DocumentType;
use crate::ids::Id;
use crate::values::{Lang, LocalText};

use super::SCHEMA;
use super::model::{Board, Cell, CellContent, Page, PageContent, Vocabulary, Zone, ZoneContent};
use super::value::{LoroConv, ValueError};

/// Why the draft couldn't be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadError {
    /// Where, for example `pages["..."].cells["..."].rect`.
    pub path: String,
    /// What was wrong.
    pub kind: ReadErrorKind,
}

/// What was wrong with a draft field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadErrorKind {
    /// A stored value is malformed.
    Value(ValueError),
    /// A container where the schema has a plain value, a plain value where
    /// it has a container, or a container of the wrong kind.
    ContainerKind,
    /// `meta.type` isn't the document's type.
    WrongDocumentType,
    /// `meta.schema` has a major version this app doesn't support.
    UnsupportedSchema,
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unreadable draft at {}: {:?}", self.path, self.kind)
    }
}

impl std::error::Error for ReadError {}

pub(crate) type Result<T> = std::result::Result<T, ReadError>;

pub(crate) fn err(path: &str, kind: ReadErrorKind) -> ReadError {
    ReadError {
        path: path.to_string(),
        kind,
    }
}

pub(crate) fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_string()
    } else {
        format!("{path}.{key}")
    }
}

pub(crate) fn index(path: &str, key: &str) -> String {
    format!("{path}[{key:?}]")
}

/// A plain value field: absent and null are `None`.
pub(crate) fn field<T: LoroConv>(m: &LoroMap, key: &str, path: &str) -> Result<Option<T>> {
    match m.get(key) {
        None | Some(ValueOrContainer::Value(LoroValue::Null)) => Ok(None),
        Some(ValueOrContainer::Value(v)) => T::from_loro(&v)
            .map(Some)
            .map_err(|e| err(&join(path, key), ReadErrorKind::Value(e))),
        Some(ValueOrContainer::Container(_)) => {
            Err(err(&join(path, key), ReadErrorKind::ContainerKind))
        }
    }
}

pub(crate) fn required<T: LoroConv>(m: &LoroMap, key: &str, path: &str) -> Result<T> {
    field(m, key, path)?
        .ok_or_else(|| err(&join(path, key), ReadErrorKind::Value(ValueError::Missing)))
}

pub(crate) fn flag(m: &LoroMap, key: &str, path: &str) -> Result<bool> {
    Ok(field(m, key, path)?.unwrap_or(false))
}

/// A map container field. Absent is `None`.
pub(crate) fn child_map(m: &LoroMap, key: &str, path: &str) -> Result<Option<LoroMap>> {
    match m.get(key) {
        None => Ok(None),
        Some(ValueOrContainer::Container(Container::Map(c))) => Ok(Some(c)),
        Some(_) => Err(err(&join(path, key), ReadErrorKind::ContainerKind)),
    }
}

/// The entries of a map container, keyed by text, in key order.
pub(crate) fn entries(m: &LoroMap) -> Vec<(String, ValueOrContainer)> {
    let mut out = Vec::with_capacity(m.len());
    m.for_each(|k, v| out.push((k.to_string(), v)));
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// A map container whose values are plain values, keyed by parsed keys.
fn value_map<K: Ord, V: LoroConv>(
    m: Option<LoroMap>,
    path: &str,
    parse_key: impl Fn(&str) -> Option<K>,
) -> Result<BTreeMap<K, V>> {
    let mut out = BTreeMap::new();
    let Some(m) = m else { return Ok(out) };
    for (k, v) in entries(&m) {
        let p = index(path, &k);
        let key =
            parse_key(&k).ok_or_else(|| err(&p, ReadErrorKind::Value(ValueError::BadText)))?;
        let value = match v {
            ValueOrContainer::Value(v) => {
                V::from_loro(&v).map_err(|e| err(&p, ReadErrorKind::Value(e)))?
            }
            ValueOrContainer::Container(_) => return Err(err(&p, ReadErrorKind::ContainerKind)),
        };
        out.insert(key, value);
    }
    Ok(out)
}

pub(crate) fn local_text(m: &LoroMap, key: &str, path: &str) -> Result<LocalText> {
    let p = join(path, key);
    value_map(child_map(m, key, path)?, &p, Lang::parse).map(LocalText)
}

fn text_keyed<V: LoroConv>(m: &LoroMap, key: &str, path: &str) -> Result<BTreeMap<String, V>> {
    let p = join(path, key);
    value_map(child_map(m, key, path)?, &p, |k| Some(k.to_string()))
}

fn id_keyed<V: LoroConv>(m: &LoroMap, key: &str, path: &str) -> Result<BTreeMap<Id, V>> {
    let p = join(path, key);
    value_map(child_map(m, key, path)?, &p, Id::from_base32)
}

/// The entities of a map container keyed by Id, each a map container.
pub(crate) fn entities<T>(
    m: Option<LoroMap>,
    path: &str,
    read: impl Fn(&LoroMap, &str) -> Result<T>,
) -> Result<BTreeMap<Id, T>> {
    let mut out = BTreeMap::new();
    let Some(m) = m else { return Ok(out) };
    for (k, v) in entries(&m) {
        let p = index(path, &k);
        let id = Id::from_base32(&k)
            .ok_or_else(|| err(&p, ReadErrorKind::Value(ValueError::BadText)))?;
        let ValueOrContainer::Container(Container::Map(child)) = v else {
            return Err(err(&p, ReadErrorKind::ContainerKind));
        };
        out.insert(id, read(&child, &p)?);
    }
    Ok(out)
}

fn cell(m: &LoroMap, path: &str) -> Result<Cell> {
    let content = CellContent {
        explore: flag(m, "explore", path)?,
        label: local_text(m, "label", path)?,
        speak: local_text(m, "speak", path)?,
        forms: {
            let p = join(path, "forms");
            value_map(child_map(m, "forms", path)?, &p, Lang::parse)?
        },
        pos: field(m, "pos", path)?,
        image: field(m, "image", path)?,
        audio: field(m, "audio", path)?,
        actions: field(m, "actions", path)?.unwrap_or_default(),
        style: field(m, "style", path)?,
        scan_group: field(m, "scan_group", path)?,
        origin: field(m, "origin", path)?,
        obf: text_keyed(m, "obf", path)?,
        note: field(m, "note", path)?,
    };
    Ok(Cell {
        rect: field(m, "rect", path)?,
        area: field(m, "area", path)?,
        state: required(m, "state", path)?,
        content,
        suggestion: field(m, "suggestion", path)?,
        trashed: flag(m, "trashed", path)?,
    })
}

fn page(m: &LoroMap, path: &str) -> Result<Page> {
    let content = PageContent {
        name: local_text(m, "name", path)?,
        background: field(m, "background", path)?,
        auto_return: required(m, "auto_return", path)?,
        colour_scheme: required(m, "colour_scheme", path)?,
        scan_groups: id_keyed(m, "scan_groups", path)?,
        description: local_text(m, "description", path)?,
        origin: field(m, "origin", path)?,
        obf: text_keyed(m, "obf", path)?,
    };
    Ok(Page {
        kind: required(m, "kind", path)?,
        grid: field(m, "grid", path)?,
        zones: id_keyed(m, "zones", path)?,
        cells: entities(child_map(m, "cells", path)?, &join(path, "cells"), cell)?,
        link: field(m, "link", path)?,
        content,
        trashed: flag(m, "trashed", path)?,
    })
}

fn zone(m: &LoroMap, path: &str) -> Result<Zone> {
    Ok(Zone {
        kind: required(m, "kind", path)?,
        size: required(m, "size", path)?,
        cells: entities(child_map(m, "cells", path)?, &join(path, "cells"), cell)?,
        content: ZoneContent {
            name: local_text(m, "name", path)?,
            origin: field(m, "origin", path)?,
        },
        trashed: flag(m, "trashed", path)?,
    })
}

fn board(m: &LoroMap) -> Result<Option<Board>> {
    let path = "board";
    if m.is_empty() {
        return Ok(None);
    }
    let page_order = match m.get("page_order") {
        None => Vec::new(),
        Some(ValueOrContainer::Container(Container::MovableList(l))) => {
            let mut out = Vec::with_capacity(l.len());
            let mut bad = None;
            l.for_each(|v| match v {
                ValueOrContainer::Value(v) => match Id::from_loro(&v) {
                    Ok(id) => out.push(id),
                    Err(e) => bad = bad.or(Some(ReadErrorKind::Value(e))),
                },
                ValueOrContainer::Container(_) => {
                    bad = bad.or(Some(ReadErrorKind::ContainerKind));
                }
            });
            if let Some(kind) = bad {
                return Err(err("board.page_order", kind));
            }
            out
        }
        Some(_) => return Err(err("board.page_order", ReadErrorKind::ContainerKind)),
    };
    Ok(Some(Board {
        home_page: required(m, "home_page", path)?,
        keyboard_page: field(m, "keyboard_page", path)?,
        colour_scheme: required(m, "colour_scheme", path)?,
        auto_return: required(m, "auto_return", path)?,
        page_order,
        schemes: id_keyed(m, "schemes", path)?,
    }))
}

fn meta(m: &LoroMap) -> Result<()> {
    if let Some(t) = field::<u64>(m, "type", "meta")?
        && t != DocumentType::Vocabulary.code()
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
    Ok(())
}

/// Reads the whole vocabulary draft. Accesses only the vocabulary's schema
/// roots, each as a map.
pub fn read(doc: &LoroDoc) -> Result<Vocabulary> {
    meta(&doc.get_map("meta"))?;
    let links = doc.get_map("links");
    let mut link_ids = BTreeSet::new();
    // Only the keys: chunk D11 defines and checks a LibraryLink's shape.
    for (k, _) in entries(&links) {
        let p = index("links", &k);
        let id = Id::from_base32(&k)
            .ok_or_else(|| err(&p, ReadErrorKind::Value(ValueError::BadText)))?;
        link_ids.insert(id);
    }
    Ok(Vocabulary {
        board: board(&doc.get_map("board"))?,
        pages: entities(Some(doc.get_map("pages")), "pages", page)?,
        zones: entities(Some(doc.get_map("zones")), "zones", zone)?,
        links: link_ids,
    })
}
