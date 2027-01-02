// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Writing the vocabulary draft to Loro, field by field.
//!
//! Every write compares the old and new value of each field and writes only
//! the fields that changed, so concurrent edits to different fields of one
//! entity both survive a merge. A field set to null, empty or false is
//! deleted rather than written. A new page, cell or zone is created with all
//! its nested map containers (LocalText, cells, zones, scan groups, forms,
//! OBF fields) in the same commit, so two devices can never create the same
//! container concurrently, which Loro would resolve by keeping only one.
//!
//! [`diff`] lists the entity writes that turn one model into another, in an
//! order in which every reference a write adds points to something already
//! written: zones, then pages, then zone cells, then page cells, then the
//! board. A split action's parts therefore leave the draft valid after each
//! part.

use std::collections::BTreeMap;

use loro::{
    Container, LoroDoc, LoroError, LoroMap, LoroMovableList, LoroResult, LoroValue,
    ValueOrContainer,
};

use crate::ids::Id;
use crate::values::LocalText;

use super::SCHEMA;
use super::model::{Board, Cell, CellHome, CellRef, Page, Vocabulary, Zone};
use super::value::LoroConv;

/// One entity to write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EntityWrite {
    Zone(Id),
    Page(Id),
    Cell(CellRef),
    Board,
}

/// The entity writes that turn `old` into `new`, in reference order.
pub(crate) fn diff(old: &Vocabulary, new: &Vocabulary) -> Vec<EntityWrite> {
    let mut out = Vec::new();
    for (id, z) in &new.zones {
        if old.zones.get(id).is_none_or(|o| !same_zone_fields(o, z)) {
            out.push(EntityWrite::Zone(*id));
        }
    }
    for (id, p) in &new.pages {
        if old.pages.get(id).is_none_or(|o| !same_page_fields(o, p)) {
            out.push(EntityWrite::Page(*id));
        }
    }
    for (zid, z) in &new.zones {
        let old_cells = old.zones.get(zid).map(|o| &o.cells);
        push_cells(&mut out, CellHome::Zone(*zid), old_cells, &z.cells);
    }
    for (pid, p) in &new.pages {
        let old_cells = old.pages.get(pid).map(|o| &o.cells);
        push_cells(&mut out, CellHome::Page(*pid), old_cells, &p.cells);
    }
    if old.board != new.board {
        out.push(EntityWrite::Board);
    }
    out
}

fn push_cells(
    out: &mut Vec<EntityWrite>,
    home: CellHome,
    old: Option<&BTreeMap<Id, Cell>>,
    new: &BTreeMap<Id, Cell>,
) {
    if old == Some(new) {
        return;
    }
    for (id, c) in new {
        if old.and_then(|o| o.get(id)) != Some(c) {
            out.push(EntityWrite::Cell(CellRef { home, cell: *id }));
        }
    }
}

fn same_page_fields(a: &Page, b: &Page) -> bool {
    a.kind == b.kind
        && a.grid == b.grid
        && a.zones == b.zones
        && a.link == b.link
        && a.content == b.content
        && a.trashed == b.trashed
}

fn same_zone_fields(a: &Zone, b: &Zone) -> bool {
    a.kind == b.kind && a.size == b.size && a.content == b.content && a.trashed == b.trashed
}

/// A rough size of an entity write in bytes, used only to split large
/// actions into commits well under the 1 MiB limit.
pub(crate) fn estimate(w: EntityWrite, new: &Vocabulary) -> usize {
    const FIELD: usize = 24;
    fn text(t: &LocalText) -> usize {
        t.0.iter()
            .map(|(l, s)| l.as_str().len() + s.len() + FIELD)
            .sum()
    }
    fn cell(c: &Cell) -> usize {
        let k = &c.content;
        16 * FIELD
            + text(&k.label)
            + text(&k.speak)
            + k.forms
                .values()
                .flatten()
                .map(|f| {
                    f.tag.len()
                        + f.label.len()
                        + f.speak.as_ref().map_or(0, String::len)
                        + 3 * FIELD
                })
                .sum::<usize>()
            + k.pos.as_ref().map_or(0, String::len)
            + k.note.as_ref().map_or(0, String::len)
            + k.actions.len() * 3 * FIELD
            + k.obf
                .iter()
                .map(|(a, b)| a.len() + b.len() + FIELD)
                .sum::<usize>()
            + k.origin.as_ref().map_or(0, |o| o.label.len() + 8 * FIELD)
    }
    match w {
        EntityWrite::Cell(at) => new.cell(at).map_or(FIELD, cell),
        EntityWrite::Page(id) => new.pages.get(&id).map_or(FIELD, |p| {
            16 * FIELD
                + text(&p.content.name)
                + text(&p.content.description)
                + p.zones.len() * 2 * FIELD
                + p.content
                    .scan_groups
                    .values()
                    .map(|g| g.name.len() + 2 * FIELD)
                    .sum::<usize>()
                + p.content
                    .obf
                    .iter()
                    .map(|(a, b)| a.len() + b.len() + FIELD)
                    .sum::<usize>()
        }),
        EntityWrite::Zone(id) => new
            .zones
            .get(&id)
            .map_or(FIELD, |z| 8 * FIELD + text(&z.content.name)),
        EntityWrite::Board => new.board.as_ref().map_or(FIELD, |b| {
            8 * FIELD
                + b.page_order.len() * 2 * FIELD
                + b.schemes
                    .values()
                    .map(|s| text(&s.name) + s.colours.len() * 2 * FIELD)
                    .sum::<usize>()
        }),
    }
}

/// Writes `meta`: the document type and schema.
pub(crate) fn write_meta(doc: &LoroDoc) -> LoroResult<()> {
    let meta = doc.get_map("meta");
    meta.insert("type", LoroValue::I64(1))?;
    meta.insert(
        "schema",
        vec![
            LoroValue::I64(i64::from(SCHEMA.0)),
            LoroValue::I64(i64::from(SCHEMA.1)),
        ],
    )?;
    Ok(())
}

/// Applies one entity write.
pub(crate) fn apply(
    doc: &LoroDoc,
    w: EntityWrite,
    old: &Vocabulary,
    new: &Vocabulary,
) -> LoroResult<()> {
    match w {
        EntityWrite::Zone(id) => {
            let zones = doc.get_map("zones");
            let z = new.zones.get(&id).expect("diff lists existing zones");
            write_zone(&zones, &id, old.zones.get(&id), z)
        }
        EntityWrite::Page(id) => {
            let pages = doc.get_map("pages");
            let p = new.pages.get(&id).expect("diff lists existing pages");
            write_page(&pages, &id, old.pages.get(&id), p)
        }
        EntityWrite::Cell(at) => {
            let (root, key) = match at.home {
                CellHome::Page(p) => ("pages", p),
                CellHome::Zone(z) => ("zones", z),
            };
            let home = entity_map(&doc.get_map(root), &key)?;
            let cells = child_map(&home, "cells")?;
            let c = new.cell(at).expect("diff lists existing cells");
            write_cell(&cells, &at.cell, old.cell(at), c)
        }
        EntityWrite::Board => {
            let board = doc.get_map("board");
            let b = new
                .board
                .as_ref()
                .expect("diff lists the board when present");
            write_board(&board, old.board.as_ref(), b)
        }
    }
}

fn not_found(what: &str) -> LoroError {
    LoroError::NotFoundError(what.into())
}

fn entity_map(parent: &LoroMap, id: &Id) -> LoroResult<LoroMap> {
    child_map(parent, &id.to_base32())
}

fn child_map(parent: &LoroMap, key: &str) -> LoroResult<LoroMap> {
    match parent.get(key) {
        Some(ValueOrContainer::Container(Container::Map(m))) => Ok(m),
        _ => Err(not_found(key)),
    }
}

/// The map container for entity `id` in `parent`: the existing one, or a new
/// one with the nested map containers `children`.
fn open_or_create(
    parent: &LoroMap,
    id: &Id,
    exists: bool,
    children: &[&str],
) -> LoroResult<LoroMap> {
    if exists {
        return entity_map(parent, id);
    }
    let m = parent.insert_container(&id.to_base32(), LoroMap::new())?;
    for key in children {
        m.insert_container(key, LoroMap::new())?;
    }
    Ok(m)
}

/// Writes a plain value field if it changed; `None` deletes the key.
fn set<T: LoroConv + PartialEq>(
    m: &LoroMap,
    key: &str,
    old: Option<&T>,
    new: Option<&T>,
) -> LoroResult<()> {
    if old == new {
        return Ok(());
    }
    match new {
        Some(v) => m.insert(key, v.to_loro()),
        None => {
            if old.is_some() {
                m.delete(key)
            } else {
                Ok(())
            }
        }
    }
}

fn set_flag(m: &LoroMap, key: &str, old: Option<bool>, new: bool) -> LoroResult<()> {
    let t = true;
    let o = old.and_then(|b| b.then_some(&t));
    set(m, key, o, new.then_some(&t))
}

/// Diffs a map container of plain values, keyed by text.
fn set_entries<K: AsRef<str> + Ord, V: LoroConv + PartialEq>(
    m: &LoroMap,
    old: Option<&BTreeMap<K, V>>,
    new: &BTreeMap<K, V>,
) -> LoroResult<()> {
    if let Some(old) = old {
        for k in old.keys() {
            if !new.contains_key(k) {
                m.delete(k.as_ref())?;
            }
        }
    }
    for (k, v) in new {
        set(m, k.as_ref(), old.and_then(|o| o.get(k)), Some(v))?;
    }
    Ok(())
}

fn set_local_text(
    parent: &LoroMap,
    key: &str,
    old: Option<&LocalText>,
    new: &LocalText,
) -> LoroResult<()> {
    if old == Some(new) {
        return Ok(());
    }
    let m = child_map(parent, key)?;
    let old_map = old.map(|o| {
        o.0.iter()
            .map(|(l, s)| (l.as_str().to_string(), s.clone()))
            .collect::<BTreeMap<_, _>>()
    });
    let new_map: BTreeMap<String, String> = new
        .0
        .iter()
        .map(|(l, s)| (l.as_str().to_string(), s.clone()))
        .collect();
    set_entries(&m, old_map.as_ref(), &new_map)
}

fn set_keyed<K: Ord, V: LoroConv + PartialEq + Clone>(
    parent: &LoroMap,
    key: &str,
    old: Option<&BTreeMap<K, V>>,
    new: &BTreeMap<K, V>,
    key_text: impl Fn(&K) -> String,
) -> LoroResult<()> {
    if old == Some(new) {
        return Ok(());
    }
    let m = child_map(parent, key)?;
    let convert = |map: &BTreeMap<K, V>| -> BTreeMap<String, V> {
        map.iter().map(|(k, v)| (key_text(k), v.clone())).collect()
    };
    set_entries(&m, old.map(convert).as_ref(), &convert(new))
}

const CELL_CHILDREN: &[&str] = &["label", "speak", "forms", "obf"];
const PAGE_CHILDREN: &[&str] = &[
    "name",
    "zones",
    "cells",
    "scan_groups",
    "description",
    "obf",
];
const ZONE_CHILDREN: &[&str] = &["name", "cells"];

fn write_cell(cells: &LoroMap, id: &Id, old: Option<&Cell>, new: &Cell) -> LoroResult<()> {
    let m = open_or_create(cells, id, old.is_some(), CELL_CHILDREN)?;
    let o = old.map(|c| &c.content);
    let n = &new.content;
    set(
        &m,
        "rect",
        old.and_then(|c| c.rect.as_ref()),
        new.rect.as_ref(),
    )?;
    set(
        &m,
        "area",
        old.and_then(|c| c.area.as_ref()),
        new.area.as_ref(),
    )?;
    set(&m, "state", old.map(|c| &c.state), Some(&new.state))?;
    set_flag(&m, "explore", o.map(|c| c.explore), n.explore)?;
    set_local_text(&m, "label", o.map(|c| &c.label), &n.label)?;
    set_local_text(&m, "speak", o.map(|c| &c.speak), &n.speak)?;
    set_keyed(&m, "forms", o.map(|c| &c.forms), &n.forms, |l| {
        l.as_str().to_string()
    })?;
    set(&m, "pos", o.and_then(|c| c.pos.as_ref()), n.pos.as_ref())?;
    set(
        &m,
        "image",
        o.and_then(|c| c.image.as_ref()),
        n.image.as_ref(),
    )?;
    set(
        &m,
        "audio",
        o.and_then(|c| c.audio.as_ref()),
        n.audio.as_ref(),
    )?;
    let nonempty = |a: &Vec<super::model::Action>| (!a.is_empty()).then_some(a.clone());
    set(
        &m,
        "actions",
        o.and_then(|c| nonempty(&c.actions)).as_ref(),
        nonempty(&n.actions).as_ref(),
    )?;
    set(
        &m,
        "style",
        o.and_then(|c| c.style.as_ref()),
        n.style.as_ref(),
    )?;
    set(
        &m,
        "scan_group",
        o.and_then(|c| c.scan_group.as_ref()),
        n.scan_group.as_ref(),
    )?;
    set(
        &m,
        "origin",
        o.and_then(|c| c.origin.as_ref()),
        n.origin.as_ref(),
    )?;
    set_keyed(&m, "obf", o.map(|c| &c.obf), &n.obf, String::clone)?;
    set(&m, "note", o.and_then(|c| c.note.as_ref()), n.note.as_ref())?;
    set(
        &m,
        "suggestion",
        old.and_then(|c| c.suggestion.as_ref()),
        new.suggestion.as_ref(),
    )?;
    set_flag(&m, "trashed", old.map(|c| c.trashed), new.trashed)
}

fn write_page(pages: &LoroMap, id: &Id, old: Option<&Page>, new: &Page) -> LoroResult<()> {
    let m = open_or_create(pages, id, old.is_some(), PAGE_CHILDREN)?;
    let o = old.map(|p| &p.content);
    let n = &new.content;
    set_local_text(&m, "name", o.map(|c| &c.name), &n.name)?;
    set(&m, "kind", old.map(|p| &p.kind), Some(&new.kind))?;
    set(
        &m,
        "grid",
        old.and_then(|p| p.grid.as_ref()),
        new.grid.as_ref(),
    )?;
    set(
        &m,
        "background",
        o.and_then(|c| c.background.as_ref()),
        n.background.as_ref(),
    )?;
    set(
        &m,
        "auto_return",
        o.map(|c| &c.auto_return),
        Some(&n.auto_return),
    )?;
    set(
        &m,
        "colour_scheme",
        o.map(|c| &c.colour_scheme),
        Some(&n.colour_scheme),
    )?;
    set_keyed(
        &m,
        "zones",
        old.map(|p| &p.zones),
        &new.zones,
        Id::to_base32,
    )?;
    set_keyed(
        &m,
        "scan_groups",
        o.map(|c| &c.scan_groups),
        &n.scan_groups,
        Id::to_base32,
    )?;
    set(
        &m,
        "link",
        old.and_then(|p| p.link.as_ref()),
        new.link.as_ref(),
    )?;
    set_local_text(&m, "description", o.map(|c| &c.description), &n.description)?;
    set(
        &m,
        "origin",
        o.and_then(|c| c.origin.as_ref()),
        n.origin.as_ref(),
    )?;
    set_keyed(&m, "obf", o.map(|c| &c.obf), &n.obf, String::clone)?;
    set_flag(&m, "trashed", old.map(|p| p.trashed), new.trashed)
}

fn write_zone(zones: &LoroMap, id: &Id, old: Option<&Zone>, new: &Zone) -> LoroResult<()> {
    let m = open_or_create(zones, id, old.is_some(), ZONE_CHILDREN)?;
    let o = old.map(|z| &z.content);
    set_local_text(&m, "name", o.map(|c| &c.name), &new.content.name)?;
    set(&m, "kind", old.map(|z| &z.kind), Some(&new.kind))?;
    set(&m, "size", old.map(|z| &z.size), Some(&new.size))?;
    set(
        &m,
        "origin",
        o.and_then(|c| c.origin.as_ref()),
        new.content.origin.as_ref(),
    )?;
    set_flag(&m, "trashed", old.map(|z| z.trashed), new.trashed)
}

fn write_board(m: &LoroMap, old: Option<&Board>, new: &Board) -> LoroResult<()> {
    set(
        m,
        "home_page",
        old.map(|b| &b.home_page),
        Some(&new.home_page),
    )?;
    set(
        m,
        "keyboard_page",
        old.and_then(|b| b.keyboard_page.as_ref()),
        new.keyboard_page.as_ref(),
    )?;
    set(
        m,
        "colour_scheme",
        old.map(|b| &b.colour_scheme),
        Some(&new.colour_scheme),
    )?;
    set(
        m,
        "auto_return",
        old.map(|b| &b.auto_return),
        Some(&new.auto_return),
    )?;
    let (order, schemes) = match old {
        Some(_) => (
            match m.get("page_order") {
                Some(ValueOrContainer::Container(Container::MovableList(l))) => l,
                _ => return Err(not_found("page_order")),
            },
            child_map(m, "schemes")?,
        ),
        None => (
            m.insert_container("page_order", LoroMovableList::new())?,
            m.insert_container("schemes", LoroMap::new())?,
        ),
    };
    write_order(
        &order,
        old.map_or(&[][..], |b| &b.page_order),
        &new.page_order,
    )?;
    let old_schemes = old.map(|b| {
        b.schemes
            .iter()
            .map(|(k, v)| (k.to_base32(), v.clone()))
            .collect::<BTreeMap<_, _>>()
    });
    let new_schemes: BTreeMap<String, _> = new
        .schemes
        .iter()
        .map(|(k, v)| (k.to_base32(), v.clone()))
        .collect();
    if old_schemes.as_ref() != Some(&new_schemes) {
        set_entries(&schemes, old_schemes.as_ref(), &new_schemes)?;
    }
    Ok(())
}

/// Turns the movable list holding `old` into `new` with deletes, moves and
/// inserts, so concurrent reorders merge without duplicates.
fn write_order(list: &LoroMovableList, old: &[Id], new: &[Id]) -> LoroResult<()> {
    if old == new {
        return Ok(());
    }
    let mut current: Vec<Id> = old.to_vec();
    for i in (0..current.len()).rev() {
        if !new.contains(&current[i]) {
            list.delete(i, 1)?;
            current.remove(i);
        }
    }
    for (i, id) in new.iter().enumerate() {
        if current.get(i) == Some(id) {
            continue;
        }
        if let Some(j) = current.iter().position(|c| c == id) {
            list.mov(j, i)?;
            let moved = current.remove(j);
            current.insert(i, moved);
        } else {
            list.insert(i, id.to_loro())?;
            current.insert(i, *id);
        }
    }
    Ok(())
}
