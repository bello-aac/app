// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! On-screen positions of established cells, and what a change does to
//! them (data model, "Moves and the stable core").
//!
//! An established cell is one that is visible or hidden in the latest
//! accepted publish; the publishing chunk (D5) supplies the set. Its
//! on-screen positions are its absolute placements on every page where it
//! appears: a page cell on its page, a zone cell on every page that places
//! the zone, offset by the placement.
//!
//! A [`LayoutImpact`] lists what a change does to those positions: the
//! established cells that move on a page or stop appearing on a page where
//! they appeared, and the pages whose grid size changes while they show an
//! established cell (a grid change rescales every cell on the page). Only a
//! confirmed layout action may have a non-empty impact. Trashing is not a
//! layout change: a cell that disappears because it, its page or its zone
//! was trashed is left out here, and the publisher confirms it (chunk D5).

use std::collections::{BTreeMap, BTreeSet};

use crate::ids::Id;
use crate::values::Rect;

use super::model::{GridSize, Placement, Vocabulary};

/// What a change does to established cells' on-screen positions. The UI
/// shows it, offering hide or an empty cell first, and passes it back
/// unchanged to confirm. It names the exact result, before and after, so a
/// confirmation never covers a different destination, a different size or
/// a state that changed in between (for example through a merge).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LayoutImpact {
    /// `(cell, page)` to `(before, after)`: established cells whose position
    /// on the page changes, or that stop appearing on it (`after` is
    /// `None`).
    pub moved: BTreeMap<(Id, Id), (Placement, Option<Placement>)>,
    /// Page to `(before, after)` grid size: pages whose grid changes while
    /// they show an established cell.
    pub rescaled: BTreeMap<Id, (Option<GridSize>, Option<GridSize>)>,
}

impl LayoutImpact {
    /// True if the change leaves every established position as it was.
    pub fn is_empty(&self) -> bool {
        self.moved.is_empty() && self.rescaled.is_empty()
    }
}

/// `(cell, page)` to placement, for every established cell that appears on
/// a live page.
pub fn on_screen_positions(
    v: &Vocabulary,
    established: &BTreeSet<Id>,
) -> BTreeMap<(Id, Id), Placement> {
    let mut out = BTreeMap::new();
    if established.is_empty() {
        return out;
    }
    for (pid, page) in v.pages.iter().filter(|(_, p)| !p.trashed) {
        for (cid, cell) in &page.cells {
            if established.contains(cid) && !cell.trashed {
                let at = cell.placement();
                if at != Placement::Unplaced {
                    out.insert((*cid, *pid), at);
                }
            }
        }
        for (zid, place) in &page.zones {
            let Some(zone) = v.zones.get(zid).filter(|z| !z.trashed) else {
                continue;
            };
            for (cid, cell) in &zone.cells {
                if !established.contains(cid) || cell.trashed {
                    continue;
                }
                if let Some(r) = cell.rect {
                    let abs = Rect {
                        row: r.row.saturating_add(place.row),
                        col: r.col.saturating_add(place.col),
                        ..r
                    };
                    out.insert((*cid, *pid), Placement::Rect(abs));
                }
            }
        }
    }
    out
}

fn trashed_away(v: &Vocabulary, cell: Id, page: Id) -> bool {
    let page_gone = v.pages.get(&page).is_none_or(|p| p.trashed);
    if page_gone {
        return true;
    }
    if let Some(c) = v.pages.get(&page).and_then(|p| p.cells.get(&cell)) {
        return c.trashed;
    }
    v.zones
        .values()
        .any(|z| z.cells.get(&cell).is_some_and(|c| c.trashed || z.trashed))
}

/// What changing `before` into `after` does to established cells.
pub fn impact(before: &Vocabulary, after: &Vocabulary, established: &BTreeSet<Id>) -> LayoutImpact {
    let old = on_screen_positions(before, established);
    if old.is_empty() {
        return LayoutImpact::default();
    }
    let new = on_screen_positions(after, established);
    let mut out = LayoutImpact::default();
    for (key, at) in &old {
        match new.get(key) {
            Some(now) if now == at => {}
            Some(now) => {
                out.moved.insert(*key, (*at, Some(*now)));
            }
            None => {
                if !trashed_away(after, key.0, key.1) {
                    out.moved.insert(*key, (*at, None));
                }
            }
        }
    }
    let shown: BTreeSet<Id> = old.keys().map(|(_, p)| *p).collect();
    for pid in shown {
        let (Some(a), Some(b)) = (before.pages.get(&pid), after.pages.get(&pid)) else {
            continue;
        };
        if !b.trashed && a.grid != b.grid {
            out.rescaled.insert(pid, (a.grid, b.grid));
        }
    }
    out
}
