// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The vocabulary document's draft on Loro (data model chunk D2).
//!
//! | Module | What it provides |
//! | --- | --- |
//! | [`model`] | Pages, cells, zones, actions, word forms and the board, as read from the draft |
//! | [`draft`] | [`VocabularyDraft`]: the action API, action records and commit splitting |
//! | [`check`] | Invariants 2 to 10 |
//! | [`layout`] | Established cells' on-screen positions and [`LayoutImpact`] |
//! | [`read`] | Reading the draft from Loro, with container kinds checked against the schema |
//! | [`fixture`] | A generated board set for tests and benchmarks |
//!
//! # Draft layout
//!
//! The root containers are the vocabulary's schema roots, each a Loro map:
//! `meta` (`type` = 1, `schema` = `[1, 0]`), `board`, `pages`, `zones`,
//! `links` and `used_by`. Pages, zones and cells are map containers keyed by
//! their Id in base32; their fields are named as in the data model. LocalText
//! fields and the `cells`, `zones`, `scan_groups`, `forms`, `obf` and
//! `board.schemes` collections are nested map containers;
//! `board.page_order` is a movable list of page Ids. Everything else is a
//! plain value, encoded as [`value`] describes. An absent field means null,
//! empty or false.

pub mod check;
pub mod draft;
pub mod fixture;
pub mod layout;
pub mod model;
pub mod read;
pub mod value;
pub(crate) mod write;

pub use draft::{ActionError, LoadError, MAX_COMMIT_BYTES, VocabularyDraft};
pub use layout::LayoutImpact;
pub use model::*;
pub use read::{ReadError, ReadErrorKind};
pub use value::ValueError;

/// The vocabulary draft's schema version, `[major, minor]`.
pub const SCHEMA: (u32, u32) = (1, 0);
