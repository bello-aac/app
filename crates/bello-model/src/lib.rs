// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The Bello AAC data model, chunk D1: types and encoding.
//!
//! This crate implements the foundations of `docs/design/data-model.md`;
//! the byte-level rules are in `docs/design/data-model-wire-format.md`.
//!
//! | Module | What it provides |
//! | --- | --- |
//! | [`cbor`] | The wire format's deterministic CBOR profile: a value type, the one encoder and a strict decoder |
//! | [`codec`] | The data model's mapping onto the profile: field maps, enumerated values, keyed collections, lists, omission of nulls and empty collections |
//! | [`ids`] | [`Id`], [`AuthorId`], [`DeviceKeyId`] |
//! | [`values`] | [`Lang`], [`LocalText`], [`Colour`], [`CivilDate`], [`CivilTime`], [`Rect`], [`Area`], [`ImageRef`], [`Licence`], [`Provenance`] |
//! | [`deep`] | Document types and their schema roots, the Loro deep value mapping and the state hash |
//! | [`invariants`] | The design's rules, the invariant registry and [`Validate`] |
//!
//! Loro itself arrives in chunk D2: [`deep::DeepValue`] mirrors Loro's deep
//! values so the state hash is defined and tested without it.

pub mod cbor;
pub mod codec;
pub mod deep;
mod error;
pub mod ids;
pub mod invariants;
pub mod values;

pub use codec::{Decode, Encode, Required, from_bytes, to_bytes};
pub use deep::{DeepValue, DocumentRoots, DocumentType, StateHash, state_hash};
pub use error::{DecodeError, EncodeError, StateError};
pub use ids::{AuthorId, DeviceKeyId, Id};
pub use invariants::{Phase, Validate, validate};
pub use values::{
    Area, CivilDate, CivilTime, Colour, Fit, ImageRef, Lang, Licence, LocalText, Provenance,
    ProvenanceKind, Rect,
};
