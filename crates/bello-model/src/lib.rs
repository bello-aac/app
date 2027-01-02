// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The Bello AAC data model: chunk D1 (types and encoding), chunk D2 (the
//! vocabulary draft on Loro), chunk D3 (the media library) and chunk D4
//! (change payloads, rebuilds and space creation) and chunk D5 (publishing).
//!
//! This crate implements `docs/design/data-model.md`; the byte-level rules
//! are in `docs/design/data-model-wire-format.md`.
//!
//! | Module | What it provides |
//! | --- | --- |
//! | [`cbor`] | The `bello-cbor` crate, re-exported: the wire format's deterministic CBOR profile, whose [`cbor::Value`] the codec reads and writes |
//! | [`codec`] | The data model's mapping onto the profile: field maps, enumerated values, keyed collections, lists, omission of nulls and empty collections |
//! | [`ids`] | [`Id`], [`AuthorId`], [`DeviceKeyId`], [`SpaceId`], [`DocumentId`] |
//! | [`values`] | [`Lang`], [`LocalText`], [`Colour`], [`CivilDate`], [`CivilTime`], [`Rect`], [`Area`], [`ImageRef`], [`Licence`], [`Provenance`] |
//! | [`deep`] | Document types and their schema roots, the Loro deep value mapping and the state hash |
//! | [`invariants`] | The design's rules, the invariant registry and [`Validate`] |
//! | [`crdt`] | Loro configuration, and the walker from a Loro document to [`DocumentRoots`] |
//! | [`peer`] | Peer id derivation, sessions and the single-writer store lock |
//! | [`record`] | Action records, the commit message of every change |
//! | [`vocab`] | The vocabulary draft: entities, the action API, invariants 2 to 10, layout confirmations |
//! | [`media`] | The media library: media items, metadata stripping, renditions and thumbnails, AI approval from history, sealing behind a trait |
//! | [`space`] | Space creation: the document directory, genesis settings, each document's initial change, routing envelopes by document id |
//! | [`change`] | [`ChangePayload`], the plaintext of a change envelope |
//! | [`outbox`] | Sealing a device's own commits into change envelopes, whole commits at a time |
//! | [`replica`] | Building a document from accepted change envelopes: peer binding checks, holds, quarantine, dependent quarantine, rebuilds |
//! | [`reapply`] | "Re-apply my changes" for an author's quarantined work |
//! | [`accepted`] | Routing `bello-log`'s accepted set to each document's replica |
//! | [`publish`] | Publishing: publish payloads, the published vocabulary state, building and sealing publishes, and choosing which publish a communicator device shows |

/// The wire format's deterministic CBOR profile. Re-exported because
/// [`Encode`] and [`Decode`] work on its [`Value`](cbor::Value), and so that
/// [`enumerated!`] can name it.
pub use bello_cbor as cbor;

pub mod accepted;
pub mod change;
pub mod codec;
pub mod crdt;
pub mod deep;
mod error;
pub mod ids;
pub mod invariants;
pub mod media;
pub mod outbox;
pub mod peer;
pub mod publish;
pub mod reapply;
pub mod record;
pub mod replica;
pub mod space;
pub mod values;
pub mod vocab;

pub use change::ChangePayload;
pub use codec::{Decode, Encode, Required, from_bytes, to_bytes};
pub use deep::{DeepValue, DocumentRoots, DocumentType, StateHash, state_hash};
pub use error::{DecodeError, EncodeError, StateError};
pub use ids::{AuthorId, DeviceKeyId, DocumentId, Id, SpaceId};
pub use invariants::{Phase, Validate, validate};
pub use values::{
    Area, CivilDate, CivilTime, Colour, Fit, ImageRef, Lang, Licence, LocalText, Provenance,
    ProvenanceKind, Rect,
};
