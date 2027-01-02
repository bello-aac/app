// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The media library (data model chunk D3).
//!
//! | Module | What it provides |
//! | --- | --- |
//! | [`model`] | Media items, MediaRef, source, licence, personal flag, AI marker, and the [`MediaCatalog`] other documents check references against |
//! | [`draft`] | [`MediaLibraryDraft`]: the action API on Loro |
//! | [`check`] | The media invariants: rules 2, 8 and 11 and the item table's own rules |
//! | [`approval`] | AI approval from history |
//! | [`strip`] | Metadata stripping without re-encoding: JPEG, PNG, WebP, GIF, HEIF/HEIC/AVIF; MP4/M4A/3GP, MP3 and WAV audio; the SVG cleaner |
//! | [`prepare`] | Stripping or re-encoding, renditions and thumbnails; stripping audio; [`PlatformDecoder`] for formats the core can't decode |
//! | [`seal`] | [`MediaSealer`] with `bello-crypto`'s STREAM ([`StreamSealer`]) and [`BlobStore`] |
//! | [`import`] | Prepare, seal, store and record a file in one call |
//! | [`layout`] | How an ImageRef's crop, fit, padding and background place an image in a cell |
//! | [`read`] | Reading the draft from Loro, with container kinds checked against the schema |
//!
//! # Draft layout
//!
//! The root containers are the media library's schema roots, each a Loro
//! map: `meta` (`type` = 5, `schema` = `[1, 0]`) and `items`. Items are map
//! containers keyed by their Id in base32, with fields named as in the data
//! model (`ref` holds the MediaRef's exact CBOR encoding as binary). `alt` is
//! a nested map container created with its item; every other field is a
//! plain value, stored as [`value`] describes. An absent field means null,
//! empty or false.

pub mod approval;
pub mod check;
pub mod draft;
pub mod import;
pub mod layout;
pub mod model;
pub mod prepare;
pub mod read;
pub mod seal;
pub mod strip;
pub mod value;
mod write;

pub use approval::{Approval, ApprovalAuthority, ApprovalChange};
pub use draft::{ImageIds, MediaDetails, MediaEdit, MediaLibraryDraft};
pub use model::*;
pub use prepare::{
    NoPlatformDecoder, PlatformDecoder, PreparedAudio, PreparedImage, prepare_audio, prepare_image,
};
pub use seal::{BlobStore, MediaSealer, MemoryBlobStore, StreamSealer};

/// The media library draft's schema version, `[major, minor]`.
pub const SCHEMA: (u32, u32) = (1, 0);

/// The largest image file, in bytes.
pub const MAX_IMAGE_BYTES: u64 = 32 << 20;

/// The largest audio file, in bytes.
pub const MAX_AUDIO_BYTES: u64 = 32 << 20;

/// The largest video file, in bytes.
pub const MAX_VIDEO_BYTES: u64 = 256 << 20;

/// The longer side of a rendition, at most, in pixels.
pub const RENDITION_MAX: u32 = 2048;

/// The longer side of a thumbnail, at most, in pixels.
pub const THUMB_MAX: u32 = 512;
