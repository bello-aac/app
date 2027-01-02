// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Adding a file the author chose, end to end: prepare, seal, store, then
//! record it in the draft.

use std::collections::BTreeSet;

use crate::ids::Id;
use crate::vocab::draft::ActionError;

use super::check::size_limit;
use super::draft::{
    AUDIO_SOURCE_REFUSED, ImageIds, MediaDetails, MediaLibraryDraft, audio_source_allowed,
};
use super::model::MediaKind;
use super::prepare::{PlatformDecoder, PrepareError, prepare_image};
use super::seal::{BlobStore, MediaSealer, SealError, seal_file, seal_image};
use super::strip::Removed;

/// Why an import failed. Nothing is recorded in the draft; blobs already
/// stored are unreferenced and harmless.
#[derive(Debug)]
#[non_exhaustive]
pub enum ImportError {
    /// The image couldn't be prepared.
    Prepare(PrepareError),
    /// A file is over its size limit.
    TooLarge,
    /// Sealing or storing failed.
    Seal(SealError),
    /// The draft refused the action.
    Action(ActionError),
}

impl core::fmt::Display for ImportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ImportError::Prepare(e) => write!(f, "{e}"),
            ImportError::TooLarge => f.write_str("the file is over its size limit"),
            ImportError::Seal(e) => write!(f, "{e}"),
            ImportError::Action(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ImportError {}

/// What the app tells the author after an image import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageImport {
    /// True if the original couldn't be stripped as it was, so a re-encoded
    /// copy was stored instead.
    pub reencoded: bool,
    /// What stripping removed.
    pub removed: BTreeSet<Removed>,
    /// True if a rendition was made.
    pub rendition: bool,
    /// True if a thumbnail was made.
    pub thumb: bool,
}

/// Adds an image file to the media library: strips or re-encodes it, makes
/// its rendition and thumbnail, seals and stores every file, and records
/// them as one `media.add` action.
pub fn import_image(
    draft: &mut MediaLibraryDraft,
    ids: ImageIds,
    bytes: &[u8],
    details: &MediaDetails,
    platform: &dyn PlatformDecoder,
    sealer: &dyn MediaSealer,
    store: &mut dyn BlobStore,
) -> Result<ImageImport, ImportError> {
    let prepared = prepare_image(bytes, platform).map_err(ImportError::Prepare)?;
    let sealed = seal_image(&prepared, sealer, store).map_err(ImportError::Seal)?;
    draft
        .add_image(ids, &sealed, details)
        .map_err(ImportError::Action)?;
    Ok(ImageImport {
        reencoded: prepared.reencoded,
        removed: prepared.removed,
        rendition: prepared.rendition.is_some(),
        thumb: prepared.thumb.is_some(),
    })
}

/// Adds an audio file to the media library: a recording from the app's own
/// recorder or rendered speech; other sources are refused before anything is
/// sealed ([`MediaLibraryDraft::add_audio`]). The platform supplies its MIME
/// type and duration.
#[allow(clippy::too_many_arguments)]
pub fn import_audio(
    draft: &mut MediaLibraryDraft,
    id: Id,
    bytes: &[u8],
    mime: &str,
    duration_ms: u64,
    details: &MediaDetails,
    sealer: &dyn MediaSealer,
    store: &mut dyn BlobStore,
) -> Result<(), ImportError> {
    if !audio_source_allowed(details.source.kind) {
        return Err(ImportError::Action(ActionError::InvalidArgument(
            AUDIO_SOURCE_REFUSED,
        )));
    }
    if bytes.len() as u64 > size_limit(MediaKind::Audio) {
        return Err(ImportError::TooLarge);
    }
    let file = seal_file(bytes, sealer, store).map_err(ImportError::Seal)?;
    draft
        .add_audio(id, &file, mime, duration_ms, details)
        .map_err(ImportError::Action)
}
