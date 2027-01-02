// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Adding a file the author chose, end to end: prepare, seal, store, then
//! record it in the draft.

use std::collections::BTreeSet;

use crate::ids::Id;
use crate::vocab::draft::ActionError;

use super::check::size_limit;
use super::draft::{ImageIds, MediaDetails, MediaLibraryDraft};
use super::model::MediaKind;
use super::prepare::{PlatformDecoder, PrepareError, prepare_audio, prepare_image};
use super::seal::{BlobStore, MediaSealer, SealError, seal_file, seal_image};
use super::strip::Removed;

/// Why an import failed. Nothing is recorded in the draft; blobs already
/// stored are unreferenced and harmless.
#[derive(Debug)]
#[non_exhaustive]
pub enum ImportError {
    /// The file couldn't be prepared.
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

/// What the app tells the author after an audio import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioImport {
    /// True if the file went through the audio stripper (false only for a
    /// recording or speech file in a format the stripper doesn't handle).
    pub stripped: bool,
    /// What stripping removed.
    pub removed: BTreeSet<Removed>,
}

/// Adds an audio file to the media library: strips it
/// ([`prepare_audio`]), seals and stores it, and records it as one
/// `media.add` action. An imported file (any source but the app's own
/// recorder and speech renderer) that can't be stripped is refused before
/// anything is sealed. The platform supplies the duration, and the MIME type
/// used when the core doesn't recognise the format.
///
/// Only the app's own recorder may pass [`SourceKind::Recording`](super::model::SourceKind::Recording), and only
/// its speech renderer [`SourceKind::Speech`](super::model::SourceKind::Speech): a file from either is stored
/// as it is when the stripper doesn't handle its format, on the grounds that
/// those paths write no metadata. Every file the author picked (from the
/// files app, a voice memo app, the photo library, another board) must use
/// its own source, such as [`SourceKind::File`](super::model::SourceKind::File), so it is stripped or
/// refused.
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
) -> Result<AudioImport, ImportError> {
    if bytes.len() as u64 > size_limit(MediaKind::Audio) {
        return Err(ImportError::TooLarge);
    }
    let prepared = prepare_audio(bytes, mime, details.source.kind).map_err(ImportError::Prepare)?;
    let file = seal_file(&prepared.bytes, sealer, store).map_err(ImportError::Seal)?;
    draft
        .add_audio(id, &file, &prepared.mime, duration_ms, details)
        .map_err(ImportError::Action)?;
    Ok(AudioImport {
        stripped: prepared.stripped,
        removed: prepared.removed,
    })
}
