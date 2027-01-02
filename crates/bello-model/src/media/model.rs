// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The media library's entities, as read from the Loro document (data model,
//! "Media library document").

use std::collections::BTreeMap;

use bello_cbor::Value;
use zeroize::Zeroize;

use crate::codec::{Decode, Encode, MapReader, MapWriter, Required, expect_bytes};
use crate::enumerated;
use crate::error::DecodeError;
use crate::ids::Id;
use crate::values::{Licence, LocalText};

enumerated! {
    /// What a media item holds.
    pub enum MediaKind {
        /// A still or animated picture.
        Image = 1 => "image",
        /// A recording or rendered speech.
        Audio = 2 => "audio",
        /// A video.
        Video = 3 => "video",
    }
}

enumerated! {
    /// Where a media item came from.
    pub enum SourceKind {
        /// Taken with the device's camera.
        Camera = 1 => "camera",
        /// Chosen from the device's photo library.
        PhotoLibrary = 2 => "photo_library",
        /// Chosen from a file.
        File = 3 => "file",
        /// Drawn in the app.
        Drawing = 4 => "drawing",
        /// An entry of a symbol set (`set` and `set_item` name it).
        SymbolSet = 5 => "symbol_set",
        /// Bello's own icons.
        BelloIcons = 6 => "bello_icons",
        /// Made by an AI model; can't be published until approved.
        Ai = 7 => "ai",
        /// From an imported board file.
        Import = 8 => "import",
        /// Copied from another space.
        Copy = 9 => "copy",
        /// Rendered speech audio.
        Speech = 10 => "speech",
        /// Recorded with the device's microphone.
        Recording = 11 => "recording",
    }
}

impl SourceKind {
    /// The default of the `personal` flag for a new item of `kind` from this
    /// source: true for the family's own photos and drawings (camera, photo
    /// library, drawing) and for all audio (recordings and imported sound
    /// files alike, such as voice memos) except rendered speech, which the
    /// app makes from the board's words. The author can change it. (If
    /// voices built from a family member's recordings, banked or cloned,
    /// are ever offered, speech rendered with one should default to
    /// personal too; that needs the voice, which this doesn't see.)
    pub fn personal_by_default(self, kind: MediaKind) -> bool {
        match kind {
            MediaKind::Audio => self != SourceKind::Speech,
            _ => matches!(
                self,
                SourceKind::Camera
                    | SourceKind::PhotoLibrary
                    | SourceKind::Drawing
                    | SourceKind::Recording
            ),
        }
    }
}

/// `source`: where a media item came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    /// The kind of source.
    pub kind: SourceKind,
    /// The symbol set, for `symbol_set` and `bello_icons`.
    pub set: Option<String>,
    /// The entry in the symbol set.
    pub set_item: Option<String>,
    /// Where the file came from, if the author wants it recorded.
    pub url: Option<String>,
}

impl Source {
    /// A source of `kind` with no other details.
    pub fn new(kind: SourceKind) -> Self {
        Self {
            kind,
            set: None,
            set_item: None,
            url: None,
        }
    }
}

/// `ai`: an AI-made image and whether a person approved it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiInfo {
    /// The model that made it.
    pub model: String,
    /// True once approved. An approval counts only if the change that set it
    /// was signed by a device of an author who could publish ([`super::approval`]).
    pub approved: bool,
}

/// A media key: 32 secret bytes, zeroized on drop and redacted in `Debug`.
///
/// It lives only inside encrypted documents: the media library draft and
/// publish payloads' MediaRecords. It never crosses the UniFFI boundary.
#[derive(Clone, PartialEq, Eq)]
pub struct MediaKeyBytes(pub(crate) [u8; 32]);

impl MediaKeyBytes {
    /// Wraps key bytes.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The key bytes, for decrypting the blob.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for MediaKeyBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for MediaKeyBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MediaKeyBytes(redacted)")
    }
}

/// A content address: the SHA-256 of a whole encrypted blob.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentAddress(pub [u8; 32]);

impl core::fmt::Debug for ContentAddress {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ContentAddress(")?;
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

/// The wire format's MediaRef (section 7): `{1: media key, 2: content
/// address, 3: padded plaintext length}`. Stored in the draft as a byte
/// string holding exactly this encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaRef {
    /// The file's random media key.
    pub key: MediaKeyBytes,
    /// The blob's content address.
    pub address: ContentAddress,
    /// The padded plaintext length.
    pub padded_len: u64,
}

struct Bytes32<'a>(&'a [u8; 32]);

impl Encode for Bytes32<'_> {
    fn to_value(&self) -> Value {
        Value::Bytes(self.0.to_vec())
    }
}

impl Required for Bytes32<'_> {}

fn bytes32(value: &Value) -> Result<[u8; 32], DecodeError> {
    expect_bytes(value)?
        .try_into()
        .map_err(|_| DecodeError::WrongSize)
}

impl Encode for MediaRef {
    fn to_value(&self) -> Value {
        MapWriter::new()
            .field(1, &Bytes32(&self.key.0))
            .field(2, &Bytes32(&self.address.0))
            .field(3, &self.padded_len)
            .finish()
    }
}

impl Required for MediaRef {}

impl Decode for MediaRef {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let r = MapReader::new(value, &[1, 2, 3])?;
        Ok(MediaRef {
            key: MediaKeyBytes(r.field_with(1, bytes32)?),
            address: ContentAddress(r.field_with(2, bytes32)?),
            padded_len: r.field(3)?,
        })
    }
}

/// One media item: an original, or a rendition or thumbnail of one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaItem {
    /// Image, audio or video.
    pub kind: MediaKind,
    /// The file's MIME type, such as `image/heic`.
    pub mime: String,
    /// Where the encrypted file is and how to open it.
    pub media_ref: MediaRef,
    /// Plaintext length in bytes.
    pub len: u64,
    /// Width in pixels, as displayed (after any Exif orientation).
    pub width: Option<u32>,
    /// Height in pixels, as displayed.
    pub height: Option<u32>,
    /// Duration of audio and video.
    pub duration_ms: Option<u64>,
    /// A display copy in PNG, JPEG or WebP.
    pub rendition: Option<Id>,
    /// A small display copy.
    pub thumb: Option<Id>,
    /// Where it came from.
    pub source: Source,
    /// Licence; `None` or all-null fields mean unknown.
    pub licence: Option<Licence>,
    /// True for the family's own photos, drawings and recordings.
    pub personal: bool,
    /// Set for AI-made images.
    pub ai: Option<AiInfo>,
    /// Optional description, for previews and the profile photo.
    pub alt: LocalText,
    /// For renditions and thumbnails: the original.
    pub derived_from: Option<Id>,
    /// Draft only.
    pub trashed: bool,
}

impl MediaItem {
    /// True for an original (not a rendition or thumbnail).
    pub fn is_original(&self) -> bool {
        self.derived_from.is_none()
    }

    /// The longer side in pixels, for images and videos.
    pub fn longest_side(&self) -> Option<u32> {
        Some(self.width?.max(self.height?))
    }
}

/// The whole media library draft.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MediaLibrary {
    /// True once `meta` is written.
    pub created: bool,
    /// Every item, by Id.
    pub items: BTreeMap<Id, MediaItem>,
}

impl MediaLibrary {
    /// A live (not trashed) item.
    pub fn live(&self, id: &Id) -> Option<&MediaItem> {
        self.items.get(id).filter(|i| !i.trashed)
    }

    /// What other documents need to check their media references.
    pub fn catalog(&self) -> MediaCatalog {
        MediaCatalog(
            self.items
                .iter()
                .map(|(id, i)| {
                    (
                        *id,
                        CatalogEntry {
                            kind: i.kind,
                            live: !i.trashed,
                            original: i.is_original(),
                        },
                    )
                })
                .collect(),
        )
    }

    /// The item to show for `id` at `pixels` on its longer side: the
    /// thumbnail if it is large enough, else the rendition, else the
    /// original. `None` if `id` isn't a live item.
    pub fn display_item(&self, id: &Id, pixels: u32) -> Option<Id> {
        let item = self.live(id)?;
        if let Some(t) = item.thumb
            && self
                .live(&t)
                .and_then(MediaItem::longest_side)
                .is_some_and(|side| side >= pixels)
        {
            return Some(t);
        }
        if let Some(r) = item.rendition
            && self.live(&r).is_some()
        {
            return Some(r);
        }
        Some(*id)
    }
}

/// One item as seen from another document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogEntry {
    /// Image, audio or video.
    pub kind: MediaKind,
    /// False if trashed.
    pub live: bool,
    /// False for renditions and thumbnails.
    pub original: bool,
}

/// The media library's items as other documents see them: enough to check
/// that their media references resolve (rule 2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MediaCatalog(pub BTreeMap<Id, CatalogEntry>);

impl MediaCatalog {
    /// True if `id` names a live original of `kind`.
    pub fn resolves(&self, id: &Id, kind: MediaKind) -> bool {
        self.0
            .get(id)
            .is_some_and(|e| e.live && e.original && e.kind == kind)
    }
}
