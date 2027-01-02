// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The media library's invariants, and the media references of other
//! documents (data model, "Validation rules and invariants", rules 2, 8 and
//! 11, and the media library's own rules).
//!
//! [`MediaLibrary`]'s [`Validate`] runs every invariant that applies in the
//! checker's phase over its live items. Trashed items are skipped, except as
//! the target of a reference, which must be live.
//!
//! Rule 11's second half, that stored originals and renditions carry no
//! location metadata, is about file bytes, which the draft doesn't hold: the
//! import path guarantees it ([`super::prepare::prepare_image`] only returns
//! stripped or re-encoded files, and [`super::strip::is_clean`] checks a
//! file). Rule 8's approval from history needs the document's history and
//! the membership log, so [`super::approval`] checks it at publish.

use bello_crypto::padding::padded_len;

use crate::ids::Id;
use crate::invariants::{Checker, Invariant, Phase, Segment, Validate};

use super::model::{MediaItem, MediaKind, MediaLibrary, SourceKind};
use super::strip::displayable_mime;
use super::{MAX_AUDIO_BYTES, MAX_IMAGE_BYTES, MAX_VIDEO_BYTES};

use Phase::{Merge as M, Publish as P, Receive as R, Write as W};

/// Rule 2, across documents: media references resolve.
pub static MEDIA_REFERENCES: Invariant = Invariant {
    id: "media-references",
    rule: Some(2),
    summary: "every media reference (an ImageRef, a cell's audio) names a live original media item of the right kind",
    phases: &[W, M, P, R],
};

/// Rule 2, inside the media library: renditions and thumbnails are linked
/// both ways.
pub static MEDIA_DERIVED: Invariant = Invariant {
    id: "media-derived",
    rule: Some(2),
    summary: "a rendition, thumbnail or derived_from reference names a live item; a rendition or thumbnail is an image derived from the original that names it, and has none of its own; an original's rendition and thumbnail differ",
    phases: &[W, M, P],
};

/// Rule 11: every platform can show every image.
pub static MEDIA_RENDITION: Invariant = Invariant {
    id: "media-rendition",
    rule: Some(11),
    summary: "every image in a format other than PNG, JPEG and WebP has a rendition, and renditions and thumbnails are PNG, JPEG or WebP",
    phases: &[W, P],
};

/// The MediaItem table: fields match the item's kind.
pub static MEDIA_FIELDS: Invariant = Invariant {
    id: "media-fields",
    rule: None,
    summary: "a media item's MIME type matches its kind; images have a width and height, audio a duration, video all three; the MediaRef's padded length is that of the plaintext length",
    phases: &[W, M, P],
};

/// The media library's size limits.
pub static MEDIA_SIZE: Invariant = Invariant {
    id: "media-size",
    rule: None,
    summary: "a media file is at most 32 MiB (image, audio) or 256 MiB (video)",
    phases: &[W, P],
};

/// Rule 8, at the write: AI images are marked.
pub static AI_MARKED: Invariant = Invariant {
    id: "ai-marked",
    rule: Some(8),
    summary: "an original from an AI source carries `ai`, and renditions and thumbnails carry none",
    phases: &[W, P],
};

/// Rule 8, at publish: AI images are approved, from history.
pub static AI_APPROVED: Invariant = Invariant {
    id: "ai-approved",
    rule: Some(8),
    summary: "an AI image is published only with an approval set by a device of an author who could publish, after its content was last set",
    phases: &[P],
};

/// The size limit for one file of `kind`.
pub fn size_limit(kind: MediaKind) -> u64 {
    match kind {
        MediaKind::Image => MAX_IMAGE_BYTES,
        MediaKind::Audio => MAX_AUDIO_BYTES,
        MediaKind::Video => MAX_VIDEO_BYTES,
    }
}

/// True if `mime` is a lowercase `type/subtype` whose type matches `kind`.
pub fn mime_matches(kind: MediaKind, mime: &str) -> bool {
    let Some((top, sub)) = mime.split_once('/') else {
        return false;
    };
    let expected = match kind {
        MediaKind::Image => "image",
        MediaKind::Audio => "audio",
        MediaKind::Video => "video",
    };
    top == expected
        && !sub.is_empty()
        && sub.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'+' | b'-')
        })
}

fn key(id: &Id) -> Segment {
    Segment::Key(id.to_base32())
}

impl Validate for MediaLibrary {
    fn validate(&self, c: &mut Checker) {
        c.within("items", |c| {
            for (id, item) in self.items.iter().filter(|(_, i)| !i.trashed) {
                c.within(key(id), |c| check_item(self, id, item, c));
            }
        });
    }
}

fn check_item(lib: &MediaLibrary, id: &Id, item: &MediaItem, c: &mut Checker) {
    let image = item.kind == MediaKind::Image;
    let visual = item.kind != MediaKind::Audio;
    let timed = item.kind != MediaKind::Image;
    c.within("mime", |c| {
        c.check(&MEDIA_FIELDS, || mime_matches(item.kind, &item.mime));
    });
    for (name, value) in [("width", item.width), ("height", item.height)] {
        c.within(name, |c| {
            c.check(&MEDIA_FIELDS, || match value {
                Some(n) => visual && n >= 1,
                None => !visual,
            });
        });
    }
    c.within("duration_ms", |c| {
        c.check(&MEDIA_FIELDS, || item.duration_ms.is_some() == timed);
    });
    c.within("ref", |c| {
        c.check(&MEDIA_FIELDS, || {
            item.len >= 1 && padded_len(item.len) == Some(item.media_ref.padded_len)
        });
    });
    c.within("len", |c| {
        c.check(&MEDIA_SIZE, || item.len <= size_limit(item.kind));
    });
    c.within("ai", |c| {
        c.check(&AI_MARKED, || match item.derived_from {
            None => item.source.kind != SourceKind::Ai || item.ai.is_some(),
            Some(_) => item.ai.is_none(),
        });
    });
    if let Some(original) = &item.derived_from {
        c.within("derived_from", |c| {
            c.check(&MEDIA_DERIVED, || {
                image
                    && item.rendition.is_none()
                    && item.thumb.is_none()
                    && lib.live(original).is_some_and(|o| {
                        o.is_original() && (o.rendition == Some(*id) || o.thumb == Some(*id))
                    })
            });
        });
        c.within("mime", |c| {
            c.check(&MEDIA_RENDITION, || displayable_mime(&item.mime));
        });
    }
    if item.rendition.is_some() {
        c.within("thumb", |c| {
            c.check(&MEDIA_DERIVED, || item.thumb != item.rendition);
        });
    }
    for (name, derived) in [("rendition", item.rendition), ("thumb", item.thumb)] {
        if let Some(d) = derived {
            c.within(name, |c| {
                c.check(&MEDIA_DERIVED, || {
                    d != *id
                        && lib.live(&d).is_some_and(|x| {
                            x.derived_from == Some(*id) && x.kind == MediaKind::Image
                        })
                });
            });
        }
    }
    if image && item.is_original() && !displayable_mime(&item.mime) {
        c.within("rendition", |c| {
            c.check(&MEDIA_RENDITION, || item.rendition.is_some());
        });
    }
}

/// Every violation of the media library's invariants in `phase`.
pub fn violations(lib: &MediaLibrary, phase: Phase) -> Vec<crate::invariants::Violation> {
    let mut c = Checker::new(phase);
    lib.validate(&mut c);
    c.finish().err().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media::model::{AiInfo, ContentAddress, MediaKeyBytes, MediaRef, Source};
    use crate::values::LocalText;

    fn item(mime: &str, derived_from: Option<Id>) -> MediaItem {
        MediaItem {
            kind: MediaKind::Image,
            mime: mime.into(),
            media_ref: MediaRef {
                key: MediaKeyBytes::new([1; 32]),
                address: ContentAddress([2; 32]),
                padded_len: 256,
            },
            len: 100,
            width: Some(10),
            height: Some(10),
            duration_ms: None,
            rendition: None,
            thumb: None,
            source: Source::new(SourceKind::File),
            licence: None,
            personal: false,
            ai: None,
            alt: LocalText::new(),
            derived_from,
            trashed: false,
        }
    }

    fn ids(lib: &MediaLibrary) -> Vec<(&'static str, String)> {
        violations(lib, Phase::Write)
            .into_iter()
            .map(|v| (v.invariant, v.path.to_string()))
            .collect()
    }

    const A: Id = Id([1; 16]);
    const B: Id = Id([2; 16]);
    const C: Id = Id([3; 16]);

    fn key(id: Id) -> String {
        id.to_base32()
    }

    /// States only a merge or a hostile writer can produce.
    #[test]
    fn links_between_originals_and_copies() {
        let mut lib = MediaLibrary::default();
        let mut original = item("image/heic", None);
        original.rendition = Some(B);
        lib.items.insert(A, original);
        // The rendition names another original.
        lib.items.insert(B, item("image/png", Some(C)));
        lib.items.insert(C, item("image/png", None));
        assert_eq!(
            ids(&lib),
            vec![
                ("media-derived", format!("items[{:?}].rendition", key(A))),
                ("media-derived", format!("items[{:?}].derived_from", key(B))),
            ]
        );
        // Fixed, then the rendition is trashed.
        lib.items.get_mut(&B).unwrap().derived_from = Some(A);
        assert!(ids(&lib).is_empty());
        lib.items.get_mut(&B).unwrap().trashed = true;
        assert_eq!(
            ids(&lib),
            vec![("media-derived", format!("items[{:?}].rendition", key(A)))]
        );
        // A rendition with a rendition of its own, in a format nobody shows.
        lib.items.get_mut(&B).unwrap().trashed = false;
        lib.items.get_mut(&B).unwrap().mime = "image/gif".into();
        lib.items.get_mut(&B).unwrap().thumb = Some(C);
        assert_eq!(
            ids(&lib),
            vec![
                ("media-derived", format!("items[{:?}].derived_from", key(B))),
                ("media-rendition", format!("items[{:?}].mime", key(B))),
                ("media-derived", format!("items[{:?}].thumb", key(B))),
            ]
        );
    }

    #[test]
    fn rendition_and_thumbnail_differ() {
        let mut lib = MediaLibrary::default();
        let mut original = item("image/heic", None);
        original.rendition = Some(B);
        original.thumb = Some(B);
        lib.items.insert(A, original);
        lib.items.insert(B, item("image/png", Some(A)));
        assert_eq!(
            ids(&lib),
            vec![("media-derived", format!("items[{:?}].thumb", key(A)))]
        );
    }

    #[test]
    fn ai_marking() {
        let mut lib = MediaLibrary::default();
        let mut ai = item("image/png", None);
        ai.source = Source::new(SourceKind::Ai);
        lib.items.insert(A, ai);
        assert_eq!(
            ids(&lib),
            vec![("ai-marked", format!("items[{:?}].ai", key(A)))]
        );
        let marker = AiInfo {
            model: "m".into(),
            approved: false,
        };
        lib.items.get_mut(&A).unwrap().ai = Some(marker.clone());
        lib.items.get_mut(&A).unwrap().thumb = Some(B);
        let mut thumb = item("image/jpeg", Some(A));
        thumb.ai = Some(marker);
        lib.items.insert(B, thumb);
        assert_eq!(
            ids(&lib),
            vec![("ai-marked", format!("items[{:?}].ai", key(B)))]
        );
    }

    #[test]
    fn fields_by_kind() {
        let mut lib = MediaLibrary::default();
        let mut audio = item("audio/mp4", None);
        audio.kind = MediaKind::Audio;
        lib.items.insert(A, audio);
        assert_eq!(
            ids(&lib),
            vec![
                ("media-fields", format!("items[{:?}].width", key(A))),
                ("media-fields", format!("items[{:?}].height", key(A))),
                ("media-fields", format!("items[{:?}].duration_ms", key(A))),
            ]
        );
        for (mime, ok) in [
            ("image/svg+xml", true),
            ("image/x-icon", true),
            ("image/PNG", false),
            ("image/", false),
            ("audio/png", false),
            ("image", false),
        ] {
            assert_eq!(mime_matches(MediaKind::Image, mime), ok, "{mime}");
        }
    }
}
