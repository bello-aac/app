// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The publish payload: the plaintext of a kind 3 envelope (data model,
//! "Publish payload"; decoding rules in the data model wire format, section
//! 9.5).
//!
//! [`PublishPayload::decode`] checks the payload's own structure, with field
//! 13 read as a byte string. The published state inside field 13 is checked
//! afterwards by [`PublishPayload::vocabulary_state`] (and, in later chunks,
//! the other document types' states): decompression within
//! [`MAX_STATE_BYTES`], then the state's profile within [`STATE_MAX_ITEMS`],
//! then its structure.

use bello_cbor::{Limits, Value};
use bello_crypto::EnvelopeHash;

use crate::codec::{
    Decode, Encode, MapReader, MapWriter, expect_bytes, expect_fixed_array, expect_uint,
    from_bytes_with_limits, type_error,
};
use crate::deep::DocumentType;
use crate::enumerated;
use crate::error::{DecodeError, EncodeError};
use crate::ids::{DocumentId, Id};
use crate::media::MediaRef;
use crate::values::{CivilDate, CivilTime};

use super::compress::{self, MAX_STATE_BYTES, STATE_MAX_ITEMS};
use super::vocab_state::VocabularyState;

/// The payload version this code writes and reads.
pub const PAYLOAD_VERSION: u64 = 1;

/// The most CBOR data items a publish payload may hold, map keys included:
/// 2^18 (262,144). Field 13 is one byte string, so this bounds the media
/// records and summary items. A publisher whose payload would hold more is
/// refused before sealing; the 5,000-cell fixture's first publish with
/// 2,000 media records holds about 30,000.
pub const PAYLOAD_MAX_ITEMS: usize = 1 << 18;

/// The deepest nesting in a publish payload: the payload, the media record
/// list, a record and its MediaRef.
const PAYLOAD_MAX_DEPTH: usize = 4;

/// A set of documents published together (chunk D6 seals them).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishGroup {
    /// The group id, shared by every member publish.
    pub id: Id,
    /// The member document ids, strictly ascending.
    pub documents: Vec<DocumentId>,
}

/// A media item a publish refers to, with what a device needs to fetch,
/// open and show it without the media library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaRecord {
    /// The media Id (field 1).
    pub id: Id,
    /// Key, content address and padded length (field 2).
    pub media_ref: MediaRef,
    /// The MIME type (field 3).
    pub mime: String,
    /// Width in pixels (field 4).
    pub width: Option<u64>,
    /// Height in pixels (field 5).
    pub height: Option<u64>,
    /// Duration in milliseconds (field 6).
    pub duration_ms: Option<u64>,
    /// The rendition's Id (field 7).
    pub rendition: Option<Id>,
    /// The thumbnail's Id (field 8).
    pub thumb: Option<Id>,
}

enumerated! {
    /// What a summary item describes.
    pub enum SummaryItemType {
        /// A page.
        Page = 1 => "page",
        /// A cell.
        Cell = 2 => "cell",
        /// A zone, or its placement on a page.
        Zone = 3 => "zone",
        /// A calendar event.
        Event = 4 => "event",
        /// A template item.
        TemplateItem = 5 => "template_item",
        /// An override.
        Override = 6 => "override",
        /// A setting.
        Setting = 7 => "setting",
        /// A voice entry.
        VoiceEntry = 8 => "voice_entry",
        /// A page's grid size.
        GridSize = 9 => "grid_size",
    }
}

enumerated! {
    /// How a summary item changed.
    pub enum SummaryChange {
        /// Added.
        Added = 1 => "added",
        /// Changed.
        Changed = 2 => "changed",
        /// Moved.
        Moved = 3 => "moved",
        /// Hidden.
        Hidden = 4 => "hidden",
        /// Shown.
        Shown = 5 => "shown",
        /// Removed.
        Removed = 6 => "removed",
        /// Picture or colour changed.
        Appearance = 7 => "appearance",
    }
}

/// One step of a summary item's path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PathKey {
    /// An Id.
    Id(Id),
    /// A text key, for settings and voice fields, or a vocabulary board
    /// field.
    Text(String),
}

/// One line of a publish's change summary against its base.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SummaryItem {
    /// What changed (field 1).
    pub item: SummaryItemType,
    /// Where (field 2), never empty.
    pub path: Vec<PathKey>,
    /// How (field 3).
    pub change: SummaryChange,
    /// The item's CBOR in the base (field 4), for calendar items with a
    /// change flag.
    pub before: Option<Vec<u8>>,
}

/// A decoded publish payload. The state (field 13) stays compressed until
/// a caller asks for it.
#[derive(Clone, PartialEq, Eq)]
pub struct PublishPayload {
    /// The document type (field 2).
    pub doc_type: DocumentType,
    /// The state's schema, `[major, minor]` (field 3).
    pub schema: (u64, u64),
    /// The draft's version vector the state was built from: `(peer, counter
    /// end)`, strictly ascending by peer (field 4).
    pub source: Vec<(u64, u64)>,
    /// True for a partial publish (field 5).
    pub partial: bool,
    /// Version name (field 6).
    pub name: Option<String>,
    /// Note to the team (field 7).
    pub note: Option<String>,
    /// Claimed time, seconds since 1970 UTC on the publisher's clock, for
    /// display only (field 8).
    pub time: u64,
    /// When the publish takes effect, in the profile's time zone (field 9).
    pub effective_at: Option<(CivilDate, CivilTime)>,
    /// The envelope hash of the publish this was computed against (field
    /// 10).
    pub base: Option<EnvelopeHash>,
    /// The envelope hash of the publish whose state this restores (field
    /// 11).
    pub rollback_of: Option<EnvelopeHash>,
    /// The publish group (field 12).
    pub group: Option<PublishGroup>,
    /// The published state's deterministic CBOR, zstd-compressed (field 13).
    pub state: Vec<u8>,
    /// Records for every media item the state refers to, with renditions
    /// and thumbnails, strictly ascending by Id (field 14).
    pub media: Vec<MediaRecord>,
    /// The change summary against the base (field 15).
    pub summary: Vec<SummaryItem>,
    /// Live-added events this publish absorbs, strictly ascending (field
    /// 16, calendar only).
    pub absorbed: Vec<Id>,
}

impl core::fmt::Debug for PublishPayload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublishPayload")
            .field("doc_type", &self.doc_type)
            .field("schema", &self.schema)
            .field("partial", &self.partial)
            .field("time", &self.time)
            .field("base", &self.base)
            .field("state_len", &self.state.len())
            .field("media", &self.media.len())
            .field("summary", &self.summary.len())
            .finish_non_exhaustive()
    }
}

struct Hash32<'a>(&'a [u8; 32]);

impl Encode for Hash32<'_> {
    fn to_value(&self) -> Value {
        Value::Bytes(self.0.to_vec())
    }
}

impl crate::codec::Required for Hash32<'_> {}

fn hash32(value: &Value) -> Result<EnvelopeHash, DecodeError> {
    let b = expect_bytes(value)?;
    b.try_into()
        .map(EnvelopeHash)
        .map_err(|_| DecodeError::WrongSize)
}

/// Strictly ascending items: `unsorted-collection` or
/// `duplicate-collection-key` otherwise, checked as each item is read.
fn ascending<T, K: Ord>(
    value: &Value,
    f: impl Fn(&Value) -> Result<T, DecodeError>,
    key: impl Fn(&T) -> K,
) -> Result<Vec<T>, DecodeError> {
    let items = match value {
        Value::Array(items) if items.is_empty() => return Err(DecodeError::EmptyList),
        Value::Array(items) => items,
        other => return Err(type_error(other)),
    };
    let mut out: Vec<T> = Vec::with_capacity(items.len().min(256));
    for item in items {
        let x = f(item)?;
        if let Some(last) = out.last() {
            match key(&x).cmp(&key(last)) {
                core::cmp::Ordering::Equal => return Err(DecodeError::DuplicateCollectionKey),
                core::cmp::Ordering::Less => return Err(DecodeError::UnsortedCollection),
                core::cmp::Ordering::Greater => {}
            }
        }
        out.push(x);
    }
    Ok(out)
}

fn is_ascending<T, K: Ord>(items: &[T], key: impl Fn(&T) -> K) -> bool {
    items.windows(2).all(|w| key(&w[0]) < key(&w[1]))
}

fn uint_pair(value: &Value) -> Result<(u64, u64), DecodeError> {
    let [a, b] = expect_fixed_array::<2>(value)?;
    Ok((expect_uint(a)?, expect_uint(b)?))
}

fn pair_value(a: u64, b: u64) -> Value {
    Value::Array(vec![Value::Uint(a), Value::Uint(b)])
}

fn group_value(g: &PublishGroup) -> Value {
    MapWriter::new()
        .field(1, &g.id)
        .item(
            2,
            Some(Value::Array(
                g.documents
                    .iter()
                    .map(|d| Value::Bytes(d.0.to_vec()))
                    .collect(),
            )),
        )
        .finish()
}

fn group(value: &Value) -> Result<PublishGroup, DecodeError> {
    let r = MapReader::new(value, &[1, 2])?;
    Ok(PublishGroup {
        id: r.field(1)?,
        documents: r.field_with(2, |v| ascending(v, DocumentId::from_value, |d| d.0))?,
    })
}

impl Encode for MediaRecord {
    fn to_value(&self) -> Value {
        MapWriter::new()
            .field(1, &self.id)
            .field(2, &self.media_ref)
            .field(3, &self.mime)
            .optional(4, self.width.as_ref())
            .optional(5, self.height.as_ref())
            .optional(6, self.duration_ms.as_ref())
            .optional(7, self.rendition.as_ref())
            .optional(8, self.thumb.as_ref())
            .finish()
    }
}

impl crate::codec::Required for MediaRecord {}

impl Decode for MediaRecord {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let r = MapReader::new(value, &[1, 2, 3, 4, 5, 6, 7, 8])?;
        Ok(MediaRecord {
            id: r.field(1)?,
            media_ref: r.field(2)?,
            mime: r.field(3)?,
            width: r.optional(4)?,
            height: r.optional(5)?,
            duration_ms: r.optional(6)?,
            rendition: r.optional(7)?,
            thumb: r.optional(8)?,
        })
    }
}

fn path_key_value(k: &PathKey) -> Value {
    match k {
        PathKey::Id(id) => id.to_value(),
        PathKey::Text(t) => Value::Text(t.clone()),
    }
}

fn path_key(value: &Value) -> Result<PathKey, DecodeError> {
    match value {
        Value::Bytes(_) => Id::from_value(value).map(PathKey::Id),
        Value::Text(t) => Ok(PathKey::Text(t.clone())),
        other => Err(type_error(other)),
    }
}

impl Encode for SummaryItem {
    fn to_value(&self) -> Value {
        MapWriter::new()
            .field(1, &self.item)
            .item(
                2,
                Some(Value::Array(self.path.iter().map(path_key_value).collect())),
            )
            .field(3, &self.change)
            .item(4, self.before.as_ref().map(|b| Value::Bytes(b.clone())))
            .finish()
    }
}

impl crate::codec::Required for SummaryItem {}

impl Decode for SummaryItem {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let r = MapReader::new(value, &[1, 2, 3, 4])?;
        Ok(SummaryItem {
            item: r.field(1)?,
            path: r.field_with(2, |v| match v {
                Value::Array(items) if items.is_empty() => Err(DecodeError::EmptyList),
                Value::Array(items) => items.iter().map(path_key).collect(),
                other => Err(type_error(other)),
            })?,
            change: r.field(3)?,
            before: r
                .optional_value(4)
                .map(|v| expect_bytes(v).map(<[u8]>::to_vec))
                .transpose()?,
        })
    }
}

impl PublishPayload {
    /// The deterministic encoding. Fails, rather than write what
    /// [`decode`](Self::decode) would refuse, when the source version
    /// vector or a group's documents are empty, when a summary item's path
    /// is empty, when media records, absorbed ids, source peers or group
    /// documents are not strictly ascending, or when the payload holds more
    /// than [`PAYLOAD_MAX_ITEMS`] data items.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let unsorted = EncodeError::Cbor(bello_cbor::Error::UnsortedKeys);
        if self.source.is_empty()
            || self.group.as_ref().is_some_and(|g| g.documents.is_empty())
            || self.summary.iter().any(|s| s.path.is_empty())
        {
            return Err(EncodeError::Omitted);
        }
        if !is_ascending(&self.source, |p| p.0)
            || !is_ascending(&self.media, |m| m.id)
            || !is_ascending(&self.absorbed, |a| *a)
            || self
                .group
                .as_ref()
                .is_some_and(|g| !is_ascending(&g.documents, |d| d.0))
        {
            return Err(unsorted);
        }
        let list = |items: Vec<Value>| (!items.is_empty()).then_some(Value::Array(items));
        let value = MapWriter::new()
            .field(1, &PAYLOAD_VERSION)
            .field(2, &self.doc_type)
            .item(3, Some(pair_value(self.schema.0, self.schema.1)))
            .item(
                4,
                list(
                    self.source
                        .iter()
                        .map(|(p, c)| pair_value(*p, *c))
                        .collect(),
                ),
            )
            .field(5, &self.partial)
            .optional(6, self.name.as_ref())
            .optional(7, self.note.as_ref())
            .field(8, &self.time)
            .item(
                9,
                self.effective_at
                    .as_ref()
                    .map(|(d, t)| Value::Array(vec![d.to_value(), t.to_value()])),
            )
            .optional(10, self.base.as_ref().map(|h| Hash32(&h.0)).as_ref())
            .optional(11, self.rollback_of.as_ref().map(|h| Hash32(&h.0)).as_ref())
            .item(12, self.group.as_ref().map(group_value))
            .item(13, Some(Value::Bytes(self.state.clone())))
            .item(14, list(self.media.iter().map(Encode::to_value).collect()))
            .item(
                15,
                list(self.summary.iter().map(Encode::to_value).collect()),
            )
            .item(
                16,
                list(self.absorbed.iter().map(Encode::to_value).collect()),
            )
            .finish();
        if count_items(&value) > PAYLOAD_MAX_ITEMS {
            return Err(EncodeError::Cbor(bello_cbor::Error::TooManyItems));
        }
        Ok(bello_cbor::encode(&value)?)
    }

    /// Decodes a payload strictly, leaving the state compressed.
    ///
    /// | Error | When |
    /// | --- | --- |
    /// | a profile error | not profile CBOR, more than [`PAYLOAD_MAX_ITEMS`] items (`too-many-items`), or nested deeper than a payload can be (`too-deep`) |
    /// | `unknown-key`, `missing-key`, `wrong-type`, `null` | the map's shape |
    /// | `bad-enum` | a version other than 1, a type code outside 1 to 5, or a summary code outside its list |
    /// | `wrong-length`, `wrong-size` | a pair or `effective_at` of the wrong length, an Id or hash of the wrong size |
    /// | `empty-list` | an empty list |
    /// | `unsorted-collection`, `duplicate-collection-key` | source peers, group documents, media records or absorbed ids out of order or repeated |
    /// | `bad-text` | an `effective_at` date or time out of syntax |
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let value = bello_cbor::decode_with_limits(
            bytes,
            Limits {
                max_items: PAYLOAD_MAX_ITEMS,
                max_depth: PAYLOAD_MAX_DEPTH,
            },
        )?;
        let r = MapReader::new(&value, &(1..=16).collect::<Vec<_>>())?;
        if r.field_with(1, expect_uint)? != PAYLOAD_VERSION {
            return Err(DecodeError::BadEnum);
        }
        let doc_type: DocumentType = r.field(2)?;
        let schema = r.field_with(3, uint_pair)?;
        let source = r.field_with(4, |v| ascending(v, uint_pair, |p| p.0))?;
        let partial: bool = r.field(5)?;
        let name: Option<String> = r.optional(6)?;
        let note: Option<String> = r.optional(7)?;
        let time: u64 = r.field(8)?;
        let effective_at = r
            .optional_value(9)
            .map(|v| {
                let [d, t] = expect_fixed_array::<2>(v)?;
                Ok::<_, DecodeError>((CivilDate::from_value(d)?, CivilTime::from_value(t)?))
            })
            .transpose()?;
        let base = r.optional_value(10).map(hash32).transpose()?;
        let rollback_of = r.optional_value(11).map(hash32).transpose()?;
        let group = r.optional_value(12).map(group).transpose()?;
        let state = r.field_with(13, |v| expect_bytes(v).map(<[u8]>::to_vec))?;
        let media = r
            .optional_value(14)
            .map(|v| ascending(v, MediaRecord::from_value, |m| m.id))
            .transpose()?
            .unwrap_or_default();
        let summary: Vec<SummaryItem> = r.omittable(15)?;
        let absorbed = r
            .optional_value(16)
            .map(|v| ascending(v, Id::from_value, |a| *a))
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            doc_type,
            schema,
            source,
            partial,
            name,
            note,
            time,
            effective_at,
            base,
            rollback_of,
            group,
            state,
            media,
            summary,
            absorbed,
        })
    }

    /// The published state's encoding, decompressed within
    /// [`MAX_STATE_BYTES`] (`bad-compression`, `state-too-large`).
    pub fn state_bytes(&self) -> Result<Vec<u8>, DecodeError> {
        compress::decompress(&self.state)
    }

    /// The published vocabulary state: field 13 decompressed, then decoded
    /// strictly within [`STATE_MAX_ITEMS`]. Doesn't check the document type
    /// or schema; [`super::receive`] does.
    pub fn vocabulary_state(&self) -> Result<VocabularyState, DecodeError> {
        decode_state(&self.state_bytes()?)
    }
}

/// Decodes a published vocabulary state from its uncompressed encoding,
/// within [`STATE_MAX_ITEMS`] and the profile's 16 levels.
pub fn decode_state(bytes: &[u8]) -> Result<VocabularyState, DecodeError> {
    from_bytes_with_limits(
        bytes,
        Limits {
            max_items: STATE_MAX_ITEMS,
            max_depth: bello_cbor::MAX_DEPTH,
        },
    )
}

/// The number of CBOR data items in `value`, map keys included.
pub fn count_items(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(count_items).sum::<usize>(),
        Value::Map(entries) => {
            1 + entries
                .iter()
                .map(|(_, v)| 1 + count_items(v))
                .sum::<usize>()
        }
        _ => 1,
    }
}

/// Why a state can't go into a publish: it is over one of the bounds every
/// receiver applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateSizeError {
    /// More than [`MAX_STATE_BYTES`] encoded.
    TooManyBytes(usize),
    /// More than [`STATE_MAX_ITEMS`] data items.
    TooManyItems(usize),
}

/// Encodes and compresses a vocabulary state for field 13, refusing a
/// state any receiver would refuse.
pub fn encode_state(state: &VocabularyState) -> Result<(Vec<u8>, usize), StateSizeError> {
    let value = state.to_value();
    let items = count_items(&value);
    if items > STATE_MAX_ITEMS {
        return Err(StateSizeError::TooManyItems(items));
    }
    let bytes = bello_cbor::encode(&value).expect("a published state is within the profile");
    if bytes.len() > MAX_STATE_BYTES {
        return Err(StateSizeError::TooManyBytes(bytes.len()));
    }
    let len = bytes.len();
    Ok((compress::compress(&bytes), len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media::{ContentAddress, MediaKeyBytes};

    pub(crate) fn sample() -> PublishPayload {
        PublishPayload {
            doc_type: DocumentType::Vocabulary,
            schema: (1, 0),
            source: vec![(7, 12), (900, 3)],
            partial: false,
            name: Some("Swimming words".into()),
            note: None,
            time: 1_800_000_000,
            effective_at: None,
            base: Some(EnvelopeHash([0xbb; 32])),
            rollback_of: None,
            group: None,
            state: compress::compress(b"\xa1\x01\x00"),
            media: vec![MediaRecord {
                id: Id([1; 16]),
                media_ref: MediaRef {
                    key: MediaKeyBytes::new([2; 32]),
                    address: ContentAddress([3; 32]),
                    padded_len: 256,
                },
                mime: "image/png".into(),
                width: Some(64),
                height: Some(48),
                duration_ms: None,
                rendition: None,
                thumb: None,
            }],
            summary: vec![SummaryItem {
                item: SummaryItemType::Cell,
                path: vec![PathKey::Id(Id([4; 16])), PathKey::Id(Id([5; 16]))],
                change: SummaryChange::Moved,
                before: None,
            }],
            absorbed: vec![],
        }
    }

    #[test]
    fn round_trip() {
        let p = sample();
        let bytes = p.encode().unwrap();
        assert_eq!(PublishPayload::decode(&bytes).unwrap(), p);
        assert_eq!(p.state_bytes().unwrap(), b"\xa1\x01\x00");
    }

    #[test]
    fn encoder_refuses_what_decoder_would() {
        let mut p = sample();
        p.source.clear();
        assert_eq!(p.encode(), Err(EncodeError::Omitted));
        let mut p = sample();
        p.source = vec![(9, 1), (9, 2)];
        assert!(p.encode().is_err());
        let mut p = sample();
        p.media.push(p.media[0].clone());
        assert!(p.encode().is_err());
        let mut p = sample();
        p.summary[0].path.clear();
        assert_eq!(p.encode(), Err(EncodeError::Omitted));
    }

    #[test]
    fn item_budget() {
        let mut p = sample();
        let item = p.summary[0].clone();
        // Each summary item is 9 data items.
        p.summary = vec![item; PAYLOAD_MAX_ITEMS / 9 + 1];
        assert_eq!(
            p.encode(),
            Err(EncodeError::Cbor(bello_cbor::Error::TooManyItems))
        );
        let value = {
            let mut v = vec![(1u64, Value::Uint(1))];
            v.push((15, Value::Array(vec![Value::Uint(0); PAYLOAD_MAX_ITEMS])));
            Value::Map(v)
        };
        let bytes = bello_cbor::encode(&value).unwrap();
        assert_eq!(
            PublishPayload::decode(&bytes),
            Err(DecodeError::Cbor(bello_cbor::Error::TooManyItems))
        );
    }
}
