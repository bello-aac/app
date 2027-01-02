// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Value types shared by every document (data model, "Identifiers and value
//! types"), with their published-state encodings.
//!
//! Small value structures are maps keyed by each field's 1-based position in
//! the order the design writes them; [`Rect`] and [`Area`] are four-element
//! arrays. Null fields are omitted. The CDDL is in
//! `docs/design/data-model-wire-format.md`.

use core::fmt;
use std::collections::BTreeMap;

use crate::cbor::Value;
use crate::codec::{
    CollectionKey, Decode, Encode, MapReader, MapWriter, Required, expect_fixed_array, expect_text,
    uint_in,
};
use crate::enumerated;
use crate::error::DecodeError;
use crate::ids::Id;

/// A BCP 47 language tag such as `en-GB` or `es`, in canonical case.
///
/// Language tags are compared as bytes wherever they are keys, so the type
/// accepts only one spelling of each tag: the case RFC 5646 section 2.1.1
/// recommends. See [`Lang::parse`] for the exact syntax.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Lang(String);

impl Lang {
    /// Parses a language tag. Accepted tags are exactly the `langtag` and
    /// `privateuse` productions of RFC 5646 section 2.1, in the canonical
    /// case of section 2.1.1, with no repeated variant or singleton:
    ///
    /// - language: 2 or 3 letters with up to three 3-letter extlangs, or 4
    ///   letters, or 5 to 8 letters; lowercase;
    /// - script: 4 letters, title case (`Latn`);
    /// - region: 2 letters, uppercase (`GB`), or 3 digits (`419`);
    /// - variants: 5 to 8 letters or digits, or a digit and 3 letters or
    ///   digits; lowercase; no variant twice;
    /// - extensions: a singleton other than `x`, then one or more subtags of
    ///   2 to 8 letters or digits; lowercase; no singleton twice;
    /// - private use: `x`, then one or more subtags of 1 to 8 letters or
    ///   digits; lowercase. A whole tag may be private use (`x-whatever`).
    ///
    /// Grandfathered tags (`i-klingon`, `zh-min-nan`) are not accepted.
    /// Whether subtags are registered is not checked.
    pub fn parse(text: &str) -> Option<Self> {
        let subtags: Vec<&[u8]> = text.split('-').map(str::as_bytes).collect();
        let ok = subtags
            .iter()
            .all(|s| (1..=8).contains(&s.len()) && s.iter().all(u8::is_ascii_alphanumeric));
        (ok && lang_tag_subtags(&subtags)).then(|| Self(text.to_owned()))
    }

    /// The tag's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_lower_alpha(s: &[u8]) -> bool {
    s.iter().all(u8::is_ascii_lowercase)
}

/// Letters lowercase, digits allowed.
fn is_lower_alnum(s: &[u8]) -> bool {
    s.iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// The RFC 5646 `langtag` or `privateuse` production over subtags already
/// known to be 1 to 8 ASCII letters or digits, in canonical case.
fn lang_tag_subtags(subtags: &[&[u8]]) -> bool {
    let mut rest = subtags;
    let private_use = |rest: &[&[u8]]| {
        rest.len() >= 2 && rest[0] == b"x" && rest[1..].iter().all(|s| is_lower_alnum(s))
    };
    if rest.first() == Some(&&b"x"[..]) {
        return private_use(rest);
    }

    // language
    let Some((first, tail)) = rest.split_first() else {
        return false;
    };
    if !(is_lower_alpha(first) && (2..=8).contains(&first.len())) {
        return false;
    }
    rest = tail;
    if first.len() <= 3 {
        // up to three extlangs
        let mut n = 0;
        while n < 3
            && rest
                .first()
                .is_some_and(|s| s.len() == 3 && is_lower_alpha(s))
        {
            rest = &rest[1..];
            n += 1;
        }
    }
    // script
    if let Some(s) = rest.first()
        && s.len() == 4
        && s[0].is_ascii_uppercase()
        && is_lower_alpha(&s[1..])
    {
        rest = &rest[1..];
    }
    // region
    if let Some(s) = rest.first()
        && ((s.len() == 2 && s.iter().all(u8::is_ascii_uppercase))
            || (s.len() == 3 && s.iter().all(u8::is_ascii_digit)))
    {
        rest = &rest[1..];
    }
    // variants
    let mut variants: Vec<&[u8]> = Vec::new();
    while let Some(s) = rest.first() {
        let variant = is_lower_alnum(s)
            && ((5..=8).contains(&s.len()) || (s.len() == 4 && s[0].is_ascii_digit()));
        if !variant {
            break;
        }
        if variants.contains(s) {
            return false;
        }
        variants.push(s);
        rest = &rest[1..];
    }
    // extensions
    let mut singletons: Vec<u8> = Vec::new();
    while let Some(s) = rest.first() {
        if s.len() != 1 || s[0] == b'x' {
            break;
        }
        if !is_lower_alnum(s) || singletons.contains(&s[0]) {
            return false;
        }
        singletons.push(s[0]);
        rest = &rest[1..];
        let mut n = 0;
        while rest
            .first()
            .is_some_and(|s| s.len() >= 2 && is_lower_alnum(s))
        {
            rest = &rest[1..];
            n += 1;
        }
        if n == 0 {
            return false;
        }
    }
    rest.is_empty() || private_use(rest)
}

impl fmt::Display for Lang {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Lang {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Lang({})", self.0)
    }
}

impl Encode for Lang {
    fn to_value(&self) -> Value {
        Value::Text(self.0.clone())
    }
}

impl Required for Lang {}

impl Decode for Lang {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        Lang::parse(expect_text(value)?).ok_or(DecodeError::BadText)
    }
}

impl CollectionKey for Lang {}

/// Text in several languages: a map from [`Lang`] to a string.
///
/// Encoded as a keyed collection, `[+ [lang, tstr]]` sorted by the tag's
/// bytes; an empty LocalText is omitted from its map.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalText(pub BTreeMap<Lang, String>);

impl LocalText {
    /// An empty LocalText.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces the text for one language.
    pub fn with(mut self, lang: Lang, text: impl Into<String>) -> Self {
        self.0.insert(lang, text.into());
        self
    }

    /// The text for one language.
    pub fn get(&self, lang: &Lang) -> Option<&str> {
        self.0.get(lang).map(String::as_str)
    }

    /// True if no language has text.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Encode for LocalText {
    fn to_value(&self) -> Value {
        self.0.to_value()
    }

    fn is_omitted(&self) -> bool {
        self.is_empty()
    }
}

impl Decode for LocalText {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        BTreeMap::from_value(value).map(Self)
    }
}

/// A colour, `0xRRGGBBAA`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Colour(pub u32);

impl Encode for Colour {
    fn to_value(&self) -> Value {
        self.0.to_value()
    }
}

impl Required for Colour {}

impl Decode for Colour {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        u32::from_value(value).map(Colour)
    }
}

fn digits(text: &[u8]) -> Option<u32> {
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(text.iter().fold(0, |n, d| n * 10 + u32::from(d - b'0')))
}

/// A date, `YYYY-MM-DD`, in the communicator's time zone (proleptic
/// Gregorian calendar, years 0000 to 9999).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CivilDate {
    year: u16,
    month: u8,
    day: u8,
}

impl CivilDate {
    /// A date, if it exists.
    pub fn new(year: u16, month: u8, day: u8) -> Option<Self> {
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return None,
        };
        (year <= 9999 && (1..=days).contains(&day)).then_some(Self { year, month, day })
    }

    /// Parses exactly `YYYY-MM-DD`.
    pub fn parse(text: &str) -> Option<Self> {
        let b = text.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return None;
        }
        let year = u16::try_from(digits(&b[0..4])?).ok()?;
        let month = u8::try_from(digits(&b[5..7])?).ok()?;
        let day = u8::try_from(digits(&b[8..10])?).ok()?;
        Self::new(year, month, day)
    }

    /// The year.
    pub fn year(&self) -> u16 {
        self.year
    }

    /// The month, 1 to 12.
    pub fn month(&self) -> u8 {
        self.month
    }

    /// The day of the month, from 1.
    pub fn day(&self) -> u8 {
        self.day
    }
}

impl fmt::Display for CivilDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl Encode for CivilDate {
    fn to_value(&self) -> Value {
        Value::Text(self.to_string())
    }
}

impl Required for CivilDate {}

impl Decode for CivilDate {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        CivilDate::parse(expect_text(value)?).ok_or(DecodeError::BadText)
    }
}

/// A time of day, `HH:MM`, 24-hour, in the communicator's time zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CivilTime {
    hour: u8,
    minute: u8,
}

impl CivilTime {
    /// A time, if `hour` is 0 to 23 and `minute` 0 to 59.
    pub fn new(hour: u8, minute: u8) -> Option<Self> {
        (hour < 24 && minute < 60).then_some(Self { hour, minute })
    }

    /// Parses exactly `HH:MM`.
    pub fn parse(text: &str) -> Option<Self> {
        let b = text.as_bytes();
        if b.len() != 5 || b[2] != b':' {
            return None;
        }
        let hour = u8::try_from(digits(&b[0..2])?).ok()?;
        let minute = u8::try_from(digits(&b[3..5])?).ok()?;
        Self::new(hour, minute)
    }

    /// The hour, 0 to 23.
    pub fn hour(&self) -> u8 {
        self.hour
    }

    /// The minute, 0 to 59.
    pub fn minute(&self) -> u8 {
        self.minute
    }
}

impl fmt::Display for CivilTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.hour, self.minute)
    }
}

impl Encode for CivilTime {
    fn to_value(&self) -> Value {
        Value::Text(self.to_string())
    }
}

impl Required for CivilTime {}

impl Decode for CivilTime {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        CivilTime::parse(expect_text(value)?).ok_or(DecodeError::BadText)
    }
}

/// A cell's position and span: `[row, col, rows, cols]`, zero-based from the
/// top-left cell. One atomic value. Spans are at least 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rect {
    /// Top row, from 0.
    pub row: u32,
    /// Left column, from 0.
    pub col: u32,
    /// Rows spanned, at least 1.
    pub rows: u32,
    /// Columns spanned, at least 1.
    pub cols: u32,
}

impl Encode for Rect {
    fn to_value(&self) -> Value {
        Value::Array(vec![
            self.row.to_value(),
            self.col.to_value(),
            self.rows.to_value(),
            self.cols.to_value(),
        ])
    }
}

impl Required for Rect {}

impl Decode for Rect {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let [row, col, rows, cols] = expect_fixed_array::<4>(value)?;
        let span = |v: &Value| uint_in(v, 1, u64::from(u32::MAX)).map(|n| n as u32);
        Ok(Rect {
            row: u32::from_value(row)?,
            col: u32::from_value(col)?,
            rows: span(rows)?,
            cols: span(cols)?,
        })
    }
}

/// The unit of [`Area`]: 1/10,000 of the page or image.
pub const AREA_UNITS: u32 = 10_000;

/// A region of a page or image, `[x, y, w, h]` in units of 1/10,000, for
/// scene hotspots and crops.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Area {
    /// Left edge.
    pub x: u32,
    /// Top edge.
    pub y: u32,
    /// Width.
    pub w: u32,
    /// Height.
    pub h: u32,
}

impl Encode for Area {
    fn to_value(&self) -> Value {
        Value::Array(vec![
            self.x.to_value(),
            self.y.to_value(),
            self.w.to_value(),
            self.h.to_value(),
        ])
    }
}

impl Required for Area {}

impl Decode for Area {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let [x, y, w, h] = expect_fixed_array::<4>(value)?;
        let unit = |v: &Value| uint_in(v, 0, u64::from(AREA_UNITS)).map(|n| n as u32);
        Ok(Area {
            x: unit(x)?,
            y: unit(y)?,
            w: unit(w)?,
            h: unit(h)?,
        })
    }
}

enumerated! {
    /// How an image fills its cell.
    pub enum Fit {
        /// The whole image is visible.
        Contain = 1 => "contain",
        /// The image fills the cell and may be clipped.
        Cover = 2 => "cover",
    }
}

/// The largest [`ImageRef::pad`], in per mille of the cell.
pub const MAX_PAD: u16 = 200;

/// How one image is shown in one place. One atomic value; the original image
/// is never altered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageRef {
    /// The media item (field 1).
    pub media: Id,
    /// Crop of the original (field 2), or null for the whole image.
    pub crop: Option<Area>,
    /// Fit (field 3).
    pub fit: Fit,
    /// Background colour (field 4), or null.
    pub bg: Option<Colour>,
    /// Padding, 0 to 200 per mille of the cell (field 5).
    pub pad: u16,
    /// Plays an animated image; false shows its first frame (field 6).
    pub animate: bool,
}

impl ImageRef {
    /// An image shown whole, contained, with no background, padding or
    /// animation.
    pub fn new(media: Id) -> Self {
        Self {
            media,
            crop: None,
            fit: Fit::Contain,
            bg: None,
            pad: 0,
            animate: false,
        }
    }
}

impl Encode for ImageRef {
    fn to_value(&self) -> Value {
        MapWriter::new()
            .field(1, &self.media)
            .optional(2, self.crop.as_ref())
            .field(3, &self.fit)
            .optional(4, self.bg.as_ref())
            .field(5, &u32::from(self.pad))
            .field(6, &self.animate)
            .finish()
    }
}

impl Required for ImageRef {}

impl Decode for ImageRef {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let r = MapReader::new(value, &[1, 2, 3, 4, 5, 6])?;
        Ok(ImageRef {
            media: r.field(1)?,
            crop: r.optional(2)?,
            fit: r.field(3)?,
            bg: r.optional(4)?,
            pad: r.field_with(5, |v| uint_in(v, 0, u64::from(MAX_PAD)).map(|n| n as u16))?,
            animate: r.field(6)?,
        })
    }
}

/// Licence details. Every field null means unknown, which is the same as a
/// null Licence: an unknown Licence is omitted wherever it appears, and an
/// empty Licence map is rejected.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Licence {
    /// SPDX licence identifier (field 1).
    pub spdx: Option<String>,
    /// Licence text (field 2).
    pub text: Option<String>,
    /// Licence URL (field 3).
    pub url: Option<String>,
    /// Author (field 4).
    pub author: Option<String>,
    /// Author URL (field 5).
    pub author_url: Option<String>,
}

impl Licence {
    /// True if every field is null.
    pub fn is_unknown(&self) -> bool {
        self.spdx.is_none()
            && self.text.is_none()
            && self.url.is_none()
            && self.author.is_none()
            && self.author_url.is_none()
    }
}

impl Encode for Licence {
    /// An unknown Licence is omitted, like a null one.
    fn is_omitted(&self) -> bool {
        self.is_unknown()
    }

    fn to_value(&self) -> Value {
        MapWriter::new()
            .optional(1, self.spdx.as_ref())
            .optional(2, self.text.as_ref())
            .optional(3, self.url.as_ref())
            .optional(4, self.author.as_ref())
            .optional(5, self.author_url.as_ref())
            .finish()
    }
}

impl Decode for Licence {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let r = MapReader::new_omittable(value, &[1, 2, 3, 4, 5])?;
        Ok(Licence {
            spdx: r.optional(1)?,
            text: r.optional(2)?,
            url: r.optional(3)?,
            author: r.optional(4)?,
            author_url: r.optional(5)?,
        })
    }
}

enumerated! {
    /// Where an item came from.
    pub enum ProvenanceKind {
        /// Copied from another space.
        Copy = 1 => "copy",
        /// Imported from a file.
        Import = 2 => "import",
        /// From a starter set.
        Starter = 3 => "starter",
        /// Adopted from a library space.
        Library = 4 => "library",
    }
}

/// Where a page, cell or zone came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    /// Kind (field 1).
    pub kind: ProvenanceKind,
    /// Label shown to authors (field 2).
    pub label: String,
    /// The item's id in the source, opaque (field 3). Never names the source
    /// space.
    pub source_id: Option<String>,
    /// Licence (field 4). An unknown Licence is encoded as null.
    pub licence: Option<Licence>,
    /// Original OBF id (field 5).
    pub obf_id: Option<String>,
}

impl Encode for Provenance {
    fn to_value(&self) -> Value {
        MapWriter::new()
            .field(1, &self.kind)
            .field(2, &self.label)
            .optional(3, self.source_id.as_ref())
            .optional_omittable(4, self.licence.as_ref())
            .optional(5, self.obf_id.as_ref())
            .finish()
    }
}

impl Required for Provenance {}

impl Decode for Provenance {
    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let r = MapReader::new(value, &[1, 2, 3, 4, 5])?;
        Ok(Provenance {
            kind: r.field(1)?,
            label: r.field(2)?,
            source_id: r.optional(3)?,
            licence: r.optional(4)?,
            obf_id: r.optional(5)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_tags() {
        for ok in [
            "en",
            "en-GB",
            "es",
            "es-419",
            "sr-Latn-RS",
            "zh-Hant",
            "de-1996",
            "en-a-bbb-x-ab",
            "x-whatever",
            "x-a",
            "en-x-a",
            "en-CA-x-ca",
            "zh-yue-HK",
            "zh-yue-abc-def",
            "sl-rozaj-biske",
            "de-CH-1901",
            "hy-Latn-IT-arevela",
            "en-US-u-islamcal",
            "en-a-myext-b-another",
            "qaa-Qaaa-QM-x-southern",
            "abcde",
            "en-0abc",
        ] {
            assert!(Lang::parse(ok).is_some(), "{ok}");
        }
        for bad in [
            "",
            "e",
            "EN",
            "en-gb",
            "en-GB-",
            "-en",
            "en--GB",
            "sr-latn",
            "sr-LATN",
            "en-x",
            "en-x-AB",
            "toolongtag",
            "en-GB-123456789",
            "en_GB",
            "x",
            "X-a",
            "1en",
            "en-\u{e9}",
            "en-a-b-cc",
            "en-GB-GB",
            "en-12",
            "en-Latn-Latn",
            "en-a-bb-a-cc",
            "de-1996-1996",
            "i-klingon",
            "sgn-BE-FR",
            "en-a",
            "en-A-bb",
            "zh-yue-abc-def-ghi",
            "abcd-abc",
            "en-abcd",
            "en-x-",
            "en-GB-a-x-b",
            "en-Latn-GB-Latn",
        ] {
            assert!(Lang::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn civil_dates_and_times() {
        assert!(CivilDate::parse("2027-02-28").is_some());
        assert!(CivilDate::parse("2028-02-29").is_some());
        assert!(CivilDate::parse("2000-02-29").is_some());
        assert!(CivilDate::parse("2100-02-29").is_none());
        assert!(CivilDate::parse("2027-02-29").is_none());
        assert!(CivilDate::parse("2027-13-01").is_none());
        assert!(CivilDate::parse("2027-1-01").is_none());
        assert!(CivilDate::parse("2027-01-00").is_none());
        assert!(CivilDate::parse("+027-01-01").is_none());
        assert_eq!(
            CivilDate::parse("0999-12-31").unwrap().to_string(),
            "0999-12-31"
        );
        assert!(CivilTime::parse("00:00").is_some());
        assert!(CivilTime::parse("23:59").is_some());
        assert!(CivilTime::parse("24:00").is_none());
        assert!(CivilTime::parse("9:00").is_none());
        assert!(CivilTime::parse("09:60").is_none());
        assert!(CivilTime::parse("09:00:00").is_none());
    }
}
