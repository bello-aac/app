// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! How plain values are stored in the Loro draft.
//!
//! | Type | Loro value |
//! | --- | --- |
//! | Id | base32 text |
//! | enumerated value | its name, such as `"visible"` |
//! | colour scheme | a built-in scheme's name, or a custom scheme's Id |
//! | Colour, integers | non-negative `I64` |
//! | Rect, Area, grid and zone size, zone placement | list of integers |
//! | Action | list starting with the tag: `[3, page, "go"]`, `[11, "abc"]`, `[1]` |
//! | ImageRef, Provenance, Licence, WordForm, audio, style, suggestion, scan group, custom scheme | map keyed by field name; absent fields are null |
//!
//! Readers also accept `null` for an absent optional field; writers leave
//! the key out.

use std::collections::BTreeMap;

use loro::{LoroListValue, LoroMapValue, LoroValue};

use crate::ids::Id;
use crate::values::{
    Area, Colour, Fit, ImageRef, Lang, Licence, LocalText, Provenance, ProvenanceKind, Rect,
};

use super::model::{
    Action, AudioMode, AutoReturn, BuiltinScheme, CellAudio, CellState, CellStyle, ColourScheme,
    CustomScheme, GridSize, LinkMode, PageAutoReturn, PageColourScheme, PageKind, ScanGroup,
    Suggestion, SuggestionSource, WordForm, ZoneKind, ZonePlacement,
};

/// Why a stored value couldn't be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueError {
    /// Wrong Loro value type, or a list of the wrong length.
    WrongType,
    /// Text not in its syntax (Id, language tag).
    BadText,
    /// An integer out of range.
    OutOfRange,
    /// A name or tag outside its list.
    BadEnum,
    /// A required field is absent.
    Missing,
}

/// A value the draft stores as a plain Loro value.
pub(crate) trait LoroConv: Sized {
    fn to_loro(&self) -> LoroValue;
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError>;
}

pub(crate) fn vmap(pairs: Vec<(&str, LoroValue)>) -> LoroValue {
    LoroValue::Map(LoroMapValue::from(
        pairs
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect::<Vec<_>>(),
    ))
}

pub(crate) fn vlist(items: Vec<LoroValue>) -> LoroValue {
    LoroValue::List(LoroListValue::from(items))
}

pub(crate) fn as_map(v: &LoroValue) -> Result<&LoroMapValue, ValueError> {
    match v {
        LoroValue::Map(m) => Ok(m),
        _ => Err(ValueError::WrongType),
    }
}

fn as_list(v: &LoroValue) -> Result<&LoroListValue, ValueError> {
    match v {
        LoroValue::List(l) => Ok(l),
        _ => Err(ValueError::WrongType),
    }
}

/// An optional field of a map value: absent and null both mean `None`.
pub(crate) fn opt<T: LoroConv>(m: &LoroMapValue, key: &str) -> Result<Option<T>, ValueError> {
    match m.get(key) {
        None | Some(LoroValue::Null) => Ok(None),
        Some(v) => T::from_loro(v).map(Some),
    }
}

pub(crate) fn req<T: LoroConv>(m: &LoroMapValue, key: &str) -> Result<T, ValueError> {
    opt(m, key)?.ok_or(ValueError::Missing)
}

pub(crate) fn push_opt<T: LoroConv>(
    pairs: &mut Vec<(&'static str, LoroValue)>,
    key: &'static str,
    v: &Option<T>,
) {
    if let Some(v) = v {
        pairs.push((key, v.to_loro()));
    }
}

impl LoroConv for String {
    fn to_loro(&self) -> LoroValue {
        LoroValue::from(self.as_str())
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        match v {
            LoroValue::String(s) => Ok(s.to_string()),
            _ => Err(ValueError::WrongType),
        }
    }
}

impl LoroConv for bool {
    fn to_loro(&self) -> LoroValue {
        LoroValue::Bool(*self)
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        match v {
            LoroValue::Bool(b) => Ok(*b),
            _ => Err(ValueError::WrongType),
        }
    }
}

impl LoroConv for u64 {
    fn to_loro(&self) -> LoroValue {
        // Values above i64::MAX never occur in the draft; saturate rather
        // than write a negative integer.
        LoroValue::I64(i64::try_from(*self).unwrap_or(i64::MAX))
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        match v {
            LoroValue::I64(n) => u64::try_from(*n).map_err(|_| ValueError::OutOfRange),
            _ => Err(ValueError::WrongType),
        }
    }
}

impl LoroConv for u32 {
    fn to_loro(&self) -> LoroValue {
        LoroValue::I64(i64::from(*self))
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        u32::try_from(u64::from_loro(v)?).map_err(|_| ValueError::OutOfRange)
    }
}

impl LoroConv for u16 {
    fn to_loro(&self) -> LoroValue {
        LoroValue::I64(i64::from(*self))
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        u16::try_from(u64::from_loro(v)?).map_err(|_| ValueError::OutOfRange)
    }
}

impl LoroConv for Id {
    fn to_loro(&self) -> LoroValue {
        LoroValue::from(self.to_base32().as_str())
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        Id::from_base32(&String::from_loro(v)?).ok_or(ValueError::BadText)
    }
}

impl LoroConv for Lang {
    fn to_loro(&self) -> LoroValue {
        LoroValue::from(self.as_str())
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        Lang::parse(&String::from_loro(v)?).ok_or(ValueError::BadText)
    }
}

impl LoroConv for Colour {
    fn to_loro(&self) -> LoroValue {
        self.0.to_loro()
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        u32::from_loro(v).map(Colour)
    }
}

fn ints<const N: usize>(v: &LoroValue) -> Result<[u32; N], ValueError> {
    let l = as_list(v)?;
    if l.len() != N {
        return Err(ValueError::WrongType);
    }
    let mut out = [0u32; N];
    for (slot, item) in out.iter_mut().zip(l.iter()) {
        *slot = u32::from_loro(item)?;
    }
    Ok(out)
}

fn int_list(values: &[u32]) -> LoroValue {
    vlist(values.iter().map(|v| v.to_loro()).collect())
}

impl LoroConv for Rect {
    fn to_loro(&self) -> LoroValue {
        int_list(&[self.row, self.col, self.rows, self.cols])
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let [row, col, rows, cols] = ints(v)?;
        Ok(Rect {
            row,
            col,
            rows,
            cols,
        })
    }
}

impl LoroConv for Area {
    fn to_loro(&self) -> LoroValue {
        int_list(&[self.x, self.y, self.w, self.h])
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let [x, y, w, h] = ints(v)?;
        Ok(Area { x, y, w, h })
    }
}

impl LoroConv for GridSize {
    fn to_loro(&self) -> LoroValue {
        int_list(&[self.rows, self.cols])
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let [rows, cols] = ints(v)?;
        Ok(GridSize { rows, cols })
    }
}

impl LoroConv for ZonePlacement {
    fn to_loro(&self) -> LoroValue {
        int_list(&[self.row, self.col])
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let [row, col] = ints(v)?;
        Ok(ZonePlacement { row, col })
    }
}

macro_rules! loro_enum {
    ($($t:ty),*) => {
        $(impl LoroConv for $t {
            fn to_loro(&self) -> LoroValue {
                LoroValue::from(self.name())
            }
            fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
                <$t>::from_name(&String::from_loro(v)?).ok_or(ValueError::BadEnum)
            }
        })*
    };
}

loro_enum!(
    CellState,
    PageKind,
    AutoReturn,
    PageAutoReturn,
    LinkMode,
    ZoneKind,
    AudioMode,
    SuggestionSource,
    Fit,
    ProvenanceKind
);

impl LoroConv for ColourScheme {
    fn to_loro(&self) -> LoroValue {
        match self {
            ColourScheme::Builtin(b) => LoroValue::from(b.name()),
            ColourScheme::Custom(id) => id.to_loro(),
        }
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let s = String::from_loro(v)?;
        if let Some(b) = BuiltinScheme::from_name(&s) {
            return Ok(ColourScheme::Builtin(b));
        }
        Id::from_base32(&s)
            .map(ColourScheme::Custom)
            .ok_or(ValueError::BadEnum)
    }
}

impl LoroConv for PageColourScheme {
    fn to_loro(&self) -> LoroValue {
        match self {
            PageColourScheme::Inherit => LoroValue::from("inherit"),
            PageColourScheme::Scheme(s) => s.to_loro(),
        }
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        if matches!(v, LoroValue::String(s) if s.as_str() == "inherit") {
            return Ok(PageColourScheme::Inherit);
        }
        ColourScheme::from_loro(v).map(PageColourScheme::Scheme)
    }
}

impl LoroConv for ImageRef {
    fn to_loro(&self) -> LoroValue {
        let mut pairs = vec![("media", self.media.to_loro())];
        push_opt(&mut pairs, "crop", &self.crop);
        pairs.push(("fit", self.fit.to_loro()));
        push_opt(&mut pairs, "bg", &self.bg);
        pairs.push(("pad", self.pad.to_loro()));
        pairs.push(("animate", self.animate.to_loro()));
        vmap(pairs)
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let m = as_map(v)?;
        Ok(ImageRef {
            media: req(m, "media")?,
            crop: opt(m, "crop")?,
            fit: req(m, "fit")?,
            bg: opt(m, "bg")?,
            pad: req(m, "pad")?,
            animate: req(m, "animate")?,
        })
    }
}

impl LoroConv for Licence {
    fn to_loro(&self) -> LoroValue {
        let mut pairs = Vec::new();
        push_opt(&mut pairs, "spdx", &self.spdx);
        push_opt(&mut pairs, "text", &self.text);
        push_opt(&mut pairs, "url", &self.url);
        push_opt(&mut pairs, "author", &self.author);
        push_opt(&mut pairs, "author_url", &self.author_url);
        vmap(pairs)
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let m = as_map(v)?;
        Ok(Licence {
            spdx: opt(m, "spdx")?,
            text: opt(m, "text")?,
            url: opt(m, "url")?,
            author: opt(m, "author")?,
            author_url: opt(m, "author_url")?,
        })
    }
}

impl LoroConv for Provenance {
    fn to_loro(&self) -> LoroValue {
        let mut pairs = vec![
            ("kind", self.kind.to_loro()),
            ("label", self.label.to_loro()),
        ];
        push_opt(&mut pairs, "source_id", &self.source_id);
        push_opt(&mut pairs, "licence", &self.licence);
        push_opt(&mut pairs, "obf_id", &self.obf_id);
        vmap(pairs)
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let m = as_map(v)?;
        Ok(Provenance {
            kind: req(m, "kind")?,
            label: req(m, "label")?,
            source_id: opt(m, "source_id")?,
            licence: opt(m, "licence")?,
            obf_id: opt(m, "obf_id")?,
        })
    }
}

impl LoroConv for Action {
    fn to_loro(&self) -> LoroValue {
        let tag = LoroValue::I64(self.tag() as i64);
        vlist(match self {
            Action::Link { page, mode } => vec![tag, page.to_loro(), mode.to_loro()],
            Action::Letters(s) | Action::FormModifier(s) | Action::Unknown(s) => {
                vec![tag, s.to_loro()]
            }
            _ => vec![tag],
        })
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let l = as_list(v)?;
        let (tag, rest) = l.split_first().ok_or(ValueError::WrongType)?;
        let tag = u64::from_loro(tag)?;
        let text = |rest: &[LoroValue]| match rest {
            [s] => String::from_loro(s),
            _ => Err(ValueError::WrongType),
        };
        let bare = |a: Action| {
            if rest.is_empty() {
                Ok(a)
            } else {
                Err(ValueError::WrongType)
            }
        };
        match tag {
            1 => bare(Action::Word),
            2 => bare(Action::SpeakNow),
            3 => match rest {
                [page, mode] => Ok(Action::Link {
                    page: Id::from_loro(page)?,
                    mode: LinkMode::from_loro(mode)?,
                }),
                _ => Err(ValueError::WrongType),
            },
            4 => bare(Action::Home),
            5 => bare(Action::Back),
            6 => bare(Action::Clear),
            7 => bare(Action::Backspace),
            8 => bare(Action::SpeakMessage),
            9 => bare(Action::Space),
            10 => bare(Action::OpenKeyboard),
            11 => text(rest).map(Action::Letters),
            12 => text(rest).map(Action::FormModifier),
            13 => text(rest).map(Action::Unknown),
            _ => Err(ValueError::BadEnum),
        }
    }
}

impl<T: LoroConv> LoroConv for Vec<T> {
    fn to_loro(&self) -> LoroValue {
        vlist(self.iter().map(LoroConv::to_loro).collect())
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        as_list(v)?.iter().map(T::from_loro).collect()
    }
}

impl LoroConv for WordForm {
    fn to_loro(&self) -> LoroValue {
        let mut pairs = vec![("tag", self.tag.to_loro()), ("label", self.label.to_loro())];
        push_opt(&mut pairs, "speak", &self.speak);
        vmap(pairs)
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let m = as_map(v)?;
        Ok(WordForm {
            tag: req(m, "tag")?,
            label: req(m, "label")?,
            speak: opt(m, "speak")?,
        })
    }
}

impl LoroConv for CellAudio {
    fn to_loro(&self) -> LoroValue {
        vmap(vec![
            ("media", self.media.to_loro()),
            ("mode", self.mode.to_loro()),
        ])
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let m = as_map(v)?;
        Ok(CellAudio {
            media: req(m, "media")?,
            mode: req(m, "mode")?,
        })
    }
}

impl LoroConv for CellStyle {
    fn to_loro(&self) -> LoroValue {
        let mut pairs = Vec::new();
        push_opt(&mut pairs, "bg", &self.bg);
        push_opt(&mut pairs, "border", &self.border);
        push_opt(&mut pairs, "text", &self.text);
        vmap(pairs)
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let m = as_map(v)?;
        Ok(CellStyle {
            bg: opt(m, "bg")?,
            border: opt(m, "border")?,
            text: opt(m, "text")?,
        })
    }
}

impl LoroConv for Suggestion {
    fn to_loro(&self) -> LoroValue {
        let mut pairs = vec![("source", self.source.to_loro())];
        push_opt(&mut pairs, "model", &self.model);
        pairs.push(("settled", self.settled.to_loro()));
        vmap(pairs)
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let m = as_map(v)?;
        Ok(Suggestion {
            source: req(m, "source")?,
            model: opt(m, "model")?,
            settled: req(m, "settled")?,
        })
    }
}

impl LoroConv for ScanGroup {
    fn to_loro(&self) -> LoroValue {
        vmap(vec![
            ("name", self.name.to_loro()),
            ("order", self.order.to_loro()),
        ])
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let m = as_map(v)?;
        Ok(ScanGroup {
            name: req(m, "name")?,
            order: req(m, "order")?,
        })
    }
}

/// LocalText inside a plain value (custom scheme names); elsewhere LocalText
/// is a map container.
impl LoroConv for LocalText {
    fn to_loro(&self) -> LoroValue {
        vmap(
            self.0
                .iter()
                .map(|(lang, text)| (lang.as_str(), text.to_loro()))
                .collect(),
        )
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let mut out = BTreeMap::new();
        for (k, v) in as_map(v)?.iter() {
            let lang = Lang::parse(k).ok_or(ValueError::BadText)?;
            out.insert(lang, String::from_loro(v)?);
        }
        Ok(LocalText(out))
    }
}

impl LoroConv for CustomScheme {
    fn to_loro(&self) -> LoroValue {
        let colours = vmap(
            self.colours
                .iter()
                .map(|(pos, c)| (pos.as_str(), c.to_loro()))
                .collect(),
        );
        vmap(vec![("name", self.name.to_loro()), ("colours", colours)])
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let m = as_map(v)?;
        let name = opt(m, "name")?.unwrap_or_default();
        let mut colours = BTreeMap::new();
        if let Some(c) = m.get("colours").filter(|c| !c.is_null()) {
            for (pos, colour) in as_map(c)?.iter() {
                colours.insert(pos.to_string(), Colour::from_loro(colour)?);
            }
        }
        Ok(CustomScheme { name, colours })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round<T: LoroConv + PartialEq + core::fmt::Debug>(v: T) {
        assert_eq!(T::from_loro(&v.to_loro()).unwrap(), v);
    }

    #[test]
    fn values_round_trip() {
        let id = Id([5; 16]);
        round(Rect {
            row: 1,
            col: 2,
            rows: 3,
            cols: 4,
        });
        round(Action::Link {
            page: id,
            mode: LinkMode::Visit,
        });
        round(Action::Letters("ab".into()));
        round(Action::Clear);
        round(ColourScheme::Custom(id));
        round(ColourScheme::Builtin(BuiltinScheme::Goossens));
        round(PageColourScheme::Inherit);
        let mut img = ImageRef::new(id);
        img.bg = Some(Colour(0x1122_33ff));
        round(img);
        round(Provenance {
            kind: ProvenanceKind::Import,
            label: "Starter".into(),
            source_id: None,
            licence: Some(Licence {
                spdx: Some("CC-BY-4.0".into()),
                ..Licence::default()
            }),
            obf_id: Some("12".into()),
        });
        round(vec![WordForm {
            tag: "plural".into(),
            label: "cats".into(),
            speak: None,
        }]);
    }

    #[test]
    fn rejects_bad_values() {
        assert_eq!(
            Rect::from_loro(&int_list(&[1, 2, 3])),
            Err(ValueError::WrongType)
        );
        assert_eq!(
            u32::from_loro(&LoroValue::I64(-1)),
            Err(ValueError::OutOfRange)
        );
        assert_eq!(
            Action::from_loro(&vlist(vec![LoroValue::I64(14)])),
            Err(ValueError::BadEnum)
        );
        assert_eq!(
            Action::from_loro(&vlist(vec![LoroValue::I64(1), LoroValue::I64(1)])),
            Err(ValueError::WrongType)
        );
        assert_eq!(
            CellState::from_loro(&LoroValue::from("gone")),
            Err(ValueError::BadEnum)
        );
        assert_eq!(
            Id::from_loro(&LoroValue::from("x")),
            Err(ValueError::BadText)
        );
    }
}
