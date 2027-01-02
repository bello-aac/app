// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! How the media library's plain values are stored in the Loro draft.
//!
//! | Type | Loro value |
//! | --- | --- |
//! | MediaKind, SourceKind | its name, such as `"image"` |
//! | MediaRef | binary: its exact CBOR encoding |
//! | Source, AiInfo | map keyed by field name; absent fields are null |
//!
//! Licence, Id, integers and strings are stored as the vocabulary stores
//! them ([`crate::vocab::value`]).

use loro::LoroValue;

use crate::codec::{from_bytes, to_bytes};
use crate::vocab::value::{LoroConv, ValueError, as_map, opt, push_opt, req, vmap};

use super::model::{AiInfo, MediaKind, MediaRef, Source, SourceKind};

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

loro_enum!(MediaKind, SourceKind);

impl LoroConv for MediaRef {
    fn to_loro(&self) -> LoroValue {
        LoroValue::Binary(to_bytes(self).expect("a MediaRef always encodes").into())
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        match v {
            LoroValue::Binary(b) => from_bytes(b).map_err(|_| ValueError::WrongType),
            _ => Err(ValueError::WrongType),
        }
    }
}

impl LoroConv for Source {
    fn to_loro(&self) -> LoroValue {
        let mut pairs = vec![("kind", self.kind.to_loro())];
        push_opt(&mut pairs, "set", &self.set);
        push_opt(&mut pairs, "set_item", &self.set_item);
        push_opt(&mut pairs, "url", &self.url);
        vmap(pairs)
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let m = as_map(v)?;
        Ok(Source {
            kind: req(m, "kind")?,
            set: opt(m, "set")?,
            set_item: opt(m, "set_item")?,
            url: opt(m, "url")?,
        })
    }
}

impl LoroConv for AiInfo {
    fn to_loro(&self) -> LoroValue {
        vmap(vec![
            ("model", self.model.to_loro()),
            ("approved", self.approved.to_loro()),
        ])
    }
    fn from_loro(v: &LoroValue) -> Result<Self, ValueError> {
        let m = as_map(v)?;
        Ok(AiInfo {
            model: req(m, "model")?,
            approved: req(m, "approved")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media::model::{ContentAddress, MediaKeyBytes};

    fn round<T: LoroConv + PartialEq + core::fmt::Debug>(v: T) {
        assert_eq!(T::from_loro(&v.to_loro()).unwrap(), v);
    }

    #[test]
    fn values_round_trip() {
        round(MediaKind::Video);
        round(SourceKind::PhotoLibrary);
        round(Source {
            kind: SourceKind::SymbolSet,
            set: Some("mulberry".into()),
            set_item: Some("cat".into()),
            url: None,
        });
        round(AiInfo {
            model: "example-model".into(),
            approved: false,
        });
        let r = MediaRef {
            key: MediaKeyBytes([1; 32]),
            address: ContentAddress([2; 32]),
            padded_len: 256,
        };
        // The exact wire encoding: {1: bstr 32, 2: bstr 32, 3: 256}.
        let LoroValue::Binary(bytes) = r.to_loro() else {
            panic!("binary")
        };
        assert_eq!(&bytes[..4], &[0xa3, 0x01, 0x58, 0x20]);
        assert_eq!(&bytes[36..39], &[0x02, 0x58, 0x20]);
        assert_eq!(&bytes[71..], &[0x03, 0x19, 0x01, 0x00]);
        round(r);
    }

    #[test]
    fn rejects_bad_values() {
        assert_eq!(
            MediaRef::from_loro(&LoroValue::Binary(vec![0xa0].into())),
            Err(ValueError::WrongType)
        );
        assert_eq!(
            MediaRef::from_loro(&LoroValue::from("x")),
            Err(ValueError::WrongType)
        );
        assert_eq!(
            SourceKind::from_loro(&LoroValue::from("telepathy")),
            Err(ValueError::BadEnum)
        );
    }
}
