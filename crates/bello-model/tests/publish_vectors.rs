// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Checks the published vocabulary state and the publish payload against
//! `docs/design/vectors/data-model-publish.json`, which the independent
//! Python implementation generates.

use std::collections::BTreeMap;

use bello_model::publish::payload::decode_state;
use bello_model::publish::{MediaRecord, PathKey, PublishPayload, VocabularyState};
use bello_model::values::{ImageRef, LocalText, Provenance};
use bello_model::vocab::model::{Action, Cell, ColourScheme, Page, PageColourScheme, Zone};
use bello_model::{Encode, Id, to_bytes};
use serde_json::{Map, Value as Json, json};

const PUBLISH: &str = include_str!("../../../docs/design/vectors/data-model-publish.json");

fn hex(value: &Json) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex string")).expect("valid hex")
}

fn h(id: &Id) -> Json {
    Json::String(hex::encode(id.0))
}

struct Obj(Map<String, Json>);

impl Obj {
    fn new() -> Self {
        Obj(Map::new())
    }
    fn put(mut self, k: &str, v: Json) -> Self {
        self.0.insert(k.into(), v);
        self
    }
    fn opt(self, k: &str, v: Option<Json>) -> Self {
        match v {
            Some(v) => self.put(k, v),
            None => self,
        }
    }
    fn done(self) -> Json {
        Json::Object(self.0)
    }
}

fn local_text(t: &LocalText) -> Option<Json> {
    (!t.is_empty()).then(|| {
        Json::Object(
            t.0.iter()
                .map(|(k, v)| (k.as_str().to_owned(), json!(v)))
                .collect(),
        )
    })
}

fn image(i: &ImageRef) -> Json {
    Obj::new()
        .put("media_hex", h(&i.media))
        .opt("crop", i.crop.map(|a| json!([a.x, a.y, a.w, a.h])))
        .put("fit", json!(i.fit.name()))
        .opt("bg", i.bg.map(|c| json!(c.0)))
        .put("pad", json!(i.pad))
        .put("animate", json!(i.animate))
        .done()
}

fn provenance(p: &Provenance) -> Json {
    let licence = p.licence.as_ref().filter(|l| !l.is_unknown()).map(|l| {
        Obj::new()
            .opt("spdx", l.spdx.as_ref().map(|s| json!(s)))
            .opt("text", l.text.as_ref().map(|s| json!(s)))
            .opt("url", l.url.as_ref().map(|s| json!(s)))
            .opt("author", l.author.as_ref().map(|s| json!(s)))
            .opt("author_url", l.author_url.as_ref().map(|s| json!(s)))
            .done()
    });
    Obj::new()
        .put("kind", json!(p.kind.name()))
        .put("label", json!(p.label))
        .opt("source_id", p.source_id.as_ref().map(|s| json!(s)))
        .opt("licence", licence)
        .opt("obf_id", p.obf_id.as_ref().map(|s| json!(s)))
        .done()
}

fn ids<V>(m: &BTreeMap<Id, V>, f: impl Fn(&V) -> Json) -> Option<Json> {
    (!m.is_empty()).then(|| Json::Object(m.iter().map(|(k, v)| (hex::encode(k.0), f(v))).collect()))
}

fn texts(m: &BTreeMap<String, String>) -> Option<Json> {
    (!m.is_empty()).then(|| Json::Object(m.iter().map(|(k, v)| (k.clone(), json!(v))).collect()))
}

fn scheme(s: &ColourScheme) -> Json {
    match s {
        ColourScheme::Builtin(b) => json!(b.name()),
        ColourScheme::Custom(id) => h(id),
    }
}

fn action(a: &Action) -> Json {
    match a {
        Action::Word => json!(["word"]),
        Action::SpeakNow => json!(["speak_now"]),
        Action::Link { page, mode } => json!(["link", hex::encode(page.0), mode.name()]),
        Action::Home => json!(["home"]),
        Action::Back => json!(["back"]),
        Action::Clear => json!(["clear"]),
        Action::Backspace => json!(["backspace"]),
        Action::SpeakMessage => json!(["speak_message"]),
        Action::Space => json!(["space"]),
        Action::OpenKeyboard => json!(["open_keyboard"]),
        Action::Letters(t) => json!(["letters", t]),
        Action::FormModifier(t) => json!(["form", t]),
        Action::Unknown(t) => json!(["unknown", t]),
    }
}

fn cell(c: &Cell) -> Json {
    let k = &c.content;
    let forms = (!k.forms.is_empty()).then(|| {
        Json::Object(
            k.forms
                .iter()
                .map(|(lang, forms)| {
                    let list = forms
                        .iter()
                        .map(|f| {
                            Obj::new()
                                .put("tag", json!(f.tag))
                                .put("label", json!(f.label))
                                .opt("speak", f.speak.as_ref().map(|s| json!(s)))
                                .done()
                        })
                        .collect();
                    (lang.as_str().to_owned(), Json::Array(list))
                })
                .collect(),
        )
    });
    let style = k.style.map(|s| {
        Obj::new()
            .opt("bg", s.bg.map(|c| json!(c.0)))
            .opt("border", s.border.map(|c| json!(c.0)))
            .opt("text", s.text.map(|c| json!(c.0)))
            .done()
    });
    Obj::new()
        .opt(
            "rect",
            c.rect.map(|r| json!([r.row, r.col, r.rows, r.cols])),
        )
        .opt("area", c.area.map(|a| json!([a.x, a.y, a.w, a.h])))
        .put("state", json!(c.state.name()))
        .put("explore", json!(k.explore))
        .opt("label", local_text(&k.label))
        .opt("speak", local_text(&k.speak))
        .opt("forms", forms)
        .opt("pos", k.pos.as_ref().map(|s| json!(s)))
        .opt("image", k.image.as_ref().map(image))
        .opt(
            "audio",
            k.audio
                .map(|a| json!({"media_hex": hex::encode(a.media.0), "mode": a.mode.name()})),
        )
        .opt(
            "actions",
            (!k.actions.is_empty()).then(|| Json::Array(k.actions.iter().map(action).collect())),
        )
        .opt("style", style)
        .opt("scan_group", k.scan_group.as_ref().map(h))
        .opt("origin", k.origin.as_ref().map(provenance))
        .opt("obf", texts(&k.obf))
        .done()
}

fn page(p: &Page) -> Json {
    let k = &p.content;
    Obj::new()
        .opt("name", local_text(&k.name))
        .put("kind", json!(p.kind.name()))
        .opt("grid", p.grid.map(|g| json!([g.rows, g.cols])))
        .opt("background", k.background.as_ref().map(image))
        .put("auto_return", json!(k.auto_return.name()))
        .put(
            "colour_scheme",
            match &k.colour_scheme {
                PageColourScheme::Inherit => json!("inherit"),
                PageColourScheme::Scheme(s) => scheme(s),
            },
        )
        .opt("zones", ids(&p.zones, |z| json!([z.row, z.col])))
        .opt("cells", ids(&p.cells, cell))
        .opt(
            "scan_groups",
            ids(
                &k.scan_groups,
                |g| json!({"name": g.name, "order": g.order}),
            ),
        )
        .opt("description", local_text(&k.description))
        .opt("origin", k.origin.as_ref().map(provenance))
        .opt("obf", texts(&k.obf))
        .done()
}

fn zone(z: &Zone) -> Json {
    Obj::new()
        .opt("name", local_text(&z.content.name))
        .put("kind", json!(z.kind.name()))
        .put("size", json!([z.size.rows, z.size.cols]))
        .opt("cells", ids(&z.cells, cell))
        .opt("origin", z.content.origin.as_ref().map(provenance))
        .done()
}

fn state(s: &VocabularyState) -> Json {
    let b = s.board();
    let board = Obj::new()
        .put("home_page", h(&b.home_page))
        .opt("keyboard_page", b.keyboard_page.as_ref().map(h))
        .put("colour_scheme", scheme(&b.colour_scheme))
        .put("auto_return", json!(b.auto_return.name()))
        .opt(
            "schemes",
            ids(&b.schemes, |c| {
                Obj::new()
                    .opt("name", local_text(&c.name))
                    .opt(
                        "colours",
                        (!c.colours.is_empty()).then(|| {
                            Json::Object(
                                c.colours
                                    .iter()
                                    .map(|(k, v)| (k.clone(), json!(v.0)))
                                    .collect(),
                            )
                        }),
                    )
                    .done()
            }),
        )
        .done();
    let v = s.vocabulary();
    Obj::new()
        .put("board", board)
        .opt("pages", ids(&v.pages, page))
        .opt("zones", ids(&v.zones, zone))
        .done()
}

fn record(m: &MediaRecord) -> Json {
    Obj::new()
        .put("media_hex", h(&m.id))
        .put(
            "ref",
            json!({
                "key_hex": hex::encode(m.media_ref.key.expose_secret()),
                "address_hex": hex::encode(m.media_ref.address.0),
                "padded_len": m.media_ref.padded_len,
            }),
        )
        .put("mime", json!(m.mime))
        .opt("width", m.width.map(|n| json!(n)))
        .opt("height", m.height.map(|n| json!(n)))
        .opt("duration_ms", m.duration_ms.map(|n| json!(n)))
        .opt("rendition_hex", m.rendition.as_ref().map(h))
        .opt("thumb_hex", m.thumb.as_ref().map(h))
        .done()
}

fn payload(p: &PublishPayload) -> Json {
    let summary = p
        .summary
        .iter()
        .map(|s| {
            let path = s
                .path
                .iter()
                .map(|k| match k {
                    PathKey::Id(id) => json!({"id": hex::encode(id.0)}),
                    PathKey::Text(t) => json!({"text": t}),
                })
                .collect();
            Obj::new()
                .put("item", json!(s.item.name()))
                .put("path", Json::Array(path))
                .put("change", json!(s.change.name()))
                .opt(
                    "before_hex",
                    s.before.as_ref().map(|b| json!(hex::encode(b))),
                )
                .done()
        })
        .collect::<Vec<_>>();
    Obj::new()
        .put("doc_type", json!(p.doc_type.code()))
        .put("schema", json!([p.schema.0, p.schema.1]))
        .put(
            "source",
            Json::Array(p.source.iter().map(|(a, b)| json!([a, b])).collect()),
        )
        .put("partial", json!(p.partial))
        .opt("name", p.name.as_ref().map(|s| json!(s)))
        .opt("note", p.note.as_ref().map(|s| json!(s)))
        .put("time", json!(p.time))
        .opt(
            "effective_at",
            p.effective_at
                .map(|(d, t)| json!([d.to_string(), t.to_string()])),
        )
        .opt("base_hex", p.base.map(|b| json!(hex::encode(b.0))))
        .opt(
            "rollback_of_hex",
            p.rollback_of.map(|b| json!(hex::encode(b.0))),
        )
        .opt(
            "group",
            p.group.as_ref().map(|g| {
                json!({
                    "id_hex": hex::encode(g.id.0),
                    "documents_hex": g.documents.iter().map(|d| hex::encode(d.0)).collect::<Vec<_>>(),
                })
            }),
        )
        .put("state_hex", json!(hex::encode(&p.state)))
        .opt(
            "media",
            (!p.media.is_empty()).then(|| Json::Array(p.media.iter().map(record).collect())),
        )
        .opt("summary", (!summary.is_empty()).then_some(Json::Array(summary)))
        .opt(
            "absorbed_hex",
            (!p.absorbed.is_empty())
                .then(|| Json::Array(p.absorbed.iter().map(h).collect())),
        )
        .done()
}

/// Decodes a payload and then its vocabulary state, as a receiver does.
fn decode_publish(bytes: &[u8]) -> Result<(PublishPayload, VocabularyState), &'static str> {
    let p = PublishPayload::decode(bytes).map_err(|e| e.code())?;
    let s = p.vocabulary_state().map_err(|e| e.code())?;
    Ok((p, s))
}

#[test]
fn publish_vectors() {
    let file: Json = serde_json::from_str(PUBLISH).expect("vector file is JSON");
    assert_eq!(file["spec"], "data-model-wire-format");
    let cases = file["cases"].as_array().expect("cases");
    let (mut valid, mut invalid) = (0, 0);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let ty = case["type"].as_str().unwrap();
        if case["valid"].as_bool().unwrap() {
            valid += 1;
            let expected = hex(&case["outputs"]["encoding_hex"]);
            let value = &case["inputs"]["value"];
            match ty {
                "VocabularyState" => {
                    let s = decode_state(&expected).unwrap_or_else(|e| panic!("{name}: {e}"));
                    assert_eq!(&state(&s), value, "{name}");
                    assert_eq!(to_bytes(&s).unwrap(), expected, "{name}");
                }
                "PublishPayload" => {
                    let (p, s) =
                        decode_publish(&expected).unwrap_or_else(|e| panic!("{name}: {e}"));
                    assert_eq!(&payload(&p), value, "{name}");
                    assert_eq!(p.encode().unwrap(), expected, "{name}");
                    let state_bytes = hex(&case["outputs"]["state_encoding_hex"]);
                    assert_eq!(p.state_bytes().unwrap(), state_bytes, "{name}");
                    assert_eq!(
                        s.to_value(),
                        bello_model::cbor::decode(&state_bytes).unwrap()
                    );
                }
                other => panic!("unknown type {other}"),
            }
        } else {
            invalid += 1;
            let bytes = hex(&case["inputs"]["encoding_hex"]);
            let got = match ty {
                "VocabularyState" => decode_state(&bytes).map(drop).map_err(|e| e.code()),
                "PublishPayload" => decode_publish(&bytes).map(drop),
                other => panic!("unknown type {other}"),
            };
            assert_eq!(got, Err(case["error"].as_str().unwrap()), "{name}");
        }
    }
    assert!(
        valid >= 5 && invalid >= 70,
        "{valid} valid, {invalid} invalid"
    );
}
