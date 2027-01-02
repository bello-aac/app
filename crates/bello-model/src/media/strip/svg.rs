// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! SVG drawings: a strict allow-list cleaner.
//!
//! An SVG file is a program as much as a picture: it can run scripts, load
//! other files, fonts and style sheets over the network, and carry editor
//! metadata with names, paths and dates. The cleaner, which
//! [`super::strip`] runs on every file detected as SVG, parses the file and
//! writes a new one holding only what a static drawing needs:
//!
//! - **Elements**: the structure and shapes in [`ELEMENTS`] (groups,
//!   definitions, `use`, paths and basic shapes, text, gradients, patterns,
//!   clip paths, masks, markers and filter primitives). An `a` link becomes a
//!   plain group. Everything else goes with all it contains: `script`,
//!   `foreignObject`, animation (`animate`, `set` and the like), `metadata`,
//!   `title` and `desc`, fonts, `feImage`, `cursor`, `color-profile`, and
//!   elements of other namespaces (Inkscape, Sodipodi, Illustrator, RDF).
//! - **Attributes**: geometry and filter parameters ([`GEOMETRY`]) and
//!   presentation attributes ([`PRESENTATION`]), plus `id`, `class`, `style`
//!   and `xml:space`. Event handlers (`on…`) and every other attribute go. A
//!   value may call only colour, maths and transform functions, and
//!   `url()` only with a same-document fragment (`url(#a)`); backslash
//!   escapes, comments, at-rules, colons and slashes outside a function make
//!   the value go, and `clip-path`, `mask`, `filter` and the marker
//!   properties may only be `none` or `url(#a)`.
//! - **Links**: `href` and `xlink:href` are kept only as same-document
//!   fragments (`#a`) on `use`, `textPath`, gradients, patterns and filters.
//!   An `image` is kept only when its `href` is a `data:` URL holding a PNG,
//!   JPEG, GIF or WebP image, which is itself stripped ([`super::strip`]) and
//!   written back; any other `image` goes.
//! - **Style**: a `style` attribute keeps only declarations of
//!   [`PRESENTATION`] properties with safe values. A `<style>` element keeps
//!   only rules whose selectors are element names, classes and ids (with
//!   descendant and child combinators) and whose declarations pass the same
//!   test; an at-rule (`@import`, `@font-face`, `@media`), an escape or a
//!   `type` other than `text/css` drops the whole element.
//! - **Names**: ids are renamed `i0`, `i1`, … and classes `c0`, `c1`, … in
//!   document order, and every reference is rewritten to match, because
//!   editors fill them from layer and object names. A reference to an id that
//!   doesn't exist goes.
//! - **Markup**: comments, processing instructions, the XML declaration and
//!   the DOCTYPE go, and whitespace between elements outside text goes. Text
//!   is kept only inside `text`, `tspan` and `textPath`.
//!
//! `title` and `desc` are dropped rather than kept as accessible names: the
//! apps show the raster rendition, never the SVG, so they would never reach
//! a screen reader, and the media item's own `alt` text is the description
//! the family controls. They are free text that often holds an author's or
//! a file's name.
//!
//! Refused ([`StripError::Unsupported`]): a DOCTYPE with an internal subset,
//! and any entity reference other than the five predefined ones and
//! character references (so no entity is ever expanded); encodings other
//! than UTF-8; a root element that isn't `svg`; input or gzip content over
//! [`MAX_SVG_BYTES`]; nesting deeper than [`MAX_DEPTH`]; more than
//! [`MAX_ELEMENTS`] elements, more than [`MAX_ATTRIBUTES`] attributes on an
//! element or [`MAX_NAMESPACES`] namespace declarations; and `use` references that would draw more than
//! [`MAX_USE_EXPANSION`] elements, or nest more than [`MAX_USE_NESTING`]
//! deep (which also catches cycles). Malformed XML gives
//! [`StripError::Malformed`].
//!
//! The output is canonical: UTF-8 without a declaration, the SVG namespace
//! as the default namespace, `xlink:href` for links (declared only when
//! used), attributes in their original order, and no whitespace between
//! elements. Cleaning the output again returns it unchanged.
//!
//! **Parser.** `quick-xml` (MIT), a pure-Rust streaming parser: it never
//! reads a DTD or expands an entity itself (it reports entity references as
//! events, which the cleaner refuses), never fetches anything, works on the
//! input slice in linear time, and lets the cleaner enforce its own depth and
//! count limits as it reads. `roxmltree` would build the whole tree first and
//! does expand internal entities when DTDs are allowed.
//!
//! **Residual risk.** Path data, numbers, colours, font family names and
//! text inside `text` elements are kept as written, so a crafted file can
//! still hide words there; they are drawn, so an author sees them. Filters
//! and large patterns can be slow to render; the platform renderer's own
//! limits apply.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read;

use flate2::read::GzDecoder;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;
use quick_xml::{NsReader, XmlVersion};

use super::{ImageFormat, Removed, StripError};

/// The largest SVG file, and the largest content of a gzipped one.
pub const MAX_SVG_BYTES: usize = 8 << 20;

/// The deepest element nesting read.
pub const MAX_DEPTH: usize = 128;

/// The most elements read, kept or not.
pub const MAX_ELEMENTS: usize = 200_000;

/// The most elements the drawing may draw once every `use` is expanded.
pub const MAX_USE_EXPANSION: u64 = 1_000_000;

/// The deepest chain of `use` elements referring to content holding another
/// `use`.
pub const MAX_USE_NESTING: usize = 32;

/// The most attributes an element may have.
pub const MAX_ATTRIBUTES: usize = 256;

/// The most namespace declarations in a document.
pub const MAX_NAMESPACES: usize = 64;

/// The most embedded raster images kept.
pub const MAX_EMBEDDED_IMAGES: usize = 64;

const SVG_NS: &str = "http://www.w3.org/2000/svg";
const XLINK_NS: &str = "http://www.w3.org/1999/xlink";
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// Elements kept (`a` is kept as `g`).
pub const ELEMENTS: &[&str] = &[
    "svg",
    "g",
    "defs",
    "symbol",
    "use",
    "switch",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "text",
    "tspan",
    "textPath",
    "linearGradient",
    "radialGradient",
    "stop",
    "pattern",
    "clipPath",
    "mask",
    "marker",
    "image",
    "style",
    "filter",
    "feBlend",
    "feColorMatrix",
    "feComponentTransfer",
    "feComposite",
    "feConvolveMatrix",
    "feDiffuseLighting",
    "feDisplacementMap",
    "feDistantLight",
    "feDropShadow",
    "feFlood",
    "feFuncA",
    "feFuncB",
    "feFuncG",
    "feFuncR",
    "feGaussianBlur",
    "feMerge",
    "feMergeNode",
    "feMorphology",
    "feOffset",
    "fePointLight",
    "feSpecularLighting",
    "feSpotLight",
    "feTile",
    "feTurbulence",
];

/// Elements that run or embed active content.
const ACTIVE: &[&str] = &[
    "script",
    "foreignObject",
    "animate",
    "animateMotion",
    "animateTransform",
    "animateColor",
    "set",
    "discard",
    "mpath",
    "iframe",
    "video",
    "audio",
    "canvas",
    "handler",
    "listener",
];

/// Elements that load outside resources.
const EXTERNAL: &[&str] = &[
    "feImage",
    "tref",
    "cursor",
    "color-profile",
    "font-face-uri",
    "font-face-src",
    "altGlyph",
    "glyphRef",
];

/// Elements whose text is drawn (or, for `style`, parsed).
const TEXT_ELEMENTS: &[&str] = &["text", "tspan", "textPath", "style"];

/// Elements whose `href` may name a same-document fragment.
const FRAGMENT_HREF: &[&str] = &[
    "use",
    "textPath",
    "linearGradient",
    "radialGradient",
    "pattern",
    "filter",
];

/// Geometry, structure and filter attributes.
pub const GEOMETRY: &[&str] = &[
    "x",
    "y",
    "width",
    "height",
    "rx",
    "ry",
    "cx",
    "cy",
    "r",
    "fx",
    "fy",
    "fr",
    "x1",
    "y1",
    "x2",
    "y2",
    "d",
    "points",
    "pathLength",
    "transform",
    "viewBox",
    "preserveAspectRatio",
    "gradientUnits",
    "gradientTransform",
    "spreadMethod",
    "offset",
    "patternUnits",
    "patternContentUnits",
    "patternTransform",
    "clipPathUnits",
    "maskUnits",
    "maskContentUnits",
    "markerUnits",
    "markerWidth",
    "markerHeight",
    "refX",
    "refY",
    "orient",
    "dx",
    "dy",
    "rotate",
    "textLength",
    "lengthAdjust",
    "startOffset",
    "method",
    "spacing",
    "side",
    "filterUnits",
    "primitiveUnits",
    "in",
    "in2",
    "result",
    "stdDeviation",
    "mode",
    "type",
    "values",
    "tableValues",
    "slope",
    "intercept",
    "amplitude",
    "exponent",
    "operator",
    "k1",
    "k2",
    "k3",
    "k4",
    "order",
    "kernelMatrix",
    "divisor",
    "bias",
    "targetX",
    "targetY",
    "edgeMode",
    "preserveAlpha",
    "surfaceScale",
    "diffuseConstant",
    "specularConstant",
    "specularExponent",
    "kernelUnitLength",
    "scale",
    "xChannelSelector",
    "yChannelSelector",
    "azimuth",
    "elevation",
    "z",
    "pointsAtX",
    "pointsAtY",
    "pointsAtZ",
    "limitingConeAngle",
    "baseFrequency",
    "numOctaves",
    "seed",
    "stitchTiles",
    "radius",
];

/// Presentation attributes, which are also the CSS properties kept.
pub const PRESENTATION: &[&str] = &[
    "alignment-baseline",
    "baseline-shift",
    "clip",
    "clip-path",
    "clip-rule",
    "color",
    "color-interpolation",
    "color-interpolation-filters",
    "color-rendering",
    "direction",
    "display",
    "dominant-baseline",
    "fill",
    "fill-opacity",
    "fill-rule",
    "filter",
    "flood-color",
    "flood-opacity",
    "font-family",
    "font-size",
    "font-size-adjust",
    "font-stretch",
    "font-style",
    "font-variant",
    "font-weight",
    "image-rendering",
    "isolation",
    "letter-spacing",
    "lighting-color",
    "marker",
    "marker-end",
    "marker-mid",
    "marker-start",
    "mask",
    "mask-type",
    "mix-blend-mode",
    "opacity",
    "overflow",
    "paint-order",
    "shape-rendering",
    "stop-color",
    "stop-opacity",
    "stroke",
    "stroke-dasharray",
    "stroke-dashoffset",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-miterlimit",
    "stroke-opacity",
    "stroke-width",
    "text-anchor",
    "text-decoration",
    "text-rendering",
    "transform-origin",
    "unicode-bidi",
    "vector-effect",
    "visibility",
    "word-spacing",
    "writing-mode",
];

/// CSS functions a value may call, besides `url(#fragment)`.
const FUNCTIONS: &[&str] = &[
    "rgb",
    "rgba",
    "hsl",
    "hsla",
    "hwb",
    "lab",
    "lch",
    "oklab",
    "oklch",
    "color",
    "calc",
    "min",
    "max",
    "clamp",
    "matrix",
    "translate",
    "translatex",
    "translatey",
    "scale",
    "scalex",
    "scaley",
    "rotate",
    "skewx",
    "skewy",
    "icc-color",
    "device-cmyk",
];

/// True if `b` may be an SVG file: gzipped, or UTF-16 with a byte order
/// mark, or any markup, that is, the first byte that isn't whitespace or
/// NUL (UTF-16 and UTF-32 without a byte order mark) is `<`, after an
/// optional UTF-8 byte order mark. Detection is deliberately broad: anything
/// that could be drawn as SVG goes to [`super::strip`]'s cleaner, which
/// refuses what isn't a drawing, so no markup ever reaches the platform
/// decoder uncleaned. (HEIF, whose first box size can be `<`, is detected
/// first.)
pub(super) fn detect(b: &[u8]) -> bool {
    if b.starts_with(&[0x1F, 0x8B]) || b.starts_with(&[0xFF, 0xFE]) || b.starts_with(&[0xFE, 0xFF])
    {
        return true;
    }
    let b = b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(b);
    b.iter()
        .find(|c| !c.is_ascii_whitespace() && **c != 0)
        .is_some_and(|&c| c == b'<')
}

/// One element of the cleaned tree. Attribute names are the output names,
/// except that links are stored as `href` and written as `xlink:href`.
#[derive(Debug)]
struct Element {
    name: &'static str,
    attrs: Vec<(&'static str, String)>,
    children: Vec<Node>,
}

#[derive(Debug)]
enum Node {
    Element(Element),
    Text(String),
}

impl Element {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// How an element is handled.
enum Decision {
    Keep(&'static str),
    Drop(Removed),
}

fn decide(local: &str) -> Decision {
    if local == "a" {
        return Decision::Keep("g");
    }
    if let Some(name) = ELEMENTS.iter().find(|e| **e == local) {
        return Decision::Keep(name);
    }
    Decision::Drop(if ACTIVE.contains(&local) {
        Removed::Script
    } else if EXTERNAL.contains(&local) {
        Removed::ExternalReference
    } else if local == "metadata" {
        Removed::Xmp
    } else if matches!(local, "title" | "desc") {
        Removed::Text
    } else {
        Removed::Vendor
    })
}

/// The namespace of a name, reduced to what the cleaner needs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ns {
    /// The SVG namespace, or none (hand-written files often omit it).
    Svg,
    Xlink,
    Xml,
    Other,
}

fn ns_of(r: &ResolveResult<'_>) -> Ns {
    match r {
        ResolveResult::Unbound => Ns::Svg,
        ResolveResult::Bound(n) => match n.into_inner() {
            SVG_NS => Ns::Svg,
            XLINK_NS => Ns::Xlink,
            XML_NS => Ns::Xml,
            _ => Ns::Other,
        },
        ResolveResult::Unknown(_) => Ns::Other,
    }
}

/// `value` if it is safe as a presentation attribute or CSS value: trimmed,
/// with no escapes, comments, at-rules or blocks, and calling only allowed
/// functions and `url()` with a fragment. `Err` says why it isn't.
fn css_value(value: &str) -> Result<String, Removed> {
    let v = value.trim();
    if v.is_empty() {
        return Err(Removed::Vendor);
    }
    if v.contains("/*")
        || v.chars()
            .any(|c| matches!(c, '\\' | '<' | '>' | '@' | '{' | '}' | ';'))
    {
        return Err(Removed::Vendor);
    }
    let bytes = v.as_bytes();
    let mut at = 0;
    while let Some(open) = v[at..].find('(').map(|i| at + i) {
        let mut name_end = open;
        while name_end > 0 && bytes[name_end - 1].is_ascii_whitespace() {
            name_end -= 1;
        }
        let mut name_start = name_end;
        while name_start > 0
            && (bytes[name_start - 1].is_ascii_alphanumeric() || bytes[name_start - 1] == b'-')
        {
            name_start -= 1;
        }
        let name = v[name_start..name_end].to_ascii_lowercase();
        if name == "url" {
            let close = v[open..]
                .find(')')
                .map(|i| open + i)
                .ok_or(Removed::Vendor)?;
            fragment_url(&v[open + 1..close]).ok_or(Removed::ExternalReference)?;
        } else if !FUNCTIONS.contains(&name.as_str()) {
            return Err(
                if matches!(
                    name.as_str(),
                    "image" | "image-set" | "cross-fade" | "element" | "src" | "paint"
                ) || name.ends_with("image-set")
                {
                    Removed::ExternalReference
                } else {
                    Removed::Vendor
                },
            );
        }
        at = open + 1;
    }
    // No colon, and a slash only inside a function (colour alpha, calc
    // division): never a path or a scheme.
    let mut depth = 0usize;
    for c in v.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ':' => return Err(Removed::Vendor),
            '/' if depth == 0 => return Err(Removed::Vendor),
            _ => {}
        }
    }
    Ok(v.to_string())
}

/// Properties whose only values are `none` or a reference.
const REFERENCE_ONLY: &[&str] = &[
    "clip-path",
    "mask",
    "filter",
    "marker",
    "marker-start",
    "marker-mid",
    "marker-end",
];

/// `value` if it is safe for the presentation attribute or CSS property
/// `name`: [`css_value`], and for [`REFERENCE_ONLY`] properties exactly
/// `none` or `url(#id)`.
fn property_value(name: &str, value: &str) -> Result<String, Removed> {
    let v = css_value(value)?;
    if REFERENCE_ONLY.contains(&name) {
        let lower = v.to_ascii_lowercase();
        let reference = lower
            .strip_prefix("url")
            .map(str::trim_start)
            .and_then(|r| r.strip_prefix('('))
            .and_then(|r| r.strip_suffix(')'))
            .is_some_and(|arg| fragment_url(arg).is_some());
        if lower != "none" && !reference {
            return Err(Removed::Vendor);
        }
    }
    Ok(v)
}

/// The id a `url()` argument names, if it is a same-document fragment.
fn fragment_url(arg: &str) -> Option<&str> {
    let a = arg.trim();
    let a = a
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| a.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(a);
    fragment(a)
}

/// The id `#id` names, if it is a same-document fragment.
fn fragment(v: &str) -> Option<&str> {
    let id = v.trim().strip_prefix('#')?;
    (!id.is_empty()
        && id
            .chars()
            .all(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '(' | ')' | '#')))
    .then_some(id)
}

/// `value` with every `url(#old)` renamed through `ids`, or `None` if one
/// names an id that doesn't exist.
fn rename_urls(value: &str, ids: &HashMap<String, String>) -> Option<String> {
    // ASCII lowercasing keeps every byte offset.
    let lower = value.to_ascii_lowercase();
    let mut out = String::with_capacity(value.len());
    let mut at = 0;
    while let Some(i) = lower[at..].find("url").map(|i| at + i) {
        let after = &value[i + 3..];
        let trimmed = after.trim_start();
        if !trimmed.starts_with('(') {
            out.push_str(&value[at..i + 3]);
            at = i + 3;
            continue;
        }
        let open = i + 3 + (after.len() - trimmed.len());
        let close = open + value[open..].find(')')?;
        let id = fragment_url(&value[open + 1..close])?;
        out.push_str(&value[at..i]);
        out.push_str("url(#");
        out.push_str(ids.get(id)?);
        out.push(')');
        at = close + 1;
    }
    out.push_str(&value[at..]);
    Some(out)
}

/// CSS declarations (a `style` attribute or a rule's block) reduced to
/// allowed properties with safe values, in the canonical form
/// `name:value;name:value`.
fn declarations(
    text: &str,
    ids: Option<&HashMap<String, String>>,
    removed: &mut BTreeSet<Removed>,
) -> String {
    let mut out = Vec::new();
    for decl in text.split(';') {
        if decl.trim().is_empty() {
            continue;
        }
        let Some((name, value)) = decl.split_once(':') else {
            removed.insert(Removed::Vendor);
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let Some(&name) = PRESENTATION.iter().find(|p| **p == name) else {
            removed.insert(Removed::Vendor);
            continue;
        };
        match property_value(name, value) {
            Ok(v) => match ids {
                None => out.push(format!("{name}:{v}")),
                Some(ids) => match rename_urls(&v, ids) {
                    Some(v) => out.push(format!("{name}:{v}")),
                    None => {
                        removed.insert(Removed::Vendor);
                    }
                },
            },
            Err(r) => {
                removed.insert(r);
            }
        }
    }
    out.join(";")
}

/// A style sheet reduced to simple rules with allowed declarations, with
/// classes and ids renamed; `None` if it must go as a whole.
fn style_sheet(
    text: &str,
    ids: &HashMap<String, String>,
    classes: &HashMap<String, String>,
    removed: &mut BTreeSet<Removed>,
) -> Option<String> {
    if text.contains('\\') || text.contains('<') {
        removed.insert(Removed::Vendor);
        return None;
    }
    let mut plain = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("/*") {
        plain.push_str(&rest[..i]);
        let Some(end) = rest[i + 2..].find("*/") else {
            removed.insert(Removed::Vendor);
            return None;
        };
        removed.insert(Removed::Comment);
        rest = &rest[i + 2 + end + 2..];
    }
    plain.push_str(rest);
    if plain.contains('@') {
        let lower = plain.to_ascii_lowercase();
        removed.insert(
            if lower.contains("@import") || lower.contains("@font-face") {
                Removed::ExternalReference
            } else {
                Removed::Vendor
            },
        );
        return None;
    }
    let mut rules = Vec::new();
    let mut pieces = plain.split('}').peekable();
    while let Some(piece) = pieces.next() {
        if pieces.peek().is_none() {
            if !piece.trim().is_empty() {
                removed.insert(Removed::Vendor);
                return None;
            }
            break;
        }
        let Some((selectors, block)) = piece.split_once('{') else {
            removed.insert(Removed::Vendor);
            return None;
        };
        if block.contains('{') {
            removed.insert(Removed::Vendor);
            return None;
        }
        let kept: Vec<String> = selectors
            .split(',')
            .filter_map(|s| {
                let s = selector(s, ids, classes);
                if s.is_none() {
                    removed.insert(Removed::Vendor);
                }
                s
            })
            .collect();
        let decls = declarations(block, Some(ids), removed);
        if kept.is_empty() || decls.is_empty() {
            removed.insert(Removed::Vendor);
            continue;
        }
        rules.push(format!("{}{{{decls}}}", kept.join(",")));
    }
    (!rules.is_empty()).then(|| rules.concat())
}

/// A selector of element names, `*`, classes and ids, with descendant and
/// child combinators, renamed and in canonical form; `None` for anything
/// else.
fn selector(
    s: &str,
    ids: &HashMap<String, String>,
    classes: &HashMap<String, String>,
) -> Option<String> {
    let mut out = String::new();
    let mut compounds = 0;
    let mut combinator: Option<char> = None;
    let chars: Vec<char> = s.trim().chars().collect();
    let mut i = 0;
    let ident = |i: &mut usize| -> String {
        let start = *i;
        while *i < chars.len()
            && (chars[*i].is_ascii_alphanumeric() || matches!(chars[*i], '-' | '_'))
        {
            *i += 1;
        }
        chars[start..*i].iter().collect()
    };
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() || c == '>' {
            if c == '>' {
                combinator = Some('>');
            } else if combinator.is_none() {
                combinator = Some(' ');
            }
            i += 1;
            continue;
        }
        // A compound selector.
        if compounds > 0 {
            out.push(combinator?);
        } else if combinator == Some('>') {
            return None;
        }
        combinator = None;
        compounds += 1;
        let mut parts = 0;
        if chars[i] == '*' {
            out.push('*');
            i += 1;
            parts += 1;
        } else if chars[i].is_ascii_alphabetic() {
            let name = ident(&mut i);
            if !ELEMENTS.contains(&name.as_str()) {
                return None;
            }
            out.push_str(&name);
            parts += 1;
        }
        while i < chars.len() && matches!(chars[i], '.' | '#') {
            let kind = chars[i];
            i += 1;
            let name = ident(&mut i);
            let map = if kind == '.' { classes } else { ids };
            out.push(kind);
            out.push_str(map.get(&name)?);
            parts += 1;
        }
        if parts == 0 || (i < chars.len() && !chars[i].is_whitespace() && chars[i] != '>') {
            return None;
        }
    }
    (compounds > 0 && combinator != Some('>')).then_some(out)
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(BASE64[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut acc, mut bits, mut padding) = (0u32, 0u32, 0);
    for c in text.bytes().filter(|c| !c.is_ascii_whitespace()) {
        if c == b'=' {
            padding += 1;
            continue;
        }
        if padding > 0 {
            return None;
        }
        let v = BASE64.iter().position(|&b| b == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (padding <= 2 && acc == 0).then_some(out)
}

/// An `image` element's `href` as a cleaned `data:` URL, if it holds a PNG,
/// JPEG, GIF or WebP image that strips cleanly.
fn embedded_image(value: &str, removed: &mut BTreeSet<Removed>) -> Option<String> {
    let v = value.trim();
    let rest = v.get(..5)?.eq_ignore_ascii_case("data:").then(|| &v[5..])?;
    let (meta, payload) = rest.split_once(',')?;
    let meta = meta.trim().to_ascii_lowercase();
    if !matches!(
        meta.as_str(),
        "image/png;base64" | "image/jpeg;base64" | "image/gif;base64" | "image/webp;base64"
    ) {
        return None;
    }
    let bytes = base64_decode(payload)?;
    if !matches!(
        super::detect(&bytes),
        Some(ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::Gif | ImageFormat::WebP)
    ) || bytes.len() as u64 > crate::media::MAX_IMAGE_BYTES
    {
        return None;
    }
    let stripped = super::strip(&bytes).ok()?;
    let again = super::strip(&stripped.bytes).ok()?;
    if !again.removed.is_empty() || again.bytes != stripped.bytes {
        return None;
    }
    removed.extend(stripped.removed.iter().copied());
    Some(format!(
        "data:{};base64,{}",
        stripped.format.mime(),
        base64_encode(&stripped.bytes)
    ))
}

/// The state of parsing.
struct Parser<'r> {
    removed: &'r mut BTreeSet<Removed>,
    stack: Vec<Element>,
    root: Option<Element>,
    skip: usize,
    elements: usize,
    namespaces: usize,
    images: usize,
}

/// True for characters XML 1.0 doesn't allow in a document.
fn illegal(c: char) -> bool {
    (c < ' ' && !matches!(c, '\t' | '\n' | '\r')) || matches!(c, '\u{FFFE}' | '\u{FFFF}')
}

impl Parser<'_> {
    fn text(&mut self, s: &str) -> Result<(), StripError> {
        if s.chars().any(illegal) {
            return Err(StripError::Malformed);
        }
        match self.stack.last_mut() {
            Some(el) if TEXT_ELEMENTS.contains(&el.name) => {
                if let Some(Node::Text(t)) = el.children.last_mut() {
                    t.push_str(s);
                } else {
                    el.children.push(Node::Text(s.to_string()));
                }
            }
            _ => {
                if !s.trim().is_empty() {
                    self.removed.insert(Removed::Text);
                }
            }
        }
        Ok(())
    }

    fn close(&mut self, el: Element) -> Result<(), StripError> {
        match self.stack.last_mut() {
            Some(parent) => parent.children.push(Node::Element(el)),
            None if self.root.is_none() => self.root = Some(el),
            None => return Err(StripError::Malformed),
        }
        Ok(())
    }

    /// The kept attributes of an element.
    fn attributes(
        &mut self,
        e: &BytesStart<'_>,
        reader: &NsReader<&[u8]>,
        element: &'static str,
    ) -> Result<Vec<(&'static str, String)>, StripError> {
        let mut out: Vec<(&'static str, String)> = Vec::new();
        let mut seen = HashSet::new();
        for a in e.attributes().with_checks(false) {
            let a = a.map_err(|_| StripError::Malformed)?;
            let key = a.key.into_inner();
            if !seen.insert(key) {
                return Err(StripError::Malformed);
            }
            if key == "xmlns" || key.starts_with("xmlns:") {
                continue;
            }
            let value = a
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|_| StripError::Unsupported)?;
            if value.chars().any(illegal) {
                return Err(StripError::Malformed);
            }
            let (ns, local) = reader.resolver().resolve_attribute(a.key);
            let local = local.into_inner();
            let ns = match ns {
                ResolveResult::Unbound => Ns::Svg,
                other => match ns_of(&other) {
                    Ns::Svg => Ns::Other,
                    n => n,
                },
            };
            let kept: Result<(&'static str, String), Removed> = match (ns, local) {
                (Ns::Svg | Ns::Xlink, "href") => self.href(element, &value),
                (Ns::Xml, "space") if matches!(value.trim(), "default" | "preserve") => {
                    Ok(("xml:space", value.trim().to_string()))
                }
                (Ns::Svg, l) if l.len() >= 2 && l[..2].eq_ignore_ascii_case("on") => {
                    Err(Removed::Script)
                }
                // A style element may be dropped after ids are numbered, so
                // it gets neither.
                (Ns::Svg, "id" | "class") if element == "style" => Err(Removed::Names),
                // A style sheet's language: `text/css` is the default and
                // goes; any other is kept so the element is dropped later.
                (Ns::Svg, "type") if element == "style" => {
                    if value.trim().eq_ignore_ascii_case("text/css") {
                        Err(Removed::Formatting)
                    } else {
                        Ok(("type", value.trim().to_string()))
                    }
                }
                (Ns::Svg, "id") => Ok(("id", value.trim().to_string())),
                (Ns::Svg, "class") => Ok(("class", value.trim().to_string())),
                (Ns::Svg, "style") => {
                    let d = declarations(&value, None, self.removed);
                    if d.is_empty() {
                        Err(Removed::Vendor)
                    } else {
                        Ok(("style", d))
                    }
                }
                (Ns::Svg, l) => match GEOMETRY.iter().chain(PRESENTATION).find(|n| **n == l) {
                    Some(name) => property_value(name, &value).map(|v| (*name, v)),
                    None => Err(Removed::Vendor),
                },
                _ => Err(Removed::Vendor),
            };
            match kept {
                Ok((name, _)) if out.iter().any(|(n, _)| *n == name) => {
                    self.removed.insert(Removed::Vendor);
                }
                Ok(attr) => out.push(attr),
                Err(r) => {
                    self.removed.insert(r);
                }
            }
        }
        Ok(out)
    }

    fn href(&mut self, element: &str, value: &str) -> Result<(&'static str, String), Removed> {
        if element == "image" {
            if self.images == MAX_EMBEDDED_IMAGES {
                return Err(Removed::Vendor);
            }
            let kept = embedded_image(value, self.removed).ok_or(Removed::ExternalReference)?;
            self.images += 1;
            return Ok(("href", kept));
        }
        if !FRAGMENT_HREF.contains(&element) {
            return Err(if element == "g" {
                Removed::Script
            } else {
                Removed::ExternalReference
            });
        }
        let id = fragment(value).ok_or(Removed::ExternalReference)?;
        Ok(("href", format!("#{id}")))
    }
}

fn parse(text: &str, removed: &mut BTreeSet<Removed>) -> Result<Element, StripError> {
    let mut reader = NsReader::from_str(text);
    let mut p = Parser {
        removed,
        stack: Vec::new(),
        root: None,
        skip: 0,
        elements: 0,
        namespaces: 0,
        images: 0,
    };
    loop {
        let (ns, event) = reader
            .read_resolved_event()
            .map_err(|_| StripError::Malformed)?;
        let ns = ns_of(&ns);
        match event {
            Event::Start(ref e) | Event::Empty(ref e) => {
                let empty = matches!(event, Event::Empty(_));
                p.elements += 1;
                if p.elements > MAX_ELEMENTS {
                    return Err(StripError::Unsupported);
                }
                // Counted for every element, kept or not, so no element can
                // make namespace resolution or attribute checks slow.
                let mut attributes = 0;
                for a in e.attributes().with_checks(false) {
                    let a = a.map_err(|_| StripError::Malformed)?;
                    attributes += 1;
                    let key = a.key.into_inner();
                    if key == "xmlns" || key.starts_with("xmlns:") {
                        p.namespaces += 1;
                    }
                }
                if attributes > MAX_ATTRIBUTES || p.namespaces > MAX_NAMESPACES {
                    return Err(StripError::Unsupported);
                }
                if p.skip > 0 {
                    if !empty {
                        p.skip += 1;
                        if p.stack.len() + p.skip > MAX_DEPTH {
                            return Err(StripError::Unsupported);
                        }
                    }
                    continue;
                }
                let local = e.local_name().into_inner();
                if p.stack.is_empty() {
                    if p.root.is_some() {
                        return Err(StripError::Malformed);
                    }
                    if ns != Ns::Svg || local != "svg" {
                        return Err(StripError::Unsupported);
                    }
                }
                // A style element holds only its style sheet's text: an
                // element inside it goes here, before ids are numbered, so no
                // reference can be left pointing at it.
                let in_style = p.stack.last().is_some_and(|el| el.name == "style");
                let decision = if ns == Ns::Svg && !in_style {
                    decide(local)
                } else {
                    Decision::Drop(Removed::Vendor)
                };
                let name = match decision {
                    Decision::Keep(name) => name,
                    Decision::Drop(r) => {
                        p.removed.insert(r);
                        if !empty {
                            p.skip = 1;
                        }
                        continue;
                    }
                };
                if local == "a" {
                    p.removed.insert(Removed::Script);
                }
                let attrs = p.attributes(e, &reader, name)?;
                let el = Element {
                    name,
                    attrs,
                    children: Vec::new(),
                };
                if empty {
                    p.close(el)?;
                } else {
                    p.stack.push(el);
                    if p.stack.len() > MAX_DEPTH {
                        return Err(StripError::Unsupported);
                    }
                }
            }
            Event::End(_) => {
                if p.skip > 0 {
                    p.skip -= 1;
                    continue;
                }
                let el = p.stack.pop().ok_or(StripError::Malformed)?;
                p.close(el)?;
            }
            Event::Text(t) => {
                if p.skip == 0 {
                    p.text(&t.xml10_content())?;
                }
            }
            Event::CData(c) => {
                if p.skip == 0 {
                    p.text(&c.xml10_content())?;
                }
            }
            Event::GeneralRef(r) => {
                let c = match r.resolve_char_ref().map_err(|_| StripError::Malformed)? {
                    Some(c) => c,
                    None => match &*r {
                        "lt" => '<',
                        "gt" => '>',
                        "amp" => '&',
                        "apos" => '\'',
                        "quot" => '"',
                        _ => return Err(StripError::Unsupported),
                    },
                };
                if illegal(c) {
                    return Err(StripError::Malformed);
                }
                if p.skip == 0 {
                    p.text(c.encode_utf8(&mut [0; 4]))?;
                }
            }
            Event::Comment(_) => {
                p.removed.insert(Removed::Comment);
            }
            Event::PI(pi) => {
                p.removed.insert(if pi.target() == "xml-stylesheet" {
                    Removed::ExternalReference
                } else {
                    Removed::Vendor
                });
            }
            Event::Decl(d) => {
                if let Some(enc) = d.encoding() {
                    let enc = enc.map_err(|_| StripError::Malformed)?;
                    if !enc.eq_ignore_ascii_case("utf-8") {
                        return Err(StripError::Unsupported);
                    }
                }
            }
            Event::DocType(d) => {
                if d.contains('[') {
                    return Err(StripError::Unsupported);
                }
                p.removed.insert(Removed::ExternalReference);
            }
            Event::Eof => break,
        }
    }
    if !p.stack.is_empty() || p.skip > 0 {
        return Err(StripError::Malformed);
    }
    p.root.ok_or(StripError::Malformed)
}

/// Drops `image` elements left without a link. (A `use` without one draws
/// nothing and is kept: dropping it after renaming could renumber ids.)
///
/// This and the other tree walks use explicit stacks rather than recursion,
/// so a deep drawing can't exhaust the thread's stack.
fn drop_unlinked(root: &mut Element) {
    let mut stack = vec![root];
    while let Some(el) = stack.pop() {
        el.children.retain(|c| match c {
            Node::Element(e) => e.name != "image" || e.attr("href").is_some(),
            Node::Text(_) => true,
        });
        stack.extend(el.children.iter_mut().filter_map(|c| match c {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        }));
    }
}

/// Every id and class in document order, numbered; duplicate ids go.
fn collect_names(
    root: &mut Element,
    ids: &mut HashMap<String, String>,
    classes: &mut HashMap<String, String>,
    removed: &mut BTreeSet<Removed>,
) {
    let mut stack = vec![root];
    while let Some(el) = stack.pop() {
        let mut duplicate = false;
        if let Some(id) = el.attr("id") {
            if id.is_empty() || ids.contains_key(id) {
                duplicate = true;
            } else {
                let new = format!("i{}", ids.len());
                ids.insert(id.to_string(), new);
            }
        }
        if duplicate {
            removed.insert(Removed::Names);
            el.attrs.retain(|(n, _)| *n != "id");
        }
        if let Some(class) = el.attr("class") {
            for c in class.split_ascii_whitespace() {
                if !classes.contains_key(c) {
                    let new = format!("c{}", classes.len());
                    classes.insert(c.to_string(), new);
                }
            }
        }
        // Reversed, so children are numbered in document order.
        stack.extend(el.children.iter_mut().rev().filter_map(|c| match c {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        }));
    }
}

/// Renames one element's ids, classes and references, and cleans its style
/// sheet if it is a `style` element.
fn rename_one(
    el: &mut Element,
    ids: &HashMap<String, String>,
    classes: &HashMap<String, String>,
    removed: &mut BTreeSet<Removed>,
) {
    let attrs = std::mem::take(&mut el.attrs);
    for (name, value) in attrs {
        let new = match name {
            "id" => ids.get(&value).cloned(),
            "class" => {
                let c: Vec<&str> = value
                    .split_ascii_whitespace()
                    .filter_map(|c| classes.get(c).map(String::as_str))
                    .collect();
                (!c.is_empty()).then(|| c.join(" "))
            }
            "href" if value.starts_with('#') => fragment(&value)
                .and_then(|id| ids.get(id))
                .map(|id| format!("#{id}")),
            "href" | "xml:space" => Some(value.clone()),
            "style" => {
                let d = declarations(&value, Some(ids), removed);
                (!d.is_empty()).then_some(d)
            }
            _ => rename_urls(&value, ids),
        };
        match new {
            Some(new) => {
                if new != value {
                    removed.insert(Removed::Names);
                }
                el.attrs.push((name, new));
            }
            None => {
                removed.insert(Removed::Vendor);
            }
        }
    }
    if el.name == "style" {
        let text: String = el
            .children
            .iter()
            .filter_map(|c| match c {
                Node::Text(t) => Some(t.as_str()),
                Node::Element(_) => None,
            })
            .collect();
        el.children.clear();
        // Only CSS style sheets are read; any other language goes (a
        // `text/css` type was already dropped as the default).
        if el.attr("type").is_some() {
            removed.insert(Removed::Vendor);
        } else if let Some(sheet) = style_sheet(&text, ids, classes, removed) {
            if sheet != text {
                removed.insert(Removed::Formatting);
            }
            el.children.push(Node::Text(sheet));
        }
    }
}

/// Renames ids, classes and references throughout; cleans style sheets and
/// drops `style` elements left empty.
fn rename(
    root: &mut Element,
    ids: &HashMap<String, String>,
    classes: &HashMap<String, String>,
    removed: &mut BTreeSet<Removed>,
) {
    rename_one(root, ids, classes, removed);
    let mut stack = vec![root];
    while let Some(el) = stack.pop() {
        // Each child is renamed here, before it is pushed, so an emptied
        // style element can be dropped from its parent.
        el.children.retain_mut(|c| match c {
            Node::Element(e) => {
                rename_one(e, ids, classes, removed);
                !(e.name == "style" && e.children.is_empty())
            }
            Node::Text(_) => true,
        });
        stack.extend(el.children.iter_mut().filter_map(|c| match c {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        }));
    }
}

/// Checks what the drawing costs once every `use` is expanded: at most
/// [`MAX_USE_EXPANSION`] elements drawn, `use` chains at most
/// [`MAX_USE_NESTING`] deep, and no cycles. Each element's cost is computed
/// once (memoised) with an explicit stack, so this is linear in the number
/// of elements and uses no recursion.
fn check_uses(root: &Element) -> Result<(), StripError> {
    // Flatten: each element, its children's indexes, and ids.
    let mut nodes: Vec<(&Element, Vec<usize>)> = vec![(root, Vec::new())];
    let mut ids: HashMap<&str, usize> = HashMap::new();
    let mut i = 0;
    while i < nodes.len() {
        let el = nodes[i].0;
        if let Some(id) = el.attr("id") {
            ids.insert(id, i);
        }
        for c in &el.children {
            if let Node::Element(e) = c {
                let n = nodes.len();
                nodes.push((e, Vec::new()));
                nodes[i].1.push(n);
            }
        }
        i += 1;
    }
    let target = |n: usize| -> Option<usize> {
        let el = nodes[n].0;
        if el.name != "use" {
            return None;
        }
        el.attr("href")
            .and_then(fragment)
            .and_then(|id| ids.get(id).copied())
    };
    // 0: not reached; 1: in progress (on the current path); 2: done.
    let mut state = vec![0u8; nodes.len()];
    let mut cost = vec![0u64; nodes.len()];
    let mut nesting = vec![0usize; nodes.len()];
    let mut stack = vec![(0usize, false)];
    while let Some((n, children_done)) = stack.pop() {
        if children_done {
            let mut c = 1u64;
            let mut d = 0;
            for &k in &nodes[n].1 {
                c = c.saturating_add(cost[k]);
                d = d.max(nesting[k]);
            }
            if let Some(t) = target(n) {
                c = c.saturating_add(cost[t]);
                d = d.max(nesting[t] + 1);
            }
            if c > MAX_USE_EXPANSION || d > MAX_USE_NESTING {
                return Err(StripError::Unsupported);
            }
            cost[n] = c;
            nesting[n] = d;
            state[n] = 2;
            continue;
        }
        match state[n] {
            2 => continue,
            // Reached again while still on the path: a cycle.
            1 => return Err(StripError::Unsupported),
            _ => {}
        }
        state[n] = 1;
        stack.push((n, true));
        stack.extend(nodes[n].1.iter().map(|&k| (k, false)));
        if let Some(t) = target(n) {
            stack.push((t, false));
        }
    }
    Ok(())
}

fn uses_links(root: &Element) -> bool {
    let mut stack = vec![root];
    while let Some(el) = stack.pop() {
        if el.attr("href").is_some() {
            return true;
        }
        stack.extend(el.children.iter().filter_map(|c| match c {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        }));
    }
    false
}

fn escape(out: &mut String, s: &str, attribute: bool) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' if attribute || out.ends_with("]]") => out.push_str("&gt;"),
            '"' if attribute => out.push_str("&quot;"),
            '\t' if attribute => out.push_str("&#9;"),
            '\n' if attribute => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            c => out.push(c),
        }
    }
}

/// What the serialiser does next.
enum Step<'a> {
    Open(&'a Element),
    Text(&'a str),
    Close(&'static str),
}

fn write(out: &mut String, root: &Element, xlink: bool) {
    let mut stack = vec![Step::Open(root)];
    let mut first = true;
    while let Some(step) = stack.pop() {
        let el = match step {
            Step::Text(t) => {
                escape(out, t, false);
                continue;
            }
            Step::Close(name) => {
                out.push_str("</");
                out.push_str(name);
                out.push('>');
                continue;
            }
            Step::Open(el) => el,
        };
        out.push('<');
        out.push_str(el.name);
        if first {
            first = false;
            out.push_str(" xmlns=\"");
            out.push_str(SVG_NS);
            out.push('"');
            if xlink {
                out.push_str(" xmlns:xlink=\"");
                out.push_str(XLINK_NS);
                out.push('"');
            }
        }
        for (name, value) in &el.attrs {
            out.push(' ');
            out.push_str(if *name == "href" { "xlink:href" } else { name });
            out.push_str("=\"");
            escape(out, value, true);
            out.push('"');
        }
        if el.children.is_empty() {
            out.push_str("/>");
            continue;
        }
        out.push('>');
        stack.push(Step::Close(el.name));
        stack.extend(el.children.iter().rev().map(|c| match c {
            Node::Element(e) => Step::Open(e),
            Node::Text(t) => Step::Text(t),
        }));
    }
}

fn gunzip(b: &[u8]) -> Result<Vec<u8>, StripError> {
    let mut out = Vec::new();
    GzDecoder::new(b)
        .take(MAX_SVG_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| StripError::Malformed)?;
    if out.len() > MAX_SVG_BYTES {
        return Err(StripError::Unsupported);
    }
    Ok(out)
}

/// Cleans an SVG drawing. See the module documentation.
pub(super) fn clean(input: &[u8], removed: &mut BTreeSet<Removed>) -> Result<Vec<u8>, StripError> {
    if input.len() > MAX_SVG_BYTES {
        return Err(StripError::Unsupported);
    }
    let unzipped;
    let mut b = input;
    if b.starts_with(&[0x1F, 0x8B]) {
        unzipped = gunzip(b)?;
        b = &unzipped;
    }
    let b = b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(b);
    if b.starts_with(&[0xFF, 0xFE]) || b.starts_with(&[0xFE, 0xFF]) {
        return Err(StripError::Unsupported);
    }
    let text = std::str::from_utf8(b).map_err(|_| StripError::Unsupported)?;
    let mut root = parse(text, removed)?;
    drop_unlinked(&mut root);
    let (mut ids, mut classes) = (HashMap::new(), HashMap::new());
    collect_names(&mut root, &mut ids, &mut classes, removed);
    rename(&mut root, &ids, &classes, removed);
    check_uses(&root)?;
    let mut out = String::with_capacity(text.len());
    write(&mut out, &root, uses_links(&root));
    Ok(out.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            let e = base64_encode(data);
            assert_eq!(base64_decode(&e).as_deref(), Some(data));
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_decode("Zm9v\nYmFy").as_deref(), Some(&b"foobar"[..]));
        assert_eq!(base64_decode("Zm9v!"), None);
        assert_eq!(base64_decode("Zm=9"), None);
    }

    #[test]
    fn values() {
        assert_eq!(css_value(" url(#a) ").as_deref(), Ok("url(#a)"));
        assert_eq!(css_value("rgb(1, 2, 3)").as_deref(), Ok("rgb(1, 2, 3)"));
        assert_eq!(css_value("rotate (45)").as_deref(), Ok("rotate (45)"));
        assert_eq!(
            css_value("url(http://x/y)"),
            Err(Removed::ExternalReference)
        );
        assert_eq!(css_value("url('#a')").as_deref(), Ok("url('#a')"));
        assert_eq!(css_value("u\\72l(http://x)"), Err(Removed::Vendor));
        assert_eq!(css_value("image(x.png)"), Err(Removed::ExternalReference));
        assert_eq!(css_value("expression(alert(1))"), Err(Removed::Vendor));
        assert_eq!(css_value("red;fill:url(x)"), Err(Removed::Vendor));
    }

    #[test]
    fn selectors() {
        let ids = HashMap::from([("a".to_string(), "i0".to_string())]);
        let classes = HashMap::from([("st0".to_string(), "c0".to_string())]);
        assert_eq!(selector(" .st0 ", &ids, &classes).as_deref(), Some(".c0"));
        assert_eq!(
            selector("g > path#a", &ids, &classes).as_deref(),
            Some("g>path#i0")
        );
        assert_eq!(
            selector("g  .st0", &ids, &classes).as_deref(),
            Some("g .c0")
        );
        assert_eq!(selector("a:hover", &ids, &classes), None);
        assert_eq!(selector(".missing", &ids, &classes), None);
        assert_eq!(selector("[href]", &ids, &classes), None);
        assert_eq!(selector("> g", &ids, &classes), None);
        assert_eq!(selector("g >", &ids, &classes), None);
    }
}
