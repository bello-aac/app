// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The SVG cleaner: scripts, metadata, names and every outside reference
//! go, the drawing itself stays, entities are never expanded, hostile input
//! is refused within its limits, cleaning is idempotent, and the platform
//! only ever sees cleaned drawings. Drawings are invented.

mod media_util;

use std::cell::RefCell;
use std::io::Write;

use bello_model::media::NoPlatformDecoder;
use bello_model::media::prepare::{DecodedImage, PlatformDecoder, PrepareError, prepare_image};
use bello_model::media::strip::svg::{MAX_DEPTH, MAX_SVG_BYTES};
use bello_model::media::strip::{ImageFormat, Removed, StripError, detect, is_clean, strip};
use media_util::svg::*;
use media_util::*;
use proptest::prelude::*;

const NS: &str = r#"xmlns="http://www.w3.org/2000/svg""#;

fn clean(svg: &str) -> Result<String, StripError> {
    strip(svg.as_bytes()).map(|s| String::from_utf8(s.bytes).unwrap())
}

/// Cleans, checks idempotence, and returns the output.
fn cleaned(svg: &str) -> String {
    let s = strip(svg.as_bytes()).unwrap();
    assert_eq!(s.format, ImageFormat::Svg);
    let again = strip(&s.bytes).unwrap();
    assert!(again.removed.is_empty(), "{:?}", again.removed);
    assert_eq!(again.bytes, s.bytes, "not idempotent");
    assert!(is_clean(&s.bytes));
    String::from_utf8(s.bytes).unwrap()
}

fn wrap(inner: &str) -> String {
    format!("<svg {NS} xmlns:xlink=\"http://www.w3.org/1999/xlink\">{inner}</svg>")
}

const EXPECTED: &str = concat!(
    r#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="100" height="100" viewBox="0 0 100 100">"#,
    r#"<style>.c0{fill:#FF0000;stroke:url(#i0)}g>.c0{opacity:0.5}</style>"#,
    r##"<defs><linearGradient id="i0" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#000"/><stop offset="1" stop-color="#fff"/></linearGradient>"##,
    r#"<path id="i1" d="M10 10 L90 10 L50 90 Z"/></defs>"#,
    r##"<g id="i2" style="fill:url(#i0)"><use xlink:href="#i1" class="c0 c1"/><use/><g><circle cx="50" cy="50" r="10"/></g>"##,
    r#"<rect x="5" y="5" width="20" height="20" fill="red"/>"#,
    "<text x=\"10\" y=\"95\" font-family=\"'Open Sans', sans-serif\">Hi &amp; bye \u{263A}</text>",
    r##"<path d="M0 0 L1 1" filter="url(#i3)"/></g><filter id="i3"><feGaussianBlur stdDeviation="2"/></filter></svg>"##,
);

#[test]
fn hostile_drawing_keeps_only_the_drawing() {
    let out = cleaned(HOSTILE_SVG);
    assert_eq!(out, EXPECTED);
    for gone in [
        "SECRET",
        "ExampleCam",
        "tracker",
        "script",
        "onload",
        "onclick",
        "foreignObject",
        "animate",
        "<set",
        "metadata",
        "title",
        "desc",
        "inkscape",
        "sodipodi",
        "rdf",
        "cursor",
        "feImage",
        "<image",
        "@import",
        "<!",
        "<?",
        "layer1",
        "grad\"",
    ] {
        assert!(!out.contains(gone), "{gone} survived");
    }
    let removed = strip(HOSTILE_SVG.as_bytes()).unwrap().removed;
    for r in [
        Removed::Script,
        Removed::ExternalReference,
        Removed::Xmp,
        Removed::Text,
        Removed::Comment,
        Removed::Vendor,
        Removed::Names,
    ] {
        assert!(removed.contains(&r), "{r:?}");
    }
    assert!(!is_clean(HOSTILE_SVG.as_bytes()));
}

#[test]
fn detection() {
    assert_eq!(detect(HOSTILE_SVG.as_bytes()), Some(ImageFormat::Svg));
    assert_eq!(detect(b"\xEF\xBB\xBF  <svg/>"), Some(ImageFormat::Svg));
    assert_eq!(detect(b"<svg:svg xmlns:svg='x'/>"), Some(ImageFormat::Svg));
    // Any markup is treated as SVG, so the cleaner sees it (and refuses
    // what isn't a drawing) rather than the platform.
    assert_eq!(
        detect(b"<html><body>no drawing</body></html>"),
        Some(ImageFormat::Svg)
    );
    assert_eq!(detect(b"\0<\0s\0v\0g\0/\0>"), Some(ImageFormat::Svg));
    assert_eq!(detect(b"plain text mentioning <svg"), None);
    // A HEIF file whose first box is 60 bytes long starts with "\0\0\0<".
    let mut heif60 = heif(&[], 2).bytes;
    heif60[3] = b'<';
    assert_ne!(detect(&heif60), Some(ImageFormat::Svg));
    assert_eq!(ImageFormat::Svg.mime(), "image/svg+xml");
    assert!(!ImageFormat::Svg.displayable());
    assert!(ImageFormat::Svg.strippable());
}

#[test]
fn entities_are_never_expanded() {
    let refused = [
        // An internal subset, used or not.
        format!("<!DOCTYPE svg [<!ENTITY a \"b\">]><svg {NS}/>"),
        // The classic expansion bomb.
        format!(
            "<!DOCTYPE svg [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;\">]><svg {NS}><text>&b;</text></svg>"
        ),
        // An external entity.
        format!(
            "<!DOCTYPE svg [<!ENTITY x SYSTEM \"file:///SECRET-PLACE-51N\">]><svg {NS}><text>&x;</text></svg>"
        ),
        // Undeclared entities, in text and in an attribute.
        format!("<svg {NS}><text>&nbsp;</text></svg>"),
        format!("<svg {NS}><rect fill=\"&red;\"/></svg>"),
        format!("<svg {NS}><metadata>&x;</metadata></svg>"),
    ];
    for svg in refused {
        assert_eq!(clean(&svg), Err(StripError::Unsupported), "{svg}");
    }
    // Predefined entities and character references are plain characters.
    assert_eq!(
        cleaned(&format!(
            "<svg {NS}><text>&lt;&#65;&#x42;&quot;</text></svg>"
        )),
        format!("<svg {NS}><text>&lt;AB\"</text></svg>")
    );
    // A DOCTYPE without an internal subset just goes.
    let s = strip(format!("<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"http://x.invalid/d.dtd\"><svg {NS}/>").as_bytes()).unwrap();
    assert!(s.removed.contains(&Removed::ExternalReference));
    assert_eq!(s.bytes, format!("<svg {NS}/>").as_bytes());
}

#[test]
fn encodings_other_than_utf8_are_refused() {
    let mut utf16 = vec![0xFF, 0xFE];
    for c in format!("<svg {NS}/>").encode_utf16() {
        utf16.extend_from_slice(&c.to_le_bytes());
    }
    assert_eq!(strip(&utf16), Err(StripError::Unsupported));
    let latin1 = format!("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><svg {NS}/>");
    assert_eq!(clean(&latin1), Err(StripError::Unsupported));
    let mut bad = format!("<svg {NS}><text>").into_bytes();
    bad.extend_from_slice(&[0xC3, 0x28]);
    bad.extend_from_slice(b"</text></svg>");
    assert_eq!(strip(&bad), Err(StripError::Unsupported));
    // A UTF-8 BOM and declaration are fine, and go.
    let bom = format!("\u{FEFF}<?xml version=\"1.0\" encoding=\"utf-8\"?><svg {NS}/>");
    assert_eq!(cleaned(&bom), format!("<svg {NS}/>"));
}

#[test]
fn only_svg_roots_and_well_formed_xml() {
    assert_eq!(clean("<html><svg/></html>"), Err(StripError::Unsupported));
    assert_eq!(
        clean("<svg xmlns=\"http://example.invalid/not-svg\"/>"),
        Err(StripError::Unsupported)
    );
    assert_eq!(
        clean(&format!("<svg {NS}><g></svg>")),
        Err(StripError::Malformed)
    );
    assert_eq!(clean(&format!("<svg {NS}><g>")), Err(StripError::Malformed));
    assert_eq!(
        clean(&format!("<svg {NS}/><svg {NS}/>")),
        Err(StripError::Malformed)
    );
    assert_eq!(
        clean(&format!("<svg {NS} a=\"1\" a=\"2\"/>")),
        Err(StripError::Malformed)
    );
    assert_eq!(
        clean(&format!("<svg {NS}><text>&#1;</text></svg>")),
        Err(StripError::Malformed)
    );
    // A prefixed SVG root, and one without a namespace, come out canonical.
    assert_eq!(
        cleaned("<s:svg xmlns:s=\"http://www.w3.org/2000/svg\"><s:rect width=\"1\"/></s:svg>"),
        format!("<svg {NS}><rect width=\"1\"/></svg>")
    );
    assert_eq!(
        cleaned("<svg><circle r=\"2\"/></svg>"),
        format!("<svg {NS}><circle r=\"2\"/></svg>")
    );
}

#[test]
fn links_are_same_document_fragments_only() {
    let out = cleaned(&wrap(concat!(
        r##"<rect id="r" width="1"/>"##,
        r##"<use href="#r"/><use xlink:href="other.svg#r"/><use href="data:image/svg+xml,&lt;svg/&gt;"/>"##,
        r##"<use href="#nowhere"/><use href=" #r "/>"##,
        r##"<linearGradient id="g" xlink:href="file:///etc/x"/><rect fill="url('#g')" stroke="url(&quot;#r&quot;)"/>"##,
        r##"<rect fill="url(#r) red" mask="url(https://x.invalid/#m)" clip-path="url(data:x)"/>"##,
    )));
    assert_eq!(
        out,
        format!(
            "<svg {NS} xmlns:xlink=\"http://www.w3.org/1999/xlink\">{}</svg>",
            concat!(
                r##"<rect id="i0" width="1"/>"##,
                r##"<use xlink:href="#i0"/><use/><use/><use/><use xlink:href="#i0"/>"##,
                r##"<linearGradient id="i1"/><rect fill="url(#i1)" stroke="url(#i0)"/>"##,
                r##"<rect fill="url(#i0) red"/>"##,
            )
        )
    );
}

#[test]
fn styles_keep_only_safe_presentation() {
    let out = cleaned(&wrap(concat!(
        r#"<style>.a{fill:red;behavior:url(x.htc)} @font-face{src:url(http://x.invalid/f.woff)}</style>"#,
        r#"<style>.a{fill:blue}</style>"#,
        r##"<style>.a { fill : green ; } rect.a , #q{stroke:u\72l(http://x.invalid/)}</style>"##,
        r#"<rect class="a" id="q" style="FILL: red; background-image:url(http://x.invalid/); stroke-width:2 ;"/>"#,
        r#"<rect style="fill:expression(alert(1))"/>"#,
        r#"<rect fill="red" stroke="u\72l(http://x.invalid/)" font-family="A;B"/>"#,
    )));
    assert_eq!(
        out,
        format!(
            "<svg {NS}>{}</svg>",
            concat!(
                r#"<style>.c0{fill:blue}</style>"#,
                r#"<rect class="c0" id="i0" style="fill:red;stroke-width:2"/>"#,
                r#"<rect/>"#,
                r#"<rect fill="red"/>"#,
            )
        )
    );
}

#[test]
fn illustrator_switch_keeps_its_drawing() {
    let out = cleaned(&wrap(concat!(
        r##"<switch><foreignObject requiredExtensions="http://ns.adobe.com/AdobeIllustrator/10.0/" width="1" height="1"><i:pgfRef xmlns:i="http://ns.adobe.com/AdobeIllustrator/10.0/" xlink:href="#adobe_illustrator_pgf"/></foreignObject>"##,
        r#"<g xmlns:i="http://ns.adobe.com/AdobeIllustrator/10.0/" i:extraneous="self" data-name="SECRET-PLACE-51N"><path d="M0 0h1v1z"/></g></switch>"#,
        r#"<i:pgf xmlns:i="http://ns.adobe.com/AdobeIllustrator/10.0/" id="adobe_illustrator_pgf">SECRET-PLACE-51N</i:pgf>"#,
    )));
    assert_eq!(
        out,
        format!("<svg {NS}><switch><g><path d=\"M0 0h1v1z\"/></g></switch></svg>")
    );
}

#[test]
fn embedded_raster_images_are_stripped() {
    let png = png_with_metadata(&png(4, 4), Some(6));
    assert!(contains(&png, SECRET));
    let svg = wrap(&format!(
        "<image width=\"4\" height=\"4\" xlink:href=\"data:image/png;base64,{}\"/>\
         <image href=\"data:image/svg+xml;base64,{}\"/>\
         <image href=\"data:text/html;base64,PHNjcmlwdD4=\"/>\
         <image href=\"data:image/png;base64,{}\"/>\
         <image href=\"data:image/png,%89PNG\"/>",
        base64(&png),
        base64(format!("<svg {NS}/>").as_bytes()),
        base64(format!("<svg {NS}/>").as_bytes()),
    ));
    let out = cleaned(&svg);
    let removed = strip(svg.as_bytes()).unwrap().removed;
    assert!(removed.contains(&Removed::Exif) && removed.contains(&Removed::Text));
    assert_eq!(out.matches("<image").count(), 1, "{out}");
    let b64 = out
        .split("data:image/png;base64,")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let stripped = strip(&png).unwrap().bytes;
    assert_eq!(b64, base64(&stripped));
    assert!(is_clean(&stripped));
}

#[test]
fn gzipped_drawings_are_cleaned_and_stored_plain() {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(HOSTILE_SVG.as_bytes()).unwrap();
    let gz = gz.finish().unwrap();
    assert_eq!(detect(&gz), Some(ImageFormat::Svg));
    let s = strip(&gz).unwrap();
    assert_eq!(String::from_utf8(s.bytes).unwrap(), EXPECTED);
    // A gzip bomb is stopped at the size limit.
    let mut bomb = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    bomb.write_all(format!("<svg {NS}>").as_bytes()).unwrap();
    let zeros = vec![b' '; 1 << 20];
    for _ in 0..(MAX_SVG_BYTES >> 20) + 1 {
        bomb.write_all(&zeros).unwrap();
    }
    let bomb = bomb.finish().unwrap();
    assert!(bomb.len() < 64 << 10);
    assert_eq!(strip(&bomb), Err(StripError::Unsupported));
}

#[test]
fn limits_stop_hostile_structure() {
    let deep = format!(
        "<svg {NS}>{}{}</svg>",
        "<g>".repeat(MAX_DEPTH + 1),
        "</g>".repeat(MAX_DEPTH + 1)
    );
    assert_eq!(clean(&deep), Err(StripError::Unsupported));
    let deep_dropped = format!(
        "<svg {NS}><metadata>{}{}</metadata></svg>",
        "<x>".repeat(MAX_DEPTH + 1),
        "</x>".repeat(MAX_DEPTH + 1)
    );
    assert_eq!(clean(&deep_dropped), Err(StripError::Unsupported));
    let ok_depth = format!(
        "<svg {NS}>{}{}</svg>",
        "<g>".repeat(MAX_DEPTH - 1),
        "</g>".repeat(MAX_DEPTH - 1)
    );
    cleaned(&ok_depth);
    // Ten levels of ten uses each would draw ten billion elements.
    let mut bomb = String::from("<defs><rect id=\"l0\" width=\"1\"/>");
    for level in 1..10 {
        bomb.push_str(&format!("<g id=\"l{level}\">"));
        for _ in 0..10 {
            bomb.push_str(&format!("<use href=\"#l{}\"/>", level - 1));
        }
        bomb.push_str("</g>");
    }
    bomb.push_str("</defs><use href=\"#l9\"/>");
    assert_eq!(clean(&wrap(&bomb)), Err(StripError::Unsupported));
    // A use that refers to itself through its group.
    let cycle = wrap(r##"<g id="a"><use href="#a"/></g>"##);
    assert_eq!(clean(&cycle), Err(StripError::Unsupported));
    // Too large.
    let big = format!("<svg {NS}>{}</svg>", " ".repeat(MAX_SVG_BYTES));
    assert_eq!(clean(&big), Err(StripError::Unsupported));
}

#[test]
fn names_are_renamed_in_order_and_duplicates_go() {
    let out = cleaned(&wrap(concat!(
        r##"<g id="SECRET-PLACE-51N" class="Layer_SECRET other"><rect id="SECRET-PLACE-51N"/></g>"##,
        r##"<style id="sheet" class="x">.other{fill:red}</style><use href="#SECRET-PLACE-51N"/>"##,
    )));
    assert_eq!(
        out,
        format!(
            "<svg {NS} xmlns:xlink=\"http://www.w3.org/1999/xlink\"><g id=\"i0\" class=\"c0 c1\"><rect/></g><style>.c1{{fill:red}}</style><use xlink:href=\"#i0\"/></svg>"
        )
    );
}

#[test]
fn text_is_kept_only_where_it_is_drawn() {
    let out = cleaned(&wrap(concat!(
        "stray<g>words<title>x</title></g>",
        "<text xml:space=\"preserve\"> a <tspan dy=\"1\">b</tspan><![CDATA[ <c> ]]>\r\nd</text>",
    )));
    assert_eq!(
        out,
        format!(
            "<svg {NS}><g/><text xml:space=\"preserve\"> a <tspan dy=\"1\">b</tspan> &lt;c> \nd</text></svg>"
        )
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Whatever the bytes, cleaning never panics, and whatever it accepts
    /// comes out clean and stable.
    #[test]
    fn hostile_bytes_never_panic(
        flips in proptest::collection::vec((any::<usize>(), any::<u8>()), 0..8),
        cut in any::<usize>(),
    ) {
        let mut f = HOSTILE_SVG.as_bytes().to_vec();
        for (at, byte) in flips {
            let n = f.len();
            f[at % n] = byte;
        }
        let keep = cut % (f.len() + 1);
        f.truncate(keep.max(1));
        if let Ok(s) = strip(&f) {
            let again = strip(&s.bytes).unwrap();
            prop_assert!(again.removed.is_empty(), "{:?}", again.removed);
            prop_assert_eq!(again.bytes, s.bytes);
        }
    }

    /// Drawings assembled from SVG fragments, in any order and nesting.
    #[test]
    fn fragment_soup_never_panics(parts in proptest::collection::vec(0usize..24, 0..40)) {
        const FRAGS: [&str; 24] = [
            "<g>", "</g>", "<g id=\"a\">", "<use href=\"#a\"/>", "<use xlink:href=\"#b\"/>",
            "<rect id=\"b\" fill=\"url(#a)\"/>", "<text>", "</text>", "t&amp;", "&#x41;",
            "<style>", "</style>", ".c{fill:url(#b)}", "g>.c{stroke:red}", "<![CDATA[x]]>",
            "<!--c-->", "<script>", "</script>", "<a href=\"http://x\">", "</a>",
            "<path class=\"c\" style=\"fill:url(#a);stroke:url(x)\" d=\"M0 0\"/>", " ",
            "<tspan>", "</tspan>",
        ];
        let inner: String = parts.iter().map(|&i| FRAGS[i]).collect();
        let svg = wrap(&inner);
        if let Ok(s) = strip(svg.as_bytes()) {
            let again = strip(&s.bytes).unwrap();
            prop_assert!(again.removed.is_empty(), "{:?} from {}", again.removed, svg);
            prop_assert_eq!(again.bytes, s.bytes);
        }
    }
}

// ----- Preparing an SVG import -----

/// A platform decoder that records what it was given.
#[derive(Default)]
struct Recorder(RefCell<Vec<(Vec<u8>, Option<ImageFormat>)>>);

impl PlatformDecoder for Recorder {
    fn decode(&self, bytes: &[u8], format: Option<ImageFormat>) -> Option<DecodedImage> {
        self.0.borrow_mut().push((bytes.to_vec(), format));
        Some(DecodedImage {
            width: 20,
            height: 10,
            rgba: vec![128; 20 * 10 * 4],
        })
    }
}

#[test]
fn the_platform_draws_only_the_cleaned_drawing() {
    let platform = Recorder::default();
    let p = prepare_image(HOSTILE_SVG.as_bytes(), &platform).unwrap();
    assert_eq!(p.original.mime, "image/svg+xml");
    assert_eq!(p.original.bytes, EXPECTED.as_bytes());
    assert!(!p.reencoded);
    assert!(p.removed.contains(&Removed::Script));
    let rendition = p.rendition.unwrap();
    assert_eq!(rendition.mime, "image/png");
    assert_eq!((rendition.width, rendition.height), (20, 10));
    let calls = platform.0.borrow();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, EXPECTED.as_bytes());
    assert_eq!(calls[0].1, Some(ImageFormat::Svg));
}

#[test]
fn a_drawing_the_cleaner_refuses_is_refused_not_rasterised() {
    let platform = Recorder::default();
    let svg = format!("<!DOCTYPE svg [<!ENTITY a \"b\">]><svg {NS}><text>&a;</text></svg>");
    assert_eq!(
        prepare_image(svg.as_bytes(), &platform),
        Err(PrepareError::Unsupported)
    );
    assert!(platform.0.borrow().is_empty(), "the platform never saw it");
    // Without a platform decoder, a clean drawing can't get its rendition.
    assert_eq!(
        prepare_image(format!("<svg {NS}/>").as_bytes(), &NoPlatformDecoder),
        Err(PrepareError::Undecodable)
    );
}

#[test]
fn hostile_shapes_near_the_limits_stay_fast() {
    use bello_model::media::strip::svg::{MAX_ATTRIBUTES, MAX_NAMESPACES};
    let budget = MAX_SVG_BYTES - 64;
    let cases = [
        // One huge value with many function calls and one far-off bracket.
        format!(
            "<svg {NS}><rect transform=\"{})\"/></svg>",
            "rgb(".repeat(budget / 5)
        ),
        // Many url() references to rewrite.
        format!(
            "<svg {NS}><rect id=\"a\" fill=\"{}\"/></svg>",
            "url(#a) ".repeat(budget / 9)
        ),
        // Many small elements in a dropped subtree.
        format!(
            "<svg {NS}><metadata>{}</metadata></svg>",
            "<x/>".repeat(190_000)
        ),
        // A long style sheet.
        format!(
            "<svg {NS}><style>{}</style><g class=\"a\"/></svg>",
            ".a{fill:red}".repeat(budget / 13)
        ),
        // Many namespace declarations (at the cap) over many elements.
        format!(
            "<svg {NS}><g {}>{}</g></svg>",
            (0..MAX_NAMESPACES - 1)
                .map(|i| format!("xmlns:p{i}=\"u{i}\""))
                .collect::<Vec<_>>()
                .join(" "),
            "<g/>".repeat(150_000)
        ),
        // Elements with the most attributes.
        format!(
            "<svg {NS}>{}</svg>",
            format!(
                "<g {}/>",
                (0..MAX_ATTRIBUTES)
                    .map(|i| format!("a{i}=\"\""))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
            .repeat(2_000)
        ),
    ];
    for svg in &cases {
        let started = std::time::Instant::now();
        let _ = strip(svg.as_bytes());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?} took {:?}",
            &svg[..80.min(svg.len())],
            started.elapsed()
        );
    }
    // Over the caps.
    let attrs = (0..=MAX_ATTRIBUTES)
        .map(|i| format!("a{i}=\"\""))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        clean(&format!("<svg {NS}><g {attrs}/></svg>")),
        Err(StripError::Unsupported)
    );
    let ns = (0..=MAX_NAMESPACES)
        .map(|i| format!("xmlns:p{i}=\"u{i}\""))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        clean(&format!("<svg {NS} {ns}/>")),
        Err(StripError::Unsupported)
    );
}

#[test]
fn markup_far_from_its_start_is_still_cleaned_before_the_platform_sees_it() {
    let svg = format!(
        "<?xml version=\"1.0\"?><!--{}--><svg {NS} xmlns:xlink=\"http://www.w3.org/1999/xlink\">\
         <image xlink:href=\"http://tracker.invalid/p.png\"/><script>alert(1)</script><rect width=\"1\"/></svg>",
        "x".repeat(70_000)
    );
    assert_eq!(detect(svg.as_bytes()), Some(ImageFormat::Svg));
    let platform = Recorder::default();
    let p = prepare_image(svg.as_bytes(), &platform).unwrap();
    let expected = format!("<svg {NS}><rect width=\"1\"/></svg>");
    assert_eq!(p.original.bytes, expected.as_bytes());
    let calls = platform.0.borrow();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, expected.as_bytes());
    assert_eq!(calls[0].1, Some(ImageFormat::Svg));
    // Markup that isn't a drawing is refused, not handed over.
    let html = Recorder::default();
    assert_eq!(
        prepare_image(b"<html><img src=\"http://tracker.invalid/\"></html>", &html),
        Err(PrepareError::Unsupported)
    );
    assert!(html.0.borrow().is_empty());
}

/// A chain of 31 groups, each 120 deep with a `use` of the next at the
/// bottom, drawn from under a 120-deep root.
fn deep_use_chain() -> String {
    let mut inner = String::from("<defs>");
    for k in 0..31 {
        inner.push_str(&format!("<g id=\"g{k}\">"));
        inner.push_str(&"<g>".repeat(119));
        if k < 30 {
            inner.push_str(&format!("<use href=\"#g{}\"/>", k + 1));
        } else {
            inner.push_str("<rect width=\"1\"/>");
        }
        inner.push_str(&"</g>".repeat(120));
    }
    inner.push_str("</defs>");
    inner.push_str(&"<g>".repeat(120));
    inner.push_str("<use href=\"#g0\"/>");
    inner.push_str(&"</g>".repeat(120));
    wrap(&inner)
}

#[test]
fn deep_drawings_clean_on_a_small_stack() {
    let inputs = vec![
        deep_use_chain(),
        HOSTILE_SVG.to_string(),
        format!(
            "<svg {NS}><style>.a{{fill:red}}</style>{}<text class=\"a\">x</text>{}</svg>",
            "<g id=\"x\" class=\"a\" style=\"fill:url(#x)\">".repeat(MAX_DEPTH - 2),
            "</g>".repeat(MAX_DEPTH - 2)
        ),
    ];
    std::thread::Builder::new()
        .stack_size(256 << 10)
        .spawn(move || {
            for svg in &inputs {
                let s = strip(svg.as_bytes()).unwrap();
                let again = strip(&s.bytes).unwrap();
                assert!(again.removed.is_empty());
                assert_eq!(again.bytes, s.bytes);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn reference_properties_and_style_languages() {
    let out = cleaned(&wrap(concat!(
        r##"<clipPath id="c"/><rect clip-path="url(#c)" mask="none" filter="url(#c) x" marker-end="blur(1px)"/>"##,
        r##"<rect fill="rgb(0 0 0 / 50%)" stroke="a/b" stop-color="a:b" style="clip-path:url(#c) red;mask:url(#c);fill:x/y"/>"##,
        r#"<style type="text/javascript">.a{fill:red}</style><style type=" TEXT/CSS ">rect{fill:blue}</style>"#,
    )));
    assert_eq!(
        out,
        format!(
            "<svg {NS}>{}</svg>",
            concat!(
                r##"<clipPath id="i0"/><rect clip-path="url(#i0)" mask="none"/>"##,
                r##"<rect fill="rgb(0 0 0 / 50%)" style="mask:url(#i0)"/>"##,
                r#"<style>rect{fill:blue}</style>"#,
            )
        )
    );
}

#[test]
fn elements_inside_a_style_element_go_before_ids_are_numbered() {
    // The rect inside the style element would otherwise take id i0, then
    // vanish with the style sheet and leave the use pointing at nothing.
    let svg = wrap(r##"<style><rect id="b" fill="url(#a)"/></style><use xlink:href="#b"/>"##);
    assert_eq!(cleaned(&svg), format!("<svg {NS}><use/></svg>"));
    assert!(
        strip(svg.as_bytes())
            .unwrap()
            .removed
            .contains(&Removed::Vendor)
    );
    // Text around such an element is still the style sheet.
    let svg = wrap(r#"<style>.a{fill:red}<g/>.b{fill:blue}</style><rect class="a b"/>"#);
    assert_eq!(
        cleaned(&svg),
        format!(
            "<svg {NS}><style>.c0{{fill:red}}.c1{{fill:blue}}</style><rect class=\"c0 c1\"/></svg>"
        )
    );
}
