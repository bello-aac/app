// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Invented SVG drawings: a hostile one with every kind of planted
//! metadata, script and outside reference, and a base64 encoder for
//! embedding images.

/// A drawing as an editor might save it, plus everything an attacker might
/// add. Every outside reference points at `tracker.invalid`, and every
/// metadata field holds the fake location or camera.
pub const HOSTILE_SVG: &str = r##"<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<?xml-stylesheet href="http://tracker.invalid/SECRET-PLACE-51N.css" type="text/css"?>
<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">
<!-- Drawn with ExampleCam at SECRET-PLACE-51N -->
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"
     xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape"
     xmlns:sodipodi="http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd"
     xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
     width="100" height="100" viewBox="0 0 100 100"
     onload="fetch('http://tracker.invalid/')" version="1.1"
     inkscape:version="1.0 (ExampleCam)" sodipodi:docname="SECRET-PLACE-51N.svg"
     xml:base="http://tracker.invalid/">
  <title>SECRET-PLACE-51N</title>
  <desc>Drawn by ExampleCam</desc>
  <metadata><rdf:RDF><rdf:Description rdf:about="SECRET-PLACE-51N"/></rdf:RDF></metadata>
  <sodipodi:namedview id="base" inkscape:window-width="ExampleCam"/>
  <script type="text/javascript">alert('SECRET-PLACE-51N')</script>
  <style>@import url(http://tracker.invalid/SECRET-PLACE-51N.css);</style>
  <style type="text/css"><![CDATA[
    .st0 { fill: #FF0000; stroke: url(#grad) }
    .st1 { fill: url(http://tracker.invalid/x) }
    g > .st0, .nowhere, a:hover { opacity: 0.5 }
    /* ExampleCam */
  ]]></style>
  <defs>
    <linearGradient id="grad" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#000"/>
      <stop offset="1" stop-color="#fff"/>
    </linearGradient>
    <path id="SECRET-PLACE-51N_shape" d="M10 10 L90 10 L50 90 Z"/>
  </defs>
  <g id="layer1" inkscape:label="SECRET-PLACE-51N" inkscape:groupmode="layer"
     style="fill:url(#grad); -inkscape-font-specification:ExampleCam; stroke:url(http://tracker.invalid/)">
    <use xlink:href="#SECRET-PLACE-51N_shape" class="st0 st1"/>
    <use href="http://tracker.invalid/other.svg#shape"/>
    <a xlink:href="http://tracker.invalid/SECRET-PLACE-51N"><circle cx="50" cy="50" r="10" onclick="alert(1)"/></a>
    <image x="0" y="0" width="10" height="10" xlink:href="http://tracker.invalid/SECRET-PLACE-51N.png"/>
    <foreignObject width="10" height="10"><div xmlns="http://www.w3.org/1999/xhtml">SECRET-PLACE-51N</div></foreignObject>
    <rect x="5" y="5" width="20" height="20" fill="red" cursor="url(http://tracker.invalid/c.cur)"><animate attributeName="x" to="90" dur="1s"/><set attributeName="fill" to="blue"/></rect>
    <text x="10" y="95" font-family="'Open Sans', sans-serif">Hi &amp; bye &#x263A;</text>
    <path d="M0 0 L1 1" fill="url(#missing)" filter="url(#f)"/>
  </g>
  <filter id="f"><feImage xlink:href="http://tracker.invalid/SECRET-PLACE-51N.png"/><feGaussianBlur stdDeviation="2"/></filter>
  SECRET-PLACE-51N stray text
</svg>
"##;

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut n = 0u32;
        for (i, &b) in chunk.iter().enumerate() {
            n |= u32::from(b) << (16 - 8 * i);
        }
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                char::from(BASE64[(n >> (18 - 6 * i)) as usize & 63])
            } else {
                '='
            });
        }
    }
    out
}
