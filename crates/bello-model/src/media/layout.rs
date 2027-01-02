// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! How an [`ImageRef`]'s parameters place an image in a cell.
//!
//! The original is never altered: crop, fit, padding, background and
//! animation live in each ImageRef, so one photo can be shown differently on
//! two buttons. [`layout`] computes, in whole pixels, which part of the
//! image to draw and where, so every platform draws the same thing:
//!
//! 1. **Crop.** The crop Area, in 1/10,000 of the image as displayed (after
//!    orientation), selects the source region; no crop is the whole image.
//!    Because the units are relative, the same crop applies to the original,
//!    the rendition and the thumbnail.
//! 2. **Padding.** `pad` per mille of the cell's shorter side is left empty
//!    on every side, so the padding is even.
//! 3. **Fit.** `contain` scales the region to fit inside the padded box,
//!    centred, keeping its aspect ratio; `cover` fills the padded box and
//!    trims the region's longer dimension equally on both sides.
//! 4. **Background.** `bg`, if set, fills the whole cell behind the image.
//!
//! `animate` doesn't change the geometry: an animated image plays only when
//! it is set and shows its first frame otherwise.

use crate::values::{AREA_UNITS, Colour, Fit, ImageRef};

/// A rectangle in whole pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PixelRect {
    /// Left edge.
    pub x: u32,
    /// Top edge.
    pub y: u32,
    /// Width, at least 1.
    pub w: u32,
    /// Height, at least 1.
    pub h: u32,
}

/// Where to draw an image in a cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageLayout {
    /// The part of the image to draw, in image pixels.
    pub src: PixelRect,
    /// Where to draw it, in cell pixels.
    pub dst: PixelRect,
    /// The colour filling the whole cell behind the image.
    pub bg: Option<Colour>,
    /// True if an animated image plays.
    pub animate: bool,
}

fn mul_div(a: u32, b: u32, c: u32) -> u32 {
    u32::try_from(u64::from(a) * u64::from(b) / u64::from(c.max(1))).unwrap_or(u32::MAX)
}

fn mul_div_up(a: u32, b: u32, c: u32) -> u32 {
    let c = u64::from(c.max(1));
    u32::try_from((u64::from(a) * u64::from(b)).div_ceil(c)).unwrap_or(u32::MAX)
}

/// The layout of `image_ref` for an image of `image` pixels (width, height,
/// as displayed) in a cell of `cell` pixels. `None` if either size is zero
/// or the padding leaves no room.
pub fn layout(image_ref: &ImageRef, image: (u32, u32), cell: (u32, u32)) -> Option<ImageLayout> {
    let (iw, ih) = image;
    let (cw, ch) = cell;
    if iw == 0 || ih == 0 || cw == 0 || ch == 0 {
        return None;
    }
    // 1. Crop, rounding outwards so a thin crop keeps at least a pixel.
    let src = match image_ref.crop {
        None => PixelRect {
            x: 0,
            y: 0,
            w: iw,
            h: ih,
        },
        Some(a) => {
            let x = mul_div(a.x.min(AREA_UNITS), iw, AREA_UNITS).min(iw - 1);
            let y = mul_div(a.y.min(AREA_UNITS), ih, AREA_UNITS).min(ih - 1);
            let x2 = mul_div_up(a.x.saturating_add(a.w).min(AREA_UNITS), iw, AREA_UNITS);
            let y2 = mul_div_up(a.y.saturating_add(a.h).min(AREA_UNITS), ih, AREA_UNITS);
            PixelRect {
                x,
                y,
                w: x2.saturating_sub(x).max(1),
                h: y2.saturating_sub(y).max(1),
            }
        }
    };
    // 2. Padding.
    let pad = mul_div(
        cw.min(ch),
        u32::from(image_ref.pad.min(crate::values::MAX_PAD)),
        1000,
    );
    let bw = cw.checked_sub(2 * pad).filter(|w| *w > 0)?;
    let bh = ch.checked_sub(2 * pad).filter(|h| *h > 0)?;
    // 3. Fit. Compare aspect ratios exactly: src.w / src.h against bw / bh.
    let wider = u64::from(src.w) * u64::from(bh) > u64::from(src.h) * u64::from(bw);
    let (src, dst) = match image_ref.fit {
        Fit::Contain => {
            let (w, h) = if wider {
                (bw, mul_div(src.h, bw, src.w).max(1))
            } else {
                (mul_div(src.w, bh, src.h).max(1), bh)
            };
            let dst = PixelRect {
                x: pad + (bw - w) / 2,
                y: pad + (bh - h) / 2,
                w,
                h,
            };
            (src, dst)
        }
        Fit::Cover => {
            let trimmed = if wider {
                let w = mul_div(src.h, bw, bh).clamp(1, src.w);
                PixelRect {
                    x: src.x + (src.w - w) / 2,
                    w,
                    ..src
                }
            } else {
                let h = mul_div(src.w, bh, bw).clamp(1, src.h);
                PixelRect {
                    y: src.y + (src.h - h) / 2,
                    h,
                    ..src
                }
            };
            let dst = PixelRect {
                x: pad,
                y: pad,
                w: bw,
                h: bh,
            };
            (trimmed, dst)
        }
    };
    Some(ImageLayout {
        src,
        dst,
        bg: image_ref.bg,
        animate: image_ref.animate,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Id;
    use crate::values::Area;

    fn r(fit: Fit, pad: u16, crop: Option<Area>) -> ImageRef {
        ImageRef {
            fit,
            pad,
            crop,
            ..ImageRef::new(Id([1; 16]))
        }
    }

    fn rect(x: u32, y: u32, w: u32, h: u32) -> PixelRect {
        PixelRect { x, y, w, h }
    }

    #[test]
    fn contain_letterboxes() {
        let l = layout(&r(Fit::Contain, 0, None), (400, 200), (100, 100)).unwrap();
        assert_eq!(l.src, rect(0, 0, 400, 200));
        assert_eq!(l.dst, rect(0, 25, 100, 50));
        let tall = layout(&r(Fit::Contain, 0, None), (200, 400), (100, 100)).unwrap();
        assert_eq!(tall.dst, rect(25, 0, 50, 100));
    }

    #[test]
    fn cover_trims() {
        let l = layout(&r(Fit::Cover, 0, None), (400, 200), (100, 100)).unwrap();
        assert_eq!(l.src, rect(100, 0, 200, 200));
        assert_eq!(l.dst, rect(0, 0, 100, 100));
        let tall = layout(&r(Fit::Cover, 0, None), (200, 400), (100, 50)).unwrap();
        assert_eq!(tall.src, rect(0, 150, 200, 100));
    }

    #[test]
    fn padding_uses_the_shorter_side() {
        // 100 per mille of 80 is 8 on every side.
        let l = layout(&r(Fit::Contain, 100, None), (100, 100), (200, 80)).unwrap();
        assert_eq!(l.dst, rect(8 + (184 - 64) / 2, 8, 64, 64));
        assert!(layout(&r(Fit::Contain, 200, None), (10, 10), (1, 1)).is_some());
        assert!(layout(&r(Fit::Contain, 0, None), (0, 10), (10, 10)).is_none());
    }

    #[test]
    fn crop_is_relative() {
        let crop = Some(Area {
            x: 2_500,
            y: 0,
            w: 5_000,
            h: 5_000,
        });
        let full = layout(&r(Fit::Contain, 0, crop), (4000, 3000), (100, 100)).unwrap();
        assert_eq!(full.src, rect(1000, 0, 2000, 1500));
        // The same crop on a thumbnail a tenth the size.
        let thumb = layout(&r(Fit::Contain, 0, crop), (400, 300), (100, 100)).unwrap();
        assert_eq!(thumb.src, rect(100, 0, 200, 150));
        assert_eq!(full.dst, thumb.dst);
        // A sliver still covers a pixel.
        let sliver = Some(Area {
            x: 9_999,
            y: 9_999,
            w: 1,
            h: 1,
        });
        let l = layout(&r(Fit::Cover, 0, sliver), (10, 10), (50, 50)).unwrap();
        assert_eq!(l.src, rect(9, 9, 1, 1));
    }
}
