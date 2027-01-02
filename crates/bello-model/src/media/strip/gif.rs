// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! GIF: blocks are copied or dropped; image data is copied unchanged.

use std::collections::BTreeSet;

use super::{Removed, StripError, slice};

const EXTENSION: u8 = 0x21;
const IMAGE: u8 = 0x2C;
const TRAILER: u8 = 0x3B;

const GRAPHIC_CONTROL: u8 = 0xF9;
const COMMENT: u8 = 0xFE;
const APPLICATION: u8 = 0xFF;

/// Application extensions kept: animation looping.
const KEPT_APPLICATIONS: &[&[u8]] = &[b"NETSCAPE2.0", b"ANIMEXTS1.0"];

/// The end of the data sub-blocks starting at `pos`, after the terminator.
fn sub_blocks_end(b: &[u8], mut pos: usize) -> Result<usize, StripError> {
    loop {
        let n = usize::from(*b.get(pos).ok_or(StripError::Malformed)?);
        pos += 1;
        if n == 0 {
            return Ok(pos);
        }
        slice(b, pos, n)?;
        pos += n;
    }
}

/// The length of a colour table whose size field is in `packed`, if present.
fn table_len(packed: u8) -> usize {
    if packed & 0x80 != 0 {
        3 << ((packed & 0x07) + 1)
    } else {
        0
    }
}

pub(super) fn strip(b: &[u8], removed: &mut BTreeSet<Removed>) -> Result<Vec<u8>, StripError> {
    // Header (6) and logical screen descriptor (7).
    let screen = slice(b, 6, 7)?;
    let mut pos = 13 + table_len(screen[4]);
    slice(b, 0, pos)?;
    let mut out = Vec::with_capacity(b.len());
    out.extend_from_slice(&b[..pos]);
    loop {
        let start = pos;
        match *b.get(pos).ok_or(StripError::Malformed)? {
            TRAILER => {
                out.push(TRAILER);
                if pos + 1 < b.len() {
                    removed.insert(Removed::TrailingData);
                }
                return Ok(out);
            }
            IMAGE => {
                let descriptor = slice(b, pos + 1, 9)?;
                pos += 10 + table_len(descriptor[8]);
                // LZW minimum code size, then the data sub-blocks.
                slice(b, pos, 1)?;
                pos = sub_blocks_end(b, pos + 1)?;
                out.extend_from_slice(&b[start..pos]);
            }
            EXTENSION => {
                let label = *b.get(pos + 1).ok_or(StripError::Malformed)?;
                let end = sub_blocks_end(b, pos + 2)?;
                // A kept extension is rebuilt with only its defined
                // sub-block; anything else in it goes.
                let original = &b[start..end];
                let mut keep =
                    |rebuilt: Option<Vec<u8>>, removed: &mut BTreeSet<Removed>| match rebuilt {
                        Some(r) if r == original => out.extend_from_slice(original),
                        Some(r) => {
                            removed.insert(Removed::Vendor);
                            out.extend_from_slice(&r);
                        }
                        None => {
                            removed.insert(Removed::Vendor);
                        }
                    };
                match label {
                    GRAPHIC_CONTROL => {
                        // Block size 4: flags, delay, transparent index.
                        let rebuilt = (b.get(pos + 2) == Some(&4)).then(|| {
                            let mut r = vec![EXTENSION, GRAPHIC_CONTROL, 4];
                            r.extend_from_slice(&b[pos + 3..pos + 7]);
                            r.push(0);
                            r
                        });
                        keep(rebuilt, removed);
                    }
                    APPLICATION => {
                        let first = *b.get(pos + 2).ok_or(StripError::Malformed)?;
                        let id = slice(b, pos + 3, usize::from(first))?;
                        if first == 11 && KEPT_APPLICATIONS.contains(&id) {
                            // The looping sub-block: 3 bytes, id 1, count.
                            let sub = pos + 3 + 11;
                            let rebuilt = (b.get(sub) == Some(&3) && b.get(sub + 1) == Some(&1))
                                .then(|| {
                                    let mut r = b[start..sub].to_vec();
                                    r.extend_from_slice(&b[sub..sub + 4]);
                                    r.push(0);
                                    r
                                });
                            keep(rebuilt, removed);
                        } else if id.starts_with(b"XMP Data") {
                            removed.insert(Removed::Xmp);
                        } else {
                            removed.insert(Removed::Vendor);
                        }
                    }
                    COMMENT => {
                        removed.insert(Removed::Comment);
                    }
                    _ => {
                        removed.insert(Removed::Vendor);
                    }
                }
                pos = end;
            }
            _ => return Err(StripError::Malformed),
        }
    }
}
