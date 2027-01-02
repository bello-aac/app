// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Action records: the commit message of every change (data model, "How the
//! core uses Loro").
//!
//! A record is compact JSON such as
//! `{"v":1,"a":"cell.hide","items":["..."],"note":"for swimming"}`. An
//! action split over several commits carries `"part":[i,n]`, counting from 1.
//! Keys are always written in the order `v`, `a`, `items`, `note`, `part`,
//! and `items` and `note` are left out when empty. `items` is also left out
//! when it holds more than [`MAX_RECORD_ITEMS`] Ids: Loro repeats the record
//! in every stored change of a commit, so a large action listing every item
//! would multiply its size. Records describe what a
//! person did, for history; operations are the truth, and a record is never
//! used for a decision.
//!
//! Loro merges two changes into one on import when they come from the same
//! peer, follow each other directly, carry the same message and have
//! timestamps in the same second. Records of distinct actions usually
//! differ, but two identical actions in the same second (a double tap) may
//! appear in another device's history as one change. This loses no
//! operations; change payloads are checked by ID span, never by change
//! boundaries.

use crate::ids::Id;

/// The record format version.
pub const RECORD_VERSION: u32 = 1;

/// The most items a record lists; a record about more leaves `items` out.
pub const MAX_RECORD_ITEMS: usize = 32;

/// A description of one user action, or of one part of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionRecord {
    /// The action name, such as `cell.hide`.
    pub action: &'static str,
    /// The items the action is about, in the order given.
    pub items: Vec<Id>,
    /// The author's intent note, if any.
    pub note: Option<String>,
    /// `(i, n)`: part `i` of `n`, when the action is split over commits.
    pub part: Option<(u32, u32)>,
}

impl ActionRecord {
    /// A record for `action` about `items`.
    pub fn new(action: &'static str, items: Vec<Id>) -> Self {
        Self {
            action,
            items,
            note: None,
            part: None,
        }
    }

    /// The record as the compact JSON commit message.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(32 + 29 * self.items.len().min(MAX_RECORD_ITEMS));
        out.push_str("{\"v\":");
        out.push_str(&RECORD_VERSION.to_string());
        out.push_str(",\"a\":");
        push_json_string(&mut out, self.action);
        if !self.items.is_empty() && self.items.len() <= MAX_RECORD_ITEMS {
            out.push_str(",\"items\":[");
            for (i, id) in self.items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(&id.to_base32());
                out.push('"');
            }
            out.push(']');
        }
        if let Some(note) = self.note.as_deref().filter(|n| !n.is_empty()) {
            out.push_str(",\"note\":");
            push_json_string(&mut out, note);
        }
        if let Some((i, n)) = self.part {
            out.push_str(&format!(",\"part\":[{i},{n}]"));
        }
        out.push('}');
        out
    }
}

/// Appends `s` as a JSON string (RFC 8259): quotes, backslashes and control
/// characters escaped, everything else as UTF-8.
fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_json() {
        let mut r = ActionRecord::new("cell.hide", vec![Id([0; 16])]);
        assert_eq!(
            r.to_json(),
            r#"{"v":1,"a":"cell.hide","items":["aaaaaaaaaaaaaaaaaaaaaaaaaa"]}"#
        );
        r.note = Some("for \"swimming\"\n".into());
        r.part = Some((2, 3));
        assert_eq!(
            r.to_json(),
            r#"{"v":1,"a":"cell.hide","items":["aaaaaaaaaaaaaaaaaaaaaaaaaa"],"note":"for \"swimming\"\n","part":[2,3]}"#
        );
        let bare = ActionRecord::new("board.edit", vec![]);
        assert_eq!(bare.to_json(), r#"{"v":1,"a":"board.edit"}"#);
        let many = ActionRecord::new("trash", vec![Id([1; 16]); MAX_RECORD_ITEMS + 1]);
        assert_eq!(many.to_json(), r#"{"v":1,"a":"trash"}"#);
        let ctl = ActionRecord {
            note: Some("\u{1}".into()),
            ..bare
        };
        assert_eq!(ctl.to_json(), r#"{"v":1,"a":"board.edit","note":"\u0001"}"#);
    }
}
