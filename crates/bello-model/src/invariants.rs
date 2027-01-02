// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The invariant framework (data model, "Validation rules and invariants").
//!
//! The design numbers 23 rules and says when each is enforced: when a local
//! change is made ([`Phase::Write`]), after a merge ([`Phase::Merge`]), when
//! publishing ([`Phase::Publish`]) and when receiving ([`Phase::Receive`]).
//! [`RULES`] records them. An [`Invariant`] is one concrete check that
//! implements all or part of a rule (or a rule stated in a type definition),
//! with the phases it runs in; [`REGISTRY`] lists every invariant the core
//! checks.
//!
//! Types opt in with [`Validate`]: each value runs the invariants that apply
//! to it through a [`Checker`] and descends into the values it holds, so a
//! violation deep inside a document is reported with its path. Later chunks
//! add invariants to the registry and `Validate` implementations for the
//! entities they build.
//!
//! Decoders reject anything outside the CDDL, including the ranges it
//! states, before invariants run. Invariants cover values built in memory
//! (drafts, publishes being prepared) and rules that relate several fields.

use core::fmt;
use std::collections::BTreeMap;

use bello_cbor::MAX_DEPTH;

use crate::deep::{DeepValue, DocumentRoots};
use crate::ids::Id;
use crate::media::check as media;
use crate::values::{
    AREA_UNITS, Area, ImageRef, Lang, Licence, LocalText, MAX_PAD, Provenance, Rect,
};
use crate::vocab::check as vocab;

/// When a rule is enforced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Phase {
    /// W: when a local change is made; the core refuses the operation.
    Write,
    /// M: after a merge; surfaced as a conflict, blocks publishing the
    /// affected items.
    Merge,
    /// P: when publishing; blocks the publish.
    Publish,
    /// R: when receiving; invalid content is not shown or applied, and admins
    /// are alerted.
    Receive,
}

use Phase::{Merge as M, Publish as P, Receive as R, Write as W};

const ALL_PHASES: &[Phase] = &[W, M, P, R];

/// A numbered rule from the design's table.
#[derive(Debug)]
pub struct Rule {
    /// The rule's number, 1 to 23.
    pub number: u8,
    /// A short summary; the design's table is authoritative.
    pub summary: &'static str,
    /// When the design enforces it.
    pub phases: &'static [Phase],
}

/// The design's rules, in order. `RULES[n - 1]` is rule `n`.
pub static RULES: [Rule; 23] = [
    Rule {
        number: 1,
        summary: "document types match the directory",
        phases: &[R],
    },
    Rule {
        number: 2,
        summary: "ids unique, references resolve to non-trashed items",
        phases: &[W, M, P, R],
    },
    Rule {
        number: 3,
        summary: "grid sizes 1 to 24; scene pages have a background",
        phases: &[W, P, R],
    },
    Rule {
        number: 4,
        summary: "placed cells inside their grid or zone; spans at least 1",
        phases: &[W, M, P, R],
    },
    Rule {
        number: 5,
        summary: "no overlapping cells, no cell under a placed zone",
        phases: &[W, M, P, R],
    },
    Rule {
        number: 6,
        summary: "a grid can't shrink to exclude a placed cell",
        phases: &[W, M],
    },
    Rule {
        number: 7,
        summary: "established cells move only by confirmed layout actions",
        phases: &[W, P],
    },
    Rule {
        number: 8,
        summary: "AI suggestions only in empty positions, settled before publishing",
        phases: &[W, P],
    },
    Rule {
        number: 9,
        summary: "link actions name pages in the vocabulary; home page exists",
        phases: &[W, M, P],
    },
    Rule {
        number: 10,
        summary: "every cell has a primary label, an image, or is reserved",
        phases: &[P],
    },
    Rule {
        number: 11,
        summary: "renditions for other image formats; no location metadata",
        phases: &[W, P],
    },
    Rule {
        number: 12,
        summary: "every referenced media item has a MediaRecord",
        phases: &[P, R],
    },
    Rule {
        number: 13,
        summary: "linked pages differ from the library only in state and explore",
        phases: &[W, P],
    },
    Rule {
        number: 14,
        summary: "calendar dates, times, durations, weekdays and override keys",
        phases: &[W, P, R],
    },
    Rule {
        number: 15,
        summary: "settings and voice fields within their ranges",
        phases: &[W, P, R],
    },
    Rule {
        number: 16,
        summary: "no floating-point or negative values",
        phases: &[W, R],
    },
    Rule {
        number: 17,
        summary: "change payloads pass the peer binding checks",
        phases: &[R],
    },
    Rule {
        number: 18,
        summary: "snapshots never change acceptance",
        phases: &[R],
    },
    Rule {
        number: 19,
        summary: "publish states decode strictly and satisfy rules 2-5, 12, 14-16",
        phases: &[R],
    },
    Rule {
        number: 20,
        summary: "no unresolved conflict touches a published item",
        phases: &[P],
    },
    Rule {
        number: 21,
        summary: "live-added events pass eligibility and display filters",
        phases: &[R],
    },
    Rule {
        number: 22,
        summary: "voice renders come from publishers' devices",
        phases: &[P, R],
    },
    Rule {
        number: 23,
        summary: "required fields that drafts may leave empty are non-empty when published",
        phases: &[P],
    },
];

/// One concrete check.
#[derive(Debug)]
pub struct Invariant {
    /// A stable identifier, unique in the registry.
    pub id: &'static str,
    /// The design rule it implements, or `None` for a rule stated in a type
    /// definition.
    pub rule: Option<u8>,
    /// What must hold.
    pub summary: &'static str,
    /// When it is checked. For a numbered rule, a subset of the rule's
    /// phases.
    pub phases: &'static [Phase],
}

/// Rule 4, in part: a Rect spans at least one row and one column.
pub static RECT_SPANS: Invariant = Invariant {
    id: "rect-spans",
    rule: Some(4),
    summary: "a Rect spans at least one row and one column",
    phases: &[W, M, P, R],
};

/// The Area type: within the page or image, and not empty.
pub static AREA_BOUNDS: Invariant = Invariant {
    id: "area-bounds",
    rule: None,
    summary: "an Area has width and height of at least 1 and lies within 10,000 units each way",
    phases: ALL_PHASES,
};

/// The ImageRef type: padding is 0 to 200 per mille.
pub static IMAGE_REF_PAD: Invariant = Invariant {
    id: "image-ref-pad",
    rule: None,
    summary: "an ImageRef's pad is 0 to 200 per mille of the cell",
    phases: ALL_PHASES,
};

/// Rule 16: no floating-point or negative values in a document.
pub static NO_FLOAT_OR_NEGATIVE: Invariant = Invariant {
    id: "no-float-or-negative",
    rule: Some(16),
    summary: "a document holds no floating-point values and no negative integers",
    phases: &[W, R],
};

/// The state hash mapping: only the container types Bello uses, within the
/// nesting limit.
pub static DEEP_VALUE_ENCODABLE: Invariant = Invariant {
    id: "deep-value-encodable",
    rule: None,
    summary: "a document uses only maps, lists and movable lists, nested at most 16 levels",
    phases: &[W, R],
};

/// The state hash's root map: no content outside the document type's schema
/// roots, and every schema root a map.
pub static SCHEMA_ROOTS: Invariant = Invariant {
    id: "schema-roots",
    rule: None,
    summary: "a document's only non-empty root containers are its type's schema roots, each a map",
    phases: &[W, R],
};

/// Every invariant the core checks. Later chunks append theirs.
pub static REGISTRY: &[&Invariant] = &[
    &RECT_SPANS,
    &AREA_BOUNDS,
    &IMAGE_REF_PAD,
    &NO_FLOAT_OR_NEGATIVE,
    &DEEP_VALUE_ENCODABLE,
    &SCHEMA_ROOTS,
    &vocab::REFERENCES_RESOLVE,
    &vocab::GRID_SIZE,
    &vocab::CELL_INSIDE,
    &vocab::NO_OVERLAP,
    &vocab::GRID_NO_SHRINK,
    &vocab::ESTABLISHED_POSITIONS,
    &vocab::SUGGESTION_EMPTY_POSITION,
    &vocab::SUGGESTION_SETTLED,
    &vocab::LINK_TARGETS,
    &vocab::CELL_LABELLED,
    &media::MEDIA_REFERENCES,
    &media::MEDIA_DERIVED,
    &media::MEDIA_RENDITION,
    &media::MEDIA_FIELDS,
    &media::MEDIA_SIZE,
    &media::AI_MARKED,
    &media::AI_APPROVED,
];

/// One step of a path into a value.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Segment {
    /// A named field.
    Field(&'static str),
    /// A key of a keyed collection.
    Key(String),
    /// A position in a list.
    Index(usize),
}

impl From<&'static str> for Segment {
    fn from(name: &'static str) -> Self {
        Segment::Field(name)
    }
}

impl From<usize> for Segment {
    fn from(i: usize) -> Self {
        Segment::Index(i)
    }
}

/// Where a violation was found, from the value passed to [`validate`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Path(pub Vec<Segment>);

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str("(root)");
        }
        for (i, seg) in self.0.iter().enumerate() {
            match seg {
                Segment::Field(name) if i == 0 => write!(f, "{name}")?,
                Segment::Field(name) => write!(f, ".{name}")?,
                Segment::Key(key) => write!(f, "[{key:?}]")?,
                Segment::Index(n) => write!(f, "[{n}]")?,
            }
        }
        Ok(())
    }
}

/// A broken invariant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    /// Which invariant.
    pub invariant: &'static str,
    /// Where.
    pub path: Path,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {}", self.invariant, self.path)
    }
}

/// Collects violations while a value is validated in one phase.
#[derive(Debug)]
pub struct Checker {
    phase: Phase,
    path: Vec<Segment>,
    violations: Vec<Violation>,
}

impl Checker {
    /// A checker for one phase.
    pub fn new(phase: Phase) -> Self {
        Self {
            phase,
            path: Vec::new(),
            violations: Vec::new(),
        }
    }

    /// The phase being checked.
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// True if `invariant` is checked in this phase.
    pub fn applies(&self, invariant: &Invariant) -> bool {
        invariant.phases.contains(&self.phase)
    }

    /// Records a violation of `invariant` at the current path if it applies
    /// in this phase and `holds` returns false. `holds` isn't called when the
    /// invariant doesn't apply.
    pub fn check(&mut self, invariant: &'static Invariant, holds: impl FnOnce() -> bool) {
        if self.applies(invariant) && !holds() {
            self.report(invariant);
        }
    }

    /// Records a violation of `invariant` at the current path, if it applies
    /// in this phase.
    pub fn report(&mut self, invariant: &'static Invariant) {
        if self.applies(invariant) {
            self.violations.push(Violation {
                invariant: invariant.id,
                path: Path(self.path.clone()),
            });
        }
    }

    /// Runs `f` with `segment` appended to the current path.
    pub fn within(&mut self, segment: impl Into<Segment>, f: impl FnOnce(&mut Checker)) {
        self.path.push(segment.into());
        f(self);
        self.path.pop();
    }

    /// Validates a value held at `segment` below the current path.
    pub fn nested<T: Validate + ?Sized>(&mut self, segment: impl Into<Segment>, value: &T) {
        self.path.push(segment.into());
        value.validate(self);
        self.path.pop();
    }

    /// The violations found, in the order found.
    pub fn finish(self) -> Result<(), Vec<Violation>> {
        if self.violations.is_empty() {
            Ok(())
        } else {
            Err(self.violations)
        }
    }
}

/// A value that checks its invariants, and those of the values it holds.
pub trait Validate {
    /// Runs every invariant that applies to this value in the checker's
    /// phase, and descends into held values with [`Checker::nested`].
    fn validate(&self, checker: &mut Checker);
}

/// Validates `value` in `phase`.
pub fn validate<T: Validate + ?Sized>(value: &T, phase: Phase) -> Result<(), Vec<Violation>> {
    let mut checker = Checker::new(phase);
    value.validate(&mut checker);
    checker.finish()
}

impl<T: Validate> Validate for Option<T> {
    fn validate(&self, checker: &mut Checker) {
        if let Some(value) = self {
            value.validate(checker);
        }
    }
}

impl<T: Validate> Validate for [T] {
    fn validate(&self, checker: &mut Checker) {
        for (i, item) in self.iter().enumerate() {
            checker.nested(i, item);
        }
    }
}

impl<T: Validate> Validate for Vec<T> {
    fn validate(&self, checker: &mut Checker) {
        self.as_slice().validate(checker);
    }
}

impl<K: fmt::Display, V: Validate> Validate for BTreeMap<K, V> {
    fn validate(&self, checker: &mut Checker) {
        for (k, v) in self {
            checker.nested(Segment::Key(k.to_string()), v);
        }
    }
}

// Values with no invariants of their own. They implement Validate so the
// entities of later chunks can descend into them uniformly.
macro_rules! no_invariants {
    ($($t:ty),*) => {
        $(impl Validate for $t {
            fn validate(&self, _checker: &mut Checker) {}
        })*
    };
}

no_invariants!(Id, Lang, LocalText, Licence, String, bool, u32, u64);

impl Validate for Rect {
    fn validate(&self, checker: &mut Checker) {
        checker.check(&RECT_SPANS, || self.rows >= 1 && self.cols >= 1);
    }
}

impl Validate for Area {
    fn validate(&self, checker: &mut Checker) {
        checker.check(&AREA_BOUNDS, || {
            self.w >= 1
                && self.h >= 1
                && self.x.checked_add(self.w).is_some_and(|r| r <= AREA_UNITS)
                && self.y.checked_add(self.h).is_some_and(|b| b <= AREA_UNITS)
        });
    }
}

impl Validate for ImageRef {
    fn validate(&self, checker: &mut Checker) {
        checker.check(&IMAGE_REF_PAD, || self.pad <= MAX_PAD);
        checker.nested("crop", &self.crop);
    }
}

impl Validate for Provenance {
    fn validate(&self, checker: &mut Checker) {
        checker.nested("licence", &self.licence);
    }
}

impl Validate for DocumentRoots {
    fn validate(&self, checker: &mut Checker) {
        let schema = self.doc_type.roots();
        for (name, value) in &self.roots {
            checker.path.push(Segment::Key(name.clone()));
            if schema.contains(&name.as_str()) {
                if !matches!(value, DeepValue::Map(_) | DeepValue::UnsupportedContainer) {
                    checker.report(&SCHEMA_ROOTS);
                }
            } else {
                let empty = match value {
                    DeepValue::Map(m) => m.is_empty(),
                    DeepValue::List(l) => l.is_empty(),
                    _ => false,
                };
                if !empty {
                    checker.report(&SCHEMA_ROOTS);
                }
            }
            // Each root sits one level below the root map.
            walk_deep(value, 2, checker);
            checker.path.pop();
        }
    }
}

impl Validate for DeepValue {
    fn validate(&self, checker: &mut Checker) {
        walk_deep(self, 1, checker);
    }
}

fn walk_deep(value: &DeepValue, level: usize, checker: &mut Checker) {
    match value {
        DeepValue::I64(n) if *n < 0 => checker.report(&NO_FLOAT_OR_NEGATIVE),
        DeepValue::Double(_) => checker.report(&NO_FLOAT_OR_NEGATIVE),
        DeepValue::UnsupportedContainer => checker.report(&DEEP_VALUE_ENCODABLE),
        DeepValue::List(items) => {
            if level > MAX_DEPTH {
                checker.report(&DEEP_VALUE_ENCODABLE);
                return;
            }
            for (i, item) in items.iter().enumerate() {
                checker.path.push(Segment::Index(i));
                walk_deep(item, level + 1, checker);
                checker.path.pop();
            }
        }
        DeepValue::Map(map) => {
            if level > MAX_DEPTH {
                checker.report(&DEEP_VALUE_ENCODABLE);
                return;
            }
            for (k, v) in map {
                checker.path.push(Segment::Key(k.clone()));
                walk_deep(v, level + 1, checker);
                checker.path.pop();
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::values::Fit;

    #[test]
    fn rules_are_numbered_in_order() {
        for (i, rule) in RULES.iter().enumerate() {
            assert_eq!(usize::from(rule.number), i + 1);
            assert!(!rule.phases.is_empty());
        }
    }

    #[test]
    fn registry_is_consistent() {
        for (i, inv) in REGISTRY.iter().enumerate() {
            assert!(!inv.phases.is_empty(), "{}", inv.id);
            assert!(
                REGISTRY[..i].iter().all(|other| other.id != inv.id),
                "duplicate id {}",
                inv.id
            );
            if let Some(n) = inv.rule {
                let rule = &RULES[usize::from(n) - 1];
                assert!(
                    inv.phases.iter().all(|p| rule.phases.contains(p)),
                    "{} runs in a phase rule {n} doesn't",
                    inv.id
                );
            }
        }
    }

    fn image() -> ImageRef {
        ImageRef {
            media: Id([7; 16]),
            crop: Some(Area {
                x: 9_000,
                y: 0,
                w: 1_001,
                h: 0,
            }),
            fit: Fit::Cover,
            bg: None,
            pad: 201,
            animate: false,
        }
    }

    #[test]
    fn violations_carry_paths() {
        let errors = validate(&image(), Phase::Publish).unwrap_err();
        assert_eq!(errors.len(), 2);
        assert_eq!(errors[0].invariant, "image-ref-pad");
        assert_eq!(errors[0].path.to_string(), "(root)");
        assert_eq!(errors[1].invariant, "area-bounds");
        assert_eq!(errors[1].path.to_string(), "crop");

        let list = vec![image()];
        let errors = validate(&list, Phase::Write).unwrap_err();
        assert_eq!(errors[1].to_string(), "area-bounds at [0].crop");
    }

    #[test]
    fn phases_filter_invariants() {
        let doc = DeepValue::List(vec![DeepValue::I64(-3)]);
        assert!(validate(&doc, Phase::Publish).is_ok());
        let errors = validate(&doc, Phase::Receive).unwrap_err();
        assert_eq!(errors[0].invariant, "no-float-or-negative");
        assert_eq!(errors[0].path.to_string(), "[0]");
    }

    #[test]
    fn rect_and_area() {
        let ok = Rect {
            row: 0,
            col: 0,
            rows: 1,
            cols: 1,
        };
        assert!(validate(&ok, Phase::Write).is_ok());
        let empty = Rect { rows: 0, ..ok };
        assert!(validate(&empty, Phase::Merge).is_err());
        let full = Area {
            x: 0,
            y: 0,
            w: 10_000,
            h: 10_000,
        };
        assert!(validate(&full, Phase::Write).is_ok());
        let over = Area { x: 1, ..full };
        assert!(validate(&over, Phase::Write).is_err());
        let overflow = Area {
            x: u32::MAX,
            ..full
        };
        assert!(validate(&overflow, Phase::Write).is_err());
    }

    #[test]
    fn schema_roots() {
        use crate::deep::DocumentType;
        let map = |entries: Vec<(&str, DeepValue)>| {
            entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect::<BTreeMap<_, _>>()
        };
        let ok = DocumentRoots {
            doc_type: DocumentType::Voice,
            roots: map(vec![
                ("voices", DeepValue::Map(BTreeMap::new())),
                ("accessed", DeepValue::List(vec![])),
            ]),
        };
        assert!(validate(&ok, Phase::Receive).is_ok());
        let bad = DocumentRoots {
            doc_type: DocumentType::Voice,
            roots: map(vec![
                ("voices", DeepValue::List(vec![])),
                ("extra", DeepValue::List(vec![DeepValue::I64(-1)])),
            ]),
        };
        let errors = validate(&bad, Phase::Receive).unwrap_err();
        let ids: Vec<_> = errors
            .iter()
            .map(|e| (e.invariant, e.path.to_string()))
            .collect();
        assert_eq!(
            ids,
            vec![
                ("schema-roots", "[\"extra\"]".to_string()),
                ("no-float-or-negative", "[\"extra\"][0]".to_string()),
                ("schema-roots", "[\"voices\"]".to_string()),
            ]
        );
    }

    #[test]
    fn deep_value_depth_and_containers() {
        let mut v = DeepValue::Null;
        for _ in 0..MAX_DEPTH {
            v = DeepValue::List(vec![v]);
        }
        assert!(validate(&v, Phase::Write).is_ok());
        let deeper = DeepValue::List(vec![v]);
        let errors = validate(&deeper, Phase::Write).unwrap_err();
        assert_eq!(errors[0].invariant, "deep-value-encodable");
        let text = DeepValue::Map(
            [("note".to_string(), DeepValue::UnsupportedContainer)]
                .into_iter()
                .collect(),
        );
        let errors = validate(&text, Phase::Receive).unwrap_err();
        assert_eq!(errors[0].path.to_string(), "[\"note\"]");
    }
}
