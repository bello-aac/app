// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The core's use of Loro: document configuration, and the walker that
//! builds a document's [`DocumentRoots`] for the state hash.
//!
//! # Configuration
//!
//! [`new_doc`] and [`configure`] apply the settings every Loro document the
//! core creates needs (data model, "How the core uses Loro"). They are
//! runtime settings that Loro doesn't store, so they are applied to every
//! document the core creates or loads, before any import or commit:
//!
//! - change merging off: `set_change_merge_interval(-1)`. Loro merges a
//!   local commit into the previous change when both have the same commit
//!   message and their timestamps differ by at most the interval, in seconds;
//!   timestamps never decrease, so only a negative interval prevents merging.
//!   The default (1000) and 0 both merge.
//! - timestamps recorded: `set_record_timestamp(true)`.
//!
//! # Walking a document
//!
//! [`document_roots`] reads every root container Loro holds and converts it
//! to a [`DeepValue`] by walking containers, not through Loro's own deep
//! value, which turns a text container into a string and a counter into a
//! float. A text, tree, counter or unknown container becomes
//! [`DeepValue::UnsupportedContainer`], so the invariant framework reports
//! it with its path. The walk stops with [`StateError::TooDeep`] as soon as
//! it reaches a container or nested value at level 17 (the root map is
//! level 1, each root container level 2).
//!
//! Loro creates a root the moment anything accesses it by name, including
//! `LoroDoc::get_container` with a root id, and a snapshot carries every
//! root the exporting document holds, even an empty one. An update export
//! carries only roots with operations. The walker therefore never accesses a
//! root by name: it lists the roots with `LoroDoc::get_value` and reads only
//! those. Core code likewise touches only its document type's schema roots,
//! and only as maps, so it never creates an empty text, tree or counter root,
//! which [`DocumentRoots::deep_value`] would count as content in an unknown
//! root.

use std::collections::BTreeMap;

use bello_cbor::MAX_DEPTH;
use loro::{
    Container, ContainerID, ContainerType, ID, IdSpan, LoroDoc, LoroValue, ValueOrContainer,
};

use crate::deep::{DeepValue, DocumentRoots, DocumentType, StateHash};
use crate::error::StateError;
use crate::peer::PeerId;

/// The Loro version the core is built with, as pinned in `Cargo.toml`.
/// Local storage records it with a fault found because Loro panicked, so
/// the envelope is tried again after an upgrade (data model, peer binding
/// check 5).
pub const LORO_VERSION: &str = "1.21.4";

/// The change merge interval that disables merging of local commits.
pub const NO_CHANGE_MERGING: i64 = -1;

/// Applies the core's runtime settings to a Loro document.
pub fn configure(doc: &LoroDoc) {
    doc.set_change_merge_interval(NO_CHANGE_MERGING);
    doc.set_record_timestamp(true);
}

/// A new, configured Loro document that writes under `peer`. A [`PeerId`]
/// is never reserved, so Loro always accepts it.
pub fn new_doc(peer: PeerId) -> LoroDoc {
    let doc = LoroDoc::new();
    configure(&doc);
    doc.set_peer_id(peer.get())
        .expect("a PeerId is never a value Loro reserves");
    doc
}

/// Every root container of `doc`, walked into deep values, with the
/// document type. Fails only with [`StateError::TooDeep`]; other invalid
/// content is carried in the value for [`DocumentRoots::deep_value`] and the
/// invariants to report.
pub fn document_roots(doc: &LoroDoc, doc_type: DocumentType) -> Result<DocumentRoots, StateError> {
    let mut roots = BTreeMap::new();
    let LoroValue::Map(top) = doc.get_value() else {
        // Loro's document value is always a map of roots.
        return Err(StateError::RootKind);
    };
    for (name, value) in top.iter() {
        let walked = match value {
            LoroValue::Container(id) => match doc.get_container(id.clone()) {
                Some(c) => walk_container(&c, 2)?,
                None => DeepValue::UnsupportedContainer,
            },
            other => walk_value(other, 2)?,
        };
        roots.insert(name.to_string(), walked);
    }
    Ok(DocumentRoots { doc_type, roots })
}

/// Checks every root container any operation in `doc`'s history touched:
/// each must be one of `doc_type`'s schema roots, of kind map.
///
/// Loro lists roots by name, and when two roots share a name with different
/// kinds, which one `get_value` shows depends on the order they were
/// registered, that is on import order. The deep value is only defined when
/// every root name has one kind, so a document that breaks this is invalid:
/// [`StateError::RootKind`] for a schema root name with another kind,
/// [`StateError::UnknownRoot`] for any other root, including the synthetic
/// roots behind Loro's mergeable child containers, which `get_value` hides.
///
/// This reads the operation history, so it covers a full snapshot or a
/// rebuilt document; a shallow snapshot's trimmed history needs another way
/// (chunk D10). Receiving change payloads runs the same check on each
/// imported span (chunk D4).
pub fn check_roots(doc: &LoroDoc, doc_type: DocumentType) -> Result<(), StateError> {
    let start = doc.shallow_since_vv();
    for (peer, end) in doc.oplog_vv().iter() {
        let from = start.get(peer).copied().unwrap_or(0);
        if *end > from {
            check_roots_in(doc, doc_type, IdSpan::new(*peer, from, *end))?;
        }
    }
    Ok(())
}

/// [`check_roots`] for the operations in one ID span: every root container
/// they touch must be one of `doc_type`'s schema roots, of kind map. Receiving
/// a change payload runs this on each span it imported (data model, "Loro
/// details confirmed in chunk D2", item 8), so an envelope that touches any
/// other root, including the synthetic root behind a mergeable child
/// container, is quarantined.
///
/// The span must be in `doc`'s operation log and not behind a shallow
/// snapshot's start; otherwise this fails with [`StateError::UnknownRoot`],
/// because the roots can't be shown to be in the schema.
pub fn check_roots_in(
    doc: &LoroDoc,
    doc_type: DocumentType,
    span: IdSpan,
) -> Result<(), StateError> {
    let schema = doc_type.roots();
    let len = usize::try_from(span.counter.end - span.counter.start)
        .map_err(|_| StateError::UnknownRoot)?;
    if len == 0 {
        return Ok(());
    }
    let changed =
        guarded(|| doc.try_get_changed_containers_in(ID::new(span.peer, span.counter.start), len))
            .map_err(|_| StateError::UnknownRoot)?;
    for id in changed {
        if let ContainerID::Root {
            name,
            container_type,
        } = &id
        {
            if !schema.contains(&name.as_str()) {
                return Err(StateError::UnknownRoot);
            }
            if *container_type != ContainerType::Map {
                return Err(StateError::RootKind);
            }
        }
    }
    Ok(())
}

/// Why a guarded Loro call failed.
#[derive(Debug)]
pub enum Guarded {
    /// Loro returned an error.
    Loro(loro::LoroError),
    /// Loro panicked. The document the call used may be inconsistent and
    /// must not be used again.
    Panicked,
}

impl core::fmt::Display for Guarded {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Guarded::Loro(e) => write!(f, "loro error: {e}"),
            Guarded::Panicked => f.write_str("loro panicked"),
        }
    }
}

impl std::error::Error for Guarded {}

/// Runs a Loro call on input from another device, turning an error or a
/// panic into [`Guarded`] (data model, peer binding check 5: hostile input).
/// For a pinned Loro version the outcome is deterministic. After
/// [`Guarded::Panicked`], the caller drops every document the call touched.
pub fn guarded<T>(f: impl FnOnce() -> loro::LoroResult<T>) -> Result<T, Guarded> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(Guarded::Loro(e)),
        Err(_) => Err(Guarded::Panicked),
    }
}

/// The state hash of `doc` as a document of `doc_type`, or why it is
/// invalid.
pub fn state_hash(doc: &LoroDoc, doc_type: DocumentType) -> Result<StateHash, StateError> {
    document_roots(doc, doc_type)?.state_hash()
}

fn walk_either(v: &ValueOrContainer, level: usize) -> Result<DeepValue, StateError> {
    match v {
        ValueOrContainer::Value(v) => walk_value(v, level),
        ValueOrContainer::Container(c) => walk_container(c, level),
    }
}

fn walk_container(c: &Container, level: usize) -> Result<DeepValue, StateError> {
    let supported = matches!(
        c,
        Container::Map(_) | Container::List(_) | Container::MovableList(_)
    );
    if !supported {
        return Ok(DeepValue::UnsupportedContainer);
    }
    if level > MAX_DEPTH {
        return Err(StateError::TooDeep);
    }
    let mut result = Ok(());
    let value = match c {
        Container::Map(m) => {
            let mut out = BTreeMap::new();
            m.for_each(|key, v| {
                if result.is_ok() {
                    match walk_either(&v, level + 1) {
                        Ok(d) => {
                            out.insert(key.to_string(), d);
                        }
                        Err(e) => result = Err(e),
                    }
                }
            });
            DeepValue::Map(out)
        }
        Container::List(l) => {
            let mut out = Vec::with_capacity(l.len());
            l.for_each(|v| {
                if result.is_ok() {
                    match walk_either(&v, level + 1) {
                        Ok(d) => out.push(d),
                        Err(e) => result = Err(e),
                    }
                }
            });
            DeepValue::List(out)
        }
        Container::MovableList(l) => {
            let mut out = Vec::with_capacity(l.len());
            l.for_each(|v| {
                if result.is_ok() {
                    match walk_either(&v, level + 1) {
                        Ok(d) => out.push(d),
                        Err(e) => result = Err(e),
                    }
                }
            });
            DeepValue::List(out)
        }
        _ => unreachable!("checked above"),
    };
    result.map(|()| value)
}

fn walk_value(v: &LoroValue, level: usize) -> Result<DeepValue, StateError> {
    Ok(match v {
        LoroValue::Null => DeepValue::Null,
        LoroValue::Bool(b) => DeepValue::Bool(*b),
        LoroValue::Double(d) => DeepValue::Double(*d),
        LoroValue::I64(n) => DeepValue::I64(*n),
        LoroValue::Binary(b) => DeepValue::Binary(b.to_vec()),
        LoroValue::String(s) => DeepValue::String(s.to_string()),
        LoroValue::List(items) => {
            if level > MAX_DEPTH {
                return Err(StateError::TooDeep);
            }
            DeepValue::List(
                items
                    .iter()
                    .map(|item| walk_value(item, level + 1))
                    .collect::<Result<_, _>>()?,
            )
        }
        LoroValue::Map(map) => {
            if level > MAX_DEPTH {
                return Err(StateError::TooDeep);
            }
            let mut out = BTreeMap::new();
            for (k, v) in map.iter() {
                out.insert(k.to_string(), walk_value(v, level + 1)?);
            }
            DeepValue::Map(out)
        }
        // A container id stored inside a plain value never happens through
        // the public API; treat it as a container Bello doesn't use.
        LoroValue::Container(_) => DeepValue::UnsupportedContainer,
    })
}

#[cfg(test)]
mod version_tests {
    #[test]
    fn loro_version_matches_the_pin() {
        let manifest = include_str!("../Cargo.toml");
        let pin = format!("loro = \"={}\"", super::LORO_VERSION);
        assert!(manifest.contains(&pin), "Cargo.toml must pin {pin}");
    }
}
