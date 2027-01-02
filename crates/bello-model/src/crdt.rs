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

use loro::{Container, LoroDoc, LoroValue, ValueOrContainer};

use crate::cbor::MAX_DEPTH;
use crate::deep::{DeepValue, DocumentRoots, DocumentType, StateHash};
use crate::error::StateError;
use crate::peer::PeerId;

/// The change merge interval that disables merging of local commits.
pub const NO_CHANGE_MERGING: i64 = -1;

/// Applies the core's runtime settings to a Loro document.
pub fn configure(doc: &LoroDoc) {
    doc.set_change_merge_interval(NO_CHANGE_MERGING);
    doc.set_record_timestamp(true);
}

/// A new, configured Loro document that writes under `peer`.
///
/// # Panics
///
/// If `peer` is `u64::MAX`, which Loro refuses; derived peers never are
/// (see [`crate::peer::is_reserved`]).
pub fn new_doc(peer: PeerId) -> LoroDoc {
    let doc = LoroDoc::new();
    configure(&doc);
    doc.set_peer_id(peer.0)
        .expect("a derived peer id is never reserved");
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
