// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Bello AAC sync server core (encryption chunk 7).
//!
//! The server relays and stores only ciphertext and the metadata the
//! design says it sees. It orders each space's membership log by
//! compare-and-swap, enforces the access list rules it can check from
//! signed plaintext headers, authenticates connections with TLS channel
//! binding (RFC 9266 `tls-exporter`), stores envelopes and media as opaque
//! blobs, runs short-lived mailboxes for pairing and invitations, and
//! limits space creation.
//!
//! | Module | Role |
//! | --- | --- |
//! | [`wire`] | Server-visible structures: log headers, access ops, wraps, envelope decoding |
//! | [`rules`] | Genesis and append checks, and the access list rules |
//! | [`state`] | What the server tracks per space |
//! | [`store`] | Storage trait, in-memory and SQLite implementations |
//! | [`service`] | The message layer: frames, authentication, requests |
//! | [`net`] | TLS 1.3 and WebSocket transport, channel binding, notifications |
//!
//! The CBOR profile, the labelled hashes, envelope decoding, and the log's
//! wire types and append rules come from the shared `bello-cbor`,
//! `bello-crypto`, `bello-envelope` and `bello-log` crates, so the server
//! decodes, hashes and judges log entries with exactly the code clients use
//! to judge it.
//!
//! The server never logs user content: request logs carry only the request
//! type and outcome.

pub mod clock;
pub mod config;
pub mod net;
pub mod rules;
pub mod service;
pub mod state;
pub mod status;
pub mod store;
pub mod wire;
