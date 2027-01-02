// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Cryptographic primitives for Bello AAC (suite 1).
//!
//! This crate implements the primitives chosen in `docs/design/encryption.md`
//! and nothing above them: no envelopes, membership log or key hierarchy.
//! Envelopes are in the `bello-envelope` crate.
//!
//! | Module | Primitive |
//! | --- | --- |
//! | [`hpke`] | HPKE (RFC 9180) with X-Wing (draft-connolly-cfrg-xwing-kem-11, KEM `0x647a`), HKDF-SHA256 and ChaCha20-Poly1305: base-mode epoch-key wraps, PSK-mode pairing and its exported channel keys |
//! | [`aead`] | XChaCha20-Poly1305 with random 192-bit nonces |
//! | [`stream`] | ChaCha20-Poly1305 STREAM for media, 64 KiB segments, age payload layout |
//! | [`sign`] | Ed25519 with mandatory signature contexts, verified with `verify_strict` |
//! | [`kdf`] | HKDF-SHA256 with the design's label registry |
//! | [`hash`] | SHA-256 with the wire format's hash labels (key ids, entry and envelope hashes, transcripts, checksums) |
//! | [`padding`] | Padmé padding with the design's `0x80 0x00*` format |
//! | [`pake`] | CPace (draft-irtf-cfrg-cpace-21, ristretto255 and SHA-512) for pairing by code |
//! | [`channel`] | The pairing channel: ChaCha20-Poly1305 with counter nonces the channel owns |
//!
//! The API is built to be hard to misuse:
//!
//! - Labels and signature contexts are types, never strings supplied by
//!   callers, and every input is encoded exactly as the design's tables say.
//! - Nonces for XChaCha20-Poly1305 are generated inside the crate and consumed
//!   when used, so a nonce can't be sealed under twice.
//! - Secret keys zeroize on drop, don't implement `Debug` in a way that
//!   prints them, and are compared, if at all, only in constant time.
//!   Decrypted plaintext is returned in [`zeroize::Zeroizing`] buffers.
//! - Failures are reported as one opaque [`Error`] per kind, never with
//!   details that could act as an oracle.

pub mod aead;
pub mod channel;
mod error;
pub mod hash;
pub mod hpke;
mod ids;
pub mod kdf;
pub mod padding;
pub mod pake;
mod rng;
mod secret;
pub mod sign;
pub mod stream;

#[cfg(test)]
mod test_vectors;

pub use error::Error;
pub use ids::{DocumentId, EntryHash, EnvelopeHash, EnvelopeKind, KeyId, SpaceId};
pub use zeroize::Zeroizing;

/// The cryptographic suite this crate implements. Its number appears in every
/// envelope, log entry and kit.
pub const SUITE: u16 = 1;
