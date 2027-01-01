// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use core::fmt;

/// Errors from bello-crypto.
///
/// Errors are deliberately coarse: a failed decryption or verification says
/// only that it failed, never why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The operating system's random number generator failed.
    Rng,
    /// An input had the wrong length or was out of range.
    InvalidInput,
    /// A public key was malformed or is not allowed (for example a
    /// small-order Ed25519 key).
    InvalidKey,
    /// Authenticated decryption failed: wrong key, tampered or truncated
    /// ciphertext, or wrong associated data.
    Decryption,
    /// A signature did not verify under `verify_strict`.
    InvalidSignature,
    /// Padding was not in the canonical format.
    InvalidPadding,
    /// An HPKE operation other than opening failed (for example an
    /// encapsulation key that fails the ML-KEM check).
    Hpke,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Rng => "random number generator failed",
            Error::InvalidInput => "invalid input",
            Error::InvalidKey => "invalid key",
            Error::Decryption => "decryption failed",
            Error::InvalidSignature => "invalid signature",
            Error::InvalidPadding => "invalid padding",
            Error::Hpke => "HPKE operation failed",
        })
    }
}

impl std::error::Error for Error {}
