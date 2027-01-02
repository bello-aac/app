// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Device keys and their protection at rest (encryption design chunk 3).
//!
//! Protocol keys (Ed25519 and X-Wing) are generated and used only in Rust.
//! At rest each one is encrypted by the platform under a non-exportable
//! wrapping key, through the [`KeyWrapper`] trait, with a
//! [`ProtectionClass`]:
//!
//! - [`ProtectionClass::Device`] for content signing and KEM keys: usable
//!   after first unlock with no prompt, so a communicator's device can always
//!   speak.
//! - [`ProtectionClass::Admin`] for log signing keys: local user verification
//!   on every unwrap.
//!
//! [`SpaceKeys`] generates a device's keys for one space and wraps them into
//! a [`WrappedSpaceKeys`] record, which the app stores (excluded from
//! backup). [`WrappedSpaceKeys::unwrap_device_keys`] loads the device-class
//! keys without a prompt; [`WrappedSpaceKeys::unwrap_log_signing_key`] loads
//! the log signing key, one verification per call.
//!
//! Each plaintext handed to the wrapper is
//! `bello/keyblob/v1 || 0x00 || u8(purpose) || space id (16) || secret (32)`,
//! with purpose 1 for the content signing key, 2 for the KEM key and 3 for
//! the log signing key. The core checks this header after unwrapping, so a
//! blob can't be loaded as a different key or in a different space.
//!
//! See "Device keys" and "Platform protection of keys at rest" in
//! `docs/design/encryption.md`. The membership log and key hierarchy are
//! later chunks.

#[cfg(any(test, feature = "insecure-test-key-wrappers"))]
pub mod insecure;
mod space;
mod wrapper;

pub use space::{KeyStoreError, SpaceDeviceKeys, SpaceKeys, WrappedSpaceKeys};
pub use wrapper::{KeyWrapper, KeyWrapperError, ProtectionClass};
