// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The [`KeyWrapper`] trait: platform protection of key material at rest.

use core::fmt;

use bello_crypto::Zeroizing;

/// How a platform wrapping key is protected, and so when blobs wrapped under
/// it can be unwrapped.
///
/// See "Platform protection of keys at rest" in `docs/design/encryption.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtectionClass {
    /// Usable after the first unlock since boot, with no prompt, so a
    /// communicator's device can always speak. Wraps content signing keys,
    /// KEM keys and the local storage key.
    Device,
    /// Every unwrap needs local user verification (biometric or device
    /// credential). Wraps log signing keys.
    Admin,
}

impl ProtectionClass {
    /// The name of the platform wrapping key the core uses for this class.
    ///
    /// One wrapping key per class per device. The version suffix lets a later
    /// release move to a new wrapping key without confusing the two.
    pub fn key_name(self) -> &'static str {
        match self {
            ProtectionClass::Device => "bello.device.v1",
            ProtectionClass::Admin => "bello.admin.v1",
        }
    }
}

/// Why a [`KeyWrapper`] call failed.
///
/// The variants let the app respond correctly: ask again, wait for the
/// device to be unlocked, explain that the device can't be an admin, or
/// replace keys that can no longer be unwrapped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyWrapperError {
    /// The person dismissed or cancelled the user verification prompt, or
    /// the system cancelled it (for example because the app went to the
    /// background). Trying again may succeed.
    UserCancelled,
    /// The class can't be used on this device: no secure key storage, no
    /// device passcode set, or the admin class is unsupported on this
    /// operating system version (Android before API level 30).
    NotAvailable,
    /// The device hasn't been unlocked since it started, so the wrapping key
    /// can't be used yet (iOS `errSecInteractionNotAllowed` for an
    /// after-first-unlock item; Android credential-encrypted storage before
    /// the first unlock). Temporary: try again after the person unlocks the
    /// device.
    Locked,
    /// The wrapping key that made this blob is gone or permanently
    /// invalidated: deleted, invalidated by the operating system, or the blob
    /// was restored from a backup onto a device that never had that key.
    /// Blobs wrapped under it can never be unwrapped again. What the app does
    /// depends on the class:
    ///
    /// - [`ProtectionClass::Device`]: the device's keys for the space are
    ///   lost. Treat this device as new for the space and pair again.
    /// - [`ProtectionClass::Admin`]: only the log signing key is lost; the
    ///   device keys still work. Set up a new log signing key for the space
    ///   (an admin capability change), rather than pairing again.
    ///
    /// Implementations recognise this case by the wrapping key id at the start
    /// of every blob; see the contract on [`KeyWrapper`].
    KeyInvalidated,
    /// Any other failure, including a blob that carries the current wrapping
    /// key's id but fails authentication (it was altered). The reason is for
    /// diagnostics only and must never contain key material.
    Failed {
        /// A short description for logs.
        reason: String,
    },
}

impl fmt::Display for KeyWrapperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyWrapperError::UserCancelled => f.write_str("user verification was cancelled"),
            KeyWrapperError::NotAvailable => {
                f.write_str("this protection class is not available on this device")
            }
            KeyWrapperError::Locked => {
                f.write_str("the device has not been unlocked since it started")
            }
            KeyWrapperError::KeyInvalidated => {
                f.write_str("the platform wrapping key is gone or invalidated")
            }
            KeyWrapperError::Failed { reason } => write!(f, "key wrapping failed: {reason}"),
        }
    }
}

impl std::error::Error for KeyWrapperError {}

/// Protects key material at rest with a platform-held, non-exportable key.
///
/// The Rust core generates and uses every protocol key. It hands secret
/// bytes to a `KeyWrapper` only to have them encrypted for storage, and gets
/// them back only to use them. Apps implement this through the UniFFI
/// callback interface in `bello-ffi` (Keychain and Secure Enclave on Apple
/// platforms, Android Keystore on Android), so the core never calls platform
/// APIs itself.
///
/// # Contract for implementations
///
/// - The pair (`key_name`, `class`) names one wrapping key. Create it on first
///   use with the class's access control, and never let it be exported or
///   leave the device (no iCloud Keychain sync, no cloud backup, no device
///   transfer). Creating it must be safe when several calls arrive at once:
///   concurrent first calls must end up using one key.
/// - Give each wrapping key a **key id** when it is created: 16 random bytes
///   stored beside it, or SHA-256 of its public key (for a Secure Enclave
///   key). Start every blob with the id of the key that made it. On unwrap,
///   if the key is missing or its id differs from the blob's, return
///   [`KeyWrapperError::KeyInvalidated`]. Only a blob whose id matches but
///   which fails authentication returns [`KeyWrapperError::Failed`]. Without
///   the id, a blob restored onto another device, where a key with the same
///   name already exists, looks like a tampered blob, and the app can't tell
///   that it should replace the keys.
/// - A blob wrapped under one (`key_name`, `class`) must not unwrap under any
///   other.
/// - [`ProtectionClass::Device`] must not prompt. [`ProtectionClass::Admin`]
///   must require local user verification for every unwrap.
/// - Wrapping must be authenticated: a modified blob fails to unwrap.
/// - Don't keep, log or persist the plaintext, and drop it as soon as the
///   call returns. Storing the wrapped blob is the caller's job.
/// - Calls block the calling thread, including while a verification prompt
///   is shown, and may come from any thread.
/// - Before the first unlock since boot, return [`KeyWrapperError::Locked`],
///   never [`KeyWrapperError::KeyInvalidated`] or
///   [`KeyWrapperError::NotAvailable`].
pub trait KeyWrapper: Send + Sync {
    /// Encrypts `plaintext` under the wrapping key (`key_name`, `class`),
    /// creating that key if it doesn't exist yet.
    fn wrap(
        &self,
        key_name: &str,
        class: ProtectionClass,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KeyWrapperError>;

    /// Decrypts a blob made by [`wrap`](Self::wrap) with the same
    /// (`key_name`, `class`). For the admin class this asks the person to
    /// verify.
    fn unwrap(
        &self,
        key_name: &str,
        class: ProtectionClass,
        wrapped: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyWrapperError>;
}
