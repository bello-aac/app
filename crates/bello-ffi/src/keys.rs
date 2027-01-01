// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `KeyWrapper` callback interface and the device key store that uses
//! it.
//!
//! Apps implement [`KeyWrapper`] with the platform's non-exportable key
//! storage (Keychain and Secure Enclave, Android Keystore), following the
//! contract on `bello_core::keys::KeyWrapper`. The core calls it to protect
//! its own keys; apps never see a private key.
//!
//! # What crosses the boundary, and zeroization
//!
//! Private keys are generated and used only in Rust. The only secret bytes
//! that cross the boundary are the plaintexts of [`KeyWrapper::wrap`] and
//! [`KeyWrapper::unwrap`]: a 66-byte blob holding one key, for the length of
//! one call. [`DeviceKeyStore`] returns only wrapped records and public keys.
//!
//! Rust zeroizes its own copies, and the copy an `unwrap` returns is moved
//! into a zeroizing buffer as soon as the call returns. The copies the
//! binding layer makes can't be wiped from here: the owned `Vec` handed to
//! UniFFI for `wrap`, the `RustBuffer` in between, and the Swift `Data` or
//! Kotlin `ByteArray` on the other side are freed without being overwritten.
//! Implementations should use the bytes only to call the platform API,
//! overwrite any mutable copy they make (`resetBytes` on `Data`,
//! `fill(0)` on a `ByteArray`), and never keep, log or persist them.

use std::sync::Arc;

use bello_core::keys::{self as core_keys, WrappedSpaceKeys};
use bello_crypto::hpke::KemPrivateKey;
use bello_crypto::sign::SigningKey;
use bello_crypto::{SpaceId, Zeroizing};

/// The protection class of a platform wrapping key. See
/// `bello_core::keys::ProtectionClass`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ProtectionClass {
    /// Usable after first unlock, no prompt. For content signing and KEM
    /// keys, so a communicator's device can always speak.
    Device,
    /// Local user verification (biometric or device credential) on every
    /// use. For log signing keys.
    Admin,
}

impl From<core_keys::ProtectionClass> for ProtectionClass {
    fn from(class: core_keys::ProtectionClass) -> Self {
        match class {
            core_keys::ProtectionClass::Device => ProtectionClass::Device,
            core_keys::ProtectionClass::Admin => ProtectionClass::Admin,
        }
    }
}

/// Errors a [`KeyWrapper`] implementation throws.
///
/// Map platform errors like this:
///
/// - `UserCancelled`: the person cancelled the prompt, or the system did
///   (`LAError.userCancel`, `.appCancel`, `.systemCancel`,
///   `errSecUserCanceled`; `BiometricPrompt` `ERROR_USER_CANCELED`,
///   `ERROR_NEGATIVE_BUTTON`, `ERROR_CANCELED`).
/// - `NotAvailable`: no secure key storage, no device passcode set, or the
///   admin class is unsupported on this OS version (Android before API level
///   30).
/// - `KeyInvalidated`: the wrapping key is gone or permanently invalidated
///   (`errSecItemNotFound` for the wrapping key,
///   `KeyPermanentlyInvalidatedException`), or the blob came from another
///   device.
/// - `Failed`: anything else. The reason is for logs only and must never
///   contain key material.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum KeyWrapperError {
    #[error("user verification was cancelled")]
    UserCancelled,
    #[error("this protection class is not available on this device")]
    NotAvailable,
    #[error("the platform wrapping key is gone or invalidated")]
    KeyInvalidated,
    #[error("key wrapping failed: {reason}")]
    Failed { reason: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for KeyWrapperError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        KeyWrapperError::Failed { reason: e.reason }
    }
}

impl From<KeyWrapperError> for core_keys::KeyWrapperError {
    fn from(e: KeyWrapperError) -> Self {
        match e {
            KeyWrapperError::UserCancelled => core_keys::KeyWrapperError::UserCancelled,
            KeyWrapperError::NotAvailable => core_keys::KeyWrapperError::NotAvailable,
            KeyWrapperError::KeyInvalidated => core_keys::KeyWrapperError::KeyInvalidated,
            KeyWrapperError::Failed { reason } => core_keys::KeyWrapperError::Failed { reason },
        }
    }
}

/// Protects the core's key material at rest with a platform-held,
/// non-exportable key. Implemented by each app.
///
/// `key_name` and `protection` together name one wrapping key: create it on
/// first `wrap` with the class's access control, never let it leave the
/// device, and make sure a blob wrapped under one pair never unwraps under
/// another. Wrapping must be authenticated. The device class must never
/// prompt; the admin class must verify the user on every unwrap. Calls block
/// the calling thread, including while a prompt is shown, and may arrive on
/// any thread, so don't call admin-class operations from the main thread.
#[uniffi::export(callback_interface)]
pub trait KeyWrapper: Send + Sync {
    /// Encrypts `plaintext` under the wrapping key (`key_name`,
    /// `protection`), creating the key if needed, and returns the blob.
    fn wrap(
        &self,
        key_name: String,
        protection: ProtectionClass,
        plaintext: Vec<u8>,
    ) -> Result<Vec<u8>, KeyWrapperError>;

    /// Decrypts a blob made by `wrap` with the same `key_name` and
    /// `protection`. For the admin class, verifies the user first.
    fn unwrap(
        &self,
        key_name: String,
        protection: ProtectionClass,
        wrapped: Vec<u8>,
    ) -> Result<Vec<u8>, KeyWrapperError>;
}

/// Adapts a foreign [`KeyWrapper`] to the core trait.
struct ForeignKeyWrapper(Box<dyn KeyWrapper>);

impl core_keys::KeyWrapper for ForeignKeyWrapper {
    fn wrap(
        &self,
        key_name: &str,
        class: core_keys::ProtectionClass,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, core_keys::KeyWrapperError> {
        // This copy is consumed by UniFFI and freed without zeroizing; see
        // the module documentation.
        self.0
            .wrap(key_name.to_string(), class.into(), plaintext.to_vec())
            .map_err(Into::into)
    }

    fn unwrap(
        &self,
        key_name: &str,
        class: core_keys::ProtectionClass,
        wrapped: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, core_keys::KeyWrapperError> {
        self.0
            .unwrap(key_name.to_string(), class.into(), wrapped.to_vec())
            .map(Zeroizing::new)
            .map_err(Into::into)
    }
}

/// Errors from [`DeviceKeyStore`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum KeyStoreError {
    /// The person cancelled user verification. Trying again may succeed.
    #[error("user verification was cancelled")]
    UserCancelled,
    /// The protection class isn't available on this device.
    #[error("this protection class is not available on this device")]
    NotAvailable,
    /// The wrapping key is gone; treat this device as new for the space and
    /// pair again.
    #[error("the platform wrapping key is gone or invalidated")]
    KeyInvalidated,
    /// The key wrapper failed for another reason.
    #[error("key wrapping failed: {reason}")]
    WrapperFailed { reason: String },
    /// A space id must be 16 bytes.
    #[error("a space id must be 16 bytes")]
    InvalidSpaceId,
    /// The stored record is malformed.
    #[error("the stored key record is malformed")]
    MalformedRecord,
    /// An unwrapped key isn't the key it should be.
    #[error("an unwrapped key is not the expected key")]
    WrongKey,
    /// The record has no log signing key.
    #[error("this device has no log signing key")]
    NoLogSigningKey,
    /// Key generation failed.
    #[error("key generation failed")]
    KeyGeneration,
}

impl From<core_keys::KeyStoreError> for KeyStoreError {
    fn from(e: core_keys::KeyStoreError) -> Self {
        use core_keys::KeyWrapperError as W;
        match e {
            core_keys::KeyStoreError::Wrapper(W::UserCancelled) => KeyStoreError::UserCancelled,
            core_keys::KeyStoreError::Wrapper(W::NotAvailable) => KeyStoreError::NotAvailable,
            core_keys::KeyStoreError::Wrapper(W::KeyInvalidated) => KeyStoreError::KeyInvalidated,
            core_keys::KeyStoreError::Wrapper(W::Failed { reason }) => {
                KeyStoreError::WrapperFailed { reason }
            }
            core_keys::KeyStoreError::MalformedRecord => KeyStoreError::MalformedRecord,
            core_keys::KeyStoreError::WrongKey => KeyStoreError::WrongKey,
            core_keys::KeyStoreError::NoLogSigningKey => KeyStoreError::NoLogSigningKey,
            core_keys::KeyStoreError::Crypto(_) => KeyStoreError::KeyGeneration,
        }
    }
}

/// The public keys of a device's device-class keys in one space.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SpacePublicKeys {
    /// The 16-byte space id.
    pub space_id: Vec<u8>,
    /// The Ed25519 content signing public key (32 bytes).
    pub content_signing_key: Vec<u8>,
    /// The X-Wing KEM public key (1216 bytes).
    pub kem_key: Vec<u8>,
}

/// A device's new keys for a space: the record to store and the public keys.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct NewSpaceKeys {
    /// The wrapped keys. Store these bytes in a file excluded from backup and
    /// device transfer. They hold no plaintext secrets.
    pub wrapped: Vec<u8>,
    /// The device-class public keys.
    pub public_keys: SpacePublicKeys,
    /// The Ed25519 log signing public key (32 bytes), if one was made.
    pub log_signing_key: Option<Vec<u8>>,
}

fn parse_space_id(bytes: &[u8]) -> Result<SpaceId, KeyStoreError> {
    bytes
        .try_into()
        .map(SpaceId)
        .map_err(|_| KeyStoreError::InvalidSpaceId)
}

fn public_keys(
    space_id: &SpaceId,
    content_signing: &SigningKey,
    kem: &KemPrivateKey,
) -> Result<SpacePublicKeys, KeyStoreError> {
    Ok(SpacePublicKeys {
        space_id: space_id.0.to_vec(),
        content_signing_key: content_signing.verifying_key().to_bytes().to_vec(),
        kem_key: kem
            .public_key()
            .map_err(|_| KeyStoreError::KeyGeneration)?
            .as_bytes()
            .to_vec(),
    })
}

/// Creates and loads a device's per-space keys, protected by the app's
/// [`KeyWrapper`]. Private keys stay inside Rust.
#[derive(uniffi::Object)]
pub struct DeviceKeyStore {
    wrapper: ForeignKeyWrapper,
}

#[uniffi::export]
impl DeviceKeyStore {
    /// A store that protects keys with `wrapper`.
    #[uniffi::constructor]
    pub fn new(wrapper: Box<dyn KeyWrapper>) -> Arc<Self> {
        Arc::new(Self {
            wrapper: ForeignKeyWrapper(wrapper),
        })
    }

    /// Generates this device's keys for a space and wraps them: the content
    /// signing and KEM keys in the device class, and a log signing key in
    /// the admin class if `with_log_signing_key` is set (author devices
    /// only). Wrapping under the admin class may ask the person to verify.
    pub fn create_space_keys(
        &self,
        space_id: Vec<u8>,
        with_log_signing_key: bool,
    ) -> Result<NewSpaceKeys, KeyStoreError> {
        let keys =
            core_keys::SpaceKeys::generate(parse_space_id(&space_id)?, with_log_signing_key)?;
        let wrapped = keys.wrap(&self.wrapper)?;
        Ok(NewSpaceKeys {
            wrapped: wrapped.to_bytes(),
            public_keys: public_keys(keys.space_id(), keys.content_signing_key(), keys.kem_key())?,
            log_signing_key: keys
                .log_signing_key()
                .map(|key| key.verifying_key().to_bytes().to_vec()),
        })
    }

    /// Unwraps the device-class keys in a stored record, with no prompt,
    /// and returns their public keys.
    pub fn space_public_keys(&self, wrapped: Vec<u8>) -> Result<SpacePublicKeys, KeyStoreError> {
        let keys = WrappedSpaceKeys::from_bytes(&wrapped)?.unwrap_device_keys(&self.wrapper)?;
        public_keys(keys.space_id(), keys.content_signing_key(), keys.kem_key())
    }

    /// Unwraps the log signing key in a stored record, which asks the person
    /// to verify, and returns its public key.
    pub fn log_signing_public_key(&self, wrapped: Vec<u8>) -> Result<Vec<u8>, KeyStoreError> {
        let key = WrappedSpaceKeys::from_bytes(&wrapped)?.unwrap_log_signing_key(&self.wrapper)?;
        Ok(key.verifying_key().to_bytes().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bello_core::keys::insecure::MemoryKeyWrapper;
    use core_keys::KeyWrapper as _;

    /// A "foreign" wrapper written against the callback interface, backed by
    /// the core's in-memory test wrapper.
    struct Foreign(Arc<MemoryKeyWrapper>);

    fn class(protection: ProtectionClass) -> core_keys::ProtectionClass {
        match protection {
            ProtectionClass::Device => core_keys::ProtectionClass::Device,
            ProtectionClass::Admin => core_keys::ProtectionClass::Admin,
        }
    }

    fn to_foreign(e: core_keys::KeyWrapperError) -> KeyWrapperError {
        match e {
            core_keys::KeyWrapperError::UserCancelled => KeyWrapperError::UserCancelled,
            core_keys::KeyWrapperError::NotAvailable => KeyWrapperError::NotAvailable,
            core_keys::KeyWrapperError::KeyInvalidated => KeyWrapperError::KeyInvalidated,
            core_keys::KeyWrapperError::Failed { reason } => KeyWrapperError::Failed { reason },
        }
    }

    impl KeyWrapper for Foreign {
        fn wrap(
            &self,
            key_name: String,
            protection: ProtectionClass,
            plaintext: Vec<u8>,
        ) -> Result<Vec<u8>, KeyWrapperError> {
            self.0
                .wrap(&key_name, class(protection), &plaintext)
                .map_err(to_foreign)
        }

        fn unwrap(
            &self,
            key_name: String,
            protection: ProtectionClass,
            wrapped: Vec<u8>,
        ) -> Result<Vec<u8>, KeyWrapperError> {
            self.0
                .unwrap(&key_name, class(protection), &wrapped)
                .map(|plaintext| plaintext.to_vec())
                .map_err(to_foreign)
        }
    }

    fn store() -> (Arc<DeviceKeyStore>, Arc<MemoryKeyWrapper>) {
        let wrapper = Arc::new(MemoryKeyWrapper::new());
        (
            DeviceKeyStore::new(Box::new(Foreign(wrapper.clone()))),
            wrapper,
        )
    }

    #[test]
    fn create_then_load() {
        let (store, _) = store();
        let created = store.create_space_keys(vec![9; 16], true).unwrap();
        assert_eq!(created.public_keys.space_id, vec![9; 16]);
        assert_eq!(created.public_keys.content_signing_key.len(), 32);
        assert_eq!(created.public_keys.kem_key.len(), 1216);
        assert_eq!(
            store.space_public_keys(created.wrapped.clone()).unwrap(),
            created.public_keys
        );
        assert_eq!(
            Some(store.log_signing_public_key(created.wrapped).unwrap()),
            created.log_signing_key
        );
    }

    #[test]
    fn device_only_member() {
        let (store, _) = store();
        let created = store.create_space_keys(vec![1; 16], false).unwrap();
        assert_eq!(created.log_signing_key, None);
        assert_eq!(
            store.log_signing_public_key(created.wrapped),
            Err(KeyStoreError::NoLogSigningKey)
        );
    }

    #[test]
    fn wrapper_errors_map_through() {
        let (store, wrapper) = store();
        let created = store.create_space_keys(vec![2; 16], true).unwrap();
        let admin = core_keys::ProtectionClass::Admin;
        for (error, expected) in [
            (
                core_keys::KeyWrapperError::UserCancelled,
                KeyStoreError::UserCancelled,
            ),
            (
                core_keys::KeyWrapperError::NotAvailable,
                KeyStoreError::NotAvailable,
            ),
            (
                core_keys::KeyWrapperError::KeyInvalidated,
                KeyStoreError::KeyInvalidated,
            ),
            (
                core_keys::KeyWrapperError::Failed {
                    reason: "simulated".into(),
                },
                KeyStoreError::WrapperFailed {
                    reason: "simulated".into(),
                },
            ),
        ] {
            wrapper.fail_next(admin, error);
            assert_eq!(
                store.log_signing_public_key(created.wrapped.clone()),
                Err(expected)
            );
        }
        // Device keys still load while the admin class is unavailable.
        wrapper.set_available(admin, false);
        store.space_public_keys(created.wrapped).unwrap();
    }

    #[test]
    fn bad_inputs() {
        let (store, _) = store();
        assert!(matches!(
            store.create_space_keys(vec![0; 15], false),
            Err(KeyStoreError::InvalidSpaceId)
        ));
        assert_eq!(
            store.space_public_keys(vec![1, 2, 3]),
            Err(KeyStoreError::MalformedRecord)
        );
    }

    #[test]
    fn unexpected_callback_errors_become_failures() {
        let error = KeyWrapperError::from(uniffi::UnexpectedUniFFICallbackError::new(
            "RuntimeException",
        ));
        assert_eq!(
            error,
            KeyWrapperError::Failed {
                reason: "RuntimeException".into()
            }
        );
    }
}
