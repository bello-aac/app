// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A device's per-space keys, and storing them wrapped under the right
//! protection class.

use core::fmt;

use bello_crypto::SpaceId;
use bello_crypto::Zeroizing;
use bello_crypto::hpke::{self, KemPrivateKey};
use bello_crypto::sign::SigningKey;

use super::wrapper::{KeyWrapper, KeyWrapperError, ProtectionClass};

/// Errors from storing and loading per-space keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyStoreError {
    /// The platform key wrapper failed. Its error says whether the person
    /// cancelled, the class isn't available, or the wrapping key is gone.
    Wrapper(KeyWrapperError),
    /// The stored record isn't in the expected format.
    MalformedRecord,
    /// A blob unwrapped, but it isn't the key it should be: another space's
    /// key, a different kind of key, or the wrong length. Either the stored
    /// record was altered or the wrapper returned the wrong plaintext.
    WrongKey,
    /// The record has no log signing key (a device-only member, or an author
    /// device set up without one).
    NoLogSigningKey,
    /// Generating a key failed.
    Crypto(bello_crypto::Error),
}

impl fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyStoreError::Wrapper(e) => e.fmt(f),
            KeyStoreError::MalformedRecord => f.write_str("the stored key record is malformed"),
            KeyStoreError::WrongKey => f.write_str("an unwrapped key is not the expected key"),
            KeyStoreError::NoLogSigningKey => f.write_str("this device has no log signing key"),
            KeyStoreError::Crypto(e) => write!(f, "key generation failed: {e}"),
        }
    }
}

impl std::error::Error for KeyStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            KeyStoreError::Wrapper(e) => Some(e),
            KeyStoreError::Crypto(e) => Some(e),
            _ => None,
        }
    }
}

impl From<KeyWrapperError> for KeyStoreError {
    fn from(e: KeyWrapperError) -> Self {
        KeyStoreError::Wrapper(e)
    }
}

impl From<bello_crypto::Error> for KeyStoreError {
    fn from(e: bello_crypto::Error) -> Self {
        KeyStoreError::Crypto(e)
    }
}

/// Which key a wrapped blob holds. The purpose fixes the protection class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Purpose {
    ContentSigning = 1,
    Kem = 2,
    LogSigning = 3,
}

impl Purpose {
    fn class(self) -> ProtectionClass {
        match self {
            Purpose::ContentSigning | Purpose::Kem => ProtectionClass::Device,
            Purpose::LogSigning => ProtectionClass::Admin,
        }
    }
}

/// Label at the start of every plaintext handed to the wrapper.
const BLOB_LABEL: &[u8] = b"bello/keyblob/v1";
/// `label || 0x00 || u8(purpose) || space id (16) || secret (32)`.
const BLOB_PLAINTEXT_LEN: usize = BLOB_LABEL.len() + 1 + 1 + 16 + 32;

/// Format version of a [`WrappedSpaceKeys`] record.
const RECORD_VERSION: u8 = 1;
/// Flag bit: the record holds a log signing key.
const FLAG_LOG_SIGNING: u8 = 0x01;
/// Upper bound on one wrapped blob. Platform wrappers add at most a few
/// hundred bytes (an ECIES ephemeral key, an IV and a tag) to 66 bytes.
const MAX_WRAPPED_LEN: usize = 4096;

/// The plaintext handed to the wrapper: the secret, bound to its purpose and
/// space, so a blob can't be loaded as another key or in another space.
fn blob_plaintext(purpose: Purpose, space_id: &SpaceId, secret: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(BLOB_PLAINTEXT_LEN));
    out.extend_from_slice(BLOB_LABEL);
    out.push(0x00);
    out.push(purpose as u8);
    out.extend_from_slice(&space_id.0);
    out.extend_from_slice(secret);
    out
}

fn wrap_secret(
    wrapper: &dyn KeyWrapper,
    purpose: Purpose,
    space_id: &SpaceId,
    secret: &[u8; 32],
) -> Result<Vec<u8>, KeyStoreError> {
    let class = purpose.class();
    let plaintext = blob_plaintext(purpose, space_id, secret);
    let wrapped = wrapper.wrap(class.key_name(), class, &plaintext)?;
    if wrapped.is_empty() || wrapped.len() > MAX_WRAPPED_LEN {
        return Err(KeyWrapperError::Failed {
            reason: "wrapper returned a blob of unexpected size".into(),
        }
        .into());
    }
    Ok(wrapped)
}

fn unwrap_secret(
    wrapper: &dyn KeyWrapper,
    purpose: Purpose,
    space_id: &SpaceId,
    wrapped: &[u8],
) -> Result<Zeroizing<[u8; 32]>, KeyStoreError> {
    let class = purpose.class();
    let plaintext = wrapper.unwrap(class.key_name(), class, wrapped)?;
    if plaintext.len() != BLOB_PLAINTEXT_LEN {
        return Err(KeyStoreError::WrongKey);
    }
    let (header, secret) = plaintext.split_at(BLOB_PLAINTEXT_LEN - 32);
    let mut expected = Vec::with_capacity(header.len());
    expected.extend_from_slice(BLOB_LABEL);
    expected.push(0x00);
    expected.push(purpose as u8);
    expected.extend_from_slice(&space_id.0);
    if header != expected.as_slice() {
        return Err(KeyStoreError::WrongKey);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(secret);
    Ok(out)
}

/// A device's secret keys for one space, freshly generated.
///
/// See "Device keys" in `docs/design/encryption.md`. Every space gets
/// unrelated keys, so the server can't link spaces through key material.
#[derive(Debug)]
pub struct SpaceKeys {
    space_id: SpaceId,
    content_signing: SigningKey,
    kem: KemPrivateKey,
    log_signing: Option<SigningKey>,
}

impl SpaceKeys {
    /// Generates a new content signing key and KEM key for `space_id`, and a
    /// log signing key if `with_log_signing_key` is set. Only author devices
    /// have a log signing key; device-only members don't.
    pub fn generate(space_id: SpaceId, with_log_signing_key: bool) -> Result<Self, KeyStoreError> {
        let content_signing = SigningKey::generate()?;
        let (kem, _public) = hpke::generate_key_pair()?;
        let log_signing = if with_log_signing_key {
            Some(SigningKey::generate()?)
        } else {
            None
        };
        Ok(Self {
            space_id,
            content_signing,
            kem,
            log_signing,
        })
    }

    /// The space these keys belong to.
    pub fn space_id(&self) -> &SpaceId {
        &self.space_id
    }

    /// The content signing key.
    pub fn content_signing_key(&self) -> &SigningKey {
        &self.content_signing
    }

    /// The KEM private key.
    pub fn kem_key(&self) -> &KemPrivateKey {
        &self.kem
    }

    /// The log signing key, if this device has one.
    pub fn log_signing_key(&self) -> Option<&SigningKey> {
        self.log_signing.as_ref()
    }

    /// Wraps each key under its protection class: the content signing key
    /// and KEM key under [`ProtectionClass::Device`], the log signing key
    /// under [`ProtectionClass::Admin`]. On some platforms wrapping under the
    /// admin class already asks the person to verify.
    pub fn wrap(&self, wrapper: &dyn KeyWrapper) -> Result<WrappedSpaceKeys, KeyStoreError> {
        let content_signing = wrap_secret(
            wrapper,
            Purpose::ContentSigning,
            &self.space_id,
            &self.content_signing.to_secret_bytes(),
        )?;
        let kem = wrap_secret(
            wrapper,
            Purpose::Kem,
            &self.space_id,
            &self.kem.to_secret_bytes(),
        )?;
        let log_signing = match &self.log_signing {
            Some(key) => Some(wrap_secret(
                wrapper,
                Purpose::LogSigning,
                &self.space_id,
                &key.to_secret_bytes(),
            )?),
            None => None,
        };
        Ok(WrappedSpaceKeys {
            space_id: self.space_id,
            content_signing,
            kem,
            log_signing,
        })
    }
}

/// The device-class keys for one space, unwrapped for use: everything a
/// device needs to read, speak, edit and connect, with no prompt.
#[derive(Debug)]
pub struct SpaceDeviceKeys {
    space_id: SpaceId,
    content_signing: SigningKey,
    kem: KemPrivateKey,
}

impl SpaceDeviceKeys {
    /// The space these keys belong to.
    pub fn space_id(&self) -> &SpaceId {
        &self.space_id
    }

    /// The content signing key.
    pub fn content_signing_key(&self) -> &SigningKey {
        &self.content_signing
    }

    /// The KEM private key.
    pub fn kem_key(&self) -> &KemPrivateKey {
        &self.kem
    }
}

/// A device's keys for one space as stored: each key wrapped by the
/// platform under its protection class.
///
/// The record holds no plaintext secrets, so the app may write
/// [`to_bytes`](Self::to_bytes) to a file. That file must be excluded from
/// backups and device transfer; a restored copy can't be unwrapped anyway,
/// because the platform wrapping key doesn't travel.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedSpaceKeys {
    space_id: SpaceId,
    content_signing: Vec<u8>,
    kem: Vec<u8>,
    log_signing: Option<Vec<u8>>,
}

impl fmt::Debug for WrappedSpaceKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedSpaceKeys")
            .field("space_id", &self.space_id)
            .field("has_log_signing_key", &self.has_log_signing_key())
            .finish_non_exhaustive()
    }
}

impl WrappedSpaceKeys {
    /// The space the record says these keys belong to. The record itself is
    /// not authenticated: this is only confirmed once a blob unwraps, because
    /// the core checks the space id bound inside each blob.
    pub fn space_id(&self) -> &SpaceId {
        &self.space_id
    }

    /// Whether the record holds a log signing key.
    pub fn has_log_signing_key(&self) -> bool {
        self.log_signing.is_some()
    }

    /// Unwraps the content signing key and the KEM key. These are in the
    /// device class, so this never prompts and never touches the admin
    /// class.
    pub fn unwrap_device_keys(
        &self,
        wrapper: &dyn KeyWrapper,
    ) -> Result<SpaceDeviceKeys, KeyStoreError> {
        let content_signing = unwrap_secret(
            wrapper,
            Purpose::ContentSigning,
            &self.space_id,
            &self.content_signing,
        )?;
        let kem = unwrap_secret(wrapper, Purpose::Kem, &self.space_id, &self.kem)?;
        Ok(SpaceDeviceKeys {
            space_id: self.space_id,
            content_signing: SigningKey::from_secret_bytes(&content_signing),
            kem: KemPrivateKey::from_secret_bytes(&kem),
        })
    }

    /// Unwraps the log signing key. It is in the admin class, so each call
    /// asks the person to verify. Call it for each membership change and drop
    /// the key afterwards, rather than keeping it loaded.
    pub fn unwrap_log_signing_key(
        &self,
        wrapper: &dyn KeyWrapper,
    ) -> Result<SigningKey, KeyStoreError> {
        let wrapped = self
            .log_signing
            .as_deref()
            .ok_or(KeyStoreError::NoLogSigningKey)?;
        let seed = unwrap_secret(wrapper, Purpose::LogSigning, &self.space_id, wrapped)?;
        Ok(SigningKey::from_secret_bytes(&seed))
    }

    /// Encodes the record for storage on this device:
    ///
    /// `u8(version = 1) || space id (16) || u8(flags) || blob(content signing)
    /// || blob(KEM) || [blob(log signing)]`, where `blob(x)` is
    /// `u32(len(x)) || x` (big-endian) and flag bit `0x01` means the log
    /// signing blob is present. Version 1 implies the wrapping key names
    /// `bello.device.v1` and `bello.admin.v1`; a new key name needs a new
    /// version. See section 4.6 of the wire format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(RECORD_VERSION);
        out.extend_from_slice(&self.space_id.0);
        out.push(if self.log_signing.is_some() {
            FLAG_LOG_SIGNING
        } else {
            0
        });
        let blobs = [Some(&self.content_signing), Some(&self.kem)]
            .into_iter()
            .chain([self.log_signing.as_ref()])
            .flatten();
        for blob in blobs {
            // Blobs are at most MAX_WRAPPED_LEN bytes, checked when wrapped
            // and when parsed.
            out.extend_from_slice(&(blob.len() as u32).to_be_bytes());
            out.extend_from_slice(blob);
        }
        out
    }

    /// Parses a record made by [`to_bytes`](Self::to_bytes). It only checks
    /// the format; whether the blobs are genuine is known when they unwrap.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyStoreError> {
        let mut reader = Reader(bytes);
        if reader.take(1)? != [RECORD_VERSION] {
            return Err(KeyStoreError::MalformedRecord);
        }
        let space_id = SpaceId(
            reader
                .take(16)?
                .try_into()
                .map_err(|_| KeyStoreError::MalformedRecord)?,
        );
        let flags = reader.take(1)?[0];
        if flags & !FLAG_LOG_SIGNING != 0 {
            return Err(KeyStoreError::MalformedRecord);
        }
        let content_signing = reader.blob()?;
        let kem = reader.blob()?;
        let log_signing = if flags & FLAG_LOG_SIGNING != 0 {
            Some(reader.blob()?)
        } else {
            None
        };
        if !reader.0.is_empty() {
            return Err(KeyStoreError::MalformedRecord);
        }
        Ok(Self {
            space_id,
            content_signing,
            kem,
            log_signing,
        })
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], KeyStoreError> {
        if self.0.len() < n {
            return Err(KeyStoreError::MalformedRecord);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn blob(&mut self) -> Result<Vec<u8>, KeyStoreError> {
        let len_bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| KeyStoreError::MalformedRecord)?;
        let len = u32::from_be_bytes(len_bytes) as usize;
        if len == 0 || len > MAX_WRAPPED_LEN {
            return Err(KeyStoreError::MalformedRecord);
        }
        Ok(self.take(len)?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::insecure::{FileKeyWrapper, MemoryKeyWrapper};
    use bello_crypto::sign::SignedPayload;

    const SPACE: SpaceId = SpaceId([0x5a; 16]);
    const OTHER_SPACE: SpaceId = SpaceId([0xa5; 16]);

    fn assert_same_signing_key(a: &SigningKey, b: &SigningKey) {
        assert_eq!(a.verifying_key().to_bytes(), b.verifying_key().to_bytes());
        // And it signs: a key loaded from storage must be usable.
        let payload = SignedPayload::Log {
            header_hash: [7; 32],
        };
        b.verifying_key()
            .verify(&payload, &a.sign(&payload))
            .unwrap();
    }

    fn assert_same_kem_key(a: &KemPrivateKey, b: &KemPrivateKey) {
        assert_eq!(a.public_key().unwrap(), b.public_key().unwrap());
    }

    #[test]
    fn round_trip_through_storage_bytes() {
        let wrapper = MemoryKeyWrapper::new();
        let keys = SpaceKeys::generate(SPACE, true).unwrap();
        let stored = keys.wrap(&wrapper).unwrap().to_bytes();

        let loaded = WrappedSpaceKeys::from_bytes(&stored).unwrap();
        assert_eq!(loaded.space_id(), &SPACE);
        assert!(loaded.has_log_signing_key());

        let device = loaded.unwrap_device_keys(&wrapper).unwrap();
        assert_eq!(device.space_id(), &SPACE);
        assert_same_signing_key(keys.content_signing_key(), device.content_signing_key());
        assert_same_kem_key(keys.kem_key(), device.kem_key());

        let log = loaded.unwrap_log_signing_key(&wrapper).unwrap();
        assert_same_signing_key(keys.log_signing_key().unwrap(), &log);
    }

    #[test]
    fn round_trip_through_file_wrapper_across_instances() {
        let dir = crate::keys::insecure::tests::TempDir::new();
        let keys = SpaceKeys::generate(SPACE, true).unwrap();
        let stored = keys
            .wrap(&FileKeyWrapper::new(dir.path()).unwrap())
            .unwrap()
            .to_bytes();

        // A new wrapper over the same directory, as after an app restart.
        let wrapper = FileKeyWrapper::new(dir.path()).unwrap();
        let loaded = WrappedSpaceKeys::from_bytes(&stored).unwrap();
        let device = loaded.unwrap_device_keys(&wrapper).unwrap();
        assert_same_signing_key(keys.content_signing_key(), device.content_signing_key());
        assert_same_kem_key(keys.kem_key(), device.kem_key());
        let log = loaded.unwrap_log_signing_key(&wrapper).unwrap();
        assert_same_signing_key(keys.log_signing_key().unwrap(), &log);
    }

    #[test]
    fn keys_use_the_right_class() {
        let wrapper = MemoryKeyWrapper::new();
        let wrapped = SpaceKeys::generate(SPACE, true)
            .unwrap()
            .wrap(&wrapper)
            .unwrap();
        assert_eq!(wrapper.calls(ProtectionClass::Device), 2);
        assert_eq!(wrapper.calls(ProtectionClass::Admin), 1);

        wrapped.unwrap_device_keys(&wrapper).unwrap();
        assert_eq!(wrapper.calls(ProtectionClass::Device), 4);
        assert_eq!(wrapper.calls(ProtectionClass::Admin), 1);

        wrapped.unwrap_log_signing_key(&wrapper).unwrap();
        assert_eq!(wrapper.calls(ProtectionClass::Device), 4);
        assert_eq!(wrapper.calls(ProtectionClass::Admin), 2);
    }

    #[test]
    fn device_keys_load_when_admin_class_is_unavailable() {
        // A communicator's device must speak with no verification at all.
        let wrapper = MemoryKeyWrapper::new();
        let wrapped = SpaceKeys::generate(SPACE, true)
            .unwrap()
            .wrap(&wrapper)
            .unwrap();
        wrapper.set_available(ProtectionClass::Admin, false);
        wrapper.fail_next(ProtectionClass::Admin, KeyWrapperError::UserCancelled);
        wrapped.unwrap_device_keys(&wrapper).unwrap();
        assert_eq!(
            wrapped.unwrap_log_signing_key(&wrapper).unwrap_err(),
            KeyStoreError::Wrapper(KeyWrapperError::UserCancelled)
        );
        assert_eq!(
            wrapped.unwrap_log_signing_key(&wrapper).unwrap_err(),
            KeyStoreError::Wrapper(KeyWrapperError::NotAvailable)
        );
    }

    #[test]
    fn device_only_member_has_no_log_key_and_needs_no_admin_class() {
        let wrapper = MemoryKeyWrapper::new();
        wrapper.set_available(ProtectionClass::Admin, false);
        let keys = SpaceKeys::generate(SPACE, false).unwrap();
        assert!(keys.log_signing_key().is_none());
        let stored = keys.wrap(&wrapper).unwrap().to_bytes();
        let loaded = WrappedSpaceKeys::from_bytes(&stored).unwrap();
        assert!(!loaded.has_log_signing_key());
        loaded.unwrap_device_keys(&wrapper).unwrap();
        assert_eq!(
            loaded.unwrap_log_signing_key(&wrapper).unwrap_err(),
            KeyStoreError::NoLogSigningKey
        );
        assert_eq!(wrapper.calls(ProtectionClass::Admin), 0);
    }

    #[test]
    fn wrapping_an_admin_key_where_admin_is_unavailable_fails() {
        let wrapper = MemoryKeyWrapper::new();
        wrapper.set_available(ProtectionClass::Admin, false);
        let keys = SpaceKeys::generate(SPACE, true).unwrap();
        assert_eq!(
            keys.wrap(&wrapper).unwrap_err(),
            KeyStoreError::Wrapper(KeyWrapperError::NotAvailable)
        );
    }

    #[test]
    fn user_cancel_is_reported_and_a_retry_works() {
        let wrapper = MemoryKeyWrapper::new();
        let wrapped = SpaceKeys::generate(SPACE, true)
            .unwrap()
            .wrap(&wrapper)
            .unwrap();
        wrapper.fail_next(ProtectionClass::Admin, KeyWrapperError::UserCancelled);
        assert_eq!(
            wrapped.unwrap_log_signing_key(&wrapper).unwrap_err(),
            KeyStoreError::Wrapper(KeyWrapperError::UserCancelled)
        );
        wrapped.unwrap_log_signing_key(&wrapper).unwrap();
    }

    #[test]
    fn invalidated_wrapping_key_is_reported() {
        let wrapper = MemoryKeyWrapper::new();
        let wrapped = SpaceKeys::generate(SPACE, true)
            .unwrap()
            .wrap(&wrapper)
            .unwrap();
        wrapper.invalidate(ProtectionClass::Admin);
        // Device keys are unaffected.
        wrapped.unwrap_device_keys(&wrapper).unwrap();
        assert_eq!(
            wrapped.unwrap_log_signing_key(&wrapper).unwrap_err(),
            KeyStoreError::Wrapper(KeyWrapperError::KeyInvalidated)
        );

        wrapper.invalidate(ProtectionClass::Device);
        assert_eq!(
            wrapped.unwrap_device_keys(&wrapper).unwrap_err(),
            KeyStoreError::Wrapper(KeyWrapperError::KeyInvalidated)
        );
    }

    #[test]
    fn keys_restored_onto_another_device_fail_as_invalidated() {
        let wrapped = SpaceKeys::generate(SPACE, true)
            .unwrap()
            .wrap(&MemoryKeyWrapper::new())
            .unwrap();
        let other_device = MemoryKeyWrapper::new();
        assert_eq!(
            wrapped.unwrap_device_keys(&other_device).unwrap_err(),
            KeyStoreError::Wrapper(KeyWrapperError::KeyInvalidated)
        );
    }

    #[test]
    fn other_wrapper_failures_pass_through() {
        let wrapper = MemoryKeyWrapper::new();
        let keys = SpaceKeys::generate(SPACE, false).unwrap();
        let failure = KeyWrapperError::Failed {
            reason: "simulated".into(),
        };
        wrapper.fail_next(ProtectionClass::Device, failure.clone());
        assert_eq!(
            keys.wrap(&wrapper).unwrap_err(),
            KeyStoreError::Wrapper(failure)
        );
    }

    fn with_blobs(
        wrapped: &WrappedSpaceKeys,
        f: impl FnOnce(&mut WrappedSpaceKeys),
    ) -> WrappedSpaceKeys {
        let mut copy = wrapped.clone();
        f(&mut copy);
        copy
    }

    #[test]
    fn swapped_blobs_are_rejected() {
        let wrapper = MemoryKeyWrapper::new();
        let wrapped = SpaceKeys::generate(SPACE, true)
            .unwrap()
            .wrap(&wrapper)
            .unwrap();

        // The KEM blob in the content signing slot: both are device class, so
        // the wrapper unwraps it, and the core's binding catches it.
        let swapped = with_blobs(&wrapped, |w| {
            core::mem::swap(&mut w.content_signing, &mut w.kem);
        });
        assert_eq!(
            swapped.unwrap_device_keys(&wrapper).unwrap_err(),
            KeyStoreError::WrongKey
        );

        // A device-class blob in the admin slot fails at the wrapper, which
        // keeps a separate key per class.
        let swapped = with_blobs(&wrapped, |w| {
            w.log_signing = Some(w.content_signing.clone());
        });
        assert!(matches!(
            swapped.unwrap_log_signing_key(&wrapper).unwrap_err(),
            KeyStoreError::Wrapper(_)
        ));
    }

    #[test]
    fn another_spaces_blob_is_rejected() {
        let wrapper = MemoryKeyWrapper::new();
        let ours = SpaceKeys::generate(SPACE, true)
            .unwrap()
            .wrap(&wrapper)
            .unwrap();
        let theirs = SpaceKeys::generate(OTHER_SPACE, true)
            .unwrap()
            .wrap(&wrapper)
            .unwrap();
        let mixed = with_blobs(&ours, |w| w.kem = theirs.kem.clone());
        assert_eq!(
            mixed.unwrap_device_keys(&wrapper).unwrap_err(),
            KeyStoreError::WrongKey
        );
        let mixed = with_blobs(&ours, |w| w.log_signing = theirs.log_signing.clone());
        assert_eq!(
            mixed.unwrap_log_signing_key(&wrapper).unwrap_err(),
            KeyStoreError::WrongKey
        );

        // Relabelling the record's space id is caught the same way.
        let mut bytes = ours.to_bytes();
        bytes[1..17].copy_from_slice(&OTHER_SPACE.0);
        let relabelled = WrappedSpaceKeys::from_bytes(&bytes).unwrap();
        assert_eq!(
            relabelled.unwrap_device_keys(&wrapper).unwrap_err(),
            KeyStoreError::WrongKey
        );
    }

    #[test]
    fn tampered_blob_fails_to_unwrap() {
        let wrapper = MemoryKeyWrapper::new();
        let wrapped = SpaceKeys::generate(SPACE, false)
            .unwrap()
            .wrap(&wrapper)
            .unwrap();
        let tampered = with_blobs(&wrapped, |w| {
            let last = w.kem.len() - 1;
            w.kem[last] ^= 1;
        });
        assert!(matches!(
            tampered.unwrap_device_keys(&wrapper).unwrap_err(),
            KeyStoreError::Wrapper(KeyWrapperError::Failed { .. })
        ));
    }

    /// A wrapper that returns whatever plaintext it is told to.
    struct Lying(Vec<u8>);

    impl KeyWrapper for Lying {
        fn wrap(&self, _: &str, _: ProtectionClass, _: &[u8]) -> Result<Vec<u8>, KeyWrapperError> {
            Ok(vec![1])
        }

        fn unwrap(
            &self,
            _: &str,
            _: ProtectionClass,
            _: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, KeyWrapperError> {
            Ok(Zeroizing::new(self.0.clone()))
        }
    }

    #[test]
    fn wrong_plaintext_from_the_wrapper_is_rejected() {
        let wrapped = SpaceKeys::generate(SPACE, false)
            .unwrap()
            .wrap(&Lying(Vec::new()))
            .unwrap();
        let good = blob_plaintext(Purpose::ContentSigning, &SPACE, &[3; 32]);
        for bad in [
            Vec::new(),
            good[..good.len() - 1].to_vec(),
            [good.as_slice(), &[0]].concat(),
            {
                let mut v = good.to_vec();
                v[0] ^= 1;
                v
            },
        ] {
            assert_eq!(
                wrapped.unwrap_device_keys(&Lying(bad)).unwrap_err(),
                KeyStoreError::WrongKey
            );
        }
    }

    /// A wrapper that returns blobs of a given size.
    struct FixedSize(usize);

    impl KeyWrapper for FixedSize {
        fn wrap(&self, _: &str, _: ProtectionClass, _: &[u8]) -> Result<Vec<u8>, KeyWrapperError> {
            Ok(vec![0; self.0])
        }

        fn unwrap(
            &self,
            _: &str,
            _: ProtectionClass,
            _: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, KeyWrapperError> {
            Err(KeyWrapperError::NotAvailable)
        }
    }

    #[test]
    fn wrapper_blob_size_is_checked() {
        let keys = SpaceKeys::generate(SPACE, false).unwrap();
        keys.wrap(&FixedSize(MAX_WRAPPED_LEN)).unwrap();
        for size in [0, MAX_WRAPPED_LEN + 1] {
            assert!(matches!(
                keys.wrap(&FixedSize(size)).unwrap_err(),
                KeyStoreError::Wrapper(KeyWrapperError::Failed { .. })
            ));
        }
    }

    #[test]
    fn record_encoding_is_exact() {
        let wrapped = WrappedSpaceKeys {
            space_id: SPACE,
            content_signing: vec![0xc1, 0xc2],
            kem: vec![0xe1],
            log_signing: Some(vec![0x71, 0x72, 0x73]),
        };
        let mut expected = vec![1];
        expected.extend_from_slice(&SPACE.0);
        expected.push(1);
        expected.extend_from_slice(&[0, 0, 0, 2, 0xc1, 0xc2]);
        expected.extend_from_slice(&[0, 0, 0, 1, 0xe1]);
        expected.extend_from_slice(&[0, 0, 0, 3, 0x71, 0x72, 0x73]);
        assert_eq!(wrapped.to_bytes(), expected);
        assert_eq!(WrappedSpaceKeys::from_bytes(&expected).unwrap(), wrapped);

        let no_log = WrappedSpaceKeys {
            log_signing: None,
            ..wrapped.clone()
        };
        let bytes = no_log.to_bytes();
        assert_eq!(bytes[17], 0);
        assert_eq!(WrappedSpaceKeys::from_bytes(&bytes).unwrap(), no_log);
    }

    #[test]
    fn malformed_records_are_rejected() {
        let wrapper = MemoryKeyWrapper::new();
        let good = SpaceKeys::generate(SPACE, true)
            .unwrap()
            .wrap(&wrapper)
            .unwrap()
            .to_bytes();

        // Every truncation.
        for len in 0..good.len() {
            assert_eq!(
                WrappedSpaceKeys::from_bytes(&good[..len]).unwrap_err(),
                KeyStoreError::MalformedRecord,
                "truncated to {len}"
            );
        }
        // Trailing bytes.
        let mut long = good.clone();
        long.push(0);
        assert_eq!(
            WrappedSpaceKeys::from_bytes(&long).unwrap_err(),
            KeyStoreError::MalformedRecord
        );
        // Unknown version and unknown flags.
        for (index, value) in [(0, 2u8), (17, 0x03), (17, 0x80)] {
            let mut bad = good.clone();
            bad[index] = value;
            assert_eq!(
                WrappedSpaceKeys::from_bytes(&bad).unwrap_err(),
                KeyStoreError::MalformedRecord
            );
        }
        // Claiming no log key while one follows leaves trailing bytes.
        let mut bad = good.clone();
        bad[17] = 0;
        assert_eq!(
            WrappedSpaceKeys::from_bytes(&bad).unwrap_err(),
            KeyStoreError::MalformedRecord
        );
        // Zero-length and oversized blobs.
        for len in [0u32, MAX_WRAPPED_LEN as u32 + 1] {
            let mut bad = good[..18].to_vec();
            bad.extend_from_slice(&len.to_be_bytes());
            bad.extend(core::iter::repeat_n(0, len as usize));
            assert_eq!(
                WrappedSpaceKeys::from_bytes(&bad).unwrap_err(),
                KeyStoreError::MalformedRecord
            );
        }
    }

    #[test]
    fn locked_device_is_reported_as_temporary() {
        let wrapper = MemoryKeyWrapper::new();
        let wrapped = SpaceKeys::generate(SPACE, false)
            .unwrap()
            .wrap(&wrapper)
            .unwrap();
        wrapper.fail_next(ProtectionClass::Device, KeyWrapperError::Locked);
        assert_eq!(
            wrapped.unwrap_device_keys(&wrapper).unwrap_err(),
            KeyStoreError::Wrapper(KeyWrapperError::Locked)
        );
        // After the person unlocks the device, the same record loads.
        wrapped.unwrap_device_keys(&wrapper).unwrap();
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn debug_output_of_secret_keys_is_redacted() {
        let wrapper = MemoryKeyWrapper::new();
        let keys = SpaceKeys::generate(SPACE, true).unwrap();
        let device = keys
            .wrap(&wrapper)
            .unwrap()
            .unwrap_device_keys(&wrapper)
            .unwrap();
        let secrets = [
            keys.content_signing_key().to_secret_bytes(),
            keys.kem_key().to_secret_bytes(),
            keys.log_signing_key().unwrap().to_secret_bytes(),
        ];
        for text in [format!("{keys:?}"), format!("{device:?}")] {
            assert!(text.contains("KemPrivateKey(redacted)"), "{text}");
            for secret in &secrets {
                let secret = secret.as_slice();
                assert!(!text.contains(&hex(secret)), "{text}");
                assert!(!text.contains(&format!("{secret:?}")), "{text}");
            }
        }
    }

    #[test]
    fn debug_output_shows_no_blobs() {
        let wrapper = MemoryKeyWrapper::new();
        let wrapped = SpaceKeys::generate(SPACE, true)
            .unwrap()
            .wrap(&wrapper)
            .unwrap();
        let text = format!("{wrapped:?}");
        assert!(text.contains("has_log_signing_key: true"));
        assert!(!text.contains("content_signing"));
    }
}
