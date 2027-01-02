// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Software [`KeyWrapper`]s for tests and tooling. **NOT for production.**
//!
//! These wrappers hold their wrapping keys in ordinary memory (and, for
//! [`FileKeyWrapper`], in plain files), so anyone who can read the process or
//! the directory can unwrap everything. They never ask for user
//! verification, even for [`ProtectionClass::Admin`]. They exist so the core
//! and tools can run without a Secure Enclave or Android Keystore, and they
//! can simulate the failures real platforms produce: a cancelled prompt, a
//! class that isn't available, and an invalidated wrapping key.
//!
//! They are compiled only for this crate's tests and with the
//! `insecure-test-key-wrappers` feature. App builds must never enable it.
//!
//! Each (key name, class) has one wrapping key: a random 32-byte root and a
//! random 16-byte key id. A blob is `key id (16) || record id (16) || nonce
//! (24) || XChaCha20-Poly1305 ciphertext`, sealed under
//! `bello/local/v1(root, table id 0xFFFF, record id)` with a fresh random
//! record id and nonce. Table id `0xFFFF` is reserved for these wrappers and
//! must never be used by local storage. The associated data is
//! `bello/test-key-wrapper/v1 || 0x00 || u8(class) || key id || record id ||
//! key name`, so a blob doesn't unwrap under another name or class. A blob
//! whose key id isn't the current key for its name and class fails with
//! [`KeyWrapperError::KeyInvalidated`], as a blob restored onto another device
//! would.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use bello_crypto::Zeroizing;
use bello_crypto::aead::{FreshNonce, NONCE_LEN};
use bello_crypto::kdf::{LocalStorageKey, local_record_key};

use super::wrapper::{KeyWrapper, KeyWrapperError, ProtectionClass};

/// The local storage table id reserved for these wrappers.
const TABLE_ID: u16 = 0xFFFF;
const AAD_LABEL: &[u8] = b"bello/test-key-wrapper/v1";
const ID_LEN: usize = 16;
const HEADER_LEN: usize = ID_LEN + ID_LEN + NONCE_LEN;
const KEY_FILE_LEN: usize = ID_LEN + 32;

fn failed(reason: &str) -> KeyWrapperError {
    KeyWrapperError::Failed {
        reason: reason.to_string(),
    }
}

fn random<const N: usize>() -> Result<[u8; N], KeyWrapperError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| failed("random number generator failed"))?;
    Ok(out)
}

fn class_byte(class: ProtectionClass) -> u8 {
    match class {
        ProtectionClass::Device => 1,
        ProtectionClass::Admin => 2,
    }
}

fn class_suffix(class: ProtectionClass) -> &'static str {
    match class {
        ProtectionClass::Device => "device",
        ProtectionClass::Admin => "admin",
    }
}

/// Key names are 1 to 64 characters from `[A-Za-z0-9._-]`, not starting with
/// a dot, so they are safe as file names and as Keychain or Keystore aliases.
fn check_key_name(name: &str) -> Result<(), KeyWrapperError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(failed("invalid key name"))
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Test helpers: a panic elsewhere shouldn't hide the state.
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A wrapping key: its id and root secret.
struct WrappingKey {
    id: [u8; ID_LEN],
    root: LocalStorageKey,
}

impl WrappingKey {
    fn generate() -> Result<Self, KeyWrapperError> {
        Ok(Self {
            id: random()?,
            root: LocalStorageKey::generate().map_err(|_| failed("key generation failed"))?,
        })
    }
}

/// Where the wrapping keys live.
enum Backend {
    Memory(Mutex<HashMap<(String, ProtectionClass), WrappingKey>>),
    Files(PathBuf),
}

impl Backend {
    fn key_path(dir: &Path, name: &str, class: ProtectionClass) -> PathBuf {
        dir.join(format!("{name}.{}.key", class_suffix(class)))
    }

    /// Runs `f` with the current wrapping key for (`name`, `class`),
    /// creating one first if `create` is set. Without `create`, a missing key
    /// is reported as invalidated.
    fn with_key<T>(
        &self,
        name: &str,
        class: ProtectionClass,
        create: bool,
        f: impl FnOnce(&WrappingKey) -> Result<T, KeyWrapperError>,
    ) -> Result<T, KeyWrapperError> {
        match self {
            Backend::Memory(keys) => {
                let mut keys = lock(keys);
                let slot = (name.to_string(), class);
                if !keys.contains_key(&slot) {
                    if !create {
                        return Err(KeyWrapperError::KeyInvalidated);
                    }
                    keys.insert(slot.clone(), WrappingKey::generate()?);
                }
                f(&keys[&slot])
            }
            Backend::Files(dir) => {
                let path = Self::key_path(dir, name, class);
                let key = match read_key_file(&path)? {
                    Some(key) => key,
                    None if create => create_key_file(&path)?,
                    None => return Err(KeyWrapperError::KeyInvalidated),
                };
                f(&key)
            }
        }
    }

    fn invalidate(&self, class: ProtectionClass) -> io::Result<()> {
        match self {
            Backend::Memory(keys) => {
                lock(keys).retain(|(_, c), _| *c != class);
                Ok(())
            }
            Backend::Files(dir) => {
                let suffix = format!(".{}.key", class_suffix(class));
                for entry in fs::read_dir(dir)? {
                    let entry = entry?;
                    if entry.file_name().to_string_lossy().ends_with(&suffix) {
                        fs::remove_file(entry.path())?;
                    }
                }
                Ok(())
            }
        }
    }
}

fn read_key_file(path: &Path) -> Result<Option<WrappingKey>, KeyWrapperError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(failed("could not read key file")),
    };
    if bytes.len() != KEY_FILE_LEN {
        return Err(failed("key file has the wrong length"));
    }
    let mut id = [0u8; ID_LEN];
    id.copy_from_slice(&bytes[..ID_LEN]);
    let mut root = Zeroizing::new([0u8; 32]);
    root.copy_from_slice(&bytes[ID_LEN..]);
    Ok(Some(WrappingKey {
        id,
        root: LocalStorageKey::from_secret_bytes(&root),
    }))
}

/// Creates the key file for `path` without a window in which another wrapper
/// could read a half-written file: the key is written to a temporary file in
/// the same directory, then hard-linked into place, which fails if the key
/// file already exists.
fn create_key_file(path: &Path) -> Result<WrappingKey, KeyWrapperError> {
    let key = WrappingKey::generate()?;
    let mut contents = Zeroizing::new(Vec::with_capacity(KEY_FILE_LEN));
    contents.extend_from_slice(&key.id);
    contents.extend_from_slice(key.root.expose_secret());

    let suffix: [u8; 8] = random()?;
    let suffix: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let temp = path.with_extension(format!("{suffix}.tmp"));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options
        .open(&temp)
        .and_then(|mut file| file.write_all(&contents).and_then(|()| file.sync_all()));
    if written.is_err() {
        let _ = fs::remove_file(&temp);
        return Err(failed("could not write key file"));
    }
    let linked = fs::hard_link(&temp, path);
    let _ = fs::remove_file(&temp);
    match linked {
        Ok(()) => Ok(key),
        // Another wrapper over the same directory created it first.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            read_key_file(path)?.ok_or_else(|| failed("key file vanished"))
        }
        Err(_) => Err(failed("could not create key file")),
    }
}

/// Simulated platform behaviour, shared by both wrappers.
#[derive(Default)]
struct Simulation {
    next_failure: HashMap<ProtectionClass, KeyWrapperError>,
    unavailable: HashSet<ProtectionClass>,
    calls: HashMap<ProtectionClass, usize>,
}

struct SoftWrapper {
    backend: Backend,
    simulation: Mutex<Simulation>,
}

impl SoftWrapper {
    fn new(backend: Backend) -> Self {
        Self {
            backend,
            simulation: Mutex::new(Simulation::default()),
        }
    }

    /// Counts the call and applies any simulated failure: a one-shot failure
    /// first, then unavailability.
    fn enter(&self, class: ProtectionClass) -> Result<(), KeyWrapperError> {
        let mut simulation = lock(&self.simulation);
        *simulation.calls.entry(class).or_default() += 1;
        if let Some(error) = simulation.next_failure.remove(&class) {
            return Err(error);
        }
        if simulation.unavailable.contains(&class) {
            return Err(KeyWrapperError::NotAvailable);
        }
        Ok(())
    }

    fn aad(class: ProtectionClass, header: &[u8], key_name: &str) -> Vec<u8> {
        let mut aad = Vec::with_capacity(AAD_LABEL.len() + 2 + header.len() + key_name.len());
        aad.extend_from_slice(AAD_LABEL);
        aad.push(0x00);
        aad.push(class_byte(class));
        aad.extend_from_slice(header);
        aad.extend_from_slice(key_name.as_bytes());
        aad
    }

    fn wrap(
        &self,
        key_name: &str,
        class: ProtectionClass,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KeyWrapperError> {
        check_key_name(key_name)?;
        self.enter(class)?;
        self.backend.with_key(key_name, class, true, |key| {
            let record_id: [u8; ID_LEN] = random()?;
            let nonce = FreshNonce::generate().map_err(|_| failed("nonce generation failed"))?;
            let mut blob = Vec::with_capacity(HEADER_LEN + plaintext.len() + 16);
            blob.extend_from_slice(&key.id);
            blob.extend_from_slice(&record_id);
            blob.extend_from_slice(nonce.as_bytes());
            let aad = Self::aad(class, &blob[..ID_LEN * 2], key_name);
            let sealing_key = local_record_key(&key.root, TABLE_ID, &record_id);
            let ciphertext = sealing_key
                .seal(nonce, &aad, plaintext)
                .map_err(|_| failed("encryption failed"))?;
            blob.extend_from_slice(&ciphertext);
            Ok(blob)
        })
    }

    fn unwrap(
        &self,
        key_name: &str,
        class: ProtectionClass,
        wrapped: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyWrapperError> {
        check_key_name(key_name)?;
        self.enter(class)?;
        if wrapped.len() < HEADER_LEN {
            return Err(failed("blob too short"));
        }
        let (ids, rest) = wrapped.split_at(ID_LEN * 2);
        let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
        self.backend.with_key(key_name, class, false, |key| {
            if ids[..ID_LEN] != key.id {
                return Err(KeyWrapperError::KeyInvalidated);
            }
            let mut record_id = [0u8; ID_LEN];
            record_id.copy_from_slice(&ids[ID_LEN..]);
            let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| failed("blob too short"))?;
            let aad = Self::aad(class, ids, key_name);
            local_record_key(&key.root, TABLE_ID, &record_id)
                .open(nonce, &aad, ciphertext)
                .map_err(|_| failed("blob failed authentication"))
        })
    }
}

/// Methods shared by both wrappers for simulating platform failures.
macro_rules! simulation_methods {
    () => {
        /// Makes the next call for `class` (wrap or unwrap) fail with `error`,
        /// once. Use [`KeyWrapperError::UserCancelled`] to simulate a
        /// dismissed prompt, or [`KeyWrapperError::Locked`] a device not yet
        /// unlocked since it started.
        pub fn fail_next(&self, class: ProtectionClass, error: KeyWrapperError) {
            lock(&self.0.simulation).next_failure.insert(class, error);
        }

        /// Makes every call for `class` fail with
        /// [`KeyWrapperError::NotAvailable`] while `available` is false, as on
        /// a device without the hardware or OS support for it.
        pub fn set_available(&self, class: ProtectionClass, available: bool) {
            let mut simulation = lock(&self.0.simulation);
            if available {
                simulation.unavailable.remove(&class);
            } else {
                simulation.unavailable.insert(class);
            }
        }

        /// Deletes every wrapping key of `class`, as when the operating system
        /// permanently invalidates a key. Unwrapping an older blob then fails
        /// with [`KeyWrapperError::KeyInvalidated`]; the next wrap creates a new
        /// key.
        pub fn invalidate(&self, class: ProtectionClass) {
            // Only the file backend can fail here, and these are test helpers.
            self.0
                .backend
                .invalidate(class)
                .expect("could not delete key files");
        }

        /// How many wrap and unwrap calls there have been for `class`,
        /// including failed ones.
        pub fn calls(&self, class: ProtectionClass) -> usize {
            lock(&self.0.simulation)
                .calls
                .get(&class)
                .copied()
                .unwrap_or(0)
        }
    };
}

/// A [`KeyWrapper`] that keeps its wrapping keys in memory. **NOT for
/// production**: see the [module documentation](self).
///
/// Blobs can be unwrapped only by the same instance, as on a real device
/// whose platform keys never leave it.
pub struct MemoryKeyWrapper(SoftWrapper);

impl MemoryKeyWrapper {
    /// A wrapper with no keys yet. Keys are created on first wrap.
    pub fn new() -> Self {
        Self(SoftWrapper::new(Backend::Memory(
            Mutex::new(HashMap::new()),
        )))
    }

    simulation_methods!();
}

impl Default for MemoryKeyWrapper {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyWrapper for MemoryKeyWrapper {
    fn wrap(
        &self,
        key_name: &str,
        class: ProtectionClass,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KeyWrapperError> {
        self.0.wrap(key_name, class, plaintext)
    }

    fn unwrap(
        &self,
        key_name: &str,
        class: ProtectionClass,
        wrapped: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyWrapperError> {
        self.0.unwrap(key_name, class, wrapped)
    }
}

/// A [`KeyWrapper`] that keeps its wrapping keys as plain files in a
/// directory, so blobs survive a restart of a tool or test. **NOT for
/// production**: see the [module documentation](self). The key files are
/// created readable only by their owner on Unix, which is no protection
/// against anything running as the same user.
///
/// Each call reads the key file, so several wrappers over one directory see
/// the same keys.
pub struct FileKeyWrapper(SoftWrapper);

impl FileKeyWrapper {
    /// A wrapper whose keys live in `dir`, which is created if missing.
    pub fn new(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self(SoftWrapper::new(Backend::Files(dir))))
    }

    simulation_methods!();
}

impl KeyWrapper for FileKeyWrapper {
    fn wrap(
        &self,
        key_name: &str,
        class: ProtectionClass,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KeyWrapperError> {
        self.0.wrap(key_name, class, plaintext)
    }

    fn unwrap(
        &self,
        key_name: &str,
        class: ProtectionClass,
        wrapped: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyWrapperError> {
        self.0.unwrap(key_name, class, wrapped)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A directory under the system temporary directory, removed on drop.
    pub(crate) struct TempDir(PathBuf);

    impl TempDir {
        pub(crate) fn new() -> Self {
            let suffix: [u8; 8] = random().unwrap();
            let name: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
            let path = std::env::temp_dir().join(format!("bello-core-test-{name}"));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const NAME: &str = "bello.device.v1";
    const SECRET: &[u8] = b"an invented secret for the test wrapper";

    fn both() -> (MemoryKeyWrapper, FileKeyWrapper, TempDir) {
        let dir = TempDir::new();
        let file = FileKeyWrapper::new(dir.path()).unwrap();
        (MemoryKeyWrapper::new(), file, dir)
    }

    fn for_both(test: impl Fn(&dyn KeyWrapper, &dyn Fn(ProtectionClass))) {
        let (memory, file, _dir) = both();
        test(&memory, &|class| memory.invalidate(class));
        test(&file, &|class| file.invalidate(class));
    }

    #[test]
    fn round_trip_in_both_classes() {
        for_both(|wrapper, _| {
            for class in [ProtectionClass::Device, ProtectionClass::Admin] {
                let blob = wrapper.wrap(NAME, class, SECRET).unwrap();
                assert_eq!(blob.len(), HEADER_LEN + SECRET.len() + 16);
                assert!(!blob.windows(SECRET.len()).any(|w| w == SECRET));
                assert_eq!(
                    wrapper.unwrap(NAME, class, &blob).unwrap().as_slice(),
                    SECRET
                );
            }
        });
    }

    #[test]
    fn wrapping_twice_gives_different_blobs() {
        for_both(|wrapper, _| {
            let a = wrapper.wrap(NAME, ProtectionClass::Device, SECRET).unwrap();
            let b = wrapper.wrap(NAME, ProtectionClass::Device, SECRET).unwrap();
            assert_ne!(a, b);
            // Same wrapping key.
            assert_eq!(a[..ID_LEN], b[..ID_LEN]);
        });
    }

    #[test]
    fn blob_is_bound_to_its_name_and_class() {
        for_both(|wrapper, _| {
            let blob = wrapper.wrap(NAME, ProtectionClass::Device, SECRET).unwrap();
            // The other class has no key yet, then a different key.
            assert_eq!(
                wrapper.unwrap(NAME, ProtectionClass::Admin, &blob),
                Err(KeyWrapperError::KeyInvalidated)
            );
            wrapper.wrap(NAME, ProtectionClass::Admin, SECRET).unwrap();
            assert_eq!(
                wrapper.unwrap(NAME, ProtectionClass::Admin, &blob),
                Err(KeyWrapperError::KeyInvalidated)
            );
            wrapper
                .wrap("bello.other.v1", ProtectionClass::Device, SECRET)
                .unwrap();
            assert_eq!(
                wrapper.unwrap("bello.other.v1", ProtectionClass::Device, &blob),
                Err(KeyWrapperError::KeyInvalidated)
            );
        });
    }

    #[test]
    fn every_byte_of_a_blob_is_authenticated() {
        for_both(|wrapper, _| {
            let blob = wrapper.wrap(NAME, ProtectionClass::Device, SECRET).unwrap();
            for i in 0..blob.len() {
                let mut bad = blob.clone();
                bad[i] ^= 0x01;
                let err = wrapper
                    .unwrap(NAME, ProtectionClass::Device, &bad)
                    .unwrap_err();
                if i < ID_LEN {
                    assert_eq!(err, KeyWrapperError::KeyInvalidated);
                } else {
                    assert!(matches!(err, KeyWrapperError::Failed { .. }), "byte {i}");
                }
            }
            for len in 0..blob.len() {
                assert!(
                    wrapper
                        .unwrap(NAME, ProtectionClass::Device, &blob[..len])
                        .is_err()
                );
            }
        });
    }

    #[test]
    fn invalidation_is_per_class() {
        for_both(|wrapper, invalidate| {
            let device = wrapper.wrap(NAME, ProtectionClass::Device, SECRET).unwrap();
            let admin = wrapper.wrap(NAME, ProtectionClass::Admin, SECRET).unwrap();
            invalidate(ProtectionClass::Admin);
            assert!(
                wrapper
                    .unwrap(NAME, ProtectionClass::Device, &device)
                    .is_ok()
            );
            assert_eq!(
                wrapper.unwrap(NAME, ProtectionClass::Admin, &admin),
                Err(KeyWrapperError::KeyInvalidated)
            );
            // A new key is made for new blobs; old ones stay dead.
            let fresh = wrapper.wrap(NAME, ProtectionClass::Admin, SECRET).unwrap();
            assert!(wrapper.unwrap(NAME, ProtectionClass::Admin, &fresh).is_ok());
            assert_eq!(
                wrapper.unwrap(NAME, ProtectionClass::Admin, &admin),
                Err(KeyWrapperError::KeyInvalidated)
            );
        });
    }

    #[test]
    fn invalid_key_names_are_refused() {
        for_both(|wrapper, _| {
            let long = "a".repeat(65);
            for name in ["", ".hidden", "../escape", "a/b", "space name", &long] {
                assert!(matches!(
                    wrapper.wrap(name, ProtectionClass::Device, SECRET),
                    Err(KeyWrapperError::Failed { .. })
                ));
            }
            wrapper
                .wrap(&"a".repeat(64), ProtectionClass::Device, SECRET)
                .unwrap();
        });
    }

    #[test]
    fn simulated_failures() {
        let wrapper = MemoryKeyWrapper::new();
        let blob = wrapper.wrap(NAME, ProtectionClass::Admin, SECRET).unwrap();

        wrapper.fail_next(ProtectionClass::Admin, KeyWrapperError::UserCancelled);
        // Other class unaffected, and the failure waits for its class.
        wrapper.wrap(NAME, ProtectionClass::Device, SECRET).unwrap();
        assert_eq!(
            wrapper.unwrap(NAME, ProtectionClass::Admin, &blob),
            Err(KeyWrapperError::UserCancelled)
        );
        // One-shot.
        assert!(wrapper.unwrap(NAME, ProtectionClass::Admin, &blob).is_ok());

        wrapper.set_available(ProtectionClass::Admin, false);
        for _ in 0..2 {
            assert_eq!(
                wrapper.unwrap(NAME, ProtectionClass::Admin, &blob),
                Err(KeyWrapperError::NotAvailable)
            );
            assert_eq!(
                wrapper.wrap(NAME, ProtectionClass::Admin, SECRET),
                Err(KeyWrapperError::NotAvailable)
            );
        }
        wrapper.set_available(ProtectionClass::Admin, true);
        assert!(wrapper.unwrap(NAME, ProtectionClass::Admin, &blob).is_ok());

        assert_eq!(wrapper.calls(ProtectionClass::Admin), 8);
        assert_eq!(wrapper.calls(ProtectionClass::Device), 1);
    }

    #[test]
    fn file_keys_persist_and_are_private() {
        let dir = TempDir::new();
        let blob = FileKeyWrapper::new(dir.path())
            .unwrap()
            .wrap(NAME, ProtectionClass::Device, SECRET)
            .unwrap();
        let reopened = FileKeyWrapper::new(dir.path()).unwrap();
        assert_eq!(
            reopened
                .unwrap(NAME, ProtectionClass::Device, &blob)
                .unwrap()
                .as_slice(),
            SECRET
        );

        let path = dir.path().join("bello.device.v1.device.key");
        assert_eq!(fs::read(&path).unwrap().len(), KEY_FILE_LEN);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // A corrupt key file is a failure, not an invalidation.
        fs::write(&path, [0u8; 3]).unwrap();
        assert!(matches!(
            reopened.unwrap(NAME, ProtectionClass::Device, &blob),
            Err(KeyWrapperError::Failed { .. })
        ));
    }

    #[test]
    fn concurrent_first_use_creates_one_key() {
        let dir = TempDir::new();
        let blobs: Vec<Vec<u8>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let path = dir.path();
                    scope.spawn(move || {
                        FileKeyWrapper::new(path)
                            .unwrap()
                            .wrap(NAME, ProtectionClass::Device, SECRET)
                            .unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let wrapper = FileKeyWrapper::new(dir.path()).unwrap();
        for blob in &blobs {
            assert_eq!(blob[..ID_LEN], blobs[0][..ID_LEN]);
            assert!(wrapper.unwrap(NAME, ProtectionClass::Device, blob).is_ok());
        }
        // Only the key file is left: no temporary files.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn simulated_locked_device_is_temporary() {
        let wrapper = MemoryKeyWrapper::new();
        let blob = wrapper.wrap(NAME, ProtectionClass::Device, SECRET).unwrap();
        wrapper.fail_next(ProtectionClass::Device, KeyWrapperError::Locked);
        assert_eq!(
            wrapper.unwrap(NAME, ProtectionClass::Device, &blob),
            Err(KeyWrapperError::Locked)
        );
        assert!(wrapper.unwrap(NAME, ProtectionClass::Device, &blob).is_ok());
    }

    #[test]
    fn memory_blobs_do_not_unwrap_in_another_instance() {
        let blob = MemoryKeyWrapper::new()
            .wrap(NAME, ProtectionClass::Device, SECRET)
            .unwrap();
        assert_eq!(
            MemoryKeyWrapper::new().unwrap(NAME, ProtectionClass::Device, &blob),
            Err(KeyWrapperError::KeyInvalidated)
        );
    }
}
