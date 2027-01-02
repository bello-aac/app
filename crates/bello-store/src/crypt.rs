// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The local storage key and the sealing of records (encryption wire
//! format section 4.6).
//!
//! **Key record.** The plaintext handed to the platform [`KeyWrapper`]
//! (device class, key name `bello.device.v1`) is
//! `bello/local-key/v1 || 0x00 || space id (16) || key (32)`, 67 bytes. The
//! store keeps the returned blob, 1 to 4096 bytes, in its `meta` row. The
//! core checks the whole header after unwrapping, so a blob from another
//! space's store is refused ([`StoreError::WrongSpace`]).
//!
//! **Records.** A record in table `t` with natural key `k` and, for grouped
//! tables, group key `g` is stored as:
//!
//! - `id = bello/local-index/v1(key, t, role 1, k)` and
//!   `grp = bello/local-index/v1(key, t, role 2, g)`, 16 bytes each, so the
//!   database never holds a natural key in the clear;
//! - a fresh random 24-byte nonce;
//! - `ct = XChaCha20-Poly1305(bello/local/v1(key, t, id), nonce, aad,
//!   pad(plaintext))` with `aad = bello/local-record/v1 || 0x00 ||
//!   space id (16) || u16(t) || id (16) || u8(has group) || [grp (16)]`
//!   and `plaintext = u8(1) || bytes(k) || u8(has group) || [bytes(g)] ||
//!   value`, padded with Padmé (section 3.1).
//!
//! The per-record key and the associated data bind a ciphertext to its
//! table, row and group, so a record copied to another row, table, group or
//! store fails to open. The natural keys inside the plaintext let the store
//! list a table and re-encrypt everything under a new key.

use bello_core::keys::{KeyWrapper, ProtectionClass};
use bello_crypto::SpaceId;
use bello_crypto::aead::{FreshNonce, NONCE_LEN};
use bello_crypto::kdf::{IndexRole, LocalStorageKey, local_index, local_record_key};
use bello_crypto::padding;
use zeroize::Zeroizing;

use crate::codec::{Reader, Writer};
use crate::error::{Result, StoreError};

const KEY_LABEL: &[u8] = b"bello/local-key/v1";
const RECORD_LABEL: &[u8] = b"bello/local-record/v1";
const RECORD_FORMAT: u8 = 1;
/// `label || 0x00 || space id (16) || key (32)`.
const KEY_PLAINTEXT_LEN: usize = KEY_LABEL.len() + 1 + 16 + 32;
/// The largest wrapped key blob accepted, as for the per-space key record.
pub(crate) const MAX_KEY_BLOB: usize = 4096;
/// The table id reserved for the insecure test key wrappers.
pub(crate) const RESERVED_TABLE: u16 = 0xFFFF;

/// The local storage key of one store, with the space it belongs to.
pub(crate) struct StoreKey {
    key: LocalStorageKey,
    space: SpaceId,
}

/// A sealed record as stored.
pub(crate) struct Sealed {
    pub(crate) id: [u8; 16],
    pub(crate) grp: Option<[u8; 16]>,
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) ct: Vec<u8>,
}

/// An opened record.
pub(crate) struct Opened {
    pub(crate) key: Zeroizing<Vec<u8>>,
    pub(crate) group: Option<Zeroizing<Vec<u8>>>,
    pub(crate) value: Zeroizing<Vec<u8>>,
}

fn key_plaintext(space: &SpaceId, key: &LocalStorageKey) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(KEY_PLAINTEXT_LEN));
    out.extend_from_slice(KEY_LABEL);
    out.push(0x00);
    out.extend_from_slice(&space.0);
    out.extend_from_slice(key.expose_secret());
    out
}

impl StoreKey {
    /// A fresh random key for `space`.
    pub(crate) fn generate(space: SpaceId) -> Result<Self> {
        Ok(Self {
            key: LocalStorageKey::generate()?,
            space,
        })
    }

    /// Wraps the key under the device class.
    pub(crate) fn wrap(&self, wrapper: &dyn KeyWrapper) -> Result<Vec<u8>> {
        let class = ProtectionClass::Device;
        let blob = wrapper.wrap(
            class.key_name(),
            class,
            &key_plaintext(&self.space, &self.key),
        )?;
        if blob.is_empty() || blob.len() > MAX_KEY_BLOB {
            return Err(StoreError::Wrapper(
                bello_core::keys::KeyWrapperError::Failed {
                    reason: "wrapper returned a blob of unexpected size".into(),
                },
            ));
        }
        Ok(blob)
    }

    /// Unwraps a key blob and checks it is `space`'s local storage key.
    pub(crate) fn unwrap(wrapper: &dyn KeyWrapper, space: SpaceId, blob: &[u8]) -> Result<Self> {
        if blob.is_empty() || blob.len() > MAX_KEY_BLOB {
            return Err(StoreError::Malformed("local storage key blob size"));
        }
        let class = ProtectionClass::Device;
        let plaintext = wrapper.unwrap(class.key_name(), class, blob)?;
        if plaintext.len() != KEY_PLAINTEXT_LEN
            || !plaintext.starts_with(KEY_LABEL)
            || plaintext[KEY_LABEL.len()] != 0x00
        {
            return Err(StoreError::WrongSpace);
        }
        let rest = &plaintext[KEY_LABEL.len() + 1..];
        if rest[..16] != space.0 {
            return Err(StoreError::WrongSpace);
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(&rest[16..]);
        Ok(Self {
            key: LocalStorageKey::from_secret_bytes(&secret),
            space,
        })
    }

    pub(crate) fn space(&self) -> SpaceId {
        self.space
    }

    pub(crate) fn record_id(&self, table: u16, key: &[u8]) -> [u8; 16] {
        local_index(&self.key, table, IndexRole::Record, key)
    }

    pub(crate) fn group_id(&self, table: u16, group: &[u8]) -> [u8; 16] {
        local_index(&self.key, table, IndexRole::Group, group)
    }

    fn aad(&self, table: u16, id: &[u8; 16], grp: Option<&[u8; 16]>) -> Vec<u8> {
        let mut aad = Vec::with_capacity(RECORD_LABEL.len() + 1 + 16 + 2 + 16 + 1 + 16);
        aad.extend_from_slice(RECORD_LABEL);
        aad.push(0x00);
        aad.extend_from_slice(&self.space.0);
        aad.extend_from_slice(&table.to_be_bytes());
        aad.extend_from_slice(id);
        match grp {
            Some(g) => {
                aad.push(1);
                aad.extend_from_slice(g);
            }
            None => aad.push(0),
        }
        aad
    }

    /// Seals a record.
    pub(crate) fn seal(
        &self,
        table: u16,
        key: &[u8],
        group: Option<&[u8]>,
        value: &[u8],
    ) -> Result<Sealed> {
        assert_ne!(table, RESERVED_TABLE, "table id 0xFFFF is reserved");
        let id = self.record_id(table, key);
        let grp = group.map(|g| self.group_id(table, g));
        let mut w = Writer::new();
        w.u8(RECORD_FORMAT).bytes(key);
        match group {
            Some(g) => w.u8(1).bytes(g),
            None => w.u8(0),
        };
        w.fixed(value);
        let padded = padding::pad(&w.finish())?;
        let nonce = FreshNonce::generate()?;
        let nonce_bytes = *nonce.as_bytes();
        let ct = local_record_key(&self.key, table, &id).seal(
            nonce,
            &self.aad(table, &id, grp.as_ref()),
            &padded,
        )?;
        Ok(Sealed {
            id,
            grp,
            nonce: nonce_bytes,
            ct,
        })
    }

    /// Opens a record read from table `table`.
    pub(crate) fn open(
        &self,
        table: u16,
        id: &[u8; 16],
        grp: Option<&[u8; 16]>,
        nonce: &[u8; NONCE_LEN],
        ct: &[u8],
    ) -> Result<Opened> {
        let padded = local_record_key(&self.key, table, id)
            .open(nonce, &self.aad(table, id, grp), ct)
            .map_err(|_| StoreError::Tampered)?;
        let plaintext = padding::unpad(&padded).map_err(|_| StoreError::Malformed("padding"))?;
        let mut r = Reader::new(plaintext);
        if r.u8()? != RECORD_FORMAT {
            return Err(StoreError::Malformed("record format"));
        }
        let key = Zeroizing::new(r.bytes()?.to_vec());
        let group = match r.u8()? {
            0 => None,
            1 => Some(Zeroizing::new(r.bytes()?.to_vec())),
            _ => return Err(StoreError::Malformed("group flag")),
        };
        // The id and group index must be the ones the natural keys give.
        // The AEAD already binds them; this catches a writer bug.
        if self.record_id(table, &key) != *id
            || group.as_ref().map(|g| self.group_id(table, g)).as_ref() != grp
        {
            return Err(StoreError::Malformed("index does not match the record"));
        }
        let value = Zeroizing::new(r.rest().to_vec());
        Ok(Opened { key, group, value })
    }
}

#[cfg(test)]
impl StoreKey {
    /// The key's bytes, so tests can scan the database for them.
    pub(crate) fn bytes_for_tests(&self) -> [u8; 32] {
        *self.key.expose_secret()
    }
}
