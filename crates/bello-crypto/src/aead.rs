// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! XChaCha20-Poly1305 with random 192-bit nonces.
//!
//! Used for envelopes, log entry bodies, invitation messages and local
//! records. With random 192-bit nonces the chance of any nonce collision stays
//! below 2^-64 even after 2^64 messages under one key.
//!
//! Callers can't choose nonces. [`FreshNonce::generate`] draws one from the
//! operating system, the caller may read it (to put it in a header that is
//! then used as associated data), and [`AeadKey::seal`] consumes it, so the
//! same nonce can't be used for two seals.

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, AeadInOut, KeyInit, Payload};
use zeroize::Zeroizing;

use crate::Error;
use crate::secret::secret_type;

/// Length of an XChaCha20-Poly1305 nonce in bytes.
pub const NONCE_LEN: usize = 24;

/// Length of the Poly1305 tag appended to every ciphertext.
pub const TAG_LEN: usize = 16;

secret_type!(
    /// A 256-bit XChaCha20-Poly1305 key.
    ///
    /// Keys come from the [HKDF label registry](crate::kdf) or from
    /// [`AeadKey::generate`]. They can't be exported as bytes.
    AeadKey
);

/// A nonce drawn from the operating system's random number generator, not
/// yet used.
///
/// It is neither `Clone` nor `Copy`; sealing consumes it.
#[derive(Debug)]
pub struct FreshNonce([u8; NONCE_LEN]);

impl FreshNonce {
    /// Draws a random 192-bit nonce.
    pub fn generate() -> Result<Self, Error> {
        let mut nonce = [0u8; NONCE_LEN];
        crate::rng::fill(&mut nonce)?;
        Ok(Self(nonce))
    }

    /// A caller-chosen nonce, only for generating known-answer vectors.
    #[cfg(feature = "known-answer-tests")]
    pub fn fixed_for_known_answer_tests(bytes: [u8; NONCE_LEN]) -> Self {
        Self(bytes)
    }

    /// The nonce's bytes, to be stored or sent beside the ciphertext.
    pub fn as_bytes(&self) -> &[u8; NONCE_LEN] {
        &self.0
    }
}

impl AeadKey {
    /// Encrypts `plaintext` with associated data `aad`, consuming `nonce`.
    ///
    /// Returns the ciphertext followed by the 16-byte tag. The nonce is not
    /// included; read it with [`FreshNonce::as_bytes`] before sealing.
    pub fn seal(&self, nonce: FreshNonce, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        self.seal_with_nonce(&nonce.0, aad, plaintext)
    }

    /// Decrypts and authenticates `ciphertext` (ciphertext followed by tag).
    pub fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        if ciphertext.len() < TAG_LEN {
            return Err(Error::Decryption);
        }
        let mut buffer = Zeroizing::new(ciphertext.to_vec());
        self.cipher()
            .decrypt_in_place(nonce.into(), aad, &mut *buffer)
            .map_err(|_| Error::Decryption)?;
        Ok(buffer)
    }

    /// Seals with a caller-chosen nonce. Only the public `seal` (with a fresh
    /// random nonce) and known-answer tests call this.
    pub(crate) fn seal_with_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.cipher()
            .encrypt(
                nonce.into(),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| Error::InvalidInput)
    }

    /// The key's bytes, only for writing known-answer vectors.
    #[cfg(feature = "known-answer-tests")]
    pub fn bytes_for_known_answer_tests(&self) -> [u8; 32] {
        self.0
    }

    pub(crate) fn from_derived(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(*bytes)
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&self.0).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{hex, load};

    #[test]
    fn xchacha20poly1305_known_answer() {
        let file = load(include_str!("../tests/vectors/xchacha20poly1305.json"));
        for v in file["vectors"].as_array().unwrap() {
            let key = AeadKey::from_derived(Zeroizing::new(hex(&v["key"]).try_into().unwrap()));
            let nonce: [u8; NONCE_LEN] = hex(&v["nonce"]).try_into().unwrap();
            let aad = hex(&v["aad"]);
            let plaintext = hex(&v["plaintext"]);
            let mut expected = hex(&v["ciphertext"]);
            expected.extend(hex(&v["tag"]));

            let sealed = key.seal_with_nonce(&nonce, &aad, &plaintext).unwrap();
            assert_eq!(sealed, expected, "{}", v["name"]);
            let opened = key.open(&nonce, &aad, &sealed).unwrap();
            assert_eq!(opened.as_slice(), plaintext.as_slice());
        }
    }
}
