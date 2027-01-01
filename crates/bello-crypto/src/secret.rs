// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A macro for 32-byte secret types that zeroize on drop.

/// Defines a 32-byte secret type.
///
/// The type zeroizes on drop, has a redacting `Debug`, no `Clone`, no
/// `PartialEq` and no `Display`. `generate` draws it from the operating
/// system's random number generator.
///
/// With `storable`, the type also gets `from_secret_bytes` and
/// `expose_secret`, for the few secrets that must be stored or carried inside
/// encrypted data (an epoch key inside a wrap, a media key inside a document).
/// Those bytes must never cross the UniFFI boundary.
macro_rules! secret_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
        pub struct $name([u8; 32]);

        impl $name {
            /// Generates a fresh random value.
            pub fn generate() -> Result<Self, $crate::Error> {
                let mut key = Self([0u8; 32]);
                $crate::rng::fill(&mut key.0)?;
                Ok(key)
            }

            #[allow(dead_code)]
            pub(crate) fn secret_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "(redacted)"))
            }
        }
    };
    ($(#[$meta:meta])* $name:ident, storable) => {
        secret_type!($(#[$meta])* $name);

        impl $name {
            /// Rebuilds the secret from its 32 bytes, for example after
            /// unwrapping or decrypting it. The caller should zeroize its own
            /// copy.
            pub fn from_secret_bytes(bytes: &[u8; 32]) -> Self {
                Self(*bytes)
            }

            /// The secret's 32 bytes, for sealing it inside other encrypted
            /// data or storage. Never pass these across the UniFFI boundary.
            pub fn expose_secret(&self) -> &[u8; 32] {
                &self.0
            }
        }
    };
}

pub(crate) use secret_type;
