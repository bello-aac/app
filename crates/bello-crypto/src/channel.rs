// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The pairing channel (wire format section 8.4).
//!
//! After the HPKE first message, the two pairing devices talk over
//! ChaCha20-Poly1305 under the two exported channel keys: the scanning
//! device seals with `bello/pairing/s2d/v1` and the displaying device with
//! `bello/pairing/reply/v1`. Each direction numbers its messages from 0, and
//! the nonce of message n is `0x00000000 || u64(n)`; the associated data is
//! the rendezvous id.
//!
//! [`PairingChannel`] owns both counters, so callers can't choose a nonce,
//! reuse one, or open messages out of order: a message that fails to open
//! doesn't advance the receiving counter, and a replayed or reordered
//! message fails.

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use zeroize::Zeroizing;

use crate::Error;
use crate::hpke::{ChannelKey, PairingChannelKeys};

/// Length of the Poly1305 tag on every channel message.
pub const TAG_LEN: usize = 16;

/// Which end of the pairing channel this device is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingSide {
    /// The device that scanned the QR code, or typed the code: it sent the
    /// HPKE first message.
    Scanner,
    /// The device that showed the QR code or the code.
    Displayer,
}

struct Direction {
    key: ChannelKey,
    next: u64,
}

impl Direction {
    fn nonce(&self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.next.to_be_bytes());
        nonce
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(self.key.bytes().into())
    }
}

/// Both directions of one pairing channel, with their message counters.
pub struct PairingChannel {
    send: Direction,
    receive: Direction,
    rendezvous_id: [u8; 16],
}

impl core::fmt::Debug for PairingChannel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PairingChannel")
            .field("sent", &self.send.next)
            .field("received", &self.receive.next)
            .finish_non_exhaustive()
    }
}

impl PairingChannel {
    /// The channel for `side`, from the keys [`crate::hpke::pairing_seal`]
    /// or [`crate::hpke::pairing_open`] returned.
    pub fn new(keys: PairingChannelKeys, side: PairingSide, rendezvous_id: &[u8; 16]) -> Self {
        let PairingChannelKeys {
            scanner_to_displayer,
            reply,
        } = keys;
        let (send, receive) = match side {
            PairingSide::Scanner => (scanner_to_displayer, reply),
            PairingSide::Displayer => (reply, scanner_to_displayer),
        };
        Self {
            send: Direction { key: send, next: 0 },
            receive: Direction {
                key: receive,
                next: 0,
            },
            rendezvous_id: *rendezvous_id,
        }
    }

    /// Seals the next message in this device's direction.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let next = self.send.next.checked_add(1).ok_or(Error::InvalidInput)?;
        let ciphertext = self
            .send
            .cipher()
            .encrypt(
                &self.send.nonce().into(),
                Payload {
                    msg: plaintext,
                    aad: &self.rendezvous_id,
                },
            )
            .map_err(|_| Error::InvalidInput)?;
        self.send.next = next;
        Ok(ciphertext)
    }

    /// Opens the next message from the other device. On failure the
    /// counter doesn't move; the pairing run should be abandoned.
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if ciphertext.len() < TAG_LEN {
            return Err(Error::Decryption);
        }
        let next = self.receive.next.checked_add(1).ok_or(Error::Decryption)?;
        let plaintext = self
            .receive
            .cipher()
            .decrypt(
                &self.receive.nonce().into(),
                Payload {
                    msg: ciphertext,
                    aad: &self.rendezvous_id,
                },
            )
            .map_err(|_| Error::Decryption)?;
        self.receive.next = next;
        Ok(Zeroizing::new(plaintext))
    }

    /// How many messages this device has sealed.
    pub fn sent(&self) -> u64 {
        self.send.next
    }

    /// How many messages this device has opened.
    pub fn received(&self) -> u64 {
        self.receive.next
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hpke::{self, HpkePsk, PairingInfo};

    fn pair() -> (PairingChannel, PairingChannel) {
        let (sk, pk) = hpke::generate_key_pair().unwrap();
        let rendezvous = [0x33; 16];
        let info = PairingInfo::new(&rendezvous);
        let psk = HpkePsk::from_secret_bytes(&[0x44; 32]);
        let (enc, ct, scanner_keys) = hpke::pairing_seal(&pk, &info, &psk, b"hello").unwrap();
        let (_, displayer_keys) = hpke::pairing_open(&sk, &enc, &info, &psk, &ct).unwrap();
        (
            PairingChannel::new(scanner_keys, PairingSide::Scanner, &rendezvous),
            PairingChannel::new(displayer_keys, PairingSide::Displayer, &rendezvous),
        )
    }

    #[test]
    fn messages_flow_both_ways_in_order() {
        let (mut s, mut d) = pair();
        for i in 0..3u8 {
            let c = s.seal(&[i; 10]).unwrap();
            assert_eq!(d.open(&c).unwrap().as_slice(), &[i; 10]);
            let r = d.seal(&[i + 100; 5]).unwrap();
            assert_eq!(s.open(&r).unwrap().as_slice(), &[i + 100; 5]);
        }
        assert_eq!((s.sent(), s.received()), (3, 3));
        assert_eq!((d.sent(), d.received()), (3, 3));
    }

    #[test]
    fn replay_reorder_reflection_and_tampering_fail() {
        let (mut s, mut d) = pair();
        let first = s.seal(b"one").unwrap();
        let second = s.seal(b"two").unwrap();
        // Out of order.
        assert_eq!(d.open(&second).unwrap_err(), Error::Decryption);
        assert_eq!(d.received(), 0);
        assert_eq!(d.open(&first).unwrap().as_slice(), b"one");
        // Replay.
        assert_eq!(d.open(&first).unwrap_err(), Error::Decryption);
        assert_eq!(d.open(&second).unwrap().as_slice(), b"two");
        // Reflected back to its sender: the other direction's key.
        let reply = d.seal(b"three").unwrap();
        let mut d2 = reply.clone();
        assert_eq!(d.open(&d2).unwrap_err(), Error::Decryption);
        // Any flipped bit.
        for i in 0..reply.len() {
            d2 = reply.clone();
            d2[i] ^= 1;
            assert_eq!(s.open(&d2).unwrap_err(), Error::Decryption);
        }
        assert_eq!(s.open(&reply).unwrap().as_slice(), b"three");
        assert_eq!(s.open(&[0; 15]).unwrap_err(), Error::Decryption);
    }

    #[test]
    fn the_rendezvous_id_is_the_associated_data() {
        let keys = || PairingChannelKeys {
            scanner_to_displayer: ChannelKey::from_bytes_for_tests([1; 32]),
            reply: ChannelKey::from_bytes_for_tests([2; 32]),
        };
        let mut s = PairingChannel::new(keys(), PairingSide::Scanner, &[0x33; 16]);
        let c = s.seal(b"x").unwrap();
        let mut same = PairingChannel::new(keys(), PairingSide::Displayer, &[0x33; 16]);
        let mut other = PairingChannel::new(keys(), PairingSide::Displayer, &[0x34; 16]);
        assert_eq!(other.open(&c).unwrap_err(), Error::Decryption);
        assert_eq!(same.open(&c).unwrap().as_slice(), b"x");
    }

    /// Nonce layout and associated data, against a reference built directly
    /// on the AEAD.
    #[test]
    fn nonce_is_four_zero_bytes_then_the_big_endian_counter() {
        let keys = PairingChannelKeys {
            scanner_to_displayer: ChannelKey::from_bytes_for_tests([7; 32]),
            reply: ChannelKey::from_bytes_for_tests([8; 32]),
        };
        let mut s = PairingChannel::new(keys, PairingSide::Scanner, &[0x33; 16]);
        let cipher = ChaCha20Poly1305::new(&[7u8; 32].into());
        for n in 0u64..3 {
            let mut nonce = [0u8; 12];
            nonce[4..].copy_from_slice(&n.to_be_bytes());
            let expected = cipher
                .encrypt(
                    &nonce.into(),
                    Payload {
                        msg: b"m",
                        aad: &[0x33; 16],
                    },
                )
                .unwrap();
            assert_eq!(s.seal(b"m").unwrap(), expected);
        }
    }
}
