// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! CPace, the PAKE for pairing by code (wire format section 8.7).
//!
//! Suite 1 uses CPace as specified in draft-irtf-cfrg-cpace-21, cipher suite
//! `CPACE-RISTR255-SHA512` (group ristretto255, hash SHA-512), in the
//! initiator-responder setting. The device that shows the code is the
//! initiator (A); the device the code is typed into is the responder (B).
//! The inputs are fixed by the wire format:
//!
//! | CPace input | Value |
//! | --- | --- |
//! | PRS | the six ASCII digits of the pairing code |
//! | CI | `"bello/pairing/cpace/v1" \|\| 0x00 \|\| u64(nameplate number)` |
//! | sid | the mailbox id (16 bytes) |
//! | ADa, ADb | empty |
//!
//! The session key is CPace's 64-byte ISK. It becomes the HPKE PSK only
//! through [`kdf::pairing_psk`](crate::kdf::pairing_psk), together with the
//! PAKE transcript hash ([`hash::pake_transcript`](crate::hash::pake_transcript)),
//! which covers both mailbox slots of the run and so the ephemeral X-Wing
//! key in slot 0.
//!
//! The group arithmetic is `curve25519-dalek`'s ristretto255 (RFC 9496),
//! including the element derivation (one-way map) the generator uses. The
//! secret scalar and the ISK zeroize on drop; `K` is never exposed.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::kdf::PakeSessionKey;

/// Length of a CPace message (an encoded ristretto255 element).
pub const MESSAGE_LEN: usize = 32;
/// Length of the CPace session key (ISK, a SHA-512 output).
pub const SESSION_KEY_LEN: usize = 64;
/// Number of digits in a pairing code.
pub const CODE_DIGITS: usize = 6;

/// `G_Ristretto255.DSI`.
const DSI: &[u8] = b"CPaceRistretto255";
/// `G.DSI || "_ISK"`.
const DSI_ISK: &[u8] = b"CPaceRistretto255_ISK";
/// SHA-512's input block size, `H.s_in_bytes`.
const SHA512_BLOCK: usize = 128;
/// The label of Bello's channel identifier (wire format section 4.7).
const CI_LABEL: &[u8] = b"bello/pairing/cpace/v1";

/// A six-digit pairing code, shown on one device and typed into the other.
/// It is the CPace password, so it is secret: it zeroizes on drop and its
/// `Debug` is redacted.
#[derive(Zeroize, zeroize::ZeroizeOnDrop)]
pub struct PairingCode([u8; CODE_DIGITS]);

impl core::fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PairingCode(redacted)")
    }
}

impl PairingCode {
    /// Draws a code uniformly from `000000` to `999999`.
    pub fn generate() -> Result<Self, Error> {
        // Rejection sampling over u32 keeps the distribution uniform.
        const LIMIT: u32 = u32::MAX - (u32::MAX % 1_000_000);
        loop {
            let mut b = Zeroizing::new([0u8; 4]);
            crate::rng::fill(b.as_mut())?;
            let n = Zeroizing::new(u32::from_be_bytes(*b));
            if *n < LIMIT {
                return Ok(Self::from_number(*n % 1_000_000));
            }
        }
    }

    /// Parses exactly six ASCII digits, as the user typed them (the app
    /// strips spaces first).
    pub fn parse(digits: &str) -> Result<Self, Error> {
        let bytes = digits.as_bytes();
        if bytes.len() != CODE_DIGITS || !bytes.iter().all(u8::is_ascii_digit) {
            return Err(Error::InvalidInput);
        }
        let mut code = [0u8; CODE_DIGITS];
        code.copy_from_slice(bytes);
        Ok(Self(code))
    }

    fn from_number(n: u32) -> Self {
        let mut code = [0u8; CODE_DIGITS];
        let mut rest = n;
        for digit in code.iter_mut().rev() {
            *digit = b'0' + (rest % 10) as u8;
            rest /= 10;
        }
        Self(code)
    }

    /// The six digits, for display on the device that shows the code.
    pub fn digits(&self) -> Zeroizing<String> {
        Zeroizing::new(self.0.iter().map(|&b| b as char).collect())
    }
}

/// The public inputs that bind a CPace run to one pairing attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpaceSession {
    /// The nameplate number the displaying device was given.
    pub nameplate: u64,
    /// The mailbox id the nameplate leads to; CPace's sid.
    pub mailbox_id: [u8; 16],
}

impl CpaceSession {
    /// The channel identifier `CI`.
    fn channel_identifier(&self) -> Vec<u8> {
        let mut ci = Vec::with_capacity(CI_LABEL.len() + 9);
        ci.extend_from_slice(CI_LABEL);
        ci.push(0x00);
        ci.extend_from_slice(&self.nameplate.to_be_bytes());
        ci
    }
}

/// CPace's `prepend_len`: the LEB128 length, then the bytes.
fn prepend_len(out: &mut Vec<u8>, data: &[u8]) {
    let mut length = data.len();
    loop {
        if length < 128 {
            out.push(length as u8);
        } else {
            out.push((length & 0x7f) as u8 | 0x80);
        }
        length >>= 7;
        if length == 0 {
            break;
        }
    }
    out.extend_from_slice(data);
}

fn lv_cat(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    for part in parts {
        prepend_len(&mut out, part);
    }
    out
}

fn leb128_len(n: usize) -> usize {
    let mut len = 1;
    let mut rest = n >> 7;
    while rest != 0 {
        len += 1;
        rest >>= 7;
    }
    len
}

/// `generator_string(DSI, PRS, CI, sid, s_in_bytes)`.
fn generator_string(prs: &[u8], ci: &[u8], sid: &[u8]) -> Zeroizing<Vec<u8>> {
    let len_zpad = SHA512_BLOCK
        .saturating_sub(1)
        .saturating_sub(leb128_len(prs.len()) + prs.len())
        .saturating_sub(leb128_len(DSI.len()) + DSI.len());
    let zpad = vec![0u8; len_zpad];
    lv_cat(&[DSI, prs, &zpad, ci, sid])
}

/// `G.calculate_generator(H, PRS, CI, sid)`: SHA-512 of the generator
/// string, then ristretto255's element derivation.
fn calculate_generator(prs: &[u8], ci: &[u8], sid: &[u8]) -> RistrettoPoint {
    let mut hash = Zeroizing::new([0u8; 64]);
    hash.copy_from_slice(&Sha512::digest(generator_string(prs, ci, sid).as_slice()));
    RistrettoPoint::from_uniform_bytes(&hash)
}

/// `G.sample_scalar()`: 32 random bytes with the bits above bit 251
/// cleared, read little-endian.
fn sample_scalar() -> Result<Scalar, Error> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    crate::rng::fill(bytes.as_mut())?;
    bytes[31] &= 0x0f;
    Ok(Scalar::from_bytes_mod_order(*bytes))
}

/// `G.scalar_mult_vfy(y, X)`: `None` stands for `G.I`, returned when `X`
/// doesn't decode or the product is the neutral element.
fn scalar_mult_vfy(y: &Scalar, x: &[u8; MESSAGE_LEN]) -> Option<Zeroizing<[u8; 32]>> {
    let point = CompressedRistretto(*x).decompress()?;
    let k = Zeroizing::new((y * point).compress().to_bytes());
    if bool::from(k.ct_eq(&[0u8; 32])) {
        return None;
    }
    Some(k)
}

/// `ISK = H.hash(lv_cat(DSI_ISK, sid, K) || transcript_ir(Ya, ADa, Yb,
/// ADb))`.
fn intermediate_session_key(
    sid: &[u8],
    k: &[u8; 32],
    ya: &[u8],
    ada: &[u8],
    yb: &[u8],
    adb: &[u8],
) -> Zeroizing<[u8; SESSION_KEY_LEN]> {
    let mut h = Sha512::new();
    h.update(lv_cat(&[DSI_ISK, sid, k]).as_slice());
    h.update(lv_cat(&[ya, ada]).as_slice());
    h.update(lv_cat(&[yb, adb]).as_slice());
    let mut isk = Zeroizing::new([0u8; SESSION_KEY_LEN]);
    isk.copy_from_slice(&h.finalize());
    isk
}

/// The initiator's state between sending `Ya` and receiving `Yb`. It holds
/// the secret scalar, which zeroizes on drop, and is consumed by
/// [`CpaceInitiator::finish`], so a scalar is never used twice.
pub struct CpaceInitiator {
    scalar: Scalar,
    ya: [u8; MESSAGE_LEN],
    sid: [u8; 16],
}

impl core::fmt::Debug for CpaceInitiator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CpaceInitiator(redacted)")
    }
}

impl Drop for CpaceInitiator {
    fn drop(&mut self) {
        self.scalar.zeroize();
    }
}

impl CpaceInitiator {
    /// Starts a run as the initiator (the device showing the code): returns
    /// the state and the message `Ya`.
    pub fn start(
        code: &PairingCode,
        session: &CpaceSession,
    ) -> Result<(Self, [u8; MESSAGE_LEN]), Error> {
        Self::start_with_scalar(code, session, sample_scalar()?)
    }

    /// [`CpaceInitiator::start`] with a fixed scalar, only for known-answer
    /// vectors.
    #[cfg(feature = "known-answer-tests")]
    pub fn start_with_scalar_for_known_answer_tests(
        code: &PairingCode,
        session: &CpaceSession,
        scalar_le: &[u8; 32],
    ) -> Result<(Self, [u8; MESSAGE_LEN]), Error> {
        Self::start_with_scalar(code, session, Scalar::from_bytes_mod_order(*scalar_le))
    }

    fn start_with_scalar(
        code: &PairingCode,
        session: &CpaceSession,
        scalar: Scalar,
    ) -> Result<(Self, [u8; MESSAGE_LEN]), Error> {
        let g = calculate_generator(&code.0, &session.channel_identifier(), &session.mailbox_id);
        let ya = (scalar * g).compress().to_bytes();
        Ok((
            Self {
                scalar,
                ya,
                sid: session.mailbox_id,
            },
            ya,
        ))
    }

    /// Finishes the run with the responder's message `Yb`. Fails with
    /// [`Error::InvalidKey`] if `Yb` doesn't decode or gives the neutral
    /// element, in which case the run must be abandoned.
    pub fn finish(self, yb: &[u8; MESSAGE_LEN]) -> Result<PakeSessionKey, Error> {
        let k = scalar_mult_vfy(&self.scalar, yb).ok_or(Error::InvalidKey)?;
        let isk = intermediate_session_key(&self.sid, &k, &self.ya, &[], yb, &[]);
        PakeSessionKey::from_secret_bytes(isk.as_slice())
    }
}

/// Runs the responder's side (the device the code is typed into) on the
/// initiator's message `Ya`: returns the message `Yb` and the session key.
/// Fails with [`Error::InvalidKey`] if `Ya` doesn't decode or gives the
/// neutral element.
pub fn cpace_respond(
    code: &PairingCode,
    session: &CpaceSession,
    ya: &[u8; MESSAGE_LEN],
) -> Result<([u8; MESSAGE_LEN], PakeSessionKey), Error> {
    respond_with_scalar(code, session, ya, sample_scalar()?)
}

/// [`cpace_respond`] with a fixed scalar, only for known-answer vectors.
#[cfg(feature = "known-answer-tests")]
pub fn cpace_respond_with_scalar_for_known_answer_tests(
    code: &PairingCode,
    session: &CpaceSession,
    ya: &[u8; MESSAGE_LEN],
    scalar_le: &[u8; 32],
) -> Result<([u8; MESSAGE_LEN], PakeSessionKey), Error> {
    respond_with_scalar(code, session, ya, Scalar::from_bytes_mod_order(*scalar_le))
}

fn respond_with_scalar(
    code: &PairingCode,
    session: &CpaceSession,
    ya: &[u8; MESSAGE_LEN],
    mut scalar: Scalar,
) -> Result<([u8; MESSAGE_LEN], PakeSessionKey), Error> {
    let g = calculate_generator(&code.0, &session.channel_identifier(), &session.mailbox_id);
    let yb = (scalar * g).compress().to_bytes();
    let k = scalar_mult_vfy(&scalar, ya);
    scalar.zeroize();
    let k = k.ok_or(Error::InvalidKey)?;
    let isk = intermediate_session_key(&session.mailbox_id, &k, ya, &[], &yb, &[]);
    Ok((yb, PakeSessionKey::from_secret_bytes(isk.as_slice())?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{hex, hex_array, load};

    /// The draft's appendix A.1 and A.2 helpers.
    #[test]
    fn string_helpers_match_the_draft() {
        let mut out = Vec::new();
        prepend_len(&mut out, b"");
        assert_eq!(out, [0x00]);
        assert_eq!(
            lv_cat(&[b"1234", b"5", b"", b"678"]).as_slice(),
            ::hex::decode("043132333401350003363738").unwrap()
        );
        let long = vec![0u8; 200];
        let mut out = Vec::new();
        prepend_len(&mut out, &long);
        assert_eq!(&out[..2], &[0xc8, 0x01]);
        assert_eq!(leb128_len(127), 1);
        assert_eq!(leb128_len(128), 2);
        assert_eq!(leb128_len(16_384), 3);
    }

    /// Appendix B.3 of draft-irtf-cfrg-cpace-21 (ristretto255, SHA-512),
    /// transcribed into `tests/vectors/cpace-draft-21-ristretto255.json`.
    #[test]
    fn draft_ristretto255_vectors() {
        let file = load(include_str!(
            "../tests/vectors/cpace-draft-21-ristretto255.json"
        ));
        let prs = hex(&file["prs"]);
        let ci = hex(&file["ci"]);
        let sid = hex(&file["sid"]);
        let ada = hex(&file["ada"]);
        let adb = hex(&file["adb"]);

        let gen_str = generator_string(&prs, &ci, &sid);
        assert_eq!(gen_str.as_slice(), hex(&file["generator_string"]));
        assert_eq!(
            Sha512::digest(gen_str.as_slice()).to_vec(),
            hex(&file["generator_hash"])
        );
        let g = calculate_generator(&prs, &ci, &sid);
        assert_eq!(g.compress().to_bytes().to_vec(), hex(&file["generator"]));

        let ya_scalar = Scalar::from_bytes_mod_order(hex_array(&file["ya"]));
        let yb_scalar = Scalar::from_bytes_mod_order(hex_array(&file["yb"]));
        let ya = (ya_scalar * g).compress().to_bytes();
        let yb = (yb_scalar * g).compress().to_bytes();
        assert_eq!(ya.to_vec(), hex(&file["Ya"]));
        assert_eq!(yb.to_vec(), hex(&file["Yb"]));

        let ka = scalar_mult_vfy(&ya_scalar, &yb).unwrap();
        let kb = scalar_mult_vfy(&yb_scalar, &ya).unwrap();
        assert_eq!(ka.to_vec(), hex(&file["K"]));
        assert_eq!(kb.to_vec(), hex(&file["K"]));

        let isk = intermediate_session_key(&sid, &ka, &ya, &ada, &yb, &adb);
        assert_eq!(isk.to_vec(), hex(&file["isk_ir"]));

        // B.3.10 and B.3.11: a valid point, then the invalid encodings that
        // must give G.I.
        let s = Scalar::from_bytes_mod_order(hex_array(&file["vfy_scalar"]));
        assert_eq!(
            scalar_mult_vfy(&s, &hex_array(&file["vfy_valid_point"]))
                .unwrap()
                .to_vec(),
            hex(&file["vfy_valid_result"])
        );
        for invalid in file["vfy_invalid_points"].as_array().unwrap() {
            assert!(scalar_mult_vfy(&s, &hex_array(invalid)).is_none());
        }
    }

    fn session() -> CpaceSession {
        CpaceSession {
            nameplate: 417,
            mailbox_id: [0x5c; 16],
        }
    }

    fn isk(key: &PakeSessionKey) -> Vec<u8> {
        key.secret_bytes().to_vec()
    }

    #[test]
    fn both_sides_agree_on_the_same_code() {
        let code = PairingCode::parse("042917").unwrap();
        let (a, ya) = CpaceInitiator::start(&code, &session()).unwrap();
        let (yb, kb) = cpace_respond(&code, &session(), &ya).unwrap();
        let ka = a.finish(&yb).unwrap();
        assert_eq!(isk(&ka), isk(&kb));
        assert_eq!(isk(&ka).len(), SESSION_KEY_LEN);
    }

    #[test]
    fn any_difference_in_the_inputs_gives_different_keys() {
        let code = PairingCode::parse("042917").unwrap();
        let (a, ya) = CpaceInitiator::start(&code, &session()).unwrap();
        let wrong = PairingCode::parse("042918").unwrap();
        let (yb, kb) = cpace_respond(&wrong, &session(), &ya).unwrap();
        assert_ne!(isk(&a.finish(&yb).unwrap()), isk(&kb));

        for other in [
            CpaceSession {
                nameplate: 418,
                ..session()
            },
            CpaceSession {
                mailbox_id: [0x5d; 16],
                ..session()
            },
        ] {
            let (a, ya) = CpaceInitiator::start(&code, &session()).unwrap();
            let (yb, kb) = cpace_respond(&code, &other, &ya).unwrap();
            assert_ne!(isk(&a.finish(&yb).unwrap()), isk(&kb));
        }
    }

    #[test]
    fn invalid_and_neutral_messages_abort() {
        let code = PairingCode::parse("000000").unwrap();
        let identity = [0u8; 32];
        let not_a_point = [0xff; 32];
        for bad in [identity, not_a_point] {
            assert_eq!(
                cpace_respond(&code, &session(), &bad).unwrap_err(),
                Error::InvalidKey
            );
            let (a, _) = CpaceInitiator::start(&code, &session()).unwrap();
            assert_eq!(a.finish(&bad).unwrap_err(), Error::InvalidKey);
        }
    }

    #[test]
    fn codes_are_six_digits() {
        assert!(PairingCode::parse("12345").is_err());
        assert!(PairingCode::parse("1234567").is_err());
        assert!(PairingCode::parse("12a456").is_err());
        assert!(PairingCode::parse("١٢٣٤٥٦").is_err());
        assert_eq!(*PairingCode::parse("000123").unwrap().digits(), "000123");
        assert_eq!(*PairingCode::from_number(7).digits(), "000007");
        assert_eq!(*PairingCode::from_number(999_999).digits(), "999999");
        let c = PairingCode::generate().unwrap();
        assert_eq!(c.digits().len(), 6);
        assert_eq!(format!("{c:?}"), "PairingCode(redacted)");
    }

    #[test]
    fn channel_identifier_encoding() {
        let mut expected = b"bello/pairing/cpace/v1\x00".to_vec();
        expected.extend_from_slice(&417u64.to_be_bytes());
        assert_eq!(session().channel_identifier(), expected);
    }
}
