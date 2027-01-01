# bello-crypto

Cryptographic primitives for Bello AAC, suite 1, as chosen in [the encryption design](../../docs/design/encryption.md). This crate is chunk 1 of that design: primitives only. Envelopes, the membership log and the key hierarchy are built on it in later chunks. Nothing here is exposed through `bello-ffi` yet.

| Module | What it provides |
| --- | --- |
| `hpke` | HPKE (RFC 9180) with KEM X-Wing (draft-connolly-cfrg-xwing-kem-11, `0x647a`), KDF HKDF-SHA256 (`0x0001`) and AEAD ChaCha20-Poly1305 (`0x0003`). Base and PSK modes, single-shot and context APIs, and the exporter. |
| `aead` | XChaCha20-Poly1305 with random 192-bit nonces that callers can't choose or reuse. |
| `stream` | ChaCha20-Poly1305 STREAM for media: 64 KiB segments, 11-byte big-endian counter plus last-segment flag, the age payload layout. In-memory, segment-by-segment and `Read`/`Write` APIs. |
| `sign` | Ed25519 signing, and verification with `verify_strict` only. Every signature is over `context || 0x00 || payload`, with the context and fixed-length payload given by a `SignedPayload` variant. |
| `kdf` | HKDF-SHA256 with one typed function per row of the design's label registry. |
| `padding` | Padmé padding in the design's format (`0x80` then zeros, 256-byte minimum). |

## Misuse resistance

- Callers never pass label or context strings. HKDF labels are a private enum behind one function per registry row; HPKE `info` comes from `HpkeInfo` constructors; the PSK id is fixed; exporter labels and signature contexts are enums.
- Inputs are typed: `SpaceId` and `DocumentId` are distinct types, envelope kinds are an enum, and fixed-length fields are arrays.
- XChaCha20-Poly1305 nonces come from `FreshNonce::generate`, which the caller can read (to put it in a header) but `seal` consumes.
- Secret keys (`AeadKey`, `MediaKey`, `EpochKey`, `InvitationSecret`, `RecoverySeed`, `LocalStorageKey`, `HpkePsk`, `KemPrivateKey`, `SigningKey`, `ChannelKey`) zeroize on drop, have redacting `Debug`, and have no `Clone` or `==`. Keys that are only ever derived (`AeadKey`, `ChannelKey`) can't be exported at all. The few that must be stored or carried inside encrypted data have explicitly named `from_secret_bytes` and `expose_secret` or `to_secret_bytes` methods; these bytes must never cross the UniFFI boundary.
- Decrypted plaintext is returned in `Zeroizing` buffers.
- Errors are coarse (`Error::Decryption`, `Error::InvalidSignature` and so on) so they can't act as oracles.

## Choice of HPKE and X-Wing implementation

**`hpke-rs` 0.8.3 with the `libcrux` backend (`hpke-rs-libcrux` 0.8.3, `libcrux-kem` 0.0.12, `libcrux-ml-kem` 0.0.13).**

Both candidates named in the design were checked on crates.io (January 2027):

| Crate | X-Wing | Notes |
| --- | --- | --- |
| `hpke-rs` 0.8.3 + `hpke-rs-libcrux` 0.8.3 | `KemAlgorithm::XWingDraft06`, code point `0x647a`, no feature flag needed | MPL-2.0. libcrux is partly formally verified, including its ML-KEM. Used by OpenMLS. |
| `hpke` 0.15.3 | `kem::XWing` (`0x647a`), built on RustCrypto `x-wing` 0.1.1 | MIT or Apache-2.0. Its README says `x-wing` matches draft -06; `hpke` follows draft-ietf-hpke-pq for the surrounding HPKE integration. |

Neither crate names draft -11, so the question was whether draft -11 changed the algorithm. It didn't:

- The draft -11 change log lists only editorial changes since draft -06: an ASN.1 module, SHAKE-256 output lengths written in bits instead of bytes to match FIPS 202 (the same 96 bytes), an updated implementations section, a corrected PEM header, and more explanation of the derandomized functions.
- The key generation, combiner, encapsulation and decapsulation in draft -11 section 5 are identical to draft -06, as are the sizes and the HPKE code point.
- Draft -11's appendix C test vectors are byte-for-byte identical to draft -06's.
- `hpke-rs-libcrux`'s X-Wing passes all three draft -11 vectors (key generation from the seed, derandomized encapsulation, decapsulation) in `hpke::tests::xwing_draft11_known_answer`, and the full HPKE suite-1 vector from draft-ietf-hpke-pq in `hpke::tests::xwing_hpke_known_answer`.

`hpke-rs` was chosen over `hpke` because it is the design's stated candidate, libcrux is partly formally verified (including ML-KEM), it shares a licence with Bello, and it exposes the derandomized KEM functions needed to run the draft's vectors through the same code path HPKE uses. If a later draft or RFC changes X-Wing, that becomes a new suite.

X-Wing private keys are the draft's 32-byte seeds. `KemPrivateKey::public_key` uses `GenerateKeyPairDerand`; this crate never uses HPKE's `DeriveKeyPair`, so the difference between draft -11 section 5.6 and draft-ietf-hpke-pq there doesn't affect Bello.

## Dependencies and licences

Versions are pinned exactly (`=x.y.z`) so that any change to the cryptography is a deliberate upgrade that re-runs the known-answer tests.

| Crate | Version | Licence | Used for |
| --- | --- | --- | --- |
| `hpke-rs` | 0.8.3 | MPL-2.0 | HPKE |
| `hpke-rs-crypto` | 0.8.1 | MPL-2.0 | HPKE provider traits and types |
| `hpke-rs-libcrux` (via `hpke-rs`) | 0.8.3 | MPL-2.0 | libcrux backend for HPKE |
| `libcrux-*` (via `hpke-rs-libcrux`) | 0.0.4 to 0.0.13, pinned exactly upstream | Apache-2.0 | X-Wing, ML-KEM-768, X25519, SHA-3, HKDF, ChaCha20-Poly1305 inside HPKE |
| `chacha20poly1305` | 0.11.0 | MIT or Apache-2.0 | XChaCha20-Poly1305 and STREAM segments |
| `ed25519-dalek` | 3.0.0 | BSD-3-Clause | Ed25519 |
| `hkdf` | 0.13.0 | MIT or Apache-2.0 | HKDF-SHA256 |
| `sha2` | 0.11.3 | MIT or Apache-2.0 | SHA-256 for HKDF |
| `getrandom` | 0.4.4 | MIT or Apache-2.0 | Operating system randomness |
| `subtle` | 2.6.1 | BSD-3-Clause | Constant-time comparison |
| `zeroize` | 1.9.2 | MIT or Apache-2.0 | Wiping secrets |

Every transitive runtime dependency is MIT, Apache-2.0, BSD-3-Clause or MPL-2.0 (checked with `cargo tree --format '{l}'`). The one exception is `unicode-ident`, a build-time dependency of the proc-macro crates, whose Unicode data tables are under the permissive Unicode-3.0 licence in addition to MIT or Apache-2.0; it is not linked into the library.

Test-only dependencies: `hex` 0.4.3, `proptest` 1.12.0, `serde` 1.0.230 and `serde_json` 1.0.158 (all MIT or Apache-2.0; `serde_json` pulls in `memchr`, Unlicense or MIT).

## Test vectors

Vector files are in [`tests/vectors`](tests/vectors). Each JSON file has a `source` field.

| File | Source | Checked by |
| --- | --- | --- |
| `xwing-draft-11.json` | draft-connolly-cfrg-xwing-kem-11, appendix C (3 vectors) | `hpke::tests::xwing_draft11_known_answer` |
| `hpke-pq-xwing-sha256-chacha20poly1305.json` | draft-ietf-hpke-pq test vectors, [hpkewg/hpke-pq@11b5b95](https://github.com/hpkewg/hpke-pq/blob/11b5b9541e9976fc9ce25902011d20dacc089066/test-vectors.json): X-Wing, HKDF-SHA256, ChaCha20-Poly1305, base mode, i.e. exactly suite 1 | `hpke::tests::xwing_hpke_known_answer` (receiver side: public key from the seed, 10 sequential messages, exports) |
| `rfc9180-hpke-x25519-sha256-chacha20poly1305.json` | RFC 9180 appendix A.2 (DHKEM(X25519), HKDF-SHA256, ChaCha20-Poly1305), base and PSK modes, from [cfrg/draft-irtf-cfrg-hpke@5f503c5](https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json) | `hpke::tests::rfc9180_known_answer` (key schedule, nonce sequence and exporter shared with suite 1; 257 messages per mode) |
| `xchacha20poly1305.json` | draft-irtf-cfrg-xchacha-03, appendix A.3.1 | `aead::tests::xchacha20poly1305_known_answer` |
| `rfc8439-chacha20poly1305.json` | RFC 8439 section 2.8.2 and appendix A.5 | `stream::tests::chacha20poly1305_known_answer` |
| `rfc8032-ed25519.json` | RFC 8032 section 7.1 (TEST 1, 2, 3, 1024, SHA(abc)) | `sign::tests::rfc8032_known_answer` |
| `rfc5869-hkdf-sha256.json` | RFC 5869 appendix A.1 to A.3 | `kdf::tests::rfc5869_known_answer` |
| `bello-labels.json` | Generated by [`generate_bello_vectors.py`](tests/vectors/generate_bello_vectors.py), an independent Python (standard library only) implementation of the design's HKDF registry, HPKE labels, signature contexts, safety code and padding, with invented inputs | `kdf`, `hpke`, `sign` and `padding` unit tests |

The integration tests in `tests/` cover round trips, tampering (every byte of AEAD and HPKE ciphertexts), wrong keys, infos, PSKs and associated data, HPKE mode mismatches, in-order HPKE messages, the ML-KEM encapsulation key check, STREAM truncation, reordering, duplication and extension at segment boundaries, context separation (a signature under any context fails under every other, including contexts with identical payload bytes), non-canonical `S` and small-order keys, content-key separation by kind, document, epoch and space, and padding edge cases. Property tests (`proptest`) cover AEAD, STREAM and padding.

## Interpretations of the design

Points where the design leaves room, to be settled in the wire-format specification (chunk 2):

- **HPKE exporter context** is the label alone (for example `bello/pairing/s2d/v1`), with no `0x00` separator, like the PSK id. The design gives `label || 0x00 || fields` only for `info`.
- **HKDF rows with no info fields** use `label || 0x00`, following "info is always `label || 0x00 || fields`".
- **Unpadding is canonical.** Besides requiring the `0x80` marker, it rejects a buffer whose length isn't exactly the padded length of the plaintext it holds, so every plaintext has one padded form.
- **STREAM** has no associated data and its counter starts at 0, as in age. A final segment may be empty only if it is the only segment.
- **PAKE session key** must be at least 32 bytes.
- **Safety code**: the 8-byte HKDF output is read as a big-endian u64 (the design's rule for integers), reduced mod 10^6 and shown with leading zeros.
