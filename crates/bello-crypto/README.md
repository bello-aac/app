# bello-crypto

Cryptographic primitives for Bello AAC, suite 1, as chosen in [the encryption design](../../docs/design/encryption.md) and specified in [the wire format](../../docs/design/encryption-wire-format.md). This crate is chunk 1 of that design: primitives only. Envelopes (chunk 4) are in [`bello-envelope`](../bello-envelope); the membership log and the key hierarchy are built on it in later chunks. No secret from this crate is exposed through `bello-ffi`: the device key store there (chunk 3, in `bello-core`) hands only wrapped blobs and public keys to the apps.

| Module | What it provides |
| --- | --- |
| `hpke` | HPKE (RFC 9180) with KEM X-Wing (draft-connolly-cfrg-xwing-kem-11, `0x647a`), KDF HKDF-SHA256 (`0x0001`) and AEAD ChaCha20-Poly1305 (`0x0003`), single-shot. Base mode only as `wrap_epoch_key` / `unwrap_epoch_key`, with the encapsulation derandomized from the epoch key (`bello/wrap-seed/v1`) so `wrap_matches` lets any holder of the key check a wrap; PSK mode only as `pairing_seal` / `pairing_open`, which also return the two exported channel keys. |
| `aead` | XChaCha20-Poly1305 with random 192-bit nonces that callers can't choose or reuse. |
| `stream` | ChaCha20-Poly1305 STREAM for media: 64 KiB segments, 11-byte big-endian counter plus last-segment flag, the age payload layout. In-memory, segment-by-segment and `Read`/`Write` APIs. |
| `sign` | Ed25519 signing, and verification with `verify_strict` only. Every signature is over `context || 0x00 || payload`, with the context and fixed-length payload given by a `SignedPayload` variant. Public keys must be the canonical encoding of a point in the prime-order subgroup. |
| `kdf` | HKDF-SHA256 with one typed function per row of the design's label registry. |
| `hash` | SHA-256 with one typed function per row of the wire format's hash label registry (section 4.4): key ids, entry, wraps and envelope hashes, transcripts, kit checksums, CRDT peer ids, render keys, link ids and state hashes. Plain `sha256` only for the formulas that specify an unlabelled hash (D1). |
| `padding` | Padmé padding in the design's format (`0x80` then zeros, 256-byte minimum). |
| `pake` | CPace (draft-irtf-cfrg-cpace-21, `CPACE-RISTR255-SHA512`, initiator-responder) for pairing by code: `CpaceInitiator` for the device showing the code, `cpace_respond` for the device it is typed into, with Bello's inputs fixed (wire format section 8.7). The 64-byte session key feeds only `kdf::pairing_psk`. |
| `channel` | The pairing channel (wire format section 8.4): `PairingChannel` seals and opens ChaCha20-Poly1305 messages under the exported channel keys, owning both direction counters (nonce `0x00000000 || u64(counter)`, associated data the rendezvous id), so callers can't choose, reuse or reorder nonces. |

## Misuse resistance

- Callers never pass label or context strings. HKDF labels and hash labels are private enums behind one function per registry row; HPKE `info` comes from `WrapInfo` or `PairingInfo`; the PSK id and exporter contexts are fixed inside the pairing functions; signature contexts are a `SignedPayload` enum.
- The pairing channel owns its counters: there is no way to seal under a chosen nonce, a message that fails to open doesn't advance the receiving counter, and a replayed, reordered or reflected message fails.
- CPace's secret scalar is consumed by `CpaceInitiator::finish`, so it can't be used twice, and zeroizes on drop; the shared point `K` never leaves the module. `PairingCode` zeroizes and has a redacting `Debug`.
- The HPKE mode follows from the use: a wrap can't be made in PSK mode or pairing run without the PSK, associated data is always empty, and each call seals or opens exactly one message.
- Inputs are typed: `SpaceId` and `DocumentId` are distinct types, envelope kinds are an enum, and fixed-length fields are arrays.
- XChaCha20-Poly1305 nonces come from `FreshNonce::generate`, which the caller can read (to put it in a header) but `seal` consumes.
- Secret keys (`AeadKey`, `MediaKey`, `EpochKey`, `InvitationSecret`, `RecoverySeed`, `LocalStorageKey`, `HpkePsk`, `KemPrivateKey`, `SigningKey`, `ChannelKey`) zeroize on drop, have redacting `Debug` and no `Clone`. None has a plain `==`; `ChannelKey` (and the public `EpochKeyId` commitment) compare in constant time. Keys that are only ever derived (`AeadKey`, `ChannelKey`) can't be exported at all. The rest must be stored or carried inside encrypted data, so they have explicitly named methods: `from_secret_bytes` and `expose_secret` on `MediaKey`, `EpochKey`, `InvitationSecret`, `RecoverySeed`, `LocalStorageKey` and `HpkePsk`, and `from_secret_bytes` and `to_secret_bytes` (returning `Zeroizing`) on `KemPrivateKey` and `SigningKey`. These bytes must never cross the UniFFI boundary, with one exception: `bello-core` hands a `KemPrivateKey` or `SigningKey` seed to the platform `KeyWrapper` (chunk 3) for the length of one wrap or unwrap call.
- HKDF, HMAC and SHA-2 state is wiped on drop (the `zeroize` features of `hmac` and `sha2`).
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

- The draft -11 change log lists only editorial changes since draft -06: an ASN.1 module, SHAKE-256 output lengths written in bits instead of bytes to match FIPS 202 (the same 96 bytes), an updated implementations section, a corrected PEM header, and more explanation of the derandomized functions. It has no entries for drafts -08 to -10, so the change log alone doesn't settle it; the claim rests on the diff below.
- A diff of section 5 (key generation, combiner, encapsulation, decapsulation, use in HPKE) between drafts -06 and -11 shows only notation and wording: `SHAKE256(sk, 96)` became `SHAKE256(sk, 96*8)` (bits), two notes that the randomized functions equal the derandomized ones with random input, and `DeriveKeyPair` split over two lines. The sizes and the HPKE code point are unchanged.
- Draft -11's appendix C test vectors are byte-for-byte identical to draft -06's.
- `hpke-rs-libcrux`'s X-Wing passes all three draft -11 vectors (key generation from the seed, derandomized encapsulation, decapsulation) in `hpke::tests::xwing_draft11_known_answer`, and the full HPKE suite-1 vector from draft-ietf-hpke-pq in `hpke::tests::xwing_hpke_known_answer`.

X-Wing public keys are checked when parsed: `KemPublicKey::from_bytes` runs the ML-KEM-768 encapsulation key check (FIPS 203 section 7.2) on the first 1184 bytes with `libcrux-ml-kem`, so a key that would make every later wrap fail can't be registered.

`hpke-rs` was chosen over `hpke` because it is the design's stated candidate, libcrux is partly formally verified (including ML-KEM), it shares a licence with Bello, and it exposes the derandomized KEM functions needed to run the draft's vectors through the same code path HPKE uses. If a later draft or RFC changes X-Wing, that becomes a new suite.

X-Wing private keys are the draft's 32-byte seeds. `KemPrivateKey::public_key` uses `GenerateKeyPairDerand`; this crate never uses HPKE's `DeriveKeyPair`, so the difference between draft -11 section 5.6 and draft-ietf-hpke-pq there doesn't affect Bello.

## Choice of PAKE

**CPace, implemented here on `curve25519-dalek`.** The design left the choice between CPace (draft-irtf-cfrg-cpace) and SPAKE2 (RFC 9382) to chunk 8, preferring a maintained crate that passes the specification's vectors. Neither has one (crates.io, January 2027):

| Crate | Status |
| --- | --- |
| `spake2` 0.4.0 (RustCrypto PAKEs; 0.5.0-pre.0) | Implements SPAKE2 as in draft-ladd-spake2-01 for compatibility with python-spake2 and magic-wormhole, not RFC 9382. Its README says it has never been audited. |
| `cpace` 0.1.0 | Implements an early CPace draft; last released 2020. |

Writing one from its specification, CPace wins: no fixed group elements (SPAKE2's M and N), prime-order ristretto255 so no cofactor handling, upstream test vectors for ristretto255 (RFC 9382 has none for edwards25519), and a 64-byte session key. `src/pake.rs` is about 200 lines over `curve25519-dalek`'s ristretto255, including its RFC 9496 element derivation, and passes the draft's appendix B.3 vectors (`pake::tests::draft_ristretto255_vectors`), including the invalid-point cases that must abort.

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
| `curve25519-dalek` | 5.1.1 | BSD-3-Clause | ristretto255 for CPace (the version `ed25519-dalek` 3.0.0 uses) |
| `hkdf` | 0.13.0 | MIT or Apache-2.0 | HKDF-SHA256 |
| `hmac` | 0.13.0 | MIT or Apache-2.0 | Direct dependency only to enable its `zeroize` feature |
| `sha2` | 0.11.3 | MIT or Apache-2.0 | SHA-256 for HKDF, SHA-512 for CPace, with `zeroize` |
| `libcrux-ml-kem` | 0.0.13 | Apache-2.0 | ML-KEM-768 public key check (the version `hpke-rs-libcrux` pins) |
| `getrandom` | 0.4.4 | MIT or Apache-2.0 | Operating system randomness |
| `subtle` | 2.6.1 | BSD-3-Clause | Constant-time comparison |
| `zeroize` | 1.9.2 | MIT or Apache-2.0 | Wiping secrets |

Every transitive runtime dependency is MIT, Apache-2.0, BSD-3-Clause or MPL-2.0 (checked with `cargo tree --format '{l}'`). The one exception is `unicode-ident`, a build-time dependency of the proc-macro crates, whose Unicode data tables are under the permissive Unicode-3.0 licence in addition to MIT or Apache-2.0; it is not linked into the library.

Test-only dependencies: `chacha20poly1305` (also a normal dependency, used directly for reference ciphertexts), `hex` 0.4.3, `proptest` 1.12.0, `serde` 1.0.230 and `serde_json` 1.0.158 (all MIT or Apache-2.0; `serde_json` pulls in `memchr`, Unlicense or MIT).

## Test vectors

Vector files are in [`tests/vectors`](tests/vectors). Each JSON file has a `source` field.

| File | Source | Checked by |
| --- | --- | --- |
| `xwing-draft-11.json` | draft-connolly-cfrg-xwing-kem-11, appendix C (3 vectors) | `hpke::tests::xwing_draft11_known_answer` |
| `hpke-pq-xwing-sha256-chacha20poly1305.json` | draft-ietf-hpke-pq test vectors, [hpkewg/hpke-pq@11b5b95](https://github.com/hpkewg/hpke-pq/blob/11b5b9541e9976fc9ce25902011d20dacc089066/test-vectors.json): X-Wing, HKDF-SHA256, ChaCha20-Poly1305, base mode, i.e. exactly suite 1 | `hpke::tests::xwing_hpke_known_answer` (receiver side, through the internal path the public API uses, since the vector's `info` and associated data aren't Bello's: public key from the seed, 10 sequential messages, exports) |
| `rfc9180-hpke-x25519-sha256-chacha20poly1305.json` | RFC 9180 appendix A.2 (DHKEM(X25519), HKDF-SHA256, ChaCha20-Poly1305), base and PSK modes, from [cfrg/draft-irtf-cfrg-hpke@5f503c5](https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json) | `hpke::tests::rfc9180_known_answer` (key schedule, nonce sequence and exporter shared with suite 1; 257 messages per mode) |
| `xchacha20poly1305.json` | draft-irtf-cfrg-xchacha-03, appendix A.3.1 | `aead::tests::xchacha20poly1305_known_answer` |
| `rfc8439-chacha20poly1305.json` | RFC 8439 section 2.8.2 and appendix A.5 | `stream::tests::chacha20poly1305_known_answer` |
| `rfc8032-ed25519.json` | RFC 8032 section 7.1 (TEST 1, 2, 3, 1024, SHA(abc)) | `sign::tests::rfc8032_known_answer` |
| `ed25519-speccheck.json` | The 12 cases of Chalkias, Garillot and Nikolaenko, "Taming the many EdDSAs", from [novifinancial/ed25519-speccheck@5e4bfc4](https://github.com/novifinancial/ed25519-speccheck/blob/5e4bfc4542293286e9ad3cb2b805badee00503de/cases.json) (Apache-2.0) | `sign::tests::speccheck_cases_are_all_rejected`: `verify_strict` alone matches the project's published `ed25519-dalek` strict results, and Bello rejects all 12, at the stage the key's order predicts |
| `rfc5869-hkdf-sha256.json` | RFC 5869 appendix A.1 to A.3 | `kdf::tests::rfc5869_known_answer` |
| `cpace-draft-21-ristretto255.json` | draft-irtf-cfrg-cpace-21 appendix B.3 (ristretto255, SHA-512): generator string and generator, both messages, `K`, the initiator-responder ISK, and the valid and invalid `scalar_mult_vfy` cases of B.3.10 and B.3.11, transcribed from the draft's text by script | `pake::tests::draft_ristretto255_vectors` |
| `bello-labels.json` | Generated by [`generate_bello_vectors.py`](tests/vectors/generate_bello_vectors.py), an independent Python (standard library only) implementation of the design's HKDF registry, HPKE labels, signature contexts, hash labels, safety code and padding, with invented inputs | `kdf`, `hash`, `hpke`, `sign` and `padding` unit tests |

`sign::tests::ed25519_key_vectors` also writes the cross-language file [`docs/design/vectors/ed25519-keys.json`](../../docs/design/vectors/ed25519-keys.json) (accepted and rejected public key encodings, with the rule each breaks), which `docs/design/vectors/check_vectors.py` checks independently.

`tests/wire_examples.rs` also checks the worked examples in section 16 of the wire format (padding lengths, the key id, epoch derivations, invitation derivations and the safety code), which were computed with a separate script.

The integration tests in `tests/` cover round trips, tampering (every byte of AEAD and HPKE ciphertexts), wrong keys, infos, PSKs and associated data, HPKE mode mismatches, in-order HPKE messages, the ML-KEM encapsulation key check, STREAM truncation, reordering, duplication and extension at segment boundaries, context separation (a signature under any context fails under every other, including contexts with identical payload bytes), pairing signatures bound to their space, non-canonical `S`, small-order, mixed-order and non-canonically encoded keys (with the rule that refused each), content-key separation by kind, document, epoch and space, and padding edge cases. Property tests (`proptest`) cover AEAD, STREAM and padding.

## Alignment with the wire format

Labels, payloads and formats follow [the wire format](../../docs/design/encryption-wire-format.md):

- The pairing HPKE `info` label is `bello/pairing/hpke/v1` (D2). The `bello/pairing/v1` signature payload is `pairing transcript hash || space id` (48 bytes, section 8.6) and the `bello/invite/v1` payload is `SHA-256(M1) || SHA-256(DeviceRecord)` (64 bytes, D3 and section 9.5).
- HKDF `info` with no fields is `label || 0x00`; the HPKE PSK id and exporter contexts are the label alone (D12).
- Unpadding rejects a buffer whose length isn't `padded_len` of the recovered plaintext (section 3.1).
- Media is padded before STREAM, so empty plaintext is refused and a blob is `len + 16 * ceil(len / 65536)` bytes (section 7). STREAM has no associated data and its counter starts at 0.
- The safety code reads the 8-byte HKDF output as a big-endian u64, mod 10^6, shown with leading zeros.
- Ed25519 public keys must be the canonical encoding of a point in the prime-order subgroup (sections 2.1 and 3). `verify_strict` alone rejects wholly small-order keys but accepts non-canonical `y` and mixed-order keys; because key ids hash the raw key bytes, accepting those would let one point have two key ids.

- A PAKE session key must be at least 32 bytes (`kdf::PAKE_SESSION_KEY_MIN_LEN`, section 8.7); CPace's is 64.

## Features

`known-answer-tests` exposes `FreshNonce::fixed_for_known_answer_tests`, `AeadKey::bytes_for_known_answer_tests`, `hpke::pairing_seal_with_seed_for_known_answer_tests` (a fixed X-Wing encapsulation seed), `ChannelKey::bytes_for_known_answer_tests`, and fixed CPace scalars (`CpaceInitiator::start_with_scalar_for_known_answer_tests`, `pake::cpace_respond_with_scalar_for_known_answer_tests`), so other crates' tests can generate reproducible vectors. It defeats nonce misuse resistance, so only dev-dependencies enable it, and CI fails if `bello-ffi`'s normal build ends up with it.
