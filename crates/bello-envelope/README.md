# bello-envelope

Content envelopes for Bello AAC: encryption chunk 4 of [the encryption design](../../docs/design/encryption.md), with bytes as in [the wire format](../../docs/design/encryption-wire-format.md) section 6. An envelope carries one change, snapshot or publish for one document, encrypted under a content key derived from the epoch key and signed by the sender's content signing key. The plaintext (`ChangePayload`, `SnapshotPayload` or `PublishPayload`, from the data model) is opaque here.

## API

| Item | What it does |
| --- | --- |
| `seal(&SealParams, &EpochKey, &SigningKey, plaintext) -> Envelope` | Builds the header (the epoch key commitment and the sender's device id are derived from the keys given, the nonce is drawn from the OS), pads, encrypts with `header_bytes` as associated data and signs `H(header_bytes) \|\| H(ciphertext)` under `bello/envelope/v1`. Refuses device seq 0, publish counters outside 1 to 2^53 and envelopes over 4 MiB. |
| `Envelope::decode(bytes)` | Strict decoding with no keys (the server can use it): size, then the outer array read in place with the pull decoder, then the header (suite first, then the whole header within 32 items). No tree is built for the outer array and the input is copied once, so hostile input can't make it allocate much beyond its size. The envelope keeps its exact bytes: `as_bytes()` and `to_bytes()` give `enc(Envelope)` and `hash()` hashes those bytes, with no re-encoding. `Envelope::decode_vec(bytes)` does the same for a `Vec` the caller owns and keeps it instead of copying (the sync server uses it). |
| `open(bytes, &OpenContext) -> Opened` | The receiver's checks in encryption.md's order, stopping at the first failure with a distinct `OpenError` (`check()` gives its number, `code()` a stable code). |
| `LogView`, `EpochKeys`, `DeviceSeqs` | What opening needs from other crates: log positions, membership, cuts and permissions (`authorise` takes the whole header), and epochs (`bello-log`'s `MembershipLog`); epoch keys, returned owned so they can be unwrapped on demand (chunk 6); device seqs already accepted (`bello-log`'s `accept::AcceptedSeqs`). |
| `OpenError::disposition()` | What to do with a failure: `Hold`, `Drop` (unauthenticated or duplicate), `Quarantine` (signed by a member at its position), `ForkAlertCandidate` (rejected; a fork alert only under `bello-log`'s authenticated fork-evidence rule) or `UpdateNotice` (later suite). |
| `memory::{MemoryLog, MemoryEpochKeys, MemoryDeviceSeqs}` | In-memory implementations of those traits, for tests here and in the data model (chunk D4) until chunks 5 and 6 land. |
| `PublishOrder` | The publish ordering key `(log seq, counter, sender, envelope hash)`, with `Ord`. |

| Check | What | `OpenError` |
| --- | --- | --- |
| 1 | Decode strictly; size, suite, space | `Decode(..)`, `WrongSpace` |
| 2 | Log position (unauthenticated at this point; `bello-log` decides whether a mismatch is fork evidence and whether a hold counts towards the warning) | `HoldForLog`, `Fork` |
| 3 | Sender is a member at that position | `UnknownSender` |
| 4 | Signature (`verify_strict`) | `BadSignature` |
| 5 | Cuts, permission for the kind | `AboveCut`, `KindNotPermitted` |
| 6 | Epoch in effect and its commitment | `UntrustedEpoch`, `WrongEpoch`, `EpochKeyIdMismatch` |
| 7 | Device seq | `Duplicate`; a reused seq opens with `SeqStatus::Reused { accepted }` for the caller to compare plaintexts (`Opened` is `#[must_use]`): a matching plaintext keeps the newer epoch, or the lower envelope hash in the same epoch; anything else is equivocation |
| 8 | Publish ordering | never fails; `Opened::publish_order` |
| 9 | Content key, decrypt, unpad | `MissingEpochKey`, `EpochKeyMismatch`, `Decryption`, `BadPadding` |

Check 10, handing the plaintext to the CRDT layer, is the caller's.

## Tests

- `src/tests/open_checks.rs`: round trips of every kind; every error path; when two checks would fail, the earlier one wins; each header field tampered without the signing key (fails at the first check that reads it, else at the signature) and with it (fails decryption, since the AEAD binds every header byte); wrong epoch, wrong space, untrusted epoch, cuts and permissions; duplicates, reused seqs and honest re-seals; padding boundaries and malformed padding under a valid signature; the 4 MiB limit.
- `src/tests/decode.rs`: wire format sections 16.2 (`enc(TypedKey)`) and 16.4 (the 164-byte header); every decode error.
- `src/tests/vectors.rs`: writes [`docs/design/vectors/envelope.json`](../../docs/design/vectors/envelope.json) and [`key-id.json`](../../docs/design/vectors/key-id.json) with `BELLO_WRITE_VECTORS=1`, and otherwise checks them byte for byte; `docs/design/vectors/check_vectors.py` recomputes every output and error independently.
- `tests/allocation.rs`: with a counting allocator, hostile inputs (a 4 MiB zero array, nested length claims, and headers holding them) fail while allocating under 16 KiB, and a valid 4 MiB envelope decodes for about one copy of its size.
- `tests/properties.rs`: proptest round trips; any single-byte change, truncation or extension is refused; arbitrary bytes never panic; an arbitrary ciphertext with a valid member signature never opens.
- The `envelope_decode` and `envelope_open` fuzz targets in [`fuzz/`](../../fuzz).

Reproducible vectors need fixed nonces, so the tests enable `bello-crypto`'s `known-answer-tests` feature through a dev-dependency only.
