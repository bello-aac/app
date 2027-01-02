# bello-cbor

The deterministic CBOR profile of [the wire format](../../docs/design/encryption-wire-format.md) (sections 1.2 and 1.3): a strict decoder and a canonical encoder, with no dependencies. Every structure that is hashed, signed, encrypted or sent uses it: envelopes now, and the membership log, server frames and the data model's published states later.

- `decode` accepts exactly one item in the profile: unsigned integers, byte and text strings, arrays, maps with unsigned integer keys in strictly ascending order, `false`, `true` and `null`; shortest-form integers and lengths; definite lengths; at most 16 levels of nesting; valid UTF-8; no trailing bytes. Each rule is checked as the input is read, with a distinct `Error` (and a stable `code()` for test vectors). Lengths are checked against the remaining input before anything is allocated.
- `encode` refuses values outside the profile (unsorted or repeated map keys, nesting deeper than 16), so `encode(decode(b)) == b` for every accepted `b`.
- `Fields` reads a map against a schema in ascending key order and reports unknown and missing keys.

Schema rules (which keys a map may hold, fixed sizes, enum values) belong to each structure's decoder, not here.

A small decoder written for the profile was chosen over a general CBOR crate: the profile forbids most of CBOR, and checking each rule directly is easier to audit and fuzz than configuring a general decoder and re-encoding to compare.

## Tests

- `tests/profile.rs` writes [`docs/design/vectors/cbor.json`](../../docs/design/vectors/cbor.json) with `BELLO_WRITE_VECTORS=1` and otherwise checks it is current: 60 accepted and rejected encodings covering every rule. `docs/design/vectors/check_vectors.py` checks the same file with an independent decoder.
- Property tests: round trips of arbitrary values, arbitrary bytes never panic and anything accepted re-encodes identically, and a one-byte change to a canonical encoding never decodes to the same value.
- The `cbor_decode` fuzz target in [`fuzz/`](../../fuzz).
