# bello-cbor

The deterministic CBOR profile of [the wire format](../../docs/design/encryption-wire-format.md) (sections 1.2 and 1.3): a strict decoder and a canonical encoder, with no dependencies. Every structure that is hashed, signed, encrypted or sent uses it: envelopes and the sync server's frames and log headers now, and the membership log and the data model's published states later.

- `decode` accepts exactly one item in the profile: unsigned integers, byte and text strings, arrays, maps with unsigned integer keys in strictly ascending order, `false`, `true` and `null`; shortest-form integers and lengths; definite lengths; at most 16 levels of nesting; valid UTF-8; no trailing bytes. Each rule is checked as the input is read, with a distinct `Error` (and a stable `code()` for test vectors). Lengths are checked against the remaining input before anything is allocated.
- `encode` refuses values outside the profile (unsorted or repeated map keys, nesting deeper than 16), so `encode(decode(b)) == b` for every accepted `b`.
- `Value` has `Uint`, `Bytes`, `Text`, `Array`, `Map`, `Bool` and `Null`, typed accessors and `depth()`. A map is a `Vec<(u64, Value)>` in ascending key order, which is exactly the encoded order; build one from a `BTreeMap<u64, Value>` with `Value::from`.
- `Fields` reads a map against a schema in ascending key order. It reports a missing key when asked for it, and an unknown key when a larger key is asked for (so interleaved with the caller's checks on the fields before it) or at `finish`. `MapReader` (from `Value::into_map`) takes values by key in any order, moving them out. It reports unknown keys where the caller chooses: up front with `only(known)`, before any field check, or at `finish`, after them. The sync server reads log headers with `only` first and frame bodies with `finish`. bello-model keeps its own schema reader for now. The owned accessors (`into_uint`, `into_bytes`, `into_fixed`, `into_text`, `into_bool`, `into_array`, `into_array_n`) move contents out instead of copying them. Both report a `ShapeError`.
- `Writer` builds a message from parts without a tree, including parts already encoded (`raw`), with shortest-form heads; the caller keeps to the structure it announces, and `Writer::value` checks a whole `Value` as `encode` does. `encoded_len` gives a value's encoded length without encoding it.
- `decode_with_limits(bytes, Limits { max_items, max_depth })` bounds untrusted input. A tree takes up to about 40 bytes per one-byte item, so an item budget matters: a container claiming more elements than the budget allows fails with `Error::TooManyItems` at its head, before anything is allocated. Whatever the limits, no container reserves more than 256 elements up front.
- `Decoder` is a borrowing pull decoder (`peek_major`, `uint`, `bytes`, `text`, `bool`, `null`, `array_len`, `map_len`, `map_key`, `value`, `finish`) for reading a known structure with no tree and no copies. `bello-envelope` reads the outer envelope array with it.
- `Error` is `#[non_exhaustive]`, with a stable `code()` for every variant.

Schema rules (which keys a map may hold, fixed sizes, enum values) belong to each structure's decoder, not here.

A small decoder written for the profile was chosen over a general CBOR crate: the profile forbids most of CBOR, and checking each rule directly is easier to audit and fuzz than configuring a general decoder and re-encoding to compare.

## Tests

- `tests/profile.rs` writes [`docs/design/vectors/cbor.json`](../../docs/design/vectors/cbor.json) with `BELLO_WRITE_VECTORS=1` and otherwise checks it is current: 62 accepted and rejected encodings covering every rule. `docs/design/vectors/check_vectors.py` checks the same file with an independent decoder.
- Property tests: round trips of arbitrary values, arbitrary bytes never panic and anything accepted re-encodes identically (and `encoded_len` gives its length), `Writer` output matches `encode`, and a one-byte change to a canonical encoding never decodes to the same value.
- `tests/allocation.rs`: with a counting allocator (`stats_alloc`), a 4 MiB array of zeros and 16 nested arrays each claiming the remaining length fail with limits before allocating, and without limits cost no more than the items they actually hold.
- The `cbor_decode` fuzz target in [`fuzz/`](../../fuzz).
