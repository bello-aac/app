---
title: Encryption wire format
status: review
updated: 2027-01-02
summary: Normative byte-level specification of every structure, label and protocol message in the encryption design, so independent implementations produce identical bytes.
---

# Encryption wire format

This document is **normative**. It is the byte-level companion to [Encryption and key management](encryption.md) (chunk 2 of that design). `encryption.md` governs intent, security properties and behaviour; this document governs bytes. Where the two disagree on bytes, this document wins once accepted; where it disagrees on intent, the disagreement is a bug to be fixed here. Points where the design itself is inconsistent or silent are listed in [discrepancies with encryption.md](#14-discrepancies-with-encryptionmd) and [details this specification fixes](#15-details-this-specification-fixes), for review.

An implementer in any language should be able to produce interoperable bytes from this document, RFC 8949, RFC 9180, RFC 8032, RFC 5869, RFC 8439, draft-irtf-cfrg-xchacha, draft-connolly-cfrg-xwing-kem-11, draft-irtf-cfrg-cpace-21 and RFC 9496 alone.

## Contents

1. [Conventions and canonical encoding](#1-conventions-and-canonical-encoding)
2. [Common types](#2-common-types)
3. [Primitives as used](#3-primitives-as-used)
4. [Label registry](#4-label-registry)
5. [Membership log](#5-membership-log)
6. [Content envelopes](#6-content-envelopes)
7. [Media](#7-media)
8. [Pairing](#8-pairing)
9. [Invitations](#9-invitations)
10. [Recovery kit](#10-recovery-kit)
11. [Server protocol](#11-server-protocol)
12. [Versioning](#12-versioning)
13. [Test vectors](#13-test-vectors)
14. [Discrepancies with encryption.md](#14-discrepancies-with-encryptionmd)
15. [Details this specification fixes](#15-details-this-specification-fixes)
16. [Appendix: worked examples](#16-appendix-worked-examples)

## 1. Conventions and canonical encoding

### 1.1 Notation

- The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119 and RFC 8174.
- Structures are written in CDDL (RFC 8610). `bstr .size 16` is a byte string of exactly 16 bytes. `? n: T` marks an optional map field.
- `||` is byte concatenation. `u8`, `u16` and `u64` are unsigned big-endian integers of 1, 2 and 8 bytes. Byte values are written in lowercase hex.
- A label such as `"bello/log/v1"` stands for its ASCII bytes with no terminator and no length prefix. Where a formula writes `label || 0x00 || ...`, the single zero byte is a separator.
- `H(x)` is SHA-256 of `x`. `enc(x)` is the deterministic CBOR encoding of `x` under section 1.2.
- `HKDF(ikm, salt, info, L)` is HKDF-SHA256 (RFC 5869): Extract with `salt` then Expand with `info` to `L` bytes. "Empty salt" means HashLen (32) zero bytes, which RFC 5869 also specifies when no salt is given.

### 1.2 Deterministic CBOR profile

Every structure that is hashed, signed, encrypted or sent is encoded as CBOR (RFC 8949) under these rules, which are the core deterministic encoding of RFC 8949 section 4.2.1 restricted further:

| Rule | Requirement |
| --- | --- |
| Major types allowed | 0 (unsigned integer), 2 (byte string), 3 (text string), 4 (array), 5 (map), and the simple values `false` (`0xf4`), `true` (`0xf5`) and `null` (`0xf6`). |
| Major types forbidden | 1 (negative integer), 6 (tags), and all of major type 7 except the three simple values above: no floats, no `undefined`, no other simple values. |
| Integers and lengths | Shortest form: values 0 to 23 in the initial byte, then 1, 2, 4 or 8 following bytes only when needed. Integers MUST fit in u64. |
| Lengths | Definite only. Indefinite-length strings, arrays and maps (additional information 31) and the break byte `0xff` are forbidden. |
| Map keys | Unsigned integers only. No duplicates. Sorted in ascending bytewise order of their encodings, which for shortest-form unsigned integers is ascending numeric order. |
| Optional fields | An absent optional field is omitted from the map. It is never encoded as `null` unless the schema writes `/ null`. |
| Lists | `[+ T]` is non-empty. An optional list field that would be empty is omitted, never encoded as an empty array. |
| Booleans | Encoded as `0xf4` or `0xf5`, never as integers. |
| Nesting | At most 16 levels of arrays and maps, counting the outermost. The count restarts inside an embedded encoding carried as a byte string (such as `header_bytes`), which is decoded as its own top-level item. |
| Trailing data | A top-level item MUST occupy exactly the bytes given to the decoder. |

### 1.3 Decoder requirements

A decoder MUST reject, with no partial result:

1. any encoding that breaks section 1.2, detected either directly or by re-encoding the decoded value and comparing bytes;
2. unknown map keys, missing required keys, and fields present in a context where this document says they are absent;
3. enum values not defined in this document (entry types, access operation codes, flags, roles, kinds, algorithms, message types);
4. byte strings of the wrong fixed size, and any value above the limits in section 1.6;
5. text strings that are not valid UTF-8;
6. fixed-shape arrays (`TypedKey`, every access operation, `Cut`, `KeyHistoryLink`, `ProposalRef`, `Transcript`, `LogEntry`, `Envelope`, `InviteMessage`, `QrPayload`, frames and the other arrays written with named elements below) with the wrong number of elements or an element of the wrong type;
7. lists that this document says are sorted (wraps, device id lists, cuts, kit spaces) when they are out of order or contain duplicates.

All of these are decode errors: the structure is rejected as a whole, exactly as for malformed CBOR.

Signed or hashed structures are carried as byte strings holding their exact encoding (`header_bytes`, `wraps_bytes`, `kit_bytes` and so on). Verifiers hash and verify those bytes as received and never re-encode before checking a signature or hash. They still decode the inner bytes strictly under section 1.3.

### 1.4 Text strings

Text strings are UTF-8. Encoders MUST normalise human-entered text (display names, labels) to Unicode NFC before encoding. Decoders check UTF-8 validity only; they do not check normalisation, because text is compared as bytes wherever it matters.

### 1.5 Fixed binary inputs

Inputs to hashes, signatures, HKDF `info`, HPKE `info` and AEAD associated data are not CBOR. They are concatenations of labels, separator bytes, fixed-length ids and hashes, and fixed-width big-endian integers, exactly as each formula states. Ids and hashes are fixed length, so no length prefixes appear.

### 1.6 Size limits

Decoders and servers MUST reject anything larger. Limits marked "new" are introduced by this document; the design states only that limits exist.

| Item | Maximum | Source |
| --- | --- | --- |
| Encoded `LogEntry` | 262 144 bytes (256 KiB) | encryption.md |
| Wraps in one entry | 200 | new (fits in 256 KiB with headroom) |
| Keys on a space's access list | 199 with flags admin, member or device, plus at most 1 recovery key | new; enforced by the server at `add` (section 11.5), so a new-epoch entry that wraps to every device and the recovery key always fits in 200 wraps |
| Access operations in one entry | 64, and inner operations in one `propose` 16 | new |
| Pending proposals made by admin keys | 64 (a recovery proposal doesn't count) | new; enforced by the server at `propose` (section 5.4.1) |
| Devices in one `AuthorRecord` | 64 | new |
| Encoded `Envelope` | 4 194 304 bytes (4 MiB) | new; the data model design keeps payloads within it (see [envelope sizes](data-model.md#envelope-sizes)) |
| Publish counter | 2^53 | encryption.md |
| Display name, device label | 128 bytes of UTF-8 | new |
| Server origin | 255 bytes | new |
| Mailbox message | 65 536 bytes (64 KiB) | new |
| Spaces in one pairing offer | 32 | new |
| Spaces in one recovery kit | 32 | new (keeps the kit QR within version 40, level M) |
| Server protocol frame | 4 325 376 bytes (4 MiB + 128 KiB) | new |
| Media upload part | 1 048 576 bytes (1 MiB) | new |
| Push token | 512 bytes | new |

## 2. Common types

```cddl
space-id    = bstr .size 16     ; random, chosen by the creating device
document-id = bstr .size 16     ; random
author-id   = bstr .size 16     ; random
key-id      = bstr .size 16     ; section 2.2
device-id   = key-id            ; key id of a device's content signing key
hash32      = bstr .size 32
time        = uint              ; seconds since 1970-01-01T00:00:00Z, UTC, no leap seconds
origin      = tstr              ; section 2.4

TypedKey = [alg: uint, key: bstr]
```

### 2.1 Typed keys

| `alg` | Algorithm | `key` length | Encoding of `key` |
| --- | --- | --- | --- |
| 1 | Ed25519 | 32 | RFC 8032 public key encoding |
| 2 | X-Wing, draft-connolly-cfrg-xwing-kem-11 | 1216 | The draft's public key encoding (ML-KEM-768 encapsulation key, 1184 bytes, then X25519 public key, 32 bytes) |
| 3 | Reserved: ML-DSA-65 | | Not valid in suite 1 |
| 4 to 15 | Reserved: later KEMs and signatures | | Not valid in suite 1 |

Every field below that holds a signing key requires `alg` 1; every field that holds a KEM key requires `alg` 2. A `TypedKey` whose `key` length does not match its `alg` is rejected.

An Ed25519 public key MUST be the canonical encoding (y < p, and the sign bit clear when x = 0) of a point in the prime-order subgroup. Decoders, the server included, reject every other 32-byte value: values that are not a curve point, small-order points, non-canonical encodings and points with a small-order component. So the server's access list and every client accept exactly the same keys, and each key has exactly one encoding and one key id (section 2.2). The cases are in `ed25519-keys.json` (section 13). An X-Wing public key MUST pass the ML-KEM-768 encapsulation key check (FIPS 203 section 7.2) on its first 1184 bytes.

### 2.2 Key ids and device ids

```
key_id = first 16 bytes of H("bello/key-id/v1" || 0x00 || u16(alg) || key)
```

Keys are hashed exactly as encoded. Because only the canonical encoding of an Ed25519 key is accepted (section 2.1), one key cannot have two key ids.

A **device id** is the key id of a device's content signing key. It identifies the device in the access list, in access operations, removals and cuts, and in connection authentication. A device's log signing key id and KEM key id are computed the same way from those keys. For the recovery key, its device id is the key id of its Ed25519 key, which serves as both its content and log signing key (encryption.md, [recovery kit](encryption.md#recovery-kit)). All key ids in a space are unique (invariant 4).

### 2.3 Entry hash and trust anchors

```
entry_hash = H("bello/log-entry/v1" || 0x00 || header_bytes)
```

```cddl
TrustAnchor = {
  1: space-id,
  2: hash32,        ; genesis entry hash
  3: uint,          ; head seq
  4: hash32,        ; entry hash at head seq
  5: origin,        ; sync server hosting the space
}
```

Recovery kits carry a reduced anchor with no head (section 10).

### 2.4 Server origin

A server is identified by its origin, serialised as ASCII `https://` followed by the host and, only if it is not 443, `:` and the port in decimal without leading zeros. The host is lowercase; internationalised names use their A-label form (punycode); IPv6 literals are in brackets as in RFC 3986. No path, query, fragment, userinfo or trailing slash. Example: `https://sync.example.org`. The WebSocket endpoints are derived from it (section 11.1). Decoders reject an origin that does not match this form.

The mailbox origin of an invitation link (section 9.1) is formed from the link's scheme, host and port under these rules; a link whose scheme is not `https` is rejected.

## 3. Primitives as used

| Primitive | Parameters in suite 1 |
| --- | --- |
| Ed25519 | RFC 8032 pure Ed25519 (no prehash, no context string at the RFC level). Signatures are 64 bytes `R \|\| S`. Verification uses the `verify_strict` semantics of `ed25519-dalek` 3.x: reject non-canonical `S`, and small-order public keys and `R` values. Public keys MUST also be the canonical encoding of a point in the prime-order subgroup (section 2.1), which `verify_strict` alone does not require: it accepts non-canonical `y` and points with a small-order component. The edge cases are pinned by test vectors (`ed25519-keys.json`, section 13). Private keys are 32-byte RFC 8032 seeds. |
| HPKE | RFC 9180, `kem_id` `0x647a` (X-Wing draft -11), `kdf_id` `0x0001` (HKDF-SHA256), `aead_id` `0x0003` (ChaCha20-Poly1305). Single-shot APIs. Base mode for wraps, PSK mode for pairing. `enc` is 1120 bytes. |
| X-Wing keys | Private keys are 32-byte seeds expanded as in draft -11. Deterministic derivation from a seed (recovery, section 10.4) uses the draft's seed expansion directly. |
| XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha, 32-byte key, 24-byte random nonce, 16-byte tag appended to the ciphertext. |
| ChaCha20-Poly1305 | RFC 8439, 32-byte key, 12-byte nonce, 16-byte tag appended. Used by HPKE, pairing channel messages and media STREAM. |
| HKDF | HKDF-SHA256, RFC 5869. |
| Hash | SHA-256. |
| PAKE | CPace, draft-irtf-cfrg-cpace-21, cipher suite `CPACE-RISTR255-SHA512`: group ristretto255 (RFC 9496), hash SHA-512, initiator-responder setting. Only for pairing by code (section 8.7). The session key (ISK) is 64 bytes. |

### 3.1 Padding

Applied to every envelope plaintext, every log body plaintext and every media file before encryption. For a plaintext of `n` bytes, let `L = n + 1`:

```
padded_len(n) = 256                      if L <= 256
              = padme(L)                 otherwise
padme(L):  E = floor(log2(L))            ; index of the highest set bit
           S = floor(log2(E)) + 1        ; bit length of E
           mask = 2^(E - S) - 1
           return (L + mask) & ~mask
pad(p) = p || 0x80 || 0x00 * (padded_len(len(p)) - len(p) - 1)
```

Unpadding strips trailing `0x00` bytes, then requires the last remaining byte to be `0x80` and removes it. Any other result, including an all-zero buffer, is rejected. Receivers also reject a padded plaintext whose length is not `padded_len` of the recovered length, so padding cannot carry a covert length. Examples are in [section 16](#16-appendix-worked-examples).

## 4. Label registry

Every label is ASCII, starts with `bello/` and ends with a version `/v1`. No label string is used for two purposes.

### 4.1 Signature contexts

Every Ed25519 signature is over `context || 0x00 || payload`. Payloads are fixed length.

| Context | Payload (bytes) | Signer | Section |
| --- | --- | --- | --- |
| `bello/envelope/v1` | `H(header_bytes) \|\| H(ciphertext)` (64) | Sender's content signing key | 6.2 |
| `bello/log/v1` | `H(header_bytes)` (32) | Signer's log signing key, or the recovery key | 5.5 |
| `bello/conn/v1` | `H(origin) \|\| space id \|\| challenge \|\| exporter` (32 + 16 + 32 + 32 = 112) | Content signing key or recovery key | 11.3 |
| `bello/pairing/v1` | Pairing transcript hash \|\| space id (32 + 16 = 48) | Each new per-space signing key | 8.6 |
| `bello/invite/v1` | `H(M1) \|\| H(M2 field 1)` (64) | Each new per-space signing key of the invitee | 9.5; see [D3](#14-discrepancies-with-encryptionmd) |
| `bello/up-to-date/v1` | `H(body_bytes)` of an `UpToDateQr` (32) | The displaying device's content signing key | 8.1; new |

### 4.2 HKDF labels

`info = label || 0x00 || fields`. When there are no fields, `info = label || 0x00`.

| Label | IKM | Salt | Fields after `0x00` | L | Output |
| --- | --- | --- | --- | --- | --- |
| `bello/content/v1` | Epoch key | Space id | document id (16) \|\| u8(kind) \|\| u64(epoch) | 32 | Envelope content key |
| `bello/log-body/v1` | Epoch key | Space id | u64(epoch) | 32 | Log body key |
| `bello/epoch-commit/v1` | Epoch key | Space id | u64(epoch) | 32 | `epoch_key_id` |
| `bello/wrap-seed/v1` | Epoch key | Space id | u64(seq) \|\| prev hash (32) \|\| u64(body epoch) \|\| recipient key id (16) | 64 | X-Wing `eseed` of an epoch-key wrap (section 5.3); new |
| `bello/pairing/pake/v1` | PAKE session key | Empty | PAKE transcript hash (32) | 32 | HPKE PSK for pairing by code |
| `bello/invite/id/v1` | Invitation secret `k` (32) | Empty | none | 16 | Invitation mailbox id |
| `bello/invite/a2t/v1` | `k` | Empty | none | 32 | AEAD key, admin to invitee |
| `bello/invite/t2a/v1` | `k` | Empty | none | 32 | AEAD key, invitee to admin |
| `bello/sas/v1` | Invitation transcript hash | Empty | none | 8 | Safety code: `u64(output) mod 1 000 000`, six decimal digits with leading zeros |
| `bello/recovery/sign/v1` | Recovery seed (32) | Space id | none | 32 | Ed25519 seed of the space's recovery key |
| `bello/recovery/kem/v1` | Recovery seed (32) | Space id | none | 32 | X-Wing seed of the space's recovery key |
| `bello/local/v1` | Local storage key | Empty | u16(table id) \|\| record id (16) | 32 | Per-record local key (device-local, not on the wire; only if chunk 11 chooses per-record AEAD). Table id `0xFFFF` is reserved for the insecure test key wrappers (4.6) and never used by local storage |

### 4.3 HPKE labels

| Label | Use | Exact bytes |
| --- | --- | --- |
| `bello/wrap/v1` | Base mode `info` for an epoch-key wrap | `label \|\| 0x00 \|\| space id \|\| u64(seq) \|\| prev hash (32) \|\| u64(body epoch) \|\| epoch_key_id (32) \|\| recipient key id (16)` (126 bytes). `aad` is empty. |
| `bello/pairing/hpke/v1` | PSK mode `info` | `label \|\| 0x00 \|\| rendezvous id (16)` (38 bytes) |
| `bello/pairing/psk/v1` | PSK mode `psk_id` | Label only, no separator (20 bytes) |
| `bello/pairing/s2d/v1` | Exporter context, L = 32 | Label only, no separator. Channel key, scanning device to displaying device. |
| `bello/pairing/reply/v1` | Exporter context, L = 32 | Label only, no separator. Channel key, displaying device to scanning device. |

### 4.4 Hash labels

| Label | Formula | Section |
| --- | --- | --- |
| `bello/key-id/v1` | `H(label \|\| 0x00 \|\| u16(alg) \|\| key)[0..16]` | 2.2 |
| `bello/log-entry/v1` | `H(label \|\| 0x00 \|\| header_bytes)` | 2.3 |
| `bello/wraps/v1` | `H(label \|\| 0x00 \|\| wraps_bytes)` | 5.3 |
| `bello/sas-commit/v1` | `H(label \|\| 0x00 \|\| nonce (32))` | 9.4 |
| `bello/invite/transcript/v1` | `H(label \|\| 0x00 \|\| H(M1) \|\| H(M2) \|\| nonce (32))` | 9.5 |
| `bello/pairing/transcript/v1` | `H(label \|\| 0x00 \|\| rendezvous id \|\| H(pairing public key) \|\| enc (1120) \|\| H(P1 ciphertext))` | 8.6 |
| `bello/pairing/space/v1` | `H(label \|\| 0x00 \|\| pairing transcript hash \|\| space id)`, stored in the log per space | 8.6; new |
| `bello/pairing/code/v1` | `H(label \|\| 0x00 \|\| mailbox id (16) \|\| u64(nameplate number) \|\| H(slot 0 content) \|\| H(slot 1 content))`, the PAKE transcript hash of a pairing by code | 8.7; new |
| `bello/kit/v1` | `H(label \|\| 0x00 \|\| kit_bytes)[0..4]` | 10.1 |
| `bello/envelope-hash/v1` | `H(label \|\| 0x00 \|\| envelope_bytes)` | 6.3; new, see [D6](#14-discrepancies-with-encryptionmd) |
| `bello/kit-words/v1` | `H(label \|\| 0x00 \|\| seed)[0]` | 10.2; new |
| `bello/kit-space/v1` | `H(label \|\| 0x00 \|\| space id \|\| genesis hash[0..16])[0..2]` | 10.3; new |
| `bello/crdt-peer/v1` | `H(label \|\| 0x00 \|\| space id \|\| document id \|\| device id \|\| u64(session))[0..8]`, read as a big-endian u64 CRDT peer id | new; [data model](data-model.md#peer-binding-and-attribution) |
| `bello/render/v1` | `H(label \|\| 0x00 \|\| enc([VoiceChoice, lang, speech text]))`, the render key of rendered speech | new; [data model](data-model.md#voice-document) |
| `bello/link-id/v1` | `H(label \|\| 0x00 \|\| link id \|\| library id)[0..16]`, the local id of an item adopted from a library space | new; [data model](data-model.md#link-library-spaces) |
| `bello/verdicts/v1` | `H(label \|\| 0x00 \|\| space id \|\| u64(head seq) \|\| head entry hash \|\| v(0) \|\| ... \|\| v(head seq))`, where `v(s)` is one byte for the entry at seq `s`: 1 valid, 2 no-op by a non-member signer, 3 no-op invalid by a member. The verdict digest two devices compare to confirm a join whose key history chain passed over an epoch (encryption.md, receiving epoch keys, rule 7); compared in full, through the "check this device is up to date" scan | new |
| `bello/kit-record/v1` | `H(label \|\| 0x00 \|\| space id \|\| u64(head seq) \|\| verdict digest)[0..2]` | 10.3; new |
| `bello/state/v1` | `H(label \|\| 0x00 \|\| enc(document deep value))`, the document state hash | new; [data model](data-model.md#encoding-published-states-and-hashes) |

### 4.5 AEAD associated data

| Ciphertext | AEAD | Associated data |
| --- | --- | --- |
| Log body | XChaCha20-Poly1305 | `space id \|\| u64(seq) \|\| prev hash \|\| signer key id` (72 bytes) |
| Envelope | XChaCha20-Poly1305 | `header_bytes` |
| Epoch-key wrap | HPKE base | Empty |
| Pairing first message (P1) | HPKE PSK | Empty |
| Pairing channel message | ChaCha20-Poly1305 | Rendezvous id (16 bytes) |
| Invitation message n | XChaCha20-Poly1305 | `"bello/invite/msg/v1" \|\| 0x00 \|\| mailbox id \|\| u8(n)` (37 bytes) |
| Media segment | ChaCha20-Poly1305 | Empty |

### 4.6 Device-local labels

These never leave the device and never reach the server. They are listed so no other use picks the same label.

| Label | Use | Exact bytes |
| --- | --- | --- |
| `bello/keyblob/v1` | Plaintext the core hands to the platform `KeyWrapper` for one device key | `label \|\| 0x00 \|\| u8(purpose) \|\| space id (16) \|\| secret (32)` (66 bytes). Purpose 1 is the content signing key (device class), 2 the KEM key (device class), 3 the log signing key (admin class). The core checks the whole header after unwrapping. |
| `bello/test-key-wrapper/v1` | Associated data of the insecure software wrappers used only in tests and tooling (`bello_core::keys::insecure`) | `label \|\| 0x00 \|\| u8(class) \|\| key id (16) \|\| record id (16) \|\| key name`, with class 1 for device and 2 for admin. These wrappers derive their sealing keys with `bello/local/v1` and table id `0xFFFF`, which local storage must never use. |

**Stored key record.** A device keeps its wrapped keys for one space in a record (`WrappedSpaceKeys`), also device-local:

`u8(version = 1) || space id (16) || u8(flags) || blob(content signing) || blob(KEM) || [blob(log signing)]`

`blob(x)` is `u32(len(x)) || x`, big-endian, with `1 <= len(x) <= 4096`. Flag bit `0x01` means the log signing blob is present; other bits must be zero, and no bytes may follow the last blob. Each blob is what the platform `KeyWrapper` returned for a `bello/keyblob/v1` plaintext, and starts with the wrapping key id. Version 1 implies the wrapping key names `bello.device.v1` (content signing and KEM blobs) and `bello.admin.v1` (log signing blob); using a new key name needs a new record version. The record is not authenticated as a whole: the space id in it is confirmed only when a blob unwraps, because each blob binds its space id.

### 4.7 PAKE inputs

| Label | Use | Exact bytes |
| --- | --- | --- |
| `bello/pairing/cpace/v1` | CPace channel identifier `CI` for pairing by code (section 8.7) | `label \|\| 0x00 \|\| u64(nameplate number)` (31 bytes) |

## 5. Membership log

### 5.1 Log entry

```cddl
LogEntry = [
  header_bytes: bstr,          ; enc(LogHeader)
  signature:    bstr .size 64,
  body:         bstr,          ; XChaCha20-Poly1305 ciphertext of pad(enc(LogBody))
  wraps_bytes:  bstr / null,   ; enc(Wraps), or null when there are no wraps
]
```

`wraps_bytes` is `null` if and only if header field 11 is absent.

### 5.2 Log header

```cddl
LogHeader = {
  1: uint,              ; suite, 1
  2: space-id,
  3: uint,              ; seq: 0 for genesis, then previous seq + 1
  4: hash32,            ; prev hash: entry hash at seq - 1; 32 zero bytes for genesis
  5: key-id,            ; signer key id: log signing key id, or the recovery device id
  6: uint,              ; body epoch
  7: hash32,            ; body epoch_key_id
  8: bool,              ; starts a new epoch
  9: bstr .size 24,     ; body nonce, random
  10: hash32,           ; H(body), the body ciphertext as carried in LogEntry
  ? 11: hash32,         ; wraps hash, present iff wraps_bytes is not null
  ? 12: [+ AccessOp],   ; access operations, section 5.4
}
```

Rules:

- Field 8 is `true` for genesis (body epoch 0) and otherwise exactly when body epoch equals the current epoch plus one. When `false`, body epoch equals the current epoch. The current epoch counts every entry with field 8 `true`, valid or not (encryption.md, [forged and invalid entries](encryption.md#forged-and-invalid-entries)).
- When field 8 is `false`, field 7 equals field 7 of the entry that started the current epoch. When field 8 is `true`, field 7 is the commitment of the new key. The honest server tracks field 7 of the entry that started the current epoch and refuses a mismatch (section 11.5), so a mismatch is a forgery.
- Field 10 is an unlabelled SHA-256 so the server can check it without any key; see [D1](#14-discrepancies-with-encryptionmd).
- Decoding checks, in this order: the suite, if the map's first key is 1 holding an unsigned integer (read first, as for envelope headers, section 6.4); then the whole header under the CBOR profile, within 4096 data items (map keys count; the largest valid header has under 1000); then that it holds no key other than 1 to 12; then each field in key order, access operations and their keys (section 2.1) included. As in every suite, the header is a map whose first key is 1, the suite, so a header from a later suite is reported as an unsupported suite (section 12; status 8 from the server) and not as malformed, whatever else it contains, while a header with a key 0 is malformed.

### 5.3 Wraps

```cddl
Wraps = [+ Wrap]                 ; sorted by field 1 ascending (bytewise), no duplicates
Wrap = {
  1: key-id,                     ; recipient KEM key id
  2: bstr .size 1120,            ; HPKE enc
  3: bstr .size 48,              ; HPKE ciphertext: 32-byte epoch key + 16-byte tag
}
wraps_hash = H("bello/wraps/v1" || 0x00 || wraps_bytes)
```

Each wrap is RFC 9180 base mode with a derandomized encapsulation:

```
seed            = HKDF(body epoch key, space id,
                       "bello/wrap-seed/v1" || 0x00 || u64(seq) || prev hash || u64(body epoch) || recipient key id, 64)
(ss, enc)       = X-Wing EncapsulateDerand(pkR = recipient X-Wing key, eseed = seed)     ; draft -11
context         = KeySchedule(mode_base, ss, info = bello/wrap/v1 info (section 4.3), psk = "", psk_id = "")
ciphertext      = context.Seal(aad = empty, pt = body epoch key)                         ; sequence number 0
```

As everywhere in HPKE with X-Wing (draft-ietf-hpke-pq), the KEM's shared secret goes into the key schedule unchanged, and the receiver runs the ordinary `SetupBaseR` and `Open`. The `seq` and `prev hash` in the seed and the info are those of the entry carrying the wrap. Every wrap in an entry carries the body epoch key. The recovery key's recipient key id is the key id of its X-Wing key.

**Checking wraps (clients).** Because the seed comes from the epoch key, a wraps section is a function of the key, the entry's position and the recipients' public keys. A client classifying an entry (after the forgery test, which checks only the wraps hash):

1. If it holds a key whose commitment equals header field 7, it recomputes every wrap from that key and the recipient's X-Wing public key in the valid log just after the entry (the new device's key from the body's `DeviceRecord`, a new recovery key from the `RecoveryRecord`), and requires `enc` and the ciphertext of each to equal the recomputed ones. Any difference makes the entry invalid by a member (`wraps`).
2. Otherwise, if the section has a wrap addressed to the client's own KEM key id, it opens it (`SetupBaseR` with its X-Wing private key and the info, then `Open`) and checks the key's commitment against field 7. A wrap that doesn't open, or whose key fails the commitment, makes the entry invalid by a member (`wraps`) on this client without its body being read: every client holding the key finds in step 1 that the same wrap differs, because a wrap equal to the derivation always opens to the key.
3. Otherwise the client holds no key for the entry. If the entry starts an epoch that the key history chain the client walked passes over (section 5.7), the entry is a no-op (`unreadable` on this client; clients holding the key report the actual reason). This is the one verdict the client can't check; it confirms its view through the verdict digest before acting (section 4.4). If not, the client stops at the entry until it has the key; for a client that is a member on the server's list and not removed by the entry, the recipient check (encryption.md's rule on wraps addressed to every remaining device) already made it invalid.

The verdict, valid or no-op, is the same on every client that holds the keys involved, or whose key history chain is honest; only the reason can differ (section 15).

### 5.4 Access operations

```cddl
AccessOp = AddOp / RemoveOp / SetFlagOp / ProposeOp / CancelOp / ExecuteOp
AddOp       = [1, content: TypedKey, log: TypedKey / null, flag: flag]
RemoveOp    = [2, device-id]
SetFlagOp   = [3, device-id, flag]
ProposeOp   = [4, [+ InnerOp]]
CancelOp    = [5, ProposalRef]
ExecuteOp   = [6, ProposalRef]
DeleteOp    = [7]                          ; only inside ProposeOp
InnerOp     = AddOp / RemoveOp / SetFlagOp / DeleteOp

flag = 1 / 2 / 3 / 4                       ; 1 admin, 2 member, 3 device, 4 recovery
ProposalRef = [seq: uint, entry_hash: hash32]   ; the entry holding the proposal
```

| Op | Fields | Constraints |
| --- | --- | --- |
| `add` | Content signing key (alg 1); log signing key (alg 1) or `null`; flag | Log key required for flags 1 and 2; `null` for flags 3 and 4 (the recovery key's Ed25519 key is its content key and serves as its log key). Each key MUST be a valid Ed25519 public key: the canonical encoding (y < p, and the sign bit clear when x = 0) of a point in the prime-order subgroup (section 2.1). This is a decoding rule (section 1.3), so it applies to every `add`, including one inside a `propose`, when the header is decoded; an entry holding any other key is refused. The content key and log key MUST differ, and neither key id may equal any key id currently on the list. The device id is computed from the content key; the sponsor is the signer's device (for an `add` applied by `execute`, the proposer's device); the server records its receive time. |
| `remove` | Device id | The device must be on the list after the preceding ops. |
| `set-flag` | Device id, new flag | Flags 1 and 2 only. It changes the flag of an admin or member device: a `set-flag` to the flag the device already has is refused. |
| `propose` | Inner ops | At most one `propose` per entry. The proposal is identified by the containing entry's `[seq, entry hash]`; its **proposer** is the signer's device. The inner ops' permissions and targets are checked when executed, not when proposed; their encoding, including key validity, is checked when the entry is decoded. |
| `cancel` | Proposal ref | The proposal must be pending. |
| `execute` | Proposal ref | The proposal must be pending and executable (section 5.4.1). The server applies the proposal's inner ops at this point. |
| `delete-space` | None | Only inside `propose`. |

"Currently on the list" in the `add` rule means the list as it stands, not every key ever added: a repair entry (section 5.8, type 6 field 16) re-adds keys that only a no-op entry removed.

**Recovery proposals.** A recovery add device entry carries `[add(content, log, 2), propose([set-flag(that device id, 1)])]`; its proposal ref is its own `[seq, entry hash]` and its proposer is the recovery key. The pending admin, or any admin, later signs `[execute(that ref)]`.

#### 5.4.1 Server rules

The server applies the ops of an entry in array order, atomically with the entry: if any op fails, the whole entry is refused. It judges each op's permission by the signer's flag as it was before the entry, and each op's target against the list as it stands after the preceding ops. The rules below replace, for the wire, the coarser table in encryption.md's [access list](encryption.md#access-list) section.

| Signer's flag | May |
| --- | --- |
| Admin (1) | `add` with flag 1, 2 or 3; `add` with flag 4 only when no recovery key is on the list; `remove` a device with flag 1, 2 or 3; `set-flag(d, 1)` on a member device; `propose` with any inner ops; `cancel` a pending proposal whose proposer is a different device from the signer; `execute` any pending, executable proposal, including a recovery activation. |
| Member (2) | `add` with flag 2 (the signer becomes the sponsor); `remove` itself, or a device with flag 1, 2 or 3 that it sponsored (whatever that device's flag is now, so including a sponsored device later set to admin, with the last-admin rule as the backstop; never the recovery key, which is removed only by an executed proposal); `execute` the recovery proposal of the type 12 entry that added the signer's own device. Nothing else: no `propose`, no `cancel`. |
| Recovery (4) | Only an entry whose ops are exactly `[add(content, log, 2), propose([set-flag(that device id, 1)])]`, and only while no proposal whose proposer is the recovery key is pending. |
| Device (3) | Nothing. Device keys connect and download only. |
| Any | The list never loses its last admin key: at least one key with flag 1 remains after all of the entry's ops. After an entry whose ops (including inner ops applied by an `execute`) remove its own signer's device, the next entry must start a new epoch and be signed by a different device. The list holds at most 199 keys with flags 1 to 3 and at most one with flag 4. At most 64 proposals made by admin keys may be pending at once, counted after the entry's preceding ops (so a `cancel` earlier in the same entry makes room); a `propose` beyond that is refused. A recovery proposal doesn't count, so pending admin proposals never block a kit recovery. |

The server only sees devices, so "a different device from the proposer" is all it checks for `cancel`. The author-level rule, that an admin cannot cancel a proposal made by any device of their own author, is checked by clients under the permission matrix.

**Executing a proposal.** When an `execute` op is applied:

1. The proposal is pending: not cancelled, not executed and not lapsed.
2. Delay: the server receive time of the executing entry is at least the server receive time of the proposing entry plus 259 200 seconds (72 hours).
3. The proposer is still on the list with the flag it had when it proposed.
4. The inner ops are authorised by the **proposer's** flag, not the executor's. An admin proposer may use any inner op, including those allowed only as `execute`: `set-flag(d, 2)` on an admin device, `remove` or `add` of a recovery key (replacing or removing it), and `delete-space`. A recovery proposer may use only `set-flag(d, 1)` on the device its type 12 entry added, which must still be on the list with flag 2.
5. The inner ops' targets are judged against the list at execute time, in order, followed by the rest of the executing entry's ops. If any inner op fails, the whole entry is refused.

**Lapsed proposals.** A pending proposal lapses, and can no longer be executed or cancelled, when its proposer is removed from the list or its flag changes, and, for a recovery proposal, when the device it would promote is removed. A lapse takes effect as soon as the op that causes it is applied, including an inner op of an `execute` (the proposal being executed is not lapsed by its own inner ops), so later ops in the same entry see it, and re-adding or re-flagging the key afterwards doesn't revive the proposal. `ProposalState` shows it as lapsed (state 4).

**Space deletion.** Executing `delete-space` makes the space read-only at once: the server refuses every append and upload, still serves fetches so members can copy their data out, and deletes everything 30 days later. Deletion cannot be undone after execution; the 72-hour proposal window is the time to cancel it. An undo operation would give a thief holding an admin device the same power, so none exists.

**Clients and timing.** Clients cannot check server receive times, so they leave rule 2 out of the [forgery test](#59-forgery-test) and instead alert when an `execute` appears sooner than 72 hours after they first saw the proposal.

### 5.5 Body encryption and signature

```
log_body_key = HKDF(epoch key of body epoch, space id, "bello/log-body/v1" || 0x00 || u64(body epoch), 32)
body         = XChaCha20-Poly1305-Encrypt(log_body_key, nonce = header field 9,
                                          aad = space id || u64(seq) || prev hash || signer key id,
                                          pt = pad(enc(LogBody)))
signature    = Ed25519-Sign(signer, "bello/log/v1" || 0x00 || H(header_bytes))
```

### 5.6 Log body

A body is one map. Field numbers are shared across entry types so the same concept always has the same number.

```cddl
LogBody = {
  1: uint,                   ; entry type, section 5.8
  ? 2: AuthorRecord,         ; author
  ? 3: author-id,            ; target or subject author
  ? 4: role,
  ? 5: bool,                 ; can publish
  ? 6: time,                 ; end date
  ? 7: DeviceRecord,         ; device being added
  ? 8: Transcript,
  ? 9: [+ device-id],        ; removed devices
  ? 10: [+ Cut],
  ? 11: KeyHistoryLink,      ; previous valid epoch key
  ? 12: SpaceSettings,
  ? 13: RecoveryRecord,
  ? 14: ProposalRef,
  ? 15: LogBody,             ; action, for propose and execute (one level only)
  ? 16: [+ device-id],       ; devices restored to the server list by a repair entry
}

role = 1 / 2 / 3 / 4         ; 1 admin, 2 editor, 3 viewer, 4 pending admin
Transcript = [kind: 1 / 2, hash: hash32]     ; 1 pairing, 2 invitation
Cut = [device-id, seq: uint]                 ; highest contiguous accepted device seq, 0 if none
KeyHistoryLink = [epoch: uint, key: bstr .size 32]
```

Lists of device ids and cuts are sorted ascending by device id, with no duplicates.

### 5.7 Records

```cddl
AuthorRecord = {
  1: author-id,
  2: tstr,                   ; display name
  3: role,
  4: bool,                   ; can publish
  ? 5: time,                 ; end date
  6: [+ DeviceRecord],       ; exactly one device wherever an AuthorRecord appears in suite 1
}

DeviceRecord = {
  1: TypedKey,               ; content signing key, alg 1; its key id is the device id
  ? 2: TypedKey,             ; log signing key, alg 1; required for author devices, absent for device-only members
  3: TypedKey,               ; KEM key, alg 2
  ? 4: tstr,                 ; label; required for device-only members
}

RecoveryRecord = {
  1: TypedKey,               ; Ed25519 recovery key, alg 1
  2: TypedKey,               ; X-Wing recovery key, alg 2
}

SpaceSettings = {            ; defined by the data model design
  1: 1 / 2,                  ; space kind: 1 communicator, 2 library
  2: { + uint => document-id },  ; document directory: document type code (1 to 5) => document id
  3: PublishRules,
}

PublishRules = {
  1: bool,                   ; calendar live add; false at genesis
}
```

"Can publish" is `true` for admins, `false` for viewers and pending admins, and either value for editors.

**Key history link.** Field 11 carries the epoch number and key of the last **valid** epoch before this entry. A device checks that `HKDF(key, space id, "bello/epoch-commit/v1" || 0x00 || u64(epoch), 32)` equals header field 7 of the valid entry that started that epoch, and that no valid entry started an epoch between them.

**Walking the chain.** Epoch numbers count every entry with header field 8 `true`, so exactly one entry in the chain started each epoch. To walk back from the key of epoch e, a device decrypts the body of the entry that started epoch e (section 5.5), takes its link (field 11 of the body, or of the field 15 action in an execute), and checks the linked key against field 7 of the entry that started the linked epoch, as above. It repeats down to epoch 0, whose genesis entry has no link. Epochs strictly between a link's epoch and the epoch of the entry carrying it were started by no-op entries.

### 5.8 Entry types

R = required, O = optional, blank = absent. "Epoch" is header field 8. Access ops show the mapping that invariant 8 requires: header ops MUST equal exactly the ops derived from the body, in this order.

| Type | Entry | Body fields | Epoch | Wraps | Access ops |
| --- | --- | --- | --- | --- | --- |
| 1 | Genesis | 2 R (role admin, one device), 12 R | true, epoch 0 | Creator's device | `add(device, 1)` |
| 2 | Add author | 2 R (one device, role not pending admin), 8 R (kind 2) | false | New device | `add(device, 1 if role admin else 2)` |
| 3 | Change role | 3 R, 4 R, 5 R, 10 R (every device of the author) | false | None | `set-flag(d, 1)` for each device when promoting to admin; `set-flag(d, 2)` for each device when demoting an admin (only as an action, see below); none otherwise |
| 4 | Add device | 3 R, 7 R (with log key), 8 R | false | New device | `add(device, author's flag)` |
| 5 | Add device-only member | 7 R (no log key, label), 8 R (kind 1) | false | New device | `add(device, 3)` |
| 6 | Remove device or author | 9 R, 10 R, 11 R, 3 O (set when a whole author is removed), 16 O (repair) | true | Every remaining device and the recovery key | `remove(d)` for each in 9 that is on the server's list (see below), then `add(...)` for each in 16 with its keys and flag from the valid log |
| 7 | Self-removal | 9 R (the signer's own device, plus any devices it sponsored), 10 R, 3 O (set when the author leaves) | false | None | `remove(d)` for each in 9 |
| 8 | Rotate | 11 R | true | Every device and the recovery key | None |
| 9 | Change space settings | 12 R | false | None | None |
| 10 | Add recovery key | 13 R | false | Recovery key | `add(recovery Ed25519 key, null, 4)` |
| 11 | Replace or remove recovery key | 13 O (absent means remove), 11 R in execute only | true in execute | Every device and the new recovery key | `remove(old recovery)`, then `add(new, null, 4)` if 13 present |
| 12 | Recovery add device | 2 R (role pending admin, one device) | false | New device | `add(device, 2)`, `propose([set-flag(device, 1)])` |
| 13 | Propose delayed action | 15 R (the action without 10 and 11) | false | None | `propose(ops the action implies)` |
| 14 | Cancel delayed action | 14 R; when cancelling a recovery also 3 R, 9 R, 10 R, 11 R | true when cancelling a recovery, else false | As type 6 when cancelling a recovery, else none | `cancel(ref)`, then `remove(d)` for each in 9 |
| 15 | Execute delayed action | 14 R, 15 R (the action, now with 10 and 11 where it requires them); 3 O, 9 O, 10 O only as below | As the action | As the action | `execute(ref)`, then `remove(d)` for each top-level 9 |
| 16 | Delete space | None | false | None | `delete-space`, inside the `propose` of a type 13 entry |

**Space settings validity.** Field 12 is checked at each entry's own position, by the same code that applies the permission matrix:

1. In a genesis entry, the directory holds exactly the document type codes 1 to 5 with five distinct document ids, and live add is `false`.
2. In a type 9 entry, the space kind equals the current kind, and the directory holds every current entry unchanged. Any additional entry uses a type code defined for the suite (suite 1 defines only 1 to 5, so none can be added in suite 1) and a document id not already in the directory.
3. Adding a document type code or a publish rule requires a new suite or structure version (section 12).

A genesis entry that breaks rule 1 makes the whole log invalid: there is no other member to repair it, and repair would remove the only admin device. A joining device refuses the space and raises a forgery alert, although the server cannot detect this case because it cannot read bodies. A type 9 entry that breaks rule 2 is invalid by a member: a membership no-op with automatic repair (section 5.9).

Delayed actions and where their fields go:

| Action (field 15) | Valid only as an action | Proposal carries | Execute adds |
| --- | --- | --- | --- |
| Type 3, demoting an admin | Yes | 3, 4, 5 | 10 |
| Type 3, recovery activation | Yes; its proposal is the type 12 entry, not a type 13 entry | (the type 12 entry) | 10 (cut for the pending device) |
| Type 6, removing an admin author | Yes | 3, 9 | 10, 11 |
| Type 11, replace or remove recovery key | Yes | 13 O | 11 |
| Type 16, delete space | Yes | none | none |

Execute MUST carry an action equal to the proposal's action in every field except 10 and 11. For a recovery activation, whose proposal is a type 12 entry with no field 15, the implied action is `{1: 3, 3: pending author id, 4: 1, 5: true}`, and the execute entry's field 15 is that map plus field 10. Top-level fields 3, 9 and 10 in an execute entry are present exactly when the action is type 11 and a recovery is pending: then they are required, and they remove the pending author and device, as encryption.md requires for [kit replacement during a recovery](encryption.md#delayed-actions). In every other execute they are absent.

**Devices a no-op took off the server's list.** Every op that removes or re-flags a device (`remove` in types 6, 7, 14 and 15, `set-flag` in type 3 and its actions) is derived only for devices on the server's list just before the entry. A member device that a no-op entry's ops removed from the list is still removed (or re-flagged) in the valid log by the body, with its cut, and gets no op; otherwise no valid entry could ever remove it, because the server refuses to remove a key it doesn't have.

**Removal by non-admins.** An admin may remove any device (subject to the delay for admin authors). A non-admin signer may remove only devices that its own device sponsored (type 6, starting a new epoch), or itself together with devices it sponsored (type 7). Any other device, including another device of the same author that someone else sponsored, is removed by an admin. This matches the server rule in section 5.4.1; see [D13](#14-discrepancies-with-encryptionmd).

### 5.9 Forgery test

A client classifies each entry in the served chain against its server view (the access list rebuilt from every header's ops, including no-op entries):

- The entry is a **forgery** exactly when an honest server running the checks of section 11.5 (steps 1 to 8) would have refused it, leaving out only the 72-hour timing rule of section 5.4.1 (rule 2), which clients cannot check.
- Every other failure (a non-member signer in the valid log, a breach of the permission matrix or an invariant, a body that matches its hash but does not decrypt or decode, header ops that do not match the body, a wrap that does not match its derivation, section 5.3) makes the entry a **no-op**, with the consequences in encryption.md's [forged and invalid entries](encryption.md#forged-and-invalid-entries).
- One effect of a no-op on the server's list does reach the valid log: a proposal the server view no longer has pending (cancelled, executed or lapsed there, possibly by a no-op entry's ops) can never be executed or cancelled, so clients stop treating it as pending. This is a deliberate exception to "a no-op has no effect"; it changes no membership, roles, cuts or settings.

## 6. Content envelopes

### 6.1 Structure

```cddl
Envelope = [
  header_bytes: bstr,        ; enc(EnvelopeHeader)
  ciphertext:   bstr,        ; XChaCha20-Poly1305, AD = header_bytes
  signature:    bstr .size 64,
]

EnvelopeHeader = {
  1: uint,                   ; suite, 1
  2: uint,                   ; kind: 1 change, 2 snapshot, 3 publish
  3: space-id,
  4: document-id,
  5: uint,                   ; epoch
  6: hash32,                 ; epoch_key_id
  7: key-id,                 ; sender device id (content signing key id)
  8: uint,                   ; device seq, from 1
  9: uint,                   ; log seq the sender had verified
  10: hash32,                ; entry hash at that seq
  11: bstr .size 24,         ; nonce, random
  ? 12: uint,                ; publish counter, 1 to 2^53; present iff kind 3
}
```

Decoders reject a device seq of 0, a kind other than 1 to 3, a publish counter outside 1 to 2^53, field 12 in a kind 1 or 2 header, and a kind 3 header without it. Two things are fixed across suites: the envelope is a 3-element array of byte strings, and its header is a map whose first key is 1, the suite as an unsigned integer (so no suite uses key 0). Decoders read the suite before anything else in the header, so a header from a later suite is reported as an unsupported suite (held, with an update notice, section 12) and not as malformed, whatever else it contains.

### 6.2 Sealing

```
content_key = HKDF(epoch key, space id, "bello/content/v1" || 0x00 || document id || u8(kind) || u64(epoch), 32)
ciphertext  = XChaCha20-Poly1305-Encrypt(content_key, nonce = field 11, aad = header_bytes, pt = pad(plaintext))
signature   = Ed25519-Sign(content signing key, "bello/envelope/v1" || 0x00 || H(header_bytes) || H(ciphertext))
```

The plaintext is defined by the data model design: `ChangePayload` for kind 1, `SnapshotPayload` for kind 2 and `PublishPayload` for kind 3 (see [envelopes and the CRDT](data-model.md#envelopes-and-the-crdt) and [publish payload](data-model.md#publish-payload)). It is opaque here. Opening follows the check order in encryption.md, [opening](encryption.md#content-envelopes).

### 6.3 Envelope hash and publish ordering

```
envelope_bytes = enc(Envelope)          ; the 3-element array as stored and fetched
envelope_hash  = H("bello/envelope-hash/v1" || 0x00 || envelope_bytes)
```

Publish counters and ordering are per document id. A publishing device sets field 12 to one more than the highest counter it has seen among publishes of the same document naming the same log position, or 1 if there are none. Publishes of one document are ordered by the tuple `(field 9 as uint, field 12 as uint, field 7 bytewise, envelope_hash bytewise)`, compared left to right, lower first; publishes of different documents are never compared. The envelope hash is also what receivers compare to detect duplicates.

### 6.4 Opening

Receivers run the checks in encryption.md's [opening](encryption.md#content-envelopes) list in order and stop at the first failure. At the byte level:

1. Decoding checks, in this order: the encoded size (at most 4 MiB); the outer array, read item by item as `[bstr, bstr, bstr .size 64]` with nothing after it (a well-formed item of the wrong type or length is a shape error, anything else a CBOR profile error); that `header_bytes` holds a map; the suite, if the map's first key is 1 holding an unsigned integer; then the whole header under the CBOR profile, within 32 data items (map keys count), and each field. The item budget and the item-by-item reading keep decoding from allocating much more than the input, whatever it claims. The header's space id must equal the space the envelope was fetched for.
2. Log position: the envelope is judged at the membership state just after the entry at field 9. If field 9 is beyond the receiver's verified head, the envelope is held; if the receiver's entry hash at that seq differs from field 10, the envelope is refused. Fields 9 and 10 are not yet authenticated at this check, so a mismatch is not by itself fork evidence. It becomes fork evidence only if, in the receiver's own log, field 7 names a member device in the membership just after the entry at field 9, that device is still a member at the receiver's verified head (no removal of it is recorded in the receiver's own log), and the signature verifies with that device's content signing key (`verify_strict`, over the check 4 payload). If field 7 names no member device at that position, or that device has since been removed, the envelope is rejected with no alert (encryption.md, [forks](encryption.md#forks-and-stale-devices)). The membership log layer makes these checks. A held envelope (field 9 beyond the head) counts towards the 7-day warning only under the conditions in encryption.md's hold rule.
3. The sender is looked up by field 7 in the membership at that position.
4. The signature is verified over `"bello/envelope/v1" || 0x00 || H(header_bytes) || H(ciphertext)`, with the bytes as received.
5. Cuts, then the permission for the kind.
6. The epoch in effect at that position must equal field 5, and its commitment must equal field 6. No epoch with a trusted key is in effect when a no-op entry started the current one, or after a removal whose new epoch hasn't started yet (invariant 5, for example just after a self-removal); envelopes naming such a position are rejected.
7. An envelope whose hash equals one already accepted at the same sender and device seq is a duplicate and is dropped. A different envelope at the same sender and device seq continues through decryption, because telling an honest re-seal from equivocation needs both plaintexts; the comparison happens after check 9. If they match (same kind, document id and plaintext), the receiver keeps the envelope with the newer epoch, or with the lower envelope hash when the epochs are equal; anything else at the same seq is equivocation.
8. Publish ordering decides which publish a communicator device shows. It never rejects a publish, because lower-ordered publishes are still kept for version history.
9. The receiver derives the content key from its own copy of the epoch key. A receiver that holds no key for the epoch cannot open the envelope yet. Before decrypting it confirms that the key's commitment equals field 6. Decryption uses nonce field 11 and associated data `header_bytes`; unpadding follows section 3.1.

`envelope.json` (section 13) has a case for each check that can fail without membership state, with a stable error code for each.

## 7. Media

```cddl
MediaRef = {                 ; embedded by the data model: MediaRecord field 2 in publishes, MediaItem `ref` in the media library
  1: bstr .size 32,          ; media key, random per file
  2: hash32,                 ; content address
  3: uint,                   ; padded plaintext length
}
```

1. Pad the file: `P = pad(file)` (section 3.1). `len(P)` is at least 256.
2. Split `P` into segments of 65 536 bytes; the last segment holds the remaining 1 to 65 536 bytes.
3. Encrypt segment `i` (from 0) with ChaCha20-Poly1305 under the media key, nonce `i as 11-byte big-endian || f`, where `f` is `0x01` for the last segment and `0x00` otherwise, and empty associated data.
4. The blob is the concatenation of the segment ciphertexts. Its length is `len(P) + 16 * ceil(len(P) / 65536)`.
5. Content address = `H(blob)`, unlabelled so the server can check it (see [D1](#14-discrepancies-with-encryptionmd)).

A decryptor rejects a blob whose length does not match field 3, a segment that fails authentication, or a final flag in the wrong position. This is the segment layout of the age v1 payload without the age header.

## 8. Pairing

### 8.1 QR payloads

All QR codes that Bello reads use byte mode and hold one CBOR item:

```cddl
QrPayload = PairingQr / KitQr / InviteConfirmQr / UpToDateQr
PairingQr       = [1, PairingQrBody]
KitQr           = [2, kit_bytes: bstr, checksum: bstr .size 4]      ; section 10.1
InviteConfirmQr = [3, InviteConfirmBody]                            ; section 9.6
UpToDateQr      = [4, body_bytes: bstr, signature: bstr .size 64]   ; "check this device is up to date"

UpToDateBody = {
  1: space-id,
  2: device-id,              ; the displaying device
  3: uint,                   ; its verified head seq
  4: hash32,                 ; its verified head entry hash
  5: hash32,                 ; its verdict digest at that head (section 4.4)
  6: 1 / 2,                  ; its join state: 1 joined (passed over no epoch, or confirmed), 2 needs confirmation
}
```

`body_bytes` is `enc(UpToDateBody)`, and `signature` is `Ed25519-Sign(content signing key of the device in field 2, "bello/up-to-date/v1" || 0x00 || H(body_bytes))`. The scanning device decodes the body strictly, checks that field 1 is the space it is checking, that field 2 names a member device in its own verified log at its head (an author device or a device-only member; not the recovery key, not a removed device), and that the signature verifies (`verify_strict`) with that device's content signing key from the log. It refuses the scan otherwise. It then compares heads and digests (encryption.md, receiving epoch keys, rule 7). It uses a body to confirm its own join only if field 6 is 1 and fields 3 and 4 equal its own verified head.

The in-person scan is the channel; the signature adds that the body really comes from the member device it names. Without it, a member who misled the joining device (a malicious adder) could show a scan naming another member's device, so the app could not tell the user that the confirming device belongs to the adder (encryption.md, rule 7). The signature is checked against the key in the scanner's own log, so it proves nothing to a device that has no verified log, and a device can't be confirmed by a device its log doesn't know. A replayed QR from the same device at the same head says the same thing again, so the body needs no nonce. Chunk 8 (pairing) builds and reads this QR.

```cddl
PairingQrBody = {
  1: 1,                      ; format version
  2: 1,                      ; suite
  3: 1 / 2,                  ; role of the displaying device: 1 trusted, 2 new
  4: bstr .size 16,          ; rendezvous id, random
  5: bstr .size 32,          ; pairing secret, random
  6: hash32,                 ; H(ephemeral X-Wing public key, 1216 raw bytes)
  7: origin,                 ; server whose mailbox holds the public key
}
```

Either device can display. The new device does not yet know any server, so the QR names the mailbox server (see [D10](#14-discrepancies-with-encryptionmd)). When the new device displays, it uses its configured default mailbox origin: the hosted service unless the user has chosen another server. That server then learns that a pairing was started from the new device's IP address, the same metadata any mailbox use reveals.

### 8.2 Mailbox slots, QR path

Pairing uses one mailbox (section 11.6) with id = rendezvous id, purpose 1, lifetime at most 10 minutes. Each slot is written once.

| Slot | Writer | Content |
| --- | --- | --- |
| 0 | Displaying device | `enc(PairingKey)` |
| 1 | Scanning device | `enc(PairingFirst)` |
| 2 | Trusted device | Channel message: `Offer` |
| 3 | New device | Channel message: `Keys` |
| 4 | Trusted device | Channel message: `Result` |
| next free | Either | Channel message: `Abort`, then the mailbox is closed |

```cddl
PairingKey   = { 1: 1, 2: TypedKey }          ; suite, ephemeral X-Wing public key (alg 2)
PairingFirst = { 1: bstr .size 1120, 2: bstr } ; HPKE enc, HPKE ciphertext of enc(Hello)
```

The scanner checks `H(key) == PairingQrBody field 6` before using the key.

### 8.3 First message

```
(enc, ctx) = SetupPSKS(pkR = ephemeral key, info = "bello/pairing/hpke/v1" || 0x00 || rendezvous id,
                       psk = pairing secret, psk_id = "bello/pairing/psk/v1")
ct         = ctx.Seal(aad = empty, pt = enc(Hello))
k_s2d      = ctx.Export("bello/pairing/s2d/v1", 32)
k_reply    = ctx.Export("bello/pairing/reply/v1", 32)
```

The displaying device runs `SetupPSKR` with the same inputs and derives the same keys.

```cddl
Hello = {
  1: 1 / 2,                  ; sender role, 1 trusted, 2 new; MUST differ from the displayer's role
  2: tstr,                   ; device name, shown for confirmation
  3: uint,                   ; device type: 1 phone, 2 tablet, 3 computer, 4 wall display, 5 other
}
```

### 8.4 Channel messages

The content of each slot from 2 on is the raw ChaCha20-Poly1305 ciphertext bytes, with no further framing. Messages sent by the scanning device use `k_s2d`; messages sent by the displaying device use `k_reply`. The nonce is `0x00000000 || u64(counter)`, with a separate counter per direction starting at 0 for the first channel message in that direction. Associated data is the rendezvous id. The plaintext is `enc(PairingMsg)`.

```cddl
PairingMsg = Offer / Keys / Result / Abort
Offer  = { 1: 1, 2: [+ SpaceOffer] }
Keys   = { 1: 2, 2: [+ SpaceKeys] }
Result = { 1: 3, 2: [+ SpaceResult] }
Abort  = { 1: 4, 2: uint }            ; reason: 1 user cancelled, 2 verification failed, 3 timeout, 4 other

SpaceOffer = {
  1: TrustAnchor,
  2: device-id,              ; trusted device's device id
  3: key-id,                 ; trusted device's log signing key id
  4: 1 / 2,                  ; joining as: 1 author device, 2 device-only member
  ? 5: author-id,            ; required when 4 is 1
  ? 6: role,                 ; required when 4 is 1; informational, the log is authoritative
  ? 7: tstr,                 ; label, required when 4 is 2
}

SpaceKeys = {
  1: space-id,
  2: DeviceRecord,           ; log key present iff joining as an author device
  3: [+ bstr .size 64],      ; signatures: content key first, then log key if present
}

SpaceResult = [space-id, seq: uint, entry_hash: hash32]   ; head after the add entry
```

`Offer`, `Keys` and `Result` list spaces in the same order; `Keys` and `Result` cover exactly the spaces in `Offer`.

### 8.5 Sequence

1. Displaying device: creates the mailbox, writes slot 0, shows the QR.
2. Scanning device: reads slot 0, checks the hash, writes slot 1.
3. Displaying device: reads slot 1, opens it, checks `Hello` field 1.
4. Trusted device: shows the other device's name and type (when it displayed the QR) and asks its user to confirm, then writes `Offer`.
5. New device: generates per-space keys, computes the transcript hash and writes `Keys`.
6. Trusted device: verifies every signature, appends type 4 or type 5 entries (body field 8 = `[1, space transcript hash]`, section 8.6), writes `Result`, and closes the mailbox.

### 8.6 Transcript and signatures

```
pairing_transcript = H("bello/pairing/transcript/v1" || 0x00 || rendezvous id || H(public key)
                       || enc (1120) || H(PairingFirst field 2))
```

```
space_transcript   = H("bello/pairing/space/v1" || 0x00 || pairing_transcript || space id)
```

`H(public key)` is over the 1216 raw bytes; the last hash is over the HPKE ciphertext bytes of slot 1. Each signature in `SpaceKeys` is `Ed25519-Sign(key, "bello/pairing/v1" || 0x00 || pairing_transcript || space id)`, 48 bytes of payload. The log entry for each space stores `space_transcript`, not `pairing_transcript`, so the same value never appears in two spaces' logs and a device paired into several spaces at once is not linkable through them. The KEM key cannot sign; it is bound by the authenticated channel (see [D4](#14-discrepancies-with-encryptionmd)).

### 8.7 Pairing by code

The PAKE is CPace (draft-irtf-cfrg-cpace-21), cipher suite `CPACE-RISTR255-SHA512`, in the initiator-responder setting. The displaying device (the one showing the code) is the initiator A; the device the code is typed into is the responder B.

1. The displaying device sends `NameplateAllocate` (section 11.6) and receives a nameplate number and a mailbox id. It shows the number and a six-digit code drawn uniformly from `000000` to `999999`.
2. The other device sends `NameplateClaim` with the typed number and receives the same mailbox id. The server frees the number.
3. The mailbox id is used as the rendezvous id. Slots:

| Slot | Writer | Content |
| --- | --- | --- |
| 0 | Displaying device | `enc(CodeOffer)` |
| 1 | Other device | `Yb`, the 32 raw bytes of CPace's message from B (no CBOR) |
| 2 | Other device | `enc(PairingFirst)`, as in 8.3 |
| 3, 4, 5 | As `Offer`, `Keys`, `Result` in 8.2 | Channel messages |
| next free | Either | Channel message: `Abort` |

```cddl
CodeOffer = {
  1: 1,                      ; suite
  2: 1 / 2,                  ; role of the displaying device
  3: bstr .size 32,          ; Ya, CPace's message from A
  4: TypedKey,               ; ephemeral X-Wing public key (alg 2)
}
```

4. CPace's inputs:

| Input | Value |
| --- | --- |
| PRS (password) | The six ASCII digits of the code (6 bytes, `0x30` to `0x39`) |
| CI (channel identifier) | `"bello/pairing/cpace/v1" \|\| 0x00 \|\| u64(nameplate number)` (section 4.7) |
| sid (session id) | The mailbox id (16 bytes) |
| ADa, ADb | Empty |

   With these inputs the draft's definitions give: `g = element_derivation(SHA-512(generator_string("CPaceRistretto255", PRS, CI, sid, 128)))`; `Ya = encode(ya * g)` and `Yb = encode(yb * g)` for scalars sampled as the draft recommends (32 random bytes with the bits above bit 251 cleared, read little-endian); `K = scalar_mult_vfy(y, Y)`, where a received element that fails to decode, or gives the neutral element, aborts the run; and `ISK = SHA-512(lv_cat("CPaceRistretto255_ISK", sid, K) || lv_cat(Ya, ADa) || lv_cat(Yb, ADb))`, 64 bytes. `K` is never used for anything else.

5. The PAKE transcript hash is `pake_transcript = H("bello/pairing/code/v1" || 0x00 || mailbox id || u64(nameplate number) || H(slot 0) || H(slot 1))` over the slot contents as posted, so it covers both PAKE messages, the displaying device's role and the X-Wing public key in slot 0. The PSK is `psk = HKDF(ISK, empty, "bello/pairing/pake/v1" || 0x00 || pake_transcript, 32)`. A PAKE session key must be at least 32 bytes; CPace's ISK is 64.
6. The typing device plays the scanning device's role throughout: it checks that `CodeOffer` field 4 is an X-Wing key, writes `PairingFirst` in slot 2 with `pkR` = that key and this PSK, and its channel messages use `k_s2d`. The protocol continues as in 8.3 to 8.6, with `H(public key)` taken over the key in slot 0. Its `Hello` field 1 MUST differ from `CodeOffer` field 2.
7. There is no separate key confirmation round. The HPKE first message in slot 2 confirms B's key to A, because it opens only under the same PSK, and the first channel message from A confirms A's key to B. If slot 2 doesn't open, the displaying device ends the run and closes the mailbox, and the typing device sees the mailbox closed; both show that pairing failed. Neither device retries within a run: a new attempt uses a new nameplate, mailbox and code.

CPace limits an attacker to one guess of the code per run: a device that plays either side with a wrong guess derives a different ISK, and so a different PSK, and learns nothing that lets it test another guess offline. So a guess succeeds with probability one in a million, and a failed guess ends the run visibly.

Nameplate numbers are short, so someone who claims numbers at random (within the per-IP rate limit) can take a nameplate before the intended device does. That disrupts one pairing attempt, which the users see and retry; it doesn't break pairing, because the claimer doesn't know the six-digit code and gets one PAKE guess per run.

## 9. Invitations

### 9.1 Link

```
https://<invite host>/i#1.<base64url(k)>
```

`1` is the link format version. `k` is 32 random bytes encoded as base64url without padding (RFC 4648 section 5), exactly 43 characters. Parsers reject any other version, length or alphabet. The mailbox server for the invitation is the origin formed from the link's scheme, host and port under section 2.4 (see [details](#15-details-this-specification-fixes)).

The invitation secret is in the URL fragment, which browsers do not send to web servers. A web page served at the invite host (for example one telling people without the app how to install it) MUST NOT run any script that reads `location.hash` or the full URL, because the operator of that page could then read `k`.

### 9.2 Derived values

```
mailbox_id = HKDF(k, empty, "bello/invite/id/v1"  || 0x00, 16)
key_a2t    = HKDF(k, empty, "bello/invite/a2t/v1" || 0x00, 32)
key_t2a    = HKDF(k, empty, "bello/invite/t2a/v1" || 0x00, 32)
```

### 9.3 Message framing

Invitation message `n` (1, 2 or 3) is written to mailbox slot `n` (slot 0 is unused) of a mailbox created by the admin device with purpose 2 and lifetime equal to the invitation's expiry, at most 7 days.

```cddl
InviteMessage = [nonce: bstr .size 24, ciphertext: bstr]
```

`ciphertext = XChaCha20-Poly1305-Encrypt(key, nonce, aad = "bello/invite/msg/v1" || 0x00 || mailbox_id || u8(n), pt = enc(Mn))`, with `key_a2t` for M1 and M3 and `key_t2a` for M2. Nonces are random.

### 9.4 Messages

```cddl
M1 = {
  1: 1,                      ; suite
  2: TrustAnchor,
  3: DeviceRecord,           ; admin device's keys (content, log, KEM)
  4: InviteTerms,
  5: hash32,                 ; H("bello/sas-commit/v1" || 0x00 || nonce)
}

InviteTerms = {
  1: 1 / 2,                  ; 1 new author, 2 device for an existing author
  ? 2: role,                 ; required for kind 1, not pending admin; absent for kind 2
  ? 3: bool,                 ; can publish; required for kind 1; absent for kind 2
  ? 4: time,                 ; end date; kind 1 only
  5: time,                   ; expiry
  ? 6: author-id,            ; required for kind 2; absent for kind 1
}

M2 = {
  1: DeviceRecord,           ; invitee's new per-space keys, with log key
  ? 2: tstr,                 ; invitee's display name; required for kind 1, absent for kind 2
  3: [+ bstr .size 64],      ; signatures: content key first, then log key
}

M3 = {
  1: bstr .size 32,          ; nonce revealed
}
```

### 9.5 Signatures, transcript and safety code

`H(M1)` and `H(M2)` are SHA-256 of the plaintext encodings `enc(M1)` and `enc(M2)` as decrypted. `H(M2 field 1)` is SHA-256 of the exact bytes of the `DeviceRecord` sub-item inside `enc(M2)`. Because decoding is strict (section 1.3), those bytes equal `enc(DeviceRecord)` and the invitee can compute the hash before building M2.

```
invite_sig_payload = H(M1) || H(M2 field 1)
signature          = Ed25519-Sign(key, "bello/invite/v1" || 0x00 || invite_sig_payload)
invite_transcript  = H("bello/invite/transcript/v1" || 0x00 || H(M1) || H(M2) || nonce)
safety_code        = u64(HKDF(invite_transcript, empty, "bello/sas/v1" || 0x00, 8)) mod 1000000
```

The safety code is shown as six digits with leading zeros. The resulting log entry is type 2 (kind 1) or type 4 (kind 2) with body field 8 = `[2, invite_transcript]`. On receiving M3, the invitee's device checks that `H("bello/sas-commit/v1" || 0x00 || nonce)` equals M1 field 5 and aborts on mismatch. If posting M2 returns status 9 (slot already taken), the invitee's device aborts and warns its user that the link may have been intercepted and used by someone else.

### 9.6 In-person confirmation

```cddl
InviteConfirmBody = {
  1: bstr .size 16,          ; mailbox id
  2: hash32,                 ; invite_transcript
}
```

Either device may display `[3, InviteConfirmBody]` after M3. The scanning device compares both fields with its own values; equality counts as its user confirming the safety code. The displaying device still needs its own user's confirmation.

## 10. Recovery kit

### 10.1 Kit and QR

```cddl
Kit = {
  1: 1,                      ; format version
  2: 1,                      ; suite
  3: time,                   ; created at
  4: origin,                 ; sync server
  5: bstr .size 32,          ; recovery seed
  6: [+ KitSpace],           ; sorted by space id, no duplicates
}
KitSpace = {
  1: space-id,
  2: hash32,                 ; genesis entry hash
  3: JoinRecord,             ; the printing device's verdict digest, for confirming joins (encryption.md, receiving epoch keys, rule 7)
}
JoinRecord = [head_seq: uint, verdict_digest: hash32]   ; section 4.4, at the head the printing device had verified

kit_bytes = enc(Kit)
checksum  = H("bello/kit/v1" || 0x00 || kit_bytes)[0..4]
```

The printed QR code holds `enc([2, kit_bytes, checksum])`. A reader recomputes the checksum before decoding `kit_bytes` and rejects a mismatch.

### 10.2 Seed words

The seed is printed as 24 words from a fixed list of 2048 words:

```
w    = H("bello/kit-words/v1" || 0x00 || seed)[0]
bits = seed || w                                   ; 264 bits
word i (0 to 23) = list[bits 11*i to 11*i + 10, read as a big-endian 11-bit number]
```

On entry, the device recomputes `w` and rejects a mismatch. The labelled checksum differs on purpose from BIP-39, so a Bello seed phrase is never accepted by a cryptocurrency wallet and the reverse. The word list and its licence are an open question (encryption.md, remaining open question 3). The list MUST have 2048 distinct lowercase ASCII words whose first four letters are unique; its SHA-256 will be pinned here when chosen.

### 10.3 Space lines

For each covered space the kit prints one line:

```
c    = H("bello/kit-space/v1" || 0x00 || space id || genesis hash[0..16])[0..2]
line = base32(space id || genesis hash[0..16] || c)     ; 34 bytes, 55 characters
```

Each space line is followed by its record line:

```
r       = H("bello/kit-record/v1" || 0x00 || space id || u64(head seq) || verdict digest)[0..2]
record  = base32(u64(head seq) || verdict digest || r)   ; 42 bytes, 68 characters
```

Base32 is the RFC 4648 section 6 alphabet, uppercase, without padding, printed in groups of five separated by spaces. Readers ignore spaces and hyphens and accept lowercase. A kit rebuilt from words, the printed server origin and space lines has only a 16-byte genesis prefix per space; the device accepts a genesis entry whose hash starts with that prefix. The record lines restore each space's `JoinRecord` in full. Chunk 10 (the kit) prints and reads both lines.

### 10.4 Recovery keys

```
sign_seed = HKDF(seed, space id, "bello/recovery/sign/v1" || 0x00, 32)   ; RFC 8032 Ed25519 private key
kem_seed  = HKDF(seed, space id, "bello/recovery/kem/v1"  || 0x00, 32)   ; X-Wing draft -11 private key seed
```

The recovery device id is the key id of the Ed25519 public key. The recovery key connects with that id and signs log entries with it (header field 5). Wraps to the recovery key use the key id of the X-Wing public key.

## 11. Server protocol

### 11.1 Transport binding

All traffic uses WebSocket (RFC 6455) over TLS 1.3, binary messages, one CBOR item per WebSocket message. From origin `https://host[:port]`:

| Endpoint | Use |
| --- | --- |
| `wss://host[:port]/v1/space` | One authenticated connection per space |
| `wss://host[:port]/v1/mailbox` | Unauthenticated mailbox and nameplate requests |

Clients MUST NOT reuse TLS sessions, session tickets or cookies across space connections. The message layer below is independent of this binding; chunk 7 may add another binding without changing it.

**Channel binding needs TLS in the core.** The RFC 9266 exporter value (section 11.3) must come from the TLS connection that carries the frames. Platform HTTP stacks such as `URLSession` and OkHttp do not expose exporters, so clients run TLS inside the Rust core (for example with rustls, through `export_keying_material`). On the server, TLS MUST terminate at the component that verifies `Auth`; a TLS-terminating proxy in front of it would produce a different exporter value and break authentication, which is intended.

### 11.2 Frames

```cddl
ClientFrame = [req-id: uint, type: uint, body: { * uint => any }]   ; req-id >= 1, unique per connection
ServerFrame = ServerHello / Response / Notify
ServerHello = [1, { 1: [+ uint], 2: bstr .size 32 }]   ; supported protocol versions, challenge
Response    = [2, req-id: uint, status: uint, body: { * uint => any }]
Notify      = [3, { 1: uint, ? 2: uint }]               ; space connections only: log head seq, latest envelope cursor
```

The server sends `ServerHello` first on every connection. This document defines protocol version 1. Clients keep request ids unique on a connection so they can match responses; servers need not enforce it. A body with no fields is the empty map `0xa0`.

| Status | Meaning |
| --- | --- |
| 0 | OK |
| 1 | Conflict: log head moved (append) |
| 2 | Stale epoch (envelope upload) |
| 3 | Not found or empty slot |
| 4 | Unauthorised |
| 5 | Malformed or rule violated |
| 6 | Too large |
| 7 | Rate limited |
| 8 | Unsupported version or suite |
| 9 | Slot or id already taken |
| 10 | Expired |
| 11 | Quota exceeded |
| 12 | Server error; the request may be retried |

A non-zero status has body `{ ? 1: uint }`, an optional detail code for logs, unless the request's table below says otherwise. Detail codes are implementation-defined; clients MUST NOT depend on them.

If the server cannot read a frame's request id (the message is not canonical CBOR, is not an array of `[req-id, type, body]` with `req-id >= 1`, or exceeds the frame limit in section 1.6), it answers with request id 0 (status 5, or 6 for an oversized message) and closes the connection. A text WebSocket message is treated the same way as an unreadable frame.

### 11.3 Connection authentication

The first client frame on a space connection is `Auth` (type 1) or `CreateSpace` (type 2). Any other request before success gets status 4 and the connection closes. A failed `Auth` or `CreateSpace` also closes the connection: each challenge allows one attempt. Every `Auth` failure (an unknown space id, a device id not on the list, or a signature that fails) gets the same status and the same detail code, so `Auth` reveals nothing about which spaces exist. A space connection that has not authenticated within a server-chosen deadline (10 to 30 seconds is suitable) is closed.

```
exporter = TLS-Exporter(label = "EXPORTER-Channel-Binding", context = empty, length = 32)   ; RFC 9266
payload  = H(origin) || space id || challenge || exporter
sig      = Ed25519-Sign(key, "bello/conn/v1" || 0x00 || payload)
```

`origin` is the server's origin string as in section 2.4; the server is configured with its own canonical origin and checks against that.

| Type | Request body | OK response body | Server checks |
| --- | --- | --- | --- |
| 1 `Auth` | `{1: version, 2: space-id, 3: device-id, 4: sig}` | `{1: head seq, 2: head entry hash, 3: current epoch}` | Device id on the access list; `verify_strict` against its content key (or recovery key) |
| 2 `CreateSpace` | `{1: version, 2: space-id, 3: LogEntry, 4: sig, ? 5: bstr}` (5: creation token) | As `Auth` | Space id unused; genesis rules (below); `sig` verifies against the content key in the genesis `add`; rate limits and token |

Genesis rules the server checks: the header's space id equals request field 2, seq 0, prev hash zero, field 8 `true`, body epoch 0, access ops exactly `[add(content, log, 1)]`, header field 5 equal to the key id of that log key, the `bello/log/v1` signature valid against it, field 10 and field 11 hashes correct, the content and log keys distinct, and wraps present.

### 11.4 Space requests

| Type | Request | Body | OK body | Checks and errors |
| --- | --- | --- | --- | --- |
| 3 | `AppendEntry` | `{1: LogEntry}` | `{1: seq, 2: entry hash}` | Section 11.5. Status 1 with body `{1: head seq, 2: head entry hash}` on a lost compare-and-swap. A connection authenticated with a device-only key (flag 3) gets status 4. The entry's validity does not depend on which connection uploaded it. |
| 4 | `FetchLog` | `{1: from seq (inclusive), ? 2: limit, 3: parts}` | `{1: [* FetchedEntry], 2: head seq, 3: head entry hash}` | `parts` bit 0: include bodies; bit 1: include wraps. The server returns entries in seq order and stops before the response would exceed the frame limit; the client pages by asking again from the last seq received plus one until it reaches field 2. |
| 5 | `UploadEnvelope` | `{1: Envelope}` | `{1: cursor}` | Space and sender match the connection; sender flag is admin or member; epoch is current (else status 2 with `{1: current epoch, 2: head seq}`); device seq higher than any accepted from the device; log seq at most the head; size. An honest server also refuses (status 5) an envelope whose `epoch_key_id` is not the current epoch's commitment, whose log seq is before the entry that started the current epoch, whose field 10 is not the entry hash at its log seq, or whose `bello/envelope/v1` signature fails `verify_strict` against the sender's content key. None of these is needed by clients, which check all of them when opening. |
| 6 | `FetchEnvelopes` | `{1: document-id, 2: after cursor, ? 3: limit}` | `{1: [* FetchedEnvelope], 2: bool}` (more) | Cursor 0 means from the start. The server stops before the frame limit and sets field 2. |
| 7 | `ListDocuments` | `{1: after cursor}` | `{1: [* [document-id, cursor]], 2: cursor}` | Documents with envelopes after the cursor, each with its latest cursor; field 2 is the space's latest cursor. |
| 8 | `PutMedia` | `{1: content address, 2: total length, 3: offset, 4: bstr}` | `{1: received length, 2: bool}` (complete) | Connection flag is admin or member; parts non-empty and in order; a part at offset 0 restarts an incomplete upload; on completion `H(blob)` equals the address, else status 5 and the blob is discarded; if a complete blob with that address and length is already stored, the server answers complete without storing the part; quota. |
| 9 | `GetMedia` | `{1: content address, 2: offset, 3: length}` | `{1: bstr, 2: total length}` | Length at most 1 MiB. |
| 10 | `GetAccessList` | `{}` | `{1: [+ AccessListEntry], 2: [* ProposalState], 3: seq}` | Field 3 is the log seq the list reflects. Field 2 lists every pending proposal, the latest recovery proposal whatever its state, and at most the 64 most recent other cancelled, executed or lapsed proposals (by the seq of the proposing entry), in log order. The server keeps the recovery proposal to limit kit recoveries on a space over its quota (section 11.5). |
| 11 | `RegisterPush` | `{1: platform, ? 2: bstr}` | `{}` | Platform 1 APNs, 2 FCM, 3 other. Absent token unregisters. |

```cddl
FetchedEntry = [
  header_bytes: bstr,
  signature:    bstr .size 64,
  body:         bstr / null,        ; null only when bodies were not requested
  wraps_bytes:  bstr / null,        ; null when absent, or when wraps were not requested
  received_at:  time,               ; server receive time, untrusted by clients
]
FetchedEnvelope = [cursor: uint, received_at: time, Envelope]

AccessListEntry = {
  1: device-id,
  2: TypedKey,                      ; content signing key
  ? 3: TypedKey,                    ; log signing key
  4: flag,
  ? 5: device-id,                   ; sponsor; absent for the genesis device
  6: uint,                          ; seq of the entry that added it
  7: time,                          ; server time added
}
ProposalState = {
  1: ProposalRef,
  2: time,                          ; server receive time of the proposal
  3: 1 / 2 / 3 / 4,                 ; pending, cancelled, executed, lapsed (section 5.4.1)
}
```

Envelope cursors are assigned by the server, space-wide, strictly increasing from 1.

### 11.5 Append checks

The server accepts an entry only if all hold, and then applies it and its ops atomically:

1. Decodes strictly (section 1.3), including key validity (section 2.1); size at most 256 KiB; suite 1; space id matches the connection; the space is not deleted.
2. `seq` is head seq + 1 and `prev hash` is the head's entry hash (else status 1).
3. Header field 5 is the log signing key id of a device on the list, or the device id of the recovery key on the list; the signature verifies with `verify_strict`.
4. `H(body)` equals field 10; field 11 is present iff `wraps_bytes` is not null, and then equals the wraps hash; wraps decode, are sorted and unique, and number at most 200.
5. Body epoch is the current epoch with field 8 `false`, or the current epoch plus one with field 8 `true`.
6. When field 8 is `false`, field 7 equals field 7 of the entry that started the current epoch.
7. Every access op is allowed under section 5.4.1, including the `add` key rules (distinct content and log keys, no key id currently on the list), the list size caps, the pending proposal cap, the rules for `propose`, `cancel` and `execute` (with the 72-hour delay and lapses applied after each op), and never leaving the space without an admin key.
8. If the previous entry's ops removed its own signer's device, this entry has field 8 `true` and a different signer.

Clients apply the same checks, except the 72-hour delay, to classify forgeries (section 5.9).

**Storage quota.** Separately from checks 1 to 8, a server enforces a per-space storage quota covering log entries, envelopes and media. Log appends never count against the plain quota: a space may store log entries up to its quota plus a fixed margin (operator-configured). Past that, the server accepts an entry only if it is the recovery key's entry (whose shape section 5.4.1 fixes) and no proposal by a recovery key has a server receive time within the last 259 200 seconds (72 hours), or if it has no top-level `add` or `propose` and it removes a key from the list (top-level or through an executed proposal), is the new-epoch entry that check 8 requires after a self-removal, or contains a `cancel` or `execute`. It refuses every other entry with status 11. So a lost or hostile device can always be removed, a thief's proposal cancelled and a kit recovery started and activated, while growth past the margin stays bounded: removals consume a list that only a recovery entry can refill, and over quota at most one recovery cycle (a recovery entry and the removal and rotate that may follow it) fits in each 72 hours; cancels and executes consume at most the 64 pending admin proposals, which cannot be replenished while proposing is refused. The first recovery attempt on a full space always succeeds, and cancelling or activating it is unaffected. A server keeps the receive time of the latest recovery proposal for this check, however old. Clients cannot see quotas, so this refusal is not part of the forgery test; like any refusal, it never causes a client to reject an entry the server accepted. A client that gets status 11 on an append treats the space as full and retries later: it is not a lost compare-and-swap to rebuild on, and not evidence of misbehaviour.

### 11.6 Mailbox requests

| Type | Request | Body | OK body | Rules |
| --- | --- | --- | --- | --- |
| 20 | `MailboxCreate` | `{1: mailbox id (16), 2: purpose, ? 3: lifetime seconds}` | `{1: expires at}` | Purpose 1 pairing (max 600 s), 2 invitation (max 604 800 s). An absent lifetime means the maximum; 0 is refused. Status 9 if the id exists, including a closed mailbox that has not yet expired. |
| 21 | `MailboxPost` | `{1: mailbox id, 2: slot, 3: bstr}` | `{}` | Slot 0 to 15. Each slot written once (status 9 otherwise). Message at most 64 KiB. |
| 22 | `MailboxFetch` | `{1: mailbox id, 2: slot, ? 3: wait ms}` | `{1: bstr}` | Status 3 if the slot is empty after waiting (wait at most 30 000 ms). |
| 23 | `NameplateAllocate` | `{}` | `{1: number, 2: mailbox id, 3: expires at}` | Creates a purpose 1 mailbox. Numbers start at three digits and grow under load. |
| 24 | `NameplateClaim` | `{1: number}` | `{1: mailbox id}` | Single claim; the number is freed. |
| 25 | `MailboxClose` | `{1: mailbox id}` | `{}` | Deletes the mailbox and its slots. |

All mailbox requests are rate-limited per IP address (status 7). The server also caps the number of open mailboxes and the bytes held in slots, in total and per creating IP address; a `MailboxCreate`, `NameplateAllocate` or `MailboxPost` over a cap gets status 11. Expired mailboxes are deleted with their contents. A server may process the requests on one connection in order, so a `MailboxFetch` that waits delays later requests on that connection; a client that needs to wait on two slots at once uses two connections. A request naming a mailbox that has expired but not yet been deleted gets status 10; one naming a closed or deleted mailbox gets status 3. A closed mailbox keeps a tombstone until its expiry, so its id cannot be created again during its lifetime.

## 12. Versioning

| Item | Where | Value in this document | Rule for an unknown value |
| --- | --- | --- | --- |
| Suite | `LogHeader` 1, `EnvelopeHeader` 1, `PairingKey` 1, `CodeOffer` 1, `M1` 1, `Kit` 2, `PairingQrBody` 2 | 1 (encodes as the single byte `0x01`) | Reject. For a log entry, stop processing the space and tell the user to update; never skip the entry. For an envelope, hold it and show an update notice; the envelope's outer array and the header's first key (1, the suite) stay the same in every suite so the suite can always be read (section 6.1). |
| Structure formats | `PairingQrBody` 1, `Kit` 1, invitation link prefix `1.`, `QrPayload` type | 1 | Reject and tell the user to update. |
| Server protocol | `ServerHello` 1, `Auth` and `CreateSpace` 1 | 1 | The client picks the highest version both support; status 8 if none. |
| Labels | `/v1` suffix | v1 | A change to a label's inputs or layout makes a new label (`/v2`); labels are never reinterpreted. |
| Enum values, fields | Everywhere | As defined | Reject (section 1.3). |

Structures inside headers (bodies, wraps, access ops, records) take their version from the suite of the header that carries them. Adding a field, an enum value or an algorithm therefore requires a new suite or a new structure format version; decoders never ignore unknown content. Changing the suite of an existing space is out of scope for suite 1 and needs its own design.

## 13. Test vectors

### 13.1 Location and format

Vector files live in `docs/design/vectors/`, next to this specification, so implementations in any language can use them. The Rust crates generate them in their tests and fail if a checked-in file differs from what they produce; `BELLO_WRITE_VECTORS=1 cargo test --workspace` rewrites them. `docs/design/vectors/check_vectors.py` is an independent implementation (Python standard library only, sharing no code with the Rust crates) that recomputes every output and error code from the inputs; CI runs it. Each file is UTF-8 JSON:

```json
{
  "spec": "encryption-wire-format",
  "file_format": 1,
  "name": "padding",
  "description": "Padmé padding lengths and padded bytes",
  "cases": [
    {
      "name": "empty plaintext",
      "valid": true,
      "inputs": { "plaintext_hex": "" },
      "outputs": { "padded_len": 256, "padded_hex": "80000000..." }
    },
    {
      "name": "missing 0x80 marker",
      "valid": false,
      "inputs": { "padded_hex": "0000" },
      "error": "bad-padding"
    }
  ]
}
```

- Byte values are lowercase hex in fields whose names end in `_hex`.
- Integers up to 2^53 - 1 are JSON numbers; larger ones are decimal strings in fields ending in `_dec`.
- Text values are JSON strings.
- Randomness (nonces, HPKE encapsulation randomness, epoch keys, seeds) is an explicit input in each case. HPKE cases give the X-Wing encapsulation seed so `enc` is reproducible through the draft's derandomised encapsulation.
- `valid: false` cases give a stable `error` code, listed in each file's description, that decoders in every language report.

### 13.2 Files

Files marked "yes" exist; the rest are planned.

| File | Exists | Contents |
| --- | --- | --- |
| `cbor.json` | yes | Accepted and rejected encodings for the section 1.2 rules (non-shortest integers, indefinite lengths, reserved additional information, unsorted and duplicate keys, floats, tags, trailing bytes, deep nesting) |
| `padding.json` | | `padded_len` and `pad` outputs, including the boundaries 255, 256, powers of two, and unpad rejections |
| `key-id.json` | yes | Typed keys and key ids for Ed25519 and X-Wing keys, including section 16.2 |
| `ed25519-keys.json` | yes | Ed25519 public keys accepted and rejected under section 2.1: the RFC 8032 keys, the ed25519-speccheck keys (small-order and mixed-order), the small-order points and the non-canonical encodings `y = p + k`, each rejection with the first rule it breaks |
| `hkdf.json` | | Every HKDF label in section 4.2 with fixed inputs |
| `log-entry.json` | yes | Genesis, add device, remove with wraps, rotate, propose, execute; header bytes, body plaintext and ciphertext, signature, entry hash, wraps hash; decoding refusals; the stateless forgery checks (signature, body hash, wraps hash); the body no-op cases (doesn't decrypt, doesn't decode). Its wraps are derived from the epoch key for recipients whose X-Wing key seeds are given, and the checker recomputes them. Not yet independently checked: the body-to-ops mapping and classification that needs log state (the server rules and the permission matrix), which are tested in the Rust crates; vectors for them are planned before the external audit |
| `wraps.json` | yes | Wraps with their `info` bytes, derived seeds, `enc` and ciphertexts, from fixed recipient key seeds and epoch keys; a wraps section and its hash; opening refusals (a changed ciphertext or `enc`, the wrong position, a key that fails the commitment) and wraps that don't match their derivation; a key history walk through a new-epoch body |
| `access-ops.json` | | Encodings of every access op and the body-to-ops mapping of section 5.8 |
| `envelope.json` | yes | Section 16.4 header; change, snapshot and publish envelopes with every intermediate value (commitment, sender id, content key, header, padded length, ciphertext, signature, envelope hash); an `open` case for each check that can fail without membership state; publish ordering |
| `media.json` | | STREAM encryption of small, exact-multiple and multi-segment files; content addresses |
| `conn-auth.json` | | Connection signature payloads and signatures from fixed challenges and exporter values |
| `pairing.json` | | QR payloads, slot contents, HPKE PSK first message, exporter keys, channel messages, transcript hash, signatures |
| `invitation.json` | | Link parsing, mailbox id and keys, associated data, M1 to M3, signature payload, transcript, safety code, confirm QR |
| `kit.json` | | Kit bytes, checksum, QR payload, seed words (once the list is chosen), space lines, recovery key derivation |
| `server.json` | | Frame encodings for every request and response in section 11 |

Encryption chunk 4 (envelopes) added the first vector files, chunk 5 (the membership log) added `log-entry.json`, chunk 6 (epochs) added `wraps.json`, and chunks 7 to 10 extend them as each protocol is implemented. Chunk 1's upstream RFC 9180 and X-Wing draft -11 vectors, and the known answers for the HKDF, HPKE, signature-context and hash labels, are in `crates/bello-crypto/tests/vectors`. The examples in section 16 were computed by hand from the formulas here with an independent script; `key-id.json` and `envelope.json` reproduce 16.2 and 16.4, and `check_vectors.py` checks 16.1 to 16.4 as well.

## 14. Discrepancies with encryption.md

These are places where encryption.md was internally inconsistent or could not be implemented as written. Each entry states the resolution. encryption.md has been amended in the same change as this document, so the two agree.

| # | Discrepancy | What this document does |
| --- | --- | --- |
| D1 | The suite table says SHA-256 is used "always with a domain label", but several formulas in the design hash without a label: header field 10 (body hash), the signature payloads `H(header_bytes)` and `H(ciphertext)`, media content addresses, the pairing public key hash, and `H(M1)`, `H(M2)` and the first-message hash inside the transcripts. | Follows the formulas exactly. Each unlabelled hash is either checked by the server without keys (field 10, content address) or used only as input to a labelled hash or signature context, so domain separation holds. encryption.md now says that every hash that is signed, committed to or used as an identifier is labelled or sits inside a labelled context. |
| D2 | `bello/pairing/v1` is both a signature context and the HPKE PSK-mode `info` label, while the design says "No label is reused for two purposes" and that HPKE labels share the HKDF namespace. | The HPKE `info` label is renamed `bello/pairing/hpke/v1` here and in encryption.md. `bello/pairing/v1` remains the signature context. |
| D3 | The signature registry says `bello/invite/v1` signs the invitation transcript hash, but the transcript covers `H(M2)` and the nonce from M3, while the signatures are inside M2 and are made before the nonce is revealed. That is circular. The invitation flow (step 3) instead says the signature is "over the hash of M1 and the keys". | Follows the flow: payload `H(M1) \|\| H(M2 field 1)`, 64 bytes (section 9.5). encryption.md's registry is amended. |
| D4 | The registries say "each new per-space key" signs for proof of possession, but KEM keys cannot sign. | Only the Ed25519 keys sign. The KEM key is bound by the pairing channel (PSK-authenticated HPKE) and, for invitations, by being inside the signed `DeviceRecord`. A KEM proof of possession is not provided; a device that gives a KEM key it cannot use only denies itself access. |
| D5 | The access list entry has one "key id", but the server needs to look up two different keys: connections and envelope senders use the content signing key id, log headers use the log signing key id. | Access list entries are identified by the device id (content signing key id). The server also indexes each entry's log signing key id, and the recovery key's single id serves both roles. encryption.md is amended. |
| D6 | Publish ordering uses an "envelope hash" that is never defined. | Defines `envelope_hash = H("bello/envelope-hash/v1" \|\| 0x00 \|\| enc(Envelope))`, a new label (section 6.3). |
| D7 | The server rule for the recovery flag allows only "one `add` of a member key per kit use", but the recovery add device entry "also counts as the proposal" for activation, and the server cannot observe "kit uses". | The recovery entry carries an explicit `propose([set-flag(device, admin)])`. Server rule for the recovery flag: it may sign only entries whose ops are exactly `[add(content, log, 2), propose([set-flag(that device id, 1)])]`, and only while none of its proposals is pending. |
| D8 | Cancelling a recovery "proposes replacing the kit", and activation "in the same step proposes replacing the kit". A kit replacement proposal must carry new recovery public keys, generated when a new kit is printed, and at activation the signer still has the member flag, which cannot propose. | These are separate type 13 entries appended once the new kit has been printed; the app guides the user through them as one flow. |
| D9 | Deleting a space is "a delayed action", but no log entry type or access operation exists for it. | Adds entry type 16 (valid only as an action) and the `delete-space` inner op. |
| D10 | Trust anchors in pairing and invitations carry no server address, and the pairing QR names no mailbox server, yet a new device knows no server. The kit alone carries a "sync server URL". | Adds the server origin to `TrustAnchor` and to `PairingQrBody`, and uses an origin (section 2.4) instead of a URL in the kit. |
| D11 | Header field 8 is described as "body epoch = previous epoch + 1", which is undefined for genesis. | Genesis has field 8 `true` and body epoch 0. |
| D12 | HKDF labels with no fields use `label \|\| 0x00` under the stated rule, while the HPKE `psk_id` is "label only"; exporter contexts are not specified. | HKDF `info` with no fields is `label \|\| 0x00`; HPKE `psk_id` and exporter contexts are the label only, with no separator. encryption.md now says so. |
| D13 | The server rule lets a member remove only "keys it sponsored, and itself", but the permission matrix lets every author remove all of their own devices. Example: an admin invites a teacher, whose first device T1 the admin's device sponsors; T1 pairs T2. The server would refuse T2 removing a lost T1, and a teacher leaving from T2 could not remove T1. | The matrix is narrowed to match the server: a non-admin can remove only devices it sponsored, plus itself; any other device, including the author's own devices sponsored by someone else, is removed by an admin. A lost first device of a non-admin author is therefore removed by an admin. Author groups are not added to the access list, because that would show the server which keys belong to one person. encryption.md's matrix and flows are amended. |
| D14 | encryption.md's opening check 2 and its forks section treated a log position mismatch as fork evidence and raised an alert, although the position is not authenticated before the signature check, so a server could cause false fork alerts. | The check order is unchanged. A mismatch rejects the envelope, and becomes fork evidence (an alert naming the signing device; check 2 keeps rejecting the other branch) only if the sender is a member at that position in the receiver's own log and has not since been removed, and the signature verifies (section 6.4). Held envelopes count towards the 7-day warning only when similarly authenticated. encryption.md is amended. It also now fixes the tie-break for an honest re-seal in the same epoch: keep the lower envelope hash. |

## 15. Details this specification fixes

The design is silent on these. They are choices made here, for review; none changes a security property in the design.

- **Transport binding:** WebSocket over TLS 1.3 with the endpoints in section 11.1, and the frame, status and request numbering of section 11.
- **Access operation encodings and server rules** (section 5.4): in-order, all-or-nothing application, one `propose` per entry, proposals identified by the containing entry's seq and hash, inner ops authorised by the proposer's flag at execute time, the exact 259 200-second delay, lapsed proposals, and `cancel` checked at device level by the server.
- **Space deletion:** read-only at once on execute, deleted after 30 days, no undo after execution.
- **Key caps:** at most 199 admin, member and device keys plus one recovery key per space, so a new epoch always fits in one entry.
- **Body field numbering, record structures and entry type numbers** (sections 5.6 to 5.8), including the key history link carrying the previous valid epoch number with the key.
- **Pairing message layout:** the `Hello`, `Offer`, `Keys`, `Result` and `Abort` messages, slot numbers, channel nonces (`0x00000000 || u64 counter`) and associated data (rendezvous id). "SHA-256 of the first message" in the pairing transcript is taken over the HPKE ciphertext of slot 1. Signatures cover the transcript and the space id, and the log stores a per-space hash of the two (`bello/pairing/space/v1`), so one pairing run does not link spaces in their logs. A new device that shows the QR uses its default mailbox origin.
- **Pairing by code, fixed in chunk 8** (section 8.7): CPace's cipher suite (`CPACE-RISTR255-SHA512`) and setting (initiator-responder, the displaying device as initiator); its inputs (the code's six ASCII digits as PRS, a labelled nameplate number as CI, the mailbox id as sid, empty ADa and ADb); `Yb` carried raw in slot 1; the PAKE transcript hash over both slots as posted, the mailbox id and the nameplate number (`bello/pairing/code/v1`); and no key confirmation slots, because the HPKE first message and the first channel message confirm the keys. A PAKE session key must be at least 32 bytes; CPace's is 64.
- **Signed up-to-date scan** (section 8.1, following review item F3 of chunk 6): the "check this device is up to date" QR code carries its body as bytes and a `bello/up-to-date/v1` signature by the displaying device's content signing key, checked against the key in the scanning device's own log, so the app can tell whether the confirming device belongs to the author whose device added the joining one.
- **Invitation encodings:** `H(M1)` and `H(M2)` are over plaintext encodings; messages use mailbox slots 1 to 3; the invitation mailbox is served at the origin formed from the link's scheme, host and port, so the invite host is a sync server (or a front end for its mailbox endpoint). The in-person confirmation QR (section 9.6) carries the full transcript hash.
- **Kit text fallback checksums** with the new labels `bello/kit-words/v1` and `bello/kit-space/v1`, and the 55-character base32 space line.
- **Time** as unsigned seconds since the Unix epoch, used for end dates, expiry and kit creation.
- **Size limits** marked "new" in section 1.6, in particular the 4 MiB envelope limit, which the data model design keeps (its [envelope sizes](data-model.md#envelope-sizes) section explains how payloads stay within it and when the limit would be revisited).
- **Recovery cancellation:** the cancel entry itself carries the removal and new epoch (type 14 with fields 3, 9, 10 and 11).
- **Server-side document listing** (`ListDocuments`) and space-wide envelope cursors, needed by a new device and not described in the design.
- **Ed25519 key encoding:** only the canonical encoding of a point in the prime-order subgroup is accepted (section 2.1), stricter than `verify_strict`, so the server and every client accept the same keys and each key has one key id. It is a decoding rule, so it also covers `add` ops inside a `propose`, whose permissions and targets are checked only when executed (section 5.4).
- **Envelope decoding and opening details** (sections 6.1 and 6.4): device seq 0 is rejected; the outer array and the header's first key are fixed across suites and the suite is read first; the header is decoded within 32 items; a reused device seq is resolved after decryption; publish ordering never rejects; the receiver confirms its epoch key against the header's commitment before decrypting.
- **Server rule details fixed in chunk 7:** the last-admin rule is judged after all of an entry's ops; lapses take effect after each op; the self-removal rule counts removals by an executed proposal's inner ops; keys added by an executed proposal are sponsored by the proposer; members never remove the recovery key; at most 64 admin proposals pending; `set-flag` must change the flag.
- **Client validation details fixed in chunk 5** (the `bello-log` crate), each the reading most consistent with encryption.md's invariants:
  - Invariant 2 counts admin authors that have at least one device, matching the server's rule that an admin key remains. Removing an author's devices without field 3 leaves the author record in place with no devices, so an admin can re-add a device for it by invitation.
  - The permission matrix's "another author" is taken literally: a direct type 3 entry can't target the signer's own author. A direct type 3 can't target a pending admin either; a pending admin's role changes only by its activation (an executed type 12 proposal) or the removal a cancel carries.
  - An entry that starts a new epoch can't remove its own signer (invariant 5: the new epoch comes from a device that remains); this covers an execute whose action would remove the executing device.
  - An execute is valid only if the inner ops its action implies at the execute's own position equal the ops the server recorded at the proposal (invariant 8). If the target author's devices changed in between, the admins cancel and propose again.
  - A proposal the server view no longer has pending (cancelled, executed or lapsed there, possibly by a no-op entry) can never be executed, so clients stop treating it as pending. In the valid log a proposal also lapses when its proposer device is removed or its author is no longer an admin, and a kit recovery lapses when the recovery key or the pending device is removed.
  - A repair entry (type 6) may also list in field 9 keys that are on the server view but not members of the valid log (keys a no-op entry added), with cuts, so the repair removes them too; only an admin may. The reverse case: a member device that a no-op took off the server's list (for example a member's own dishonest self-removal) is removed from the valid log by a field 9 entry with its cut and no op (section 5.8), and a repair plan never restores the device it removes. A repair cannot undo a `set-flag` a no-op entry applied (only an executed proposal can demote on the server); clients report it as an access list difference, and the remedy is to remove the device and pair it again.
  - The permission matrix's specific rows take precedence over the sponsorship row: a non-admin signer removes (in type 6, or besides itself in type 7) only devices of its own author that it sponsored. Device-only members and other authors' devices are removed by admins, whoever sponsored them, so a demoted admin can't remove the communicator's device it paired or a device it invited. The server's coarser sponsorship rule still accepts such an entry; clients treat it as invalid by a member.
  - An admin targeted by a delayed demotion or removal can stall it by adding a device, because the execute's ops must still match the proposal's. The counter is immediate: device removals are never delayed, so other admins remove the added devices (or all of the target's devices) and propose again.
  - Who the wraps are addressed to is checked with the entry: the new device for the add types, the recovery key for type 10, and every device remaining after the entry (the recovery key included) for an entry that starts an epoch. A device that knows its own id decides the case that concerns it from the plaintext recipient ids, without the key it lacks: an entry starting an epoch while this device is a member on the server's list, whose ops don't remove it and whose wraps name no wrap for it, is invalid, as every other device also finds. So a member can't stall one device by leaving it out. Wrap contents are checked in chunk 6 (below).
  - The key history link (field 11) is checked in chunk 5: its epoch is the last valid epoch, and its key's commitment equals that epoch's field 7.
  - An entry not starting an epoch whose body epoch has no trusted key (after a no-op started the epoch, or after a self-removal) is invalid by a member, since no device seals under such an epoch.
  - A type 7 entry with field 3 (the author leaves) must list every device of the author, each the signer or sponsored by it; otherwise the author leaves device by device, or an admin removes the rest.
  - When an execute of a kit replacement (type 11) finds a kit recovery pending, top-level fields 3, 9 and 10 are required (section 5.8).
  - A device that holds no key for an entry's body epoch stops verifying at that entry until it gets the key. Chunk 6 decides every case in which that wait could be forever (below).
  - Envelope acceptance is evaluated as a whole, as a pure function of the envelope set and the verified log, so re-evaluation after a new cut is evaluating again. Reused device seqs are compared among the envelopes that pass checks 1 to 6 and decrypt; a copy that fails an earlier check is quarantined for that reason. When more than two copies share a seq and any differs in kind, document id or plaintext, every copy is quarantined.
  - A role change's cut applies to envelopes naming a position before that change, and only when the change lowers what the role may send (publish, write drafts, nothing): above the cut they are judged with the lower role. A promotion never applies to an envelope naming an earlier position, so a pending admin's waiting period gates its writes. An envelope naming a position at or after a change is judged by the role at that position.
  - "A log position older than a removal" (stale devices) is read as older than the latest entry in the verified log that removed a device, judged by each device's newest accepted envelope (highest device seq), so a device that has caught up is no longer listed.
  - Fork and equivocation alerts from envelopes are raised once per log, however often the envelopes are evaluated again.
  - Invalidity reasons are per-device diagnostics. Only the verdict (valid or no-op) and what follows from it (membership, history and repair plans) are the same on every device; the reason can differ, for example a device left out of the wraps reports `wraps` where others report `ops-mismatch`.
  - The clocks for the 7-day hold warning, gaps and stale devices are kept by the app; the log layer says which envelopes count.
- **Client epoch details fixed in chunk 6** (epochs, in `bello-crypto` and `bello-log`):
  - Wraps are derandomized with the new label `bello/wrap-seed/v1` (section 5.3), so every holder of the epoch key checks every wrap. This is what makes a corrupted wrap decidable alike on every device: the design said nothing about wrap contents, and with random encapsulations only the recipient can tell that its wrap is bad, so a member could stall one device, or every device at once by corrupting all the wraps of an entry starting an epoch, and no rule could classify the entry the same way everywhere.
  - A wrap is checked against its derivation whenever the device holds the body epoch key; a device that had to open its own wrap and found it bad classifies the entry as invalid by a member without reading the body (section 5.3). Invalidity reason `wraps` in both cases.
  - A joining device walks the chain from its first wrap before replaying, and treats an entry starting an epoch the chain passes over, for which it holds no key, as a no-op with reason `unreadable`. Without this, every device joining after an invalid entry that started an epoch would stop at that entry for good: the chain links only valid epochs, so the entry's key reaches no later member. The device can't check a passed-over entry, and a valid first wrap doesn't make the chain trustworthy: a member able to start an epoch and add a device can sign a rotate whose link skips a valid epoch and add the device under it, and then the new device judges the log differently from every other device. No rule inside the protocol can catch this, since the device holds no key for the skipped entry. So a device whose chain passed over any epoch alerts, acts on nothing until a user confirms its verdict digest (section 4.4) against another member's, and the threat model states the limitation (encryption.md's [receiving epoch keys](encryption.md#receiving-epoch-keys), rule 7). Stopping at the entry instead would let the same member stall every later joiner for good.
  - Confirming a join that passed over epochs (encryption.md, receiving epoch keys, rule 7) has three sources, all checked the same way: a record `[head seq, verdict digest]` confirms if this device's own verdict digest at that seq is equal and the seq is at or above every entry that started a passed-over epoch. The sources are a scan from a joined device at the same head (section 8.1), the kit's `JoinRecord` (section 10.1) and the device's own stored record after a restart. A scan from a device that isn't joined is refused, so two misled devices can't confirm each other; a scan at another head is reported separately from a differing digest, so the app asks both devices to sync and scan again.
  - Keys are held by `(epoch, epoch_key_id)`, never by epoch alone, so a key taken from an entry that later proves a forgery can only ever decrypt what its commitment names. A key is offered for envelopes, and entries are built, only under rule 5 (provisional keys), which covers reaching the anchored head and, after a chain that passed over epochs, a confirmed join (rule 7). The key history link of a built entry is always recomputed from the log at the head, never taken from the body given, so a rebuild after a lost compare-and-swap can't carry a stale one.
  - The signer of an entry starting an epoch keeps the new key only inside the entry; it reads the key back from its own wrap once the entry is verified. Rebuilding after a lost compare-and-swap builds from the body again with a fresh key and a key history link as of the new head; an automatic rotate is dropped as moot once an epoch with a trusted key is in effect.
  - A device removed by an entry has no wrap in it and stops at that entry: it holds no key for anything sealed afterwards.
  - The valid log keeps each member device's X-Wing public key, not only its key id, so the wrap check of section 5.3 needs nothing but the log.
- **Server protocol details fixed in chunk 7:** unreadable frames are answered with request id 0 and end the connection; a failed `Auth` or `CreateSpace` ends the connection, `Auth` does not reveal whether a space exists, and unauthenticated connections time out; status 12 for server failures; log appends past quota plus a margin are limited to bounded kinds that keep removal, cancelling and kit recovery possible; mailbox caps answer status 11; device-only connections cannot append, and only admin and member connections upload media; a complete blob is not stored twice; closed mailbox ids stay taken until they expire.

## 16. Appendix: worked examples

These examples were computed with an independent script from the formulas in this document. HKDF in that script was checked against RFC 5869 test cases 1 and 3.

### 16.1 Padding lengths

| Plaintext length | Padded length |
| --- | --- |
| 0 | 256 |
| 255 | 256 |
| 256 | 272 |
| 300 | 304 |
| 1000 | 1024 |
| 4095 | 4096 |
| 65 536 | 67 584 |
| 1 000 000 | 1 015 808 |

### 16.2 Typed key and key id

Ed25519 public key from RFC 8032 section 7.1, test 1: `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`.

- `enc(TypedKey)`: `82 01 5820 d75a9801...f707511a` (array of 2, uint 1, byte string of 32).
- Key id: `82905c226dba1e5a368688bbbee13f32`.

### 16.3 Epoch derivations

Epoch key `42` repeated 32 times, space id `000102030405060708090a0b0c0d0e0f`, epoch 0:

- `epoch_key_id`: `d5fc84dfb71b76d92ec85c16174b458e78ec5ca4c360fe7c9dbfd3dd3f840e36`
- Log body key: `bee5a4fe75257c5e84b9839beb64db70ea0aa01bc6bb49c21024d6d8872b08cc`
- Content key for document id `d0` followed by 15 zero bytes, kind 3: `3dd46277892d40b2be3ce3aa5d5d5d5be2348171cf97292043e0b37250491192`

### 16.4 Envelope header encoding

A publish header with suite 1, kind 3, the space id and document id above, epoch 0, a zero `epoch_key_id`, the sender key id from 16.2, device seq 1, log seq 5, a zero head hash, a zero nonce and publish counter 1 encodes to 164 bytes:

```
ac                                      map of 12
  01 01                                 1: 1
  02 03                                 2: 3
  03 50 000102030405060708090a0b0c0d0e0f
  04 50 d0000000000000000000000000000000
  05 00                                 5: 0
  06 5820 00...00 (32 bytes)
  07 50 82905c226dba1e5a368688bbbee13f32
  08 01                                 8: 1
  09 05                                 9: 5
  0a 5820 00...00 (32 bytes)
  0b 5818 00...00 (24 bytes)
  0c 01                                 12: 1
```

### 16.5 Invitation derivations

`k` = bytes `00` to `1f`:

- Link: `https://invite.example/i#1.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8`
- Mailbox id: `b418b2cd520fad742595919a79981591`
- `key_a2t`: `4332bf8e6b9364548ce8dae15f27f7e29df81ecb3f27a72278d145fc86e15eb0`
- `key_t2a`: `f9ce03ae90282666edcf09f99c63cc68e090a3ab62f7ea652470e491fa67d2d0`
- Associated data for M2 (37 bytes): `62656c6c6f2f696e766974652f6d73672f763100 b418b2cd520fad742595919a79981591 02`

For a transcript hash of `11` repeated 32 times, the `bello/sas/v1` output is `586ea08d34c1519e` and the safety code is `747998`.
