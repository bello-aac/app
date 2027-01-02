---
title: Encryption and key management
status: accepted
updated: 2027-01-02
summary: How Bello keeps every communicator's content end-to-end encrypted across many authors and devices, so the sync server and its operator can never read it.
---

# Encryption and key management

## Goal

Every communicator's words, boards, calendar, media and settings are end-to-end encrypted. The people who run a Bello sync server, including the nonprofit's hosted service, can never read them. This holds with many authors per communicator, several communicators per family, several devices per person, devices that are offline for weeks, and a parent's device switching into a child's communicator mode.

This document is a design for review, revised after review round 1. It draws on the project's research into encryption and sync libraries (January 2027). Library versions and audit facts should be rechecked before implementation.

## Requirements

1. **Operator-blind.** The server stores and relays only ciphertext, wrapped keys and the minimum metadata it needs to route and authorise. The metadata it does see is listed honestly in [what the server sees](#what-the-server-sees).
2. **Full history for the right people.** A newly added author or device must read existing boards, drafts, versions and calendar. Forward secrecy for each message is not a goal, because local-first devices keep full history anyway. A consequence: compromising any current member device exposes the whole history of that space.
3. **Removal protects the future.** After an author or device is removed, it cannot read anything sealed afterwards. "Afterwards" means after the writing device learned of the removal (it has synced the membership log past the removal entry). What the removed device already had cannot be taken back.
4. **Roles are enforced by cryptography, not only by the server.** A viewer's device cannot write, and only authors allowed to publish can publish, even if the server is hostile. Every client checks every change against the membership log.
5. **Every key the server hands out is authenticated.** Clients never trust a public key, wrapped key or membership record just because the server served it. Every way into a space starts from a trust anchor received over a channel the server does not control. The ETH Zurich analysis of cloud password managers describes malicious-server attacks on every product it studied; many of the attacks on Bitwarden relied on public keys and organisation keys fetched from the server without authentication ([Scarlata, Torrisi, Backendal and Paterson, USENIX Security 2026](https://usenix.org/conference/usenixsecurity26/presentation/scarlata); full version with 1Password results: [IACR ePrint 2026/058](https://eprint.iacr.org/2026/058)).
6. **Recovery without the operator.** Losing every device must not mean losing everything, but recovery must never depend on the operator holding keys.
7. **Offline first.** Speaking, reading published boards and editing drafts work with no network. Key operations that need coordination queue until a device is online.
8. **Simple enough to audit.** Use a small set of standard, audited primitives and one clear key hierarchy. Plan for an external audit before any family relies on the hosted service.

## Options considered

| Option | Verdict |
| --- | --- |
| **Custom envelope scheme on audited primitives** (HPKE, AEAD, Ed25519) | **Recommended.** Easy to explain and audit, gives full history naturally, and costs little at Bello's group sizes (tens of devices). We must design the membership log and key authentication ourselves, which is most of this document. |
| MLS (RFC 9420) via OpenMLS, plus a content-key layer | Not now. Strong, audited group key agreement, but commits must be totally ordered and concurrent commits fork the group. New members can't read history, so a content-key layer is needed anyway. The OpenMLS API is still 0.x. Kept as a migration path. |
| Keyhive and BeeKEM with Automerge | Not now. The closest fit for local-first, but pre-alpha, unaudited, marked "do not use in production", and identity and recovery are out of scope. Worth watching. |
| p2panda-encryption "Data Encryption" | Not now. Close to our needs (history for late joiners, rotation on removal), but unaudited, with an unstable API and visible control messages. |
| Loro `%ELO` encrypted sync | Transport format only; it leaves all key management to the app. It could carry our envelopes if Loro is chosen. |

The key layer sits behind a narrow interface, so epoch keys could later come from an MLS exporter without changing how content is encrypted.

## Cryptographic suite

Suite 1 is the only suite. Its number appears in every envelope, log entry and kit, so it can be replaced later.

| Purpose | Choice | Notes |
| --- | --- | --- |
| Key encapsulation | HPKE (RFC 9180) with KEM **X-Wing** (X25519 + ML-KEM-768), KDF HKDF-SHA256 (0x0001), AEAD ChaCha20-Poly1305 (0x0003). Base mode for epoch-key wraps; PSK mode for pairing. | Hybrid post-quantum from day one, because vocabularies and calendars stay sensitive for years and "harvest now, decrypt later" applies. See the X-Wing pinning note below. Candidate crate: `hpke-rs` (MPL-2.0, libcrux backend, partly formally verified, used by OpenMLS); alternative `hpke` (MIT or Apache-2.0). |
| Content encryption | XChaCha20-Poly1305 with random 192-bit nonces (RustCrypto `chacha20poly1305`) | With random 192-bit nonces, the chance of any nonce collision stays below 2^-64 even after 2^64 messages under one key, far beyond any realistic volume. The XChaCha variant was outside the 2020 NCC audit of the crate, so it is in Bello's own audit scope. |
| Media encryption | ChaCha20-Poly1305 in the STREAM construction, 64 KiB segments, one random key per file | Lets large audio and photos be encrypted and decrypted in a stream. Same segment layout as the age file format payload. |
| Signatures | Ed25519 (`ed25519-dalek` 3.x), verified with `verify_strict` only | `verify_strict` rejects small-order keys and non-canonical encodings. Post-quantum signatures are deferred; see [decisions](#decisions-on-earlier-open-questions). |
| Key derivation | HKDF-SHA256 (RFC 5869) | Every derived key is listed in the [label registry](#hkdf-label-registry). |
| Hashing | SHA-256 | One hash function across the design. Every hash that is signed, committed to or used as an identifier carries a domain label or sits inside a labelled context. |
| Password-authenticated key exchange | CPace or SPAKE2 (RFC 9382) | Only for pairing by typed code. Choice recorded in [remaining open questions](#remaining-open-questions). |
| Secret handling | `zeroize`; secrets stay inside Rust objects | Keys never cross the UniFFI boundary as bytes, because the JVM and Swift heaps can't be reliably wiped. The apps hold handles, not keys. The one exception is the plaintext of a `KeyWrapper` call, which the platform must see to wrap or unwrap it, and only for the length of that call. |

**X-Wing pinning.** X-Wing is still an Internet-Draft in the Independent Submission stream, not an RFC. Suite 1 pins [draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11) (September 2026) and HPKE KEM identifier `0x647a`. The IANA HPKE registry entry for `0x647a` cites draft -06. The first implementation chunk must confirm that the chosen crate implements draft -11 exactly by running the draft's test vectors, and record the result in the crate's tests. If a later draft or RFC changes the algorithm, it becomes a new suite. X-Wing private keys are 32-byte seeds, public keys are 1216 bytes and encapsulations are 1120 bytes.

**Padding.** Before encryption, every envelope and log body plaintext is padded to hide its exact size: append one `0x80` byte, then `0x00` bytes up to the padded length: 256 bytes if `len + 1` is at most 256, otherwise `padme(len + 1)`. Padmé (Nikitin et al., PETS 2019) rounds a length L up by clearing its low bits: with `E = floor(log2(L))`, `S = floor(log2(E)) + 1` and `mask = 2^(E - S) - 1`, the padded length is `(L + mask) & !mask`. Overhead is at most about 12%. Unpadding strips trailing zeros, then requires and removes one `0x80`; anything else is rejected. Media files are padded the same way before segmentation.

**No key-committing AEAD for content.** XChaCha20-Poly1305 is not key-committing. This is acceptable here because every recipient of an envelope uses the same content key, derived from an epoch key that is committed in a signed log entry, and every ciphertext is signed by its sender. A sender cannot make one ciphertext decrypt differently for different members.

## Encoding and domain separation

### Canonical encoding

Every structure that is hashed, signed or sent is encoded as **deterministic CBOR** (RFC 8949 section 4.2.1, core deterministic encoding): shortest-form integers, definite lengths, map keys sorted bytewise, integer map keys only, no floating point, no tags and no duplicate keys. Decoders are strict: they reject non-deterministic encodings (by re-encoding and comparing), unknown keys, missing required keys and oversized values. Adding a field means a new suite or structure version, never a silently ignored field.

Signed and hashed structures are carried as byte strings of their exact encoding (for example `header_bytes`), so verifiers never re-encode before checking a signature.

Structures below are written in CDDL style (RFC 8610). The normative byte-level specification, with every field number, label and message, is [Encryption wire format](encryption-wire-format.md). This document governs intent; that one governs bytes.

### Identifiers and typed keys

| Item | Definition |
| --- | --- |
| Space id | 16 random bytes, chosen by the creating device. |
| Document id | 16 random bytes. |
| Typed public key | `[alg: uint, key: bstr]`. `alg` 1 = Ed25519 (32 bytes), 2 = X-Wing draft -11 (1216 bytes). Values reserved for ML-DSA-65 and later KEMs. Every key field in author, device and recovery records is typed, so new algorithms can be added through the suite version. |
| Key id | First 16 bytes of `SHA-256("bello/key-id/v1" \|\| 0x00 \|\| alg as u16 \|\| key)`. |
| Log entry hash | `SHA-256("bello/log-entry/v1" \|\| 0x00 \|\| header_bytes)`. |
| Wraps hash | `SHA-256("bello/wraps/v1" \|\| 0x00 \|\| wraps_bytes)`. |
| Integers inside hash, signature and HKDF inputs | Unsigned, big-endian, fixed width (u8, u16 or u64 as stated). Ids and hashes are fixed length, so no length prefixes are needed. |

### Signature contexts

Every Ed25519 signature is over `context || 0x00 || payload`, where the payload is fixed-length. No signature can be replayed in another context.

| Context | Payload | Signed by |
| --- | --- | --- |
| `bello/envelope/v1` | `SHA-256(header_bytes) \|\| SHA-256(ciphertext)` | Sender's content signing key |
| `bello/log/v1` | `SHA-256(header_bytes)` | Signer's log signing key (or the recovery key) |
| `bello/conn/v1` | `SHA-256(server origin) \|\| space id \|\| challenge (32) \|\| TLS exporter value (32)` | Content signing key or recovery key |
| `bello/pairing/v1` | Pairing transcript hash (32) `\|\|` space id (16), 48 bytes | Each new per-space signing key (proof of possession) |
| `bello/invite/v1` | `SHA-256(M1) \|\| SHA-256(DeviceRecord)` (64): the hash of M1 and of the invitee's new keys | Each invitee per-space signing key (proof of possession) |

KEM keys can't sign. They are bound by the authenticated pairing channel, or for invitations by being among the signed keys.

### HKDF label registry

All derivations use HKDF-SHA256. `info` is always `label || 0x00 || fields`, so a label with no fields gives `label || 0x00`. An empty salt means HKDF's default (32 zero bytes). No label is reused for two purposes.

| Label | IKM | Salt | Info fields after the label | Output | Used for |
| --- | --- | --- | --- | --- | --- |
| `bello/content/v1` | Epoch key | Space id | Document id (16), kind (u8), epoch (u64) | 32 | XChaCha20-Poly1305 key for one document's envelopes of one kind |
| `bello/log-body/v1` | Epoch key | Space id | Epoch (u64) | 32 | XChaCha20-Poly1305 key for log entry bodies |
| `bello/epoch-commit/v1` | Epoch key | Space id | Epoch (u64) | 32 | Epoch key commitment (`epoch_key_id`), checked after every unwrap |
| `bello/wrap-seed/v1` | Epoch key | Space id | Log seq (u64), prev hash (32), epoch (u64), recipient key id (16) | 64 | Encapsulation randomness of an epoch-key wrap (see [wraps](#wraps)) |
| `bello/pairing/pake/v1` | PAKE session key | Empty | PAKE transcript hash (32) | 32 | HPKE PSK for pairing by code |
| `bello/invite/id/v1` | Invitation secret (32) | Empty | None | 16 | Invitation mailbox id |
| `bello/invite/a2t/v1` | Invitation secret | Empty | None | 32 | AEAD key, admin to invitee |
| `bello/invite/t2a/v1` | Invitation secret | Empty | None | 32 | AEAD key, invitee to admin |
| `bello/sas/v1` | Invitation transcript hash | Empty | None | 8 | Safety code: the output as u64, mod 10^6, shown as six digits |
| `bello/recovery/sign/v1` | Recovery seed (32) | Space id | None | 32 | Ed25519 private key seed of the space's recovery key |
| `bello/recovery/kem/v1` | Recovery seed (32) | Space id | None | 32 | X-Wing private key seed (draft -11 key derivation) of the space's recovery key |
| `bello/local/v1` | Local storage key | Empty | Table id (u16), record id (16) | 32 | XChaCha20-Poly1305 key for one local storage record (see [local storage](#local-storage)). Table id `0xFFFF` is reserved for the insecure test key wrappers and never used by local storage |
| `bello/local-index/v1` | Local storage key | Empty | Table id (u16), role (u8: 1 record, 2 group), natural key (length fixed by the table and role) | 16 | Blind index of a local storage record or group, so the local database never holds a log seq, document id or envelope hash in the clear |

HPKE `info`, `psk_id` and exporter labels are in the same namespace:

| Label | Where | Inputs |
| --- | --- | --- |
| `bello/wrap/v1` | HPKE base mode `info` for an epoch-key wrap | `label \|\| 0x00 \|\| space id \|\| log seq (u64) \|\| prev hash (32) \|\| epoch (u64) \|\| epoch_key_id (32) \|\| recipient key id (16)`; `aad` empty; plaintext is the 32-byte epoch key |
| `bello/pairing/hpke/v1` | HPKE PSK mode `info` | `label \|\| 0x00 \|\| rendezvous id (16)` |
| `bello/pairing/psk/v1` | HPKE `psk_id` | Label only, no separator |
| `bello/pairing/s2d/v1` | HPKE exporter context, 32 bytes | Label only, no separator. Channel key, scanning device to displaying device |
| `bello/pairing/reply/v1` | HPKE exporter context, 32 bytes | Label only, no separator. Channel key, displaying device to scanning device |

Other labels: `bello/invite/msg/v1` (associated data for invitation messages), `bello/sas-commit/v1` (commitment to the admin's safety code nonce), `bello/invite/transcript/v1`, `bello/pairing/transcript/v1`, `bello/pairing/space/v1` (per-space hash of a pairing transcript, stored in the log), `bello/envelope-hash/v1` (envelope hash for publish ordering), `bello/kit/v1` (kit checksum), and `bello/kit-words/v1` and `bello/kit-space/v1` (checksums of the kit's printed words and space lines), and the device-local `bello/local-key/v1` (the local storage key handed to the `KeyWrapper`) and `bello/local-record/v1` (associated data of a local storage record). The wire format defines each exactly.

## Identities and keys

### Device keys

Each device generates, in Rust, a separate set of keys for each space it joins:

- a **content signing key** (Ed25519): signs envelopes and authenticates connections to the server;
- a **log signing key** (Ed25519): signs membership log entries. Only author devices have one;
- a **KEM key** (X-Wing): receives wrapped epoch keys.

Keeping the log signing key separate lets the app require local user verification (Face ID, fingerprint or passcode) before any membership change, while a communicator's device still speaks and an editor still edits without prompts.

**Per-space keys (unlinkability).** A teacher's phone that works with children in two families presents unrelated keys in each space, so the server can't link the two families through key material or stored state. The device's local keystore ties them together. This does not stop linking through push tokens, IP addresses and timing; see [what the server sees](#what-the-server-sees).

### Platform protection of keys at rest

Private keys never leave the device. At rest they are encrypted under a **platform wrapping key** that the operating system holds and will not export. The apps implement this through a small UniFFI callback interface (`KeyWrapper`: wrap and unwrap a blob under a named wrapping key, with a protection class; the core uses one key name per class, `bello.device.v1` and `bello.admin.v1`), so the Rust core never touches platform APIs directly. The Secure Enclave and StrongBox can't hold Curve25519 or ML-KEM keys, which is why protocol keys live in Rust and only the wrapping key lives in hardware.

Two protection classes:

- **Device class** wraps content signing keys, KEM keys and the local storage key. It is available after the first unlock since boot and needs no biometric, so a communicator's device can always speak.
- **Admin class** wraps log signing keys. Each use requires local user verification.

Every wrapping key gets a key id when it is created (16 random bytes stored beside it, or SHA-256 of a Secure Enclave key's public key), and every blob starts with the id of the key that made it. On unwrap, a missing key or a different id is reported as **key invalidated**; only a blob whose id matches but which fails authentication is a plain failure. Without the id, a blob restored onto another device, where a wrapping key with the same name already exists, would fail like a tampered blob, and the app couldn't tell that it must replace its keys. What the app does then depends on the class: an invalidated device-class key means the device's keys for the space are lost, so it pairs again; an invalidated admin-class key loses only the log signing key, so the device sets up a new log signing key for the space and keeps its device keys.

Before the first unlock since boot, device-class keys can't be used yet (iOS returns `errSecInteractionNotAllowed` for after-first-unlock items; Android credential-encrypted storage isn't available). The wrapper reports this as **locked**, a temporary state, never as invalidated or not available, so a device that starts in the background doesn't throw away its keys.

| Platform | Wrapping key | Device class | Admin class | Backup exclusion |
| --- | --- | --- | --- | --- |
| iOS, iPadOS, macOS with Secure Enclave | Secure Enclave P-256 key, used with ECIES (`eciesEncryptionCofactorVariableIVX963SHA256AESGCM`) | `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` | `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` with `SecAccessControl` `.userPresence` | `ThisDeviceOnly` items never sync to iCloud Keychain or restore to another device; key blob files are marked `isExcludedFromBackup` |
| Macs without a Secure Enclave | Keychain item (software) | As above | As above | As above |
| Android and ChromeOS (Android app) | Android Keystore AES-256-GCM key, StrongBox when available, otherwise TEE | No user authentication; stored in credential-encrypted storage (usable after first unlock) | `setUserAuthenticationRequired(true)` and `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG \| AUTH_DEVICE_CREDENTIAL)`: user verification on every use, biometric or device credential. `setInvalidatedByBiometricEnrollment(false)`, so enrolling a fingerprint keeps the key (below). Needs API level 30 (Android 11). On older devices Bello runs only as a device-only member or a non-admin author (see below) | Key blob directory excluded from cloud backup and device transfer in `dataExtractionRules` and `fullBackupContent` |
| Windows | TPM-backed, non-exportable CNG key (Microsoft Platform Crypto Provider) when a TPM is available; otherwise DPAPI in user scope | Usable while the user is signed in | Windows Hello user verification where available; otherwise an app passcode | Key blobs stored in local (non-roaming) app data |
| Linux | Secret Service (libsecret) when available; otherwise a key file readable only by the app's user | Usable while the user session runs | App passcode | Key blobs outside synced folders |

New fingerprints don't remove admin access. `KeyGenParameterSpec` defaults to `setInvalidatedByBiometricEnrollment(true)` for keys that need biometric-strong authentication on every use, which would silently invalidate the admin-class key, and with it the device's admin capability, whenever a fingerprint is enrolled. The Android admin key is therefore created with `setInvalidatedByBiometricEnrollment(false)`, matching iOS, where `.userPresence` survives enrolment changes. Someone able to add a fingerprint already knows the device passcode, which unlocks the admin key anyway, so invalidation would add no protection.

The device class needs only Keystore AES keys (API level 23), so older Android wall panels and school Chromebooks can still be device-only members or non-admin authors. The admin class needs API level 30. A weaker alternative for older devices, per-use biometric-only authentication through a `CryptoObject` with no passcode fallback, is possible but not planned. The Android app's minimum SDK is a product decision, not set by this design.

Honest limits:

- On Windows without a TPM (DPAPI) and on Linux, any process running as the same user can unwrap the keys. Linux protection is software-only; at-rest protection on a stolen Linux device relies on full-disk encryption. A headless wall panel often has no Secret Service and uses the key file.
- A device that has been unlocked since boot keeps device-class keys available to the operating system while locked. "A stolen, locked device reveals nothing" holds only before the first unlock after boot, or against attackers who cannot exploit the OS.
- If key blobs are restored from a backup anyway, the platform wrapping key is missing or has a different key id, and unwrapping reports the key as invalidated. The app then treats itself as a new device and pairs again. It never reuses a restored per-device sequence counter.

### Author records

An author (a person) is represented inside each space by an **author record**: an author id (16 random bytes), a display name, a role, a publish flag, an optional end date and the typed keys of each of their devices in that space. Author records live only inside encrypted log entry bodies, so the server never sees names or roles.

### Device-only members

Some devices belong to no author: the communicator's own devices, a shared classroom tablet, a wall display. Each is a **device-only member** with a label, a content signing key and a KEM key, and no log signing key. In version 1 a device-only member can read everything in the space and can't write. Admins add and remove them; an admin device adds one by running the [pairing protocol](#pairing-a-new-device) with it.

### Communicator spaces

A **space** is the unit of access: one per communicator. It holds everything about that communicator: boards, drafts, published versions, calendar, media and voice settings. Access is granted per space, which matches "access is granted per communicator" in the product design. A family with two communicators has two spaces, and a parent is an author in both.

## Key hierarchy

```mermaid
flowchart TD
    PW[Platform wrapping key<br/>Secure Enclave, Keystore, TPM] -->|encrypts at rest| DK[Per-space device keys<br/>Ed25519 content, Ed25519 log, X-Wing]
    EK[Epoch key N<br/>random 256-bit] -->|HPKE wrap bound to a signed log entry| DK
    EK -->|HKDF commitment in signed header| EC[epoch_key_id]
    EK -->|HKDF per document and kind| CK[Content keys]
    EK -->|HKDF| LK[Log body key]
    CK -->|XChaCha20-Poly1305| DOC[Envelopes: changes,<br/>snapshots, publishes]
    DOC -->|contains| MK[Media keys<br/>random per file]
    MK -->|STREAM| MED[Encrypted photos and audio]
    LK -->|encrypts| BODY[Log entry bodies]
    BODY -->|new-epoch body carries| PREV[Epoch key N-1]
```

### Epoch keys and commitments

Each space has a current **epoch**, numbered from 0, with a random 256-bit **epoch key**. A new epoch starts at every entry that removes a member (except a self-removal, after which the next entry must start a new epoch), replaces the recovery key, or rotates explicitly. Each new epoch's signed log header carries its commitment `epoch_key_id = HKDF(epoch key, salt = space id, info = "bello/epoch-commit/v1" || 0x00 || epoch)`. Every device that unwraps an epoch key recomputes the commitment and rejects the key if it doesn't match. So a server, a forked log or a malicious admin cannot give different devices different keys for the same epoch without detection.

### Wraps

An epoch key reaches a device only as an HPKE wrap in the **wraps section** of a log entry. The wraps section sits outside epoch encryption, so a new device can read the wrap addressed to it before it has any epoch key. Each wrap is bound to its entry twice:

- its HPKE `info` includes the space id, the entry's log sequence number and previous hash, the epoch, the epoch commitment and the recipient's key id; and
- the entry's signed header includes the hash of the whole wraps section.

The HPKE `info` binds to the entry's position (sequence number and previous hash) rather than to the entry hash, because the entry hash covers the wraps hash and so can't be an input to the wraps. HPKE base mode does not authenticate the sender; the signature over the header, which commits to the wraps, does.

Every wrap in an entry wraps the key of that entry's **body epoch** (see [log entry structure](#log-entry-structure)). A new-epoch entry wraps the new key to every remaining member device and to the recovery key. An add-device entry wraps the current key to the new device only.

**Wraps are derived from the key.** The HPKE encapsulation in each wrap is derandomized: its seed is `HKDF(epoch key, salt = space id, info = "bello/wrap-seed/v1" || 0x00 || seq || prev hash || epoch || recipient key id)`, used as the encapsulation randomness of X-Wing's derandomized encapsulation. So a wraps section is a function of the epoch key, the entry's position and the recipients' public keys, and every device that holds the key recomputes every wrap in the entry and requires each to match exactly. A wrap that doesn't match makes the entry invalid by a member, on every device alike (see [receiving epoch keys](#receiving-epoch-keys)). Without this, only a wrap's recipient could tell that its wrap was corrupted, and a member could stall one device, or the whole space, with wraps nobody else could check.

Why this is safe, and what it assumes:

- **The construction.** Deriving the encapsulation randomness from the plaintext is the encrypt-with-hash construction ([Bellare, Boldyreva and O'Neill, CRYPTO 2007](https://doi.org/10.1007/978-3-540-74143-5_30)), secure for plaintexts with high min-entropy; an epoch key is 256 uniformly random bits, used as HKDF input key material only in the registry's epoch-key rows. ML-KEM's own Fujisaki-Okamoto transform derives its encryption randomness from the message in the same way.
- **The assumption.** The argument models HKDF-SHA256 as a random oracle, or relies on HMAC-SHA256 being a dual PRF (a PRF when keyed through either input). Because the seed is derived from the very key the wrap encrypts, a standard-model proof would need key-dependent-message security of HPKE with X-Wing, which this design does not claim.
- **Nothing new is revealed.** The seed also covers the position and the recipient key id, so two wraps share a seed only if they are the same wrap. The seed is secret to holders of the epoch key, who can already read what the wrap protects. Determinism reveals only whether two wraps carry the same key at the same position to the same recipient, and whether two entries carry the same key is already public through `epoch_key_id`. Recipients' private keys are untouched: each encapsulation is an ordinary one to their public key.
- **The hybrid property holds.** X-Wing's derandomized encapsulation splits the 64-byte seed: the first 32 bytes are ML-KEM-768's encapsulation message and the last 32 bytes the X25519 ephemeral secret. They are distinct HKDF output blocks (T(1) and T(2)), so each half of the hybrid gets its own pseudorandom input, and breaking one half doesn't reveal the other's.

The external audit should confirm three things: a standard-model or key-dependent-message argument, or an explicit acceptance of the random oracle assumption; security in the quantum random oracle model for the post-quantum claim; and the independence of T(1) and T(2) as the two halves' randomness.

### Key history as a chain

A valid new-epoch entry's encrypted body carries the key of the previous **valid** epoch (the last epoch started by a valid entry), so walking the history skips epochs whose only commitment came from a [no-op entry](#forged-and-invalid-entries). Because the body is encrypted under the new epoch key and the whole entry is signed by an authorised member, the chain can't be forged by an ordinary member. A device holding epoch key N decrypts entry bodies back to epoch 0, checking each recovered key against its logged commitment. A removed device never receives a later epoch key, so it can't read anything sealed afterwards.

### Receiving epoch keys

These rules say how a device gets, checks and uses epoch keys. Rules 1 to 3 give the same verdict on every device that holds the keys involved, because a verdict never depends on a fact only one device can see. Rule 4 is the exception: a joining device trusts the key history chain it walks from its first wrap, as it trusts its inviter's anchor, and rule 7 says how that trust is checked.

1. **Generating.** A device generates a fresh epoch key from the operating system's random number generator each time it builds an entry that starts an epoch, including each rebuild after a lost compare-and-swap. The key exists only inside the entry being built; the device does not store it. The signer always remains in the space, so the entry has a wrap for it, and once the server has accepted the entry and the device has verified it in sequence, the device takes the key from its own wrap like every other member. So no key is used for anything before the entry that starts its epoch is accepted.
2. **Opening.** A device that verifies an entry with a wrap addressed to its KEM key id, and holds no key for the entry's body epoch with the entry's `epoch_key_id`, opens the wrap with its KEM private key (loaded through the platform `KeyWrapper`, device class) and checks the key against `epoch_key_id`. A recovering device opens the wrap addressed to the recovery key with the kit's KEM key instead.
3. **Checking every wrap.** A device that holds the body epoch key recomputes every wrap in the entry from that key and each recipient's KEM public key as the valid log records it just after the entry, and requires an exact match. If any wrap differs, the entry is invalid by a member. A device whose own wrap doesn't open, or opens to a key that fails the commitment check, and which holds no key with that commitment from elsewhere, classifies the entry as invalid by a member without reading the body: every device that holds the key finds that the same wrap doesn't match, because a wrap equal to the derivation always opens to the key. This is the rule for a corrupted wrap. An entry with no wrap for a member device that remains is already invalid by who its wraps are addressed to, which every device can see.
4. **Walking the chain when joining.** A joining device opens its first wrap (the earliest entry with a wrap addressed to it, normally the entry that added it), then walks the key history chain backwards: from the key of epoch e it decrypts the body of the one entry that started epoch e, reads the link, and checks the linked key against the `epoch_key_id` of the entry that started the linked epoch, down to epoch 0. In an honest log the chain links valid epochs only, so an epoch it passes over was started by a no-op entry. While replaying, an entry that starts such an epoch, and for which the device holds no key, is a no-op on this device (invalid by a member if its signer is a member). The device can't check this: it has no key for the passed-over entry. A member able to start an epoch and add a device (an admin, or a compromised admin device) can sign a rotate whose link skips a valid epoch, for example a removal, and then add a new device under that rotate. Devices holding the keys find the rotate invalid and the addition invalid with it; the new device finds the removal unreadable, the rotate and its own addition valid, and the removed device still a member. So a device whose chain passes over any epoch raises an alert and must confirm its view before acting (rule 7). If the chain breaks, the entry holding the first wrap was not valid, and the device is not a member (rule 5).
5. **Provisional keys.** Keys taken from a wrap after the device's anchored head, and keys walked back from them, are provisional: they decrypt log bodies during verification and nothing else. A key is used for envelopes, opening or sealing, and for building entries, only once the device has verified in sequence the entry it was taken from and the entry that started its epoch, that entry was valid, the device has reached its anchored head, the entry holding its first wrap is valid, and, if its chain passed over any epoch, its join is confirmed (rule 7). If the entry holding the first wrap turns out to be a no-op, the join failed: the device discards its keys and its verified log, and may join again from its next wrap (an admin can add the same device keys again, since a no-op claimed none of them) by walking the chain and verifying the log afresh; otherwise it pairs again with new keys.
6. **Rotating.** An entry that removes a device, signed by a device that remains, starts an epoch. After a self-removal, or after a no-op entry starts an epoch, no epoch with a trusted key is in effect: no device seals content, and any remaining author device appends a rotate when it next syncs, or before it uploads. Admins may rotate at any time.
7. **Confirming a join that passed over epochs.** A joining device whose chain passed over any epoch alerts its user and acts as nothing more than a reader of its log until the join is confirmed: it opens and seals no envelopes and appends no entries. Confirmation compares the **verdict digest**, a hash over a log head and whether each entry up to it was valid or a no-op (wire format section 4.4). Equal digests at a head that covers every entry that started a passed-over epoch mean the two views classified every entry the same, because a misled view diverges first at one of those entries. There are three sources:
   - **A second member's device**, through the "check this device is up to date" scan (wire format section 8.1). The scan carries the other device's id, head seq and hash, verdict digest and join state. The device confirms only if the other device is at the same head (otherwise the app asks both to sync and scan again) and is itself joined: it passed over no epoch, or its own join was confirmed. So two misled devices can't confirm each other. The user picks a member other than the author whose device added the new device, where one exists. Confirmation is only as good as the confirming device: a compromised or colluding member can show the misled device's digest. When the adder is the only other member, a confirmation by the adder's author protects nothing against a malicious adder, who can mislead the new device anyway; the app says so before accepting it.
   - **The recovery kit.** A kit records, for each space it covers, the verdict digest at the head the printing device had verified (wire format section 10.1). A device recovering with the kit, and the device the recovery adds, confirm against that record, so a recovery never waits for a member who may be unreachable. This trusts the kit's author, as using the kit already does. A kit confirms only epochs passed over before it was printed: if an invalid entry started an epoch between printing and the entry that first wraps to the recovery key, the recovering device needs a member's confirmation, and admin devices that see such an entry while a new kit's replacement is pending prompt the admins to print another kit.
   - **The device's own record.** A confirmation yields a record (head seq and verdict digest), which the device keeps in its [local store](#local-storage). After a restart it gives the record back to its keyring before verifying the log again, rebuilds its keys, and re-confirms against the record as soon as the log reaches the record's head, without another scan and without alerting again; a record that doesn't confirm the view raises the alert.
   A digest that differs means the new device was misled, or the other side was: the app says so and the device stays unconfirmed; admins investigate, and the device pairs again if need be. In an honest space a chain passes over an epoch only after an invalid entry started one, which is rare, so most joins need no confirmation.

### Content keys

Each document and kind of envelope has a content key `HKDF(epoch key, salt = space id, info = "bello/content/v1" || 0x00 || document id || kind || epoch)`. Nothing per document needs to be stored or wrapped. Because the kind is an input, a change envelope can't be relabelled as a publish.

### Media keys

A button's picture can be any image the author chooses (their own photos, drawings, clipart, open symbols or approved AI images), and recordings are personal too, so media gets the same protection as everything else. Each photo or audio file gets a random 256-bit media key and is encrypted with ChaCha20-Poly1305 in the STREAM construction: 64 KiB segments, 12-byte nonce made of an 11-byte big-endian segment counter and a final-segment flag byte. The blob is stored under its **content address**, the SHA-256 of the whole ciphertext. The media key, content address and padded length live inside the encrypted document that references the file, not in the key hierarchy. A file can be shared between versions and documents in the same space without re-uploading. Copying to another space re-encrypts it with a fresh key (see [sharing across spaces](#sharing-across-spaces)).

## Membership log

Each space has a **membership log**: an append-only, hash-chained list of signed entries, ordered by the server. It is the source of truth for who is in the space, what they can do, and which epoch keys exist.

### Log entry structure

Each entry has three parts: a signed plaintext header, an encrypted body and an optional wraps section.

```
LogEntry = [
  header_bytes: bstr,        ; deterministic CBOR of LogHeader
  signature:    bstr .size 64,
  body:         bstr,        ; XChaCha20-Poly1305 ciphertext of the padded LogBody
  wraps_bytes:  bstr / null, ; deterministic CBOR of [* Wrap], sorted by recipient key id
]

LogHeader = {
  1: uint,              ; suite (1)
  2: bstr .size 16,     ; space id
  3: uint,              ; seq: log position, 0 for genesis
  4: bstr .size 32,     ; prev hash: entry hash at seq - 1, zeros for genesis
  5: bstr .size 16,     ; signer key id (log signing key or recovery key)
  6: uint,              ; body epoch
  7: bstr .size 32,     ; body epoch_key_id (commitment of the body epoch key)
  8: bool,              ; starts a new epoch (body epoch = previous epoch + 1); true with epoch 0 at genesis
  9: bstr .size 24,     ; body nonce
  10: bstr .size 32,    ; SHA-256 of body ciphertext
  ? 11: bstr .size 32,  ; wraps hash, present if wraps_bytes is not null
  ? 12: [+ AccessOp],   ; server access list operations (see server protocol)
}

Wrap = {
  1: bstr .size 16,     ; recipient key id
  2: bstr .size 1120,   ; HPKE encapsulated key
  3: bstr .size 48,     ; HPKE ciphertext of the epoch key
}
```

The body is encrypted under the body epoch's log body key, with the header's nonce and associated data `space id || seq (u64) || prev hash || signer key id`. The header commits to the body by hash, and the signature covers the header, so the signature covers everything. The body holds the entry type and its fields (author records, roles, cuts, end dates, the previous epoch key for a new epoch, invitation transcript hashes).

The plaintext header lets the server do compare-and-swap ordering and check signatures without reading anything about who or why. What it reveals is listed in [what the server sees](#what-the-server-sees).

### Entry types

| Entry | Body fields | New epoch | Wraps |
| --- | --- | --- | --- |
| Genesis | Creator's author record and first device; space settings | Yes (epoch 0) | Creator's device |
| Add author | Author record, role, publish flag, end date, invitation transcript hash, first device | No | New device |
| Change role | Author id, new role, publish flag; cut for each of their devices | No | None |
| Add device | Author id, device keys, pairing or invitation transcript hash | No | New device |
| Add device-only member | Label, device keys, pairing transcript hash | No | New device |
| Remove device or remove author, signed by a device that remains | Target, cut for each removed device, previous epoch key | Yes | Every remaining device and the recovery key |
| Self-removal (leave, or a device removing itself) | Target, cut for each removed device | No | None |
| Rotate | Previous epoch key | Yes | Every device and the recovery key |
| Change space settings | Publish rules and other space-wide settings | No | None |
| Add recovery key | Recovery public keys (typed) | No | Recovery key |
| Replace or remove recovery key | New recovery keys if replacing, previous epoch key | Yes | Every device and the new recovery key |
| Recovery add device | New author record (role: pending admin) and device | No | New device |
| Propose delayed action | The action (see [delayed actions](#delayed-actions)) | No | None |
| Cancel delayed action | Proposal seq and hash | No | None |
| Execute delayed action | Proposal seq and hash, the action's fields | If the action removes someone or changes the recovery key | As for that action |
| Delete space (only as a delayed action) | None | No | None |

When the signer remains in the space, removal and the new epoch are one entry, so there is never a window in which a removal is logged but no new key exists. A **self-removal** can't work that way: a leaving device that generated the next epoch key would know the key meant to lock it out. So a self-removal records only the removal and cuts, and the next entry must start a new epoch, signed by a remaining device. That is usually a rotate, though a concurrent admin removal that starts an epoch also satisfies it. Any remaining author device, of any role, appends the rotate automatically when it next syncs; if several try at once, the compare-and-swap lets one win and the others drop theirs as moot. No device seals content while a self-removal is waiting for its rotate; a device that needs to upload appends the rotate first. Until the rotate lands, the leaving device can still read new content sealed under the old epoch, in practice only content from devices that haven't yet seen the self-removal. Actions that the permission matrix marks as delayed are carried by a propose entry and, after 72 hours, an execute entry; the execute entry has the body fields, new epoch and wraps of the action it carries out.

### Permission matrix

Roles: **admin**; **editor**, with a **can publish** flag; **viewer**. There is no separate Contributor role in version 1: "can publish" is a permission flag on editors, matching the comparison in the product design. An editor without the flag edits drafts; their changes reach the communicator only when someone who can publish publishes them. This keeps one role list and still separates editing from publishing.

**Every member of a space, viewers and device-only members included, can read everything in the space, including drafts and history.** Hiding drafts from viewers would need a second key scope; it is not part of version 1.

| Action | Admin | Editor, can publish | Editor | Viewer | Device-only member | Recovery key | Pending admin |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Read all content, including drafts | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Write draft changes and snapshots | Yes | Yes | Yes | No | No | No | No |
| Publish | Yes | Yes | No | No | No | No | No |
| Add author (any role) | Yes | No | No | No | No | No | No |
| Change another author's role or publish flag | Yes (delayed if demoting an admin) | No | No | No | No | No | No |
| Remove another author | Yes (delayed if the target is an admin) | No | No | No | No | No | No |
| Leave (remove self, and devices it sponsored; no new epoch in the same entry) | Yes, unless last admin | Yes | Yes | Yes | No | No | Yes |
| Add own device | Yes | Yes | Yes | Yes | No | No | No |
| Remove a device that this device sponsored (a device removing itself is a self-removal) | Yes | Yes | Yes | Yes | No | No | No |
| Add a device for another author | Yes, through the invitation protocol | No | No | No | No | No | No |
| Remove any other device, including the author's own devices sponsored by someone else | Yes | No | No | No | No | No | No |
| Add device-only member (through pairing) or remove one | Yes | No | No | No | No | No | No |
| Rotate | Yes | Only after a self-removal or an epoch started by an invalid entry | Same | Same | No | No | No |
| Change space settings (including publish rules) | Yes | No | No | No | No | No | No |
| Add recovery key | Yes | No | No | No | No | No | No |
| Replace or remove recovery key | Yes (delayed) | No | No | No | No | No | No |
| Recovery add device | No | No | No | No | No | Yes | No |
| Propose a delayed action | Yes | No | No | No | No | No | No |
| Cancel a delayed action | Yes, if not the proposer | No | No | No | No | No | No |
| Execute a delayed action | Yes | No | No | No | No | No | Own activation only |

Non-admins remove devices only by sponsorship, matching the server's rule: a device that paired another device sponsored it and can remove it, but a teacher's first device, which an admin's device added through the invitation, can only be removed by an admin. If that device is lost, or the teacher leaves from another device, the app asks an admin to remove it. Giving the server author groups instead would show it which keys belong to one person.

Envelope kinds map to permissions: kind 1 (change) and kind 2 (snapshot) need "write draft changes"; kind 3 (publish) needs "publish".

A communicator's device displays only what the space's **publish rules** allow, using the rules in effect at the envelope's log position and the signer's permission there, so a later settings change is not retroactive. The default rule is that only kind 3 (publish) envelopes reach the communicator's screen, which is how requirement 4 is checked. The data model design defines exceptions; version 1 has one, calendar live add, which lets editors add future calendar items that go live without a separate publish. Any exception is a space setting in a "change space settings" entry signed by an admin, so every device applies the same rules and a server can't introduce one.

### Invariants

Clients treat any entry that breaks one of these as invalid, with the consequences in [forged and invalid entries](#forged-and-invalid-entries):

1. Only admins grant roles or permissions, so no one grants more than they have.
2. At every log position the space has at least one admin (pending admins don't count). Entries that would remove or demote the last admin are invalid.
3. A device is added to an author only by one of that author's devices (pairing) or by an admin through the invitation protocol; a device-only member only by an admin device through the pairing protocol; and a recovered device only by a recovery add device entry signed by the recovery key, whose kit is the authenticated channel. Pairing and invitation entries carry the transcript hash of that protocol run.
4. Every device belongs to exactly one author record, is a device-only member, or is the recovery key. Key ids are unique within a space, and a removed key is never added again.
5. Every removal is followed, in the same entry or the next one, by a new epoch generated by a device that remains; no content is sealed in between. Epoch numbers increase by exactly one at each entry flagged as starting a new epoch (see [forged and invalid entries](#forged-and-invalid-entries)).
6. An entry is valid only if its signer is authorised for it at the entry's own position (the log state just before it).
7. When two admins remove each other concurrently, the server accepts one entry first. The other device rebuilds on the new head, finds its signer is no longer authorised, and drops its entry.
8. The access operations in an entry's header exactly match what its body implies (the keys added, removed or re-flagged). An entry whose header and body disagree is invalid.

### Verifying the log and joining

Every way into a space carries a **trust anchor** from a channel the server does not control: the pairing message, the invitation transcript (confirmed by the safety code) or the recovery kit. An anchor holds the space id, the genesis hash, the origin of the server that hosts the space and, except for the kit, a recent head (sequence number and entry hash) plus the key ids of the device that issued it.

A joining device:

1. Fetches the log headers from genesis to the server's head. Checks the hash chain, the space id, that the genesis hash equals the anchor, and that the entry at the anchor's head sequence has the anchor's head hash. Headers up to the anchored head are now authentic, because they are hash-chained to a value received over a trusted channel.
2. Finds the wrap addressed to its own key id, unwraps it and checks it against the entry's `epoch_key_id`.
3. Walks the key history chain back to epoch 0, checking every recovered key against its commitment, and notes the epochs the chain passes over (see [receiving epoch keys](#receiving-epoch-keys)).
4. Replays the log from genesis: decrypts each body, verifies each signature against the keys introduced by earlier entries, and checks the permission matrix and invariants at each position, rejecting the log at any forgery and treating other failing entries as membership no-ops (see [forged and invalid entries](#forged-and-invalid-entries)). This includes checking that the entry adding this device was signed by an authorised device. A genesis entry that fails validation (including space settings that the [wire format](encryption-wire-format.md#58-entry-types) rejects) makes the whole log invalid: the device refuses the space and raises an alert, because no other member could repair it.
5. Verifies every entry after the anchored head before decrypting its body.

For entries up to the anchored head, bodies may be decrypted before their signature is checked, because their integrity already follows from the anchored hash chain. Signatures are still verified during replay. If the device's wrap is in an entry after the anchored head, unwrapping it and walking the key chain are provisional: the device uses the keys only to decrypt log bodies, and accepts or acts on nothing until every entry up to that one has been verified in sequence.

Every device remembers the latest head it has verified, and rejects a served log that doesn't extend that head. The alert depends on the cause: a log shorter than the remembered head raises a rollback alert, since the server is provably at fault; a diverging entry that fails the [forgery test](#forged-and-invalid-entries) raises a forgery alert; only a diverging entry validly signed by a key in the server view at that position raises a fork alert.

### Forged and invalid entries

The server can't see roles, so it can order entries that clients reject. A hostile server can also insert entries of its own. The dividing line is what an honest server would do.

Each client keeps a **server view** of the access list, rebuilt by applying the access operations in every header in the chain, including entries that had no effect on membership. An entry is a **forgery** if an honest server would have refused it, judged against that server view and the [server rules](#access-list): an undecodable header; a sequence number or previous hash that breaks the chain; a signer key id not in the server view; a signature that fails `verify_strict` against the server view's key; a body or wraps that don't match the hashes in header fields 10 and 11; a body epoch that isn't the current epoch (or the next one, for an entry starting an epoch), or a body `epoch_key_id` in an entry that doesn't start an epoch that differs from the one in the entry that started the current epoch; access operations the signer's flag doesn't allow; or an entry after a self-removal that doesn't start a new epoch or is signed by the same key. The 72-hour timing of delayed actions uses the server's clock, which clients can't check, so it is not part of the forgery test; clients alert on it instead (see [delayed actions](#delayed-actions)).

Every other failing entry is one an honest server would accept but clients reject, and it is a **no-op**:

| Case | What it is | What clients do |
| --- | --- | --- |
| **Forgery** | An entry an honest server would have refused, as above | It proves server tampering. Clients reject the served log at that point, raise a forgery alert and never chain past it. Nobody is removed. |
| **Non-member signer** | A valid signature from a key in the server view that is not a member in the valid log, for example a key added only by an earlier no-op entry's access operations | Membership no-op and an alert. Nobody is removed; repairing the earlier entry removes the stray key from the server's list. |
| **Invalid by a member** | A valid signature from a current member, with an entry that breaks the permission matrix or an invariant: a viewer's "add author", a header whose access operations don't match its body, a body that matches its hash but doesn't decrypt or decode, or a wrap that doesn't match its derivation from the epoch key | Membership no-op, and the only case that triggers automatic repair. |

Because every forgery condition is one the honest server checks, no member can freeze the log by uploading something the server accepts and clients refuse to chain past.

Rules for no-op entries (the second and third cases):

- **In the chain, without effect.** The entry stays in the hash chain and later honest entries chain on it, so no member can freeze the log. Its body and wraps are ignored: it changes no membership, roles, cuts or settings.
- **Epoch counting.** Epoch numbers count every entry in the chain flagged as starting a new epoch, no-op or not, so clients and the server always agree on the current epoch number. An epoch started by a no-op entry has no trusted key: no device seals under it, and envelopes claiming it are rejected, until a valid entry starts a new epoch. Any remaining author device, of any role, appends a plain rotate when it next syncs, as after a self-removal, so writes don't wait for an admin. That rotate carries the key of the last valid epoch as its previous epoch key.
- **Automatic repair** (third case only). Any admin device that sees an entry invalid by a member automatically appends an entry that removes **only that signer's device** and starts a new epoch. If the invalid entry's access operations changed the server's access list (for example removing a key the signer sponsored), the repair entry's access operations restore the list to what the valid log implies, and its body states the same restorations, so the repair entry itself satisfies invariant 8. A key removed only by a no-op entry was never removed, so invariant 4 doesn't stop it being restored.
- **Server rule.** The server enforces the one part it can see: after an entry whose access operations remove its own signer's key (a self-removal), the next entry must start a new epoch and be signed by a different key.

### Appending and concurrent epochs

The server accepts an entry only if its sequence number is the current head plus one and its previous hash is the current head's hash (compare-and-swap). A device whose entry loses the race:

1. discards the epoch key it generated, and generates a fresh one if its rebuilt entry still starts a new epoch;
2. rebuilds the entry on the new head and re-validates it against the new state, dropping it if the signer lost permission or the action is moot (for example, the device was already removed, or an automatic rotate finds that a valid entry already started an epoch with a trusted key); a rebuilt key history link carries the last valid epoch as of the new head;
3. resubmits.

No device seals content under an epoch until the server has accepted the entry that starts it. Offline membership changes queue locally and are built against the latest head when the device reconnects.

## Content envelopes

Everything else the server stores or relays is an **envelope**.

```
Envelope = [
  header_bytes: bstr,        ; deterministic CBOR of EnvelopeHeader
  ciphertext:   bstr,        ; XChaCha20-Poly1305, AD = header_bytes
  signature:    bstr .size 64,
]

EnvelopeHeader = {
  1: uint,             ; suite (1)
  2: uint,             ; kind: 1 change, 2 snapshot, 3 publish
  3: bstr .size 16,    ; space id
  4: bstr .size 16,    ; document id
  5: uint,             ; epoch
  6: bstr .size 32,    ; epoch_key_id
  7: bstr .size 16,    ; sender key id (content signing key)
  8: uint,             ; device seq: per sending device, per space, from 1
  9: uint,             ; log seq the sender had verified when sealing
  10: bstr .size 32,   ; log head hash at that seq
  11: bstr .size 24,   ; nonce
  ? 12: uint,          ; publish counter (kind 3 only)
}
```

The sender's key id is in the authenticated header. Hiding it would achieve nothing: the server knows which connection uploaded each envelope and could trial-verify signatures.

**Sealing.** Before uploading, a device syncs the membership log. Queued edits are stored locally (under the local storage key) and sealed at upload time, not edit time, so they use the newest epoch the device knows. The device assigns the next device sequence number and persists it, with the plaintext, before upload, so a crash can't cause reuse. It derives the content key, pads the plaintext, encrypts with the header as associated data and signs. A crash after upload but before the sealed bytes are recorded makes the device re-seal the same plaintext under the same sequence number. An honest server refuses it, because that number was already accepted, and the device then treats the number as delivered (it carries the same plaintext) and continues. A hostile server could still show receivers both copies, which they resolve as a re-seal (see [device sequence numbers](#device-sequence-numbers)).

If the server rejects an upload, the device resends the same envelope, except after a **stale-epoch rejection**: then it syncs the log and re-seals the same plaintext with the same sequence number under the new epoch. The server never accepted that number, so this is not reuse. A device never puts different content under a sequence number it has sealed.

**Opening.** Receivers check in this order and stop at the first failure:

1. Decode strictly; check size limits, suite and space id.
2. Resolve the log position. If the log seq is beyond the local head, **hold** the envelope until the log catches up. If the local entry at that seq has a different hash, reject the envelope. Nothing is authenticated yet, so the mismatch is only a candidate for fork evidence (see [forks](#forks-and-stale-devices)).
3. Look up the sender key id in the membership at that position. Unknown keys are rejected.
4. Verify the signature with `verify_strict`.
5. Apply cuts and check the permission for the kind (see [authorisation](#authorisation-by-log-position)).
6. Check that the epoch is the one in effect at that log position and that `epoch_key_id` matches its commitment.
7. Check the device sequence number for duplicates, re-seals and equivocation (see [device sequence numbers](#device-sequence-numbers)).
8. For a publish, apply the publish ordering rule.
9. Derive the content key, decrypt and unpad.
10. Hand the plaintext to the CRDT layer, which holds the change until its causal dependencies are present.

Signatures are always checked before decryption.

Envelopes are opaque to the server, so this works with either CRDT library (the data model design chooses Loro). The server keeps an ordered list of envelopes per document. Clients fetch envelopes they haven't seen, check them, and merge locally.

### Publishing and freshness

Each publish envelope carries a **publish counter**: one more than the highest counter the publishing device has seen among publishes of the same document naming the same log position, or 1 if there are none. Counters and ordering are per document. Counters above 2^53 are rejected. Publishes are ordered by `(log seq named, counter, sender key id, envelope hash)`, compared in that order. A communicator's device never moves a document's displayed version to a publish that orders lower than the one it shows. Rolling back to an earlier version is a new publish, ordered higher, whose content is the earlier version.

This stops a server from replaying an old, validly signed publish, because the replay names an older log position or a lower counter. It also stops one publisher from freezing publishing with a huge counter: any later log entry, such as removing that publisher, starts a fresh ordering that every later publish wins. Because devices sync the log before sealing, honest publishes name the current log position.

A publish envelope contains the complete published state of the documents it covers (media by reference), so communicator devices never need draft history.

### Snapshots

A snapshot compacts many changes into one envelope, signed by whoever made it. Its signature proves only who compacted, not who wrote each change inside it. Rules, which the data model design must adopt as constraints:

- Only devices with write permission for the whole document may produce snapshots. A viewer or device-only member never does.
- Attributions inside a snapshot are only as trustworthy as the snapshotting device. The app shows them as such.
- The individually signed change envelopes are kept for the audit trail and version history, or the CRDT changes carry per-change signatures inside the snapshot. The data model design keeps the individually signed change envelopes.

## Authorisation by log position

Whether an envelope is valid must not depend on how up to date the receiving device happens to be. The rule:

- **Position.** An envelope is judged at the log position it names (log seq and head hash), meaning the membership state after that entry: the sender must have been a member at that position, and its author's role at that position must allow the envelope's kind. The epoch must be the one in effect at that position.
- **Hold.** An envelope that names a position the device hasn't reached is held until the log catches up. If the log never reaches it, the app warns after 7 days. The named position is not authenticated, so a held envelope counts towards the warning only if its sender key id names a member device at the device's verified head and its signature verifies with that device's content signing key (`verify_strict`). Other held envelopes stay held without a warning.
- **Cuts.** Every entry that removes a device, or changes its author's role, records a **cut** for that device: the highest sequence number n such that the signing device has received and accepted every envelope 1 to n from that device. Using the highest contiguous number means a hostile server can't let a removed device fill earlier gaps with backdated envelopes. Envelopes from a removed device above its cut are rejected, whatever position they claim. Envelopes from a demoted author's device above the cut are judged with the new role. This stops a removed device from backdating envelopes to before its removal. An admin's app syncs before removing someone, to keep honest work above the cut rare; for a lost device, discarding anything above the cut is the right outcome.
- **Quarantine.** Rejected envelopes are kept but not applied. A valid envelope whose CRDT changes depend on a quarantined one is also quarantined, because the CRDT libraries can't apply a change without its dependencies. The app tells admins that some changes could not be verified, and offers each affected author the option to re-apply their own work as new changes. The data model design must let a document be rebuilt from any accepted subset of its changes.
- **Re-evaluation.** When a device learns of a new cut, it re-evaluates envelopes from that device and rebuilds affected documents. Acceptance is a pure function of the envelope set and the membership log, so two devices with the same log and envelopes accept exactly the same changes.

### Device sequence numbers

Each device numbers its envelopes in a space 1, 2, 3 and so on, across all documents. Receivers track them per device:

- **Gaps** show withheld or lost envelopes. The app flags a gap that persists for more than a day.
- **Re-seals.** Two envelopes with the same device and sequence number but different epochs may be an honest re-seal after a stale-epoch rejection (a hostile server could show the rejected copy to frame the sender). The receiver decrypts both; if they match (same kind, document id and plaintext), it keeps the one with the newer epoch and raises no alert. A crash after upload and before the sealed bytes are recorded can also produce an honest re-seal in the same epoch; if the epochs are equal and they match, it keeps the one with the lower envelope hash, so every device makes the same choice.
- **Equivocation**, two envelopes with the same device and sequence number that differ in kind, document id or plaintext, is never honest. Both are quarantined and admins are alerted to remove the device.
- **Duplicates** (the same envelope twice) are dropped.

### Forks and stale devices

Each envelope names the log head its sender had seen. A device that receives an envelope naming a head that doesn't match its own log at that position rejects it. The named position is not authenticated at that point, so a server could forge it. The device treats the mismatch as fork evidence only if all of these hold in its own log: the sender key id names a member device in the membership just after its own entry at the named sequence number (the key check 3 would find there); that device is still a member at its verified head (no removal of it is recorded in its own log); and the signature verifies with that device's content signing key, using `verify_strict` over the same payload as check 4. Otherwise the envelope is rejected with no alert, so neither a server nor a removed device can cause false fork alerts. On fork evidence the device raises a fork alert that names the signing device, since a member device can itself sign a false head. It keeps rejecting every envelope that names a position not in its own log (check 2), so nothing from the other branch is accepted; admins resolve the fork by removing devices or starting a new space. Devices compare log heads during in-person pairing and invitations, and the app offers a "check this device is up to date" scan between any two member devices.

Admin devices show when a member device keeps sending envelopes that name a log position older than a removal for more than a day. That device hasn't learned of the removal, so what it writes is still readable by the removed device.

## Server protocol

The server is untrusted for confidentiality and integrity but has to enforce enough to stay available and resist abuse. All traffic uses TLS 1.3.

### Connection authentication

Each space uses its own connection; clients don't share sessions, cookies or TLS session tickets across spaces. After the TLS handshake the server sends a 32-byte random challenge. The client replies with its key id and a signature in the `bello/conn/v1` context over the server origin, the space id, the challenge and the TLS exporter value (RFC 9266 `tls-exporter`). The server accepts if the key is on the space's access list. Device-only members and the recovery key authenticate the same way.

### Access list

For each space the server stores an **access list** of entries: device id (the key id of the content signing key; the server also indexes the log signing key id, and the recovery key's one key id serves both), content signing public key, log signing public key (author devices only), a flag (admin, member, device or recovery), the key id that sponsored it, and when it was added. The flag is the only role information the server has; admitting the admin flag reveals which keys belong to admins.

Access list changes happen only as **access operations inside a log entry's signed header**: `add`, `remove`, `set-flag`, `propose`, `cancel` and `execute`. The server verifies the header signature against the signer's log signing key on the access list, then applies the entry and its operations atomically, or neither. It enforces these rules:

| Signer's flag | May |
| --- | --- |
| Admin | Add keys with any flag except recovery; add a recovery key when none exists; remove member, device and admin keys; set a member key to admin; propose; cancel a pending proposal made by a different device; execute any pending proposal, including a recovery activation. Setting an admin key to member, replacing or removing the recovery key, and deleting the space only as `execute` of a `propose` at least 72 hours old (server clock) that has not been cancelled. |
| Member | Add member keys, which it sponsors; remove keys it sponsored, and itself; execute the activation of its own key after a kit recovery. |
| Recovery | Only an entry that adds one member key and proposes setting that key to admin, and only while no proposal of its own is pending. The added key may `execute` that proposal after 72 hours, if no admin cancelled it and the recovery key is still on the list. |
| Device | Nothing. Device keys connect and download only; the server refuses their uploads. |
| Any | Never leave the space without an admin key. After an entry that removes its own signer's key, the next entry must start a new epoch and be signed by a different key. |

A proposal's operations are authorised, when executed, by the proposer's flag, and the proposer must still be on the list; a proposal lapses if its proposer or, for a recovery, the key it would promote is removed. The exact rules are in the [wire format](encryption-wire-format.md#541-server-rules). Each list holds at most 199 admin, member and device keys plus one recovery key, so every new epoch fits in one entry.

The server also refuses envelope uploads from recovery keys.

These server rules are coarser than the permission matrix; for example, the server can't tell a viewer from an editor, so it accepts a viewer's uploads and clients reject them. The server's rules protect availability, in particular against a viewer removing every admin on the server. Clients enforce the exact matrix. Every client periodically compares the access list with the one implied by the log and alerts on any difference.

### Requests

| Request | Server checks |
| --- | --- |
| Create space | Genesis entry with an access list of one admin key; rate limits (below). |
| Append log entry | Compare-and-swap on seq and previous hash; signature; SHA-256 of the body equals header field 10 and the wraps hash equals field 11; body epoch is the current epoch, or the current epoch plus one when the entry starts a new epoch; access operation rules; size limit (256 KiB). Returns the new head, or a conflict with the current head. |
| Upload envelope | Space and sender key match the connection; the sender is not a device-only key or a recovery key; epoch equals the current epoch (an honest server refuses stale epochs); device seq is higher than any accepted from that device; log seq is at most the head; size limit. |
| Upload media blob | Content address matches the SHA-256 of the bytes; per-space quota. |
| Fetch | Log entries after a seq; envelopes for a document after a cursor; media blobs by content address. |
| Mailbox post and fetch | Short-lived, size-limited relay slots for pairing (10 minutes) and invitations (7 days), addressed by random ids, single-use. Unauthenticated, because a joining device has no keys yet, and rate-limited per IP. |
| Delete space | Admin key, as a delayed action. Once executed the space is read-only and its data is deleted after a further 30-day grace period; deletion can't be undone after execution, so the 72-hour proposal window is the time to cancel. |

The server stamps each accepted entry and envelope with its own receive time. These times are untrusted by clients, except that the honest server uses them to enforce the 72-hour delays.

### Space creation and abuse

Spaces are created without accounts. The hosted service limits creation per IP address and applies per-space quotas (storage, number of keys, envelope rate), all operator-configurable. Self-hosters can require an operator-issued creation token. An anonymous token scheme such as Privacy Pass (RFC 9576 to 9578) is a later option.

### Push notifications

Notifications are content-free wake-ups naming no space in their payload. iOS and Android give one push token per app install. If the app registers that token in each space, the server can link every space on a device. Version 1 accepts this and documents it; a separate push relay that hands each space an unlinkable token is a later improvement.

## Flows

### Creating a space

The first author's device creates the genesis entry (epoch 0, its own author record and device, the admin access entry), wraps epoch key 0 to itself, and uploads it. The app then guides them to add a second admin and print a recovery kit.

### Pairing a new device

For adding a device to an author who already has one, or for an admin adding a device-only member (the communicator's own device, a classroom tablet, a wall display), following the Signal and WhatsApp pattern. Either device can show the QR code, so a device without a camera can still pair, as long as the other device has one.

```mermaid
sequenceDiagram
    participant D as Displaying device
    participant R as Server mailbox
    participant S as Scanning device
    D->>R: post ephemeral X-Wing public key under rendezvous id
    D-->>S: QR: rendezvous id, pairing secret, hash of public key, mailbox server
    S->>R: fetch public key, check hash
    S->>D: HPKE PSK mode (psk = pairing secret): first message
    Note over S,D: both derive channel keys from the HPKE exporter
    S-->>D: anchors and author details (if S is the trusted device)
    D-->>S: new per-space public keys, signed (if D is the new device)
```

1. The displaying device generates an ephemeral X-Wing key pair, a 32-byte pairing secret and a 16-byte rendezvous id. It posts the public key to the server mailbox under the rendezvous id and shows a QR code containing the rendezvous id, the secret, the SHA-256 of the public key and the mailbox server's origin (a new device uses its default server). The QR code stays small because the 1216-byte public key travels through the mailbox and is checked against the hash.
2. The scanning device fetches the public key, checks its hash, and opens an HPKE PSK-mode channel to it with the pairing secret as PSK. On the trusted device, the author confirms with local user verification first.
3. PSK mode authenticates both sides: apart from the displaying device itself, only the scanner knows the secret, and only the displaying device holds the private key needed to derive the exporter keys. Messages after the first use AEAD keys from the HPKE exporter (`bello/pairing/s2d/v1` and `bello/pairing/reply/v1`) with counter nonces.
4. The trusted device sends, for each space the new device should join, a trust anchor (space id, genesis hash, current head, server origin), its own key ids, and either the author id and role or, for a device-only member, its label. When the trusted device showed the QR code, the code is a bearer credential: anyone who scans it first gets the channel. So the trusted device shows it only briefly, and once the channel is up it shows the joining device's name and type and asks its user to confirm before sending anything.
5. The new device generates per-space keys and returns their public halves, each signing key signing in the `bello/pairing/v1` context over the pairing transcript hash and the space id (`SHA-256("bello/pairing/transcript/v1" || 0x00 || rendezvous id || public key hash || HPKE encapsulation || SHA-256 of the first message)`).
6. The trusted device appends an "add device" entry (or, for a device-only member, an "add device-only member" entry) per space, with a per-space hash of the transcript (so the logs of different spaces don't share a value) and a wrap of the current epoch key, and tells the new device the resulting heads.
7. The new device joins as described in [verifying the log and joining](#verifying-the-log-and-joining), starting from the anchor.

**Pairing by code**, when neither device can scan (for example a laptop and a wall panel): the displaying device shows a mailbox number and a six-digit code. The server allocates mailbox numbers, frees them after use, and lengthens them beyond three digits under load, like magic-wormhole nameplates. Both devices run a PAKE over the mailbox with the code as the password. A PAKE limits an attacker to one online guess per run (a one-in-a-million chance), and a failed run ends that mailbox, so both users see the failure. The PAKE session key, passed through HKDF (`bello/pairing/pake/v1`), becomes the HPKE PSK, and the protocol continues from step 2. A server that substitutes the public key can't complete the HPKE key schedule without the PSK.

### Inviting an author

A parent inviting a teacher. The invitation protects against three channels differently:

- **The server** never sees the invitation secret, because it lives in the URL fragment, which browsers don't send to web servers. Any web page at the invite host runs no script that reads the fragment. Without the secret the server can neither read the messages nor forge either side.
- **Someone who intercepts the link** (in email, SMS or a messaging app) has the secret and could try to pose as the teacher or the admin. The **safety code**, compared over a live channel, stops them. Commit-then-reveal means they get one random guess per attempt, not a million tries offline.
- **The live channel** (in person, a phone or video call) is where the two people confirm the safety code. In person, scanning a QR code does this automatically.

```mermaid
sequenceDiagram
    participant A as Admin device
    participant M as Server mailbox
    participant T as Teacher device
    A-->>T: link with secret k in the URL fragment (any channel)
    A->>M: M1 = anchor, admin keys, role, end date, expiry, commitment to nonce
    T->>M: fetch M1 (mailbox id from k)
    T->>M: M2 = teacher's new per-space keys, signed
    A->>M: M3 = nonce
    Note over A,T: both compute the transcript hash and a six-digit safety code
    A-->>T: people compare codes over a live channel
    A->>M: append add author entry with transcript hash and wrap
```

1. The admin device creates a random 32-byte secret `k`, a role, a publish flag, an optional end date and an expiry (7 days by default). From `k` it derives the mailbox id and two AEAD keys (see the [label registry](#hkdf-label-registry)). Every invitation message is encrypted with XChaCha20-Poly1305 under the key for its direction, with a random 24-byte nonce and associated data `"bello/invite/msg/v1" || 0x00 || mailbox id || message number (u8)`, so messages can't be swapped or replayed in another position. It shares the link `https://<invite host>/i#1.<base64url(k)>`.
2. The admin device also generates a random 32-byte nonce and posts M1, encrypted under the admin-to-teacher key: the trust anchor (space id, genesis hash, current head, server origin), the admin device's key ids and public keys, the invitation terms and the commitment `SHA-256("bello/sas-commit/v1" || 0x00 || nonce)`.
3. The teacher's device fetches and decrypts M1, generates its per-space keys and posts M2, encrypted under the teacher-to-admin key: the public keys, the teacher's chosen display name, and a `bello/invite/v1` signature by each new signing key over the hash of M1 and the keys. Because M2 is encrypted and authenticated under a key only holders of `k` can derive, it carries the MAC the design needs.
4. Only once M2 is received does the admin device reveal the nonce in M3. The teacher's keys were fixed before the nonce was known, and the admin's nonce was fixed (by the commitment) before the teacher's keys were known, so neither side nor an impostor can steer the code.
5. Both devices compute the transcript hash `SHA-256("bello/invite/transcript/v1" || 0x00 || SHA-256(M1) || SHA-256(M2) || nonce)` and show the six-digit safety code derived from it (`bello/sas/v1`). The transcript covers the space id, the genesis hash, both sides' signing and KEM keys, the role, the publish flag and the end date.
6. Both people confirm that the codes match, each on their own device. The teacher's device doesn't trust the anchor in M1, joins nothing and uploads no content until its user confirms; otherwise someone who intercepted the link could pose as the admin and lead the teacher into a fake space. The admin device appends "add author" with the transcript hash and wraps the current epoch key to the teacher's device. The teacher's device joins from the anchor in M1, which the matching code has authenticated.

The invitation is single-use: the admin device accepts only the first M2, and warns if a second one arrives. It refuses M2 after expiry, and the server deletes the mailbox. If people skip the code comparison, a link interceptor can succeed; the app explains the code in plain words, makes comparing it the default, and labels an unconfirmed invitation clearly.

The same protocol, with "add device for an existing author" terms, lets an admin re-add a device for another admin who lost all of theirs.

### Removing a device or author

An admin, or an author removing a device that one of their devices sponsored, appends one entry that removes the target, records cuts, starts a new epoch, carries the previous epoch key, and wraps the new key to every remaining device and the recovery key. An author who leaves, or a device that removes itself, appends a self-removal instead, and a remaining device follows it with a rotate (see [entry types](#entry-types)). Its access operations remove the target's keys from the server's list. From then on, devices that have synced the entry seal new content under the new epoch. At Bello's group sizes, re-wrapping to every device costs milliseconds.

A lost device is removed the same way from any other admin device, or from the author's device that sponsored it, in one flow that explains in plain words that keys are being changed. A non-admin's first device, which an admin's device added, is removed by an admin. Device removals are never delayed, because responding to a lost device quickly matters most.

### Delayed actions

Two protections make taking over a space from a stolen admin phone harder and visible:

- **Local user verification.** Every log entry is signed with the admin-class log signing key, which the operating system releases only after Face ID, a fingerprint or the passcode.
- **72-hour delay** for removing or demoting another admin, and for replacing or removing the recovery key. The admin proposes the action; every admin device shows it prominently with a countdown; any admin other than the proposer can cancel it; after 72 hours any admin device can execute it. The execute entry is re-validated at its own position, so a proposal lapses if its proposer has been removed. For a kit recovery the proposer is the recovery key, so executing a kit replacement while a recovery is pending ends that recovery, visibly, just as a cancel would. The execute entry's body then removes the pending author and its device, and its access operations remove that device's key from the server's list, as invariant 8 requires; otherwise the recovered key would stay on the server's list as an ordinary member key.

Bello has no trusted clock. The honest server enforces the 72 hours with its own receive times. Each admin client also records when it first saw a proposal and alerts if an execute appears sooner than 72 hours by its own clock. A hostile server colluding with a thief can shorten the delay for devices that never saw the proposal.

These protections stop a casual takeover, not a determined thief who holds an unlocked admin device and can pass its user verification. Device removals stay immediate, so such a thief can remove every other admin's devices at once. The recovery kit is then not a reliable backstop: the thief can cancel each kit recovery during its 72 hours, and after 72 hours replace the kit with nobody left to cancel. What actually protects the family:

- **Local user verification** on every membership change, so a stolen locked phone can do nothing.
- **Visible alerts** on every admin device, and on the recovered device, for every removal, proposal, cancel and kit use, naming the device that signed it.
- **Starting again.** Any member device, including the communicator's own device, can create a new space from its local copy: it copies what it holds into a new space (as in [sharing across spaces](#sharing-across-spaces), with media re-encrypted), becomes its first admin, and re-invites people. When a device-only member, such as the communicator's own device, does this, the first admin is a new author record for the person using the device, with admin-class keys generated on that device. Every other device must be re-paired into the new space. The thief keeps what was in the old space but nothing new. This flow is part of version 1 (chunk 10).

No validity rule in the log can reliably stop such a thief. The server can't see authors, so it applies the thief's access operations even where clients would treat the entry as having no effect, and a recovered device that has been taken off the server's list can't connect, leaving the thief as the only admin able to repair. The protections that hold are the three above: local user verification before any membership change, alerts on every admin device naming the signing device, and starting a new space from any member device's local copy. Two admins deliberately fighting each other is a conflict between people that cryptography can't settle.

### End dates

An author's end date (for example a therapist's access until the end of term) is in the add-author entry. Clients have no trusted time, so:

- until an admin device removes the author, the author keeps reading and writing, and their changes stay valid;
- any admin device removes expired authors automatically when it next launches or syncs (at least daily), with a notice to the admin;
- other clients show the access as expired, and the expired author's own app stops writing.

Validity never depends on a device's clock; only the removal entry ends access.

### Handover mode

A parent's device that holds a child's profile is an authorised device in that child's space. Switching into the child's communicator mode uses keys and data already on the device, with no network. The lock for switching back is an app-level lock, not a cryptographic one: while in handover mode, the author tools on the parent's admin device are protected only by that lock. Membership changes still need the operating system's user verification.

## Recovery

Nobody at Bello can recover encrypted data, so recovery is built around people and an offline kit.

**At least two admins per communicator.** The app strongly prompts for a second admin when a space is created, and shows a reminder while only one exists. An admin re-adds another admin's new device through the invitation protocol.

### Recovery kit

A **recovery kit** holds a 256-bit **recovery seed** and can cover several spaces, for example all the communicators in one family. Each space's recovery keys are derived from the seed and the space id (`bello/recovery/sign/v1` for Ed25519, `bello/recovery/kem/v1` for X-Wing), so the server sees unrelated recovery keys in each space and can't link them until the kit is used.

Kit contents (version 1):

- format version, suite and creation date;
- the sync server's origin (for example `https://sync.example.org`);
- the recovery seed;
- for each covered space: space id and genesis hash (the trust anchor), and the verdict digest at the head the printing device had verified, with that head's seq (see [receiving epoch keys](#receiving-epoch-keys), rule 7);
- a checksum: the first 4 bytes of `SHA-256("bello/kit/v1" || 0x00 || encoded kit)`.

The printed kit shows this as one QR code (deterministic CBOR), plus a fallback for a damaged QR code: the seed as 24 words, and for each space its id and the first 16 bytes of its genesis hash in base32, and a second line with the head seq and the verdict digest. The kit has space for the family to write the communicator's name by hand; the printed data never contains names. Devices never keep the seed. The device that creates a kit generates the seed, derives and registers the recovery keys, prints the kit and then erases the seed. To add a new space to an existing kit, any admin of the new space scans that kit; the device derives the new space's recovery keys, prints an updated kit and erases the seed again. Otherwise the new space gets its own new kit. This way compromising an admin device never compromises a kit.

In each space, the recovery key is a special member: it is on the server's access list with the recovery flag (its Ed25519 key serves as both the content and log signing key there), and every new epoch key is wrapped to it.

### Using the kit

1. A new device scans or types the kit, connects to each space with the recovery key, and verifies the log from the kit's genesis hash. The kit has no recent head, so the device checks that the chain is intact and that the log contains its own recovery key as a member. A hostile server could serve an older prefix of the log; the recovered device then catches up as soon as it sees a newer head, for example from another member's envelopes, and nothing it reads is forged.
2. It unwraps the current epoch key with the recovery KEM key, and can **read everything immediately**. This can't be prevented: anyone holding the kit and the ciphertext can read.
3. It appends a "recovery add device" entry, signed by the recovery key, that adds a new author record with the role **pending admin** and one device. The family names this author later. This entry also counts as the proposal for the pending admin's activation.
4. Every admin device shows that the kit was used. For 72 hours any admin can cancel, which removes the pending author and the device and starts a new epoch. The app then guides the admin to print a new kit and propose replacing the old one, in a separate entry once the new kit is printed.
5. After 72 hours without a cancel, the recovered device executes its activation and becomes an admin. The app then walks the family through printing a new kit (a new seed for every covered space in which the device is an admin), and the device proposes replacing the old kit in a separate entry once the new kit is printed. A used kit must be assumed copied.

The waiting period gates writes and admin rights, never reading. A thief with the kit can read silently as long as they can get the ciphertext. The honest server notifies admins when the recovery key connects and can refuse downloads while a recovery is pending, but that protection is server-enforced only. The app tells families to store the kit like a passport.

**Replacing the kit.** Admins can replace the kit at any time, as a delayed action. The proposal carries the new recovery public keys: the seed is generated, the kit printed and the seed erased when the proposal is made, never kept for the 72 hours or generated at execution. Executing the replacement removes the old recovery key from every covered space and starts a new epoch in each.

**Printing.** Operating system print paths (the iOS print preview, the Android print spooler, the CUPS spool on Linux and macOS) may keep a copy of what is printed. The app renders the kit itself, never saves it as a PDF, and offers writing the words down by hand instead of printing.

## Sharing across spaces

No key from one space is ever used in another. Three kinds of sharing follow from that:

- **Copy.** A device that is a member of both spaces decrypts the source and seals the content as new documents in the target space. Media is re-encrypted with fresh keys, so the server can't link the two spaces through shared content addresses. The copy is independent from then on.
- **Link** (a board kept in step between communicators, for example two siblings). Defined in the data model design as a library space. Constraint: a linked board lives in its own space with its own membership log, keys and admins; membership is never derived automatically from the source spaces' logs, and personal media referenced by it is copied in.
- **Public export.** Deliberately plaintext, always started by a person, never automatic. Personal images are swapped out or kept only with the author's explicit choice, and images with unknown or restrictive licences are flagged before export. Exports never go to the sync server as plaintext.

## Local storage

Data at rest on a device (the local database, media cache, queued unsealed edits and draft state) is encrypted under a random 256-bit **local storage key**, one per space's store, wrapped with the device protection class. The protection this gives is as described in [platform protection of keys at rest](#platform-protection-of-keys-at-rest): strong before the first unlock after boot, weaker afterwards, and software-only on some platforms. Decrypted content lives in memory only while in use.

### Decision: per-record AEAD over bundled SQLite

Chunk 11 chose per-record XChaCha20-Poly1305 in the core's storage layer (the `bello-store` crate) over plain SQLite, compiled from the bundled amalgamation as the sync server already is, rather than SQLCipher keyed with the local storage key. The comparison, as of January 2027:

| Concern | SQLCipher | Per-record AEAD over bundled SQLite |
| --- | --- | --- |
| Licence | Community edition BSD-3-Clause (Zetetic), compatible with MPL-2.0. Its crypto provider adds OpenSSL (Apache-2.0) outside Apple platforms | SQLite is public domain, rusqlite MIT. No new crypto code: the suite's XChaCha20-Poly1305, HKDF and Padmé |
| Build | rusqlite's `bundled-sqlcipher` needs a crypto library: OpenSSL's libcrypto, found on the system or built from source for every target (`bundled-sqlcipher-vendored-openssl`, which Windows requires), or CommonCrypto on Apple platforms. Cross-compiling OpenSSL for four Android ABIs, iOS, Windows and Linux adds a Perl and C build per target and a second crypto stack to keep patched | A C compiler only, already needed by the server's SQLite and by the Android NDK and Xcode builds. CI today builds the Linux workspace and the Swift and Kotlin bindings on Linux, and needs nothing new |
| Audit scope | AES-256-CBC with HMAC-SHA512 per page and PBKDF2 (SQLCipher 4.10.0 in libsqlite3-sys 0.36.0, checked in its sources), plus OpenSSL or CommonCrypto: all outside the design's suite | Only the suite's primitives, already in the audit scope |
| Keys | The key passes into C code through `PRAGMA key` and lives in SQLCipher's memory | The key stays in a Rust zeroizing type, as every other key does |
| Search | SQL and FTS5 work over plaintext pages | SQL can't look inside records. Bello needs no SQL search over content: the working copies are Loro documents held in memory, and word finding and search run over the loaded model (a 5,000-cell vocabulary in chunk D2's fixture) |
| Metadata on disk | Whole pages are encrypted: the schema, indexes and row counts are hidden; the file size shows the total | The schema, table numbers, row counts per table, and padded record sizes show. Natural keys are replaced by blind indexes (`bello/local-index/v1`) and values are padded with Padmé, so no id, seq, hash or exact size is visible |
| Tampering | Each page is authenticated and bound to its page number; a page can be rolled back to an older copy of itself | Each record is authenticated and bound to its table, row, group and store; a record can be rolled back to an older copy of itself |
| Atomicity | SQLite transactions | The same: every store call is one transaction in WAL mode with `synchronous = FULL` |
| Key rotation | `PRAGMA rekey` rewrites every page | Every record is re-sealed with new blind indexes in one transaction (`LocalStore::rekey`). Neither is needed for a new wrapping key, which only re-wraps the local storage key |
| Performance | Encrypts and authenticates every page on every write and read, indexes included | Seals each record once per write (one HKDF, one XChaCha20-Poly1305 pass) and opens only the records read. Neither was measured in this chunk; the device benchmarks before release should include the store |

The metadata SQLCipher hides and this layer doesn't (how many records each table holds, and their padded sizes) tells someone who copies the file how much a space holds and how active it is, not what it says. That was judged acceptable against a smaller audit scope, one crypto stack, a key that never leaves Rust, and a build that needs nothing new on any target.

### The local store

One directory per space holds `store.db` (with SQLite's `-wal` and `-shm` files) and the `write.lock` of the single-writer rule. The directory is excluded from backups and device transfer, and isn't named after the space id. The database holds one plaintext row with the format version and the wrapped local storage key (the `KeyWrapper` plaintext is `bello/local-key/v1 || 0x00 || space id || key`, so a key from another store is refused), and a `records` table of `(table id, record id, group index, nonce, ciphertext)`. Each record's key comes from `bello/local/v1` with its table id and record id, its associated data binds the store's space id, table, record id and group, and its plaintext carries its natural keys and is padded. The wire format (section 4.6) gives the bytes.

What the store keeps for a space:

- the device's wrapped per-space keys (the stored key record of wire format 4.6);
- the membership log entries, and the join confirmation record of [receiving epoch keys](#receiving-epoch-keys) rule 7, which the device gives back to its keyring before replaying the log after a restart, so a confirmed join isn't alerted again;
- received envelopes by document, each with a status, and the faults found on importing them (data model chunk D12);
- the device's own commits, stored before they are exported; its sealed envelopes with their plaintext, device seq and spans, stored in one transaction with the document's sealed version vector and the last device seq before upload; and each replica's orphaned own changes;
- each document's session record.

The media cache stores media blobs as the server holds them, encrypted with their per-file keys, which live only inside documents in this store; it adds no layer of its own. SQLite's temporary storage is kept in memory and `secure_delete` overwrites deleted records, so neither temporary files nor free pages hold old ciphertext longer than needed. Working copies and published states are kept in memory and rebuilt from the store; persisting them as snapshots is left to data model chunk D12, which must never save a working copy while a replica is importing or rebuilding.

## What the server sees

| Area | The server sees | The server doesn't see |
| --- | --- | --- |
| Spaces | Random space ids, creation time, storage used, number of documents | Communicator names, or what any document is |
| Access list | Each space's device public keys and their flags (admin, member, device-only, recovery); which key sponsored each; when keys are added or removed; the number of devices | Author names; roles other than the admin flag; which keys belong to the same person (partly inferable from sponsorship and timing) |
| Membership log | Entry headers: signer key id, sequence, size, whether an entry starts a new epoch, access operations, delayed-action timing. So it sees **that** membership changed and when | **Who or why**: names, roles, end dates and reasons are in encrypted bodies |
| Envelopes | Which device uploaded each one; document id; kind (change, snapshot or publish); epoch; device sequence numbers; log position; publish counter; padded size; time | Content of any board, calendar entry, draft, version or setting |
| Media | Number of blobs, padded sizes, content addresses, which device uploaded each | Content, and which document uses which blob |
| Recovery | Whether a space has a recovery key, and when the recovery key connects | The kit or seed |
| Pairing and invitations | That a pairing or invitation happened, when, and message sizes | Contents, or who was invited |
| Connections | IP addresses and timing; push tokens. One push token per app install, the IP address and timing let the server link spaces used on the same device | Notification content (there is none) |

Known leaks and mitigations:

- **Device counts and timing** reveal how many devices use a space and when it changes, for example when a school day's boards are published. Mitigations: content-free push, batched uploads, optional jitter.
- **Linking spaces on one device** through push tokens, IP addresses and timing. Per-space keys and connections stop linkage through key material only. A push relay is a later improvement.
- **The access list** reveals the device count and admin flags. Hiding it (encrypted group state with anonymous credentials, as Signal does) is deferred.
- **Self-hosting** remains available for families who don't want any third party to see even this metadata.

## Threat model

| Adversary | What they can do | What they can't do |
| --- | --- | --- |
| Sync server operator, or an attacker who controls the server | Delay, withhold, reorder or drop entries and envelopes; refuse service; see the metadata above. Withhold a removal entry so that some devices keep sealing under the old epoch, readable by the removed device; this is not detectable in general, though admins see stale devices. Show different devices different logs and keep them partitioned indefinitely. Withhold new publishes, keeping a communicator on an older version. Shorten the 72-hour delays for devices that never saw the proposal. | Read content; forge log entries, keys, wraps, envelopes or publishes; give a device an epoch key that doesn't match a signed commitment; make a device accept an older publish than the one it shows; roll back a device that has already seen a newer head without detection; hide a fork from devices that compare heads, or that receive envelopes from a current member on both branches |
| A removed author or lost device | Keep what it already had. Read content that other devices seal under the old epoch before they learn of the removal | Read anything sealed after the writer learned of the removal; get changes above its cut accepted |
| A compromised current member device (malware, or stolen and unlocked) | Read the whole history of its spaces and everything until it is removed; act within its role. An admin device can add devices and remove devices immediately; if its holder can pass user verification, it can lock other admins out by removing their devices, cancelling their kit recoveries and then replacing the kit | Bypass role checks; act without every remaining admin device seeing an alert; stop any member device from starting a new space from its local copy |
| A malicious admin | Add and remove members and devices; read everything; lock other admins out as above. Give a device that joins later a key history chain that passes over a valid epoch, so that it judges the log differently from every other device: a joining device trusts the chain from its first wrap, as it trusts its inviter's anchor. The device alerts and acts on nothing until a user confirms its view with another member's verdict digest, which such a chain can't match. A confirmation is only as good as the confirming device, and a confirmation by the adder's own author protects nothing when that author is the one misleading it | Give different devices different epoch keys; forge other members' signatures; act without visible alerts; remove or demote another admin author, or change the kit, without a 72-hour delay |
| A current non-admin author | Act within their role | Bypass role checks, because every client enforces them |
| Someone who intercepts an invitation link | Try to pose as the teacher or the admin | Succeed if the people compare the safety code: one-in-a-million chance per attempt, and the invitation is single-use |
| A network attacker | Observe encrypted traffic and its metadata | Read or modify anything (TLS plus end-to-end encryption) |
| A recovery kit thief | Read everything silently, given the ciphertext. Start a recovery, and start another after each cancel until the kit is replaced; each attempt is visible and forces a new epoch, which is acceptable | Gain admin rights without a visible 72-hour window in which any admin can cancel |
| The operator of the web page at the invite host | Serve a page to people who open an invitation link without the app | Read the invitation secret, because the page runs no script that reads the URL fragment |
| A stolen, locked device | Before the first unlock after boot: attempt offline attacks on storage. After an earlier unlock: whatever an OS exploit gives | Decrypt local data before first unlock without the OS releasing the wrapping key; sign membership changes without user verification |

**Freshness.** Publish ordering stops replays of older publishes. Device sequence numbers expose withheld envelopes as gaps and equivocation as duplicates. Nothing stops a server from withholding everything new, which is a denial of service.

**History exposure.** Because new members get full history, compromising any current member device, or the recovery kit, exposes the whole history of the space.

Out of scope: a fully compromised operating system on an authorised device, coercion of a family member, and hiding the fact that a family uses Bello.

## Testing and assurance

- Test vectors for every structure, label and protocol message, checked in and run in CI: envelopes, log entries, wraps, commitments, pairing and invitation transcripts, safety codes, the kit. Plus RFC 9180 HPKE vectors and the X-Wing draft -11 vectors.
- Property tests for the membership log: any valid sequence of entries gives the same membership and epoch keys on every device; entries that break the permission matrix or an invariant are no-ops (or forgeries, rejected with an alert).
- **Deterministic acceptance:** when the same content envelopes and log entries arrive interleaved in different orders, with holds, cuts arriving late and quarantines, every device ends with the same set of accepted changes, including same-epoch re-seals arriving in either order.
- The **multi-device harness** (N authors, M communicators, O devices over an in-memory transport) with an **adversarial server** mode that forges keys and wraps, substitutes keys in pairing and invitations, replays old publishes, reorders, withholds removal entries, forks logs and equivocates, sends envelopes with forged log positions (mismatched seq and head hash, or far-future seqs) that must be rejected without a fork alert or hold warning, has a removed device sign a mismatched head (which must not alert), inserts entries naming an honest member's key id with a bad signature (which must be rejected as forgery without removing anyone), and accepts entries from removed keys; plus members who append invalid entries that the server accepts, including both attempts to freeze the log: a signed header with a body or wraps that don't match it, and a no-op entry that adds a key to the server's list which then signs the next entry; and members who give one device a corrupted wrap, wrap a key other than the committed one, or leave a device out, each of which every device must find invalid alike; and an admin who gives a joining device a key history chain that skips a valid epoch, a stated limitation, where the device must alert and neither seal nor open envelopes until its join is confirmed. Every attack must be rejected or detected, or match a stated limitation in the threat model. The harness starts with the membership log chunk and grows with each chunk.
- Fuzzing of every decoder (envelopes, log entries, wraps, pairing and invitation messages, kits).
- An external cryptography audit, including XChaCha20-Poly1305 and the protocol itself, before any family relies on the hosted service.

## Implementation chunks

Each chunk is one pull request. The adversarial harness grows in every chunk from 5 onwards.

1. **`bello-crypto` primitives:** HPKE (X-Wing, base and PSK modes, exporter), XChaCha20-Poly1305, STREAM, Ed25519 with `verify_strict`, HKDF with the label registry, Padmé padding. Test vectors, including the X-Wing draft -11 vectors, confirming the chosen crate implements draft -11.
2. **Wire-format specification:** a normative `docs/design/encryption-wire-format.md` covering canonical encoding, every structure, signature contexts and labels, with test vector files. Reviewed before chunk 4.
3. **`KeyWrapper`:** callback interface with device and admin protection classes, in-memory and file-based test implementations, Swift and Kotlin stubs in the binding tests.
4. **Envelopes:** seal, open in the stated check order, padding, with fuzzing.
5. **Membership log:** entry structure, chaining, signatures, permission matrix, invariants, authorisation by position, holds, cuts, quarantine, device sequence numbers, fork detection. Property tests. Stands up the adversarial-server harness.
6. **Epochs:** key generation, commitments, bound wraps, the key history chain, rotation on removal, concurrent epoch rules (fresh key on a lost compare-and-swap, no use before acceptance, re-validation after rebuild).
7. **Sync server core:** log compare-and-swap, access list and its rules, connection authentication with channel binding, envelope and media storage, mailboxes, space creation limits. Can run in parallel with chunks 4 to 6 once chunk 2 is reviewed.
8. **Pairing:** HPKE PSK mode over the mailbox, both QR directions, the PAKE code path, device-only members.
9. **Invitations:** commit-then-reveal safety code, single use, expiry, re-adding a device for another admin.
10. **Recovery and delayed actions:** kit format and printing, seed derivation and erasure, adding a space to a kit, recovery add device, pending admin, propose, cancel and execute, kit replacement, starting a new space from a local copy.
11. **Local storage encryption:** per-record AEAD over bundled SQLite ([decision](#decision-per-record-aead-over-bundled-sqlite)), in the `bello-store` crate. The records it protects include the data model's queued sealing state (chunk D4): each document's sealed version vector stored atomically with the envelope plaintext and device seq, the device's own unaccepted and orphaned changes, and each replica's faults found on import (see the data model's chunk D12).

Chunks 1 to 3 can start once this design is accepted. Chunks 4 onwards also depend on the data model design (checkpoint 2), which must adopt the snapshot, quarantine and publish constraints above.

## Decisions on earlier open questions

1. **Recovery key power.** The kit can read immediately; this can't be prevented. A device it adds becomes an admin only after a 72-hour window in which any existing admin device can cancel. The delay gates writes and admin rights, not reading.
2. **Periodic rotation.** Epochs rotate only on removal and on kit replacement or use (plus explicit rotation by an admin). Scheduled rotation adds almost no post-compromise security when new members get full history anyway.
3. **Hiding the access list.** The visible device count and admin flags are accepted for the first release, as documented in [what the server sees](#what-the-server-sees). Self-hosting covers families who object.
4. **Post-quantum signatures.** Ed25519 only at first. Every key field in author, device and recovery records is typed, so ML-DSA can be added through the suite version.
5. **MLS later.** Revisit MLS when OpenMLS reaches 1.0 with a stable API and a standardised history-sharing or decentralised-MLS extension exists, or when spaces regularly exceed about 100 devices.

## Remaining open questions

1. **PAKE and crate.** CPace (draft-irtf-cfrg-cpace) or SPAKE2 (RFC 9382) for pairing by code. Pick in chunk 8 whichever has a maintained crate under a compatible licence that passes the specification's test vectors.
2. **Communicator-written data.** Whether the communicator's own devices need a writable kind (for example usage history or favourites). Version 1 makes device-only members read-only; a new kind can be added with its own permission.
3. **Kit word list.** Confirm the licence of the 2048-word list used for the seed words in chunk 10.
4. **Push relay.** When to build a push relay that removes push-token linking between spaces.
5. **Quota usage for clients.** The data model's 80% quota warning needs the server to report a space's bytes used and its quota, for example in a new space request or in the Auth response. Section 11.5 of the wire format gives clients no view of quotas today. The figures are the server's claims, so they stay outside the forgery test.

## References

- RFC 9180, Hybrid Public Key Encryption.
- [draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11), X-Wing: general-purpose hybrid post-quantum KEM.
- RFC 8949 (CBOR, section 4.2.1 deterministic encoding) and RFC 8610 (CDDL).
- RFC 8032 (Ed25519) and RFC 5869 (HKDF).
- RFC 9266, channel bindings for TLS 1.3 (`tls-exporter`).
- RFC 9382 (SPAKE2) and draft-irtf-cfrg-cpace (CPace).
- RFC 9576 to 9578, Privacy Pass.
- Hoang, Reyhanitabar, Rogaway and Vizár, "Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance", CRYPTO 2015 (STREAM).
- Nikitin et al., "Reducing Metadata Leakage from Encrypted Files and Communication with PURBs", PETS 2019 (Padmé).
- Scarlata, Torrisi, Backendal and Paterson, ["Zero Knowledge (About) Encryption: A Comparative Security Analysis of Three Cloud-based Password Managers"](https://usenix.org/conference/usenixsecurity26/presentation/scarlata), USENIX Security 2026; full version covering four password managers, [IACR ePrint 2026/058](https://eprint.iacr.org/2026/058).
