---
title: Encryption and key management
status: review
updated: 2027-01-01
summary: How Bello keeps every communicator's content end-to-end encrypted across many authors and devices, so the sync server and its operator can never read it.
---

# Encryption and key management

## Goal

Every communicator's words, boards, calendar, media and settings are end-to-end encrypted. The people who run a Bello sync server, including the nonprofit's hosted service, can never read them. This holds with many authors per communicator, several communicators per family, several devices per person, devices that are offline for weeks, and a parent's device switching into a child's communicator mode.

This document is a design for review. It draws on [the encryption and sync landscape research](https://github.com/bello-aac/internal) done on 2027-01-01 (private planning repo). Versions and audit facts come from that research and should be rechecked before implementation.

## Requirements

1. **Operator-blind.** The server stores and relays only ciphertext, wrapped keys and the minimum metadata it needs to route and authorize.
2. **Full history for the right people.** A newly added author or device must read existing boards, drafts, versions and calendar. Forward secrecy for each message is not a goal, because local-first devices keep full history anyway.
3. **Removal protects the future.** After an author or device is removed, it cannot read anything created afterwards. What it already had cannot be taken back.
4. **Roles are enforced by cryptography, not only by the server.** A viewer's device cannot write, and only authors allowed to publish can publish, even if the server is hostile.
5. **Every key the server hands out is authenticated.** Clients never trust a public key or membership record just because the server served it. (The 2026 ETH Zurich analysis of Bitwarden and 1Password found most malicious-server attacks came from exactly this.)
6. **Recovery without the operator.** Losing every device must not mean losing everything, but recovery must never depend on the operator holding keys.
7. **Offline first.** Speaking, reading published boards and editing drafts work with no network. Key operations that need coordination queue until a device is online.
8. **Simple enough to audit.** Use a small set of standard, audited primitives and one clear key hierarchy. Plan for an external audit before any family relies on the hosted service.

## Options considered

| Option | Verdict |
| --- | --- |
| **Custom envelope scheme on audited primitives** (HPKE, AEAD, Ed25519) | **Recommended.** Easy to explain and audit, gives full history naturally, and costs little at Bello's group sizes (tens of devices). We must design the membership log and key authentication ourselves. |
| MLS (RFC 9420) via OpenMLS, plus a content-key layer | Not now. Strong, audited group key agreement, but commits must be totally ordered and concurrent commits fork the group. New members can't read history, so a content-key layer is needed anyway. The OpenMLS API is still 0.x. Kept as a migration path. |
| Keyhive and BeeKEM with Automerge | Not now. The closest fit for local-first, but pre-alpha, unaudited, marked "do not use in production", and identity and recovery are out of scope. Worth watching. |
| p2panda-encryption "Data Encryption" | Not now. Close to our needs (history for late joiners, rotation on removal), but unaudited, with an unstable API and visible control messages. |
| Loro `%ELO` encrypted sync | Transport format only; it leaves all key management to the app. It could carry our envelopes if Loro is chosen. |

The key layer sits behind a narrow interface, so epoch keys could later come from an MLS exporter without changing how content is encrypted.

## Cryptographic suite

One suite, identified by a version byte in every envelope so it can be replaced later.

| Purpose | Choice | Notes |
| --- | --- | --- |
| Key encapsulation for wrapping keys to a device | HPKE (RFC 9180), base mode, KEM **X-Wing** (X25519 + ML-KEM-768), HKDF-SHA256, ChaCha20-Poly1305 | Hybrid post-quantum from day one, because vocabularies and calendars stay sensitive for years and "harvest now, decrypt later" applies. Candidate crate: `hpke-rs` (MPL-2.0, libcrux backend, partly formally verified, used by OpenMLS). |
| Content encryption | XChaCha20-Poly1305 with random 192-bit nonces | Random nonces are safe at any volume with a 192-bit nonce. RustCrypto `chacha20poly1305`. The XChaCha variant was outside the 2020 NCC audit, so include it in Bello's own audit scope. |
| Signatures | Ed25519 (`ed25519-dalek` 3.x) | Post-quantum signatures (ML-DSA) can be added through the suite version later; forged signatures are not a "harvest now" risk. |
| Key derivation | HKDF-SHA256 | Domain-separated labels for every derived key. |
| Hashing and content addressing | SHA-256 | One hash function across the design. |
| Secret handling | `zeroize`; secrets stay inside Rust objects | Keys never cross the UniFFI boundary as bytes, because the JVM and Swift heaps can't be reliably wiped. The apps hold handles, not keys. |

Padding: ciphertext lengths are padded with the Padmé scheme (at most about 12% overhead) so sizes leak little.

## Identities and keys

### Device keys

Each device generates, in Rust, on first launch:

- a **signing key** (Ed25519), and
- a **KEM key** (X-Wing).

Private keys never leave the device. At rest they are encrypted under a **platform wrapping key** that the operating system holds and won't export: a Secure Enclave P-256 key on Apple devices, an Android Keystore AES key (TEE or StrongBox) on Android, and the OS credential store on Windows and Linux. The apps implement this through a small UniFFI callback interface (`KeyWrapper`: wrap and unwrap a blob), so the Rust core never touches platform APIs directly. The Secure Enclave and StrongBox can't hold Curve25519 keys, which is why protocol keys live in Rust and only the wrapping key lives in hardware.

### Per-space device keys (unlinkability)

A device generates a **separate key pair for each communicator space** it joins. A teacher's phone that works with children in two families presents two unrelated keys, so the server can't link the two families through a shared device key. The device's local keystore ties them together; the server never sees that link.

### Author identity

An author (a person) is represented inside each space by an **author record**: a display name, a role and the list of their devices' keys for that space. Author records live only inside the encrypted membership log, so the server never sees names or roles. An author adds their own new device by pairing it with a device they already have (see [pairing](#pairing-a-new-device)).

### Communicator spaces

A **space** is the unit of access: one per communicator. It holds everything about that communicator: boards, drafts, published versions, calendar, media, voice settings. Access is granted per space, which matches "access is granted per communicator" in the product design. A family with two communicators has two spaces, and a parent is an author in both.

## Key hierarchy

```mermaid
flowchart TD
    PW[Platform wrapping key<br/>Secure Enclave / Keystore] -->|encrypts at rest| DK[Device keys per space<br/>Ed25519 + X-Wing]
    EK[Space epoch key<br/>random 256-bit, one per epoch] -->|HPKE-wrapped to each device KEM key| DK
    EK -->|HKDF per document and purpose| CK[Content keys]
    CK -->|XChaCha20-Poly1305| DOC[Encrypted changes, snapshots,<br/>published versions]
    EK -->|wraps| MK[Media keys<br/>random per file]
    MK --> MED[Encrypted photos and audio]
    EK -->|encrypts| KH[Key history<br/>all earlier epoch keys]
```

- **Epoch key.** Each space has a current 256-bit epoch key. It is wrapped with HPKE to the KEM key of every authorized device in the space. A new epoch starts whenever a device or author is removed, and optionally on a schedule.
- **Content keys.** For each document and purpose (changes, snapshots, published versions), a content key is derived: `HKDF(epoch key, "bello/content/v1" || space id || document id || purpose)`. Nothing per document needs to be stored or wrapped.
- **Media keys.** Each photo or audio file gets its own random key. The file's ciphertext is stored by its SHA-256 hash, and its key lives inside the encrypted document that references it. This lets a file be shared between versions without re-uploading.
- **Key history.** When a new epoch starts, the previous epoch key is added to the space's key history, which is encrypted under the new epoch key. A newly added device unwraps the current epoch key and from it reads every earlier one, so it can decrypt all history. A removed device never receives the new epoch key, so it can't read anything created after its removal.

## Envelopes

Everything the server stores or relays is an **envelope**:

```
header (authenticated, not encrypted):
  suite version
  space id          (random 128-bit, opaque)
  document id       (random 128-bit, opaque)
  epoch number
  sequence number   (per sending device)
ciphertext          (XChaCha20-Poly1305, header as associated data, padded)
signature           (Ed25519 by the sending device, over header and ciphertext)
```

The sender's device key sits inside the ciphertext, not in the header. Receivers decrypt, then check the signature against the membership log, then check that the author's role allows that kind of change. A change from a device that isn't authorized, or from a role that can't make it (for example a viewer editing, or an editor without publish permission publishing), is rejected by every client even if the server accepted it.

Envelopes are opaque to the server, so this works with either CRDT library (Automerge or Loro, to be chosen in the data model design). The server keeps an ordered log of envelopes per document. Clients fetch envelopes they haven't seen, decrypt and merge locally.

## Membership log

Each space has a **membership log**: an append-only, hash-chained list of signed entries. It is the source of truth for who is in the space and what they can do.

Entry types:

- **Genesis:** creates the space, with the first admin and their first device.
- **Add author**, with role and permissions (for example admin, editor, viewer, and whether they can publish).
- **Change role.**
- **Add device** for an author.
- **Remove device** or **remove author.**
- **New epoch:** records the new epoch number and the wrapped epoch key for each remaining device.
- **Add recovery key** or **remove recovery key** (see [recovery](#recovery)).

Rules:

- Every entry is encrypted under the space's current epoch key, like any other content, so the server sees only opaque envelopes. (The server keeps a separate, minimal access list; see [what the server sees](#what-the-server-sees).)
- Every entry is signed by a device of an author whose role allows that change (for example only admins add authors). Each entry names the hash of the previous entry.
- The **server orders** the log. It assigns sequence numbers, and it rejects an entry whose previous-hash isn't the current head, so concurrent admin actions don't fork. The losing device rebuilds its entry on the new head and resubmits. The server can delay or withhold entries, but it can't forge one, because every entry is signed and chained.
- Clients verify the whole chain from genesis before trusting any key in it, and they remember the latest head they've seen. A server that rolls the log back, or shows two devices different histories, is detected when a device sees a head that doesn't extend the one it remembers. Devices also record their latest known head inside content they write, so other members detect forks too.
- Offline admin changes queue locally and are submitted when the device reconnects.

## Flows

### Creating a space

The first author's device creates the genesis entry, generates the first epoch key, wraps it to itself, and uploads both. The app then guides them to add a second admin and a recovery kit (see [recovery](#recovery)).

### Pairing a new device

For adding a device to an author who already has one, following the Signal and WhatsApp pattern:

1. The new device shows a QR code containing a fresh ephemeral public key and a random pairing secret.
2. The author scans it with their existing, trusted device and confirms with Face ID, a fingerprint or a passcode. The QR code is the authenticated channel, so no server-served key is trusted.
3. The trusted device sends the new device, over an HPKE channel bound to the QR contents, an "add device" invitation for each space it should join.
4. The new device generates its per-space keys and returns them. The trusted device appends the "add device" entries and wraps the current epoch key to the new keys.
5. The new device downloads the envelopes and decrypts everything, including history.

If scanning isn't possible, the fallback is a short code shown on one device and typed on the other, stretched with a slow key derivation as WhatsApp does.

### Inviting an author

A parent inviting a teacher:

1. An admin creates an invitation for a role, optionally with an end date. It is a link or QR code containing a one-time secret and the inviter's per-space public key.
2. The teacher opens it, and their device generates per-space keys and sends them, authenticated with the one-time secret.
3. Before the teacher is added, both sides see a **short safety code** derived from both keys. Scanned in person, this is automatic. Sent remotely, the admin and teacher compare the code over a call or in person. The app explains this in plain words. This step is what stops a hostile server from swapping in its own key.
4. The admin's device appends "add author" and "add device", and wraps the epoch key to the teacher's device.

Professional access with an end date is enforced by clients: when it expires, any admin device removes the author and starts a new epoch.

### Removing a device or author

An admin (or the author, for their own device) appends "remove" and then "new epoch". The new epoch key is wrapped to every remaining device, and the old key goes into the key history. From then on, all new content uses content keys from the new epoch. The removed device can't read anything created afterwards. At Bello's group sizes, re-wrapping to every device costs milliseconds.

A lost device is removed the same way from any other admin device, in one flow that also explains, in plain words, that keys are being changed.

### Handover mode

A parent's device that holds a child's profile is simply an authorized device in that child's space. Switching into the child's communicator mode uses keys and data already on the device, with no network. The lock for switching back is an app-level lock, not a cryptographic one.

## Recovery

Nobody at Bello can recover encrypted data, so recovery is built around people and an offline kit:

- **At least two admins per communicator.** The app strongly prompts for a second admin when a space is created, and shows a reminder while only one exists. Any admin device can re-add another admin's new device after the other admin loses theirs.
- **Recovery kit.** When a space is created, the app offers a printable recovery kit containing a **recovery key**: a long random key shown as a QR code and as words. Its public half is added to the membership log as a special member, and each new epoch key is also wrapped to it. To recover, a new device scans or types the kit, unwraps the current epoch key, and appends an "add device" entry signed by the recovery key. The kit is powerful, so the app tells families to store it like a passport, and records its use in the membership log so every admin sees it.
- **Rotating the kit.** Admins can replace the recovery key at any time, which removes the old one and starts a new epoch.

Open questions for review are listed at the end, including whether the recovery key should be limited to adding admin devices after a waiting period, as Bitwarden does.

## Local storage

Data at rest on a device (the local database, media cache, draft state) is encrypted under a **local storage key**, which is itself encrypted by the platform wrapping key. A stolen, locked device reveals nothing without the OS releasing that key. Decrypted content lives in memory only while in use.

## What the server sees

| The server sees | The server doesn't see |
| --- | --- |
| Random space IDs and document IDs | Communicator names, author names, roles, or what any document is |
| For each space, a list of the per-space device public keys allowed to connect (needed to authorize sync) | Which person a device belongs to, or that one device is in several spaces (per-space keys) |
| Envelope headers: epoch number, per-device sequence numbers | Content of any board, calendar entry, draft, version, photo or recording |
| Padded ciphertext sizes and timing | The membership log's contents (it's encrypted), including who was added or removed and why |
| Connection metadata: IP addresses, push tokens | Push notification content (notifications carry no content) |

Known leaks and mitigations:

- **Device counts and timing** reveal how many devices use a space and when it changes, for example when a school day's boards are published. Mitigations: content-free push, batched uploads, optional jitter.
- **The server-side access list** reveals how many devices a space has. Hiding this (encrypted group state with anonymous credentials, as Signal does) is deferred; see open questions.
- **Self-hosting** remains available for families who don't want any third party to see even this metadata.

## Threat model

| Adversary | What they can do | What they can't do |
| --- | --- | --- |
| Sync server operator, or an attacker who controls the server | Delay, withhold or drop envelopes; see the metadata above; refuse service | Read content; forge membership entries, keys or changes; silently roll back a device's view (detected) |
| A removed author or lost device | Keep reading what it already had | Read anything created after removal; write accepted changes |
| A current author | Act within their role: an editor edits, an admin manages the team | Bypass role checks, because every client enforces them |
| A network attacker | Observe encrypted traffic | Read or modify content (TLS plus end-to-end encryption) |
| A stolen, locked device | Attempt offline attacks on storage | Decrypt local data without the OS releasing the wrapping key |

Out of scope: a fully compromised operating system on an authorized device, coercion of a family member, and hiding the fact that a family uses Bello.

## Testing and assurance

- Test vectors for the envelope, HKDF labels and HPKE wrapping, checked in and run in CI.
- Property tests for the membership log: any sequence of valid entries gives the same membership on every device; invalid or reordered entries are rejected.
- The **multi-device harness** from the plan (N authors, M communicators, O devices over an in-memory transport) with an **adversarial server** mode that forges keys, replays, reorders, withholds and forks logs. Every attack must be rejected or detected.
- Fuzzing of envelope and log parsing.
- An external cryptography audit before any family relies on the hosted service.

## Implementation chunks

Each chunk is one pull request, in order:

1. `bello-crypto` crate: suite, HPKE wrap and unwrap, AEAD, signatures, HKDF labels, padding, with test vectors.
2. `KeyWrapper` callback interface and in-memory and file-based test implementations; Swift and Kotlin stubs in the binding tests.
3. Envelope format: seal, open, verify, with fuzzing.
4. Membership log: entry types, signing, chaining, verification and role rules, with property tests.
5. Epochs: key generation, wrapping, key history, rotation on removal.
6. Pairing and invitation protocols, including safety codes.
7. Recovery key and kit format.
8. Local storage encryption.
9. Adversarial-server tests in the multi-device harness.

Chunks 1 to 3 can start once this design is accepted. Chunks 4 onwards also depend on the data model design (checkpoint 2).

## Open questions for review

1. **Recovery key power.** Should the recovery key be able to add an admin device immediately, or only after a waiting period during which other admins are notified and can cancel?
2. **Periodic rotation.** Should epochs also rotate on a schedule (for example monthly), or only on removal?
3. **Hiding the access list.** Is the server-visible count of devices per space acceptable for the first release, with encrypted group state later?
4. **Post-quantum signatures.** Start with Ed25519 only, or sign with both Ed25519 and ML-DSA from the start?
5. **MLS later.** Should we plan a specific trigger for revisiting MLS (for example OpenMLS 1.0 or an accepted decentralized MLS draft)?
