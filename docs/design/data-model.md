---
title: Data model
status: review
updated: 2027-01-02
summary: The CRDT choice, the documents in each space, every entity and field, drafts and publishing, conflicts, history, sharing, profiles and the OBF mapping that the Rust core implements.
---

# Data model

## Goal

This document defines what the Rust core stores for each communicator and how it changes: boards, calendar, media, voice and settings; drafts and publishes; conflicts and history; sharing; several profiles on one device. It is detailed enough to build the core without guessing, and it adopts every constraint the [encryption design](encryption.md) places on it. The byte-level structures shared with the envelope and log layers live in the [encryption wire format](encryption-wire-format.md); this pull request also makes the wire-format changes this design needs (see [wire-format changes made in this PR](#wire-format-changes-made-in-this-pr)).

Examples use invented people: Sam (a communicator), Alex (a parent and admin), Ms Rivera (a teacher), Dr Lee (a speech-language pathologist), and the siblings Robin and Casey.

This revision answers review round 1.

## Constraints adopted from the encryption design

| Constraint | Where this design meets it |
| --- | --- |
| A space is the unit of access, one per communicator | [Spaces and documents](#spaces-and-documents). Everything about a communicator lives in that communicator's space. |
| Envelopes are change (kind 1), snapshot (kind 2) or publish (kind 3), each for one document id; the server can't learn what a document is | [Document directory](#the-document-directory) and [document types](#document-types). Document types are recorded only inside encrypted content. |
| Authorisation by log position; acceptance is a pure function of the envelopes and the membership log | The core builds documents only from the [accepted set](#building-a-document-from-accepted-envelopes) that the envelope layer hands it. |
| Rejected envelopes and everything that depends on them are quarantined; a document must be rebuildable from any accepted subset | [Holds and quarantine](#holds-and-quarantine). |
| Only devices with write rights for the whole document may snapshot; attribution inside a snapshot is only as trustworthy as its maker; individually signed changes are kept for the audit trail, or changes carry their own signatures | [Snapshots](#snapshots). This design keeps every signed change envelope; snapshots are caches and never decide acceptance. |
| Publish envelopes carry the complete published state; publish rules apply as in effect at the envelope's log position; exceptions are a "change space settings" entry signed by an admin; publish counters and ordering | [Drafts, publishing and versions](#drafts-publishing-and-versions) and [publish rules](#publish-rules-and-calendar-live-add). |
| Device-only members read everything and write nothing in version 1 | Communicator devices render publishes and keep their own state locally; see [local-only state](#local-only-state). |
| Copy re-encrypts into the target space; link is defined here, in its own space, with membership never derived from other spaces, and personal media copied in; public export is plaintext and user-initiated, with personal media swapped out | [Sharing](#sharing). |
| Media are per-file encrypted, content-addressed blobs; the media key, address and padded length live inside the encrypted document that references them | [Media library](#media-library-document) and [media records in publishes](#publish-payload), both embedding the wire format's `MediaRef`. |

## Decisions in brief

| Topic | Decision |
| --- | --- |
| CRDT library | **Loro** (`loro` 1.21.4, MIT), pinned to an exact version. |
| Documents per space | Five fixed documents: vocabulary, calendar, settings, voice, media library. Every space creates all five, each with an initial change, so spaces look alike to the server. |
| Document directory | In the space settings inside the membership log: complete at genesis, append-only, checked by the membership log code. |
| Draft model | One shared draft document per type, edited by every writer with per-change attribution. No per-author branches. |
| Published state | A plain, deterministic CBOR structure per document, independent of Loro, under the wire format's CBOR profile. Pending changes are the difference between the draft and the latest publish, plus any open conflicts. |
| Attribution | Every Loro change carries a peer id derived from the sending device's key id, verified on receipt by checking what an import adds, so each change is attributed to a device and, through the log, to an author. |
| Positions | A cell's position and span are one atomic value. Any change to where an established word appears on screen, however it arises, needs confirmation when made and again from the publisher. |
| Conflicts | Computed from a persisted index of the latest writes to every field over the whole history, plus semantic checks, and shown as "use both", "keep mine" or "keep theirs". |
| Snapshots | Caches for joining author devices, verified against the signed change envelopes in the background. |
| Link | A **library space**: a separate space whose pages communicator spaces adopt by copy at a chosen version, under stable derived Ids, with updates offered and never pushed. |
| Every publish | Waits until the communicator hasn't selected anything for 30 seconds, so the screen never changes mid-message. |
| Retention | History kept for the life of the space; deleted items restorable from "Recently deleted" for 90 days, and from history after that. Published calendars keep the last 30 days plus the future. |

## CRDT choice

### Options

Versions checked on crates.io on 2027-01-01.

| Criterion | Automerge (`automerge` 0.13.0, 2026-12-18) | Loro (`loro` 1.21.4, 2026-12-29) |
| --- | --- | --- |
| Licence | MIT | MIT |
| Rust API maturity | Rust is the core of the JavaScript library, but the crate is still 0.x and minor releases can break the API | 1.x under semantic versioning, with a stable encoding format since 1.0 |
| Moves | No move operation: the transaction API offers put, insert, delete, splice and marks. A move is a delete plus an insert, which duplicates an item when two people move it concurrently | `LoroMovableList` (moves without duplicates) and `LoroTree` (movable tree) |
| Concurrent values | Keeps every concurrent value of a map key (`get_all`), so field conflicts are visible directly | Last writer wins on map keys (Lamport timestamp, then peer id); losing values remain only in history |
| History | Full history; no supported truncation | Full history, time travel (`checkout`, `fork_at`), `revert_to`, and shallow snapshots that trim history |
| Attribution per change | Actor id of arbitrary bytes, change hash, message, timestamp | 64-bit peer id, commit message, optional timestamp |
| Mapping changes to envelopes | Each change is content-addressed with explicit dependency hashes | Changes are identified by peer and counter; `ExportMode::UpdatesInRange` exports exact spans, `decode_import_blob_meta` summarises a blob without importing it, and `ImportStatus` reports changes waiting for dependencies |
| Snapshots and compaction | Save and load full documents; no history trimming | Full snapshots, shallow snapshots and state-only exports |
| Size and speed | Columnar format, improved in recent releases | Columnar format; the project's benchmarks show smaller documents and faster loading. Bello confirms with its own benchmark in chunk D2 |
| Experimental features | An "attested" mode that signs history with Ed25519 and rejects the classic sync protocol ([Automerge releases](https://github.com/automerge/automerge/releases), 0.13.0 and JS 3.6.0) | `%ELO` encrypted sync transport, not needed here |
| UniFFI | `automerge-swift` is built with UniFFI | `loro-ffi` (1.19.1) is built with UniFFI |

Neither library's types cross the UniFFI boundary in Bello. The core wraps the CRDT and exposes Bello operations and render models, so UniFFI friendliness matters only as evidence that both build cleanly for every target.

### Decision: Loro

1. **Moves without duplicates.** Routine steps and the authors' page list are reordered often; Automerge would duplicate items under concurrent moves.
2. **A stable 1.x API and format.** The core pins one version and upgrades deliberately.
3. **History tools Bello needs:** time travel for "what did this look like", `revert_to` for reverting a draft, and shallow snapshots for local compaction.
4. **Clean envelope mapping.** A device exports exactly its own unsealed spans, and `ImportStatus` gives the holds needed for quarantine.
5. **Speed and size** on low-end Android tablets and wall panels.

What Bello gives up: Automerge's built-in view of concurrent values. Bello needs its own conflict detection anyway, because most AAC conflicts are semantic (two words in one cell, a link to a deleted page) and no CRDT detects those. The core therefore keeps its own index of concurrent writes ([conflicts](#conflicts)).

**Risk and mitigation.** The draft store sits behind one internal module, and published states are Bello's own CBOR, so communicator devices, OBF export and publishing never depend on Loro's format. Leaving Loro is still costly: the server keeps every change envelope, and rebuilds, history views and conflict detection decode them, so a Loro decoder for the 1.x format must be kept for the life of every existing space, even if new spaces moved to another library.

### How the core uses Loro

| Rule | Reason |
| --- | --- |
| Pin `loro` to an exact version in `Cargo.toml`; upgrades are their own pull requests with round-trip tests on stored fixtures | Encoding and merge behaviour must not change silently, and acceptance must be identical on every device |
| Every user action is one or more commits, each with at most 1 MiB of encoded updates. The core disables change merging with `set_change_merge_interval(-1)` and exports by ID span ([details confirmed in chunk D2](#loro-details-confirmed-in-chunks-d2-and-d4)) | An envelope never splits or extends a commit, and every envelope fits the size limit ([sizes](#envelope-sizes)) |
| Each commit carries an **action record** as its commit message (`set_next_commit_message`): compact JSON such as `{"v":1,"a":"cell.hide","items":["..."],"note":"for swimming"}`. An action split over several commits carries `"part":[i,n]`. A record about more than 32 items leaves `items` out, because Loro repeats the record in every stored change of a commit | History shows what a person did, and intent notes travel with the edit. Operations are the truth; the record is a description and is never used for a decision |
| `set_record_timestamp(true)` | Change times for display, retention and the live-add date rule. They come from device clocks, inside signed envelopes, and are never used for ordering or acceptance |
| Labels and other short strings are plain string values, not `LoroText` | Character merging of "cat" and "dog" gives nonsense; a label is replaced whole |
| Values that must change together are one atomic value: a cell's rectangle, an image reference, an action list | A merge can't combine half of one edit with half of another |
| No floating-point or negative values anywhere; fractions are unsigned integers in units of 1/10,000 | Published states and the state hash use a CBOR profile without floats or negative integers |
| Each local commit is persisted durably before it is exported | A crash can't lose a commit that was sealed |
| Only one process writes a space's local store at a time, enforced by a file lock; app extensions, widgets and second windows read only or go through that process | Two writers can't share a peer id |
| Peer ids are derived, never random ([peer binding](#peer-binding-and-attribution)) | Attribution and equivocation checks |

### Loro details confirmed in chunks D2 and D4

Chunks D2 and D4 checked these points in the Loro 1.21.4 source and confirm each with a test in `crates/bello-model/tests/loro_confirmations.rs`, so an upgrade that changes one fails there first.

1. **Change merging.** Loro merges a local commit into the previous change when both carry the same commit message and their timestamps differ by at most the merge interval, in seconds. Timestamps never decrease, so the default (1000) and 0 both merge, and only a negative interval disables merging; the core uses -1. The interval is a runtime setting that Loro doesn't store, so the core applies it, with `set_record_timestamp(true)`, to every document it creates or loads, before any import or commit.
2. **Merging on import.** Whatever the receiver's interval, Loro merges a peer's consecutive imported changes whose messages are equal and whose timestamps fall in the same second. No operation or ID span is lost, and a snapshot keeps changes as they were stored. Two identical actions in the same second (a double tap) may therefore show as one change in another device's history. Change payloads are checked by ID span, never by change boundaries.
3. **Commits and changes.** Loro stores a commit larger than its 4 KiB block size as several consecutive changes with the same message. A Loro change is therefore not a commit: the core splits actions into commits, tracks each commit by its ID span (the version vector before and after it), and seals whole commits. Distinct parts of a split action carry distinct records (`"part":[i,n]`), so they stay apart.
4. **Reserved peer ids.** `set_peer_id` refuses `u64::MAX`, which Loro uses to mean "no peer", and Loro uses `u64::MAX - 2` as a placeholder element id when it replays movable-list moves during import. No other value is reserved. Bello treats the top 256 values as reserved, to keep a margin for any future sentinel ([peer binding](#peer-binding-and-attribution)).
5. **Roots on access.** Loro creates a root container the moment anything accesses it by name: `get_map`, `get_text` and the like, and also `get_container` with a root id (`has_container` is true for every root id). A snapshot carries every root its document holds, even an empty one; an update export carries only roots with operations. So the core touches only its document type's schema roots, and only as maps, and the state hash walker lists the roots Loro holds (`get_value`) instead of accessing any by name. An empty text root accessed by mistake would travel in a snapshot and count as content in an unknown root, making the snapshot fail verification while a rebuild from changes succeeds.
6. **Walking the roots.** The walker builds the deep value from containers, reporting text, tree, counter and unknown containers instead of flattening them, and stops at level 17. When every root name has one kind (see 8), its output depends only on the document's state, and map keys are sorted, so every device gets the same deep value; a test checks that a rebuild from updates and an import from a snapshot give the same state hash.
7. **Container kinds.** The state hash doesn't cover container kinds, so the vocabulary reader checks every container's kind against the schema, and a snapshot whose containers differ in kind from the schema is refused on import.

8. **Roots sharing a name.** Loro identifies a root by name and kind, but `get_value` lists roots by name: when two roots share a name with different kinds, it keeps the last registered one unless that one is empty, and registration follows import order. A map root `pages` from one device and a list root `pages` from another therefore give an invalid document (`root-kind`) in one import order and a valid one in the other. The deep value, and so the state hash, is defined only when every root name has one kind. So every root any operation touches must be one of the document type's schema roots, of kind map:
   - **Receiving (chunk D4).** For each imported span, `try_get_changed_containers_in(span)` lists the containers its operations touch (`crdt::check_roots_in`). An envelope that touches any root other than a schema root of kind map is quarantined. This includes the synthetic roots behind Loro's mergeable child containers (`ensure_mergeable_*`), which `get_value` hides.
   - **Snapshots.** Loading a full snapshot runs the same check over the whole history (`crdt::check_roots`, used by the vocabulary draft's snapshot loader from chunk D2). Snapshot verification in chunk D10 applies it too; a shallow snapshot's trimmed history needs another way to check, so chunk D2 refuses shallow snapshots for now.

9. **Lamport values (chunk D4).** Loro recomputes every imported change's Lamport value from its dependencies and ignores the value in the update blob, whether the change applies at once or waits for a dependency first (`import_changes_to_oplog` and `apply_change_from_remote` in `loro-internal`). A writer therefore can't win last-writer-wins contests with an inflated value, and peer binding check 3 needs no code. A Loro upgrade that trusts the blob would fail the confirmation test, and the check would then be added.
10. **Reading an update blob before importing it (chunk D4).** `decode_import_blob_meta` returns, for an update blob, each peer's span as the lowest start and highest end of its changes (`partial_start_vv`, `partial_end_vv`) and, in `start_frontiers`, every dependency outside those spans. That is how the core reads the dependencies of changes that can't be imported yet: it imports an envelope only once they are all in the document, so changes never wait inside Loro's own pending set. A hole inside one peer's span is not listed as a dependency; importing such a blob leaves the part after the hole pending, which the core detects and treats as a hold.
11. **Debug assertions and build profiles (chunk D4).** Loro checks some of its own invariants with `debug_assert!`, so a crafted update blob can panic in a debug build and import in a release build. The `change_import` fuzz target found one: `debug_assert!(other.timestamp >= self.timestamp)` in `Change::can_merge_right`, reached when Loro merges an imported change whose timestamp goes back in time into the previous one. Acceptance must not depend on the build profile, so the workspace builds the Loro crates (`loro`, `loro-internal`, `loro-common`, `loro-delta`, `loro-rle`, `loro-kv-store`) without debug assertions in every profile, and fuzzing runs release builds (`cargo fuzz run -O`). Such a blob is then imported, as on every device. The input is kept as a regression test.
12. **Change times after merging (for chunks D5 and D8).** Loro merges a peer's consecutive imported changes with equal messages whose timestamps fall in the same second (item 2), and, once merged, the document keeps only the first part's timestamp: every document API (`get_change`, `export_json_in_id_span` and the like) then reports that time for the later change too. Whether two changes merge depends on what each device imported and in which order, so a change's time read from the document can differ between devices, and a back-dated change can take an earlier change's time. Live-add eligibility (rule 5) and anything else that decides from change times must read them from the envelope's own bytes, not the document: for example the update blob's metadata (`decode_import_blob_meta`, `start_timestamp` and `end_timestamp`), or the envelope's blob decoded on its own. Chunk D8 fixes the exact rule.

## Spaces and documents

### Space kinds

| Kind | Holds | Who is in it |
| --- | --- | --- |
| **Communicator space** | Everything for one communicator: boards, calendar, settings, voice, media | The communicator's team and devices |
| **Library space** | Pages shared between communicators by [link](#link-library-spaces) | Authors who maintain the shared pages, added by its own admins |

### Document types

Every space has exactly these five documents. A library space creates the calendar and voice documents too and leaves them otherwise empty.

| Type code | Document | Contents | Envelope kinds used | Published? |
| --- | --- | --- | --- | --- |
| 1 | **Vocabulary** | Board set: pages, cells, zones, word forms, links to library spaces | 1, 2, 3 | Yes |
| 2 | **Calendar** | One-off events, week templates, week plan, overrides, change flags, previews, calendar view settings | 1, 2, 3 | Yes, with the [live-add exception](#publish-rules-and-calendar-live-add) |
| 3 | **Settings** | Communicator profile, access and display presets, device assignments, team display details, partner and privacy settings | 1, 2, 3 | Yes |
| 4 | **Voice** | Voice choices, pronunciation list, index of rendered speech audio | 1, 2, 3 | Yes |
| 5 | **Media library** | Metadata and keys for every photo, drawing, symbol, recording and rendered speech file | 1, 2 | No: each publish carries the media records its own state references |

```mermaid
flowchart LR
    subgraph Space[Communicator space for Sam]
        LOG[Membership log<br/>authors, devices, roles,<br/>space settings and directory]
        V[Vocabulary]
        C[Calendar]
        S[Settings]
        VO[Voice]
        M[Media library]
    end
    V -->|references media items| M
    C -->|references media items| M
    S -->|references media items| M
    VO -->|rendered audio items| M
    C -->|words for activities| V
    LOG -->|document ids, publish rules| V & C & S & VO & M
    BLOBS[(Encrypted blobs<br/>by content address)]
    M -->|MediaRef: key, address, length| BLOBS
```

Why this partition:

- **Publish units.** Vocabulary, calendar, settings and voice are published and rolled back independently; a calendar change shouldn't republish thousands of cells.
- **Write cadence and conflict scope.** Calendar edits are frequent and mostly independent of board edits. Separate documents keep each history and conflict list focused.
- **One media library.** The same photo can appear on a button, in a calendar event and as the profile picture; source and licence are recorded once.
- **Metadata.** The server sees document ids and counts. A fixed set of five, rather than one document per page or per week, reveals nothing about board size or structure beyond traffic patterns, which the encryption design already accepts. The media library is the only document that never has publishes, so the server can guess which one it is; this reveals nothing about content.

### Creating a space

The device that creates a space generates the five document ids from the operating system's random source, puts them in the genesis entry's space settings, and, as soon as the genesis entry is accepted, uploads one change envelope to each document that writes its `meta` map (type and schema). The server lists only documents that have envelopes, so without these five initial changes a library space would show three documents rather than five. A new space from a local copy (encryption chunk 10) follows the same steps and then copies content in ([copy](#copy)).

Each initial change is one commit with the action record `{"v":1,"a":"doc.create"}` that writes `meta.type` and `meta.schema` and nothing else. Every document type starts at schema 1.0; chunks D8 and D9 fill in the calendar, settings and voice contents. The vocabulary and media library drafts load the document by importing this change, then their own `vocab.create` and `media.create` actions add the board or mark the library created. The creating device checks the genesis settings against rule 1 below before signing, with the same rule the membership log applies, so it never creates a space no one could join.

### The document directory

The directory maps each document type to its document id. It is part of the **space settings** carried in field 12 of the genesis body and of every "change space settings" entry. So:

- every device agrees which document is which, without trusting the server;
- only an admin can change space settings;
- envelopes for document ids not in the directory are ignored and reported, so a writer can't create a second, rogue vocabulary.

```
SpaceSettings = {
  1: 1 / 2,                         ; space kind: 1 communicator, 2 library
  2: { + uint => document-id },     ; directory: document type code => document id
  3: PublishRules,
}

PublishRules = {
  1: bool,                          ; calendar live add (false at genesis)
}
```

Validity rules, checked by the membership log code at each entry's position (encryption chunk 5):

1. A genesis entry's settings have a directory with exactly the type codes 1 to 5, five distinct document ids, and live add off.
2. A "change space settings" entry carries complete settings. Its space kind equals the current one; its directory contains every current entry unchanged, and any additional entry uses a type code this suite defines and a document id not already used.
3. Suite 1 defines type codes 1 to 5 and the single publish rule above. Adding a type code or a publish rule is a new suite or structure version, as for any wire-format change; decoders never ignore unknown keys.

A genesis entry that breaks rule 1 makes the whole log invalid: nobody else could repair it, and repair would remove the only admin. A joining device refuses the space and alerts its user; from its point of view this is a forgery, although the server can't detect it. A "change space settings" entry that breaks rule 2 is invalid by a member: a membership no-op with automatic repair, as the encryption design defines.

## Identifiers and value types

| Type | Definition |
| --- | --- |
| `Id` | 16 random bytes. In Loro documents, the map key or value is 26 characters of lowercase RFC 4648 base32 without padding. In published states, a 16-byte byte string. |
| `AuthorId` | The author id from the author record in the membership log (16 bytes). |
| `DeviceKeyId` | A device's content signing key id in that space (16 bytes, the wire format's `device-id`). |
| `Lang` | BCP 47 language tag, for example `en-GB` or `es`: RFC 5646's `langtag` or `privateuse` form, in canonical case (RFC 5646 section 2.1.1), with no repeated variant or singleton. The core refuses any other tag when a change is made, so each language has one spelling ([exact grammar](data-model-wire-format.md#94-language-tags)). |
| `LocalText` | A map from `Lang` to a string. In Loro, a nested map, so different languages can be edited concurrently. |
| `Rect` | `[row, col, rows, cols]`, unsigned integers, zero-based from the top-left cell. One atomic value. |
| `Area` | `[x, y, w, h]` in units of 1/10,000 of the page or image, for scene hotspots and crops. Width and height are at least 1, and the area lies within the page or image: x + w and y + h are at most 10,000. |
| `Colour` | Unsigned 32-bit `0xRRGGBBAA`. |
| `ImageRef` | `{media: Id, crop: Area or null, fit: "contain" or "cover", bg: Colour or null, pad: 0 to 200 (per mille of the cell's shorter side, on every side), animate: bool}`. One atomic value. The original image is never altered. The crop is in units of the image as displayed, after any Exif orientation, so it selects the same region of the original, the rendition and the thumbnail. `bg` fills the whole cell behind the image. `animate` plays an animated image; false shows its first frame. `media` names an original media item, never a rendition or thumbnail. |
| `CivilDate` | `YYYY-MM-DD`, in the communicator's time zone. |
| `CivilTime` | `HH:MM`, 24-hour, in the communicator's time zone. |
| `Licence` | `{spdx: string or null, text: string or null, url: string or null, author: string or null, author_url: string or null}`. All null means unknown. |
| `Provenance` | `{kind: "copy", "import", "starter" or "library", label: string, source_id: string or null, licence: Licence or null, obf_id: string or null}`. `source_id` is the item's id in the source, opaque; it never names the source space. |

In the field tables below, **Map** means a nested Loro map container, **MList** a `LoroMovableList`, and **value** a plain Loro value replaced as a whole. The **#** column is the integer key the field gets in the published state. Fields marked "draft only" are never published.

### Encoding published states and hashes

Published states, change, snapshot and publish payloads, and the state hash all use the wire format's deterministic CBOR profile (section 1.2) unchanged: unsigned integer map keys only, no negative integers, no floats, no tags, optional fields omitted, lists non-empty. The data model maps its structures onto that profile as follows. The [data model wire format](data-model-wire-format.md) gives the normative CDDL for every published state and the deep value, the decoder rules and the test vectors.

| Data model structure | CBOR encoding |
| --- | --- |
| Entity with a field table (page, cell, event, preset group and so on) | Map with the **#** column as keys |
| Root of a published state, and the named maps in it (`board`, `view`, `profile`, `partner`) | Map keyed by position: containers or fields in the order written in this document, numbered from 1 after leaving out `meta` and draft-only containers and fields. `meta` is not published: the publish payload carries the type and schema |
| Small value structure (Rect, Area, ImageRef, Licence, Provenance, Change, WordRef, WordForm, Step, Preview, place, audio, style, suggestion) | Map keyed by each field's 1-based position in the order written in this document, as for presets and VoiceChoice. Rect and Area stay four-element arrays |
| Enumerated string value (for example `state`, `kind`, `fit`) | Unsigned integer: the 1-based position of the value in its list in this document ("visible" = 1, "hidden" = 2, "reserved" = 3). A field that holds either an enumerated string or an Id (such as `colour_scheme`) encodes the string as an integer and the Id as a 16-byte byte string |
| Collection keyed by Id (pages, cells, zones, events, templates, presets, pronunciations) | Array of `[Id as bstr .size 16, value]` pairs, sorted by the key bytes, no duplicate keys |
| Collection keyed by text (LocalText by language, `forms` by language, `obf` by field name, `week_plan` by ISO week, `overrides` by occurrence key, `renders` by render key) | Array of `[tstr, value]` pairs, sorted by the UTF-8 bytes of the key, no duplicate keys |
| Collection keyed by a 16-byte id (`devices`, `team`) | Array of `[bstr .size 16, value]` pairs, sorted by key bytes |
| Empty collection | Field omitted |
| Null | Always omitted; an absent field means null |
| Nullable small value structure with every field null (Licence, style, place, override patch) | Omitted, as null; never an empty map |

**Loro deep value to CBOR**, used for the state hash: a Loro map becomes the array `[1, key, value, key, value, ...]`, with text keys sorted by their bytes (so Ids appear as base32 text, as stored); a list or movable list becomes `[2, item, item, ...]`; a string becomes `tstr`; binary becomes `bstr`; a bool, a bool; null, `null`; a non-negative `I64` becomes an unsigned integer. The leading 1 or 2 keeps maps and lists apart, so two different deep values never share an encoding (a plain array of pairs would let the map `{"a": 1}` and the list `[["a", 1]]` collide), and an empty map or list is `[1]` or `[2]`, never an empty array. The deep value doesn't record container kinds: a list and a movable list, or a map container and a plain map value, with the same contents hash alike, so snapshot import (chunks D2 and D10) also checks each container's kind against the schema. The root map holds exactly the document type's schema roots, each present (an absent one as an empty map), so a root Loro created only because a device accessed it doesn't change the hash; another root with content makes the document invalid ([root map](data-model-wire-format.md#71-root-map)). A negative `I64`, a `Double`, a container type Bello doesn't use (text, tree, counter), or nesting deeper than 16 levels also makes the document invalid. The **state hash** is `SHA-256("bello/state/v1" || 0x00 || enc(deep value))`.

**Nesting depth.** Pair arrays add a level for every keyed collection in a published state. The deepest published paths (vocabulary pages, cells, forms; calendar templates, items, words, WordRef, image, crop) reach 11 of the wire format's 16 levels, and the deepest state hash input path 9; the [data model wire format](data-model-wire-format.md#8-nesting-depth) lists each. Chunk D1 tests the maximum depth of every published state and of the state hash input, and new structures keep within the limit.

## Entities

### People and devices

People and devices already exist in the membership log. The data model refers to them and never copies them.

| Concept | Source of truth | How the data model refers to it |
| --- | --- | --- |
| Author (name, role, publish flag, end date, devices) | Author record in the log | `AuthorId`, for team display details. Attribution of changes, including approvals, comes from the signing device, resolved through the log at the envelope's position. |
| Device (author device, device-only member, label) | Log entries | `DeviceKeyId`, for device preset assignments. |
| Communicator | The space itself | The settings document's profile. If the communicator is also an author (for example an adult who holds the admin role), `profile.communicator_author` names their `AuthorId`. |
| Roles and permissions | The log's permission matrix | Not stored. The core asks the log. |

### Vocabulary document

Root containers:

| Container | Type | Contents |
| --- | --- | --- |
| `meta` | Map | `type` = 1, `schema` = `[major, minor]` |
| `board` | Map | `home_page` (Id), `keyboard_page` (Id or null), `colour_scheme` ("none", "fitzgerald", "goossens" or a custom scheme Id), `auto_return` ("home" or "stay"), `page_order` (MList of page Ids, the authors' page list; draft only), `schemes` (Map of Id to value `{name: LocalText, colours: {pos: Colour}}`: custom colour schemes mapping each part of speech to a colour) |
| `pages` | Map of Id to Page | |
| `zones` | Map of Id to Zone | |
| `links` | Map of Id to LibraryLink | Draft only. See [link](#link-library-spaces) |
| `used_by` | Map of Id to value `{label}` | Draft only. Library spaces only: optional labels for the "Used by" badge. No space ids. |

The authors' navigation aids (`board.page_order`, `links`, `used_by` and each page's `link`) are draft only. A publish carries only what the communicator's screen needs. In the published state's root and `board`, draft-only containers and fields take no position, so the published vocabulary state has three root fields and `schemes` is `board` field 5.

**Page** (a board; a folder is a page reached by a link cell):

| # | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `name` | LocalText (Map) | Shown to authors and used as the OBF board name |
| 2 | `kind` | value: "grid" or "scene" | A scene is a visual scene display: a background image with hotspots |
| 3 | `grid` | value: `[rows, cols]` | Grid pages; each from 1 to 24 |
| 4 | `background` | ImageRef or null | Required for scene pages |
| 5 | `auto_return` | value: "inherit", "home" or "stay" | Overrides the board setting |
| 6 | `colour_scheme` | value: "inherit" or a scheme | |
| 7 | `zones` | Map of zone Id to value `[row, col]` | Where each zone sits on this page |
| 8 | `cells` | Map of Id to Cell | |
| 9 | `scan_groups` | Map of Id to value `{name, order}` | Author-defined scanning regions |
| 10 | `description` | LocalText (Map) | OBF `description_html`, stored as plain text |
| 11 | `origin` | Provenance or null | |
| 12 | `obf` | Map of string to string | Unknown OBF fields, preserved as JSON text |
| - | `link` | value: LibraryLink Id or null | Draft only. Set on pages adopted from a library space |
| - | `trashed` | value: bool | Draft only; trashed pages are not published |

**Cell** (a button, or a deliberately empty or reserved position):

| # | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `rect` | value: Rect or null | Grid pages. Row, column and span together. Null means **unplaced**: kept on the page but not shown, for example after a conflict |
| 2 | `area` | value: Area or null | Scene pages: the hotspot |
| 3 | `state` | value: "visible", "hidden" or "reserved" | Hidden keeps its position and isn't shown to the communicator. Reserved is a kept-empty position for personal words, shown as blank |
| 4 | `explore` | value: bool | A hidden cell that is shown while explore mode is on |
| 5 | `label` | LocalText (Map) | The accessible name of the button, whatever image it shows |
| 6 | `speak` | LocalText (Map) | What is spoken, if different from the label (OBF `vocalization`) |
| 7 | `forms` | Map of Lang to value `[WordForm]` | Word forms per language |
| 8 | `pos` | value: string or null | Part of speech, for colour schemes and grammar |
| 9 | `image` | ImageRef or null | Any image, not only symbols |
| 10 | `audio` | value `{media: Id, mode: "instead" or "after"}` or null | A recording played instead of, or after, speech |
| 11 | `actions` | value: `[Action]` | Ordered. Empty means the default: add the word to the message bar |
| 12 | `style` | value `{bg, border, text}`, each a Colour or null, or null | Explicit colours override the colour scheme |
| 13 | `scan_group` | value: Id or null | |
| 14 | `origin` | Provenance or null | |
| 15 | `obf` | Map of string to string | Unknown OBF fields |
| - | `suggestion` | value `{source: "ai" or "template", model: string or null, settled: bool}` or null | Draft only. An unsettled suggestion blocks publishing the cell |
| - | `note` | value: string | Draft only. An author note |
| - | `trashed` | value: bool | Draft only |

**WordForm**: `{tag, label, speak}`. `tag` is a string: `plural`, `past`, `ing`, `er`, `est`, `3sg` or an author-defined tag. Forms are explicit data per language. Rule-generated forms (for example from OpenAAC's inflection rules) become explicit forms only when an author accepts them, so nothing appears on the communicator's screen that a person didn't approve.

**Action** (one atomic list per cell; in CBOR, an array starting with the tag):

| Tag | Action | Fields | OBF equivalent |
| --- | --- | --- | --- |
| 1 | Word | none | default button behaviour |
| 2 | Speak now (quick phrase): speak without adding to the message bar | none | `ext_bello_speak_now` |
| 3 | Link | `page` (Id), `mode`: "go" or "visit" (go, then return after the next selection) | `load_board`; `ext_bello_link_mode` |
| 4 | Home | none | `:home` |
| 5 | Back | none | `ext_bello_action: back` |
| 6 | Clear | none | `:clear` |
| 7 | Backspace | none | `:backspace` |
| 8 | Speak message | none | `:speak` |
| 9 | Space | none | `:space` |
| 10 | Open keyboard | none | `ext_bello_action: keyboard` |
| 11 | Letters | `text` | `+text` |
| 12 | Word form modifier: apply a form to the next word | `tag` | `ext_bello_action: form`; `:past`, `:ing`, `:er`, `:est` on import |
| 13 | Unknown OBF action, preserved and ignored | `raw` (string) | as imported, for example `:suggestion` |

**In the draft** (chunk D2), pages, zones and cells are map containers keyed by their Id in base32, with fields named as above. LocalText fields and the `cells`, `zones`, `scan_groups`, `forms`, `obf` and `board.schemes` collections are nested map containers, all created with their entity in the same commit, so two devices never create the same container concurrently (Loro would keep only one). `board.page_order` is a movable list of page Ids. Other fields are plain values: an enumerated value as its name, an action as a list starting with its tag (`[1]`, `[3, page, "go"]`, `[11, "abc"]`), Rect and Area as lists of integers, and small structures (ImageRef, Provenance, WordForm and so on) as maps keyed by field name. An absent field means null, empty or false, and a change that clears a field deletes its key.

Quick phrases are cells with the speak-now action, usually on a phrases page reached from the right-hand column. "Save this message" from the message bar adds a speak-now cell to the phrases page's next empty position, as a draft.

**Zone** (a fixed region placed on pages; cells in it sit at the same place on every page that includes it):

| # | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `name` | LocalText (Map) | |
| 2 | `kind` | value: "shared" or "activity" | |
| 3 | `size` | value: `[rows, cols]` | |
| 4 | `cells` | Map of Id to Cell | `rect` relative to the zone. For an activity zone, these are the fallback cells |
| 5 | `origin` | Provenance or null | |
| - | `trashed` | value: bool | Draft only |

- A **shared zone** holds cells defined once and shown identically on every page that places it, such as the right-hand columns of questions, "not", social words, quick phrases and folders that the design keeps the same on home and on folder and activity pages.
- An **activity zone** is the fixed zone for the current and next activity. Its positions are filled in reading order from the current calendar item's `words`; positions without a word stay blank rather than shifting; when there is no current item, or the item has no words, the fallback cells show. The zone never grows, shrinks or moves on its own.

The message bar, Home, Back, Keyboard, the Now/Next strip and the adult lock are app chrome, not grid cells. Display settings can hide the message bar.

### Media library document

Root containers: `meta` (`type` = 5) and `items`, a Map of Id to MediaItem.

| # | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `kind` | value: "image", "audio" or "video" | Version 1 adds images and audio only. Video is a later feature; the kind stays in the schema so it can be added without a format change, and a video item from a newer device is still read and checked |
| 2 | `mime` | value: string | Any format; for example `image/heic`, `image/svg+xml`, `audio/mp4` |
| 3 | `ref` | value: MediaRef | The wire format's `{1: media key, 2: content address, 3: padded length}`, stored as a byte string holding its exact encoding |
| 4 | `len` | value: uint | Plaintext length |
| 5 | `width`, `height` | value: uint or null | Pixels, as displayed: after any Exif orientation |
| 6 | `duration_ms` | value: uint or null | |
| 7 | `rendition` | value: Id or null | A display copy in PNG, JPEG or WebP (images), or, once video is added, MP4 with H.264 and AAC (video). Required when an image original is another format, so every platform can show it. Also made when an image's longer side exceeds 2,048 pixels, or when a PNG or WebP original is turned by Exif orientation. At most 2,048 pixels on its longer side |
| 8 | `thumb` | value: Id or null | A small rendition, at most 512 pixels on its longer side, made for every image larger than that |
| 9 | `source` | value `{kind, set, set_item, url}` | `kind`: "camera", "photo_library", "file", "drawing", "symbol_set", "bello_icons", "ai", "import", "copy", "speech" or "recording" (recorded with the device's microphone). `set` and `set_item` name a symbol set and its entry |
| 10 | `licence` | Licence or null | Null or all-null fields mean unknown |
| 11 | `personal` | value: bool | True for the family's photos, drawings and recordings. Set by default for camera, photo library, drawing and recording sources, and for every audio file except rendered speech (an imported voice memo or sound file is personal by default, like a recording); the author can change it. If voices built from a family member's recordings (banked or cloned voices) are ever offered, speech rendered with one should default to personal too |
| 12 | `ai` | value `{model, approved: bool}` or null | An AI image can't be published until `approved` is true. Who approved is the author of the change that set it, from history, never a stored field |
| 13 | `alt` | LocalText (Map) | Optional description, for previews and the profile photo |
| 14 | `derived_from` | value: Id or null | For renditions and thumbnails |
| - | `trashed` | value: bool | Draft only |

Rules:

- **What version 1 stores.** Images (photos, drawings, symbols, approved AI images), button recordings and rendered speech. Video, including calendar previews, is a later feature: the core refuses to add video.
- The device that adds an image stores the original bytes, whatever the format, and creates the rendition if one is needed. Animated images show their first frame unless the ImageRef sets `animate`; a rendition of an animated image is its first frame.
- **Metadata stripping.** On import, the core removes location and device metadata (EXIF GPS and maker notes, XMP location) from the original where the format allows this without re-encoding pixels (JPEG, HEIF, PNG, WebP, GIF), cleans SVG drawings and strips audio (both below), and renditions and thumbnails never carry metadata. A copy to another space strips again, so a family's location can't travel to another family. If a format can't be stripped without re-encoding, the core stores a re-encoded copy (lossless where the format allows) as the original, and tells the author. Chunk D3 implements it with allow-lists: each format keeps only what it knows is needed to show the image, and a part it doesn't know is dropped or, where dropping it could break the image, makes the file fall back to re-encoding.
  - **JPEG** keeps the JFIF header (without its thumbnail), the ICC profile, the Adobe colour segment cut to its 12 defined bytes, and the frame, table and restart markers needed to decode (SOF0 to SOF15 except the reserved 0xC8, DHT, DAC, DQT, DRI, DNL, DHP, EXP) with their scans. Everything else goes: Exif, XMP, IPTC and Photoshop data, comments, MPF and other application segments, reserved markers, and anything after the end marker.
  - **PNG** keeps the critical chunks IHDR, PLTE, IDAT and IEND, and the transparency, colour, physical size, background and APNG chunks. The ICC profile (`iCCP`) is kept under a fixed name. Text chunks (including XMP), `tIME` and unknown ancillary chunks go, and any other critical chunk makes the file fall back to re-encoding.
  - **WebP** keeps image data, alpha and animation frames, and, in extended files only, the ICC profile and an `ANIM` chunk of exactly 6 bytes. EXIF, XMP and unknown chunks go, also inside animation frames, and the VP8X flags and RIFF size are fixed.
  - **GIF** keeps image data, and graphic control and looping (`NETSCAPE2.0`, `ANIMEXTS1.0`) extensions rebuilt with only their defined sub-block. Comments, plain text, XMP and other application extensions go.
  - **HEIF, HEIC and AVIF** address item data by absolute file offsets, so the core keeps every box in its size and place and overwrites in place: Exif items become an empty Exif payload, XMP items and `xml ` boxes an empty XMP packet padded with spaces, other metadata items (`mime`, `uri `) zeros, the handler name and item names zeros; bytes of `mdat` and `idat` that no item refers to, and `free`, `skip` and `uuid` boxes, are zeroed. Only known image item types (`hvc1`, `av01`, `grid`, `iden`, `iovl`, `tmap`) and item properties that describe coding, geometry or colour (`hvcC`, `av1C`, `ispe`, `pixi`, `colr`, `irot`, `imir`, `clap`, `auxC`, `pasp`, `rloc`, `lsel`, `a1op`, `a1lx`, `clli`, `mdcv`, `cclv`, `amve`) are kept. Anything else falls back to re-encoding: other item types, items without an item info entry, other boxes in `iinf`, `iprp` or `ipco` (such as a user description `udes`), image sequences, other top-level or `meta` boxes, protected items, data in other files (a data reference that isn't self-contained) or built from other items, references and groups holding more than ids, data shared between an image and metadata, and more than 65,536 extents. Orientation lives in the kept `irot` and `imir` properties. Allowed boxes are kept whole, so bytes a crafted file puts after a box's defined fields, or SEI messages in an `hvcC` parameter-set array, survive; cameras and phones don't write metadata there, and closing these covert channels would mean parsing every property exactly.
  - **ICC profiles**, wherever they are kept, lose their creation date, device manufacturer and model, creator and profile ID; the device description tags (`dmnd`, `dmdd`) and metadata tag (`meta`) become empty, the calibration date (`calt`) is zeroed, and anything after the profile's declared size is zeroed or cut. The colour data stays. Other tags (`desc`, `cprt`, private tags) are kept as they are: real profiles hold colour-space names there, but a crafted file could hide data in them.
  - **Orientation survives.** Removing Exif would show a portrait photo on its side, so in JPEG, PNG and WebP, Exif is replaced by a minimal block holding only the orientation tag when it isn't 1, and removed otherwise.
  - **The fallback** decodes the file and stores PNG when it has transparency or isn't known to be lossy, and JPEG at quality 95 for JPEG, HEIF-family and lossy WebP files, with the orientation applied to the pixels. The core decodes JPEG, PNG, GIF, WebP and BMP in pure Rust; HEIC, HEIF, AVIF and other formats are decoded by the platform (Apple's ImageIO, Android's ImageDecoder), because no suitable pure-Rust HEVC decoder exists. A HEIF file is still stripped in the core; the platform only draws its rendition. A file neither can decode is refused. As a check, a stripped file must strip again to itself with nothing removed, or the core re-encodes it instead.
  - **Size in pixels.** The core decodes at most 50 megapixels (a 48 megapixel phone photo fits; as 8-bit RGBA it takes 200 MB), and holds the platform's pixels to the same limit, so a low-end phone isn't pushed out of memory. For a larger photo the app asks the platform for a downscaled decode (both platforms decode straight to a smaller size), imports that as a re-encoded copy and tells the author, so the family can still use the photo.
  - Renditions and thumbnails are drawn from the decoded pixels with the orientation applied, and are PNG when the image has transparency or the original is lossless, JPEG otherwise.
- **SVG drawings** (open symbol sets, clipart) are kept as cleaned vector originals. Any file that starts with markup (its first character other than whitespace is `<`), or is gzipped, is treated as a possible drawing and goes to the cleaner, so no markup reaches the platform uncleaned. A strict allow-list cleaner parses the file (UTF-8 only; gzipped SVGZ is unpacked) and writes a new, canonical one holding only what a static drawing needs:
  - **Kept:** structure and shapes (`svg`, `g`, `defs`, `symbol`, `use`, `switch`, paths and basic shapes), text (`text`, `tspan`, `textPath`, with their inline text), gradients, patterns, `clipPath`, `mask`, `marker` and the filter primitives other than `feImage`; geometry and presentation attributes, `id`, `class`, `style` and `xml:space`. An `a` link becomes a plain group.
  - **Removed:** metadata, `title` and `desc`, comments, processing instructions, the XML declaration and DOCTYPE, elements and attributes of other namespaces (editor data), scripts, event handlers (`on…`), `foreignObject`, animation elements, fonts, `feImage`, `cursor`, `color-profile`, and stray text outside text elements. `title` and `desc` go rather than serving as accessible names: apps show the raster rendition, so screen readers never reach them, and the item's own `alt` is the description the family controls.
  - **References:** `href` and `xlink:href` are kept only as same-document fragments (`#id`) on `use`, `textPath`, gradients, patterns and filters, and `url()` in attributes and styles only as `url(#id)`. An `image` is kept only when it holds a PNG, JPEG, GIF or WebP as a `data:` URL; that image is stripped like any other and written back. Every other link, URL, style sheet, font and image goes.
  - **Styles:** a `style` attribute keeps only presentation properties with safe values. A `<style>` element keeps only rules whose selectors are element names, classes and ids (with descendant and child combinators); any at-rule (`@import`, `@font-face`, `@media`), escape, or `type` other than `text/css` drops the whole element. A value may call only colour, maths and transform functions, may not hold a colon, or a slash outside a function, and `clip-path`, `mask`, `filter` and the marker properties may only be `none` or `url(#id)`.
  - **Names:** ids and classes are renamed in document order (`i0`, `c0`, …) and references rewritten, because editors fill them from layer and object names.
  - **Refused:** any entity declaration or reference other than the five predefined ones and character references (no entity is ever expanded), other encodings, a root that isn't `svg`, files or unpacked content over 8 MiB, nesting deeper than 128, more than 200,000 elements, more than 256 attributes on an element or 64 namespace declarations, and `use` references that would draw more than 1,000,000 elements, chain more than 32 deep, or form a cycle. The cleaner walks the drawing with explicit stacks, never recursion, so a deep file can't exhaust the stack.

  The core passes the platform only a cleaned drawing, marked as SVG, to draw its raster rendition (PNG); apps show the rendition, never the SVG directly. A drawing the cleaner refuses is refused, never rasterised as it is, and a platform decoder must not render as SVG any bytes the core didn't mark as a cleaned drawing. As a second line of defence, the platform renderer must still never fetch external resources (`xlink:href` or `href` to other files or URLs, CSS `url()` and `@import`, web fonts, anything over the network or from the file system). **Remaining risks:** path data, numbers, colours, font family names and drawn text are kept as written, so a crafted file could hide words there (they are drawn, so an author sees them); filters and large patterns can be slow to render, within the platform renderer's own limits.
- **Audio.** Version 1 stores button recordings and rendered speech. Imported audio files can carry location and device data (a voice memo app may name a file after the place it was recorded; phone recordings can carry GPS), so the core strips them as it strips photos, without re-encoding, by the same allow-list approach:
  - **MP4, M4A and 3GP** keep `ftyp`, `mdat`, the movie header and the sound tracks with the boxes needed to play them (track and media headers, edit lists, handlers, sound media header, self-contained data references, sample tables, and sample descriptions for AAC, Apple Lossless, MP3, Opus, FLAC and AMR with their decoder configuration). `udta`, `meta` and `uuid` boxes (iTunes tags, `©xyz` location, chapter names, XMP), `free` and `skip` boxes, `iods`, track references and every track that isn't sound (chapter text, timecode) go; creation and modification times, and handler names and manufacturer fields, are zeroed; bytes of `mdat` that no kept sample reads are zeroed; chunk offsets are rewritten for the boxes removed before the sample data. Sample groups other than AAC and Opus priming (`roll`, `prol`) go. Video tracks, fragmented files, protected entries, data in other files, a stream descriptor naming a URL, more than 1,048,576 chunks or 1,024 `mdat` boxes, and any other box or sample description are refused.
  - **MP3** keeps only the MPEG audio frames of one stream (same version, layer and sample rate), found by walking frame lengths. Where a frame should be, tags are skipped by their declared lengths (ID3v2, ID3v1, APE, Lyrics3), and the walk resumes only where two frames follow each other. ID3v1, ID3v2 (at the start, middle or end), APE and Lyrics3 tags and every other byte go. Free-format streams and files with no frame are refused.
  - **WAV** keeps the `fmt ` chunk (cut to the length its format tag defines: 16 bytes for PCM, IEEE float, A-law and mu-law, and the exact extension for WAVE_FORMAT_EXTENSIBLE, Microsoft and IMA ADPCM, GSM 6.10 and MP3; other format tags or extension sizes are refused), `fact` and `data`, and drops everything else (`LIST`/`INFO`, `bext`, `iXML`, XMP and unknown chunks, and anything after the RIFF size). RF64 and BW64, and files without one format chunk before one data chunk, are refused.
  - **Other formats** (Ogg and Opus files, FLAC files, AAC in ADTS, AMR files) aren't stripped yet.

  An imported file (any source other than the app's own recorder or speech renderer) that isn't in one of these formats, or whose structure the stripper refuses, is refused: there is no re-encode fallback for audio, so nothing unchecked is stored. As for images, the stripped file must strip again to itself with nothing removed. Files from the app's recorder (`recording`) and speech renderer (`speech`), which write no metadata, are stripped when their format allows and otherwise stored as they are; only those two paths may use these sources, and every file an author picks uses its own source so it is stripped or refused. The stored MIME type is the detected format's (`audio/mp4`, `audio/3gpp`, `audio/mpeg`, `audio/wav`). **Remaining risks:** kept boxes are copied whole, so bytes a crafted file puts after a box's defined fields (in a sample description or decoder configuration, `elst`, `smhd`, `subs`, `padb` or the kept sample groups) or in `ftyp` brands survive, as do bytes inside the coded audio itself (frame ancillary data, a Xing or LAME header's encoder name); recorders and phones don't write metadata there. Which codecs each platform plays is a separate question from stripping.
- **Approval from history.** An approval counts only if the change that set `approved` was signed by a device of an author who could publish at that change's log position. The publish step checks this from history; editing the field directly by another role doesn't count. The approval also covers only the content its author saw: the current writes of the item's `ref`, `rendition` and `thumb`, and of its rendition's and thumbnail's `ref`, must be in the approving change's causal past, or the approval is stale. Approving an item that already shows as approved writes the approval again, so a publisher can confirm an approval an editor wrote or one made stale. The AI marking can't be removed either: the item's container is inserted once, `source` is written once, by the device that adds the item, and `ai` is never written for an item that has none, so an item that was replaced with a fresh container, whose `source` was rewritten or whose `ai` was deleted blocks the publish. An editor who imports AI pixels with source "file" in the first place is a known limitation: the core can't tell where pixels came from.
- **Renditions and thumbnails** are items with `derived_from` set, and an original's rendition and thumbnail are different items. They take the original's `source`, `licence` and `personal` (and follow edits of the last two), carry no `ai` and no `alt`, and are trashed and restored with the original. A media item's content (`kind`, `mime`, `ref`, `len`, size, duration, `source`, `rendition`, `thumb`, `derived_from`) never changes after it is added; new bytes are a new item. An AI image's approval covers its renditions, which is why media references, and the media a publish refers to, name live originals only.
- Trashing a media item that a live item of another document refers to is refused, as for references inside a document (rule 2). A document's media references can be checked only against the media library, so a publish whose media library isn't known fails rather than skipping the check.
- Size limits per original: 32 MiB for images and audio, and 256 MiB for video once it is added. These protect low-end devices and the server quota and can be changed by the product.
- Cropping, fit, padding, background and animation live in each `ImageRef`, so one photo can be shown differently on two buttons.

### Calendar document

Root containers:

| Container | Type | Contents |
| --- | --- | --- |
| `meta` | Map | `type` = 2, `schema` |
| `events` | Map of Id to Event | One-off events |
| `templates` | Map of Id to Template | Week templates, such as "School week" and "Holiday week" |
| `week_plan` | Map of ISO week (`2027-W05`) to value (template Id or `"none"`) | Which template applies to a week |
| `default_template` | value: Id or null | Used for weeks not in the plan |
| `overrides` | Map of occurrence key to Override | One-off changes to template occurrences |
| `view` | Map | Calendar view settings (below) |

Loro roots are containers, so root-level values such as `default_template` live in the draft in a `values` root map, under their own names. The published state still keys them by their position in this table.

**Event**:

| # | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `date` | value: CivilDate | |
| 2 | `start` | value: CivilTime | Every item has a nominal start, used for ordering; reordering a day changes starts |
| 3 | `duration` | value: minutes | |
| 4 | `time_fixed` | value: bool | If true, Now/Next advances by the clock; otherwise on "done" |
| 5 | `title` | LocalText (Map) | |
| 6 | `image` | ImageRef or null | |
| 7 | `place` | value `{label: LocalText, image: ImageRef or null}` or null | |
| 8 | `words` | value: `[WordRef]` | Fills the activity zone |
| 9 | `model_words` | value: `[WordRef]` | "Words to model now" for partners |
| 10 | `steps` | MList of value `{id, title, image}` | A routine within the item |
| 11 | `previews` | value: `[{media: Id, caption: LocalText}]` | Literal photos shown before the event. Short videos are a later feature, with video media |
| 12 | `confirmation` | value: "confirmed" or "maybe" | Maybe items are published only if the view settings show them |
| 13 | `change` | value: Change or null | |
| 14 | `reminders` | value: `[minutes before]` | |
| 15 | `timer` | value: bool | Show a calm visual countdown |
| 16 | `source` | value `{kind: "manual" or "external", uid: string or null}` | External calendar items arrive as drafts for approval |
| - | `adult_only` | value: bool | Draft only: not shown to the communicator and never published. Still readable by every member device, including the communicator's own (see [privacy](#what-every-member-device-holds)) |
| - | `note` | value: string | Draft only, with the same caveat |
| - | `live` | value: bool | Draft only. Set at creation only when the author chooses "show now" with [live add](#publish-rules-and-calendar-live-add) on; the app never sets it otherwise |
| - | `trashed` | value: bool | Draft only |

**WordRef**: either `{page: Id, cell: Id}`, a reference to a vocabulary cell (so the activity zone shows the same word, picture and speech as its home location), or `{label: LocalText, image: ImageRef or null, speak: LocalText or null}` for a word that exists only in this event. A cell reference that the published vocabulary doesn't contain renders as nothing; an inline word's label always renders.

**Change**: `{status, note, card, announce_days, details_by}`. `status` is "new", "changed", "cancelled" or "details_soon" (a confirmed known unknown). `card` is an ImageRef or null (the app shows the familiar change symbol when null). `announce_days` is how many days ahead the countdown starts. `details_by` is a CivilDate or null. The author sets the change flag on purpose; the app suggests it when an edit touches the time, place or activity of a published item, and doesn't suggest it for typo fixes or reminder times.

**Template**: `name` (LocalText), `items` (Map of Id to TemplateItem), draft-only `trashed`. A **TemplateItem** has the Event fields 2 to 16 and, in place of `date` (key 1), `weekday` (1 to 7, Monday = 1).

**Occurrence key**: `"<template item Id in base32>@<CivilDate>"`.

**Override**: `cancelled` (key 1, bool), `patch` (key 2, a Map holding any of the Event fields 2 to 16 except `change` (13) under their field names, so concurrent edits to different fields both survive; published with the Event **#** keys), `change` (key 3, Change or null). The override's own `change` is the one place for an occurrence's change flag; a patch never carries one. Because null is never encoded, a patch entry that sets a field to null or empty for the occurrence (no picture, no words) is published in key 4, the ascending list of cleared Event field numbers, which never repeats a key of the published patch. Moving one occurrence to another date is a cancel override plus a one-off event on the new date, with change flags on both.

**View settings** (`view`): `default_view` ("now_next", "strip", "day" or "week"), `strip_len` (3 to 5), `look_ahead_days` (0 to 60), `locked` (the communicator can't widen the view), `show_maybe`, `done_display` ("tray" or "in_place"), `announce_days` (default for changes, 0 to 60), `near_minutes` (changes starting within this window need confirmation at publish, 0 to 1,440), `publish_at` (CivilTime or null: the default time for scheduled calendar publishes), `change_card_seconds` (how long a change card shows before the new item replaces Now, 0 to 600). Defaults are set by the product in chunk D8.

**Expanding a day.** For a date D: take the template from `week_plan[iso_week(D)]`, else `default_template`, else none; take its items whose weekday matches D; for each, apply the override at its occurrence key (drop it if cancelled, otherwise apply the patch); add the one-off events dated D; drop trashed items, and maybe items if `show_maybe` is off; sort by start, then by Id. Times are civil times in the profile's time zone, so a daylight-saving change never moves "9:00 swimming".

**Published window.** A calendar publish includes one-off events, overrides and week plan entries dated from 30 days before the publisher's local date onwards, plus every template. Older items stay in the draft and history. This keeps publishes bounded over years.

### Settings document

| Container | Type | Contents |
| --- | --- | --- |
| `meta` | Map | `type` = 3, `schema` |
| `profile` | Map | `name` (string), `photo` (ImageRef or null), `languages` (value: ordered `[Lang]`, first is primary), `timezone` (IANA name), `communicator_author` (AuthorId or null) |
| `presets` | Map of Id to Preset | |
| `default_preset` | value: Id | |
| `devices` | Map of DeviceKeyId (hex) to value `{preset: Id or null, label: string or null}` | Per-device choice, for example a wall display or the classroom tablet |
| `handover_preset` | value: Id or null | Used when an author's device switches into this communicator's mode |
| `team` | Map of AuthorId (hex) to value `{photo: ImageRef or null, relationship: string or null}` | For the communicator's own view of their team |
| `partner` | Map | `usage_logging` (bool, default false), `remote_modeling` ("off", "ask" or "standing"; default "ask") |

In the draft, `default_preset` and `handover_preset` live in a `values` root map, as for the calendar.

**Preset**: `name` (LocalText), and one nested Map per group, so edits to different settings merge cleanly. In published states each group is a map keyed by the field's 1-based position within its group in the table below. Defaults are starting values for chunk D8; the product may change defaults, not ranges.

| Group | Field | Type and range | Default |
| --- | --- | --- | --- |
| `touch` | `activation` | "down", "up" or "first_contact" | "up" |
| | `hold_ms` | 0 to 5,000 | 0 |
| | `repeat_ignore_ms` | 0 to 3,000 | 0 |
| | `ignore_multi_touch` | bool | false |
| `scan` | `enabled` | bool | false |
| | `style` | "auto", "step", "step_timeout" or "hold" | "auto" |
| | `pattern` | "row_col", "col_row", "linear" or "groups" | "row_col" |
| | `rate_ms` | 250 to 10,000 | 1,500 |
| | `first_pause_ms` | 0 to 10,000 | 0 |
| | `loops` | 1 to 20 | 3 |
| | `restart` | "page_start" or "current" | "page_start" |
| | `accept_on` | "press" or "release" | "press" |
| | `auditory` | bool | false |
| | `prompt_output` | "speaker" or "headphones" | "speaker" |
| `gaze` | `dwell_ms` | 100 to 5,000 | 800 |
| | `select_by` | "dwell", "switch" or "tap" | "dwell" |
| | `cursor_visible` | bool | false |
| | `rest_region` | "none", "top", "bottom", "left" or "right" | "none" |
| `display` | `label_position` | "above", "below" or "hidden" | "below" |
| | `show_images` | bool | true |
| | `text_scale_pct` | 50 to 300 | 100 |
| | `gutter_pct` | 0 to 30 | 5 |
| | `high_contrast` | bool | false |
| | `colour_scheme` | "inherit" or a scheme | "inherit" |
| | `message_bar` | "shown" or "hidden" | "shown" |
| | `symbols_in_bar` | bool | true |
| | `word_on_select` | bool | false |
| `speech` | `speak_on_select` | bool | true |
| | `clear_after_speak` | bool | false |
| | `auditory_fishing` | bool | false |
| `navigation` | `auto_return` | "inherit", "home" or "stay" | "inherit" |
| | `swipe_paging` | bool | false |
| `feedback` | `click_sound` | bool | false |
| | `highlight` | bool | true |

**Resolution order** for settings that exist at several levels, such as auto-return: cell action mode, then page, then preset, then board. The preset for a device is `devices[key id].preset`, else `handover_preset` in handover mode, else `default_preset`.

### Voice document

| Container | Type | Contents |
| --- | --- | --- |
| `meta` | Map | `type` = 4, `schema` |
| `voices` | Map of Lang to value VoiceChoice | VoiceChoice: `{engine: "bundled" or "system", voice, version, rate_pct, pitch_pct, volume_pct}`; percentages 25 to 400, default 100 |
| `prompt_voice` | value: VoiceChoice or null | A separate voice for scanning prompts and auditory fishing |
| `pronunciations` | Map of Id to value `{lang, written, spoken, whole_word, case_sensitive}` | `spoken` is a respelling the engine reads |
| `renders` | Map of render key (hex) to value `{media: Id}` | Rendered speech audio, so a button sounds identical everywhere |

In the draft, `prompt_voice` lives in a `values` root map, as for the calendar.

**Render key**: `SHA-256("bello/render/v1" || 0x00 || enc([VoiceChoice, lang, speech text]))`, with VoiceChoice encoded as a map keyed 1 to 6 in the order above, and the speech text being the text after pronunciation substitutions. Changing one pronunciation therefore invalidates only the renders whose text it affects.

**Who decides the audio.** A voice publish includes a render only if the change that wrote its `renders` entry was signed by a device of an author who could publish at that change's position. The publishing device renders, before sealing, every missing or untrusted render that the published vocabulary needs. So an editor without publish rights can't change what the communicator hears. Communicator devices render locally whatever is missing from the published index. Recordings on cells (`audio`) are ordinary content that the publisher sees and hears in the summary.

### Local-only state

Some state never syncs in version 1, because communicator devices are device-only members and can't write (encryption open question 2), or because it is private to one device:

- the message bar's contents, undo after Clear, and "hold that thought";
- calendar items marked done on that device, with their times;
- quick settings changed on the communicator's device, kept as local overrides of the published preset. An override is cleared when a settings publish changes that same field of the preset the device uses, or when an adult clears it on the device;
- which spaces are marked handover-ready, and the media cache;
- in-session undo stacks.

When a writable communicator kind is added, done marks and favourites become a sixth document written by communicator devices.

### What every member device holds

The encryption design lets every member read everything in the space, drafts included. So adult-only calendar items and author notes ("dentist on Tuesday, tell Sam on Monday") are readable by any member device's storage, including the communicator's own tablet or a shared classroom tablet. To limit exposure, communicator devices fetch the calendar's change envelopes only while live add is on, and otherwise hold only publishes. The authoring UI says "not shown to Sam", never "private" or "hidden".

## Envelopes and the CRDT

### Change payload

The plaintext of a kind 1 envelope:

```
ChangePayload = {
  1: 1,                 ; payload version
  2: uint,              ; document type code, must match the directory
  3: [1*256 uint],      ; sessions whose peer ids the updates use, strictly ascending
  4: bstr,              ; Loro updates: ExportMode::UpdatesInRange over the sender's own spans
}
```

A device seals, at upload time, every local change of that document it hasn't yet sealed, in one or more envelopes (chunk D4's `outbox`):

- **Sessions** are strictly ascending, at most 256, and exactly the sessions whose peers the updates write under. A device with more unsealed sessions splits them over several envelopes. Decoding is strict in the order of the data model wire format's section 9 (profile, unknown keys, then each field). A payload holding more data items than one with 256 sessions can (265 items, map keys included) fails first, with the profile error `too-many-items`, before any key is looked at, so the cap bounds the decoder's work; a version other than 1 or a type code outside 1 to 5 is `bad-enum`, an empty list `empty-list`, and sessions out of order or repeated `unsorted-collection` or `duplicate-collection-key`.
- **Whole commits.** Loro stores a commit as one or more consecutive changes with the same commit message, and the core disables change merging, so a run of consecutive own changes with one message is one commit or several identical actions in a row. An envelope carries whole runs. Only a run larger than 3 MiB on its own, which takes several identical actions of about 1 MiB each in a row, is split between changes.
- **Size.** Each payload's updates are at most 3 MiB, so the padded, sealed envelope stays under 4 MiB.
- **Persistence.** The device persists the sealed version vector together with the envelope's plaintext and device seq, atomically, before upload. A crash therefore never seals a span twice under different device seqs, which receivers would treat as equivocation (check 4), and a re-seal after a stale-epoch rejection reuses the same plaintext.

### Peer binding and attribution

Each device writes to a document under peer ids derived from its own key:

```
peer = u64 from the first 8 bytes, big-endian, of
       SHA-256("bello/crdt-peer/v1" || 0x00 || space id || document id || sender device id || u64(session))
```

`session` is a counter the device keeps for each document. The device reuses its current session while its local store shows a clean shutdown and moves to the next value, persisted before the first commit, after an unclean shutdown or whenever the local store can't prove continuity. Loro warns that two concurrent writers must never share a peer id; one local store per device, commits persisted before export, and a new session after any doubt guarantee that. Sessions stay few (typically one per document per device for years), which keeps version vectors small: in chunk D2's benchmark, 10 devices with 5 sessions each (51 peers) added 39 KiB to the 1.7 MiB snapshot of the 5,000-cell fixture, including their edits. Loro reserves `u64::MAX` and uses `u64::MAX - 2` internally; Bello treats the top 256 values (`u64::MAX - 255` and above) as reserved. A device whose derived peer for a session would be reserved skips to the next session, and a receiver treats a change payload that lists such a session as failing check 2 below.

Only one process writes a space's local store: it holds an exclusive lock on a `write.lock` file in the store's directory for as long as it is open. Each document's session record (the session number and whether it was shut down cleanly) is written durably, by writing a temporary file, syncing it and renaming it, before the session's first commit. A missing record starts at session 0; a record that can't be read stops writing until the store is recovered, because the device can no longer prove which sessions it used.

On receipt, after the envelope layer has accepted the envelope and decrypted it, the core checks:

1. The payload decodes strictly and its document type matches the directory entry for the envelope's document id.
2. **Peers, verified by import.** Every listed session's peer, derived from the sender's device id, must not be reserved, and the update blob's metadata (`decode_import_blob_meta`) must show spans on exactly those peers. The envelope is imported only once every dependency its metadata lists is in the document (otherwise it is held); then the operation log's version vector must have grown only on those peers (and the receiving device's own, whose parked changes may apply) and must cover every span. **Undeclared dependencies.** The metadata doesn't list a dependency on one of the blob's own peers at or beyond that peer's span end, or inside a hole in the span. A blob with such a dependency is quarantined: after importing it, every change in its spans is read (`get_change`), and a dependency on one of its own peers at or beyond that peer's span end fails the check; a span not fully imported although every listed dependency is present (a hole) fails it too. Whether the missing change happens to be present already then makes no difference, so the outcome doesn't depend on arrival order. Honest blobs never have such a dependency: a device seals its own spans from where it last sealed, session by session.
   Chunk D4 measured the scratch copy (`benches/changes.rs`, 5,000-cell fixture, release build on a development laptop, three runs): a `LoroDoc::fork` of the whole document takes 1.8 to 3 ms, so checking one relabel envelope in a copy takes 3.5 to 6 ms against under 0.1 ms in the working copy, and the copy grows with the document. A rebuild from all 317 envelopes of the fixture's history takes 50 to 130 ms, no more than importing them unchecked, and the cost grows about linearly with the number of envelopes (two devices taking turns over 4,000 small envelopes: about 60 ms to add them all, 30 ms to rebuild). A low-end Android tablet is several times slower; that measurement is left for the device benchmarks before release. The core therefore uses the fallback by default: it imports the importable envelopes into the working copy one at a time in dependency order, runs checks 2, 5 and 6 on each, and rebuilds the document if any fails. A failure needs an authenticated member device sending hostile content, and the envelope then stays quarantined. The scratch copy remains available (one copy per batch, not per envelope) for callers that prefer never to touch the working copy.
3. **Lamport values.** Loro recomputes every imported change's Lamport value from its dependencies ([confirmed in chunk D4](#loro-details-confirmed-in-chunks-d2-and-d4), item 9), so a writer can't win every last-writer-wins contest with a huge value or overflow later commits, and no check is needed.
4. **No conflicting overlap.** Two envelopes whose spans overlap on any peer are both quarantined as **equivocation** and admins are alerted, as for device sequence numbers, unless their update blobs are byte-identical: then the later one in `(sender device id, device seq, envelope hash)` order is a duplicate and is dropped. Honest devices never seal a span twice (see [change payload](#change-payload), persistence), so there is no honest overlap to compare by content; Loro silently drops duplicate ids on import, which is why overlap is checked before importing. Spans come from each blob's metadata, so a blob with a hole inside its span overlaps the envelope that fills the hole.
5. **Hostile input.** Any Loro error while decoding or importing quarantines the envelope; for a pinned Loro version and the build settings above ([item 11](#loro-details-confirmed-in-chunks-d2-and-d4)) this is deterministic. Catching panics (`catch_unwind`) is a safety net, not a check: a panic is a Loro bug, whether one happens can depend on the Loro version and build profile, and the envelope is then quarantined on that device only until the bug is fixed. A document Loro panicked on is never used again: the core rebuilds it, restoring the device's own unaccepted changes from a copy taken before the import.
6. **Roots.** Every root container the imported operations touch is a schema root of kind map ([item 8](#loro-details-confirmed-in-chunks-d2-and-d4)).

An envelope failing checks 1 to 6 is quarantined. The checks depend only on the envelope, its causal past and the other envelopes' spans, so every device with the same accepted set reaches the same result, whatever order envelopes arrived in. A failure found while importing (checks 2, 5 and 6) is remembered, and counts while the envelope could be imported: a device that never held the envelope's dependencies couldn't have found it, and holds the envelope instead.

So every change is attributed to a device by its peer, and to an author through the log at the envelope's position, with the envelope's signature as proof. Devices show attributions from signed change envelopes as certain.

### Building a document from accepted envelopes

The envelope layer decides which envelopes are accepted (authorisation by log position, cuts, equivocation). The data model turns an accepted set into a document:

- **Routing.** `bello-log`'s `accept::evaluate` gives the accepted set; each accepted change envelope goes to its document through the directory, and an envelope for a document id outside it is ignored and reported. Change envelopes the envelope layer quarantined go along without their plaintext, so what depends on them can be classified (below).
- **Additions** are imported incrementally into the working copy, one envelope at a time in dependency order (a topological sort over the spans envelopes provide), once their dependencies are present, so each check applies to exactly one envelope. The CRDT gives the same state in any order. Cost stays close to linear in the number of envelopes: envelopes in the document are not revisited, and overlaps and dependencies are found through per-peer span indexes.
- **Removals** (a newly learned cut, a new quarantine, an equivocation) trigger a rebuild of that document: an empty `LoroDoc`, then every accepted change envelope that passes the checks, in `(sender device id, device seq)` order so logs are reproducible, then the device's own changes that no accepted envelope covers yet. Own changes come back only while they are unsealed, or sealed and awaiting acceptance: once one of the device's own envelopes is quarantined or dependent-quarantined (a cut, for example), its spans are left out of the draft, as for anyone's, and re-apply is offered from the device's local copy of its plaintext. The replica keeps the device's own changes whose dependency is gone (they wait inside Loro until it returns) as their own update bytes, re-imports them on every rebuild, and drops them once they are in the document. Which spans each sealed own envelope covers comes from the outbox's record of what it sealed (persisted with local storage, chunk D12).
- After either, envelopes whose dependencies are still missing are classified as below. They never enter the working copy, so Loro's own pending set holds only the device's orphaned own changes.

### Holds and quarantine

- An envelope with pending changes is **dependent-quarantined** if any dependency of its changes, directly or through other pending envelopes, lies inside a quarantined or dependent-quarantined envelope's span. Otherwise it is **held** until its dependencies arrive. The core reads an envelope's dependency ids from its update blob's metadata before importing it ([item 10](#loro-details-confirmed-in-chunks-d2-and-d4)).
- An envelope the envelope layer quarantined (a cut, a permission, or device-seq equivocation) has no readable span. It is taken to cover every change on its sender's peers that no readable, unquarantined envelope covers: the peers its sender's readable envelopes list, and those of the sender's first 64 sessions. A dependency on a later session of such a device leaves its dependents held rather than dependent-quarantined, which hides them just the same.
- Held and quarantined changes are never shown in the draft or included in a publish.
- For quarantined work, the app offers each affected author "re-apply my changes": the core forks the document with the author's quarantined envelopes included (only envelopes sent by that author's devices; work that waits on an envelope that isn't quarantined is refused, since it may still apply), with the quarantined envelopes they depend on (the first in canonical order where equivocating envelopes hold the same change), reads from their operations which items they touched, and the document's draft copies those items from the fork and commits the difference as one `changes.reapply` action, attributed to the author's current device and checked like any action (including layout confirmation). For the vocabulary, an item is a page's or zone's own fields, a cell, or the board; a page or zone the draft lacks comes over whole. For the media library, a new item comes over whole and an existing one only in its editable fields, and an AI approval is not re-applied: the author approves again, so the approval is their device's own write. The calendar, settings and voice drafts (chunks D8 and D9) add theirs.

### Snapshots

A snapshot is a cache that lets a newly paired author device start work without importing every change first.

```
SnapshotPayload = {
  1: 1,                 ; payload version
  2: uint,              ; document type code
  3: 1 / 2,             ; mode: 1 full (ExportMode::Snapshot), 2 shallow (ExportMode::ShallowSnapshot at the covered frontiers)
  4: bstr,              ; Loro snapshot
  5: [+ [uint, uint]],  ; covered version vector: [peer, counter end], ascending by peer
  6: bstr .size 32,     ; state hash
}
```

- **Who.** Only devices with write rights for the whole document at their log position: admins and editors, never viewers or device-only members. In version 1 every writer can write every document; if per-document write restrictions are added later, only devices allowed to write the whole document may snapshot it.
- **When.** After 1,000 change envelopes since the last snapshot of the document, at most once a day per device. Duplicates are harmless.
- **What.** Only changes from envelopes the snapshotting device has accepted; never held changes. A full snapshot is used when it fits the [size limit](#envelope-sizes); otherwise a shallow one, since history is available from the change envelopes anyway.
- **Using one.** A joining device imports the snapshot and shows the state at once, with every attribution marked "from a snapshot made by Alex". In the background it fetches the covered change envelopes, runs them through the envelope layer and rebuilds from the accepted set. If every covered envelope was accepted and the rebuild's version vector or state hash differs, the snapshot is false: the device discards it and alerts admins. If the device rejected some covered envelopes (for example because it knows a cut the snapshot's maker didn't), a difference is expected: it discards the snapshot quietly.
- **Never decisive.** Acceptance is always decided from change envelopes. The server keeps every change envelope for the life of the space, so the audit trail is complete.
- **Local compaction.** A device may keep its working copy as a shallow snapshot and drop old envelopes from local storage when space is short, fetching them again from the server for a rebuild or a history view. It must keep history back to the oldest write that is a head of an [unresolved conflict](#conflicts).

### Envelope sizes

The wire format limits an encoded envelope to 4 MiB. Estimates for the test fixtures (a 5,000-cell board set over 120 pages, a year of calendar, 2,000 media items), with chunk D2's measurements of the vocabulary fixture below the table:

| Item | Estimate | Rule that keeps it under the limit |
| --- | --- | --- |
| A typical change envelope | A few KiB | None needed |
| A large action (copy in, library adoption, import) | Up to several MiB of updates | Split into commits of at most 1 MiB each (one action record in parts); each envelope carries whole commits up to 3 MiB |
| Full snapshot of the vocabulary with history | 1 to 4 MiB | Falls back to a shallow snapshot when the full one would exceed 3.5 MiB |
| Vocabulary publish: state (zstd) plus 2,000 media records | About 150 KiB plus 250 KiB | A publish whose padded payload would exceed 4 MiB is refused with an explanation; the fixture leaves about ten times headroom |

Chunk D5 measured the vocabulary fixture's published state (`crates/bello-model/tests/publish_state.rs`): 489 KiB encoded and about 175,000 CBOR items, 254 KiB after compression with `ruzstd`'s fastest level. Random Ids don't compress, so the state only halves; with 2,000 media records of about 120 bytes each, the fixture's publish is about 0.5 MiB, well within the 4 MiB limit.

Chunk D3 measured the media fixture (`large_imports_split_and_stay_valid` in `crates/bello-model/tests/media_draft.rs`): 2,000 items (800 images, each with a thumbnail, half with renditions) added as one action take 5 commits, 375 KiB of updates (under 200 bytes an item), and a 444 KiB full snapshot. Records of large actions leave their items out (see [how the core uses Loro](#how-the-core-uses-loro)): listing every Id made the fixture's updates several times larger, and trashing 800 images now takes well under 200 KiB.

Chunk D2 measured the vocabulary fixture (`cargo bench -p bello-model --bench vocab`): a typical action's updates are about 170 bytes (a relabel, a hide, a move) and a new 42-cell page about 7.4 KiB; creating the whole fixture as one action took 17 commits of 16 to 53 KiB each; all updates together are 857 KiB, the full snapshot 1.7 MiB and a state-only snapshot 1.2 MiB. The split uses an upper bound on each item's encoded size that counts every string, with generous overheads, plus the commit message once per 4 KiB, because Loro repeats it in each stored change. A part closes at 256 KiB of that bound, and a single item whose bound exceeds 1 MiB refuses the action before anything is written. Calendar, media and publish sizes are measured by the chunks that build them.

This design therefore keeps the 4 MiB limit. If chunk D2's measurements show publishes above 1 MiB for the fixture, the limit is revisited in the wire format before encryption chunk 4 is built.

## Drafts, publishing and versions

### Draft and published state

```mermaid
flowchart LR
    A[Alex edits on a phone] --> D[(Shared draft<br/>Loro document)]
    R[Ms Rivera edits on a laptop] --> D
    D -->|publish: validate, summarise,<br/>confirm layout changes| P[Publish envelope<br/>complete published state]
    P --> CD[Sam's tablet]
    P --> WD[Wall display]
    P --> HO[Alex's phone in handover mode]
    P -.->|roll back: a new publish<br/>with an earlier state| P
```

- **The draft** is the Loro document for a type. Every writer edits the same draft, and every member can read it, as the encryption design requires. Drafts are marked in the UI by a dashed edge and a word tag.
- **The published state** is the state in the latest accepted publish of that document, a plain CBOR structure.
- **Pending changes** are the item-level difference between the draft and the latest published state, attributed through the draft's history, plus every open conflict, even one whose current value equals the published one. Partial publishes, rollbacks and concurrent publishes all fall out of this state-based definition.

Per-author branches were rejected. Selectively merging one author's CRDT changes into another state is not something either library supports cleanly, branches would double the places conflicts arise, and they would hide work the encryption design already lets the whole team read. The UI groups pending changes by author instead.

### Publish payload

The plaintext of a kind 3 envelope:

```
PublishPayload = {
  1: 1,                    ; payload version
  2: uint,                 ; document type code
  3: [uint, uint],         ; schema [major, minor] of the state
  4: [+ [uint, uint]],     ; source version vector of the draft: [peer, counter end], ascending by peer
  5: bool,                 ; partial publish
  ? 6: tstr,               ; version name, for example "Swimming words"
  ? 7: tstr,               ; note to the team
  8: time,                 ; claimed time (publisher's clock; display only)
  ? 9: [tstr, tstr],       ; effective at: [CivilDate, CivilTime] in the profile time zone
  ? 10: bstr .size 32,     ; base: envelope hash of the publish this was computed against
  ? 11: bstr .size 32,     ; rollback of: envelope hash of the publish whose state this restores
  ? 12: PublishGroup,
  13: bstr,                ; state: deterministic CBOR of the type's published state, zstd-compressed
  ? 14: [+ MediaRecord],   ; every media item the state references, including renditions and thumbnails, ascending by media Id
  ? 15: [+ SummaryItem],   ; change summary against the base
  ? 16: [+ bstr .size 16], ; ids of live-added events this publish absorbs (calendar only), ascending
}

PublishGroup = { 1: bstr .size 16, 2: [+ document-id] }   ; group id, member document ids, ascending

MediaRecord = {
  1: bstr .size 16,        ; media Id
  2: MediaRef,             ; wire format section 7: key, content address, padded length
  3: tstr,                 ; mime
  ? 4: uint, ? 5: uint,    ; width, height
  ? 6: uint,               ; duration in milliseconds
  ? 7: bstr .size 16,      ; rendition Id
  ? 8: bstr .size 16,      ; thumbnail Id
}

SummaryItem = {
  1: uint,                 ; item type: 1 page, 2 cell, 3 zone, 4 event, 5 template item, 6 override, 7 setting, 8 voice entry, 9 grid size
  2: [+ (bstr .size 16 / tstr)],  ; path: Ids, or text keys for settings and voice fields, for example [page, cell] or [preset, "touch", "hold_ms"]
  3: uint,                 ; change: 1 added, 2 changed, 3 moved, 4 hidden, 5 shown, 6 removed, 7 appearance
  ? 4: bstr,               ; "before": the item's CBOR in the base, for calendar items with a change flag
}
```

Each type's published state is the entity tables above, encoded as [described](#encoding-published-states-and-hashes), without draft-only fields. Trashed items, unplaced cells, unsettled suggestions, adult-only events, author notes and the authors' navigation aids (page list, library links and "used by" labels) are left out. Hidden and reserved cells are included, because the communicator's device needs their positions. Compression (zstd, with the pinned pure-Rust `ruzstd` crate at its fastest level, about zstd level 1; the output needn't be deterministic, because the envelope is signed as sent) happens before the envelope layer pads and encrypts; publish payloads are written by authors only, so compression side channels do not arise. A receiver decompresses field 13 to at most 8 MiB and decodes the state within 2^20 data items, and the publisher refuses a state over either bound ([data model wire format, section 9.5](data-model-wire-format.md#95-publish-payloads)).

The communicator's device needs nothing from the draft or the media library to render a publish.

**Counters and ordering.** Publish counters and ordering are per document id: a publishing device sets the counter to one more than the highest counter it has seen among publishes of the same document naming the same log position (encryption design; [wire format section 6.3](encryption-wire-format.md#63-envelope-hash-and-publish-ordering)).

### Publishing

An author who can publish chooses what to publish; the core then:

1. **Validates** the resulting state against every [invariant](#validation-rules-and-invariants). Publishing is blocked while any is broken or any unresolved conflict touches a selected item.
2. **Summarises** the difference from the base publish: added, changed, moved, hidden, shown, removed, appearance changes (picture or colour) and grid size changes.
3. **Asks for confirmations** as the [stable core rules](#moves-and-the-stable-core) require, and for calendar changes that touch the current or next item or start within `near_minutes` (these also get a change card).
4. **Seals** one publish envelope per document, with a publish group when several documents are published together.

A **partial publish** takes selected items from the draft and everything else from the base publish. The core adds what the selection depends on and shows it before sealing: new pages that selected links point to, media the selection uses, and cells whose positions the selection vacates or fills (a cell moving into a spot another unselected cell is leaving). What remains stays pending.

A **publish group** makes a multi-document publish atomic: a device applies the members together. A member counts as satisfied when the device holds it, accepted, or when that document already displays a publish ordered higher than the member. A group whose member is quarantined or never arrives is not applied, and admins are told.

**Every publish waits for a pause.** A communicator device applies a newly effective publish only after 30 seconds with no selection, so the screen never changes mid-message. Publishes that arrive during the wait collapse into the highest-ordered one, so concurrent publishes don't flicker.

A **scheduled publish** sets `effective_at`, and devices hold it until their clock passes that time (and then the pause above). The state is fixed when it is sealed; edits made afterwards stay pending. While a scheduled publish is waiting:

- an immediate publish is computed as a partial publish over the currently effective state, so tonight's typo fix doesn't reveal tomorrow's changes;
- the publishing device then re-seals the scheduled publish, with the immediate publish's items applied to it, with a higher counter and the same `effective_at`, so it still takes effect at its time and keeps the fix. Rendering always picks the highest-ordered effective publish.

**Concurrent publishes.** If Alex and Dr Lee publish at the same time, the encryption design's ordering picks one for every device. The other publisher's app shows that their publish was superseded and which of their changes are still pending (the state-based difference), ready to publish again.

### Versions and rollback

- Every publish is a **version**, with an optional name and note. The version list of a document is its accepted publishes in publish order.
- **Roll back to a version:** a new publish whose state is that version's state (with `rollback_of` set), revalidated against the current schema. Its media blobs are still stored, because blobs are kept for the life of the space in version 1. Rollback never rewrites history. A calendar rollback still includes live-added events covered by its source version vector, as every calendar publish does.
- **Revert one publish P:** a new publish in which every item P changed takes its value from P's base publish state (field 10), and every other item keeps its current published value. Items changed again since P are listed as conflicts for the author to settle.
- **Bring the draft back to a version:** an optional follow-up that writes, as one attributed change, the values needed to make the draft match the chosen state. Without it, the later draft edits remain pending.

### Publish rules and calendar live add

The default rule, from the encryption design, is that only kind 3 envelopes reach the communicator's screen. Version 1 defines one exception, **calendar live add**, a field of `PublishRules` in the space settings. It is off by default and only an admin can turn it on. Editing it is part of chunk D8.

A change envelope to the calendar document is **live-eligible** if all of these hold:

1. The space settings in effect at the envelope's log position have live add on. (The signer's write permission at that position is already checked by the envelope layer.)
2. Every operation in it inserts a new key into `events` and sets fields of the events it creates, and nothing else: no edits to existing events, no overrides, no template or week plan changes, no change flags.
3. **The author chose it.** Each created event has `live` set to true in the same envelope, `adult_only` unset or false, `trashed` unset or false, and `source.kind` "manual". So an adult-only event, an event kept as a draft for review, and an event suggested from an external calendar are never eligible, whatever the setting.
4. Each created event's Id is absent from the document at the envelope's causal past (read with `fork_at` at its dependencies) and from every accepted calendar publish. This stops an editor overwriting an existing event through last-writer-wins while passing rule 2.
5. Each event's `date` is after the date of the change's claimed time in the profile's time zone. Changes to today always need a deliberate publish.
6. The event has no `previews`; `image`, `place.image` and inline word images, if present, name media items whose records are in the latest accepted vocabulary or calendar publish.

Eligibility is computed from the operations (`export_json_updates` over the envelope's spans), never from the action record, so it is deterministic. The author's app seals each live add in an envelope of its own.

**Display.** A communicator device shows a live-added event, read as it stood at the end of its envelope, when:

- live add is on both at the envelope's position and at the device's latest verified log head, so an admin who turns it off stops live adds at once, even ones that name an older position; and
- no later calendar publish absorbs it (lists its Id in field 16); and
- it passes the same filters as day expansion and publishing: a maybe event shows only if the published `show_maybe` is on, and only events within the published window count.

Images whose records the device doesn't hold render as the label alone, WordRefs resolve against the published vocabulary, and the calendar invariants (rule 14) are checked at display time; an event that fails them isn't shown.

**Absorption.** Every calendar publish, partial publishes and rollbacks included, absorbs every live-eligible event whose envelope lies within its source version vector: it includes the event in its current draft state and lists its Id in field 16. An event trashed in the draft, or since made adult-only or a hidden maybe, is left out and gets a "removed" summary item, so the change is visible to the team and the communicator gets a cancellation rather than a silent disappearance. Because eligibility and display apply the same filters, an event that was shown live is left out by a publish only through an author's later edit.

### What a communicator device renders

For each document, the device renders:

1. the **highest-ordered accepted publish** whose `effective_at` has passed and whose group, if any, is satisfied, applied after the pause, never moving to a lower-ordered one (encryption design);
2. for the calendar, plus live-added events as above;
3. combined with local-only state: message bar, done marks and local quick-setting overrides.

If the latest publish has a schema version the app doesn't support, the device keeps rendering the last publish it can decode and tells adults that an update is needed. A publish whose state fails to decode or breaks a structural invariant is treated as invalid content: it is kept, not shown, and admins are alerted. A missing media blob renders the label without the picture until the blob arrives.

Author devices in handover mode run exactly the same function, so a child sees the same board on a parent's phone as on their own tablet.

## Concurrency and conflicts

### Merge behaviour by value type

| Value | Merge behaviour |
| --- | --- |
| Field holding a plain value (label in one language, state, rectangle, image reference, action list) | Last writer wins by Lamport timestamp, then peer id. Concurrent different writes are a field conflict, surfaced until resolved |
| LocalText, override patches, preset groups | Each key merges separately |
| Maps keyed by Id (pages, cells, events) | Concurrent additions never collide, because Ids are random |
| Movable lists (routine steps, the authors' page list) | Concurrent moves of the same item: one wins, no duplicates. Concurrent inserts: both kept |
| Trash flag against other edits | Both apply: the item is trashed and carries the edits. Surfaced as a conflict |

### Conflicts

Conflicts are a pure function of the draft's full history, so every device shows the same list.

**Field conflicts.** For every map key (container and key), the **heads** are the writes to that key that no other write to that key causally follows, over the whole history. Two or more heads with different values form a field conflict. The core keeps a persisted **heads index**, updated from each accepted envelope's operations (`export_json_updates` over its spans) and rebuilt with the document. This catches the cases a scan since the last publish would miss: Alex's write was published, then Ms Rivera's concurrent offline write arrives; both are heads, so the conflict shows even though last-writer-wins kept Alex's value and the draft equals the published state. Partial publishes and rollbacks don't hide conflicts either, because the index doesn't depend on publishes.

A conflict ends when a write to the key causally follows all its heads. So resolving always writes a new value, even "keep theirs" when theirs already won.

**Semantic conflicts.** After each merge the core checks the merged draft against the invariants that concurrency can break.

| Conflict | Example | Choices shown | Notes |
| --- | --- | --- | --- |
| Same field, different values | Alex relabels "drink" as "juice"; Ms Rivera, offline, relabels it "water" | Keep mine, keep theirs | "Use both" is offered for list fields such as an event's `words` or `previews`: the union, mine first |
| Two cells in one position | Both add a word to the same empty cell | Use both, keep mine, keep theirs | Use both: the author picks an empty position for the newer cell, or confirms a move if both cells are established. Keep one: the other becomes unplaced, not deleted; unplacing an established cell needs publish confirmation |
| Concurrent moves of one cell | Both move "park" to different places | Keep mine, keep theirs | The rectangle is atomic, so the result is always one person's choice |
| Cell outside the grid | Alex shrinks a page's grid while Ms Rivera adds a word in the last column | Grow the grid back, unplace the cell | |
| Edit against delete | Dr Lee trashes a page that Alex just added words to | Restore with the edits, keep deleted | |
| Link to a trashed page | A folder button points to a page trashed concurrently | Restore the page, remove the link | Blocks publishing the link |
| Cell overlaps a zone | A zone is placed over cells added concurrently | Move the zone back, unplace the cells | |
| Possible duplicate | Two authors add "swimming" at 16:00 on the same day | Keep both, keep one | A hint, not blocking |

When the person resolving is neither author, the UI shows names in place of "mine" and "theirs". Any writer can resolve a conflict; the resolution is an attributed change with the action `conflict.resolve`.

### Moves and the stable core

A learned word never moves except by an explicit author action. Every button is treated the same, whatever its `origin` (starter, import, copy or library) or none. Authors can change, move, hide or trash any button, and no button moves, reorders or hides on the communicator's screen on its own: imports, suggestions, template updates, adoptions and merges never change an established button's position without a person confirming it (rules 1 to 3 below). The **stable core** is the set of established cells, defined only by what has been published, never by where a cell came from. An **established** cell is one that is visible or hidden in the latest accepted publish, that is, a button whose position the latest publish already fixes on the communicator's screen, hidden ones included. Its **on-screen positions** are its absolute rectangles on every page where it appears, as the [render model](#render-model) computes them: a page cell on its page, a zone cell on every page that places the zone.

1. **At the write.** The only Rust core operations that change an established cell's on-screen positions are explicit layout actions with a confirmation from the UI, which offers hide or an empty cell first: `move_cell`, moving, resizing or removing a zone on a page, editing a shared zone's cell rectangles, and changing a page's grid size (which rescales every cell on it; the confirmation names the page). Imports, AI suggestions, template updates, library adoptions, conflict resolutions and merges never call them: AI suggestions go only into empty positions, and "use both" places only the newer, unestablished cell unless the author confirms a move.
   Chunk D2 implements this rule as a comparison of on-screen positions before and after every action. A non-layout action may not change any established position. A layout action that changes some returns the **layout impact**: each `(cell, page)` position it would change, with the placement before and after (none if the cell leaves the page), and each page it would rescale, with the grid size before and after. The UI shows it and calls the action again with the same impact to confirm. Because the impact names the exact result, a confirmation never covers a different destination or size, nor a state that a merge changed in between; either asks again. Placing a zone on another page and resizing a zone change no established position, so they need no confirmation; growing a grid rescales its page as shrinking does. Trashing and hiding are not layout actions at the write, so trashing any button, established or not, asks nothing extra while editing; the publisher confirms trashing an established cell (rule 3 below), and the publish summary lists every removal.
2. **In the merge.** Rectangles and zone placements are atomic, so a merge can't create a position nobody chose. A grid can't shrink past a placed cell; a merge that produces that state is a conflict.
3. **At publish.** The core compares on-screen positions between the base publish and the new state. Every established cell whose position on any page changed, or that no longer appears on a page where it appeared (unplaced, or its zone removed from the page), needs its own confirmation from the publisher ("Sam knows where 'more' is; move it anyway?"), however the change arose. A zone edit lists every affected page, and a grid size change gets one confirmation naming the page. Trashing an established cell is confirmed the same way. Nothing moves or disappears on the communicator's screen without a person confirming it.

Moves and edits to different fields of the same cell merge: a cell moved by one author and relabelled by another ends up moved and relabelled, with no conflict.

## History and undo

- **Attributed history.** Each document's history is its list of changes: who (device and author), when (claimed time), what (operations) and why (the action record and its note). It can be filtered by item, and publishes appear in it as milestones.
- **In-session undo and redo** use Loro's `UndoManager`, which undoes only this device's own changes, as new changes.
- **Revert one change.** For each field the change wrote, the core restores the value it had just before the change (read with `fork_at` at the change's dependencies), if the field still holds the change's value; fields changed again since are listed as conflicts. Items the change created are trashed; items it trashed are restored.
- **Revert a publish and roll back** are described under [versions and rollback](#versions-and-rollback).
- **Recently hidden** lists cells hidden in the last 90 days, for quick re-showing. Hidden is a state, so hidden cells stay in place indefinitely.
- **Recently deleted** lists trashed items for 90 days. After that, any writer device purges them from the draft as an attributed `purge` change; they remain restorable from history by reverting the change that trashed them. Ninety days covers a school term; a per-space setting may follow later. Ages come from claimed change times, which is acceptable because retention is a display policy, not a security property.
- **Retention.** The server keeps every envelope and every media blob for the life of the space in version 1 ([decisions](#decisions-on-open-questions)).
- **Partner actions** (modeling selections) are never recorded.

## Sharing

### Copy

A copy needs one device that is a member of both spaces, such as Dr Lee's laptop, which works with Sam's family and another family.

1. **Choose.** The author picks pages, zones, or calendar templates and events. The core lists pages reachable through link cells; the author includes them or lets those links become plain words. No broken link is saved.
2. **Re-identify.** Every page, cell, zone and event gets a new Id; links and WordRefs are rewritten through the mapping.
3. **Media.** For each personal media item, the author chooses once per copy: keep all, replace with symbols, or leave the picture blank. Kept and non-personal media are decrypted from the source, stripped of metadata, and, as the encryption design requires, re-encrypted with fresh keys in the target space under new media Ids, with `source` and `licence` carried over.
4. **Provenance.** Each copied page, cell and zone gets `origin = {kind: "copy", label, source_id: <source Id>, licence: <carried>}`. `label` defaults to the source page name, and the author can edit it before saving, because a page name can carry personal details. No source space id is stored.
5. **Land as a draft** in the target, as one `copy.in` action (in parts if large). Nothing is published.

Copies are independent from then on. Cross-household copies where nobody is in both spaces use [public export](#public-export) and import, or a library space. A whole-space copy (every page, zone, calendar item, setting and voice entry) is the same procedure and is what encryption chunk 10 uses to start a new space from a local copy.

### Link: library spaces

A **link** keeps pages in step between communicators, for example a family board used by Robin and Casey. It follows the encryption design's constraint directly:

- The shared pages live in a **library space** with its own membership log, keys and admins. Its membership is managed by its own admins and never derived from Robin's or Casey's spaces.
- Each communicator space **adopts** a library publish by copying its page states into its own vocabulary draft, re-encrypting media with fresh keys.
- **Stable local Ids.** Every adopted page, cell, zone and media item gets a local Id derived from the link and the library Id: `first 16 bytes of SHA-256("bello/link-id/v1" || 0x00 || link Id || library Id)`. The same library cell therefore keeps the same local Id across every adoption, so it stays established and its moves are caught by publish confirmation. Adoption is the one way an established cell's position can change without a layout action in the communicator's own draft, so for adopted pages the publish confirmation is the only check, and it always applies. When a library media item's blob is unchanged since the last adoption, the existing local media item is reused rather than re-encrypted again. `origin.source_id` also records the library Id.
- **Closure.** Adoption follows the copy rules: link cells pointing to library pages outside the adopted set are either added to the set or become plain words, chosen when the link is created and offered again when an update adds such links.
- **LibraryLink** (in the communicator's vocabulary draft; draft only, never published): `library` (value: space id, genesis hash and label), `pages` (value: library page Ids), `adopted` (value: the adopted publish's envelope hash, log position and counter).
- **Updates are offered, never pushed.** When the library has a higher-ordered publish than the adopted one, authors of each communicator see "update available". Adopting writes the new page states into the draft as one `link.adopt` action, keeping the local visibility choices; the communicator's next publish asks for confirmation of any changed on-screen positions as usual.
- **Local edits** to linked pages are limited to `state` and `explore` of cells, so each communicator can reveal words at their own pace. Anything else needs either an edit in the library or **unlinking**, which clears `link` and makes the pages ordinary copies.
- **Communicator devices never join library spaces.** What they render is always in their own space's publishes.
- Authors who adopt updates must be members of the library space; the app offers to invite them when a link is created.
- **"Used by" labels are optional.** An adopting author may write a label such as "Robin" into the library's `used_by` map. The app warns first that every member of the library space, possibly including other families, will see it.

### Public export

Public export is plaintext by design: OBF or OBZ files written locally, always started by a person, never automatic, and never sent to the sync server. Before export the core lists every personal media item, with the same keep, replace or blank choice (replace is preselected), strips image metadata, and flags media whose licence is unknown or restrictive (non-commercial or no-derivatives). The [OBF mapping](#obf-mapping) defines the file contents.

## Several profiles on one device, and handover mode

- **Profiles are spaces.** A device holds one local store per space it is a member of: accepted envelopes, draft working copies, published states, media cache and local-only state, each encrypted under the local storage key. A device can be a member of many spaces: Alex's phone is an author device in Robin's and Casey's spaces; the classroom tablet is a device-only member in three communicators' spaces.
- **The profile list** is local: each space's id plus the name and photo from its latest published settings. On shared tablets the picker shows photos, for communicators who don't read. Switching profiles needs no network and doesn't unload the previous profile's render model, so switching back is instant.
- **Handover mode.** Alex's phone switches into Casey's communicator mode. It renders Casey's published state with the same function a communicator device uses, with the preset from `handover_preset` (or Alex's device entry in `devices`). Author tools are hidden behind the app-level lock described in the encryption design.
- **Handover-ready.** An author marks a space handover-ready on a device. The device then prefetches every media blob and rendered speech file referenced by the latest publishes, and shows whether it is ready. This is what lets a parent's phone stand in, offline, when a child's tablet is lost or flat.

## Render model

The core computes every button's position, so a word sits in the same place on every device. For a page, it returns the grid size, each zone's cells at absolute positions, each page cell's rectangle, state and content, the resolved settings and the colours. Rectangles are in grid units; the app scales the grid to the screen with the preset's gutters and never reflows it on rotation or resize. The core also computes the path from the home page to any word through link cells (for partner tools), the current activity zone contents, and the day's expanded schedule. The same on-screen positions feed the [stable core](#moves-and-the-stable-core) checks.

## Schema evolution

- Each document has `meta.schema = [major, minor]`. A minor version adds optional fields; a major version changes meaning and needs a migration written as ordinary changes.
- Loro keeps fields an older app doesn't know, and the core edits field by field, so an older app editing a newer draft doesn't remove them. An older app doesn't write to a document whose major version is newer than it supports.
- Published states are decoded strictly. A publisher writes the lowest minor version that can express the state, so older communicator apps keep working until a publish uses a new feature; then they keep showing the last publish they can decode.

## OBF mapping

Decision 0009: the board model is a superset of Open Board Format, with a written mapping and import and export later. Bello's extension prefix is `ext_bello_`.

| Bello | OBF | Notes |
| --- | --- | --- |
| Page | Board (`.obf`) | Board `id` from `origin.obf_id` when present, otherwise the page Id in base32 |
| Vocabulary document | Board set (`.obz`) with `manifest.json`; `root` is `board.home_page` | |
| `page.name` | `name` | Primary language; other languages through `strings` |
| `page.description` | `description_html` | Escaped plain text |
| `page.grid` | `grid.rows`, `grid.columns` | |
| Cell `rect` | `grid.order` | The cell's Id at its top-left position. Spans: `ext_bello_rect`, with other covered positions null. Apps that ignore the extension see a plain one-cell button |
| Cell `area` (scene) | Button `top`, `left`, `width`, `height` | OBF free positioning, as fractions of the board |
| `page.background` | `ext_bello_background` | Image entry in `images` |
| Cell Id | Button `id` | Numeric ids on import become strings; original ids are kept in `origin.obf_id` and reused on export |
| `label` | `label` | Primary language |
| `speak` | `vocalization` | |
| Other languages | Board `strings`: locale to map of original string to translation | Built on export from LocalText; read into LocalText on import |
| `image` | `image_id` referring to `images[]` (`id`, `content_type`, `width`, `height`, `path` in OBZ or `data`, `license`, `symbol`) | The cropped, padded rendering is exported as the image; the ImageRef goes in `ext_bello_image` |
| MediaItem `source.set`, `source.set_item` | Image `symbol` (set and name) | |
| `audio` | `sound_id` referring to `sounds[]` | |
| MediaItem `licence` | `license` (`type`, `copyright_notice_url`, `source_url`, `author_name`, `author_url`) | Unknown licences are flagged before export |
| `style.bg`, `style.border` | `background_color`, `border_color` as `rgb(...)` or `rgba(...)` | |
| `state`: hidden | `hidden: true` | |
| `state`: reserved | `hidden: true` plus `ext_bello_state: "reserved"` | |
| `explore` | `ext_bello_explore` | |
| Actions | `load_board` for links (`id`, `path` in OBZ); `action` or `actions` with `:space`, `:home`, `:speak`, `:clear`, `:backspace`, `+letters` | Others as `ext_bello_action`. On import, `:past`, `:ing`, `:er` and `:est` become word form modifiers (tag 12); `:suggestion` and other unknown actions are kept as tag 13 and exported unchanged |
| Link `mode`: visit | `ext_bello_link_mode: "visit"` | |
| `forms` | `ext_bello_word_forms` | |
| `pos` | `ext_bello_part_of_speech` | On import, `ext_coughdrop_part_of_speech` is also read |
| Zones | Flattened into each page's grid on export, with `ext_bello_zone` on each button | Rebuilt as zones on import when the extension is present; otherwise ordinary cells |
| Activity zone | Fallback cells, with `ext_bello_zone_kind: "activity"` | |
| `scan_groups`, `scan_group` | `ext_bello_scan_groups`, `ext_bello_scan_group` | |
| `origin.licence` of the page | Board `license` | |
| `obf` maps | Written back as they were | Round trip preserves fields Bello doesn't know |
| Calendar, settings, voice | Not in OBF | Kept outside board files, as the OBF research recommends |

Nothing in the model blocks OBF: every OBF board, button, image, sound, link, action, translation, licence and hidden flag has a home, unknown fields are preserved, and Bello's additions degrade to plain talking buttons in other apps.

## Validation rules and invariants

**When** says where each rule is enforced: **W** when a local change is made (the core refuses an operation that adds a violation; violations a merge created don't block unrelated edits while they wait to be resolved, and each overlapping pair is its own violation, so an edit that adds a new overlap is refused even where one already exists), **M** after a merge (surfaced as a conflict, blocks publishing the affected items), **P** when publishing (blocks the publish), **R** when receiving (invalid content: not shown or not applied, admins alerted).

| # | Rule | When |
| --- | --- | --- |
| 1 | Every document's `meta.type` matches its directory type; envelopes for ids outside the directory are ignored; space settings follow the [directory validity rules](#the-document-directory) (checked by the membership log) | R |
| 2 | Ids are unique within their map; every reference (link page, WordRef to a cell in the same draft, zone placement, media Id, scan group, template Id) resolves to a non-trashed item. A media reference names an original of the right kind (an image for an ImageRef, audio for a recording), and renditions and thumbnails are linked both ways with their original | W, M, P, R |
| 3 | Grid pages have a `grid` within 1 to 24 each way; scene pages have a `background` | W, P, R |
| 4 | A placed cell lies inside its page grid (or zone size); spans are at least 1 | W, M, P, R |
| 5 | No two placed, non-trashed cells overlap, and no cell overlaps a zone placed on its page | W, M, P, R |
| 6 | A grid can't shrink to exclude a placed cell | W, M |
| 7 | Only explicit, confirmed layout actions change an established cell's on-screen positions; the publisher confirms every changed or removed on-screen position of an established cell | W, P |
| 8 | AI suggestions are placed only in empty positions; unsettled suggestions and AI images without a valid approval from history are never published (checked by the publisher and, on receipt, by author devices; communicator devices hold no draft history and trust the publisher) | W, P |
| 9 | A link action names a page in the same vocabulary, and `board.home_page` exists. (A page not reachable from home or the keyboard page is only a warning in the publish summary.) | W, M, P |
| 10 | Every cell has a label in the primary language, or an image, or is reserved | P |
| 11 | Every image media item in a format outside PNG, JPEG and WebP has a rendition; stored originals and renditions carry no location metadata | W, P |
| 12 | Every media item referenced by a publish has a MediaRecord in it | P, R |
| 13 | Linked pages differ from the adopted library state, after mapping library Ids to derived local Ids (pages, cells, zones and media), only in cell `state` and `explore` | W, P |
| 14 | Calendar: dates and times parse; durations are from 1 to 1,440 minutes; weekdays are 1 to 7; override keys name an existing template item | W, P, R |
| 15 | Settings and voice: each field is within the range in its table | W, P, R |
| 16 | No floating-point or negative values anywhere | W, R |
| 17 | Change payloads pass the [peer binding checks](#peer-binding-and-attribution) | R (change) |
| 18 | Snapshots never change acceptance; a snapshot that doesn't match the rebuild from its covered envelopes is discarded | R (snapshot) |
| 19 | A publish's state decodes strictly at a supported schema version and satisfies rules 2 to 5, 12 and 14 to 16 | R |
| 20 | No unresolved conflict touches a published item | P |
| 21 | Live-added events are shown only if they pass the live-eligibility rules (including the author's `live` choice) and the display filters | R |
| 22 | Renders in a voice publish come from devices of authors who could publish | P, and R on author devices |
| 23 | Required fields that a draft may leave empty are non-empty in a publish: an inline WordRef's `label`, the profile's `languages` ([list](data-model-wire-format.md#92-required-and-optional-fields)) | P |

### UI open questions: what the model settles and what it leaves

From the open questions in the first design pass.

| Open question | Status |
| --- | --- |
| Word forms per language and plurals | **Settled:** explicit forms per cell per language, plus a modifier action |
| Auto-return default and level | **Level settled:** cell, page, preset, board, in that order. Default left to the product |
| Now/Next word count and source | **Source settled:** the current item's `words`, in a fixed activity zone. Count left to the product (zone size) |
| Predictions on symbol pages | Left to the product; predictions never take grid cells |
| Starter grid versus revealing | Both supported (hidden and explore states, any grid size); choice left to the product |
| Quick settings on the communicator's device | **Partly settled:** they are local overrides until an author publishes, because communicator devices can't write |
| Scanning scope and restart, dwell defaults, keyboard options, speak-on-select default, long messages, undo after Clear | Fields, ranges and starting defaults exist; final defaults and behaviour left to the product. Undo after Clear is local-only |
| Retention of history and deleted words | **Settled:** history for the life of the space; Recently deleted for 90 days |
| Whether "Can publish" is separate for every team | **Settled** by the encryption design: a flag per author per space |
| Edits made while a publish is scheduled | **Settled:** the scheduled state is fixed; later edits stay pending; an immediate publish doesn't reveal the scheduled changes |
| Holding a scheduled publish while the communicator is mid-message | **Settled:** every publish waits for 30 seconds without a selection; the threshold can be tuned |
| Who resolves clashes between authors | **Settled:** any writer, with both versions and names shown. Restricting it is left to the product |
| Publishing from the communicator's device | **Settled:** not possible; communicator devices are device-only members. An author's device can publish once out of handover mode |
| Whether "Accept all" is offered for AI | Left to the product; the model requires each suggestion to be settled before publishing |
| Whether picture or colour changes need a warning | The summary flags them as appearance changes; whether to warn is left to the product |
| Bulk edits across communicators | **Settled:** no cross-space edits; copy or a library link instead |
| Nudging teams to model new words | Left to the product; the summary lists added words and notes |
| AI suggestions per page | Left to the product |
| Maybe items | **Settled:** `confirmation` plus the `show_maybe` view setting per communicator |
| Per-person publish times | **Settled:** `publish_at` per communicator, used for scheduled calendar publishes |
| Who may mark done | **Partly settled:** in version 1 done is local to each device; syncing it needs a communicator-writable kind |
| Expiry of "details soon" | Field exists (`details_by`); the default is left to the product |
| Change cards without media | **Settled:** allowed; the app shows the familiar change symbol |
| Delay before a change replaces Now | Field exists (`change_card_seconds`); the default is left to the product |
| Starting calendar view, how far ahead changes appear, done in place or in a tray, "sleeps" wording, schedule-driven modeling, path highlighting | Fields or computations exist; choices left to the product |
| Separate publish permission versus a contributor role; recovery kit power; expiry of professional access; scheduled key rotation | **Settled** by the encryption design |
| Cross-family copies and who controls linking | **Settled:** copy needs a device in both spaces; linking uses a library space controlled by its own admins |
| Profile picking on shared tablets for non-readers | **Partly settled:** the picker uses the published profile photo; interaction left to the product |
| Consent for young children and admin handover at adulthood | The model supports an adult communicator as admin (`communicator_author`); the process is left to the product |
| The communicator's symbol view of their own settings and team | Data exists (`team` photos, settings); design left to the product |
| Plain wording for keys and safety codes; when to flag quiet devices | Left to the product |

## Testing

- **Fixtures.** A generated board set of 5,000 cells over 120 pages, a year of calendar with three templates, and a media library of 2,000 items. Benchmarks for load, merge, publish, render, envelope sizes and peer count run in CI and on one low-end Android device before release.
- **Deterministic acceptance and rebuild.** Property tests: any interleaving of the same accepted envelopes gives the same document and state hash; removing any accepted envelope quarantines exactly its dependents, including envelopes that also wait for unseen changes; snapshots verify, or are discarded with or without an alert as specified.
- **Hostile input.** Fuzzing of every payload decoder and of Loro import through the core's wrapper; envelopes with peers from another device, undeclared sessions, snapshot blobs in change envelopes, inflated Lamport values, or overlapping spans with different content are all quarantined without a crash.
- **Conflicts.** Scripted concurrent edits for every row of the conflict table, including the published-then-concurrent case and conflicts across partial publishes, give the same conflict list on every device, and each choice resolves it.
- **Stable core.** Property tests: no operation other than a confirmed layout action changes an established cell's on-screen positions; no merge produces a rectangle that neither side wrote; a publish that changes an established cell's on-screen position (through a cell, a zone or a grid size change) without confirmation is refused.
- **Publishing.** Full, partial, grouped, scheduled (with an immediate publish in between), concurrent and rollback publishes, the pause before applying, live add on and off at different log positions (including a live add naming an older position after it was turned off), live adds that must not show (adult-only, not marked live, external source, trashed, a maybe with `show_maybe` off, outside the published window), and unsupported schema versions, in the multi-device harness from the encryption design.
- **Round trips.** Draft to published state to draft for every entity; OBF mapping tests are added with the later import and export work, using the official examples.

## Implementation chunks

Each chunk is one pull request, in the `bello-model` crate unless stated. Chunks D1 to D3 need nothing from the encryption work. Chunk D4 defines the boundary that encryption chunk 4 (envelopes) plugs into: encryption chunks 4 and 5 provide the accepted set, and until they land, D4 tests use an in-memory acceptance stub with the same interface.

1. **D1: Types and encoding.** Ids, value types, LocalText, Rect, Area, ImageRef, Licence, Provenance; the [published-state encoding](#encoding-published-states-and-hashes) and the Loro deep value mapping; strict decoders; the state hash; the invariant framework. Adds `docs/design/data-model-wire-format.md` with the CDDL for every published state and test vectors.
2. **D2: Vocabulary draft on Loro.** Pinned `loro`; pages, cells, zones, actions, word forms; the action API (add, edit, hide, show, reserve, trash, restore, the confirmed layout actions, grid resize rules); action records and commit splitting; peer derivation and sessions; invariants 2 to 10 at write time. Benchmarks on the 5,000-cell fixture (including envelope sizes and peer count), and confirmation of the change-merging and reserved-peer details.
3. **D3: Media library.** Media items embedding MediaRef, renditions and thumbnails rule, metadata stripping, source, licence, personal flag, AI approval from history, ImageRef parameters; the calls to the encryption STREAM code from encryption chunk 1 behind a trait.
4. **D4: Change payloads, rebuild and space creation.** ChangePayload, peer binding checks (scratch import, Lamport, overlap, hostile input), incremental import and rebuild on removal, holds and dependent quarantine, re-apply my changes, Loro import fuzzing, and a benchmark of the per-envelope scratch-copy cost; space creation (five document ids, the genesis directory, the five initial changes). Depends on encryption chunk 4 for real envelopes and chunk 5 for the settings validity rules. Built on `bello-envelope` and `bello-log`'s accepted set, with epoch keys behind `bello-envelope`'s `EpochKeys` until encryption chunk 6.
5. **D5: Publishing core.** PublishPayload, published vocabulary state, summaries, on-screen position comparison and confirmations, per-document counters, the pause before applying, and communicator render selection. Depends on D2 to D4 and on encryption chunk 5 for ordering inputs. Until D7 lands, conflict checks in validation and in pending work are stubbed (treated as none); D5 and D7 can proceed in parallel, and publishing isn't enabled for users before D7.
6. **D6: Publishing extras.** Partial publishes with dependency closure, publish groups, scheduled publishes with re-sealing, rollback, revert one publish, bring the draft back to a version.
7. **D7: Conflicts, history and undo.** The persisted heads index, field and semantic conflict detection, resolution actions, attributed history, revert one change, UndoManager integration, recently hidden and deleted, purge, compaction limits.
8. **D8: Calendar.** Events, templates, week plan, overrides with patch maps, day expansion, change flags with "before" capture at publish, view settings and defaults, the published window, calendar publishes with near-window confirmations, live-add eligibility, display and absorption, and the admin UI core for editing publish rules.
9. **D9: Settings, voice and render model.** Profile, presets with the ranges and defaults above, device assignments, resolution order, team and partner settings; voices, pronunciations, render keys and render trust; the render model (page layout, zones, activity zone, paths, expanded day) exposed through `bello-ffi` with Swift and Kotlin smoke tests. Depends on D8 for the activity zone and expanded day.
10. **D10: Snapshots.** Production rules, full and shallow modes, background verification with the alert rule, local shallow compaction. Can follow D4 at any time.
11. **D11: Copy and library links.** Copy with closure and link repair, personal media choices, re-encryption through the encryption layer, provenance with editable labels, whole-space copy; library spaces, derived Ids, adoption, update available, local visibility overrides, optional "used by" labels, unlink. Depends on D6 and on encryption chunks 6, 8 and 9 for real spaces. Encryption chunk 10 (a new space from a local copy) depends on D11's whole-space copy.
12. **D12: Profiles and handover.** Per-space local stores (with encryption chunk 11), the profile list, handover-ready prefetch, and handover rendering parity tests. The local store also carries what chunk D4 keeps in memory: each document's sealed version vector, persisted atomically with the envelope plaintext and device seq before upload; the spans each sealed own envelope covers, with its plaintext for re-apply; the device's own unaccepted and orphaned changes; and each replica's faults found on import, so a restart needn't import hostile envelopes again. The working copy is never persisted while a replica is importing or rebuilding (a half-checked document must not be saved).

Later, outside these chunks: OBF import and export, tested by round trips on the official examples. Nothing in the model blocks it meanwhile.

```mermaid
flowchart TD
    D1 --> D2 --> D3
    D2 --> D4
    E4[Encryption 4: envelopes] --> D4
    E5[Encryption 5: membership log] --> D4
    D3 --> D5
    D4 --> D5
    E5 --> D5
    D5 --> D6
    D5 --> D7
    D5 --> D8
    D8 --> D9
    D4 --> D10
    D6 --> D11
    D3 --> D11
    E6[Encryption 6: epochs] --> D11
    E8[Encryption 8: pairing] --> D11
    E9[Encryption 9: invitations] --> D11
    D11 --> E10[Encryption 10: recovery and new space from a local copy]
    D9 --> D12
    E11[Encryption 11: local storage] --> D12
```

## Wire-format changes made in this PR

This pull request also edits the [encryption wire format](encryption-wire-format.md) and, for consistency, [encryption.md](encryption.md):

1. **SpaceSettings** (wire format section 5.7) is now the structure in [the document directory](#the-document-directory), with `PublishRules`.
2. **Space settings validity** (section 5.8): the genesis directory holds exactly types 1 to 5 with distinct ids and live add off; a "change space settings" entry keeps the space kind and every directory entry; new type codes or publish rules need a new suite or structure version. A breach makes the entry invalid by a member, not a forgery.
3. **Publish counters and ordering** (section 6.3, and encryption.md's publishing section) are per document id.
4. **MediaRef** (section 7) is embedded in `MediaRecord` field 2 and in `MediaItem.ref`.
5. **Hash labels** (section 4.4): `bello/crdt-peer/v1`, `bello/render/v1`, `bello/link-id/v1` and `bello/state/v1`.
6. **Envelope size** (sections 1.6 and 15): the 4 MiB limit stays and points to [envelope sizes](#envelope-sizes).
7. **Envelope plaintext** (section 6.2) names `ChangePayload`, `SnapshotPayload` and `PublishPayload`.

encryption.md also now records that the data model chooses Loro, keeps the signed change envelopes, defines link as a library space and defines calendar live add as the one publish-rule exception.

## Decisions on open questions

Items 1 to 8 are defaults adopted after review round 1; item 9 is a later product decision.

1. **Communicator-written data.** Local to each device in version 1 (done marks, favourites, quick-setting overrides).
2. **Media garbage collection.** Keep every blob in version 1. Later, an admin-signed "release blobs" request; meanwhile the app warns authors when a space reaches 80% of its quota, once the server reports usage ([encryption remaining open question 5](encryption.md#remaining-open-questions)).
3. **Per-document write restrictions.** Not in version 1: publishing already gates what the communicator sees, and voice renders are trusted only from publishers.
4. **Live add on the same day.** Deterministic: eligible only if the event's date is after the date of the change's claimed time, in the profile time zone.
5. **Compression.** zstd, pinned crate; the output need not be deterministic. Chunk D5 uses the pure-Rust `ruzstd` crate, whose encoder offers only its fastest level (about zstd level 1) rather than level 3: the decoder that reads other devices' publishes is then memory safe with no C library, and the fixture's publish is far within the size limit either way (see [envelope sizes](#envelope-sizes)).
6. **Local edits of linked pages.** Visibility only in version 1.
7. **Retention.** 90 days by default for Recently deleted and recently hidden; configurable per space later.
8. **Conflict detection cost.** The incremental, persisted heads index is built in chunk D7 from the start.
9. **Claimed times in live add.** Rule 5 of live-add eligibility relies on the change's claimed time, which a dishonest editor could set back a day to make a same-day event eligible. The change history, which shows who made each change and its claimed time, is enough; there is no stricter check.

## Open questions

1. **Publish size ceiling.** Whether a very large board set (beyond 20,000 cells) needs publishes split across envelopes; not expected for version 1.

## References

- [Encryption and key management](encryption.md), accepted.
- [Encryption wire format](encryption-wire-format.md).
- Loro: [crates.io](https://crates.io/crates/loro), [documentation for 1.21.4](https://docs.rs/loro/1.21.4/loro/).
- Automerge: [crates.io](https://crates.io/crates/automerge), [documentation for 0.13.0](https://docs.rs/automerge/0.13.0/automerge/), [releases](https://github.com/automerge/automerge/releases).
- [Open Board Format specification](https://www.openboardformat.org/docs) and [examples](https://www.openboardformat.org/examples).
- RFC 8949 (CBOR, section 4.2.1 deterministic encoding), RFC 8610 (CDDL), RFC 4648 (base32), BCP 47 (language tags), ISO 8601 (dates and ISO weeks).
