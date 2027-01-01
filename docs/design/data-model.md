---
title: Data model
status: review
updated: 2027-01-01
summary: The CRDT choice, the documents in each space, every entity and field, drafts and publishing, conflicts, history, sharing, profiles and the OBF mapping that the Rust core implements.
---

# Data model

## Goal

This document defines what the Rust core stores for each communicator and how it changes: boards, calendar, media, voice and settings; drafts and publishes; conflicts and history; sharing; several profiles on one device. It is detailed enough to build the core without guessing, and it adopts every constraint the [encryption design](encryption.md) places on it.

Examples use invented people: Sam (a communicator), Alex (a parent and admin), Ms Rivera (a teacher), Dr Lee (a speech-language pathologist), and the siblings Robin and Casey.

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
| Media are per-file encrypted, content-addressed blobs; the media key, address and padded length live inside the encrypted document that references them | [Media library](#media-library-document) and [media records in publishes](#publish-payload). |

## Decisions in brief

| Topic | Decision |
| --- | --- |
| CRDT library | **Loro** (`loro` 1.21.4, MIT), pinned to an exact version. |
| Documents per space | Five fixed documents: vocabulary, calendar, settings, voice, media library. Every space creates all five, so spaces look alike to the server. |
| Document directory | Recorded in the space settings inside the membership log, so only admins can add a document and no device can introduce a rogue one. |
| Draft model | One shared draft document per type, edited by every writer with per-change attribution. No per-author branches. |
| Published state | A plain, deterministic CBOR structure per document, independent of Loro. Pending changes are the difference between the draft and the latest publish. |
| Attribution | Every Loro change carries a peer id derived from the sending device's key id, checked on receipt, so each change is attributed to a device and, through the log, to an author. |
| Positions | A cell's position and span are one atomic value, so a merge can never produce a position nobody chose. Moves of established cells need explicit confirmation when made and again when published. |
| Conflicts | Detected by the core from the change history since the last publish and from semantic checks on the merged state, and shown as "use both", "keep mine" or "keep theirs". |
| Snapshots | Caches for joining author devices, verified against the signed change envelopes in the background. |
| Link | A **library space**: a separate space whose pages communicator spaces adopt by copy at a chosen version, with updates offered and never pushed. |
| Retention | History kept for the life of the space; deleted items restorable from "Recently deleted" for 90 days, and from history after that. |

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
| Mapping changes to envelopes | Each change is content-addressed with explicit dependency hashes | Changes are identified by peer and counter; `ExportMode::UpdatesInRange` exports exact spans, `decode_import_blob_meta` lists the peers in a blob without importing it, and `ImportStatus` reports changes waiting for dependencies |
| Snapshots and compaction | Save and load full documents; no history trimming | Full snapshots, shallow snapshots and state-only exports |
| Size and speed | Columnar format, improved in recent releases | Columnar format; the project's benchmarks show smaller documents and faster loading. Bello confirms with its own benchmark in chunk D2 |
| Experimental features | "Attested" mode signing history with Ed25519; rejects the classic sync protocol | `%ELO` encrypted sync transport, not needed here |
| UniFFI | `automerge-swift` is built with UniFFI | `loro-ffi` (1.19.1) is built with UniFFI |

Neither library's types cross the UniFFI boundary in Bello. The core wraps the CRDT and exposes Bello operations and render models, so UniFFI friendliness matters only as evidence that both build cleanly for every target.

### Decision: Loro

1. **Moves without duplicates.** Routine steps and the authors' page list are reordered often; Automerge would duplicate items under concurrent moves.
2. **A stable 1.x API and format.** The core pins one version and upgrades deliberately.
3. **History tools Bello needs:** time travel for "what did this look like", `revert_to` for reverting a draft, and shallow snapshots for local compaction.
4. **Clean envelope mapping.** A device exports exactly its own unsealed spans; receivers can check which peers a blob contains before importing it, and `ImportStatus` gives the holds needed for quarantine.
5. **Speed and size** on low-end Android tablets and wall panels.

What Bello gives up: Automerge's built-in view of concurrent values. Bello needs its own conflict detection anyway, because most AAC conflicts are semantic (two words in one cell, a link to a deleted page) and no CRDT detects those. The core therefore computes field conflicts from Loro's operation history ([conflicts](#conflicts)).

Risk and mitigation: the draft store sits behind one internal module. Published states are Bello's own CBOR, not Loro data, so communicator devices, OBF export and publishing never depend on Loro's format. Replacing Loro later would mean migrating drafts only.

### How the core uses Loro

| Rule | Reason |
| --- | --- |
| Pin `loro` to an exact version in `Cargo.toml`; upgrades are their own pull requests with round-trip tests on stored fixtures | Encoding and merge behaviour must not change silently |
| Every user action is one commit. The core disables change merging (`set_change_merge_interval`; chunk D2 confirms the value that disables it) and exports by ID span | An envelope never splits or extends a change |
| Each commit carries an **action record** as its commit message (`set_next_commit_message`): compact JSON such as `{"v":1,"a":"cell.hide","items":["..."],"note":"for swimming"}` | History shows what a person did, and intent notes travel with the edit. Ops are the truth; the record is a description |
| `set_record_timestamp(true)` | Change times for display and retention. They come from device clocks and are never used for ordering or acceptance |
| Labels and other short strings are plain string values, not `LoroText` | Character merging of "cat" and "dog" gives nonsense; a label is replaced whole |
| Values that must change together are one atomic value: a cell's rectangle, an image reference, an action list | A merge can't combine half of one edit with half of another |
| No floating-point values anywhere; fractions are integers in units of 1/10,000 | Published states are deterministic CBOR, which forbids floats |
| Peer ids are derived, never random ([peer binding](#peer-binding-and-attribution)) | Attribution and equivocation checks |

## Spaces and documents

### Space kinds

| Kind | Holds | Who is in it |
| --- | --- | --- |
| **Communicator space** | Everything for one communicator: boards, calendar, settings, voice, media | The communicator's team and devices |
| **Library space** | Pages shared between communicators by [link](#link-library-spaces) | Authors who maintain the shared pages, added by its own admins |

### Document types

Every space has exactly these five documents. A library space creates the calendar and voice documents too and leaves them empty, so the server can't tell the two kinds apart by document count.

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
    M -->|address and key| BLOBS
```

Why this partition:

- **Publish units.** Vocabulary, calendar, settings and voice are published and rolled back independently; a calendar change shouldn't republish thousands of cells.
- **Write cadence and conflict scope.** Calendar edits are frequent and mostly independent of board edits. Separate documents keep each history and conflict list focused.
- **One media library.** The same photo can appear on a button, in a calendar event and as the profile picture; source and licence are recorded once.
- **Metadata.** The server sees document ids and counts. A fixed set of five, rather than one document per page or per week, reveals nothing about board size or structure beyond traffic patterns, which the encryption design already accepts.

### The document directory

The directory maps each document type to its document id. It is part of the **space settings** in the membership log: in the genesis body and in any later "change space settings" entry. So:

- every device agrees which document is which, without trusting the server;
- only an admin can add a document type (for example in a later app version);
- envelopes for document ids not in the directory are ignored and reported, so a writer can't create a second, rogue vocabulary.

```
SpaceSettings = {
  1: uint,                          ; settings structure version (1)
  2: uint,                          ; space kind: 1 communicator, 2 library
  3: { + uint => bstr .size 16 },   ; directory: document type code => document id
  4: PublishRules,
}

PublishRules = {
  1: bool,                          ; calendar live add (default false)
}
```

A "change space settings" entry carries the complete new `SpaceSettings`. Directory entries can be added but never changed or removed; an entry that changes or removes one is invalid (a membership no-op, as the encryption design defines). The wire-format specification (encryption chunk 2) includes this structure.

## Identifiers and value types

| Type | Definition |
| --- | --- |
| `Id` | 16 random bytes. In Loro documents, the map key or value is 26 characters of lowercase RFC 4648 base32 without padding. In published states, a 16-byte byte string. |
| `AuthorId` | The author id from the author record in the membership log (16 bytes). |
| `DeviceKeyId` | A device's content signing key id in that space (16 bytes, as defined in the encryption design). |
| `Lang` | BCP 47 language tag, for example `en-GB` or `es`. |
| `LocalText` | A map from `Lang` to a string. In Loro, a nested map, so different languages can be edited concurrently. |
| `Rect` | `[row, col, rows, cols]`, unsigned integers, zero-based from the top-left cell. One atomic value. |
| `Area` | `[x, y, w, h]` in units of 1/10,000 of the page or image, for scene hotspots and crops. |
| `Colour` | Unsigned 32-bit `0xRRGGBBAA`. |
| `ImageRef` | `{media: Id, crop: Area or null, fit: "contain" or "cover", bg: Colour or null, pad: 0 to 200 (per mille of the cell)}`. One atomic value. The original image is never altered. |
| `CivilDate` | `YYYY-MM-DD`, in the communicator's time zone. |
| `CivilTime` | `HH:MM`, 24-hour, in the communicator's time zone. |
| `Licence` | `{spdx: string or null, text: string or null, url: string or null, author: string or null, author_url: string or null}`. All null means unknown. |
| `Provenance` | `{kind: "copy", "import", "starter" or "library", label: string, source_id: string or null, licence: Licence or null, obf_id: string or null}`. `source_id` is the item's id in the source, opaque; it never names the source space. |

In the field tables below, **Map** means a nested Loro map container, **MList** a `LoroMovableList`, and **value** a plain Loro value replaced as a whole. The **#** column is the integer key the field gets in the published state's deterministic CBOR. Fields marked "draft only" are never published.

## Entities

### People and devices

People and devices already exist in the membership log. The data model refers to them and never copies them.

| Concept | Source of truth | How the data model refers to it |
| --- | --- | --- |
| Author (name, role, publish flag, end date, devices) | Author record in the log | `AuthorId`, for team display details and "approved by" fields. Attribution of changes comes from the signing device, resolved through the log at the envelope's position. |
| Device (author device, device-only member, label) | Log entries | `DeviceKeyId`, for device preset assignments. |
| Communicator | The space itself | The settings document's profile. If the communicator is also an author (for example an adult who holds the admin role), `profile.communicator_author` names their `AuthorId`. |
| Roles and permissions | The log's permission matrix | Not stored. The core asks the log. |

### Vocabulary document

Root containers:

| Container | Type | Contents |
| --- | --- | --- |
| `meta` | Map | `type` = 1, `schema` = `[major, minor]` |
| `board` | Map | `home_page` (Id), `keyboard_page` (Id or null), `colour_scheme` ("none", "fitzgerald", "goossens" or a custom scheme id), `auto_return` ("home" or "stay"), `page_order` (MList of page Ids, the authors' page list; not shown to the communicator), `schemes` (Map of custom colour schemes: part of speech to `Colour`) |
| `pages` | Map of Id to Page | |
| `zones` | Map of Id to Zone | |
| `links` | Map of Id to LibraryLink | See [link](#link-library-spaces) |
| `used_by` | Map of Id to value `{label}` | Library spaces only: labels that adopting authors write for the "Used by" badge. No space ids. |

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
| 10 | `link` | value: LibraryLink Id or null | Set on pages adopted from a library space |
| 11 | `description` | LocalText (Map) | OBF `description_html`, stored as plain text |
| 12 | `origin` | Provenance or null | |
| 13 | `obf` | Map of string to string | Unknown OBF fields, preserved as JSON text |
| - | `trashed` | value: bool | Draft only; trashed pages are not published |

**Cell** (a button, or a deliberately empty or reserved position):

| # | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `rect` | value: Rect or null | Grid pages. Row, column and span together. Null means **unplaced**: kept on the page but not shown, for example after a conflict |
| 2 | `area` | value: Area or null | Scene pages: the hotspot |
| 3 | `state` | value: "visible", "hidden" or "reserved" | Hidden keeps its position and isn't shown to the communicator. Reserved is a kept-empty position for personal words, shown as blank |
| 4 | `explore` | value: bool | A hidden cell that is shown while explore mode is on |
| 5 | `label` | LocalText (Map) | The accessible name of the button (decision 0014) |
| 6 | `speak` | LocalText (Map) | What is spoken, if different from the label (OBF `vocalization`) |
| 7 | `forms` | Map of Lang to value `[WordForm]` | Word forms per language |
| 8 | `pos` | value: string or null | Part of speech, for colour schemes and grammar |
| 9 | `image` | ImageRef or null | Any image (decision 0014) |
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

**Action** (one atomic list per cell):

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
| 12 | Word form modifier: apply a form to the next word | `tag` | `ext_bello_action: form` |
| 13 | Unknown OBF action, preserved and ignored | `raw` (string) | as imported, for example `:past` |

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
| 1 | `kind` | value: "image", "audio" or "video" | |
| 2 | `mime` | value: string | Any format; for example `image/heic`, `image/svg+xml`, `audio/mp4` |
| 3 | `address` | value: 32 bytes | Content address: SHA-256 of the encrypted blob |
| 4 | `key` | value: 32 bytes | Per-file media key |
| 5 | `padded_len` | value: uint | |
| 6 | `len` | value: uint | Plaintext length |
| 7 | `width`, `height` | value: uint or null | Pixels |
| 8 | `duration_ms` | value: uint or null | |
| 9 | `rendition` | value: Id or null | A display copy in PNG, JPEG or WebP (images) or MP4 with H.264 and AAC (video). Required when the original is another format, so every platform can show it |
| 10 | `thumb` | value: Id or null | Optional small rendition |
| 11 | `source` | value `{kind, set, set_item, url}` | `kind`: "camera", "photo_library", "file", "drawing", "symbol_set", "bello_icons", "ai", "import", "copy" or "speech". `set` and `set_item` name a symbol set and its entry |
| 12 | `licence` | Licence or null | Null or all-null fields mean unknown |
| 13 | `personal` | value: bool | True for the family's photos, drawings and recordings. Set by default for camera, photo library, drawing and recording sources |
| 14 | `ai` | value `{model, approved_by: AuthorId or null}` or null | An AI image can't be published until a person approves it |
| 15 | `alt` | LocalText (Map) | Optional description, for previews and the profile photo |
| 16 | `derived_from` | value: Id or null | For renditions and thumbnails |
| - | `trashed` | value: bool | Draft only |

Rules:

- The device that adds an image stores the original bytes, whatever the format, and creates the rendition if one is needed. SVG originals are kept but never rendered directly; apps render the raster rendition. Animated GIFs render their first frame unless an author turns animation on.
- Size limits per original: 32 MiB for images and audio, 256 MiB for video. These protect low-end devices and the server quota and can be changed by the product.
- Cropping, fit, padding and background live in each `ImageRef`, so one photo can be cropped differently on two buttons.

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
| 11 | `previews` | value: `[{media: Id, caption: LocalText}]` | Literal photos or short videos shown before the event |
| 12 | `confirmation` | value: "confirmed" or "maybe" | Maybe items are published only if the view settings show them |
| 13 | `change` | value: Change or null | |
| 14 | `reminders` | value: `[minutes before]` | |
| 15 | `timer` | value: bool | Show a calm visual countdown |
| 16 | `source` | value `{kind: "manual" or "external", uid: string or null}` | External calendar items arrive as drafts for approval |
| - | `adult_only` | value: bool | Draft only: visible to authors, never published |
| - | `note` | value: string | Draft only |
| - | `trashed` | value: bool | Draft only |

**WordRef**: either `{page: Id, cell: Id}`, a reference to a vocabulary cell (so the activity zone shows the same word, picture and speech as its home location), or `{label: LocalText, image: ImageRef or null, speak: LocalText or null}` for a word that exists only in this event.

**Change**: `{status, note, card, announce_days, details_by}`. `status` is "new", "changed", "cancelled" or "details_soon" (a confirmed known unknown). `card` is an ImageRef or null (the app shows the familiar change symbol when null). `announce_days` is how many days ahead the countdown starts. `details_by` is a CivilDate or null. The author sets the change flag on purpose; the app suggests it when an edit touches the time, place or activity of a published item, and doesn't suggest it for typo fixes or reminder times.

**Template**: `name` (LocalText), `items` (Map of Id to TemplateItem), draft-only `trashed`. A **TemplateItem** has the Event fields 2 to 16 and, in place of `date` (key 1), `weekday` (1 to 7, Monday = 1).

**Occurrence key**: `"<template item Id>@<CivilDate>"`.

**Override**: `cancelled` (bool), `patch` (a value holding any of the Event fields 2 to 16 by name), `change` (Change or null).

**View settings** (`view`): `default_view` ("now_next", "strip", "day" or "week"), `strip_len` (3 to 5), `look_ahead_days`, `locked` (the communicator can't widen the view), `show_maybe`, `done_display` ("tray" or "in_place"), `announce_days` (default for changes), `near_minutes` (changes starting within this window need confirmation at publish), `publish_at` (CivilTime or null: the default time for scheduled calendar publishes), `change_card_seconds` (how long a change card shows before the new item replaces Now).

**Expanding a day.** For a date D: take the template from `week_plan[iso_week(D)]`, else `default_template`, else none; take its items whose weekday matches D; for each, apply the override at its occurrence key (drop it if cancelled, otherwise apply the patch); add the one-off events dated D; drop trashed items, and maybe items if `show_maybe` is off; sort by start, then by Id. Times are civil times in the profile's time zone, so a daylight-saving change never moves "9:00 swimming".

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

**Preset**: `name` (LocalText), and one nested Map per group, so edits to different settings merge cleanly:

| Group | Fields |
| --- | --- |
| `touch` | `activation` ("down", "up" or "first_contact"), `hold_ms`, `repeat_ignore_ms`, `ignore_multi_touch` |
| `scan` | `enabled`, `style` ("auto", "step", "step_timeout" or "hold"), `pattern` ("row_col", "col_row", "linear" or "groups"), `rate_ms`, `first_pause_ms`, `loops`, `restart` ("page_start" or "current"), `accept_on` ("press" or "release"), `auditory`, `prompt_output` ("speaker" or "headphones") |
| `gaze` | `dwell_ms`, `select_by` ("dwell", "switch" or "tap"), `cursor_visible`, `rest_region` |
| `display` | `label_position` ("above", "below" or "hidden"), `show_images`, `text_scale_pct`, `gutter_pct`, `high_contrast`, `colour_scheme` ("inherit" or a scheme), `message_bar` ("shown" or "hidden"), `symbols_in_bar`, `word_on_select` |
| `speech` | `speak_on_select`, `clear_after_speak`, `auditory_fishing` |
| `navigation` | `auto_return` ("inherit", "home" or "stay"), `swipe_paging` (default false) |
| `feedback` | `click_sound`, `highlight` |

**Resolution order** for settings that exist at several levels, such as auto-return: cell action mode, then page, then preset, then board. The preset for a device is `devices[key id].preset`, else `handover_preset` in handover mode, else `default_preset`.

### Voice document

| Container | Type | Contents |
| --- | --- | --- |
| `meta` | Map | `type` = 4, `schema` |
| `voices` | Map of Lang to value VoiceChoice | VoiceChoice: `{engine: "bundled" or "system", voice, version, rate_pct, pitch_pct, volume_pct}` |
| `prompt_voice` | value: VoiceChoice or null | A separate voice for scanning prompts and auditory fishing |
| `pronunciations` | Map of Id to value `{lang, written, spoken, whole_word, case_sensitive}` | `spoken` is a respelling the engine reads |
| `renders` | Map of render key (hex) to value `{media: Id}` | Rendered speech audio, so a button sounds identical everywhere |

**Render key**: `SHA-256("bello/render/v1" || 0x00 || CBOR(VoiceChoice) || lang || speech text)`, where the speech text is the text after pronunciation substitutions. Changing one pronunciation therefore invalidates only the renders whose text it affects. Author devices render missing audio and add it to the media library and `renders`; communicator devices render locally whatever is missing from the published index.

### Local-only state

Some state never syncs in version 1, because communicator devices are device-only members and can't write (encryption open question 2), or because it is private to one device:

- the message bar's contents, undo after Clear, and "hold that thought";
- calendar items marked done on that device, with their times;
- quick settings changed on the communicator's device, kept as local overrides of the published preset until an author publishes a change;
- which spaces are marked handover-ready, and the media cache;
- in-session undo stacks.

When a writable communicator kind is added, done marks and favourites become a sixth document written by communicator devices.

## Envelopes and the CRDT

### Change payload

The plaintext of a kind 1 envelope:

```
ChangePayload = {
  1: uint,              ; payload version (1)
  2: uint,              ; document type code, must match the directory
  3: [+ uint],          ; sessions whose peer ids the updates use
  4: bstr,              ; Loro updates: ExportMode::UpdatesInRange over the sender's own spans
}
```

A device seals, at upload time, every local change of that document it hasn't yet sealed, in one or more envelopes.

### Peer binding and attribution

Each device writes to a document under peer ids derived from its own key:

```
peer = first 8 bytes, big-endian, of
       SHA-256("bello/crdt-peer/v1" || 0x00 || space id || document id || sender key id || session as u32)
```

`session` is a counter the device keeps for each document. It moves to the next value, and is persisted, every time the app opens the document for writing, before the first commit. Loro warns that two concurrent writers must never share a peer id; a new session per process start, plus one local store per device, guarantees that, and a crash can't lead to reuse. If a derived value is one Loro reserves (chunk D2 checks which), the device skips to the next session.

On receipt, after the envelope layer has accepted the envelope and decrypted it, the core checks:

1. The payload decodes strictly and its document type matches the directory entry for the envelope's document id.
2. `LoroDoc::decode_import_blob_meta(updates, true)` succeeds, the blob holds updates (not a snapshot), and every peer in it is derived from the sender's key id and one of the listed sessions.
3. No ID span in it overlaps a span already received in another envelope with different content. Overlap with identical content is a duplicate and is dropped. Overlap with different content is **equivocation**: both envelopes are quarantined and admins are alerted, as for device sequence numbers.

An envelope failing check 1 or 2 is quarantined. Because the checks depend only on the envelope and the already-accepted set, every device reaches the same result.

So every change is attributed to a device by its peer, and to an author through the log at the envelope's position, with the envelope's signature as proof. Devices show attributions from signed change envelopes as certain.

### Building a document from accepted envelopes

The envelope layer decides which envelopes are accepted (authorisation by log position, cuts, equivocation). The data model turns an accepted set into a document:

1. Create an empty `LoroDoc` and `import_batch` the updates of every accepted change envelope, in `(sender key id, device seq)` order. The CRDT gives the same state in any order; the fixed order makes logs reproducible.
2. Read `ImportStatus.pending`. Changes still pending lack a dependency.
3. Classify each envelope with pending changes by importing, into a scratch copy, the quarantined envelopes as well. If that resolves its pending changes, it depends on a quarantined change and is **dependent-quarantined**. If not, it is **held** until its dependencies arrive.

When the accepted set changes, for example when a device learns of a new cut, the core rebuilds the affected document from scratch. The local working copy is a cache of this function.

### Holds and quarantine

- Held and quarantined changes are never shown in the draft or included in a publish.
- For quarantined work, the app offers each affected author "re-apply my changes": the core forks the document with the quarantined envelopes included, computes the item-level difference from the accepted state for the items those changes touched, and applies it as new changes, attributed to the author's current device.

### Snapshots

A snapshot is a cache that lets a newly paired author device start work without importing every change first.

```
SnapshotPayload = {
  1: uint,              ; payload version (1)
  2: uint,              ; document type code
  3: bstr,              ; Loro snapshot (ExportMode::Snapshot: full history and state)
  4: [* [uint, uint]],  ; covered version vector: [peer, counter end]
  5: bstr .size 32,     ; state hash
}
```

- **Who.** Only devices with write rights for the whole document at their log position: admins and editors, never viewers or device-only members. In version 1 every writer can write every document; if per-document write restrictions are added later, only devices allowed to write the whole document may snapshot it.
- **When.** After 1,000 change envelopes since the last snapshot of the document, at most once a day per device. Duplicates are harmless.
- **What.** Only changes from envelopes the snapshotting device has accepted.
- **State hash.** SHA-256 of the deterministic CBOR encoding of the document's deep value (`get_deep_value`). A float anywhere makes the document invalid.
- **Using one.** A joining device imports the snapshot, shows the state at once with every attribution marked "from a snapshot made by Alex", and in the background fetches the covered change envelopes, runs them through the envelope layer and rebuilds from the accepted set. If the version vector or state hash differs, it discards the snapshot, alerts admins, and continues from the change envelopes.
- **Never decisive.** Acceptance is always decided from change envelopes. The server keeps every change envelope for the life of the space, so the audit trail is complete.
- **Local compaction.** A device may keep its working copy as a shallow snapshot (`ExportMode::ShallowSnapshot`) and drop old envelopes from local storage when space is short, fetching them again from the server for a rebuild or a history view.

## Drafts, publishing and versions

### Draft and published state

```mermaid
flowchart LR
    A[Alex edits on a phone] --> D[(Shared draft<br/>Loro document)]
    R[Ms Rivera edits on a laptop] --> D
    D -->|publish: validate, summarise,<br/>confirm moves| P[Publish envelope<br/>complete published state]
    P --> CD[Sam's tablet]
    P --> WD[Wall display]
    P --> HO[Alex's phone in handover mode]
    P -.->|roll back: a new publish<br/>with an earlier state| P
```

- **The draft** is the Loro document for a type. Every writer edits the same draft, and every member can read it, as the encryption design requires. Drafts are marked in the UI by a dashed edge and a word tag.
- **The published state** is the state in the latest accepted publish of that document, a plain CBOR structure.
- **Pending changes** are the item-level difference between the draft and the latest published state, attributed through the draft's history. Partial publishes, rollbacks and concurrent publishes all fall out of this state-based definition.

Per-author branches were rejected. Selectively merging one author's CRDT changes into another state is not something either library supports cleanly, branches would double the places conflicts arise, and they would hide work the encryption design already lets the whole team read. The UI groups pending changes by author instead.

### Publish payload

The plaintext of a kind 3 envelope:

```
PublishPayload = {
  1: uint,                 ; payload version (1)
  2: uint,                 ; document type code
  3: [uint, uint],         ; schema [major, minor] of the state
  4: [* [uint, uint]],     ; source frontiers of the draft: [peer, counter]
  5: bool,                 ; partial publish
  ? 6: tstr,               ; version name, for example "Swimming words"
  ? 7: tstr,               ; note to the team
  8: uint,                 ; claimed time (Unix seconds, publisher's clock; display only)
  ? 9: [tstr, tstr],       ; effective at: [CivilDate, CivilTime] in the profile time zone
  ? 10: bstr .size 32,     ; base: hash of the publish envelope this was computed against
  ? 11: bstr .size 32,     ; rollback of: hash of the publish envelope whose state this restores
  ? 12: PublishGroup,
  13: bstr,                ; state: deterministic CBOR of the type's published state, zstd-compressed
  14: [* MediaRecord],     ; every media item the state references, including renditions and thumbnails
  15: [* SummaryItem],     ; change summary against the base
}

PublishGroup = { 1: bstr .size 16, 2: [+ bstr .size 16] }   ; group id, member document ids

MediaRecord = {
  1: bstr .size 16,        ; media Id
  2: bstr .size 32,        ; content address
  3: bstr .size 32,        ; media key
  4: uint,                 ; padded length
  5: tstr,                 ; mime
  ? 6: uint, ? 7: uint,    ; width, height
  ? 8: uint,               ; duration in milliseconds
  ? 9: bstr .size 16,      ; rendition Id
}

SummaryItem = {
  1: uint,                 ; item type: 1 page, 2 cell, 3 zone, 4 event, 5 template item, 6 override, 7 setting, 8 voice entry
  2: [+ bstr .size 16],    ; path of Ids, for example [page, cell]
  3: uint,                 ; change: 1 added, 2 changed, 3 moved, 4 hidden, 5 shown, 6 removed, 7 appearance
  ? 4: bstr,               ; "before": the item's CBOR in the base, for calendar items with a change flag
}
```

Each type's published state is the entity tables above, encoded as deterministic CBOR maps with the **#** column as integer keys and without draft-only fields. Trashed items, unplaced cells, unsettled suggestions, adult-only events and author notes are left out. Hidden and reserved cells are included, because the communicator's device needs their positions. Compression happens before the envelope layer pads and encrypts; publish payloads are written by authors only, so compression side channels do not arise.

The communicator's device needs nothing from the draft or the media library to render a publish.

### Publishing

An author who can publish chooses what to publish; the core then:

1. **Validates** the resulting state against every [invariant](#validation-rules-and-invariants). Publishing is blocked while any is broken or any unresolved conflict touches a selected item.
2. **Summarises** the difference from the base publish: added, changed, moved, hidden, shown, removed, and appearance changes (picture or colour).
3. **Asks for confirmations:** every established cell whose rectangle differs from the base must be confirmed one by one ("Sam knows where 'more' is; move it anyway?"); calendar changes that touch the current or next item, or start within `near_minutes`, must be confirmed and get a change card.
4. **Seals** one publish envelope per document, with a publish group when several documents are published together.

A **partial publish** takes selected items from the draft and everything else from the base publish. The core adds items the selection depends on (a new page that a selected link points to, the media it uses) and shows them before sealing. What remains stays pending.

A **publish group** makes a multi-document publish atomic: a device applies the members only when it holds every member envelope of the group, each accepted. If a higher-ordered publish of one member's document arrives first, that document shows the higher one and the rest of the group still applies.

A **scheduled publish** sets `effective_at`. Devices hold it until their clock passes that time and the communicator hasn't selected anything for 60 seconds, so nothing changes mid-message. The state is fixed when the publish is sealed; edits made afterwards stay pending. If a higher-ordered publish becomes effective first, the scheduled one is never shown. When an author publishes while a scheduled publish is waiting, the app says so; because both come from the same draft, the new publish normally contains the scheduled changes too.

**Concurrent publishes.** If Alex and Dr Lee publish at the same time, the encryption design's ordering picks one for every device. The other publisher's app shows that their publish was superseded and which of their changes are still pending (the state-based difference), ready to publish again.

### Versions and rollback

- Every publish is a **version**, with an optional name and note. The version list of a document is its accepted publishes in publish order.
- **Roll back to a version:** a new publish whose state is that version's state (with `rollback_of` set), revalidated against the current schema. Its media blobs are still stored, because blobs are kept while any retained publish references them. Rollback never rewrites history.
- **Revert one publish:** a new publish that applies the reverse of that publish's summary items to the current published state. Items changed again since then are listed as conflicts for the author to settle.
- **Bring the draft back to a version:** an optional follow-up that writes, as one attributed change, the values needed to make the draft match the chosen state. Without it, the later draft edits remain pending.

### Publish rules and calendar live add

The default rule, from the encryption design, is that only kind 3 envelopes reach the communicator's screen. Version 1 defines one exception, **calendar live add**, a field of `PublishRules` in the space settings. It is off by default and only an admin can turn it on.

When it is on, a change envelope to the calendar document is **live-eligible** if:

- the space settings in effect at the envelope's log position have live add on (the signer's write permission at that position is already checked by the envelope layer); and
- every operation in it creates a new event and sets fields of events created in that same envelope, and nothing else: no edits to existing events, no overrides, no template changes, no change flags.

Eligibility is computed from the operations (`export_json_updates` over the envelope's spans), never from the action record, so it is deterministic. The author's app seals each live add in an envelope of its own.

Communicator devices always sync the calendar's change envelopes, so switching the rule on takes effect at once. A device shows a live-added event, read as it stood at the end of its envelope, if no later publish covers the envelope (the envelope's spans fall within the publish's source frontiers). A calendar publish always includes every live-added event within its source frontiers, in its current draft state, so a publish never drops one silently. To avoid surprises during the day, a communicator device doesn't show a live-added event dated on or before the local date on which the device first received it; such an item appears only through a publish.

### What a communicator device renders

For each document, the device renders:

1. the **highest-ordered accepted publish** whose `effective_at` has passed and whose group, if any, is complete, never moving to a lower-ordered one (encryption design);
2. for the calendar, plus live-added events as above;
3. combined with local-only state: message bar, done marks and local quick-setting overrides.

If the latest publish has a schema version the app doesn't support, the device keeps rendering the last publish it can decode and tells adults that an update is needed. A publish whose state fails to decode or breaks a structural invariant is treated as invalid content: it is kept, not shown, and admins are alerted. A missing media blob renders the label without the picture until the blob arrives.

Author devices in handover mode run exactly the same function, so a child sees the same board on a parent's phone as on their own tablet.

## Concurrency and conflicts

### Merge behaviour by value type

| Value | Merge behaviour |
| --- | --- |
| Field holding a plain value (label in one language, state, rectangle, image reference, action list) | Last writer wins by Lamport timestamp, then peer id. Concurrent different writes are a field conflict, surfaced until resolved |
| LocalText | Each language merges separately |
| Maps keyed by Id (pages, cells, events) | Concurrent additions never collide, because Ids are random |
| Movable lists (routine steps, the authors' page list) | Concurrent moves of the same item: one wins, no duplicates. Concurrent inserts: both kept |
| Trash flag against other edits | Both apply: the item is trashed and carries the edits. Surfaced as a conflict |

### Conflicts

Conflicts are computed, not stored. They are a pure function of the draft history since the **merge base**: the source frontiers of the latest accepted publish of the document (or the start of the document). So every device shows the same list, and resolving one means writing a change that causally follows both sides.

**Field conflicts.** The core reads the operations since the merge base (`export_json_updates`), groups map writes by container and key, and finds the writes that no other write in the group causally follows. Two or more such writes with different values form a field conflict.

**Semantic conflicts.** After each merge the core checks the merged draft against the invariants that concurrency can break.

| Conflict | Example | Choices shown | Notes |
| --- | --- | --- | --- |
| Same field, different values | Alex relabels "drink" as "juice"; Ms Rivera, offline, relabels it "water" | Keep mine, keep theirs | "Use both" is offered for list fields such as an event's `words` or `previews`: the union, mine first |
| Two cells in one position | Both add a word to the same empty cell | Use both, keep mine, keep theirs | Use both: the author picks an empty position for the newer cell. Keep one: the other becomes unplaced, not deleted |
| Concurrent moves of one cell | Both move "park" to different places | Keep mine, keep theirs | The rectangle is atomic, so the result is always one person's choice |
| Edit against delete | Dr Lee trashes a page that Alex just added words to | Restore with the edits, keep deleted | |
| Link to a trashed page | A folder button points to a page trashed concurrently | Restore the page, remove the link | Blocks publishing the link |
| Cell overlaps a zone | A zone is placed over cells added concurrently | Move the zone back, unplace the cells | |
| Possible duplicate | Two authors add "swimming" at 16:00 on the same day | Keep both, keep one | A hint, not blocking |

When the person resolving is neither author, the UI shows names in place of "mine" and "theirs". Any writer can resolve a conflict; the resolution is an attributed change with the action `conflict.resolve`.

### Moves and the stable core

A learned word never moves except by an explicit author action. The core enforces this in three places:

1. **At the write.** An **established** cell is one that is visible or hidden in the latest accepted publish. The only core operation that changes an established cell's rectangle is `move_cell` with a move confirmation from the UI, which offers hide or an empty cell first. Imports, AI suggestions, template updates, library adoptions, conflict resolutions and grid changes never move an established cell: AI suggestions go only into empty positions, and "use both" places only the newer, unestablished cell.
2. **In the merge.** Rectangles are atomic, so a merge can't create a position nobody chose. A grid can't shrink past a placed cell; the author moves or unplaces the cell first.
3. **At publish.** Every established cell whose rectangle differs from the base publish, however that happened, needs its own confirmation from the publisher. Nothing moves on the communicator's screen without a person confirming it.

Moves and edits to different fields of the same cell merge: a cell moved by one author and relabelled by another ends up moved and relabelled, with no conflict. Editing a shared zone changes every page that places it, and the publish summary lists each page.

## History and undo

- **Attributed history.** Each document's history is its list of changes: who (device and author), when (claimed time), what (operations) and why (the action record and its note). It can be filtered by item, and publishes appear in it as milestones.
- **In-session undo and redo** use Loro's `UndoManager`, which undoes only this device's own changes, as new changes.
- **Revert one change.** For each field the change wrote, the core restores the value it had just before the change (read with `fork_at` at the change's dependencies), if the field still holds the change's value; fields changed again since are listed as conflicts. Items the change created are trashed; items it trashed are restored.
- **Revert a publish and roll back** are described under [versions and rollback](#versions-and-rollback).
- **Recently hidden** lists cells hidden in the last 90 days, for quick re-showing. Hidden is a state, so hidden cells stay in place indefinitely.
- **Recently deleted** lists trashed items for 90 days. After that, any writer device purges them from the draft as an attributed `purge` change; they remain restorable from history by reverting the change that trashed them. Ninety days covers a school term. Ages come from claimed change times, which is acceptable because retention is a display policy, not a security property.
- **Retention.** The server keeps every envelope and every media blob for the life of the space in version 1. Deleting unreferenced blobs needs a server request that the encryption design doesn't yet define ([open questions](#open-questions)).
- **Partner actions** (modeling selections) are never recorded.

## Sharing

### Copy

A copy needs one device that is a member of both spaces, such as Dr Lee's laptop, which works with Sam's family and another family.

1. **Choose.** The author picks pages, zones, or calendar templates and events. The core lists pages reachable through link cells; the author includes them or lets those links become plain words. No broken link is saved.
2. **Re-identify.** Every page, cell, zone and event gets a new Id; links and WordRefs are rewritten through the mapping.
3. **Media.** For each personal media item, the author chooses once per copy: keep all, replace with symbols, or leave the picture blank. Kept and non-personal media are decrypted from the source and, as the encryption design requires, re-encrypted with fresh keys in the target space, with `source` and `licence` carried over.
4. **Provenance.** Each copied page, cell and zone gets `origin = {kind: "copy", label: <source page name>, source_id: <source Id>, licence: <carried>}`. No source space id is stored.
5. **Land as a draft** in the target, as one `copy.in` change. Nothing is published.

Copies are independent from then on. Cross-household copies where nobody is in both spaces use [public export](#public-export) and import, or a library space.

### Link: library spaces

A **link** keeps pages in step between communicators, for example a family board used by Robin and Casey. It follows the encryption design's constraint directly:

- The shared pages live in a **library space** with its own membership log, keys and admins. Its membership is managed by its own admins and never derived from Robin's or Casey's spaces.
- Each communicator space **adopts** a library publish by copying its page states into its own vocabulary draft, re-encrypting media with fresh keys. The pages carry `link` (a LibraryLink Id) and keep the library's page and cell Ids in `origin.source_id`.
- **LibraryLink** (in the communicator's vocabulary document): `library` (value: space id, genesis hash and label), `pages` (value: library page Ids), `adopted` (value: the adopted publish's envelope hash, log position and counter).
- **Updates are offered, never pushed.** When the library has a higher-ordered publish than the adopted one, authors of each communicator see "update available". Adopting writes the new page states into the draft as one `link.adopt` change, keeping the local visibility choices; the communicator's next publish summary flags any moved established cells for confirmation as usual.
- **Local edits** to linked pages are limited to `state` and `explore` of cells, so each communicator can reveal words at their own pace. Anything else needs either an edit in the library or **unlinking**, which clears `link` and makes the pages ordinary copies.
- **Communicator devices never join library spaces.** What they render is always in their own space's publishes.
- Authors who adopt updates must be members of the library space; the app offers to invite them when a link is created.
- The library space's `used_by` map holds labels that adopting authors write ("Robin", "Casey") for the "Used by" badge.

### Public export

Public export is plaintext by design: OBF or OBZ files written locally, always started by a person, never automatic, and never sent to the sync server. Before export the core lists every personal media item, with the same keep, replace or blank choice (replace is preselected), and flags media whose licence is unknown or restrictive (non-commercial or no-derivatives). The [OBF mapping](#obf-mapping) defines the file contents.

## Several profiles on one device, and handover mode

- **Profiles are spaces.** A device holds one local store per space it is a member of: accepted envelopes, draft working copies, published states, media cache and local-only state, each encrypted under the local storage key. A device can be a member of many spaces: Alex's phone is an author device in Robin's and Casey's spaces; the classroom tablet is a device-only member in three communicators' spaces.
- **The profile list** is local: each space's id plus the name and photo from its latest published settings. On shared tablets the picker shows photos, for communicators who don't read. Switching profiles needs no network and doesn't unload the previous profile's render model, so switching back is instant.
- **Handover mode.** Alex's phone switches into Casey's communicator mode. It renders Casey's published state with the same function a communicator device uses, with the preset from `handover_preset` (or Alex's device entry in `devices`). Author tools are hidden behind the app-level lock described in the encryption design.
- **Handover-ready.** An author marks a space handover-ready on a device. The device then prefetches every media blob and rendered speech file referenced by the latest publishes, and shows whether it is ready. This is what lets a parent's phone stand in, offline, when a child's tablet is lost or flat.

## Render model

The core computes every button's position, so a word sits in the same place on every device. For a page, it returns the grid size, each zone's cells at absolute positions, each page cell's rectangle, state and content, the resolved settings and the colours. Rectangles are in grid units; the app scales the grid to the screen with the preset's gutters and never reflows it on rotation or resize. The core also computes the path from the home page to any word through link cells (for partner tools), the current activity zone contents, and the day's expanded schedule.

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
| `image` | `image_id` referring to `images[]` (`id`, `content_type`, `width`, `height`, `path` in OBZ or `data`, `license`) | The cropped, padded rendering is exported as the image; the ImageRef goes in `ext_bello_image` |
| `audio` | `sound_id` referring to `sounds[]` | |
| MediaItem `licence` and `source` | `license` (`type`, `copyright_notice_url`, `source_url`, `author_name`, `author_url`) | Unknown licences are flagged before export |
| `style.bg`, `style.border` | `background_color`, `border_color` as `rgb(...)` or `rgba(...)` | |
| `state`: hidden | `hidden: true` | |
| `state`: reserved | `hidden: true` plus `ext_bello_state: "reserved"` | |
| `explore` | `ext_bello_explore` | |
| Actions | `load_board` for links (`id`, `path` in OBZ); `action` or `actions` with `:space`, `:home`, `:speak`, `:clear`, `:backspace`, `+letters` | Others as `ext_bello_action`; unknown imported actions kept as tag 13 and exported unchanged |
| Link `mode`: visit | `ext_bello_link_mode: "visit"` | |
| `forms` | `ext_bello_word_forms` | |
| `pos` | `ext_bello_part_of_speech` | On import, `ext_coughdrop_part_of_speech` is also read |
| Zones | Flattened into each page's grid on export, with `ext_bello_zone` on each button | Rebuilt as zones on import when the extension is present; otherwise ordinary cells |
| Activity zone | Fallback cells, with `ext_bello_zone_kind: "activity"` | |
| `scan_groups`, `scan_group` | `ext_bello_scan_groups`, `ext_bello_scan_group` | |
| `origin`, `page.licence` | Board `license` | |
| `obf` maps | Written back as they were | Round trip preserves fields Bello doesn't know |
| Calendar, settings, voice | Not in OBF | Kept outside board files, as the OBF research recommends |

Nothing in the model blocks OBF: every OBF board, button, image, sound, link, action, translation, licence and hidden flag has a home, unknown fields are preserved, and Bello's additions degrade to plain talking buttons in other apps.

## Validation rules and invariants

**When** says where each rule is enforced: **W** when a local change is made (the core refuses the operation), **M** after a merge (surfaced as a conflict, blocks publishing the affected items), **P** when publishing (blocks the publish), **R** when receiving a publish (invalid content: not shown, admins alerted).

| # | Rule | When |
| --- | --- | --- |
| 1 | Every document's `meta.type` matches its directory type; envelopes for ids outside the directory are ignored | R |
| 2 | Ids are unique within their map; every reference (link page, WordRef, zone placement, media Id, scan group, template Id) resolves to a non-trashed item | W, M, P, R |
| 3 | Grid pages have a `grid` within 1 to 24 each way; scene pages have a `background` | W, P, R |
| 4 | A placed cell lies inside its page grid (or zone size); spans are at least 1 | W, M, P, R |
| 5 | No two placed, non-trashed cells overlap, and no cell overlaps a zone placed on its page | W, M, P, R |
| 6 | A grid can't shrink to exclude a placed cell | W |
| 7 | Only `move_cell` with a move confirmation changes an established cell's rectangle; the publisher confirms every moved established cell | W, P |
| 8 | AI suggestions are placed only in empty positions; unsettled suggestions and unapproved AI images are never published | W, P |
| 9 | A link action names a page in the same vocabulary, and `board.home_page` exists. (A page not reachable from home or the keyboard page is only a warning in the publish summary.) | W, M, P |
| 10 | Every cell has a label in the primary language, or an image, or is reserved | P |
| 11 | Every image media item in a format outside PNG, JPEG and WebP has a rendition | W, P |
| 12 | Every media item referenced by a publish has a MediaRecord in it | P, R |
| 13 | Linked pages differ from the adopted library state only in cell `state` and `explore` | W, P |
| 14 | Calendar: dates and times parse; durations are from 1 to 1,440 minutes; weekdays are 1 to 7; override keys name an existing template item | W, P, R |
| 15 | Settings: each field is within its documented range (for example `hold_ms` up to 5,000, `dwell_ms` from 100 to 5,000) | W, P, R |
| 16 | No floating-point values anywhere | W, R |
| 17 | Change payloads: document type matches; peers derive from the sender's key and listed sessions; no conflicting overlap of ID spans | R (change) |
| 18 | Snapshots never change acceptance; a snapshot whose version vector or state hash doesn't match the rebuild is discarded | R (snapshot) |
| 19 | A publish's state decodes strictly at a supported schema version and satisfies rules 2 to 5, 12 and 14 to 16 | R |
| 20 | No unresolved conflict touches a published item | P |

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
| Scanning scope and restart, dwell defaults, keyboard options, speak-on-select default, long messages, undo after Clear | Fields exist; defaults and behaviour left to the product. Undo after Clear is local-only |
| Retention of history and deleted words | **Proposed:** history for the life of the space; Recently deleted for 90 days |
| Whether "Can publish" is separate for every team | **Settled** by the encryption design: a flag per author per space |
| Edits made while a publish is scheduled | **Settled:** the scheduled state is fixed; later edits stay pending; a higher publish supersedes it |
| Holding a scheduled publish while the communicator is mid-message | **Settled:** held until 60 seconds without a selection; the threshold can be tuned |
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

- **Fixtures.** A generated board set of 5,000 cells over 120 pages, a year of calendar with three templates, and a media library of 2,000 items. Benchmarks for load, merge, publish and render on the fixtures run in CI and on one low-end Android device before release.
- **Deterministic acceptance and rebuild.** Property tests: any interleaving of the same accepted envelopes gives the same document and state hash; removing any accepted envelope quarantines exactly its dependents; snapshots verify or are discarded.
- **Peer binding.** Envelopes with peers from another device, undeclared sessions, snapshot blobs in change envelopes, or overlapping spans with different content are all quarantined.
- **Conflicts.** Scripted concurrent edits for every row of the conflict table give the same conflict list on every device, and each choice resolves it.
- **Stable core.** Property tests: no operation other than a confirmed `move_cell` changes an established cell's rectangle; no merge produces a rectangle that neither side wrote; a publish that moves an established cell without confirmation is refused.
- **Publishing.** Partial publishes, groups, scheduled publishes, concurrent publishes, rollbacks, live add on and off at different log positions, and unsupported schema versions, in the multi-device harness from the encryption design.
- **Round trips.** Draft to published state to draft for every entity; OBF mapping tests are added with the later import and export work, using the official examples.

## Implementation chunks

Each chunk is one pull request, in the `bello-model` crate unless stated. Chunks D1 to D3 need nothing from the encryption work. Chunk D4 defines the boundary that encryption chunk 4 (envelopes) plugs into: encryption chunks 4 and 5 provide the accepted set, and until they land, D4 tests use an in-memory acceptance stub with the same interface.

1. **D1: Types and published-state encoding.** Ids, value types, LocalText, Rect, Area, ImageRef, Licence, Provenance; deterministic CBOR for every published state with integer keys from the field tables; strict decoders; the invariant framework. Adds `docs/design/data-model-wire-format.md` with the CDDL for every published state and test vectors.
2. **D2: Vocabulary draft on Loro.** Pinned `loro`; pages, cells, zones, actions, word forms; the action API (add, edit, hide, show, reserve, trash, restore, `move_cell` with confirmation, grid resize rules); action records; peer derivation and sessions; invariants 2 to 10 at write time. Benchmarks on the 5,000-cell fixture, and confirmation of the change-merging and reserved-peer details.
3. **D3: Media library.** Media items, renditions and thumbnails rule, source, licence, personal flag, AI approval, ImageRef rendering parameters; the calls to the encryption STREAM code from encryption chunk 1 behind a trait.
4. **D4: Change payloads and rebuild.** ChangePayload, peer binding checks, span overlap checks, building a document from an accepted set, holds and dependent quarantine, re-apply my changes. Depends on encryption chunk 4 for real envelopes.
5. **D5: Publishing.** PublishPayload, published vocabulary state, summaries, move confirmations, partial publish, groups, scheduled publish, concurrent publishes, rollback and revert, and the communicator render selection. Depends on D2 to D4 and on encryption chunk 5 for ordering inputs.
6. **D6: Conflicts, history and undo.** Field and semantic conflict detection since the merge base, resolution actions, attributed history, revert one change, UndoManager integration, recently hidden and deleted, purge.
7. **D7: Calendar.** Events, templates, week plan, overrides, day expansion, change flags with "before" capture at publish, view settings, calendar publishes with near-window confirmations, and live-add eligibility and display.
8. **D8: Settings, voice and render model.** Profile, presets, device assignments, resolution order, team and partner settings; voices, pronunciations and render keys; the render model (page layout, zones, activity zone, paths) exposed through `bello-ffi` with Swift and Kotlin smoke tests.
9. **D9: Snapshots.** Production rules, payload, background verification, local shallow compaction. Can follow D4 at any time.
10. **D10: Copy and library links.** Copy with closure and link repair, personal media choices, re-encryption through the encryption layer, provenance; library spaces, adoption, update available, local visibility overrides, unlink. Depends on D5 and on encryption chunks 6, 8 and 9 for real spaces.
11. **D11: Profiles and handover.** Per-space local stores (with encryption chunk 11), the profile list, handover-ready prefetch, and handover rendering parity tests.

Later, outside these chunks: OBF import and export (decision 0009), tested by round trips on the official examples.

```mermaid
flowchart TD
    D1 --> D2 --> D3
    D2 --> D4
    E4[Encryption chunk 4: envelopes] --> D4
    D3 --> D5
    D4 --> D5
    E5[Encryption chunk 5: membership log] --> D5
    D5 --> D6
    D5 --> D7
    D5 --> D8
    D4 --> D9
    D5 --> D10
    D3 --> D10
    D8 --> D11
    E11[Encryption chunk 11: local storage] --> D11
```

## Open questions

1. **Communicator-written data.** Synced done marks, favourites and communicator-made phrases need a writable kind for communicator devices (encryption open question 2). Version 1 keeps them local.
2. **Media garbage collection.** Deleting blobs that no retained draft or publish references needs a server request that the encryption design doesn't define, with rules for who may ask. Version 1 keeps every blob.
3. **Per-document write restrictions.** Whether only admins should edit voice and settings. This would need a policy in the space settings that clients enforce by log position, and would narrow who may snapshot those documents.
4. **Live add on the same day.** The rule that hides live-added events dated on or before their first-seen day depends on each device's clock, so two devices can briefly differ. An alternative is to allow live add only for events at least one day after the envelope's claimed time.
5. **Compression.** zstd for publish payloads is assumed; chunk D1 confirms the crate and level, or drops compression if sizes are small enough.
6. **Local edits of linked pages.** Whether communicators need more than per-cell visibility on linked pages, which would require three-way merges on adoption.
7. **Retention defaults.** Ninety days for Recently deleted and recently hidden need confirmation with families and schools.
8. **Conflict detection cost.** Scanning operations since the last publish is linear in pending work; if teams go long without publishing, the core may need a cached index.

## References

- [Encryption and key management](encryption.md), accepted.
- Loro: [crates.io](https://crates.io/crates/loro), [documentation for 1.21.4](https://docs.rs/loro/1.21.4/loro/).
- Automerge: [crates.io](https://crates.io/crates/automerge), [documentation for 0.13.0](https://docs.rs/automerge/0.13.0/automerge/).
- [Open Board Format specification](https://www.openboardformat.org/docs) and [examples](https://www.openboardformat.org/examples).
- RFC 8949 (CBOR, section 4.2.1 deterministic encoding), RFC 8610 (CDDL), RFC 4648 (base32), BCP 47 (language tags), ISO 8601 (dates and ISO weeks).
