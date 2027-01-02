---
title: Data model wire format
status: review
updated: 2027-01-01
summary: Normative CDDL for the value types and every published state, the Loro deep value encoding behind the state hash, decoder rules, nesting depths and test vectors.
---

# Data model wire format

This document is **normative**. It is the byte-level companion to the [data model](data-model.md), as the [encryption wire format](encryption-wire-format.md) is to the encryption design. `data-model.md` governs meaning and behaviour; this document governs bytes. Where the two disagree on bytes, this document wins once accepted; a disagreement on meaning is a bug to be fixed here.

Everything here uses the encryption wire format's notation (section 1.1), deterministic CBOR profile (section 1.2) and decoder requirements (section 1.3) unchanged. This document adds the data model's structures and the rules for decoding them. Choices this document makes where the data model was silent or ambiguous are listed in [choices made here](#10-choices-made-here), for review.

The structures in the data model's own CDDL (`ChangePayload`, `SnapshotPayload`, `PublishPayload`, `MediaRecord`, `SummaryItem`, `SpaceSettings`) are not repeated. A publish payload's field 13 holds the zstd-compressed `enc()` of the published state below that matches its document type (field 2).

## Contents

1. [Mapping rules](#1-mapping-rules)
2. [Common types](#2-common-types)
3. [Vocabulary state](#3-vocabulary-state)
4. [Calendar state](#4-calendar-state)
5. [Settings state](#5-settings-state)
6. [Voice state](#6-voice-state)
7. [Deep value and state hash](#7-deep-value-and-state-hash)
8. [Nesting depth](#8-nesting-depth)
9. [Decoder requirements](#9-decoder-requirements)
10. [Choices made here](#10-choices-made-here)
11. [Test vectors](#11-test-vectors)

## 1. Mapping rules

The data model's [encoding table](data-model.md#encoding-published-states-and-hashes), stated precisely:

| Data model structure | Encoding |
| --- | --- |
| Entity with a **#** column (page, cell, zone, event) | Map keyed by the **#** column |
| Root of a published state, and the named maps inside it (`board`, `view`, `profile`, `partner`) | Map keyed by the 1-based position of each container or field in the order the data model writes it. `meta` is not part of the state: the type and schema are fields 2 and 3 of the publish payload |
| Entity without a **#** column (template, preset) and small value structure | Map keyed by each field's 1-based position in the order the data model writes it. Draft-only fields are not counted |
| Rect, Area, grid and zone sizes, zone placements | Fixed-length arrays |
| Action | Array starting with the action's tag |
| Enumerated string | Unsigned integer, the value's 1-based position in its list. Where a field holds either an enumerated string or an Id, the Id is a 16-byte byte string |
| Collection keyed by Id, author id or device key id | `pairs<K, V>`: array of `[key, value]`, sorted by the key's 16 bytes, no duplicate keys |
| Collection keyed by text | `pairs<K, V>`: array of `[key, value]`, sorted by the key's UTF-8 bytes (not by its CBOR encoding), no duplicate keys |
| List | Array in list order |
| Null | Omitted: an absent field means null |
| Empty collection, list or LocalText | Omitted |
| Nullable small value structure whose every field is absent (Licence, cell style, place, override patch) | Omitted: the structure is null. An empty map is never encoded for these |

Every array in a published state is therefore non-empty, and no published state contains `null`.

## 2. Common types

```cddl
id            = bstr .size 16      ; an entity or media Id
author-id     = bstr .size 16      ; wire format author-id
device-key-id = bstr .size 16      ; wire format device-id
space-id      = bstr .size 16
hash32        = bstr .size 32
u32           = 0..4294967295
colour        = u32                ; 0xRRGGBBAA
lang          = tstr               ; BCP 47 language tag, section 9.3
civil-date    = tstr               ; "YYYY-MM-DD", section 9.3
civil-time    = tstr               ; "HH:MM", section 9.3

pairs<K, V>   = [+ [K, V]]         ; sorted by key bytes, no duplicate keys
id-map<V>     = pairs<id, V>

LocalText     = pairs<lang, tstr>

Rect = [row: u32, col: u32, rows: 1..4294967295, cols: 1..4294967295]
Area = [x: 0..10000, y: 0..10000, w: 0..10000, h: 0..10000]   ; units of 1/10,000

ImageRef = {
  1: id,                           ; media
  ? 2: Area,                       ; crop; absent: the whole image
  3: fit,
  ? 4: colour,                     ; bg
  5: 0..200,                       ; pad, per mille of the cell
  6: bool,                         ; animate
}
fit = &(contain: 1, cover: 2)

Licence = {                        ; at least one field: an unknown Licence is absent
  ? 1: tstr,                       ; spdx
  ? 2: tstr,                       ; text
  ? 3: tstr,                       ; url
  ? 4: tstr,                       ; author
  ? 5: tstr,                       ; author_url
}

Provenance = {
  1: provenance-kind,
  2: tstr,                         ; label
  ? 3: tstr,                       ; source_id, opaque
  ? 4: Licence,
  ? 5: tstr,                       ; obf_id
}
provenance-kind = &(copy: 1, import: 2, starter: 3, library: 4)

scheme                 = &(none: 1, fitzgerald: 2, goossens: 3) / id
scheme-or-inherit      = &(inherit: 1, none: 2, fitzgerald: 3, goossens: 4) / id
auto-return            = &(home: 1, stay: 2)
auto-return-or-inherit = &(inherit: 1, home: 2, stay: 3)
```

In the Loro draft, Ids are 26-character base32 text; in published states they are always byte strings.

## 3. Vocabulary state

Root containers in data model order: `meta` (not in the state), `board`, `pages`, `zones`, `links`, `used_by`.

```cddl
VocabularyState = {
  1: Board,
  ? 2: id-map<Page>,
  ? 3: id-map<Zone>,
  ? 4: id-map<LibraryLink>,
  ? 5: id-map<UsedBy>,
}

Board = {
  1: id,                           ; home_page
  ? 2: id,                         ; keyboard_page
  3: scheme,                       ; colour_scheme
  4: auto-return,
  ? 5: [+ id],                     ; page_order, the authors' page list
  ? 6: id-map<ColourScheme>,       ; schemes
}

ColourScheme = {
  ? 1: LocalText,                  ; name
  ? 2: pairs<tstr, colour>,        ; colours: part of speech => colour
}

Page = {
  ? 1: LocalText,                  ; name
  2: page-kind,
  ? 3: [rows: 1..24, cols: 1..24], ; grid; grid pages only
  ? 4: ImageRef,                   ; background; required for scene pages
  5: auto-return-or-inherit,
  6: scheme-or-inherit,            ; colour_scheme
  ? 7: id-map<[row: u32, col: u32]>, ; zones placed on this page
  ? 8: id-map<Cell>,               ; cells
  ? 9: id-map<ScanGroup>,
  ? 10: id,                        ; link: a LibraryLink Id
  ? 11: LocalText,                 ; description
  ? 12: Provenance,                ; origin
  ? 13: pairs<tstr, tstr>,         ; obf: unknown OBF fields as JSON text
}
page-kind = &(grid: 1, scene: 2)

ScanGroup = {
  1: tstr,                         ; name
  2: uint,                         ; order
}

Cell = {
  ? 1: Rect,                       ; grid pages and zones
  ? 2: Area,                       ; scene pages: the hotspot
  3: cell-state,
  4: bool,                         ; explore
  ? 5: LocalText,                  ; label
  ? 6: LocalText,                  ; speak
  ? 7: pairs<lang, [+ WordForm]>,  ; forms
  ? 8: tstr,                       ; pos: part of speech
  ? 9: ImageRef,                   ; image
  ? 10: CellAudio,                 ; audio
  ? 11: [+ Action],                ; actions; absent: the default (Word)
  ? 12: CellStyle,                 ; style
  ? 13: id,                        ; scan_group
  ? 14: Provenance,                ; origin
  ? 15: pairs<tstr, tstr>,         ; obf
}
cell-state = &(visible: 1, hidden: 2, reserved: 3)

WordForm = {
  1: tstr,                         ; tag
  2: tstr,                         ; label
  ? 3: tstr,                       ; speak, if different from the label
}

CellAudio = {
  1: id,                           ; media
  2: audio-mode,
}
audio-mode = &(instead: 1, after: 2)

CellStyle = {                      ; at least one field: no explicit colours is absent
  ? 1: colour,                     ; bg
  ? 2: colour,                     ; border
  ? 3: colour,                     ; text
}

Action = [1]                       ; word
       / [2]                       ; speak now
       / [3, page: id, mode: link-mode]
       / [4]                       ; home
       / [5]                       ; back
       / [6]                       ; clear
       / [7]                       ; backspace
       / [8]                       ; speak message
       / [9]                       ; space
       / [10]                      ; open keyboard
       / [11, text: tstr]          ; letters
       / [12, tag: tstr]           ; word form modifier
       / [13, raw: tstr]           ; unknown OBF action, preserved
link-mode = &(go: 1, visit: 2)

Zone = {
  ? 1: LocalText,                  ; name
  2: zone-kind,
  3: [rows: 1..24, cols: 1..24],   ; size
  ? 4: id-map<Cell>,               ; cells, rect relative to the zone
  ? 5: Provenance,                 ; origin
}
zone-kind = &(shared: 1, activity: 2)

; LibraryLink and UsedBy are provisional until chunk D11 builds library links.
LibraryLink = {
  1: LibraryRef,                   ; library
  2: [+ id],                       ; pages: library page Ids
  3: AdoptedPublish,               ; adopted
}
LibraryRef = {
  1: space-id,
  2: hash32,                       ; genesis entry hash
  3: tstr,                         ; label
}
AdoptedPublish = {
  1: hash32,                       ; envelope hash of the adopted publish
  2: uint,                         ; log position (seq)
  3: uint,                         ; publish counter
}
UsedBy = {
  1: tstr,                         ; label
}
```

## 4. Calendar state

Root containers in data model order: `meta` (not in the state), `events`, `templates`, `week_plan`, `default_template`, `overrides`, `view`.

```cddl
CalendarState = {
  ? 1: id-map<Event>,              ; events
  ? 2: id-map<Template>,           ; templates
  ? 3: pairs<iso-week, week-plan-entry>,
  ? 4: id,                         ; default_template
  ? 5: pairs<occurrence-key, Override>,
  6: View,
}
iso-week        = tstr             ; "YYYY-Www", section 9.3
occurrence-key  = tstr             ; "<template item Id in base32>@<civil-date>", section 9.3
week-plan-entry = id / &(none: 1)

Event = {
  1: civil-date,                   ; date
  event-fields,
}

TemplateItem = {
  1: 1..7,                         ; weekday, Monday = 1
  event-fields,
}

event-fields = (
  2: civil-time,                   ; start
  3: 1..1440,                      ; duration in minutes
  4: bool,                         ; time_fixed
  ? 5: LocalText,                  ; title
  ? 6: ImageRef,                   ; image
  ? 7: Place,                      ; place
  ? 8: [+ WordRef],                ; words
  ? 9: [+ WordRef],                ; model_words
  ? 10: [+ Step],                  ; steps, in list order
  ? 11: [+ Preview],               ; previews
  12: confirmation,
  ? 13: Change,                    ; change
  ? 14: [+ uint],                  ; reminders, minutes before
  15: bool,                        ; timer
  16: EventSource,                 ; source
)
confirmation = &(confirmed: 1, maybe: 2)

Place = {                          ; at least one field: otherwise absent
  ? 1: LocalText,                  ; label
  ? 2: ImageRef,                   ; image
}

WordRef = CellWordRef / InlineWordRef
CellWordRef = {
  1: id,                           ; page
  2: id,                           ; cell
}
InlineWordRef = {
  3: LocalText,                    ; label, never empty
  ? 4: ImageRef,                   ; image
  ? 5: LocalText,                  ; speak
}

Step = {
  1: id,
  ? 2: LocalText,                  ; title
  ? 3: ImageRef,                   ; image
}

Preview = {
  1: id,                           ; media
  ? 2: LocalText,                  ; caption
}

Change = {
  1: change-status,
  ? 2: tstr,                       ; note
  ? 3: ImageRef,                   ; card; absent: the familiar change symbol
  4: uint,                         ; announce_days
  ? 5: civil-date,                 ; details_by
}
change-status = &(new: 1, changed: 2, cancelled: 3, details_soon: 4)

EventSource = {
  1: source-kind,
  ? 2: tstr,                       ; uid
}
source-kind = &(manual: 1, external: 2)

Template = {
  ? 1: LocalText,                  ; name
  ? 2: id-map<TemplateItem>,       ; items
}

Override = {
  1: bool,                         ; cancelled
  ? 2: Patch,                      ; patch
  ? 3: Change,                     ; change
  ? 4: [+ clearable-field],        ; fields the patch sets to null or empty, ascending, no duplicates
}

Patch = {                          ; at least one field: otherwise absent
  ? 2: civil-time,
  ? 3: 1..1440,
  ? 4: bool,
  ? 5: LocalText,
  ? 6: ImageRef,
  ? 7: Place,
  ? 8: [+ WordRef],
  ? 9: [+ WordRef],
  ? 10: [+ Step],
  ? 11: [+ Preview],
  ? 12: confirmation,
  ? 13: Change,
  ? 14: [+ uint],
  ? 15: bool,
  ? 16: EventSource,
}
clearable-field = &(title: 5, image: 6, place: 7, words: 8, model_words: 9,
                    steps: 10, previews: 11, change: 13, reminders: 14)

View = {
  1: default-view,
  2: 3..5,                         ; strip_len
  3: 0..60,                        ; look_ahead_days
  4: bool,                         ; locked
  5: bool,                         ; show_maybe
  6: done-display,
  7: 0..60,                        ; announce_days
  8: 0..1440,                      ; near_minutes
  ? 9: civil-time,                 ; publish_at
  10: 0..600,                      ; change_card_seconds
}
default-view = &(now_next: 1, strip: 2, day: 3, week: 4)
done-display = &(tray: 1, in_place: 2)
```

A field number listed in an override's field 4 must not also be a key of its patch.

## 5. Settings state

Root containers in data model order: `meta` (not in the state), `profile`, `presets`, `default_preset`, `devices`, `handover_preset`, `team`, `partner`.

```cddl
SettingsState = {
  1: Profile,
  ? 2: id-map<Preset>,             ; presets
  3: id,                           ; default_preset
  ? 4: pairs<device-key-id, DeviceAssignment>,   ; devices
  ? 5: id,                         ; handover_preset
  ? 6: pairs<author-id, TeamMember>,             ; team
  7: Partner,
}

Profile = {
  1: tstr,                         ; name
  ? 2: ImageRef,                   ; photo
  3: [+ lang],                     ; languages, first is primary
  4: tstr,                         ; timezone, IANA name
  ? 5: author-id,                  ; communicator_author
}

DeviceAssignment = {
  ? 1: id,                         ; preset
  ? 2: tstr,                       ; label
}

TeamMember = {
  ? 1: ImageRef,                   ; photo
  ? 2: tstr,                       ; relationship
}

Partner = {
  1: bool,                         ; usage_logging
  2: remote-modeling,
}
remote-modeling = &(off: 1, ask: 2, standing: 3)

Preset = {
  ? 1: LocalText,                  ; name
  2: Touch,
  3: Scan,
  4: Gaze,
  5: Display,
  6: Speech,
  7: Navigation,
  8: Feedback,
}

Touch = {
  1: &(down: 1, up: 2, first_contact: 3),         ; activation
  2: 0..5000,                                     ; hold_ms
  3: 0..3000,                                     ; repeat_ignore_ms
  4: bool,                                        ; ignore_multi_touch
}

Scan = {
  1: bool,                                        ; enabled
  2: &(auto: 1, step: 2, step_timeout: 3, hold: 4),          ; style
  3: &(row_col: 1, col_row: 2, linear: 3, groups: 4),        ; pattern
  4: 250..10000,                                  ; rate_ms
  5: 0..10000,                                    ; first_pause_ms
  6: 1..20,                                       ; loops
  7: &(page_start: 1, current: 2),                ; restart
  8: &(press: 1, release: 2),                     ; accept_on
  9: bool,                                        ; auditory
  10: &(speaker: 1, headphones: 2),               ; prompt_output
}

Gaze = {
  1: 100..5000,                                   ; dwell_ms
  2: &(dwell: 1, switch: 2, tap: 3),              ; select_by
  3: bool,                                        ; cursor_visible
  4: &(none: 1, top: 2, bottom: 3, left: 4, right: 5),       ; rest_region
}

Display = {
  1: &(above: 1, below: 2, hidden: 3),            ; label_position
  2: bool,                                        ; show_images
  3: 50..300,                                     ; text_scale_pct
  4: 0..30,                                       ; gutter_pct
  5: bool,                                        ; high_contrast
  6: scheme-or-inherit,                           ; colour_scheme
  7: &(shown: 1, hidden: 2),                      ; message_bar
  8: bool,                                        ; symbols_in_bar
  9: bool,                                        ; word_on_select
}

Speech = {
  1: bool,                                        ; speak_on_select
  2: bool,                                        ; clear_after_speak
  3: bool,                                        ; auditory_fishing
}

Navigation = {
  1: auto-return-or-inherit,                      ; auto_return
  2: bool,                                        ; swipe_paging
}

Feedback = {
  1: bool,                                        ; click_sound
  2: bool,                                        ; highlight
}
```

## 6. Voice state

Root containers in data model order: `meta` (not in the state), `voices`, `prompt_voice`, `pronunciations`, `renders`.

```cddl
VoiceState = {
  ? 1: pairs<lang, VoiceChoice>,   ; voices
  ? 2: VoiceChoice,                ; prompt_voice
  ? 3: id-map<Pronunciation>,      ; pronunciations
  ? 4: pairs<render-key, Render>,  ; renders
}

VoiceChoice = {                    ; also the first element of the render key input
  1: &(bundled: 1, system: 2),     ; engine
  2: tstr,                         ; voice
  3: tstr,                         ; version
  4: 25..400,                      ; rate_pct
  5: 25..400,                      ; pitch_pct
  6: 25..400,                      ; volume_pct
}

Pronunciation = {
  1: lang,
  2: tstr,                         ; written
  3: tstr,                         ; spoken
  4: bool,                         ; whole_word
  5: bool,                         ; case_sensitive
}

render-key = tstr                  ; 64 lowercase hex digits
Render = {
  1: id,                           ; media
}
```

## 7. Deep value and state hash

The state hash covers the whole draft document, including draft-only fields, through the Loro deep value: `SHA-256("bello/state/v1" || 0x00 || enc(DeepValue))` (wire format section 4.4).

```cddl
DeepValue = DeepMap / DeepList / tstr / bstr / bool / null / deep-int
DeepMap   = [1, * (key: tstr, value: DeepValue)]   ; keys ascending by UTF-8 bytes, no duplicates
DeepList  = [2, * DeepValue]                       ; a list or movable list, in order
deep-int  = 0..9223372036854775807                 ; a non-negative Loro I64
```

- A Loro map is an array holding the marker 1, then each key and its value in turn. A list or movable list is an array holding the marker 2, then its items. The markers keep maps and lists apart: without them, the map `{"a": 1}` and the list `[["a", 1]]` would encode identically and so share a state hash.
- An empty map is `[1]` (`0x8101`) and an empty list `[2]` (`0x8102`), so the state hash input, like every other structure, contains no empty arrays.
- Ids appear as the base32 text they are stored as, author and device ids as hex text, and values exactly as stored: draft values are not converted to their published encodings.
- A negative `I64`, a `Double`, or a container type Bello doesn't use (text, tree, counter) makes the document invalid and it has no state hash. Loro's own deep value turns a text container into a string and a counter into a float, so the core builds the deep value by walking the document's containers and reports such containers itself (chunk D2).
- A document whose deep value would nest more than 16 levels is invalid in the same way.

## 8. Nesting depth

Levels of arrays and maps on the deepest path of each structure, counting the outermost (wire format section 1.2 allows 16). Scalars don't count.

| Structure | Deepest path | Levels |
| --- | --- | --- |
| Vocabulary state | state, pages, pair, page, cells, pair, cell, forms, pair, form list, WordForm | 11 |
| Calendar state | state, templates, pair, template, items, pair, item, words, WordRef, image, crop | 11 |
| Calendar state, overrides | state, overrides, pair, override, patch, words, WordRef, image, crop | 9 |
| Settings state | state, team, pair, member, photo, crop; or state, presets, pair, preset, name, pair | 6 |
| Voice state | state, voices, pair, VoiceChoice | 4 |
| State hash input, calendar draft | root, templates, template, items, item, words, WordRef, image, crop | 9 |
| State hash input, vocabulary draft | root, pages, page, cells, cell, forms, form list, WordForm | 8 |

Every structure leaves at least 5 levels of headroom. The state hash input's depth depends on values authors' devices write, so a depth above 16 there is checked and makes the document invalid (section 7) rather than being ruled out by the schema. `crates/bello-model/tests/depth.rs` builds each deepest path and checks these numbers; a structure change updates both.

## 9. Decoder requirements

In addition to wire format section 1.3, a decoder of a published state or a deep value MUST reject, with no partial result:

1. `null` anywhere in a published state (error `null`);
2. an empty array anywhere in a published state (`empty-list`), and an empty map for Licence, CellStyle, Place or Patch (`empty-structure`);
3. a keyed collection whose keys are out of order (`unsorted-collection`) or repeated (`duplicate-collection-key`), comparing the keys' bytes;
4. a `[key, value]` pair or other fixed-shape array (Rect, Area, grid, size, zone placement, Action) with the wrong number of elements (`wrong-length`);
5. an integer outside the range the CDDL gives, including `u32` (`out-of-range`), and an enumerated value outside its list (`bad-enum`);
6. a text value that breaks the syntax in section 9.3 (`bad-text`);
7. in a deep value, an array that doesn't start with marker 1 or 2 (`wrong-length` if empty, `bad-enum` for another integer, `wrong-type` otherwise), a map with a key left over (`wrong-length`), a non-text map key (`wrong-type`), and an integer above 2^63 - 1 (`out-of-range`).

The error codes are those in the vector files (section 11). Each invalid vector has a single fault, so decoders need not agree on which error they report for an encoding with several.

### 9.1 Ranges and invariants

Ranges written in the CDDL (grid sizes, durations, weekdays, percentages, settings ranges, `pad`, Area units) are decode errors. The data model's invariants ([validation rules](data-model.md#validation-rules-and-invariants)) that relate several fields or entities, such as a cell lying inside its grid, no overlapping cells, references resolving and an Area lying within its page (x + w and y + h at most 10,000), are checked on the decoded state, as rule 19 requires.

### 9.2 Required and optional fields

Fields without `?` are required even when they have a product default: the publisher writes the value in effect. A field the data model marks "or null", and every LocalText, collection and list field, is optional.

### 9.3 Text syntax

| Type | Syntax |
| --- | --- |
| `lang` | Subtags separated by `-`, each 1 to 8 ASCII letters or digits; the first subtag 2 to 8 letters, or `x` for a private-use tag; a single-character subtag followed by at least one more subtag; and the canonical case of RFC 5646 section 2.1.1: lowercase, except that a subtag that is neither first nor after a single-character subtag is uppercase if it has 2 characters and title case if it has 4 (`en-GB`, `sr-Latn-RS`, `es-419`). Language tags are compared as bytes, so each tag has exactly one accepted spelling. Whether subtags are registered is not checked |
| `civil-date` | `YYYY-MM-DD`, four-digit year 0000 to 9999, a date that exists in the proleptic Gregorian calendar |
| `civil-time` | `HH:MM`, 00:00 to 23:59 |
| `iso-week` | `YYYY-Www`, a week that exists in that ISO 8601 week-numbering year (W01 to W52 or W53) |
| `occurrence-key` | 26 base32 characters of an Id, `@`, then a `civil-date` |
| `render-key` | 64 lowercase hex digits |
| Id in base32 (Loro drafts, occurrence keys) | Exactly 26 characters of the lowercase RFC 4648 alphabet `a-z2-7`, no padding, with the 2 unused bits of the last character zero |

Text is otherwise any valid UTF-8, including the empty string. Encoders normalise human-entered text to NFC (wire format section 1.4); decoders don't check normalisation.

## 10. Choices made here

Points where `data-model.md` was silent, ambiguous or in need of a fix. Items 1 to 4 and 6 also change `data-model.md` in the same pull request.

1. **Markers in the deep value encoding.** The data model encoded a Loro map as an array of `[key, value]` pairs and a list as a plain array, so a map and a list of two-element arrays could share an encoding and a state hash. Maps are now `[1, key, value, ...]` and lists `[2, item, ...]` (section 7). This also brings every container down to one nesting level and removes the exception for empty arrays in the state hash input.
2. **Nesting depth.** The data model estimated "about 15 of 16 levels" on the path calendar, overrides, patch, words, WordRef, image, crop. Counted exactly, that path is 9 levels in the published state; the deepest published paths are 11 levels, and the deepest state hash input path, which under the old mapping would have been exactly 16 (templates, items, words, WordRef, image, crop), is 9 (section 8).
3. **Root and named maps.** The data model gives no keys for root containers or for `board`, `view`, `profile` and `partner`. They are keyed by position, like small value structures, and `meta` is left out because the publish payload already carries the type and schema.
4. **All-absent structures.** A Licence with every field null already meant the same as a null Licence; the same holds for cell style, place and an override patch. Each is encoded as absent and an empty map is rejected, so each value has one encoding. Templates, device assignments and team members may be empty maps, because an entry in a collection is not the same as no entry.
5. **WordRef keys.** The two forms use keys 1 and 2 (`page`, `cell`) and 3 to 5 (`label`, `image`, `speak`), their positions across both field lists, so a decoder tells them apart by their keys.
6. **Clearing a field in an override.** A patch can set an event field to null or empty for one occurrence (no picture, no words, no change flag), but null is never encoded, so an absent patch key can only mean "not patched". Override field 4 lists the cleared fields.
7. **Enumerations that extend another list.** `scheme-or-inherit` and `auto-return-or-inherit` number `inherit` 1 and then the base list's values in order, following the rule that the integer is the value's position in the list the field's type gives.
8. **Colour scheme colours.** The data model writes `colours` as a list of `[pos, Colour]`. It is a mapping from part of speech to colour, so it is encoded as a text-keyed collection, sorted and without duplicates.
9. **Field types the data model leaves open.** WordForm `label` is required and `speak` optional, as for a cell; a step's `title` is LocalText, as for an event; a scan group's `name` is text and `order` an unsigned integer; VoiceChoice `voice` and `version` are text; zone sizes are 1 to 24, as for grids; a change's `announce_days` has no range until chunk D8 sets one; reminders are a list in the order written.
10. **Fields published because the data model doesn't mark them draft-only:** `board.page_order`, `links` and `used_by`. LibraryLink's exact shape is provisional until chunk D11.
11. **Language tags** must be in canonical case (section 9.3), so `en-GB` and `en-gb` can't both be keys of one LocalText.
12. **Ranges are decode errors** (section 9.1), so a publish outside them fails rule 19 at decoding rather than after it.

## 11. Test vectors

Vector files follow the wire format's conventions (section 13.1) and live next to it in `docs/design/vectors/`:

| File | Contents |
| --- | --- |
| `data-model-values.json` | Encodings of Id, LocalText, Rect, Area, ImageRef, Licence, Provenance, CivilDate, CivilTime and Colour, and rejected encodings for each rule in sections 1 and 9 and the profile: non-minimal integers and lengths, indefinite lengths, floats, negative integers, tags, truncation, trailing bytes, unsorted and duplicate map keys, text map keys, invalid UTF-8, null present, zero-based and unknown keys, missing keys, empty lists and structures, unsorted and duplicate collection keys, wrong lengths and sizes, bad enums, out-of-range values and bad text |
| `data-model-state-hash.json` | Deep values with their encodings, depths and state hashes, including an empty document, every scalar, key order by UTF-8 bytes, a map and a list of pairs that differ, a vocabulary draft, the deepest calendar draft path and a 16-level value; invalid deep values (negative integer, float, text container, 17 levels); rejected deep value encodings |

`generate_data_model_vectors.py` in the same directory writes both files. It is an independent implementation of this document using only the Python standard library, and its output is deterministic. The Rust tests in `crates/bello-model/tests/vectors.rs` check the Rust implementation against the files. Vectors for complete published states are added by the chunks that implement them (D5 vocabulary, D8 calendar, D9 settings and voice).
