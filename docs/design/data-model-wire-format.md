---
title: Data model wire format
status: review
updated: 2027-01-02
summary: Normative CDDL for the value types and every published state, the Loro deep value encoding behind the state hash, decoder rules, nesting depths and test vectors.
---

# Data model wire format

This document is **normative**. It is the byte-level companion to the [data model](data-model.md), as the [encryption wire format](encryption-wire-format.md) is to the encryption design. `data-model.md` governs meaning and behaviour; this document governs bytes. Where the two disagree on bytes, this document wins once accepted; a disagreement on meaning is a bug to be fixed here.

Everything here uses the encryption wire format's notation (section 1.1), deterministic CBOR profile (section 1.2) and decoder requirements (section 1.3) unchanged. This document adds the data model's structures and the rules for decoding them. Choices this document makes where the data model was silent or ambiguous are listed in [choices made here](#10-choices-made-here), for review.

The structures in the data model's own CDDL (`ChangePayload`, `SnapshotPayload`, `PublishPayload`, `MediaRecord`, `SummaryItem`, `SpaceSettings`) are not repeated. A publish payload's field 13 holds the zstd-compressed `enc()` of the published state below that matches its document type (field 2), at most 8 MiB before compression and at most 2^20 data items; section 9.5 gives the rules for decoding it.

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
| Root of a published state, and the named maps inside it (`board`, `view`, `profile`, `partner`) | Map keyed by position: containers or fields in the order the data model writes them, numbered from 1 after leaving out `meta` and draft-only containers and fields. `meta` is not part of the state: the type and schema are fields 2 and 3 of the publish payload |
| Entity without a **#** column (template, preset) and small value structure | Map keyed by each field's 1-based position in the order the data model writes it. Draft-only fields are not counted |
| Rect, Area, grid and zone sizes, zone placements | Fixed-length arrays |
| Action | Array starting with the action's tag |
| Enumerated string | Unsigned integer, the value's 1-based position in its list. A list that extends another (`"inherit"` or a colour scheme) keeps the base list's numbers and numbers `inherit` after them. Where a field holds either an enumerated string or an Id, the Id is a 16-byte byte string |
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
scheme-or-inherit      = &(none: 1, fitzgerald: 2, goossens: 3, inherit: 4) / id
auto-return            = &(home: 1, stay: 2)
auto-return-or-inherit = &(home: 1, stay: 2, inherit: 3)
```

In the Loro draft, Ids are 26-character base32 text; in published states they are always byte strings.

## 3. Vocabulary state

Root containers in data model order: `meta` (not in the state), `board`, `pages`, `zones`, `links` and `used_by`. `links` and `used_by` are draft-only, as are `board.page_order` and Page `link`: a publish carries only what the communicator's screen needs, and authors' navigation aids (the page list, library links and "used by" labels) stay in the draft.

```cddl
VocabularyState = {
  1: Board,
  ? 2: id-map<Page>,
  ? 3: id-map<Zone>,
}

Board = {
  1: id,                           ; home_page
  ? 2: id,                         ; keyboard_page
  3: scheme,                       ; colour_scheme
  4: auto-return,
  ? 5: id-map<ColourScheme>,       ; schemes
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
  ? 10: LocalText,                 ; description
  ? 11: Provenance,                ; origin
  ? 12: pairs<tstr, tstr>,         ; obf: unknown OBF fields as JSON text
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
  4: 0..60,                        ; announce_days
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
  ? 14: [+ uint],
  ? 15: bool,
  ? 16: EventSource,
}
clearable-field = &(title: 5, image: 6, place: 7, words: 8, model_words: 9,
                    steps: 10, previews: 11, reminders: 14)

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

Decoding rules for these structures, with their error codes:

- **WordRef.** A map with key 1 or 2 is a CellWordRef; any other map is an InlineWordRef. So a map with keys from both forms fails with `unknown-key`, and one with neither form's required key fails with `missing-key`.
- **Override field 4** is a set: ascending, no duplicates, never empty (`unsorted-collection`, `duplicate-collection-key`, `empty-list`). A field number in it must not also be a key of the patch (`conflicting-fields`), checked after both fields have decoded.
- **An occurrence's change flag** lives only in the override's own field 3. A patch never carries Event field 13, and field 13 can't be cleared: an absent field 3 means the occurrence has no change flag of its own.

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
- A negative `I64` (`negative-i64`), a `Double` (`double`), or a container type Bello doesn't use (text, tree, counter; `unsupported-container`) makes the document invalid and it has no state hash. These codes name Loro's value types, so they don't collide with the profile's `negative-integer` and `float`. Loro's own deep value turns a text container into a string and a counter into a float, so the core builds the deep value by walking the document's containers and reports such containers itself (`crates/bello-model/src/crdt.rs`).
- A document whose deep value would nest more than 16 levels is invalid in the same way. The walker stops with `too-deep` as soon as it reaches a container or nested value at level 17 (the root map is level 1, each root container level 2), rather than building the whole value.
- The hash covers values, not container kinds: a list and a movable list, or a map container and a plain map value, with the same contents hash alike. Importing a snapshot (chunks D2 and D10) therefore also checks each container's kind against the schema; for the vocabulary, the draft reader does this.

### 7.1 Root map

Loro may create a root container just because a device accessed it, so a rebuild and an imported snapshot could hold different sets of empty roots. The root map the state hash covers is therefore fixed by the document type, not by what Loro holds:

1. It has exactly the type's **schema roots**, below, each as a map. A schema root Loro doesn't hold appears as an empty map, `[1]`.
2. A schema root that holds something other than a map makes the document invalid (`root-kind`).
3. Any other root container is left out of the hash if it is an empty map or list. If it holds content, the document is invalid (`unknown-root`) and is refused at validation (invariant `schema-roots`, phases W and R).

| Document type | Schema roots |
| --- | --- |
| 1 Vocabulary | `meta`, `board`, `pages`, `zones`, `links`, `used_by` |
| 2 Calendar | `meta`, `events`, `templates`, `week_plan`, `overrides`, `view`, `values` |
| 3 Settings | `meta`, `profile`, `presets`, `devices`, `team`, `partner`, `values` |
| 4 Voice | `meta`, `voices`, `pronunciations`, `renders`, `values` |
| 5 Media library | `meta`, `items` |

The data model also lists four root-level values. Loro roots are containers, so each lives in its document's `values` root map, under its own name: `default_template` in the calendar, `default_preset` and `handover_preset` in settings, `prompt_voice` in voice. The published states are unchanged: they key these values by position, as before.

Loro 1.21.4 creates a root as soon as anything accesses it by name, including `LoroDoc::get_container` with a root id, and a snapshot carries every root its document holds, even an empty one, while an update export carries only roots with operations. The walker therefore lists the roots Loro holds with `LoroDoc::get_value` and never accesses a root by name, and core code touches only its document type's schema roots, as maps. Rule 3 then keeps an accessed but empty map root out of the hash. An empty text, tree or counter root is not an empty map or list, so it counts as content in an unknown root; core code never creates one. Loro lists roots by name, and when two roots share a name with different kinds, which one it shows depends on import order. The deep value is therefore defined only when every root name has one kind: every root any operation touches must be a schema root of kind map. Receiving change payloads (chunk D4) and loading or verifying snapshots check this over the operations, including the synthetic roots of Loro's mergeable containers, which `get_value` hides ([data model](data-model.md#loro-details-confirmed-in-chunks-d2-and-d4)). With that check, the walker's output depends only on the document's state, so every device computes the same deep value.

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
| State hash input, media library draft | root, items, item, source (or licence, ai, alt) | 4 |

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

Profile errors (wire format sections 1.2 and 1.3) use the codes in `docs/design/vectors/cbor.json`, the one source for them: `truncated`, `trailing-bytes`, `non-shortest`, `indefinite-length`, `reserved`, `negative-integer`, `tag`, `float`, `simple-value`, `non-integer-key`, `duplicate-key`, `unsorted-keys`, `too-deep` and `invalid-utf8`. A decoder that bounds the number of items in untrusted input reports `too-many-items` past its bound; the bound is the decoder's, not part of the format, except for the publish payload and the published state, whose bounds section 9.5 fixes so every receiver accepts the same publishes. The structure's error codes are those in the data model vector files (section 11), plus `conflicting-fields` (section 4); a publish payload's field 13 adds `bad-compression` and `state-too-large` (section 9.5).

**Order of checks (normative).** When an encoding has several faults, the error reported is the first in this order, so every implementation reports the same one:

1. The profile, over the whole input: the input is decoded as one CBOR item, and any wire format section 1.2 violation is reported before any structure check, wherever it occurs. Where the input has several profile faults, the one reported is the first met reading left to right, as `cbor.json`'s description states; a container's claimed length is checked against the bytes left before its first element is read, so `83 f7` is `truncated`, not `simple-value`.
2. For a map: keys the structure doesn't define (`unknown-key`); then an empty map where that is forbidden (`empty-structure`); then each defined key in ascending order: if absent, `missing-key` when required; if present, every check on its value, depth first, before the next key. Rules that relate fields (override field 4 against its patch) come after all fields.
3. For a fixed-shape array: the number of elements, then each element in order.
4. For a list or keyed collection: emptiness, then each element in order; for a `[key, value]` pair, the pair's shape, then the key, then the key's order against the previous key, then the value.
5. For a deep value array: the marker, then for a map an even number of remaining items, then each key (its type, then its order) and its value in turn.

Invalid vectors each have one fault unless their name starts with "precedence:", in which case they check this order.

### 9.1 Ranges and invariants

Ranges written in the CDDL (grid sizes, durations, weekdays, percentages, settings ranges, `pad`, Area units) are decode errors. The data model's invariants ([validation rules](data-model.md#validation-rules-and-invariants)) that relate several fields or entities, such as a cell lying inside its grid, no overlapping cells, references resolving and an Area being a real region of its page or image (width and height at least 1, x + w and y + h at most 10,000; invariant `area-bounds`), are checked on the decoded state, as rule 19 requires.

### 9.2 Required and optional fields

Fields without `?` are required even when they have a product default: the publisher writes the value in effect. A field the data model marks "or null", and every LocalText, collection and list field, is optional.

Two required fields hold a list or LocalText that a draft may leave empty. An empty one would be omitted and the publish would fail to decode, so the publisher checks them first, under rule 23 (phase P), in the chunk that builds each structure:

| Field | Chunk |
| --- | --- |
| InlineWordRef field 3, `label` | D5 and D8 |
| Profile field 3, `languages` | D9 |

### 9.3 Text syntax

| Type | Syntax |
| --- | --- |
| `lang` | The `langtag` or `privateuse` production of RFC 5646 section 2.1, in the canonical case of section 2.1.1, with no variant or singleton repeated (section 9.4). Language tags are compared as bytes, so each tag has exactly one accepted spelling |
| `civil-date` | `YYYY-MM-DD`, four-digit year 0000 to 9999, a date that exists in the proleptic Gregorian calendar |
| `civil-time` | `HH:MM`, 00:00 to 23:59 |
| `iso-week` | `YYYY-Www`, a week that exists in that ISO 8601 week-numbering year (W01 to W52 or W53) |
| `occurrence-key` | 26 base32 characters of an Id, `@`, then a `civil-date` |
| `render-key` | 64 lowercase hex digits |
| Id in base32 (Loro drafts, occurrence keys) | Exactly 26 characters of the lowercase RFC 4648 alphabet `a-z2-7`, no padding, with the 2 unused bits of the last character zero |

Text is otherwise any valid UTF-8, including the empty string. Encoders normalise human-entered text to NFC (wire format section 1.4); decoders don't check normalisation.

### 9.4 Language tags

A `lang` matches this grammar (RFC 5646's ABNF with the canonical case written in, `ALPHA` split into lowercase `a` and uppercase `A`), and no variant or singleton appears twice:

```abnf
lang        = langtag / privateuse
langtag     = language ["-" script] ["-" region] *("-" variant)
              *("-" extension) ["-" privateuse]
language    = 2*3a *3("-" 3a) / 4a / 5*8a    ; up to three extlangs after 2 or 3 letters
script      = A 3a                           ; title case, "Latn"
region      = 2A / 3DIGIT                    ; "GB", "419"
variant     = 5*8lc / DIGIT 3lc              ; "rozaj", "1996"
extension   = singleton 1*("-" 2*8lc)
singleton   = DIGIT / %x61-77 / %x79-7A      ; a letter or digit other than "x"
privateuse  = "x" 1*("-" 1*8lc)
a           = %x61-7A                        ; lowercase letter
A           = %x41-5A                        ; uppercase letter
lc          = a / DIGIT
```

Grandfathered tags (`i-klingon`, `sgn-BE-FR`) are not accepted. Whether subtags are registered is not checked. Tightening this later would make existing publishes undecodable, so it is fixed now.

### 9.5 Publish payloads

A publish payload (data model, "Publish payload") is decoded in two stages, and a receiver reports the first error in this order:

1. **The payload.** Its profile, within **262,144 data items** (2^18, map keys included; `too-many-items`) and **4 levels** of nesting (`too-deep`), then its structure in the order above, with field 13 read only as a byte string. Source version vector entries (field 4) are strictly ascending by peer, group documents (field 12, key 2) by their bytes, media records (field 14) by media Id and absorbed ids (field 16) by their bytes: out of order is `unsorted-collection`, repeated is `duplicate-collection-key`. Summary items (field 15) keep the publisher's order. A summary path step is a 16-byte Id or text; a byte string of another size is `wrong-size`.
2. **Field 13.** It must be exactly one zstd frame (RFC 8878): no skippable frame, no dictionary, a window of at most 8 MiB, a content checksum that matches if the frame has one, and no bytes after the frame. Anything else is `bad-compression`. The frame is decompressed to at most **8,388,608 bytes** (8 MiB); a frame that would decode to more is `state-too-large`, and a decoder stops one byte past the bound rather than decompress the rest. The result is then decoded as the published state of the payload's document type: its profile within **1,048,576 data items** (2^20; `too-many-items`, reported before the tree is built) and the profile's 16 levels, then its structure.

A publisher checks both bounds on the state before sealing and refuses a publish that would break either, so no honest publish is refused by a receiver. The bounds come from chunk D5's measurements (`crates/bello-model/tests/publish_state.rs`): the 5,000-cell vocabulary fixture's published state is about 0.5 MiB and 175,000 items, so the item budget leaves room for about 30,000 cells and the size bound for about 80,000, past the data model's open question on 20,000 cells, while a decoded state stays within about 40 MiB of memory on a low-end device. The compressor's output needn't be deterministic (the envelope is signed as sent), so decoders accept any valid frame within these rules, including frames of raw and RLE blocks only, which the vectors use.

### 9.6 Actions

An Action is an array whose first element is its tag. It is checked in this order: an empty array is `wrong-length`; a first element that isn't an unsigned integer is `wrong-type` (or `null`); a tag outside 1 to 13 is `bad-enum`; then the number of elements the tag gives (1, or 3 for a link, or 2 for letters, a word form modifier or an unknown OBF action) is checked (`wrong-length`); then each field in order.

## 10. Choices made here

Points where `data-model.md` was silent, ambiguous or in need of a fix. Items 1 to 4, 6, 8, 10, 11, 13, 14, 15 and 19 also change `data-model.md`.

1. **Markers in the deep value encoding.** The data model encoded a Loro map as an array of `[key, value]` pairs and a list as a plain array, so a map and a list of two-element arrays could share an encoding and a state hash. Maps are now `[1, key, value, ...]` and lists `[2, item, ...]` (section 7). This also brings every container down to one nesting level and removes the exception for empty arrays in the state hash input.
2. **Nesting depth.** The data model estimated "about 15 of 16 levels" on the path calendar, overrides, patch, words, WordRef, image, crop. Counted exactly, that path is 9 levels in the published state; the deepest published paths are 11 levels, and the deepest state hash input path, which under the old mapping would have been exactly 16 (templates, items, words, WordRef, image, crop), is 9 (section 8).
3. **Root and named maps.** The data model gives no keys for root containers or for `board`, `view`, `profile` and `partner`. They are keyed by position, like small value structures, and `meta` is left out because the publish payload already carries the type and schema.
4. **All-absent structures.** A Licence with every field null already meant the same as a null Licence; the same holds for cell style, place and an override patch. Each is encoded as absent and an empty map is rejected, so each value has one encoding. Templates, colour schemes, device assignments and team members may be empty maps, because an entry in a collection is not the same as no entry.
5. **WordRef keys.** The two forms use keys 1 and 2 (`page`, `cell`) and 3 to 5 (`label`, `image`, `speak`), their positions across both field lists, so a decoder tells them apart by their keys.
6. **Clearing a field in an override.** A patch can set an event field to null or empty for one occurrence (no picture, no words, no change flag), but null is never encoded, so an absent patch key can only mean "not patched". Override field 4 lists the cleared fields. The override's own field 3 is the only place for an occurrence's change flag, so a patch no longer carries Event field 13 and field 13 is not clearable.
7. **Enumerations that extend another list.** `scheme-or-inherit` and `auto-return-or-inherit` keep the base list's numbers and number `inherit` after them, so a value has the same code at every level.
8. **Colour scheme colours.** The data model wrote `colours` as a list of `[pos, Colour]`. It is a mapping from part of speech to colour, so the draft now holds a map value `{pos: Colour}` and the published state a text-keyed collection, sorted and without duplicates.
9. **Field types the data model leaves open.** WordForm `label` is required and `speak` optional, as for a cell; a step's `title` is LocalText, as for an event; a scan group's `name` is text and `order` an unsigned integer; VoiceChoice `voice` and `version` are text; zone sizes are 1 to 24, as for grids; a change's `announce_days` is 0 to 60, as for the view's; reminders are a list in the order written.
10. **Navigation metadata is draft-only.** `board.page_order`, the `links` and `used_by` containers and Page `link` are marked draft-only in the data model, so a publish carries only what the communicator's screen needs. Draft-only fields take no position or number, so Board `schemes` is field 5 and Page `description`, `origin` and `obf` are fields 10 to 12. LibraryLink's shape is a draft matter for chunk D11, and rule 23 doesn't cover it.
11. **Language tags** follow RFC 5646's `langtag` and `privateuse` grammar in canonical case, with no repeated variant or singleton (section 9.4), so `en-GB` and `en-gb` can't both be keys of one LocalText and each tag has one spelling. Grandfathered tags are refused.
12. **Ranges are decode errors** (section 9.1), so a publish outside them fails rule 19 at decoding rather than after it.
13. **The state hash's root map** holds exactly the document type's schema roots, so a root Loro created on access can't change the hash and raise a false snapshot alert (section 7.1).
14. **Container kinds** are not covered by the state hash, so snapshot import checks them against the schema (section 7).
15. **Rule 23.** Required fields that a draft may leave empty are checked at publish (section 9.2). The data model's rules table gains the rule.
16. **Order of checks** is normative (section 9), so implementations report the same error for the same input.
17. **Publish payload bounds** (section 9.5, chunk D5). The data model refused publishes over 4 MiB padded on the writer's side but gave receivers no bound on field 13 once decompressed, so a small payload could expand without limit. Field 13 now decompresses to at most 8 MiB, the state is decoded within 2^20 items and the payload within 2^18 items and 4 levels, and field 13 is exactly one zstd frame with nothing after it.
18. **Sorted lists in publish payloads.** The data model's CDDL didn't say how media records and absorbed ids are ordered. They are strictly ascending by Id, like the source version vector by peer, so each payload has one encoding of its lists.
19. **MediaRecord field 8, the thumbnail.** A publish carries records for renditions and thumbnails, but MediaRecord linked only the rendition, so a device couldn't tell which record is an original's thumbnail. Field 8 names it. This also changes `data-model.md`.
20. **Action check order** (section 9.6): the tag is checked before the array's length, because the tag decides the length.

## 11. Test vectors

Vector files follow the wire format's conventions (section 13.1) and live next to it in `docs/design/vectors/`:

| File | Contents |
| --- | --- |
| `data-model-values.json` | Encodings of Id, LocalText (including tags with extlangs, variants, extensions and private use), Rect, Area, ImageRef, Licence, Provenance (including an all-null licence, which is omitted), CivilDate, CivilTime, Colour and the change payload (chunk D4, with its decoding rules from the data model's change payload section); rejected encodings for each rule in sections 1 and 9 and the profile: non-shortest integers and lengths, indefinite lengths, floats, negative integers, tags, `undefined`, reserved additional information, truncation, trailing bytes, unsorted and duplicate map keys, text map keys, invalid UTF-8, null present, unknown and missing keys, empty lists and structures, unsorted and duplicate collection keys, wrong lengths and sizes, bad enums, out-of-range values, bad text and language tags at the edges of section 9.4; and "precedence:" cases that check the order of section 9 |
| `data-model-publish.json` | The published vocabulary state (chunk D5): valid states as JSON with their encodings, and rejected encodings for the state's structure (unknown and missing keys, ranges, enumerations, the Action rules of section 9.6, keyed collections). Publish payloads: valid payloads with their field 13 decompressed, and rejected payloads for each rule of section 9.5, including a frame that decompresses past 8 MiB, a state of more than 2^20 items, a frame with bytes after it, and "precedence:" cases for the order of the two stages |
| `data-model-state-hash.json` | Deep values with their encodings, depths and state hashes, including an empty document, every scalar, key order by UTF-8 bytes (including a key above U+E000 against a supplementary-plane key, which UTF-16 order would reverse), a map and a list of pairs that differ, a vocabulary draft, the deepest calendar draft path and a 16-level value; documents given by type and roots, with the root map of section 7.1; invalid deep values and documents (negative `I64`, `Double`, text container, 17 levels, unknown root, root kind); rejected deep value encodings |

`generate_data_model_vectors.py` in the same directory writes all three files. It is an independent implementation of this document using only the Python standard library: an encoder, and a strict decoder for the profile (checked first against every case in `cbor.json`), the value types (unknown and missing keys in the order of section 9, language tags by a regular expression for the section 9.4 grammar, dates and times) and the deep value. Before writing, it checks every valid encoding against its decoder and every rejected encoding against the error the file gives. Its output is deterministic. The Rust tests in `crates/bello-model/tests/vectors.rs` and `publish_vectors.rs` check the Rust implementation against the files. Vectors for the other published states, and for `conflicting-fields` and the WordRef rules, are added by the chunks that implement those structures (D8 calendar, D9 settings and voice); D1 tests the set and conflict mechanism in `codec.rs`.
