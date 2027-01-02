# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Generate the data model vector files in this directory.

    data-model-values.json      value types: encodings and rejected encodings
    data-model-state-hash.json  Loro deep value encodings and state hashes

This is an independent implementation of docs/design/data-model-wire-format.md
(the deterministic CBOR profile, the value type encodings, the deep value
mapping and the strict decoders), written from that document using only the
Python standard library. Every vector is checked against this script's own
decoder before it is written: valid encodings must decode, and each rejected
encoding must fail with the error the file gives, in the order section 9
makes normative. Profile errors use the codes of cbor.json, and the profile
decoder is first checked against every case in that file. The Rust tests in crates/bello-model check the Rust
implementation against the output, so a mistake in either shows up as a
mismatch.

All inputs are invented. Run from this directory:

    python3 -I generate_data_model_vectors.py

The output is deterministic: running it again produces identical files.
"""

import base64
import datetime
import hashlib
import json
import re
import unicodedata

# ---------------------------------------------------------------------------
# Deterministic CBOR profile (wire format section 1.2)
# ---------------------------------------------------------------------------


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise ValueError("integer above u64")


def enc(v):
    """Encode a Python value: int >= 0, bytes, str, list, dict with int keys,
    bool or None."""
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        if v < 0:
            raise ValueError("negative integers are outside the profile")
        return head(0, v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode("utf-8")
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        out = head(5, len(v))
        for k in sorted(v):
            if not isinstance(k, int) or isinstance(k, bool) or k < 0:
                raise ValueError("map keys are unsigned integers")
            out += head(0, k) + enc(v[k])
        return out
    raise TypeError(type(v))


def depth(v):
    if isinstance(v, list):
        return 1 + max([depth(x) for x in v] or [0])
    if isinstance(v, dict):
        return 1 + max([depth(x) for x in v.values()] or [0])
    return 0


# ---------------------------------------------------------------------------
# Value types (data-model-wire-format.md, "Common types")
# ---------------------------------------------------------------------------

FIT = {"contain": 1, "cover": 2}
PROVENANCE_KIND = {"copy": 1, "import": 2, "starter": 3, "library": 4}


def pattern(start, length):
    return bytes((start + i) & 0xFF for i in range(length))


def id_bytes(h):
    b = bytes.fromhex(h)
    assert len(b) == 16
    return b


def base32_id(b):
    return base64.b32encode(b).decode().lower().rstrip("=")


def nfc(s):
    assert unicodedata.normalize("NFC", s) == s, "inputs are NFC"
    return s


def cbor_local_text(j):
    # [+ [lang, tstr]] sorted by the UTF-8 bytes of the tag.
    assert j, "an empty LocalText is omitted, never encoded"
    return [[k, nfc(j[k])] for k in sorted(j, key=lambda k: k.encode())]


def cbor_rect(j):
    assert len(j) == 4 and j[2] >= 1 and j[3] >= 1
    return list(j)


def cbor_area(j):
    assert len(j) == 4 and all(0 <= x <= 10000 for x in j)
    return list(j)


def cbor_image_ref(j):
    m = {1: id_bytes(j["media_hex"]), 3: FIT[j["fit"]], 5: j["pad"], 6: j["animate"]}
    assert 0 <= j["pad"] <= 200
    if j.get("crop") is not None:
        m[2] = cbor_area(j["crop"])
    if j.get("bg") is not None:
        m[4] = j["bg"]
    return m


LICENCE_FIELDS = ["spdx", "text", "url", "author", "author_url"]


def cbor_licence(j):
    """None when every field is null: an unknown Licence is omitted."""
    m = {}
    for i, name in enumerate(LICENCE_FIELDS, start=1):
        if j.get(name) is not None:
            m[i] = nfc(j[name])
    return m or None


def cbor_provenance(j):
    m = {1: PROVENANCE_KIND[j["kind"]], 2: nfc(j["label"])}
    if j.get("source_id") is not None:
        m[3] = j["source_id"]
    if j.get("licence") is not None:
        lic = cbor_licence(j["licence"])
        if lic is not None:
            m[4] = lic
    if j.get("obf_id") is not None:
        m[5] = j["obf_id"]
    return m


def cbor_value(type_name, value):
    if type_name == "Id":
        return id_bytes(value)
    if type_name == "LocalText":
        return cbor_local_text(value)
    if type_name == "Rect":
        return cbor_rect(value)
    if type_name == "Area":
        return cbor_area(value)
    if type_name == "ImageRef":
        return cbor_image_ref(value)
    if type_name == "Licence":
        lic = cbor_licence(value)
        assert lic is not None
        return lic
    if type_name == "Provenance":
        return cbor_provenance(value)
    if type_name in ("CivilDate", "CivilTime"):
        return value
    if type_name == "Colour":
        assert 0 <= value <= 0xFFFFFFFF
        return value
    if type_name == "ChangePayload":
        return {
            1: 1,
            2: value["doc_type"],
            3: list(value["sessions"]),
            4: bytes.fromhex(value["updates_hex"]),
        }
    raise ValueError(type_name)


# ---------------------------------------------------------------------------
# Loro deep value mapping and state hash
# ---------------------------------------------------------------------------

MAP_MARKER = 1
LIST_MARKER = 2


class Invalid(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def cbor_deep(j):
    """Map a typed JSON deep value to its CBOR value, or raise Invalid."""
    (kind, v), = j.items()
    if kind == "map":
        out = [MAP_MARKER]
        for k in sorted(v, key=lambda k: k.encode()):
            out += [k, cbor_deep(v[k])]
        return out
    if kind == "list":
        return [LIST_MARKER] + [cbor_deep(x) for x in v]
    if kind == "string":
        return v
    if kind == "binary_hex":
        return bytes.fromhex(v)
    if kind == "bool":
        return v
    if kind == "null":
        return None
    if kind in ("i64", "i64_dec"):
        n = int(v)
        assert -(1 << 63) <= n < 1 << 63
        if n < 0:
            raise Invalid("negative-i64")
        return n
    if kind == "double":
        raise Invalid("double")
    if kind == "container":
        raise Invalid("unsupported-container")
    raise ValueError(kind)


# Schema root containers per document type (section 7), each a map.
DOCUMENT_ROOTS = {
    "vocabulary": ["meta", "board", "pages", "zones", "links", "used_by"],
    "calendar": ["meta", "events", "templates", "week_plan", "overrides", "view", "values"],
    "settings": ["meta", "profile", "presets", "devices", "team", "partner", "values"],
    "voice": ["meta", "voices", "pronunciations", "renders", "values"],
    "media_library": ["meta", "items"],
}


def document_deep(doc_type, roots):
    """The root map the state hash covers, or raise Invalid."""
    schema = DOCUMENT_ROOTS[doc_type]
    for name, v in roots.items():
        (kind, val), = v.items()
        if name not in schema and not (kind in ("map", "list") and not val):
            raise Invalid("unknown-root")
    out = {}
    for name in schema:
        v = roots.get(name, {"map": {}})
        kind = next(iter(v))
        if kind == "container":
            raise Invalid("unsupported-container")
        if kind != "map":
            raise Invalid("root-kind")
        out[name] = v
    return {"map": out}


def state_hash(encoding):
    return hashlib.sha256(b"bello/state/v1" + b"\x00" + encoding).digest()



# ---------------------------------------------------------------------------
# Strict decoders (data-model-wire-format.md section 9)
# ---------------------------------------------------------------------------


class Reject(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


MAX_DEPTH = 16


def cbor_decode(data):
    """Decode one item under the profile. Maps become dicts, in key order.

    Profile errors use the codes of cbor.json (wire format sections 1.2 and
    1.3), checked in the order a reader meets them, left to right: the
    initial byte, then the argument, then the length against the input left.
    The depth of an array or map is checked before its length.
    """
    pos = [0]

    def take(n):
        if n > len(data) - pos[0]:
            raise Reject("truncated")
        out = data[pos[0]:pos[0] + n]
        pos[0] += n
        return out

    def argument(info):
        if info < 24:
            return info
        if info in (28, 29, 30):
            raise Reject("reserved")
        if info == 31:
            raise Reject("indefinite-length")
        size = {24: 1, 25: 2, 26: 4, 27: 8}[info]
        arg = int.from_bytes(take(size), "big")
        if arg < (24 if size == 1 else 1 << (4 * size)):
            raise Reject("non-shortest")
        return arg

    def length(info, unit):
        n = argument(info)
        if n * unit > len(data) - pos[0]:
            raise Reject("truncated")
        return n

    def simple(info):
        if info == 20:
            return False
        if info == 21:
            return True
        if info == 22:
            return None
        if info in (25, 26, 27):
            raise Reject("float")
        if info in (28, 29, 30):
            raise Reject("reserved")
        if info == 31:
            raise Reject("indefinite-length")
        raise Reject("simple-value")

    def item(level):
        ib = take(1)[0]
        major, info = ib >> 5, ib & 0x1F
        if major == 0:
            return argument(info)
        if major == 1:
            raise Reject("negative-integer")
        if major == 6:
            raise Reject("tag")
        if major == 7:
            return simple(info)
        if major in (2, 3):
            raw = take(length(info, 1))
            if major == 2:
                return bytes(raw)
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                raise Reject("invalid-utf8")
        if level > MAX_DEPTH:
            raise Reject("too-deep")
        if major == 4:
            return [item(level + 1) for _ in range(length(info, 1))]
        out, last = {}, None
        for _ in range(length(info, 2)):
            kb = take(1)[0]
            if kb >> 5 != 0:
                raise Reject("non-integer-key")
            k = argument(kb & 0x1F)
            if last is not None and k == last:
                raise Reject("duplicate-key")
            if last is not None and k < last:
                raise Reject("unsorted-keys")
            last = k
            out[k] = item(level + 1)
        return out

    v = item(1)
    if pos[0] != len(data):
        raise Reject("trailing-bytes")
    return v


def check_profile():
    """Check cbor_decode against cbor.json, the one source of profile error
    codes: every accepted input re-encodes to itself, and every rejected one
    fails with the file's code."""
    with open("cbor.json", encoding="utf-8") as f:
        cases = json.load(f)["cases"]
    for case in cases:
        data = bytes.fromhex(case["inputs"]["cbor_hex"])
        try:
            got = enc(cbor_decode(data)) == data or "re-encodes differently"
        except Reject as err:
            got = err.code
        assert got == (True if case["valid"] else case["error"]), (case["name"], got)


def kind_error(v):
    return Reject("null" if v is None else "wrong-type")


def d_uint(v, lo=0, hi=(1 << 64) - 1):
    if type(v) is not int:
        raise kind_error(v)
    if not lo <= v <= hi:
        raise Reject("out-of-range")
    return v


def d_bool(v):
    if type(v) is not bool:
        raise kind_error(v)
    return v


def d_text(v):
    if type(v) is not str:
        raise kind_error(v)
    return v


def d_id(v):
    if type(v) is not bytes:
        raise kind_error(v)
    if len(v) != 16:
        raise Reject("wrong-size")
    return v


def d_enum(v, n):
    if type(v) is not int:
        raise kind_error(v)
    if not 1 <= v <= n:
        raise Reject("bad-enum")
    return v


def d_fixed(v, n):
    if type(v) is not list:
        raise kind_error(v)
    if len(v) != n:
        raise Reject("wrong-length")
    return v


def d_pairs(v, dkey, dval, key_bytes):
    if type(v) is not list:
        raise kind_error(v)
    if not v:
        raise Reject("empty-list")
    last = None
    for pair in v:
        k, val = d_fixed(pair, 2)
        dkey(k)
        kb = key_bytes(k)
        if last is not None and kb == last:
            raise Reject("duplicate-collection-key")
        if last is not None and kb < last:
            raise Reject("unsorted-collection")
        last = kb
        dval(val)


def d_map(v, fields, omittable=False):
    """fields: {key: (required, decoder)}. Unknown keys first, then each key
    in ascending order."""
    if type(v) is not dict:
        raise kind_error(v)
    if any(k not in fields for k in v):
        raise Reject("unknown-key")
    if omittable and not v:
        raise Reject("empty-structure")
    for k in sorted(fields):
        required, dec = fields[k]
        if k not in v:
            if required:
                raise Reject("missing-key")
            continue
        dec(v[k])


LANGUAGE = r"(?:[a-z]{2,3}(?:-[a-z]{3}){0,3}|[a-z]{4,8})"
LANGTAG = (
    LANGUAGE
    + r"(?:-[A-Z][a-z]{3})?"
    + r"(?:-(?:[A-Z]{2}|[0-9]{3}))?"
    + r"(?:-(?:[a-z0-9]{5,8}|[0-9][a-z0-9]{3}))*"
    + r"(?:-[a-wyz0-9](?:-[a-z0-9]{2,8})+)*"
    + r"(?:-x(?:-[a-z0-9]{1,8})+)?"
)
LANG_RE = re.compile(r"^(?:" + LANGTAG + r"|x(?:-[a-z0-9]{1,8})+)$")


def lang_ok(tag):
    if not LANG_RE.match(tag):
        return False
    subtags = tag.split("-")
    if subtags[0] == "x":
        return True
    if "x" in subtags:
        subtags = subtags[: subtags.index("x")]
    # Variants come before the first singleton; extension subtags after it.
    end = next((i for i, t in enumerate(subtags) if len(t) == 1), len(subtags))
    variants = [t for t in subtags[1:end] if len(t) >= 5 or (len(t) == 4 and t[0].isdigit())]
    singletons = [t for t in subtags if len(t) == 1]
    return len(set(variants)) == len(variants) and len(set(singletons)) == len(singletons)


def d_lang(v):
    if not lang_ok(d_text(v)):
        raise Reject("bad-text")
    return v


def d_local_text(v):
    d_pairs(v, d_lang, d_text, lambda k: k.encode())


def d_rect(v):
    row, col, rows, cols = d_fixed(v, 4)
    d_uint(row, 0, 0xFFFFFFFF)
    d_uint(col, 0, 0xFFFFFFFF)
    d_uint(rows, 1, 0xFFFFFFFF)
    d_uint(cols, 1, 0xFFFFFFFF)


def d_area(v):
    for x in d_fixed(v, 4):
        d_uint(x, 0, 10000)


def d_image_ref(v):
    d_map(
        v,
        {
            1: (True, d_id),
            2: (False, d_area),
            3: (True, lambda x: d_enum(x, 2)),
            4: (False, lambda x: d_uint(x, 0, 0xFFFFFFFF)),
            5: (True, lambda x: d_uint(x, 0, 200)),
            6: (True, d_bool),
        },
    )


def d_licence(v):
    d_map(v, {k: (False, d_text) for k in range(1, 6)}, omittable=True)


def d_provenance(v):
    d_map(
        v,
        {
            1: (True, lambda x: d_enum(x, 4)),
            2: (True, d_text),
            3: (False, d_text),
            4: (False, d_licence),
            5: (False, d_text),
        },
    )


def d_civil_date(v):
    t = d_text(v)
    try:
        ok = re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", t) is not None
        if ok:
            y, m, d = int(t[:4]), int(t[5:7]), int(t[8:])
            # datetime has no year 0; the Gregorian calendar repeats every
            # 400 years, so check year 0 as year 400.
            datetime.date(y or 400, m, d)
    except ValueError:
        ok = False
    if not ok:
        raise Reject("bad-text")


def d_civil_time(v):
    t = d_text(v)
    m = re.fullmatch(r"([0-9]{2}):([0-9]{2})", t)
    if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
        raise Reject("bad-text")


def d_sessions(v):
    if type(v) is not list:
        raise kind_error(v)
    if not v:
        raise Reject("empty-list")
    last = None
    for s in v:
        d_uint(s)
        if last is not None and s == last:
            raise Reject("duplicate-collection-key")
        if last is not None and s < last:
            raise Reject("unsorted-collection")
        last = s


def d_payload_version(v):
    if type(v) is not int:
        raise kind_error(v)
    if v != 1:
        raise Reject("bad-enum")


def d_bytes(v):
    if type(v) is not bytes:
        raise kind_error(v)


# The most data items a change payload may hold: the map, four keys, the
# version, the type, the session array and 256 sessions, and the updates.
CHANGE_PAYLOAD_MAX_ITEMS = 1 + 4 + 1 + 1 + 1 + 256 + 1


def count_items(data):
    """The number of data items in one well-formed profile item, map keys
    included."""
    def walk(v):
        if type(v) is list:
            return 1 + sum(walk(x) for x in v)
        if type(v) is dict:
            return 1 + sum(1 + walk(x) for x in v.values())
        return 1
    return walk(cbor_decode(data))


def d_change_payload(v):
    """data-model.md, "Change payload": version 1, a document type code 1
    to 5, strictly ascending sessions, the Loro updates."""
    d_map(
        v,
        {
            1: (True, d_payload_version),
            2: (True, lambda x: d_enum(x, 5)),
            3: (True, d_sessions),
            4: (True, d_bytes),
        },
    )


TYPE_DECODERS = {
    "Id": d_id,
    "LocalText": d_local_text,
    "Rect": d_rect,
    "Area": d_area,
    "ImageRef": d_image_ref,
    "Licence": d_licence,
    "Provenance": d_provenance,
    "CivilDate": d_civil_date,
    "CivilTime": d_civil_time,
    "Colour": lambda v: d_uint(v, 0, 0xFFFFFFFF),
    "ChangePayload": d_change_payload,
}


def decode_as(type_name, data):
    """Return None if the encoding is accepted, else the error code."""
    try:
        if type_name == "ChangePayload" and count_items(data) > CHANGE_PAYLOAD_MAX_ITEMS:
            # The decoder's item budget fails before the structure is read.
            return "too-many-items"
        TYPE_DECODERS[type_name](cbor_decode(data))
    except Reject as err:
        return err.code
    return None


def d_deep(v):
    if v is None or type(v) in (bool, str, bytes):
        return
    if type(v) is int:
        if v >= 1 << 63:
            raise Reject("out-of-range")
        return
    if type(v) is dict:
        raise Reject("wrong-type")
    if not v:
        raise Reject("wrong-length")
    marker, rest = v[0], v[1:]
    if type(marker) is not int:
        raise Reject("wrong-type")
    if marker == LIST_MARKER:
        for x in rest:
            d_deep(x)
        return
    if marker != MAP_MARKER:
        raise Reject("bad-enum")
    if len(rest) % 2:
        raise Reject("wrong-length")
    last = None
    for i in range(0, len(rest), 2):
        k = rest[i]
        if type(k) is not str:
            raise kind_error(k)
        kb = k.encode()
        if last is not None and kb == last:
            raise Reject("duplicate-collection-key")
        if last is not None and kb < last:
            raise Reject("unsorted-collection")
        last = kb
        d_deep(rest[i + 1])


def decode_deep(data):
    try:
        d_deep(cbor_decode(data))
    except Reject as err:
        return err.code
    return None


# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------

ID_A = pattern(0x10, 16).hex()
ID_B = pattern(0xA0, 16).hex()
ID_C = pattern(0xC3, 16).hex()

FULL_IMAGE = {
    "media_hex": ID_A,
    "crop": [2500, 1000, 5000, 7500],
    "fit": "cover",
    "bg": 0xFFCC00FF,
    "pad": 200,
    "animate": True,
}
MIN_IMAGE = {"media_hex": ID_B, "fit": "contain", "pad": 0, "animate": False}

VALID_VALUES = [
    (
        "ChangePayload",
        "calendar change from two sessions",
        {"doc_type": 2, "sessions": [0, 3], "updates_hex": "aabb"},
    ),
    (
        "ChangePayload",
        "media library change, large session number",
        {"doc_type": 5, "sessions": [4294967296], "updates_hex": "6c6f726f"},
    ),
    ("Id", "pattern id", ID_A),
    ("Id", "all zero id", "00" * 16),
    ("LocalText", "one language", {"en-GB": "more"}),
    (
        "LocalText",
        "three languages, sorted by tag bytes",
        {"sr-Latn": "vi\u0161e", "es": "m\u00e1s", "en-GB": "more"},
    ),
    ("LocalText", "empty string is a value", {"en": ""}),
    (
        "LocalText",
        "tags with extlang, variants, extensions and private use",
        {
            "x-a": "private",
            "en-x-a": "private use subtag",
            "zh-yue-HK": "extlang and region",
            "de-CH-1901": "region and variant",
            "hy-Latn-IT-arevela": "script, region and variant",
            "en-US-u-islamcal": "extension",
            "es-419": "numeric region",
        },
    ),
    ("Rect", "top-left single cell", [0, 0, 1, 1]),
    ("Rect", "span two columns", [3, 5, 1, 2]),
    ("Rect", "every integer width", [23, 24, 256, 65536]),
    ("Rect", "largest values", [4294967295, 4294967295, 4294967295, 4294967295]),
    ("Area", "whole image", [0, 0, 10000, 10000]),
    ("Area", "hotspot", [2500, 1000, 5000, 7500]),
    ("ImageRef", "defaults", MIN_IMAGE),
    ("ImageRef", "every field", FULL_IMAGE),
    ("Licence", "spdx only", {"spdx": "CC-BY-4.0"}),
    (
        "Licence",
        "every field",
        {
            "spdx": "CC-BY-SA-4.0",
            "text": "Attribution required.",
            "url": "https://example.org/licence",
            "author": "Example Symbols Project",
            "author_url": "https://example.org",
        },
    ),
    ("Provenance", "minimal", {"kind": "starter", "label": "Starter core 24"}),
    (
        "Provenance",
        "all-null licence is omitted (decodes with no licence)",
        {"kind": "import", "label": "Imported board", "licence": {}},
    ),
    (
        "Provenance",
        "every field",
        {
            "kind": "copy",
            "label": "Snack time",
            "source_id": "aaaaaaaaaaaaaaaaaaaaaaaaae",
            "licence": {"spdx": "CC0-1.0"},
            "obf_id": "board-7",
        },
    ),
    ("CivilDate", "leap day", "2028-02-29"),
    ("CivilDate", "year zero padded", "0999-12-31"),
    ("CivilTime", "morning", "09:05"),
    ("CivilTime", "last minute", "23:59"),
    ("Colour", "opaque yellow", 0xFFCC00FF),
    ("Colour", "transparent black", 0),
]


def img_map(**changes):
    m = cbor_image_ref(MIN_IMAGE)
    for k, v in changes.items():
        m[int(k[1:])] = v
    return m


def raw_map(pairs):
    """A map with entries in the given order, possibly not canonical."""
    return head(5, len(pairs)) + b"".join(enc(k) + enc(v) for k, v in pairs)


def hx(*parts):
    return "".join(p if isinstance(p, str) else p.hex() for p in parts)


MIN_IMAGE_PAIRS = sorted(cbor_image_ref(MIN_IMAGE).items())

INVALID_VALUES = [
    # Change payloads (data-model.md, "Change payload").
    ("ChangePayload", "payload not a map", hx("80"), "wrong-type"),
    ("ChangePayload", "payload unknown key", hx("a5", "0101", "0201", "038100", "0441aa", "0500"), "unknown-key"),
    ("ChangePayload", "payload missing updates", hx("a3", "0101", "0201", "038100"), "missing-key"),
    ("ChangePayload", "payload version 2", hx("a4", "0102", "0201", "038100", "0441aa"), "bad-enum"),
    ("ChangePayload", "payload document type 0", hx("a4", "0101", "0200", "038100", "0441aa"), "bad-enum"),
    ("ChangePayload", "payload document type 6", hx("a4", "0101", "0206", "038100", "0441aa"), "bad-enum"),
    ("ChangePayload", "payload no sessions", hx("a4", "0101", "0201", "0380", "0441aa"), "empty-list"),
    ("ChangePayload", "payload sessions descending", hx("a4", "0101", "0201", "03820201", "0441aa"), "unsorted-collection"),
    ("ChangePayload", "payload session repeated", hx("a4", "0101", "0201", "03820202", "0441aa"), "duplicate-collection-key"),
    ("ChangePayload", "payload updates as text", hx("a4", "0101", "0201", "038100", "046161"), "wrong-type"),
    ("ChangePayload", "payload null updates", hx("a4", "0101", "0201", "038100", "04f6"), "null"),
    (
        "ChangePayload",
        "payload with 257 sessions, over the item budget before the unknown key",
        hx("a5", "0101", "0201", "03990101", "".join("%02x" % i for i in range(24)) + "".join("18%02x" % i for i in range(24, 256)) + "190100", "0441aa", "0500"),
        "too-many-items",
    ),
    (
        "ChangePayload",
        "payload with 254 sessions and an unknown key, within the item budget",
        hx("a5", "0101", "0201", "0398fe", "".join("%02x" % i for i in range(24)) + "".join("18%02x" % i for i in range(24, 254)), "0441aa", "0500"),
        "unknown-key",
    ),
    # Profile errors.
    ("Rect", "non-minimal integer", hx("84", "1800", "00", "01", "01"), "non-shortest"),
    ("Rect", "non-minimal length", hx("9804", "00", "00", "01", "01"), "non-shortest"),
    ("Rect", "indefinite-length array", hx("9f", "00", "00", "01", "01", "ff"), "indefinite-length"),
    ("Area", "float component", hx("84", "00", "00", "f93c00", "01"), "float"),
    ("Area", "negative component", hx("84", "20", "00", "01", "01"), "negative-integer"),
    ("Rect", "tagged item", hx("c1", "84", "00", "00", "01", "01"), "tag"),
    ("Rect", "undefined element", hx("84", "f7", "00", "01", "01"), "simple-value"),
    ("Rect", "reserved additional information", hx("84", "1c", "00", "01", "01"), "reserved"),
    ("Rect", "truncated", hx("84", "00", "00", "01"), "truncated"),
    ("Rect", "trailing byte", hx("84", "00", "00", "01", "01", "00"), "trailing-bytes"),
    (
        "ImageRef",
        "unsorted map keys",
        hx(raw_map([MIN_IMAGE_PAIRS[1], MIN_IMAGE_PAIRS[0]] + MIN_IMAGE_PAIRS[2:])),
        "unsorted-keys",
    ),
    (
        "ImageRef",
        "duplicate map key",
        hx(raw_map(MIN_IMAGE_PAIRS + [(6, True)])),
        "duplicate-key",
    ),
    (
        "ImageRef",
        "indefinite-length map",
        hx("bf", b"".join(enc(k) + enc(v) for k, v in MIN_IMAGE_PAIRS), "ff"),
        "indefinite-length",
    ),
    ("ImageRef", "text map key", hx(raw_map(MIN_IMAGE_PAIRS + [("x", 1)])), "non-integer-key"),
    ("LocalText", "invalid UTF-8", hx("81", "82", "62656e", "62c328"), "invalid-utf8"),
    # Null is always omitted.
    ("ImageRef", "null crop present", hx(enc(img_map(k2=None))), "null"),
    ("ImageRef", "null background present", hx(enc(img_map(k4=None))), "null"),
    ("Rect", "null element", hx("84", "f6", "00", "01", "01"), "null"),
    ("LocalText", "null text", hx(enc([["en", None]])), "null"),
    ("Licence", "null field present", hx(enc({1: "CC0-1.0", 2: None})), "null"),
    # Wrong positional keys, missing and unknown keys.
    ("ImageRef", "key 0 added", hx(enc(img_map(k0=True))), "unknown-key"),
    ("ImageRef", "extra key 7", hx(enc(img_map(k7=True))), "unknown-key"),
    ("ImageRef", "missing animate", hx(enc({1: id_bytes(ID_B), 3: 1, 5: 0})), "missing-key"),
    ("Provenance", "missing label", hx(enc({1: 1})), "missing-key"),
    ("Licence", "key 6", hx(enc({1: "CC0-1.0", 6: "x"})), "unknown-key"),
    # Empty lists and structures.
    ("LocalText", "empty collection", hx(enc([])), "empty-list"),
    ("Licence", "empty map (unknown licence is omitted)", hx(enc({})), "empty-structure"),
    (
        "Provenance",
        "empty licence map",
        hx(enc({1: 1, 2: "Copied page", 4: {}})),
        "empty-structure",
    ),
    # Keyed collections.
    ("LocalText", "unsorted languages", hx(enc([["es", "m\u00e1s"], ["en-GB", "more"]])), "unsorted-collection"),
    ("LocalText", "duplicate language", hx(enc([["en", "a"], ["en", "b"]])), "duplicate-collection-key"),
    ("LocalText", "pair of three", hx(enc([["en", "a", "b"]])), "wrong-length"),
    ("LocalText", "CBOR map instead of pairs", hx(enc({1: "more"})), "wrong-type"),
    ("LocalText", "non-canonical tag case", hx(enc([["en-gb", "more"]])), "bad-text"),
    ("LocalText", "malformed tag", hx(enc([["en_GB", "more"]])), "bad-text"),
    # Types, sizes, enums and ranges.
    ("Rect", "three elements", hx(enc([0, 0, 1])), "wrong-length"),
    ("Rect", "zero span", hx(enc([0, 0, 0, 1])), "out-of-range"),
    ("Rect", "value above u32", hx(enc([4294967296, 0, 1, 1])), "out-of-range"),
    ("Area", "component above 10000", hx(enc([0, 0, 10001, 1])), "out-of-range"),
    ("ImageRef", "pad 201", hx(enc(img_map(k5=201))), "out-of-range"),
    ("ImageRef", "fit 0", hx(enc(img_map(k3=0))), "bad-enum"),
    ("ImageRef", "fit 3", hx(enc(img_map(k3=3))), "bad-enum"),
    ("ImageRef", "boolean as integer", hx(enc(img_map(k6=1))), "wrong-type"),
    ("ImageRef", "media of 15 bytes", hx(enc(img_map(k1=pattern(0, 15)))), "wrong-size"),
    ("ImageRef", "media as base32 text", hx(enc(img_map(k1=base32_id(id_bytes(ID_B))))), "wrong-type"),
    ("Provenance", "kind 5", hx(enc({1: 5, 2: "x"})), "bad-enum"),
    ("Id", "17 bytes", hx(enc(pattern(0, 17))), "wrong-size"),
    ("Colour", "above 32 bits", hx(enc(1 << 32)), "out-of-range"),
    ("CivilDate", "not a leap year", hx(enc("2027-02-29")), "bad-text"),
    ("CivilDate", "unpadded month", hx(enc("2027-2-01")), "bad-text"),
    ("CivilTime", "hour 24", hx(enc("24:00")), "bad-text"),
    # Language tags outside RFC 5646 langtag or privateuse, or not canonical.
] + [
    ("LocalText", "language tag " + tag, hx(enc([[tag, "word"]])), "bad-text")
    for tag in [
        "en-a-b-cc",
        "en-GB-GB",
        "en-12",
        "en-Latn-Latn",
        "en-a-bb-a-cc",
        "de-1996-1996",
        "i-klingon",
        "sgn-BE-FR",
        "en-x",
        "X-a",
        "zh-yue-abc-def-ghi",
        "en-abcd",
    ]
] + [
    # Several faults: section 9 fixes which one is reported.
    (
        "ImageRef",
        "precedence: zero-based positional keys report unknown-key",
        hx(enc({0: id_bytes(ID_B), 2: 1, 4: 0, 5: False})),
        "unknown-key",
    ),
    (
        "ImageRef",
        "precedence: unknown key before a missing key",
        hx(enc({1: id_bytes(ID_B), 3: 1, 5: 0, 7: True})),
        "unknown-key",
    ),
    (
        "ImageRef",
        "precedence: missing key 3 before bad key 5",
        hx(enc({1: id_bytes(ID_B), 5: 201, 6: False})),
        "missing-key",
    ),
    (
        "ImageRef",
        "precedence: lower key first (bad fit before bad pad)",
        hx(enc(img_map(k3=9, k5=201))),
        "bad-enum",
    ),
    (
        "ImageRef",
        "precedence: profile before structure",
        hx("a1", "00", "1800"),
        "non-shortest",
    ),
]


def nest_lists(levels):
    v = {"null": None}
    for _ in range(levels):
        v = {"list": [v]}
    return v


def b32(h):
    return base32_id(id_bytes(h))


VOCABULARY_DRAFT = {
    "map": {
        "meta": {"map": {"type": {"i64": 1}, "schema": {"list": [{"i64": 1}, {"i64": 0}]}}},
        "board": {
            "map": {
                "home_page": {"string": b32(ID_A)},
                "keyboard_page": {"null": None},
                "colour_scheme": {"string": "fitzgerald"},
                "auto_return": {"string": "home"},
                "page_order": {"list": [{"string": b32(ID_A)}]},
                "schemes": {"map": {}},
            }
        },
        "pages": {
            "map": {
                b32(ID_A): {
                    "map": {
                        "name": {"map": {"en-GB": {"string": "Home"}}},
                        "kind": {"string": "grid"},
                        "grid": {"list": [{"i64": 4}, {"i64": 6}]},
                        "auto_return": {"string": "inherit"},
                        "colour_scheme": {"string": "inherit"},
                        "cells": {
                            "map": {
                                b32(ID_B): {
                                    "map": {
                                        "rect": {"list": [{"i64": 0}, {"i64": 0}, {"i64": 1}, {"i64": 1}]},
                                        "state": {"string": "visible"},
                                        "explore": {"bool": False},
                                        "label": {
                                            "map": {
                                                "en-GB": {"string": "more"},
                                                "es": {"string": "m\u00e1s"},
                                            }
                                        },
                                        "image": {
                                            "map": {
                                                "media": {"string": b32(ID_C)},
                                                "crop": {"null": None},
                                                "fit": {"string": "contain"},
                                                "bg": {"null": None},
                                                "pad": {"i64": 50},
                                                "animate": {"bool": False},
                                            }
                                        },
                                        "actions": {"list": []},
                                    }
                                }
                            }
                        },
                    }
                }
            }
        },
        "zones": {"map": {}},
        "links": {"map": {}},
        "used_by": {"map": {}},
    }
}

# The deepest path in a calendar draft: templates, template, items, item,
# words, WordRef, image, crop.
CALENDAR_DEEPEST = {
    "map": {
        "templates": {
            "map": {
                b32(ID_A): {
                    "map": {
                        "name": {"map": {"en-GB": {"string": "School week"}}},
                        "items": {
                            "map": {
                                b32(ID_B): {
                                    "map": {
                                        "weekday": {"i64": 1},
                                        "start": {"string": "09:00"},
                                        "words": {
                                            "list": [
                                                {
                                                    "map": {
                                                        "label": {"map": {"en-GB": {"string": "swim"}}},
                                                        "image": {
                                                            "map": {
                                                                "media": {"string": b32(ID_C)},
                                                                "crop": {
                                                                    "list": [
                                                                        {"i64": 0},
                                                                        {"i64": 0},
                                                                        {"i64": 5000},
                                                                        {"i64": 5000},
                                                                    ]
                                                                },
                                                                "fit": {"string": "cover"},
                                                                "pad": {"i64": 0},
                                                                "animate": {"bool": False},
                                                            }
                                                        },
                                                    }
                                                }
                                            ]
                                        },
                                    }
                                }
                            }
                        },
                    }
                }
            }
        }
    }
}

VALID_DEEP = [
    ("empty document", {"map": {}}),
    ("empty list", {"list": []}),
    (
        "every scalar",
        {
            "list": [
                {"null": None},
                {"bool": False},
                {"bool": True},
                {"i64": 0},
                {"i64": 23},
                {"i64": 24},
                {"i64_dec": str((1 << 63) - 1)},
                {"string": ""},
                {"string": "m\u00e1s"},
                {"binary_hex": ""},
                {"binary_hex": "00ff"},
            ]
        },
    ),
    (
        "map keys sorted by UTF-8 bytes",
        {
            "map": {
                "\U0001f600": {"i64": 8},
                "\ue001": {"i64": 7},
                "\u00e9": {"i64": 6},
                "b": {"i64": 5},
                "aa": {"i64": 4},
                "a": {"i64": 3},
                "B": {"i64": 2},
                "": {"i64": 1},
            }
        },
    ),
    ("map and list of pairs differ: map", {"map": {"a": {"i64": 1}}}),
    ("map and list of pairs differ: list", {"list": [{"list": [{"string": "a"}, {"i64": 1}]}]}),
    ("vocabulary draft", VOCABULARY_DRAFT),
    ("calendar draft, deepest path", CALENDAR_DEEPEST),
    ("16 levels", nest_lists(16)),
]

VALID_DOCUMENTS = [
    (
        "media library: absent meta is an empty map, an empty extra root is ignored",
        "media_library",
        {
            "items": {"map": {b32(ID_C): {"map": {"kind": {"string": "image"}}}}},
            "accessed": {"list": []},
        },
    ),
    ("voice: no roots at all", "voice", {}),
]

INVALID_DOCUMENTS = [
    (
        "extra root with content",
        "settings",
        {"profile": {"map": {}}, "scratch": {"map": {"x": {"bool": True}}}},
        "unknown-root",
    ),
    ("schema root that is a list", "calendar", {"events": {"list": []}}, "root-kind"),
]

INVALID_DEEP = [
    ("negative integer", {"map": {"x": {"i64": -1}}}, "negative-i64"),
    ("double", {"list": [{"double": 0.5}]}, "double"),
    ("text container", {"map": {"note": {"container": "text"}}}, "unsupported-container"),
    ("17 levels", nest_lists(17), "too-deep"),
]


INVALID_DEEP_ENCODINGS = [
    ("map keys unsorted", hx(enc([1, "b", 1, "a", 2])), "unsorted-collection"),
    ("map key duplicated", hx(enc([1, "a", 1, "a", 2])), "duplicate-collection-key"),
    ("map key not text", hx(enc([1, b"a", 1])), "wrong-type"),
    ("map with odd length", hx(enc([1, "a"])), "wrong-length"),
    ("array without marker", hx(enc([])), "wrong-length"),
    ("unknown marker", hx(enc([3])), "bad-enum"),
    ("marker not an integer", hx(enc(["a", 1])), "wrong-type"),
    ("CBOR map", hx(enc({})), "wrong-type"),
    ("integer above i64", hx(enc(1 << 63)), "out-of-range"),
    ("non-minimal integer", hx("1817"), "non-shortest"),
    ("indefinite-length list", hx("9f02ff"), "indefinite-length"),
    ("float", hx("fa3f000000"), "float"),
    # Each level is [2, inner]: 0x82 0x02, so the innermost null sits 17 deep.
    ("17 levels", "8202" * 17 + "f6", "too-deep"),
]


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def values_file():
    cases = []
    for type_name, name, value in VALID_VALUES:
        c = cbor_value(type_name, value)
        e = enc(c)
        assert decode_as(type_name, e) is None, name
        assert cbor_decode(e) == c, name
        outputs = {"encoding_hex": e.hex()}
        inputs = {"value": value}
        if type_name == "Id":
            outputs["base32"] = base32_id(id_bytes(value))
            inputs = {"value_hex": value}
        cases.append(
            {
                "name": name,
                "type": type_name,
                "valid": True,
                "inputs": inputs,
                "outputs": outputs,
            }
        )
    for type_name, name, hexstr, code in INVALID_VALUES:
        got = decode_as(type_name, bytes.fromhex(hexstr))
        assert got == code, (name, got, code)
        cases.append(
            {
                "name": name,
                "type": type_name,
                "valid": False,
                "inputs": {"encoding_hex": hexstr},
                "error": code,
            }
        )
    return {
        "spec": "data-model-wire-format",
        "file_format": 1,
        "name": "values",
        "description": (
            "Encodings of the data model value types and rejected encodings. "
            "Valid cases give the value as JSON and its deterministic encoding; "
            "decoding the encoding must give the value back. In JSON values, Ids "
            "are 32 lowercase hex digits, Rect and Area are [4 integers], "
            "LocalText is an object from language tag to text, enumerated values "
            "are their names, and a null field is absent; an Id case's value is "
            "value_hex. Invalid cases give an encoding and the error a strict "
            "decoder reports for that type, in the order of section 9 of the "
            "data model wire format where a case has several faults. Error "
            "codes for the CBOR profile are those of cbor.json: truncated, "
            "trailing-bytes, non-shortest, indefinite-length, reserved, "
            "negative-integer, tag, float, simple-value, non-integer-key, "
            "duplicate-key, unsorted-keys, too-deep, invalid-utf8. Error codes "
            "for the structure: wrong-type, null, unknown-key, missing-key, "
            "wrong-length, wrong-size, empty-list, empty-structure, bad-enum, "
            "out-of-range, unsorted-collection, duplicate-collection-key, "
            "bad-text."
        ),
        "cases": cases,
    }


def state_hash_file():
    cases = []
    for name, deep in VALID_DEEP:
        c = cbor_deep(deep)
        e = enc(c)
        assert depth(c) <= 16
        assert decode_deep(e) is None, name
        cases.append(
            {
                "name": name,
                "valid": True,
                "inputs": {"deep_value": deep},
                "outputs": {
                    "encoding_hex": e.hex(),
                    "depth": depth(c),
                    "state_hash_hex": state_hash(e).hex(),
                },
            }
        )
    for name, deep, code in INVALID_DEEP:
        try:
            c = cbor_deep(deep)
            if depth(c) > 16:
                raise Invalid("too-deep")
            raise AssertionError("expected an invalid deep value: " + name)
        except Invalid as err:
            assert err.code == code, (name, err.code)
        cases.append(
            {"name": name, "valid": False, "inputs": {"deep_value": deep}, "error": code}
        )
    for name, doc_type, roots in VALID_DOCUMENTS:
        deep = document_deep(doc_type, roots)
        e = enc(cbor_deep(deep))
        assert decode_deep(e) is None, name
        cases.append(
            {
                "name": name,
                "valid": True,
                "inputs": {"document_type": doc_type, "roots": roots},
                "outputs": {
                    "deep_value": deep,
                    "encoding_hex": e.hex(),
                    "depth": depth(cbor_deep(deep)),
                    "state_hash_hex": state_hash(e).hex(),
                },
            }
        )
    for name, doc_type, roots, code in INVALID_DOCUMENTS:
        try:
            document_deep(doc_type, roots)
            raise AssertionError("expected an invalid document: " + name)
        except Invalid as err:
            assert err.code == code, (name, err.code)
        cases.append(
            {
                "name": name,
                "valid": False,
                "inputs": {"document_type": doc_type, "roots": roots},
                "error": code,
            }
        )
    for name, hexstr, code in INVALID_DEEP_ENCODINGS:
        got = decode_deep(bytes.fromhex(hexstr))
        assert got == code, (name, got, code)
        cases.append(
            {"name": name, "valid": False, "inputs": {"encoding_hex": hexstr}, "error": code}
        )
    return {
        "spec": "data-model-wire-format",
        "file_format": 1,
        "name": "state-hash",
        "description": (
            "Loro deep values, their encodings and state hashes, "
            "SHA-256('bello/state/v1' || 0x00 || encoding). A deep value is JSON "
            "with one key naming its type: map (an object), list, string, "
            "binary_hex, bool, null, i64 (i64_dec for values above 2^53 - 1), "
            "double, or container (a container type Bello doesn't use). Document "
            "cases give a document type and its root containers by name; their "
            "outputs give the root map the state hash covers (exactly the type's "
            "schema roots, absent ones as empty maps). Invalid deep values and "
            "documents give the reason the document is invalid: "
            "negative-i64, double, unsupported-container, too-deep, "
            "unknown-root or root-kind. Invalid "
            "encodings give the error a strict decoder of the deep value "
            "encoding reports, with the codes of data-model-values.json."
        ),
        "cases": cases,
    }


def write(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, ensure_ascii=False)
        f.write("\n")


if __name__ == "__main__":
    check_profile()
    write("data-model-values.json", values_file())
    write("data-model-state-hash.json", state_hash_file())
