# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Generate the data model vector files in this directory.

    data-model-values.json      value types: encodings and rejected encodings
    data-model-state-hash.json  Loro deep value encodings and state hashes
    data-model-publish.json     the published vocabulary state and publish payloads

This is an independent implementation of docs/design/data-model-wire-format.md
(the deterministic CBOR profile, the value type encodings, the deep value
mapping and the strict decoders), written from that document using only the
Python standard library. Every vector is checked against this script's own
decoder before it is written: valid encodings must decode, and each rejected
encoding must fail with the error the file gives, in the order section 9
makes normative. Profile errors use the codes of cbor.json, and the profile
decoder is first checked against every case in that file. The Rust tests in
crates/bello-model check the Rust implementation against the output, so a
mistake in either shows up as a mismatch.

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
# Published vocabulary state and publish payload (sections 3 and 9.5)
# ---------------------------------------------------------------------------

CELL_STATE = {"visible": 1, "hidden": 2, "reserved": 3}
PAGE_KIND = {"grid": 1, "scene": 2}
ZONE_KIND = {"shared": 1, "activity": 2}
SCHEME = {"none": 1, "fitzgerald": 2, "goossens": 3, "inherit": 4}
AUTO_RETURN = {"home": 1, "stay": 2, "inherit": 3}
LINK_MODE = {"go": 1, "visit": 2}
AUDIO_MODE = {"instead": 1, "after": 2}
ACTION_TAG = {
    "word": 1, "speak_now": 2, "link": 3, "home": 4, "back": 5, "clear": 6,
    "backspace": 7, "speak_message": 8, "space": 9, "open_keyboard": 10,
    "letters": 11, "form": 12, "unknown": 13,
}
SUMMARY_ITEM = {
    "page": 1, "cell": 2, "zone": 3, "event": 4, "template_item": 5,
    "override": 6, "setting": 7, "voice_entry": 8, "grid_size": 9,
}
SUMMARY_CHANGE = {
    "added": 1, "changed": 2, "moved": 3, "hidden": 4, "shown": 5,
    "removed": 6, "appearance": 7,
}

# Decompressed-size bound and item budget of a published state, and the
# item budget and depth of a publish payload (section 9.5).
MAX_STATE_BYTES = 8 << 20
STATE_MAX_ITEMS = 1 << 20
PAYLOAD_MAX_ITEMS = 1 << 18
PAYLOAD_MAX_DEPTH = 4


def merged(a, b):
    c = dict(a)
    c.update(b)
    return c


def id_pairs(j, f):
    """An id-map: [+ [id, value]] sorted by the Id's bytes."""
    assert j, "an empty collection is omitted"
    return [[id_bytes(k), f(j[k])] for k in sorted(j, key=id_bytes)]


def text_pairs(j, f=lambda v: v):
    assert j, "an empty collection is omitted"
    return [[k, f(j[k])] for k in sorted(j, key=lambda k: k.encode())]


def cbor_scheme(v):
    return SCHEME[v] if v in SCHEME else id_bytes(v)


def cbor_action(a):
    tag = ACTION_TAG[a[0]]
    if a[0] == "link":
        return [tag, id_bytes(a[1]), LINK_MODE[a[2]]]
    if a[0] in ("letters", "form", "unknown"):
        return [tag, nfc(a[1])]
    assert len(a) == 1
    return [tag]


def put(m, key, j, name, f):
    if j.get(name) is not None:
        m[key] = f(j[name])


def cbor_word_form(j):
    m = {1: nfc(j["tag"]), 2: nfc(j["label"])}
    put(m, 3, j, "speak", nfc)
    return m


def cbor_cell(j):
    m = {3: CELL_STATE[j["state"]], 4: j["explore"]}
    put(m, 1, j, "rect", cbor_rect)
    put(m, 2, j, "area", cbor_area)
    put(m, 5, j, "label", cbor_local_text)
    put(m, 6, j, "speak", cbor_local_text)
    put(m, 7, j, "forms", lambda f: text_pairs(f, lambda l: [cbor_word_form(x) for x in l]))
    put(m, 8, j, "pos", nfc)
    put(m, 9, j, "image", cbor_image_ref)
    put(m, 10, j, "audio", lambda a: {1: id_bytes(a["media_hex"]), 2: AUDIO_MODE[a["mode"]]})
    put(m, 11, j, "actions", lambda l: [cbor_action(a) for a in l])
    if j.get("style"):
        st = {}
        for i, name in enumerate(["bg", "border", "text"], start=1):
            put(st, i, j["style"], name, lambda c: c)
        m[12] = st
    put(m, 13, j, "scan_group", id_bytes)
    put(m, 14, j, "origin", cbor_provenance)
    put(m, 15, j, "obf", text_pairs)
    return m


def cbor_page(j):
    m = {
        2: PAGE_KIND[j["kind"]],
        5: AUTO_RETURN[j["auto_return"]],
        6: cbor_scheme(j["colour_scheme"]),
    }
    put(m, 1, j, "name", cbor_local_text)
    put(m, 3, j, "grid", list)
    put(m, 4, j, "background", cbor_image_ref)
    put(m, 7, j, "zones", lambda z: id_pairs(z, list))
    put(m, 8, j, "cells", lambda c: id_pairs(c, cbor_cell))
    put(m, 9, j, "scan_groups", lambda g: id_pairs(g, lambda x: {1: nfc(x["name"]), 2: x["order"]}))
    put(m, 10, j, "description", cbor_local_text)
    put(m, 11, j, "origin", cbor_provenance)
    put(m, 12, j, "obf", text_pairs)
    return m


def cbor_zone(j):
    m = {2: ZONE_KIND[j["kind"]], 3: list(j["size"])}
    put(m, 1, j, "name", cbor_local_text)
    put(m, 4, j, "cells", lambda c: id_pairs(c, cbor_cell))
    put(m, 5, j, "origin", cbor_provenance)
    return m


def cbor_custom_scheme(j):
    m = {}
    put(m, 1, j, "name", cbor_local_text)
    put(m, 2, j, "colours", text_pairs)
    return m


def cbor_vocabulary_state(j):
    b = j["board"]
    board = {
        1: id_bytes(b["home_page"]),
        3: cbor_scheme(b["colour_scheme"]),
        4: AUTO_RETURN[b["auto_return"]],
    }
    assert b["colour_scheme"] != "inherit" and b["auto_return"] != "inherit"
    put(board, 2, b, "keyboard_page", id_bytes)
    put(board, 5, b, "schemes", lambda s: id_pairs(s, cbor_custom_scheme))
    m = {1: board}
    put(m, 2, j, "pages", lambda p: id_pairs(p, cbor_page))
    put(m, 3, j, "zones", lambda z: id_pairs(z, cbor_zone))
    return m


# Decoders, in section 9's order.


def d_size(v):
    for x in d_fixed(v, 2):
        d_uint(x, 1, 24)


def d_u32_pair(v):
    for x in d_fixed(v, 2):
        d_uint(x, 0, 0xFFFFFFFF)


def d_scheme(v, inherit=False):
    if type(v) is int:
        if not 1 <= v <= (4 if inherit else 3):
            raise Reject("bad-enum")
    elif type(v) is bytes:
        d_id(v)
    else:
        raise kind_error(v)


def d_list(v, dec):
    if type(v) is not list:
        raise kind_error(v)
    if not v:
        raise Reject("empty-list")
    for x in v:
        dec(x)


def d_action(v):
    """Section 9.6: a non-empty array, its tag 1 to 13, then the length the
    tag gives, then each field."""
    if type(v) is not list:
        raise kind_error(v)
    if not v:
        raise Reject("wrong-length")
    tag = v[0]
    if type(tag) is not int:
        raise kind_error(tag)
    if not 1 <= tag <= 13:
        raise Reject("bad-enum")
    fields = 2 if tag == 3 else 1 if tag >= 11 else 0
    if len(v) != 1 + fields:
        raise Reject("wrong-length")
    if tag == 3:
        d_id(v[1])
        d_enum(v[2], 2)
    elif fields:
        d_text(v[1])


def d_id_pairs(v, dec):
    d_pairs(v, d_id, dec, lambda k: k)


def d_text_pairs(v, dec):
    d_pairs(v, d_text, dec, lambda k: k.encode())


def d_word_form(v):
    d_map(v, {1: (True, d_text), 2: (True, d_text), 3: (False, d_text)})


def d_cell(v):
    colour = lambda x: d_uint(x, 0, 0xFFFFFFFF)
    d_map(
        v,
        {
            1: (False, d_rect),
            2: (False, d_area),
            3: (True, lambda x: d_enum(x, 3)),
            4: (True, d_bool),
            5: (False, d_local_text),
            6: (False, d_local_text),
            7: (False, lambda x: d_pairs(x, d_lang, lambda l: d_list(l, d_word_form), lambda k: k.encode())),
            8: (False, d_text),
            9: (False, d_image_ref),
            10: (False, lambda x: d_map(x, {1: (True, d_id), 2: (True, lambda m: d_enum(m, 2))})),
            11: (False, lambda x: d_list(x, d_action)),
            12: (False, lambda x: d_map(x, {k: (False, colour) for k in (1, 2, 3)}, omittable=True)),
            13: (False, d_id),
            14: (False, d_provenance),
            15: (False, lambda x: d_text_pairs(x, d_text)),
        },
    )


def d_page(v):
    d_map(
        v,
        {
            1: (False, d_local_text),
            2: (True, lambda x: d_enum(x, 2)),
            3: (False, d_size),
            4: (False, d_image_ref),
            5: (True, lambda x: d_enum(x, 3)),
            6: (True, lambda x: d_scheme(x, inherit=True)),
            7: (False, lambda x: d_id_pairs(x, d_u32_pair)),
            8: (False, lambda x: d_id_pairs(x, d_cell)),
            9: (False, lambda x: d_id_pairs(x, lambda g: d_map(g, {1: (True, d_text), 2: (True, d_uint)}))),
            10: (False, d_local_text),
            11: (False, d_provenance),
            12: (False, lambda x: d_text_pairs(x, d_text)),
        },
    )


def d_zone(v):
    d_map(
        v,
        {
            1: (False, d_local_text),
            2: (True, lambda x: d_enum(x, 2)),
            3: (True, d_size),
            4: (False, lambda x: d_id_pairs(x, d_cell)),
            5: (False, d_provenance),
        },
    )


def d_board(v):
    colour = lambda x: d_uint(x, 0, 0xFFFFFFFF)
    d_map(
        v,
        {
            1: (True, d_id),
            2: (False, d_id),
            3: (True, d_scheme),
            4: (True, lambda x: d_enum(x, 2)),
            5: (False, lambda x: d_id_pairs(x, lambda s: d_map(s, {
                1: (False, d_local_text),
                2: (False, lambda c: d_text_pairs(c, colour)),
            }))),
        },
    )


def d_vocabulary_state(v):
    d_map(
        v,
        {
            1: (True, d_board),
            2: (False, lambda x: d_id_pairs(x, d_page)),
            3: (False, lambda x: d_id_pairs(x, d_zone)),
        },
    )


def decode_vocabulary_state(data):
    """The state's profile, then its item budget, then its structure."""
    v = cbor_decode(data)
    if count_items(data) > STATE_MAX_ITEMS:
        raise Reject("too-many-items")
    d_vocabulary_state(v)


# zstd frames (RFC 8878), written by hand with raw and RLE blocks only: the
# compressor's output needn't be deterministic, and raw and RLE blocks are
# valid input for every decoder.

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


def zstd_frame(blocks, window_log=17):
    """blocks: [("raw", bytes) or ("rle", byte, count)]. No content size, no
    checksum, a window descriptor."""
    out = ZSTD_MAGIC + bytes([0x00, (window_log - 10) << 3])
    for i, b in enumerate(blocks):
        last = 1 if i == len(blocks) - 1 else 0
        if b[0] == "raw":
            kind, data, size = 0, b[1], len(b[1])
        else:
            kind, data, size = 1, bytes([b[1]]), b[2]
        assert size <= 128 * 1024
        out += (last | kind << 1 | size << 3).to_bytes(3, "little") + data
    return out


def zstd_raw(data):
    chunks = [data[i:i + 128 * 1024] for i in range(0, len(data), 128 * 1024)] or [b""]
    return zstd_frame([("raw", c) for c in chunks])


def zstd_decode(data):
    """The subset this file writes: one frame, single descriptor byte with
    no content size, dictionary or checksum, a window descriptor, raw and RLE
    blocks. Anything else is bad-compression; output past the bound is
    state-too-large."""
    if data[:4] != ZSTD_MAGIC or len(data) < 6 or data[4] != 0:
        raise Reject("bad-compression")
    exp, mantissa = data[5] >> 3, data[5] & 7
    window = (1 << (10 + exp)) + ((1 << (10 + exp)) // 8) * mantissa
    if window > MAX_STATE_BYTES:
        raise Reject("bad-compression")
    pos, out = 6, bytearray()
    while True:
        if pos + 3 > len(data):
            raise Reject("bad-compression")
        h = int.from_bytes(data[pos:pos + 3], "little")
        pos += 3
        last, kind, size = h & 1, (h >> 1) & 3, h >> 3
        if kind == 0:
            if pos + size > len(data):
                raise Reject("bad-compression")
            out += data[pos:pos + size]
            pos += size
        elif kind == 1:
            if pos + 1 > len(data):
                raise Reject("bad-compression")
            out += data[pos:pos + 1] * size
            pos += 1
        else:
            raise Reject("bad-compression")
        if len(out) > MAX_STATE_BYTES:
            raise Reject("state-too-large")
        if last:
            break
    if pos != len(data):
        raise Reject("bad-compression")
    return bytes(out)


def cbor_media_record(j):
    r = j["ref"]
    m = {
        1: id_bytes(j["media_hex"]),
        2: {1: bytes.fromhex(r["key_hex"]), 2: bytes.fromhex(r["address_hex"]), 3: r["padded_len"]},
        3: j["mime"],
    }
    put(m, 4, j, "width", int)
    put(m, 5, j, "height", int)
    put(m, 6, j, "duration_ms", int)
    put(m, 7, j, "rendition_hex", id_bytes)
    put(m, 8, j, "thumb_hex", id_bytes)
    return m


def cbor_path_key(k):
    return id_bytes(k["id"]) if "id" in k else nfc(k["text"])


def cbor_publish_payload(j):
    m = {
        1: 1,
        2: j["doc_type"],
        3: list(j["schema"]),
        4: [list(p) for p in j["source"]],
        5: j["partial"],
        8: j["time"],
        13: bytes.fromhex(j["state_hex"]),
    }
    put(m, 6, j, "name", nfc)
    put(m, 7, j, "note", nfc)
    put(m, 9, j, "effective_at", list)
    put(m, 10, j, "base_hex", bytes.fromhex)
    put(m, 11, j, "rollback_of_hex", bytes.fromhex)
    put(m, 12, j, "group", lambda g: {1: id_bytes(g["id_hex"]), 2: [bytes.fromhex(d) for d in g["documents_hex"]]})
    put(m, 14, j, "media", lambda l: [cbor_media_record(r) for r in l])
    put(m, 15, j, "summary", lambda l: [
        dict([(1, SUMMARY_ITEM[s["item"]]), (2, [cbor_path_key(k) for k in s["path"]]), (3, SUMMARY_CHANGE[s["change"]])]
             + ([(4, bytes.fromhex(s["before_hex"]))] if "before_hex" in s else []))
        for s in l])
    put(m, 16, j, "absorbed_hex", lambda l: [id_bytes(a) for a in l])
    return m


def d_ascending(v, dec, key):
    if type(v) is not list:
        raise kind_error(v)
    if not v:
        raise Reject("empty-list")
    last = None
    for x in v:
        dec(x)
        k = key(x)
        if last is not None and k == last:
            raise Reject("duplicate-collection-key")
        if last is not None and k < last:
            raise Reject("unsorted-collection")
        last = k


def d_hash32(v):
    if type(v) is not bytes:
        raise kind_error(v)
    if len(v) != 32:
        raise Reject("wrong-size")


def d_media_ref(v):
    d_map(v, {1: (True, d_hash32), 2: (True, d_hash32), 3: (True, d_uint)})


def d_media_record(v):
    d_map(
        v,
        {
            1: (True, d_id),
            2: (True, d_media_ref),
            3: (True, d_text),
            4: (False, d_uint),
            5: (False, d_uint),
            6: (False, d_uint),
            7: (False, d_id),
            8: (False, d_id),
        },
    )


def d_path_key(v):
    if type(v) is bytes:
        d_id(v)
    elif type(v) is not str:
        raise kind_error(v)


def d_summary_item(v):
    d_map(
        v,
        {
            1: (True, lambda x: d_enum(x, 9)),
            2: (True, lambda x: d_list(x, d_path_key)),
            3: (True, lambda x: d_enum(x, 7)),
            4: (False, d_bytes),
        },
    )


def d_uint_pair(v):
    for x in d_fixed(v, 2):
        d_uint(x)


def d_effective_at(v):
    date, time = d_fixed(v, 2)
    d_civil_date(date)
    d_civil_time(time)


def d_publish_payload(v):
    d_map(
        v,
        {
            1: (True, d_payload_version),
            2: (True, lambda x: d_enum(x, 5)),
            3: (True, d_uint_pair),
            4: (True, lambda x: d_ascending(x, d_uint_pair, lambda p: p[0])),
            5: (True, d_bool),
            6: (False, d_text),
            7: (False, d_text),
            8: (True, d_uint),
            9: (False, d_effective_at),
            10: (False, d_hash32),
            11: (False, d_hash32),
            12: (False, lambda x: d_map(x, {1: (True, d_id), 2: (True, lambda l: d_ascending(l, d_id, lambda d: d))})),
            13: (True, d_bytes),
            14: (False, lambda x: d_ascending(x, d_media_record, lambda r: r[1])),
            15: (False, lambda x: d_list(x, d_summary_item)),
            16: (False, lambda x: d_ascending(x, d_id, lambda a: a)),
        },
    )


def depth_of(v):
    if type(v) is list:
        return 1 + max([depth_of(x) for x in v] or [0])
    if type(v) is dict:
        return 1 + max([depth_of(x) for x in v.values()] or [0])
    return 0


def decode_publish(data):
    """A publish payload (its profile within the payload's item budget and
    depth, then its structure), then its vocabulary state (decompression,
    the state's profile and item budget, its structure). Returns the
    state's encoding."""
    v = cbor_decode(data)
    if depth_of(v) > PAYLOAD_MAX_DEPTH:
        raise Reject("too-deep")
    if count_items(data) > PAYLOAD_MAX_ITEMS:
        raise Reject("too-many-items")
    d_publish_payload(v)
    state = zstd_decode(v[13])
    decode_vocabulary_state(state)
    return state


# Publish cases.

P_HOME = pattern(0x20, 16).hex()
P_FOLDER = pattern(0x30, 16).hex()
P_SCENE = pattern(0x40, 16).hex()
P_ZONE = pattern(0x50, 16).hex()
P_SCHEME = pattern(0x60, 16).hex()
P_GROUP = pattern(0x70, 16).hex()
C_MORE = pattern(0x80, 16).hex()
C_DRINK = pattern(0x90, 16).hex()
C_LATER = pattern(0xB0, 16).hex()
C_KEEP = pattern(0xD0, 16).hex()
C_YES = pattern(0xE0, 16).hex()
C_SPOT = pattern(0xF0, 16).hex()

MIN_STATE = {"board": {"home_page": P_HOME, "colour_scheme": "none", "auto_return": "home"}}

FULL_STATE = {
    "board": {
        "home_page": P_HOME,
        "keyboard_page": P_FOLDER,
        "colour_scheme": P_SCHEME,
        "auto_return": "stay",
        "schemes": {
            P_SCHEME: {"name": {"en": "Bright"}, "colours": {"verb": 0x00AA00FF, "noun": 0xFFCC00FF}},
            ID_C: {},
        },
    },
    "pages": {
        P_HOME: {
            "name": {"en-GB": "Home", "es": "Inicio"},
            "kind": "grid",
            "grid": [4, 6],
            "auto_return": "inherit",
            "colour_scheme": "inherit",
            "zones": {P_ZONE: [0, 5]},
            "cells": {
                C_MORE: {
                    "rect": [0, 0, 1, 2],
                    "state": "visible",
                    "explore": False,
                    "label": {"en-GB": "more"},
                    "speak": {"en-GB": "more please"},
                    "forms": {"en-GB": [{"tag": "er", "label": "more", "speak": "more"}, {"tag": "plural", "label": "mores"}]},
                    "pos": "adverb",
                    "image": FULL_IMAGE,
                    "audio": {"media_hex": ID_B, "mode": "after"},
                    "actions": [["word"], ["link", P_FOLDER, "visit"], ["letters", "ab"], ["form", "past"], ["unknown", ":suggestion"], ["speak_message"]],
                    "style": {"bg": 0xFFFFFFFF, "text": 0x000000FF},
                    "scan_group": P_GROUP,
                    "origin": {"kind": "starter", "label": "Starter core 24"},
                    "obf": {"ext_other": "{\"a\":1}"},
                },
                C_LATER: {"rect": [1, 0, 1, 1], "state": "hidden", "explore": True, "label": {"en-GB": "later"}},
                C_KEEP: {"rect": [1, 1, 1, 1], "state": "reserved", "explore": False},
            },
            "scan_groups": {P_GROUP: {"name": "Top row", "order": 1}},
            "description": {"en-GB": "The first page"},
            "origin": {"kind": "import", "label": "Imported board", "licence": {"spdx": "CC-BY-4.0"}},
            "obf": {"ext_x": "1"},
        },
        P_FOLDER: {"kind": "grid", "grid": [2, 2], "auto_return": "home", "colour_scheme": "goossens"},
        P_SCENE: {
            "kind": "scene",
            "background": MIN_IMAGE,
            "auto_return": "stay",
            "colour_scheme": P_SCHEME,
            "cells": {C_SPOT: {"area": [2500, 1000, 5000, 7500], "state": "visible", "explore": False, "label": {"en-GB": "swing"}}},
        },
    },
    "zones": {
        P_ZONE: {
            "name": {"en-GB": "Questions"},
            "kind": "shared",
            "size": [4, 1],
            "cells": {C_YES: {"rect": [0, 0, 1, 1], "state": "visible", "explore": False, "label": {"en-GB": "yes"}, "actions": [["speak_now"]]}},
            "origin": {"kind": "starter", "label": "Core"},
        },
        C_DRINK: {"kind": "activity", "size": [1, 3]},
    },
}

VALID_STATES = [
    ("board only", MIN_STATE),
    ("every field", FULL_STATE),
]


def state_with(path, value):
    """The CBOR of FULL_STATE with the item at `path` (keys and list
    indices) replaced, or removed when value is DELETE."""
    c = cbor_vocabulary_state(FULL_STATE)
    target = c
    for k in path[:-1]:
        target = target[k]
    if value is DELETE:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return c


DELETE = object()


def home_cell(field, value):
    # pages[0] is the home page pair (ids sort 0x20 < 0x30 < 0x40); cells
    # sort C_MORE first.
    return state_with([2, 0, 1, 8, 0, 1, field], value)


INVALID_STATES = [
    ("empty map: board missing", enc({}), "missing-key"),
    ("unknown root key", enc(merged(cbor_vocabulary_state(MIN_STATE), {4: 1})), "unknown-key"),
    ("board colour scheme inherit", enc(state_with([1, 3], 4)), "bad-enum"),
    ("board auto-return inherit", enc(state_with([1, 4], 3)), "bad-enum"),
    ("board scheme id of 15 bytes", enc(state_with([1, 3], b"\x01" * 15)), "wrong-size"),
    ("grid of zero rows", enc(state_with([2, 0, 1, 3], [0, 6])), "out-of-range"),
    ("grid of 25 columns", enc(state_with([2, 0, 1, 3], [4, 25])), "out-of-range"),
    ("grid of one element", enc(state_with([2, 0, 1, 3], [4])), "wrong-length"),
    ("page kind 3", enc(state_with([2, 0, 1, 2], 3)), "bad-enum"),
    ("page colour scheme 5", enc(state_with([2, 0, 1, 6], 5)), "bad-enum"),
    ("page colour scheme text", enc(state_with([2, 0, 1, 6], "none")), "wrong-type"),
    ("page missing auto-return", enc(state_with([2, 0, 1, 5], DELETE)), "missing-key"),
    ("zone placement of three elements", enc(state_with([2, 0, 1, 7, 0, 1], [0, 5, 1])), "wrong-length"),
    ("cell state 4", enc(home_cell(3, 4)), "bad-enum"),
    ("cell explore missing", enc(home_cell(4, DELETE)), "missing-key"),
    ("cell pos null", enc(home_cell(8, None)), "null"),
    ("cell style empty", enc(home_cell(12, {})), "empty-structure"),
    ("cell actions empty", enc(home_cell(11, [])), "empty-list"),
    ("action empty", enc(home_cell(11, [[]])), "wrong-length"),
    ("action tag 14", enc(home_cell(11, [[14]])), "bad-enum"),
    ("action tag 0", enc(home_cell(11, [[0]])), "bad-enum"),
    ("action tag as text", enc(home_cell(11, [["word"]])), "wrong-type"),
    ("word action with a field", enc(home_cell(11, [[1, 1]])), "wrong-length"),
    ("letters action without text", enc(home_cell(11, [[11]])), "wrong-length"),
    ("link action mode 3", enc(home_cell(11, [[3, id_bytes(P_FOLDER), 3]])), "bad-enum"),
    ("link action page of 15 bytes", enc(home_cell(11, [[3, b"\x01" * 15, 1]])), "wrong-size"),
    ("forms with an empty list", enc(home_cell(7, [["en-GB", []]])), "empty-list"),
    ("forms keyed by a bad tag", enc(home_cell(7, [["en-gb", [{1: "a", 2: "b"}]]])), "bad-text"),
    ("word form missing label", enc(home_cell(7, [["en-GB", [{1: "a"}]]])), "missing-key"),
    ("audio mode 3", enc(home_cell(10, {1: id_bytes(ID_B), 2: 3})), "bad-enum"),
    ("rect span 0", enc(home_cell(1, [0, 0, 0, 1])), "out-of-range"),
    ("area past 10,000", enc(home_cell(2, [0, 0, 10001, 1])), "out-of-range"),
    ("pages unsorted", enc(state_with([2], list(reversed(cbor_vocabulary_state(FULL_STATE)[2])))), "unsorted-collection"),
    ("pages duplicate", enc(state_with([2], [cbor_vocabulary_state(FULL_STATE)[2][1]] * 2)), "duplicate-collection-key"),
    ("pages empty", enc(state_with([2], [])), "empty-list"),
    ("page pair of three", enc(state_with([2, 1], [id_bytes(P_FOLDER), {}, 0])), "wrong-length"),
    ("zone size 0", enc(state_with([3, 0, 1, 3], [0, 1])), "out-of-range"),
    ("zone kind 3", enc(state_with([3, 0, 1, 2], 3)), "bad-enum"),
    ("scan group order as text", enc(state_with([2, 0, 1, 9, 0, 1, 2], "1")), "wrong-type"),
    ("scheme colours unsorted", enc(state_with([1, 5, 1, 1, 2], [["verb", 1], ["noun", 2]])), "unsorted-collection"),
    ("float in the board", bytes.fromhex(hx("a101a30150", P_HOME, "03f97e000401")), "float"),
    (
        "precedence: unknown key in a cell before its missing state",
        enc(state_with([2, 0, 1, 8, 0, 1], {4: False, 16: 1})),
        "unknown-key",
    ),
    (
        "precedence: a fault in pages before a fault in zones",
        enc(merged(state_with([3, 0, 1, 2], 3), {2: []})),
        "empty-list",
    ),
]


def raw_state_frame(state):
    return zstd_raw(enc(cbor_vocabulary_state(state))).hex()


FULL_PAYLOAD = {
    "doc_type": 1,
    "schema": [1, 0],
    "source": [[7, 12], [4294967296, 3]],
    "partial": False,
    "name": "Swimming words",
    "note": "New words for the pool.",
    "time": 1800000000,
    "effective_at": ["2027-03-01", "07:30"],
    "base_hex": pattern(0x01, 32).hex(),
    "rollback_of_hex": pattern(0x41, 32).hex(),
    "group": {"id_hex": ID_C, "documents_hex": [pattern(0x11, 16).hex(), pattern(0x21, 16).hex()]},
    "state_hex": raw_state_frame(FULL_STATE),
    "media": [
        {
            "media_hex": ID_A,
            "ref": {"key_hex": pattern(0x05, 32).hex(), "address_hex": pattern(0x55, 32).hex(), "padded_len": 4096},
            "mime": "image/heic",
            "width": 4032,
            "height": 3024,
            "rendition_hex": pattern(0x12, 16).hex(),
            "thumb_hex": pattern(0x13, 16).hex(),
        },
        {
            "media_hex": ID_B,
            "ref": {"key_hex": pattern(0x06, 32).hex(), "address_hex": pattern(0x66, 32).hex(), "padded_len": 256},
            "mime": "audio/mp4",
            "duration_ms": 1500,
        },
    ],
    "summary": [
        {"item": "cell", "path": [{"id": P_HOME}, {"id": C_MORE}], "change": "moved"},
        {"item": "setting", "path": [{"text": "board"}, {"text": "colour_scheme"}], "change": "appearance"},
        {"item": "event", "path": [{"id": ID_A}], "change": "changed", "before_hex": "a0"},
    ],
}

MIN_PAYLOAD = {
    "doc_type": 1,
    "schema": [1, 0],
    "source": [[0, 1]],
    "partial": False,
    "time": 0,
    "state_hex": raw_state_frame(MIN_STATE),
}

VALID_PUBLISHES = [
    ("minimal payload", MIN_PAYLOAD),
    ("every field", FULL_PAYLOAD),
    ("state split over raw and RLE blocks", dict(MIN_PAYLOAD, state_hex=zstd_frame([
        ("raw", enc(cbor_vocabulary_state(MIN_STATE))[:5]),
        ("raw", enc(cbor_vocabulary_state(MIN_STATE))[5:]),
        ("rle", 0, 0),
    ]).hex())),
]


# The base of the invalid payload cases: FULL_PAYLOAD with the minimal
# state, to keep the file small.
SMALL_FULL_PAYLOAD = merged(FULL_PAYLOAD, {"state_hex": MIN_PAYLOAD["state_hex"]})


def payload_with(changes):
    m = cbor_publish_payload(SMALL_FULL_PAYLOAD)
    for k, v in changes.items():
        if v is DELETE:
            del m[k]
        else:
            m[k] = v
    return m


MIN_STATE_BYTES = enc(cbor_vocabulary_state(MIN_STATE))
RLE_BOMB = zstd_frame([("rle", 0, 128 * 1024)] * 65, window_log=23)
# A state that is one array of 2^20 zeros: 2^20 + 1 items.
MANY_ITEMS = zstd_frame([("raw", b"\x9a\x00\x10\x00\x00")] + [("rle", 0, 128 * 1024)] * 8, window_log=23)

INVALID_PUBLISHES = [
    ("version 2", payload_with({1: 2}), "bad-enum"),
    ("document type 6", payload_with({2: 6}), "bad-enum"),
    ("unknown key 17", payload_with({17: 0}), "unknown-key"),
    ("state missing", payload_with({13: DELETE}), "missing-key"),
    ("schema of three elements", payload_with({3: [1, 0, 0]}), "wrong-length"),
    ("source empty", payload_with({4: []}), "empty-list"),
    ("source peers unsorted", payload_with({4: [[9, 1], [8, 1]]}), "unsorted-collection"),
    ("source peers repeated", payload_with({4: [[9, 1], [9, 2]]}), "duplicate-collection-key"),
    ("partial as an integer", payload_with({5: 0}), "wrong-type"),
    ("time null", payload_with({8: None}), "null"),
    ("effective date out of syntax", payload_with({9: ["2027-02-29", "07:30"]}), "bad-text"),
    ("effective time out of syntax", payload_with({9: ["2027-03-01", "24:00"]}), "bad-text"),
    ("base of 31 bytes", payload_with({10: b"\x01" * 31}), "wrong-size"),
    ("group documents unsorted", payload_with({12: {1: id_bytes(ID_C), 2: [pattern(0x21, 16), pattern(0x11, 16)]}}), "unsorted-collection"),
    ("media records repeated", payload_with({14: [cbor_media_record(FULL_PAYLOAD["media"][0])] * 2}), "duplicate-collection-key"),
    ("media records unsorted", payload_with({14: list(reversed(cbor_publish_payload(FULL_PAYLOAD)[14]))}), "unsorted-collection"),
    ("media key of 31 bytes", payload_with({14: [merged(cbor_media_record(FULL_PAYLOAD["media"][0]), {2: {1: b"\x01" * 31, 2: b"\x02" * 32, 3: 1}})]}), "wrong-size"),
    ("media record unknown key 9", payload_with({14: [merged(cbor_media_record(FULL_PAYLOAD["media"][0]), {9: 1})]}), "unknown-key"),
    ("summary change 8", payload_with({15: [{1: 2, 2: [id_bytes(P_HOME)], 3: 8}]}), "bad-enum"),
    ("summary item type 10", payload_with({15: [{1: 10, 2: [id_bytes(P_HOME)], 3: 1}]}), "bad-enum"),
    ("summary path empty", payload_with({15: [{1: 2, 2: [], 3: 1}]}), "empty-list"),
    ("summary path id of 15 bytes", payload_with({15: [{1: 2, 2: [b"\x01" * 15], 3: 1}]}), "wrong-size"),
    ("summary path key as an integer", payload_with({15: [{1: 2, 2: [1], 3: 1}]}), "wrong-type"),
    ("nested deeper than a payload", payload_with({15: [{1: 2, 2: [[1]], 3: 1}]}), "too-deep"),
    ("absorbed ids unsorted", payload_with({16: [pattern(0x21, 16), pattern(0x11, 16)]}), "unsorted-collection"),
    ("state not zstd", payload_with({13: MIN_STATE_BYTES}), "bad-compression"),
    ("state frame with a byte after it", payload_with({13: zstd_raw(MIN_STATE_BYTES) + b"\x00"}), "bad-compression"),
    ("state frame truncated", payload_with({13: zstd_raw(MIN_STATE_BYTES)[:-1]}), "bad-compression"),
    ("state window above 8 MiB", payload_with({13: zstd_frame([("raw", MIN_STATE_BYTES)], window_log=24)}), "bad-compression"),
    ("state decompresses past 8 MiB", payload_with({13: RLE_BOMB}), "state-too-large"),
    ("state holds more than 2^20 items", payload_with({13: MANY_ITEMS}), "too-many-items"),
    ("state missing its board", payload_with({13: zstd_raw(enc({}))}), "missing-key"),
    ("state not profile CBOR", payload_with({13: zstd_raw(b"\xa1\x01\xf9\x00\x00")}), "float"),
    ("precedence: a payload fault before a state fault", payload_with({1: 2, 13: zstd_raw(enc({}))}), "bad-enum"),
    ("precedence: decompression before the state's structure", payload_with({13: zstd_raw(enc({})) + b"\x00"}), "bad-compression"),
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


def try_decode(f, data):
    try:
        f(data)
    except Reject as err:
        return err.code
    return None


def publish_file():
    cases = []
    for name, value in VALID_STATES:
        e = enc(cbor_vocabulary_state(value))
        assert try_decode(decode_vocabulary_state, e) is None, name
        cases.append({
            "name": name,
            "type": "VocabularyState",
            "valid": True,
            "inputs": {"value": value},
            "outputs": {"encoding_hex": e.hex()},
        })
    for name, data, code in INVALID_STATES:
        got = try_decode(decode_vocabulary_state, data)
        assert got == code, (name, got, code)
        cases.append({
            "name": name,
            "type": "VocabularyState",
            "valid": False,
            "inputs": {"encoding_hex": data.hex()},
            "error": code,
        })
    for name, value in VALID_PUBLISHES:
        e = enc(cbor_publish_payload(value))
        assert try_decode(decode_publish, e) is None, name
        cases.append({
            "name": name,
            "type": "PublishPayload",
            "valid": True,
            "inputs": {"value": value},
            "outputs": {"encoding_hex": e.hex(), "state_encoding_hex": decode_publish(e).hex()},
        })
    for name, value, code in INVALID_PUBLISHES:
        data = enc(value)
        got = try_decode(decode_publish, data)
        assert got == code, (name, got, code)
        cases.append({
            "name": name,
            "type": "PublishPayload",
            "valid": False,
            "inputs": {"encoding_hex": data.hex()},
            "error": code,
        })
    return {
        "spec": "data-model-wire-format",
        "file_format": 1,
        "name": "publish",
        "description": (
            "The published vocabulary state (section 3) and the publish payload "
            "(data-model.md, \"Publish payload\"; decoding rules in section "
            "9.5). Valid cases give the value as JSON and its encoding; decoding "
            "the encoding must give the value back, and a publish payload's "
            "state_encoding_hex is its field 13 decompressed. JSON values follow "
            "data-model-values.json (Ids as 32 hex digits, enumerated values by "
            "name, absent fields null), with collections keyed by Id as objects "
            "keyed by hex Ids, actions as [name, fields...], summary path steps "
            "as {id} or {text}, and byte strings in fields named *_hex. Field 13 "
            "holds zstd frames of raw and RLE blocks, which any decoder reads. "
            "Invalid cases give an encoding and the error a strict decoder "
            "reports: for a publish payload, the payload's own structure first "
            "(within 262,144 items and 4 levels), then field 13's decompression "
            "(bad-compression, state-too-large past 8 MiB), then the state's "
            "profile within 1,048,576 items (too-many-items), then the state's "
            "structure. Other codes are those of data-model-values.json."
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
    write("data-model-publish.json", publish_file())
