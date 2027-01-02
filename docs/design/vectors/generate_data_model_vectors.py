# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Generate the data model vector files in this directory.

    data-model-values.json      value types: encodings and rejected encodings
    data-model-state-hash.json  Loro deep value encodings and state hashes

This is an independent implementation of docs/design/data-model-wire-format.md
(the deterministic CBOR profile, the value type encodings and the deep value
mapping), written from that document using only the Python standard library.
The Rust tests in crates/bello-model check the Rust implementation against
its output, so a mistake in either shows up as a mismatch.

All inputs are invented. Run from this directory:

    python3 -I generate_data_model_vectors.py

The output is deterministic: running it again produces identical files.
"""

import base64
import hashlib
import json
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
            raise Invalid("negative-integer")
        return n
    if kind == "double":
        raise Invalid("float")
    if kind == "container":
        raise Invalid("unsupported-container")
    raise ValueError(kind)


def state_hash(encoding):
    return hashlib.sha256(b"bello/state/v1" + b"\x00" + encoding).digest()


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
    ("Id", "pattern id", ID_A),
    ("Id", "all zero id", "00" * 16),
    ("LocalText", "one language", {"en-GB": "more"}),
    (
        "LocalText",
        "three languages, sorted by tag bytes",
        {"sr-Latn": "vi\u0161e", "es": "m\u00e1s", "en-GB": "more"},
    ),
    ("LocalText", "empty string is a value", {"en": ""}),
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
    # Profile errors.
    ("Rect", "non-minimal integer", hx("84", "1800", "00", "01", "01"), "non-minimal"),
    ("Rect", "non-minimal length", hx("9804", "00", "00", "01", "01"), "non-minimal"),
    ("Rect", "indefinite-length array", hx("9f", "00", "00", "01", "01", "ff"), "indefinite-length"),
    ("Area", "float component", hx("84", "00", "00", "f93c00", "01"), "forbidden-type"),
    ("Area", "negative component", hx("84", "20", "00", "01", "01"), "forbidden-type"),
    ("Rect", "tagged item", hx("c1", "84", "00", "00", "01", "01"), "forbidden-type"),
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
    ("ImageRef", "text map key", hx(raw_map([("media", id_bytes(ID_B))])), "map-key-type"),
    ("LocalText", "invalid UTF-8", hx("81", "82", "62656e", "62c328"), "invalid-utf8"),
    # Null is always omitted.
    ("ImageRef", "null crop present", hx(enc(img_map(k2=None))), "null"),
    ("ImageRef", "null background present", hx(enc(img_map(k4=None))), "null"),
    ("Rect", "null element", hx("84", "f6", "00", "01", "01"), "null"),
    ("LocalText", "null text", hx(enc([["en", None]])), "null"),
    ("Licence", "null field present", hx(enc({1: None})), "null"),
    # Wrong positional keys, missing and unknown keys.
    (
        "ImageRef",
        "zero-based positional keys",
        hx(enc({0: id_bytes(ID_B), 2: 1, 4: 0, 5: False})),
        "unknown-key",
    ),
    ("ImageRef", "extra key 7", hx(enc(img_map(k7=True))), "unknown-key"),
    ("ImageRef", "missing animate", hx(enc({1: id_bytes(ID_B), 3: 1, 5: 0})), "missing-key"),
    ("Provenance", "missing label", hx(enc({1: 1})), "missing-key"),
    ("Licence", "key 6", hx(enc({6: "x"})), "unknown-key"),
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
                "\u00e9": {"i64": 5},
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

INVALID_DEEP = [
    ("negative integer", {"map": {"x": {"i64": -1}}}, "negative-integer"),
    ("double", {"list": [{"double": 0.5}]}, "float"),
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
    ("non-minimal integer", hx("1817"), "non-minimal"),
    ("indefinite-length list", hx("9f02ff"), "indefinite-length"),
    ("float", hx("fa3f000000"), "forbidden-type"),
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
        outputs = {"encoding_hex": e.hex()}
        if type_name == "Id":
            outputs["base32"] = base32_id(id_bytes(value))
        cases.append(
            {
                "name": name,
                "type": type_name,
                "valid": True,
                "inputs": {"value": value},
                "outputs": outputs,
            }
        )
    for type_name, name, hexstr, code in INVALID_VALUES:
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
            "are their names, and a null field is absent. Invalid cases give an "
            "encoding and the error a strict decoder reports for that type. Error "
            "codes: truncated, trailing-bytes, non-minimal, indefinite-length, "
            "forbidden-type, map-key-type, unsorted-keys, duplicate-key, "
            "too-deep, invalid-utf8, wrong-type, null, unknown-key, missing-key, "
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
    for name, hexstr, code in INVALID_DEEP_ENCODINGS:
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
            "double, or container (a container type Bello doesn't use). Invalid "
            "deep values give the reason the document is invalid: "
            "negative-integer, float, unsupported-container or too-deep. Invalid "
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
    write("data-model-values.json", values_file())
    write("data-model-state-hash.json", state_hash_file())
