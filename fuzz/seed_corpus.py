# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Writes seed corpora for the fuzz targets into fuzz/corpus/.

Seeds: every envelope in docs/design/vectors/envelope.json, every log entry
and body in log-entry.json, every encoding in cbor.json, and two hostile inputs that once made decoding allocate far more
than their size: a 4 MiB array of zeros, and 16 nested arrays each claiming
the whole remaining length. The corpus directory is not committed.

Run from anywhere:  python3 -I fuzz/seed_corpus.py
Then, in fuzz/:     cargo +nightly fuzz run envelope_open -- -max_len=4194304
"""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "docs", "design", "vectors")
MAX_ENVELOPE_LEN = 4194304


def head(major, n):
    return bytes([(major << 5) | 26]) + n.to_bytes(4, "big")


def zero_array():
    return (head(4, MAX_ENVELOPE_LEN - 5) + bytes(MAX_ENVELOPE_LEN - 5))


def nested_claims():
    b = b"".join(head(4, MAX_ENVELOPE_LEN - 5 * (level + 1)) for level in range(16))
    return b + bytes(MAX_ENVELOPE_LEN - len(b))


def write(target, name, data):
    directory = os.path.join(HERE, "corpus", target)
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, name), "wb") as f:
        f.write(data)


def main():
    with open(os.path.join(VECTORS, "envelope.json")) as f:
        envelope = json.load(f)
    with open(os.path.join(VECTORS, "cbor.json")) as f:
        cbor = json.load(f)
    count = 0
    for i, case in enumerate(envelope["cases"]):
        h = case.get("outputs", {}).get("envelope_hex") or case.get("inputs", {}).get("envelope_hex")
        if h:
            for target in ("envelope_decode", "envelope_open", "cbor_decode"):
                write(target, "envelope-%02d" % i, bytes.fromhex(h))
            count += 1
    with open(os.path.join(VECTORS, "log-entry.json")) as f:
        log_entry = json.load(f)
    entries = 0
    for i, case in enumerate(log_entry["cases"]):
        h = case.get("outputs", {}).get("entry_hex") or case.get("inputs", {}).get("entry_hex")
        if h:
            for target in ("log_entry_decode", "log_append"):
                write(target, "entry-%02d" % i, bytes.fromhex(h))
            entries += 1
        b = case.get("inputs", {}).get("body_hex") or case.get("outputs", {}).get("body_hex")
        if b:
            write("log_body_decode", "body-%02d" % i, bytes.fromhex(b))
    for i, case in enumerate(cbor["cases"]):
        write("cbor_decode", "cbor-%02d" % i, bytes.fromhex(case["inputs"]["cbor_hex"]))
    for name, data in (("hostile-zero-array", zero_array()), ("hostile-nested-claims", nested_claims())):
        for target in ("envelope_decode", "envelope_open", "cbor_decode"):
            write(target, name, data)
    print("wrote %d envelope seeds, %d log entry seeds, %d CBOR seeds and 2 hostile seeds"
          % (count, entries, len(cbor["cases"])))


if __name__ == "__main__":
    main()
