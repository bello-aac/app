# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Generate bello-labels.json: known answers for Bello's own labels.

This is an independent implementation of the encodings in
docs/design/encryption.md and docs/design/encryption-wire-format.md (HKDF
label registry, HPKE labels, signature contexts, the section 4.4 hash labels
and Padme padding), written from the design tables using only the Python
standard library. The Rust tests check bello-crypto against its
output, so a mistake in either implementation shows up as a mismatch.

All inputs are invented, fixed byte patterns, except the two public keys used
for key ids: the RFC 8032 TEST 1 key and the X-Wing draft -11 first vector's
key, read from the neighbouring vector files because key parsing checks them.

Run from this directory:  python3 -I generate_bello_vectors.py
"""

import hashlib
import hmac
import json


def hkdf(ikm, salt, info, length):
    """RFC 5869 HKDF-SHA256. An empty salt means HashLen zero bytes."""
    if not salt:
        salt = bytes(32)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def info(label, *fields):
    """info is always label || 0x00 || fields."""
    return label.encode() + b"\x00" + b"".join(fields)


def u8(n):
    return n.to_bytes(1, "big")


def u16(n):
    return n.to_bytes(2, "big")


def u64(n):
    return n.to_bytes(8, "big")


def pattern(start, length):
    return bytes((start + i) & 0xFF for i in range(length))


EPOCH_KEY = pattern(0x00, 32)
LOCAL_STORAGE_KEY = pattern(0x20, 32)
PAKE_SESSION_KEY = pattern(0x40, 32)
PAKE_TRANSCRIPT_HASH = pattern(0x60, 32)
INVITATION_SECRET = pattern(0x80, 32)
SPACE_ID = pattern(0xA0, 16)
DOCUMENT_ID = pattern(0xB0, 16)
INVITATION_TRANSCRIPT_HASH = pattern(0xC0, 32)
RECOVERY_SEED = pattern(0xE0, 32)
RECORD_ID = pattern(0x10, 16)
KIND = 3  # publish
EPOCH = 7
TABLE_ID = 0x0102
WRAP_LOG_SEQ = 42
WRAP_PREV_HASH = bytes([0x11]) * 32
WRAP_RECIPIENT_KEY_ID = bytes([0x22]) * 16


def hkdf_vectors():
    rows = [
        ("bello/content/v1", EPOCH_KEY, SPACE_ID, [DOCUMENT_ID, u8(KIND), u64(EPOCH)], 32),
        ("bello/log-body/v1", EPOCH_KEY, SPACE_ID, [u64(EPOCH)], 32),
        ("bello/epoch-commit/v1", EPOCH_KEY, SPACE_ID, [u64(EPOCH)], 32),
        (
            "bello/wrap-seed/v1",
            EPOCH_KEY,
            SPACE_ID,
            [u64(WRAP_LOG_SEQ), WRAP_PREV_HASH, u64(EPOCH), WRAP_RECIPIENT_KEY_ID],
            64,
        ),
        ("bello/pairing/pake/v1", PAKE_SESSION_KEY, b"", [PAKE_TRANSCRIPT_HASH], 32),
        ("bello/invite/id/v1", INVITATION_SECRET, b"", [], 16),
        ("bello/invite/a2t/v1", INVITATION_SECRET, b"", [], 32),
        ("bello/invite/t2a/v1", INVITATION_SECRET, b"", [], 32),
        ("bello/sas/v1", INVITATION_TRANSCRIPT_HASH, b"", [], 8),
        ("bello/recovery/sign/v1", RECOVERY_SEED, SPACE_ID, [], 32),
        ("bello/recovery/kem/v1", RECOVERY_SEED, SPACE_ID, [], 32),
        ("bello/local/v1", LOCAL_STORAGE_KEY, b"", [u16(TABLE_ID), RECORD_ID], 32),
    ]
    out = []
    for label, ikm, salt, fields, length in rows:
        i = info(label, *fields)
        out.append(
            {
                "label": label,
                "ikm": ikm.hex(),
                "salt": salt.hex(),
                "info": i.hex(),
                "okm": hkdf(ikm, salt, i, length).hex(),
            }
        )
    return out


def safety_code():
    okm = hkdf(INVITATION_TRANSCRIPT_HASH, b"", info("bello/sas/v1"), 8)
    value = int.from_bytes(okm, "big") % 1_000_000
    return {"transcript_hash": INVITATION_TRANSCRIPT_HASH.hex(), "code": value, "display": "%06d" % value}


def hpke_labels():
    epoch_key_id = hkdf(EPOCH_KEY, SPACE_ID, info("bello/epoch-commit/v1", u64(EPOCH)), 32)
    prev_hash = WRAP_PREV_HASH
    recipient_key_id = WRAP_RECIPIENT_KEY_ID
    rendezvous_id = bytes([0x33]) * 16
    log_seq = WRAP_LOG_SEQ
    return {
        "wrap_info": {
            "space_id": SPACE_ID.hex(),
            "log_seq": log_seq,
            "prev_hash": prev_hash.hex(),
            "epoch": EPOCH,
            "epoch_key_id": epoch_key_id.hex(),
            "recipient_key_id": recipient_key_id.hex(),
            "info": info(
                "bello/wrap/v1",
                SPACE_ID,
                u64(log_seq),
                prev_hash,
                u64(EPOCH),
                epoch_key_id,
                recipient_key_id,
            ).hex(),
        },
        "pairing_info": {
            "rendezvous_id": rendezvous_id.hex(),
            "info": info("bello/pairing/hpke/v1", rendezvous_id).hex(),
        },
        "pairing_psk_id": b"bello/pairing/psk/v1".hex(),
        "export_contexts": {
            "scanner_to_displayer": b"bello/pairing/s2d/v1".hex(),
            "reply": b"bello/pairing/reply/v1".hex(),
        },
    }


def signature_messages():
    h1 = bytes([0x01]) * 32
    h2 = bytes([0x02]) * 32
    challenge = bytes([0x03]) * 32
    exporter = bytes([0x04]) * 32
    origin_hash = hashlib.sha256(b"https://sync.example.org").digest()
    return {
        "signing_seed": pattern(0x50, 32).hex(),
        "envelope": {
            "header_hash": h1.hex(),
            "ciphertext_hash": h2.hex(),
            "message": info("bello/envelope/v1", h1, h2).hex(),
        },
        "log": {"header_hash": h1.hex(), "message": info("bello/log/v1", h1).hex()},
        "connection": {
            "origin": "https://sync.example.org",
            "origin_hash": origin_hash.hex(),
            "space_id": SPACE_ID.hex(),
            "challenge": challenge.hex(),
            "tls_exporter": exporter.hex(),
            "message": info("bello/conn/v1", origin_hash, SPACE_ID, challenge, exporter).hex(),
        },
        "pairing": {
            "transcript_hash": h1.hex(),
            "space_id": SPACE_ID.hex(),
            "message": info("bello/pairing/v1", h1, SPACE_ID).hex(),
        },
        "invitation": {
            "m1_hash": h1.hex(),
            "device_record_hash": h2.hex(),
            "message": info("bello/invite/v1", h1, h2).hex(),
        },
        "up_to_date": {
            "body_hash": h1.hex(),
            "message": info("bello/up-to-date/v1", h1).hex(),
        },
    }


def padme(length):
    e = length.bit_length() - 1
    s = e.bit_length()  # floor(log2(e)) + 1
    mask = (1 << (e - s)) - 1
    return (length + mask) & ~mask


def padded_len(n):
    return 256 if n + 1 <= 256 else padme(n + 1)


def padding():
    lengths = [0, 1, 100, 254, 255, 256, 257, 271, 272, 1000, 1023, 1024, 4095,
               65535, 65536, 1_000_000, 123_456_789, 2**32, 2**40 + 12345]
    example = b"Bello"
    padded = example + b"\x80" + bytes(padded_len(len(example)) - len(example) - 1)
    return {
        "lengths": [{"len": n, "padded_len": padded_len(n)} for n in lengths],
        "example": {"plaintext": example.hex(), "padded": padded.hex()},
    }


def labelled_hash(label, *fields):
    """SHA-256(label || 0x00 || fields)."""
    return hashlib.sha256(info(label, *fields)).digest()


def hash_labels():
    with open("rfc8032-ed25519.json") as f:
        ed25519_public_key = bytes.fromhex(json.load(f)["vectors"][0]["public_key"])
    with open("xwing-draft-11.json") as f:
        xwing_public_key = bytes.fromhex(json.load(f)["vectors"][0]["pk"])
    encapsulation = pattern(0x01, 1120)
    data = b"bello hash label input"
    hash_1 = bytes([0x01]) * 32
    hash_2 = bytes([0x02]) * 32
    nonce = pattern(0x70, 32)
    id_16 = pattern(0x90, 16)
    session = 3
    sha = lambda x: hashlib.sha256(x).digest()
    rows = [
        ("bello/key-id/v1 ed25519", labelled_hash("bello/key-id/v1", u16(1), ed25519_public_key)[:16]),
        ("bello/key-id/v1 xwing", labelled_hash("bello/key-id/v1", u16(2), xwing_public_key)[:16]),
        ("bello/log-entry/v1", labelled_hash("bello/log-entry/v1", data)),
        ("bello/wraps/v1", labelled_hash("bello/wraps/v1", data)),
        ("bello/sas-commit/v1", labelled_hash("bello/sas-commit/v1", nonce)),
        ("bello/invite/transcript/v1", labelled_hash("bello/invite/transcript/v1", hash_1, hash_2, nonce)),
        (
            "bello/pairing/transcript/v1",
            labelled_hash("bello/pairing/transcript/v1", id_16, sha(xwing_public_key), encapsulation, sha(data)),
        ),
        ("bello/pairing/space/v1", labelled_hash("bello/pairing/space/v1", hash_1, SPACE_ID)),
        (
            "bello/pairing/code/v1",
            labelled_hash("bello/pairing/code/v1", id_16, u64(session), sha(data), sha(hash_1)),
        ),
        ("bello/kit/v1", labelled_hash("bello/kit/v1", data)[:4]),
        ("bello/envelope-hash/v1", labelled_hash("bello/envelope-hash/v1", data)),
        ("bello/kit-words/v1", labelled_hash("bello/kit-words/v1", RECOVERY_SEED)[:1]),
        ("bello/kit-space/v1", labelled_hash("bello/kit-space/v1", SPACE_ID, id_16)[:2]),
        ("bello/crdt-peer/v1", labelled_hash("bello/crdt-peer/v1", SPACE_ID, DOCUMENT_ID, id_16, u64(session))[:8]),
        ("bello/render/v1", labelled_hash("bello/render/v1", data)),
        ("bello/link-id/v1", labelled_hash("bello/link-id/v1", id_16, SPACE_ID)[:16]),
        ("bello/state/v1", labelled_hash("bello/state/v1", data)),
        ("bello/verdicts/v1", labelled_hash("bello/verdicts/v1", SPACE_ID, u64(session), hash_1, bytes([1, 3, 2, 1]))),
    ]
    return {
        "inputs": {
            "ed25519_public_key": ed25519_public_key.hex(),
            "xwing_public_key": xwing_public_key.hex(),
            "encapsulation": encapsulation.hex(),
            "bytes": data.hex(),
            "hash_1": hash_1.hex(),
            "hash_2": hash_2.hex(),
            "nonce": nonce.hex(),
            "id_16": id_16.hex(),
            "space_id": SPACE_ID.hex(),
            "document_id": DOCUMENT_ID.hex(),
            "seed": RECOVERY_SEED.hex(),
            "session": session,
        },
        "outputs": [{"name": name, "hash": value.hex()} for name, value in rows],
    }


def main():
    vectors = {
        "source": "Generated by generate_bello_vectors.py (Python standard library only) from the tables in "
        "docs/design/encryption.md and encryption-wire-format.md. All inputs are invented byte patterns.",
        "inputs": {
            "epoch_key": EPOCH_KEY.hex(),
            "local_storage_key": LOCAL_STORAGE_KEY.hex(),
            "pake_session_key": PAKE_SESSION_KEY.hex(),
            "pake_transcript_hash": PAKE_TRANSCRIPT_HASH.hex(),
            "invitation_secret": INVITATION_SECRET.hex(),
            "space_id": SPACE_ID.hex(),
            "document_id": DOCUMENT_ID.hex(),
            "invitation_transcript_hash": INVITATION_TRANSCRIPT_HASH.hex(),
            "recovery_seed": RECOVERY_SEED.hex(),
            "record_id": RECORD_ID.hex(),
            "kind": KIND,
            "epoch": EPOCH,
            "table_id": TABLE_ID,
        },
        "hkdf": hkdf_vectors(),
        "safety_code": safety_code(),
        "hpke": hpke_labels(),
        "signature_messages": signature_messages(),
        "padding": padding(),
        "hash_labels": hash_labels(),
    }
    with open("bello-labels.json", "w") as f:
        json.dump(vectors, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main()
