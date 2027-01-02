// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Generates `docs/design/vectors/envelope.json` and `key-id.json` and
//! checks the checked-in files match, byte for byte.
//!
//! To regenerate after a deliberate change:
//!
//! ```sh
//! BELLO_WRITE_VECTORS=1 cargo test -p bello-envelope vectors
//! python3 -I docs/design/vectors/check_vectors.py
//! ```
//!
//! The Python script is an independent implementation (standard library
//! only) that recomputes every output and error from the inputs.

use bello_cbor::Value;
use bello_crypto::aead::FreshNonce;
use bello_crypto::hpke::KemPublicKey;
use bello_crypto::kdf::{self, EpochKey, EpochKeyId};
use bello_crypto::padding;
use bello_crypto::sign::VerifyingKey;
use bello_crypto::{EntryHash, EnvelopeHash, KeyId, hash};
use serde_json::{Value as Json, json};

use super::*;
use crate::open::{PublishOrder, open};
use crate::{MAX_PUBLISH_COUNTER, OpenError};

fn hx(bytes: impl AsRef<[u8]>) -> Json {
    Json::String(hex::encode(bytes))
}

/// Compares `value`, pretty-printed, with the checked-in file, or writes the
/// file when `BELLO_WRITE_VECTORS` is set.
fn write_or_check(file: &str, value: &Json) {
    let path = format!(
        "{}/../../docs/design/vectors/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = serde_json::to_string_pretty(value).unwrap() + "\n";
    if std::env::var_os("BELLO_WRITE_VECTORS").is_some() {
        std::fs::write(&path, text).unwrap();
        return;
    }
    let current = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{path}: {e}; run with BELLO_WRITE_VECTORS=1"));
    assert!(
        current == text,
        "{file} is out of date; run BELLO_WRITE_VECTORS=1 cargo test -p bello-envelope vectors"
    );
}

const RECEIVER_HEAD: u64 = 5;

fn kind_json(kind: Kind) -> (u64, Json) {
    match kind {
        Kind::Change => (1, Json::Null),
        Kind::Snapshot => (2, Json::Null),
        Kind::Publish { counter } => (3, json!(counter)),
    }
}

fn header_inputs(h: &EnvelopeHeader) -> Json {
    let (kind, counter) = kind_json(h.kind);
    let mut m = json!({
        "suite": 1,
        "kind": kind,
        "space_id_hex": hx(h.space_id.0),
        "document_id_hex": hx(h.document_id.0),
        "epoch": h.epoch,
        "epoch_key_id_hex": hx(h.epoch_key_id.0),
        "sender_key_id_hex": hx(h.sender.0),
        "device_seq": h.device_seq,
        "log_seq": h.log_position.seq,
        "log_entry_hash_hex": hx(h.log_position.entry_hash.0),
        "nonce_hex": hx(h.nonce),
    });
    if !counter.is_null() {
        m["publish_counter"] = counter;
    }
    m
}

struct SealCase {
    name: &'static str,
    kind: Kind,
    epoch: u64,
    epoch_key: [u8; 32],
    device_seq: u64,
    log_seq: u64,
    plaintext: Vec<u8>,
}

fn seal_case(c: &SealCase) -> (Json, Envelope) {
    let mut p = params(c.kind);
    p.epoch = c.epoch;
    p.device_seq = c.device_seq;
    p.log_position = LogPosition {
        seq: c.log_seq,
        entry_hash: entry_hash(c.log_seq),
    };
    let key = EpochKey::from_secret_bytes(&c.epoch_key);
    let envelope = seal_fixed(&p, &key, &c.plaintext);
    let (kind, counter) = kind_json(c.kind);
    let content_key = kdf::content_key(&key, &SPACE, &DOCUMENT, c.kind.envelope_kind(), c.epoch);
    let mut inputs = json!({
        "kind": kind,
        "space_id_hex": hx(SPACE.0),
        "document_id_hex": hx(DOCUMENT.0),
        "epoch": c.epoch,
        "epoch_key_hex": hx(c.epoch_key),
        "signing_seed_hex": hx(SIGNING_SEED),
        "device_seq": c.device_seq,
        "log_seq": c.log_seq,
        "log_entry_hash_hex": hx(entry_hash(c.log_seq).0),
        "nonce_hex": hx(NONCE),
        "plaintext_hex": hx(&c.plaintext),
    });
    if !counter.is_null() {
        inputs["publish_counter"] = counter;
    }
    let case = json!({
        "name": c.name,
        "type": "seal",
        "valid": true,
        "inputs": inputs,
        "outputs": {
            "epoch_key_id_hex": hx(envelope.header().epoch_key_id.0),
            "sender_key_id_hex": hx(envelope.header().sender.0),
            "content_key_hex": hx(content_key.bytes_for_known_answer_tests()),
            "header_hex": hx(envelope.header_bytes()),
            "padded_len": padding::padded_len(c.plaintext.len() as u64).unwrap(),
            "ciphertext_hex": hx(envelope.ciphertext()),
            "signature_hex": hx(envelope.signature().to_bytes()),
            "envelope_hex": hx(envelope.to_bytes()),
            "envelope_hash_hex": hx(envelope.hash().0),
        },
    });
    (case, envelope)
}

/// The receiver every `open` case is checked against: entries 0 to 5 with
/// hashes `e0 * 24 || u64(seq)`, the fixed signer as a member allowed every
/// kind with no cut, epoch 0 (key `42 * 32`) in effect from genesis, and no
/// envelopes seen yet.
fn receiver_json() -> Json {
    let entries: Vec<Json> = (0..=RECEIVER_HEAD)
        .map(|seq| json!({"seq": seq, "entry_hash_hex": hx(entry_hash(seq).0)}))
        .collect();
    json!({
        "space_id_hex": hx(SPACE.0),
        "log_entries": entries,
        "members": [{
            "device_id_hex": hx(sender_id().0),
            "public_key_hex": hx(signer().verifying_key().to_bytes()),
        }],
        "epoch": 0,
        "epoch_key_id_hex": hx(kdf::epoch_key_id(&epoch_key(), &SPACE, 0).0),
        "epoch_key_hex": hx(EPOCH_KEY),
    })
}

fn open_case(name: &str, bytes: &[u8], error: &str) -> Json {
    open_case_with(name, bytes, json!({ "envelope_hex": hx(bytes) }), error)
}

/// An `open` case whose input is described rather than given as hex:
/// `envelope_zero_bytes` zero bytes.
fn open_case_zeros(name: &str, len: usize, error: &str) -> Json {
    open_case_with(
        name,
        &vec![0u8; len],
        json!({ "envelope_zero_bytes": len }),
        error,
    )
}

fn open_case_with(name: &str, bytes: &[u8], inputs: Json, error: &str) -> Json {
    // The generator states the intended error; the library must agree.
    let f = Fixture::new();
    let got = open(bytes, &f.ctx()).map(|_| ()).map_err(|e| e.code());
    assert_eq!(got, Err(error), "{name}");
    json!({
        "name": name,
        "type": "open",
        "valid": false,
        "inputs": inputs,
        "error": error,
    })
}

/// The input of an `open` case as the file describes it.
fn open_input(inputs: &Json) -> Vec<u8> {
    match inputs["envelope_zero_bytes"].as_u64() {
        Some(n) => vec![0u8; n as usize],
        None => hex::decode(inputs["envelope_hex"].as_str().unwrap()).unwrap(),
    }
}

fn map_of(envelope: &Envelope) -> Vec<(u64, Value)> {
    match bello_cbor::decode(envelope.header_bytes()).unwrap() {
        Value::Map(m) => m,
        _ => unreachable!(),
    }
}

fn with_map(envelope: &Envelope, change: impl FnOnce(&mut Vec<(u64, Value)>)) -> Vec<u8> {
    let mut m = map_of(envelope);
    change(&mut m);
    assemble(
        bello_cbor::encode(&Value::Map(m)).unwrap(),
        envelope.ciphertext().to_vec(),
    )
}

fn set(m: &mut [(u64, Value)], key: u64, value: Value) {
    m.iter_mut().find(|(k, _)| *k == key).unwrap().1 = value;
}

fn open_cases(base: &Envelope) -> Vec<Json> {
    let good = base.to_bytes();
    let hb = base.header_bytes();
    let ct = base.ciphertext().to_vec();
    let mut cases = Vec::new();

    let mut trailing = good.clone();
    trailing.push(0x00);
    cases.push(open_case(
        "trailing byte after the envelope",
        &trailing,
        "bad-cbor",
    ));

    let mut long_suite = vec![hb[0], 0x01, 0x18, 0x01];
    long_suite.extend_from_slice(&hb[3..]);
    cases.push(open_case(
        "suite in a non-shortest form",
        &assemble(long_suite, ct.clone()),
        "bad-cbor",
    ));

    let mut indefinite = good.clone();
    indefinite[0] = 0x9f;
    indefinite.push(0xff);
    cases.push(open_case(
        "indefinite-length outer array",
        &indefinite,
        "bad-cbor",
    ));

    cases.push(open_case(
        "suite 2",
        &with_map(base, |m| set(m, 1, Value::Uint(2))),
        "unsupported-suite",
    ));
    cases.push(open_case(
        "unknown header field 13",
        &with_map(base, |m| m.push((13, Value::Uint(0)))),
        "bad-envelope",
    ));
    cases.push(open_case(
        "publish without a counter",
        &with_map(base, |m| {
            m.pop();
        }),
        "bad-envelope",
    ));
    cases.push(open_case(
        "change with a counter",
        &with_map(base, |m| set(m, 2, Value::Uint(1))),
        "bad-envelope",
    ));
    cases.push(open_case(
        "publish counter 0",
        &with_map(base, |m| set(m, 12, Value::Uint(0))),
        "bad-envelope",
    ));
    cases.push(open_case(
        "publish counter 2^53 + 1",
        &with_map(base, |m| set(m, 12, Value::Uint(MAX_PUBLISH_COUNTER + 1))),
        "bad-envelope",
    ));
    cases.push(open_case(
        "kind 4",
        &with_map(base, |m| set(m, 2, Value::Uint(4))),
        "bad-envelope",
    ));
    cases.push(open_case(
        "device seq 0",
        &with_map(base, |m| set(m, 8, Value::Uint(0))),
        "bad-envelope",
    ));
    cases.push(open_case(
        "space id of 15 bytes",
        &with_map(base, |m| set(m, 3, Value::Bytes(vec![0; 15]))),
        "bad-envelope",
    ));
    cases.push(open_case(
        "signature of 63 bytes",
        &with_parts(base, None, None, Some(vec![0; 63])),
        "bad-envelope",
    ));
    let four = bello_cbor::encode(&Value::Array(vec![
        Value::Bytes(hb.to_vec()),
        Value::Bytes(ct.clone()),
        Value::Bytes(base.signature().to_bytes().to_vec()),
        Value::Null,
    ]))
    .unwrap();
    cases.push(open_case(
        "outer array of four elements",
        &four,
        "bad-envelope",
    ));
    cases.push(open_case_zeros(
        "4 MiB + 1 bytes (zeros)",
        crate::MAX_ENVELOPE_LEN + 1,
        "too-large",
    ));
    cases.push(open_case(
        "header_bytes holds an empty array, not a map",
        &assemble(vec![0x80], ct.clone()),
        "bad-envelope",
    ));
    cases.push(open_case(
        "header without field 11 (nonce)",
        &with_map(base, |m| m.retain(|(k, _)| *k != 11)),
        "bad-envelope",
    ));
    let mut swapped = vec![hb[0], hb[3], hb[4], hb[1], hb[2]];
    swapped.extend_from_slice(&hb[5..]);
    cases.push(open_case(
        "header keys 2 and 1 out of order",
        &assemble(swapped, ct.clone()),
        "bad-cbor",
    ));

    cases.push(open_case(
        "another space",
        &resigned(base, |h| h.space_id = bello_crypto::SpaceId([0xff; 16])),
        "wrong-space",
    ));
    cases.push(open_case(
        "log seq beyond the receiver's head",
        &resigned(base, |h| {
            h.log_position = LogPosition {
                seq: RECEIVER_HEAD + 1,
                entry_hash: entry_hash(RECEIVER_HEAD + 1),
            }
        }),
        "hold-for-log",
    ));
    cases.push(open_case(
        "entry hash differs from the receiver's",
        &resigned(base, |h| h.log_position.entry_hash = EntryHash([0x11; 32])),
        "fork",
    ));
    cases.push(open_case(
        "sender not a member",
        &resigned(base, |h| h.sender = KeyId([0x55; 16])),
        "unknown-sender",
    ));
    let mut tampered = ct.clone();
    tampered[0] ^= 0x01;
    cases.push(open_case(
        "ciphertext changed after signing",
        &with_parts(base, None, Some(tampered.clone()), None),
        "bad-signature",
    ));
    let mut header = *base.header();
    header.device_seq = 2;
    cases.push(open_case(
        "header changed after signing",
        &with_parts(base, Some(header.encode().unwrap()), None, None),
        "bad-signature",
    ));
    cases.push(open_case(
        "epoch 1 where epoch 0 is in effect",
        &resigned(base, |h| h.epoch = 1),
        "wrong-epoch",
    ));
    cases.push(open_case(
        "epoch_key_id not the commitment",
        &resigned(base, |h| h.epoch_key_id = EpochKeyId([0x77; 32])),
        "epoch-key-id-mismatch",
    ));
    cases.push(open_case(
        "ciphertext changed and re-signed",
        &assemble(hb.to_vec(), tampered),
        "decryption",
    ));
    cases.push(open_case(
        "kind changed to change and re-signed",
        &resigned(base, |h| h.kind = Kind::Change),
        "decryption",
    ));

    // Valid encryption and signature, invalid padding.
    let key = kdf::content_key(
        &epoch_key(),
        &SPACE,
        &DOCUMENT,
        base.header().kind.envelope_kind(),
        0,
    );
    let mut extra = padding::pad(b"padding").unwrap().to_vec();
    extra.extend([0u8; 16]);
    for (name, padded) in [
        ("plaintext not padded", b"not padded".to_vec()),
        ("padding longer than padded_len", extra),
        ("all-zero padded plaintext", vec![0u8; 256]),
    ] {
        let ct = key
            .seal(FreshNonce::fixed_for_known_answer_tests(NONCE), hb, &padded)
            .unwrap();
        cases.push(open_case(name, &assemble(hb.to_vec(), ct), "bad-padding"));
    }
    cases
}

fn publish_order_case() -> Json {
    let key = |log_seq: u64, counter: u64, sender: u8, hash: u8| PublishOrder {
        log_seq,
        counter,
        sender: KeyId([sender; 16]),
        envelope_hash: EnvelopeHash([hash; 32]),
    };
    let keys = [
        key(6, 1, 0x00, 0x00),
        key(5, 2, 0x00, 0x00),
        key(5, 1, 0x02, 0x00),
        key(5, 1, 0x01, 0x02),
        key(5, 1, 0x01, 0x01),
        key(5, MAX_PUBLISH_COUNTER, 0xff, 0xff),
        key(4, MAX_PUBLISH_COUNTER, 0xff, 0xff),
    ];
    let mut order: Vec<usize> = (0..keys.len()).collect();
    order.sort_by_key(|&i| keys[i]);
    let publishes: Vec<Json> = keys
        .iter()
        .map(|k| {
            json!({
                "log_seq": k.log_seq,
                "publish_counter": k.counter,
                "sender_key_id_hex": hx(k.sender.0),
                "envelope_hash_hex": hx(k.envelope_hash.0),
            })
        })
        .collect();
    json!({
        "name": "publish ordering, lowest first",
        "type": "publish-order",
        "valid": true,
        "inputs": { "publishes": publishes },
        "outputs": { "order": order },
    })
}

#[test]
fn envelope_vectors() {
    let header_16_4 = EnvelopeHeader {
        kind: Kind::Publish { counter: 1 },
        space_id: SPACE,
        document_id: DOCUMENT,
        epoch: 0,
        epoch_key_id: EpochKeyId([0; 32]),
        sender: sender_id(),
        device_seq: 1,
        log_position: LogPosition {
            seq: 5,
            entry_hash: EntryHash([0; 32]),
        },
        nonce: [0; 24],
    };
    let mut cases = vec![json!({
        "name": "wire format section 16.4 header",
        "type": "header",
        "valid": true,
        "inputs": header_inputs(&header_16_4),
        "outputs": { "header_hex": hx(header_16_4.encode().unwrap()) },
    })];

    let seal_cases = [
        SealCase {
            name: "publish, counter 1",
            kind: Kind::Publish { counter: 1 },
            epoch: 0,
            epoch_key: EPOCH_KEY,
            device_seq: 1,
            log_seq: 5,
            plaintext: b"Bello publish payload".to_vec(),
        },
        SealCase {
            name: "change, empty plaintext",
            kind: Kind::Change,
            epoch: 0,
            epoch_key: EPOCH_KEY,
            device_seq: 2,
            log_seq: 5,
            plaintext: vec![],
        },
        SealCase {
            name: "snapshot, 255-byte plaintext (largest in 256 padded bytes)",
            kind: Kind::Snapshot,
            epoch: 0,
            epoch_key: EPOCH_KEY,
            device_seq: 3,
            log_seq: 4,
            plaintext: (0..255u32).map(|i| i as u8).collect(),
        },
        SealCase {
            name: "change, 256-byte plaintext (pads to 272)",
            kind: Kind::Change,
            epoch: 0,
            epoch_key: EPOCH_KEY,
            device_seq: 4,
            log_seq: 5,
            plaintext: vec![0x80; 256],
        },
        SealCase {
            name: "publish in epoch 7, counter 2^53",
            kind: Kind::Publish {
                counter: MAX_PUBLISH_COUNTER,
            },
            epoch: 7,
            epoch_key: [0x07; 32],
            device_seq: 1 << 40,
            log_seq: 1 << 33,
            plaintext: b"counter at its maximum".to_vec(),
        },
    ];
    let mut base = None;
    for c in &seal_cases {
        let (case, envelope) = seal_case(c);
        cases.push(case);
        base.get_or_insert(envelope);
    }
    // The first seal case opens at the receiver; the rest name other epochs
    // or are checked by the seal outputs alone.
    let base = base.unwrap();
    let f = Fixture::new();
    assert_eq!(
        open(&base.to_bytes(), &f.ctx())
            .unwrap()
            .plaintext
            .as_slice(),
        b"Bello publish payload"
    );
    cases.extend(open_cases(&base));
    cases.push(publish_order_case());

    let file = json!({
        "spec": "encryption-wire-format",
        "file_format": 1,
        "name": "envelope",
        "description": concat!(
            "Content envelopes (wire format section 6). Case types: 'header' encodes an EnvelopeHeader; ",
            "'seal' seals a plaintext (the nonce is an input) and gives every intermediate value; ",
            "'open' opens an invalid envelope (given as 'envelope_hex', or as 'envelope_zero_bytes', that many zero bytes) at the receiver described in 'receiver' and gives the error ",
            "of the first failing check in encryption.md's order; 'publish-order' sorts publishes of one ",
            "document by (log seq, counter, sender key id, envelope hash). The receiver holds log entries ",
            "0 to 5, one member (the signer, allowed every kind, no cut), epoch 0 in effect from genesis, ",
            "the epoch 0 key, and no envelopes seen. Error codes: bad-cbor, too-large, bad-envelope, ",
            "unsupported-suite, wrong-space, hold-for-log, fork, unknown-sender, bad-signature, ",
            "above-cut, kind-not-permitted, untrusted-epoch, wrong-epoch, epoch-key-id-mismatch, ",
            "duplicate, missing-epoch-key, epoch-key-mismatch, decryption, bad-padding (checks 5 and 7 ",
            "and the key lookup depend on membership state these vectors don't vary). Decoding order ",
            "(wire format section 6.4): size; the outer array, read item by item (a well-formed item of ",
            "the wrong type or length is bad-envelope, a break of the CBOR profile bad-cbor), then no ",
            "trailing bytes; the header: not a map is bad-envelope, a first key 1 holding an unsigned ",
            "integer other than 1 is unsupported-suite, then the whole header is decoded within 32 items ",
            "(more is bad-cbor) and its fields checked in ascending order."
        ),
        "source": "Generated by crates/bello-envelope/src/tests/vectors.rs; every output and error is recomputed independently by docs/design/vectors/check_vectors.py.",
        "receiver": receiver_json(),
        "cases": cases,
    });
    write_or_check("envelope.json", &file);
}

#[test]
fn key_id_vectors() {
    let rfc8032: Json = serde_json::from_str(include_str!(
        "../../../bello-crypto/tests/vectors/rfc8032-ed25519.json"
    ))
    .unwrap();
    let xwing: Json = serde_json::from_str(include_str!(
        "../../../bello-crypto/tests/vectors/xwing-draft-11.json"
    ))
    .unwrap();

    let mut cases = Vec::new();
    for (i, v) in rfc8032["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .take(3)
        .enumerate()
    {
        let bytes: [u8; 32] = hex::decode(v["public_key"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let key = VerifyingKey::from_bytes(&bytes).unwrap();
        let typed = bello_cbor::encode(&Value::Array(vec![
            Value::Uint(1),
            Value::Bytes(bytes.to_vec()),
        ]))
        .unwrap();
        let name = if i == 0 {
            "Ed25519, RFC 8032 TEST 1 (wire format section 16.2)".to_string()
        } else {
            format!("Ed25519, RFC 8032 TEST {}", i + 1)
        };
        cases.push(json!({
            "name": name,
            "valid": true,
            "inputs": { "alg": 1, "key_hex": hx(bytes) },
            "outputs": { "typed_key_hex": hx(typed), "key_id_hex": hx(hash::key_id_ed25519(&key).0) },
        }));
    }
    let pk = hex::decode(xwing["vectors"][0]["pk"].as_str().unwrap()).unwrap();
    let key = KemPublicKey::from_bytes(&pk).unwrap();
    let typed = bello_cbor::encode(&Value::Array(vec![
        Value::Uint(2),
        Value::Bytes(pk.clone()),
    ]))
    .unwrap();
    cases.push(json!({
        "name": "X-Wing, draft-connolly-cfrg-xwing-kem-11 appendix C first vector",
        "valid": true,
        "inputs": { "alg": 2, "key_hex": hx(&pk) },
        "outputs": { "typed_key_hex": hx(typed), "key_id_hex": hx(hash::key_id_xwing(&key).0) },
    }));
    // A device id is the key id of the content signing key, so the 16.2 key
    // id is the sender id of every envelope the fixed signer seals.
    assert_eq!(cases[0]["outputs"]["key_id_hex"], hx(sender_id().0));

    let file = json!({
        "spec": "encryption-wire-format",
        "file_format": 1,
        "name": "key-id",
        "description": "Typed keys (section 2.1) and key ids (section 2.2): enc(TypedKey) and the first 16 bytes of SHA-256(\"bello/key-id/v1\" || 0x00 || u16(alg) || key).",
        "source": "Generated by crates/bello-envelope/src/tests/vectors.rs from public keys in the RFC 8032 and X-Wing draft -11 test vectors; recomputed independently by docs/design/vectors/check_vectors.py.",
        "cases": cases,
    });
    write_or_check("key-id.json", &file);
}

/// Every `open` case and the valid seal case, run again from the file as
/// written, so a hand edit to the file can't slip past the byte comparison
/// with a matching edit to the generator.
#[test]
fn envelope_vectors_open_as_stated() {
    if std::env::var_os("BELLO_WRITE_VECTORS").is_some() {
        // The file is being rewritten by `envelope_vectors` in parallel.
        return;
    }
    let path = format!(
        "{}/../../docs/design/vectors/envelope.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let file: Json = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let f = Fixture::new();
    let mut opened = 0;
    for case in file["cases"].as_array().unwrap() {
        match case["type"].as_str().unwrap() {
            "open" => {
                let bytes = open_input(&case["inputs"]);
                let got: Result<(), OpenError> = open(&bytes, &f.ctx()).map(|_| ());
                assert_eq!(
                    got.map_err(|e| e.code()),
                    Err(case["error"].as_str().unwrap()),
                    "{}",
                    case["name"]
                );
                opened += 1;
            }
            "seal" => {
                // Decodes and re-encodes to the same bytes.
                let bytes = hex::decode(case["outputs"]["envelope_hex"].as_str().unwrap()).unwrap();
                assert_eq!(Envelope::decode(&bytes).unwrap().to_bytes(), bytes);
            }
            _ => {}
        }
    }
    assert!(opened >= 20);
}
