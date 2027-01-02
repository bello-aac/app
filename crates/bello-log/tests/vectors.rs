// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Generates `docs/design/vectors/log-entry.json` and `wraps.json` and
//! checks the checked-in files match, byte for byte.
//!
//! To regenerate after a deliberate change:
//!
//! ```sh
//! BELLO_WRITE_VECTORS=1 cargo test -p bello-log --test vectors
//! python3 -I docs/design/vectors/check_vectors.py
//! ```
//!
//! The Python script is an independent implementation (standard library
//! only) that recomputes every output and error from the inputs.
//!
//! Entries carry real wraps, derived from the epoch key; `wraps.json` has
//! every intermediate value of a wrap.

mod common;

use bello_cbor::Value;
use bello_crypto::aead::FreshNonce;
use bello_crypto::hash::key_id_xwing;
use bello_crypto::hpke::{self, KemPrivateKey, KemPublicKey, WrapInfo};
use bello_crypto::kdf::{self, EpochKey};
use bello_crypto::sign::SigningKey;
use bello_crypto::{SpaceId as CryptoSpaceId, Zeroizing, padding};
use bello_envelope::memory::MemoryEpochKeys;
use bello_log::body::{
    Cut, DeviceRecord, EntryType, KeyHistoryLink, LogBody, Role, TranscriptKind,
};
use bello_log::entry::{EntryDraft, Wrap, build_wraps, encode_wraps, open_body};
use bello_log::wire::{LogEntry, ProposalRef, WireError, sha256, wraps_hash};
use bello_log::{Arrival, EntryStatus, MembershipLog};
use common::{author_record, placeholder_wraps};
use serde_json::{Value as Json, json};

fn hx(bytes: impl AsRef<[u8]>) -> Json {
    Json::String(hex::encode(bytes))
}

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
        "{file} is out of date; run BELLO_WRITE_VECTORS=1 cargo test -p bello-log --test vectors"
    );
}

const SPACE: [u8; 16] = [0x5a; 16];

struct Fixed {
    content: SigningKey,
    log: SigningKey,
    log_seed: [u8; 32],
    kem: KemPrivateKey,
}

impl Fixed {
    fn new(n: u8) -> Self {
        let log_seed = [n.wrapping_add(0x80); 32];
        Self {
            content: SigningKey::from_secret_bytes(&[n; 32]),
            log: SigningKey::from_secret_bytes(&log_seed),
            log_seed,
            kem: KemPrivateKey::from_secret_bytes(&[n.wrapping_add(0x40); 32]),
        }
    }

    fn id(&self) -> [u8; 16] {
        bello_log::wire::ed25519_key_id(&self.content.verifying_key().to_bytes())
    }

    fn record(&self) -> DeviceRecord {
        DeviceRecord {
            content: self.content.verifying_key().to_bytes(),
            log: Some(self.log.verifying_key().to_bytes()),
            kem: self.kem.public_key().unwrap(),
            label: None,
        }
    }
}

/// The KEM key seed of the `Fixed` device whose KEM key id is `id`.
fn kem_seed_of(id: &[u8; 16]) -> [u8; 32] {
    (1..=8)
        .map(Fixed::new)
        .find(|f| key_id_xwing(&f.kem.public_key().unwrap()).0 == *id)
        .map(|f| *f.kem.to_secret_bytes())
        .expect("a fixed device")
}

fn error_code(e: WireError) -> &'static str {
    match e {
        WireError::Malformed(_) => "malformed",
        WireError::Unsupported => "unsupported-suite",
        WireError::TooLarge => "too-large",
    }
}

fn keys_for(epochs: &[(u64, [u8; 32])]) -> MemoryEpochKeys {
    let mut k = MemoryEpochKeys::new();
    for (e, b) in epochs {
        k.insert(*e, EpochKey::from_secret_bytes(b));
    }
    k
}

/// Builds the entry for `body` at the log's head, as `signer`, with the
/// ops, epoch and wraps recipients the log says it needs, and a fixed
/// nonce. Returns the entry and its build case.
fn build(
    log: &mut MembershipLog,
    epochs: &mut Vec<(u64, [u8; 32])>,
    signer: &Fixed,
    body: LogBody,
    nonce: u8,
) -> (LogEntry, Json) {
    let p = log.prepare(signer.id(), &body).unwrap();
    let epoch_key_bytes = match epochs.iter().find(|(e, _)| *e == p.body_epoch) {
        Some((_, k)) => *k,
        None => {
            let k = [0x10 + p.body_epoch as u8; 32];
            epochs.push((p.body_epoch, k));
            k
        }
    };
    let epoch_key = EpochKey::from_secret_bytes(&epoch_key_bytes);
    let wraps = p.wrap_keys.as_ref().map(|keys| {
        let recipients: Vec<_> = keys.iter().map(|(id, k)| (*id, &**k)).collect();
        build_wraps(
            &SPACE,
            p.seq,
            &p.prev_hash,
            p.body_epoch,
            &epoch_key,
            &recipients,
        )
        .unwrap()
    });
    let recipient_seeds: Json = match &p.wrap_recipients {
        None => Json::Null,
        Some(r) => r.iter().map(|id| hx(kem_seed_of(id))).collect(),
    };
    let draft = EntryDraft {
        space_id: SPACE,
        seq: p.seq,
        prev_hash: p.prev_hash,
        body_epoch: p.body_epoch,
        new_epoch: p.new_epoch,
        ops: p.ops.clone(),
        body: body.clone(),
        wraps: wraps.clone(),
    };
    let nonce_bytes = [nonce; 24];
    let entry = draft
        .seal_with_nonce(
            &epoch_key,
            &signer.log,
            FreshNonce::fixed_for_known_answer_tests(nonce_bytes),
        )
        .unwrap();
    let status = log
        .append(entry.clone(), Arrival::default(), &keys_for(epochs))
        .unwrap();
    assert_eq!(status, EntryStatus::Valid);

    let space = CryptoSpaceId(SPACE);
    let body_bytes = body.encode().unwrap();
    let ops_hex = if p.ops.is_empty() {
        Json::Null
    } else {
        hx(
            bello_cbor::encode(&Value::Array(p.ops.iter().map(|o| o.to_value()).collect()))
                .unwrap(),
        )
    };
    let log_body_key = kdf::log_body_key(&epoch_key, &space, p.body_epoch);
    let mut outputs = json!({
        "signer_key_id_hex": hx(entry.header.signer),
        "epoch_key_id_hex": hx(entry.header.epoch_key_id),
        "log_body_key_hex": hx(log_body_key.bytes_for_known_answer_tests()),
        "padded_len": padding::padded_len(body_bytes.len() as u64).unwrap(),
        "body_ciphertext_hex": hx(&entry.body),
        "body_hash_hex": hx(sha256(&entry.body)),
        "header_hex": hx(&entry.header_bytes),
        "signature_hex": hx(entry.signature),
        "entry_hex": hx(entry.encode()),
        "entry_hash_hex": hx(entry.hash()),
    });
    if let Some(w) = &wraps {
        outputs["wraps_hash_hex"] = hx(wraps_hash(w));
    }
    let case = json!({
        "name": format!("{:?} at seq {}", body.entry_type, p.seq),
        "type": "build",
        "valid": true,
        "inputs": {
            "entry_type": body.entry_type.code(),
            "space_id_hex": hx(SPACE),
            "seq": p.seq,
            "prev_hash_hex": hx(p.prev_hash),
            "signing_seed_hex": hx(signer.log_seed),
            "body_epoch": p.body_epoch,
            "new_epoch": p.new_epoch,
            "epoch_key_hex": hx(epoch_key_bytes),
            "nonce_hex": hx(nonce_bytes),
            "ops_hex": ops_hex,
            "body_hex": hx(&body_bytes),
            "wraps_hex": wraps.as_ref().map_or(Json::Null, hx),
            "wrap_recipient_seeds_hex": recipient_seeds,
        },
        "outputs": outputs,
    });
    (entry, case)
}

fn decode_case(name: &str, bytes: &[u8]) -> Json {
    let result = LogEntry::decode(bytes);
    let mut case = json!({
        "name": name,
        "type": "decode",
        "valid": result.is_ok(),
        "inputs": { "entry_hex": hx(bytes) },
    });
    if let Err(e) = result {
        case["error"] = json!(error_code(e));
    }
    case
}

/// Re-signs a header changed by `f` over the same body and wraps.
fn tampered_header(entry: &LogEntry, signer: &SigningKey, f: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut header = bello_cbor::decode(&entry.header_bytes).unwrap();
    f(&mut header);
    let header_bytes = bello_cbor::encode(&header).unwrap();
    let signature = signer
        .sign(&bello_crypto::sign::SignedPayload::Log {
            header_hash: sha256(&header_bytes),
        })
        .to_bytes();
    let mut w = bello_cbor::Writer::new();
    w.array(4)
        .bytes(&header_bytes)
        .bytes(&signature)
        .bytes(&entry.body);
    match &entry.wraps_bytes {
        Some(b) => w.bytes(b),
        None => w.null(),
    };
    w.into_bytes()
}

/// `entry_bytes` with its wraps replaced by `wraps`.
fn with_wraps(entry_bytes: &[u8], wraps: &[u8]) -> Vec<u8> {
    let items = bello_cbor::decode(entry_bytes).unwrap();
    let items = items.as_array().unwrap();
    let mut w = bello_cbor::Writer::new();
    w.array(4);
    for item in &items[..3] {
        w.raw(&bello_cbor::encode(item).unwrap());
    }
    w.bytes(wraps);
    w.into_bytes()
}

fn set_field(header: &mut Value, key: u64, value: Option<Value>) {
    let Value::Map(fields) = header else {
        unreachable!()
    };
    fields.retain(|(k, _)| *k != key);
    if let Some(v) = value {
        fields.push((key, v));
        fields.sort_by_key(|(k, _)| *k);
    }
}

#[test]
fn log_entry_vectors() {
    let admin = Fixed::new(1);
    let second = Fixed::new(2);
    let author = [0xa1; 16];
    let mut log = MembershipLog::new(SPACE);
    let mut epochs = Vec::new();
    let mut cases = Vec::new();
    let mut entries = Vec::new();

    // Genesis.
    let mut genesis = LogBody::new(EntryType::Genesis);
    let mut record = author_record(author, Role::Admin, &common::Dev::author());
    record.devices = vec![admin.record()];
    genesis.author = Some(record);
    let mut settings = common::settings();
    settings.directory = (1..=5).map(|c| (c, [0xd0 + c as u8; 16])).collect();
    genesis.settings = Some(settings);
    let (e, c) = build(&mut log, &mut epochs, &admin, genesis, 1);
    entries.push(e);
    cases.push(c);

    // The admin pairs a second device of its own.
    let mut add = LogBody::new(EntryType::AddDevice);
    add.subject = Some(author);
    add.device = Some(second.record());
    add.transcript = Some(bello_log::body::Transcript {
        kind: TranscriptKind::Pairing,
        hash: [0x77; 32],
    });
    let (e, c) = build(&mut log, &mut epochs, &admin, add, 2);
    entries.push(e);
    cases.push(c);

    // It removes that device: a new epoch, wrapped to the remaining device.
    let link = |epochs: &Vec<(u64, [u8; 32])>, e: u64| KeyHistoryLink {
        epoch: e,
        key: Zeroizing::new(epochs.iter().find(|(x, _)| *x == e).unwrap().1),
    };
    let mut remove = LogBody::new(EntryType::Remove);
    remove.removed = Some(vec![second.id()]);
    remove.cuts = Some(vec![Cut {
        device: second.id(),
        seq: 12,
    }]);
    remove.key_link = Some(link(&epochs, 0));
    let (e, c) = build(&mut log, &mut epochs, &admin, remove, 3);
    entries.push(e);
    cases.push(c);

    // A rotate.
    let mut rotate = LogBody::new(EntryType::Rotate);
    rotate.key_link = Some(link(&epochs, 1));
    let (e, c) = build(&mut log, &mut epochs, &admin, rotate, 4);
    entries.push(e);
    cases.push(c);

    // Propose deleting the space, then execute it.
    let mut propose = LogBody::new(EntryType::Propose);
    propose.action = Some(Box::new(LogBody::new(EntryType::DeleteSpace)));
    let (e, c) = build(&mut log, &mut epochs, &admin, propose, 5);
    let reference = ProposalRef {
        seq: e.header.seq,
        hash: e.hash(),
    };
    entries.push(e);
    cases.push(c);
    let mut execute = LogBody::new(EntryType::Execute);
    execute.proposal = Some(reference);
    execute.action = Some(Box::new(LogBody::new(EntryType::DeleteSpace)));
    let (e, c) = build(&mut log, &mut epochs, &admin, execute, 6);
    entries.push(e);
    cases.push(c);

    // Decoding refusals (every built entry also decodes).
    for e in &entries {
        assert!(LogEntry::decode(&e.encode()).is_ok());
    }
    let base = &entries[1];
    let signer = &admin.log;
    let inserted =
        |key: u64, v: Value| tampered_header(base, signer, |h| set_field(h, key, Some(v)));
    cases.push(decode_case(
        "unknown header field 13",
        &inserted(13, Value::Uint(0)),
    ));
    cases.push(decode_case("suite 2", &inserted(1, Value::Uint(2))));
    let ops = |ops: Vec<Value>| inserted(12, Value::Array(ops));
    let propose_delete = Value::Array(vec![
        Value::Uint(4),
        Value::Array(vec![Value::Array(vec![Value::Uint(7)])]),
    ]);
    cases.push(decode_case(
        "two proposes",
        &ops(vec![propose_delete.clone(), propose_delete]),
    ));
    cases.push(decode_case(
        "delete-space outside propose",
        &ops(vec![Value::Array(vec![Value::Uint(7)])]),
    ));
    cases.push(decode_case(
        "set-flag to device",
        &ops(vec![Value::Array(vec![
            Value::Uint(3),
            Value::Bytes(vec![1; 16]),
            Value::Uint(3),
        ])]),
    ));
    let mut identity = [0u8; 32];
    identity[0] = 1;
    cases.push(decode_case(
        "add with a small-order key",
        &ops(vec![Value::Array(vec![
            Value::Uint(1),
            Value::Array(vec![Value::Uint(1), Value::Bytes(identity.to_vec())]),
            Value::Null,
            Value::Uint(3),
        ])]),
    ));
    cases.push(decode_case("empty ops", &ops(vec![])));
    cases.push(decode_case(
        "wraps hash without wraps",
        &tampered_header(&entries[0], signer, |h| {
            set_field(h, 11, None);
        }),
    ));
    cases.push(decode_case(
        "wraps without field 11",
        &with_wraps(
            &tampered_header(&entries[0], signer, |h| set_field(h, 11, None)),
            &placeholder_wraps(&[[1; 16]]),
        ),
    ));
    let unsorted = {
        let mut w = bello_cbor::Writer::new();
        w.array(2);
        for r in [[2u8; 16], [1u8; 16]] {
            w.map(3)
                .uint(1)
                .bytes(&r)
                .uint(2)
                .bytes(&[0; 1120])
                .uint(3)
                .bytes(&[0; 48]);
        }
        w.into_bytes()
    };
    cases.push(decode_case(
        "wraps unsorted",
        &with_wraps(
            &tampered_header(&entries[0], signer, |h| {
                set_field(h, 11, Some(Value::Bytes(wraps_hash(&unsorted).to_vec())))
            }),
            &unsorted,
        ),
    ));
    cases.push(decode_case("not an array", &[0xa0]));
    cases.push(decode_case(
        "trailing bytes",
        &[&base.encode()[..], &[0]].concat(),
    ));
    let too_large = LogEntry::decode(&vec![0u8; 262_145]);
    cases.push(json!({
        "name": "larger than 256 KiB",
        "type": "decode",
        "valid": false,
        "inputs": { "entry_zero_bytes": 262_145 },
        "error": error_code(too_large.unwrap_err()),
    }));

    // Stateless forgery checks against the signer's key (11.5 checks 3, 4).
    let check_case = |name: &str, bytes: Vec<u8>, key: &SigningKey, error: Option<&str>| {
        let entry = LogEntry::decode(&bytes).unwrap();
        let sig_ok = bello_log::rules::log_signature_ok(&key.verifying_key().to_bytes(), &entry);
        let got = if !sig_ok {
            Some("bad-log-signature")
        } else if sha256(&entry.body) != entry.header.body_hash {
            Some("body-hash")
        } else if entry.wraps_bytes.as_deref().map(wraps_hash) != entry.header.wraps_hash {
            Some("wraps-hash")
        } else {
            None
        };
        assert_eq!(got, error, "{name}");
        let mut case = json!({
            "name": name,
            "type": "check",
            "valid": error.is_none(),
            "inputs": {
                "entry_hex": hx(&bytes),
                "signer_public_hex": hx(key.verifying_key().to_bytes()),
            },
        });
        if let Some(e) = error {
            case["error"] = json!(e);
        }
        case
    };
    cases.push(check_case("a valid entry", base.encode(), signer, None));
    let mut bad_sig = base.clone();
    bad_sig.signature[0] ^= 1;
    cases.push(check_case(
        "a flipped signature bit",
        bad_sig.encode(),
        signer,
        Some("bad-log-signature"),
    ));
    cases.push(check_case(
        "signed by another key",
        base.encode(),
        &second.log,
        Some("bad-log-signature"),
    ));
    let mut body_changed = base.clone();
    body_changed.body[0] ^= 1;
    cases.push(check_case(
        "a body that doesn't match field 10",
        body_changed.encode(),
        signer,
        Some("body-hash"),
    ));
    let mut wraps_changed = base.clone();
    wraps_changed.wraps_bytes = Some(placeholder_wraps(&[[3; 16]]));
    cases.push(check_case(
        "wraps that don't match field 11",
        wraps_changed.encode(),
        signer,
        Some("wraps-hash"),
    ));

    // Opening bodies: no-op cases that a member could get past the server.
    let open_case = |name: &str, entry: &LogEntry, key: &[u8; 32]| {
        let opened = open_body(entry, &EpochKey::from_secret_bytes(key));
        let mut case = json!({
            "name": name,
            "type": "open-body",
            "inputs": { "entry_hex": hx(entry.encode()), "epoch_key_hex": hx(key) },
        });
        match opened {
            None => {
                case["valid"] = json!(false);
                case["error"] = json!("body-decrypt");
            }
            Some(p) => match LogBody::decode(&p) {
                Ok(_) => {
                    case["valid"] = json!(true);
                    case["outputs"] = json!({ "body_hex": hx(&*p) });
                }
                Err(_) => {
                    case["valid"] = json!(false);
                    case["error"] = json!("body-decode");
                }
            },
        }
        case
    };
    let key1 = epochs.iter().find(|(e, _)| *e == 0).unwrap().1;
    cases.push(open_case("the add device body", base, &key1));
    cases.push(open_case("under another epoch key", base, &[0x99; 32]));
    let garbage = {
        let header = &base.header;
        let draft = EntryDraft {
            space_id: SPACE,
            seq: header.seq,
            prev_hash: header.prev_hash,
            body_epoch: header.body_epoch,
            new_epoch: header.new_epoch,
            ops: header.ops.clone(),
            body: LogBody::new(EntryType::Rotate),
            wraps: base.wraps_bytes.clone(),
        };
        draft
            .seal_plaintext(
                &[0xff],
                &EpochKey::from_secret_bytes(&key1),
                signer,
                FreshNonce::fixed_for_known_answer_tests([9; 24]),
            )
            .unwrap()
    };
    cases.push(open_case("a body that isn't CBOR", &garbage, &key1));

    write_or_check(
        "log-entry.json",
        &json!({
            "spec": "encryption-wire-format",
            "file_format": 1,
            "name": "log-entry",
            "description": "Membership log entries (wire format section 5). build: a chain of entries (genesis, add device, remove with wraps, rotate, propose, execute) with every intermediate value, each of which decodes; wraps are derived from the epoch key for the recipients whose X-Wing key seeds are given (every intermediate value of a wrap is in wraps.json). decode: LogEntry decoding, errors malformed, unsupported-suite, too-large. check: the stateless forgery checks against the signer's key, in the server's order (section 11.5 checks 3 and 4), errors bad-log-signature, body-hash, wraps-hash. open-body: decrypting and decoding a body, errors body-decrypt and body-decode (no-op cases).",
            "cases": cases,
        }),
    );
}

/// The wrap seed, `enc` and ciphertext of `key` wrapped to the key seeded
/// with `recipient_seed`, with the inputs and outputs of a `wrap` case.
struct WrapCase {
    inputs: Json,
    info: WrapInfo,
    public: KemPublicKey,
    recipient: [u8; 16],
    enc: Vec<u8>,
    ct: [u8; 48],
    outputs: Json,
}

fn wrap_case(seq: u64, prev_hash: [u8; 32], epoch: u64, key: [u8; 32], seed: u8) -> WrapCase {
    let space = CryptoSpaceId(SPACE);
    let epoch_key = EpochKey::from_secret_bytes(&key);
    let private = KemPrivateKey::from_secret_bytes(&[seed; 32]);
    let public = private.public_key().unwrap();
    let recipient = key_id_xwing(&public).0;
    let commitment = kdf::epoch_key_id(&epoch_key, &space, epoch);
    let info = WrapInfo::new(&space, seq, &prev_hash, epoch, &commitment, &recipient);
    let wrap_seed = hpke::wrap_seed_for_known_answer_tests(&info, &epoch_key);
    let (enc, ct) = hpke::wrap_epoch_key(&public, &info, &epoch_key).unwrap();
    WrapCase {
        inputs: json!({
            "space_id_hex": hx(SPACE),
            "seq": seq,
            "prev_hash_hex": hx(prev_hash),
            "epoch": epoch,
            "epoch_key_hex": hx(key),
            "recipient_seed_hex": hx([seed; 32]),
        }),
        outputs: json!({
            "recipient_public_key_hex": hx(public.as_bytes()),
            "recipient_key_id_hex": hx(recipient),
            "epoch_key_id_hex": hx(commitment.0),
            "info_hex": hx(info.as_bytes()),
            "seed_hex": hx(wrap_seed),
            "enc_hex": hx(enc.as_bytes()),
            "ct_hex": hx(ct),
        }),
        info,
        public,
        recipient,
        enc: enc.as_bytes().to_vec(),
        ct,
    }
}

/// What a recipient finds opening `(enc, ct)` with the key seeded by
/// `seed`, under `info`, against the commitment `commitment`.
fn open_outcome(
    seed: u8,
    info: &WrapInfo,
    commitment: &[u8; 32],
    epoch: u64,
    enc: &[u8],
    ct: &[u8; 48],
) -> Result<[u8; 32], &'static str> {
    let private = KemPrivateKey::from_secret_bytes(&[seed; 32]);
    let enc = bello_crypto::hpke::Encapsulation::from_bytes(enc).unwrap();
    let key = hpke::unwrap_epoch_key(&private, &enc, info, ct).map_err(|_| "wrap-open")?;
    if kdf::epoch_key_id(&key, &CryptoSpaceId(SPACE), epoch).0 != *commitment {
        return Err("wrap-commitment");
    }
    Ok(*key.expose_secret())
}

/// An `open` case: name, the seq its info names, the info, `enc` and the
/// ciphertext.
type OpenCase<'a> = (&'a str, u64, &'a WrapInfo, Vec<u8>, [u8; 48]);

#[test]
fn wrap_vectors() {
    let mut cases = Vec::new();
    let space = CryptoSpaceId(SPACE);

    // Wraps: every intermediate value.
    let genesis = wrap_case(0, [0; 32], 0, [0x10; 32], 0x41);
    let device = wrap_case(7, [0x77; 32], 3, [0x13; 32], 0x42);
    let recovery = wrap_case(7, [0x77; 32], 3, [0x13; 32], 0x43);
    for (name, c) in [
        ("genesis: epoch 0 to the creator's device", &genesis),
        ("new epoch 3 to an author device", &device),
        ("new epoch 3 to the recovery key", &recovery),
    ] {
        cases.push(json!({
            "name": name,
            "type": "wrap",
            "valid": true,
            "inputs": c.inputs,
            "outputs": c.outputs,
        }));
    }

    // A wraps section: sorted by recipient, and its hash.
    let section = encode_wraps(
        [&device, &recovery]
            .iter()
            .map(|c| Wrap {
                recipient: c.recipient,
                enc: c.enc.clone(),
                ct: c.ct,
            })
            .collect(),
    )
    .unwrap();
    cases.push(json!({
        "name": "the wraps section of epoch 3",
        "type": "section",
        "valid": true,
        "inputs": {
            "space_id_hex": hx(SPACE),
            "seq": 7,
            "prev_hash_hex": hx([0x77; 32]),
            "epoch": 3,
            "epoch_key_hex": hx([0x13; 32]),
            "recipient_seeds_hex": [hx([0x42; 32]), hx([0x43; 32])],
        },
        "outputs": { "wraps_hex": hx(&section), "wraps_hash_hex": hx(wraps_hash(&section)) },
    }));

    // Opening, as the recipient does (wire format section 5.3, step 2).
    let commitment = kdf::epoch_key_id(&EpochKey::from_secret_bytes(&[0x13; 32]), &space, 3).0;
    let next_seq_info = WrapInfo::new(
        &space,
        8,
        &[0x77; 32],
        3,
        &bello_crypto::kdf::EpochKeyId(commitment),
        &device.recipient,
    );
    let mut bad_ct = device.ct;
    bad_ct[47] ^= 1;
    let mut bad_enc = device.enc.clone();
    bad_enc[0] ^= 1;
    // A wrap of another key under this entry's info: it opens, but the key
    // fails the commitment.
    let (other_enc, other_ct) = hpke::wrap_epoch_key(
        &device.public,
        &device.info,
        &EpochKey::from_secret_bytes(&[0x66; 32]),
    )
    .unwrap();
    let open_cases: Vec<OpenCase> = vec![
        (
            "the author device opens its wrap",
            7,
            &device.info,
            device.enc.clone(),
            device.ct,
        ),
        (
            "a changed ciphertext",
            7,
            &device.info,
            device.enc.clone(),
            bad_ct,
        ),
        (
            "a changed encapsulation",
            7,
            &device.info,
            bad_enc.clone(),
            device.ct,
        ),
        (
            "opened as if carried by the next entry",
            8,
            &next_seq_info,
            device.enc.clone(),
            device.ct,
        ),
        (
            "another key wrapped under this commitment",
            7,
            &device.info,
            other_enc.as_bytes().to_vec(),
            other_ct,
        ),
    ];
    for (name, seq, info, enc, ct) in open_cases {
        let outcome = open_outcome(0x42, info, &commitment, 3, &enc, &ct);
        let mut case = json!({
            "name": name,
            "type": "open",
            "valid": outcome.is_ok(),
            "inputs": {
                "space_id_hex": hx(SPACE),
                "seq": seq,
                "prev_hash_hex": hx([0x77; 32]),
                "epoch": 3,
                "epoch_key_id_hex": hx(commitment),
                "recipient_seed_hex": hx([0x42; 32]),
                "enc_hex": hx(&enc),
                "ct_hex": hx(ct),
            },
        });
        match outcome {
            Ok(key) => case["outputs"] = json!({ "epoch_key_hex": hx(key) }),
            Err(e) => case["error"] = json!(e),
        }
        cases.push(case);
    }

    // Checking, as every holder of the key does (section 5.3, step 1).
    let (reseeded_enc, reseeded_ct) = hpke::wrap_with_seed_for_known_answer_tests(
        &device.public,
        &device.info,
        &EpochKey::from_secret_bytes(&[0x13; 32]),
        &[0x5e; 64],
    )
    .unwrap();
    assert_eq!(
        open_outcome(
            0x42,
            &device.info,
            &commitment,
            3,
            reseeded_enc.as_bytes(),
            &reseeded_ct
        ),
        Ok([0x13; 32]),
        "a reseeded wrap opens, so only the derivation check finds it"
    );
    let check_cases: Vec<(&str, Vec<u8>, [u8; 48])> = vec![
        ("the derived wrap", device.enc.clone(), device.ct),
        (
            "a wrap that opens but uses another encapsulation seed",
            reseeded_enc.as_bytes().to_vec(),
            reseeded_ct,
        ),
        (
            "the recovery key's wrap in the author device's place",
            recovery.enc.clone(),
            recovery.ct,
        ),
        ("a changed ciphertext", device.enc.clone(), bad_ct),
    ];
    for (name, enc, ct) in check_cases {
        let matches = hpke::wrap_matches(
            &device.public,
            &device.info,
            &EpochKey::from_secret_bytes(&[0x13; 32]),
            &bello_crypto::hpke::Encapsulation::from_bytes(&enc).unwrap(),
            &ct,
        )
        .unwrap();
        let mut case = json!({
            "name": name,
            "type": "check",
            "valid": matches,
            "inputs": {
                "space_id_hex": hx(SPACE),
                "seq": 7,
                "prev_hash_hex": hx([0x77; 32]),
                "epoch": 3,
                "epoch_key_hex": hx([0x13; 32]),
                "recipient_seed_hex": hx([0x42; 32]),
                "enc_hex": hx(&enc),
                "ct_hex": hx(ct),
            },
        });
        if !matches {
            case["error"] = json!("wrap-mismatch");
        }
        cases.push(case);
    }

    // The key history chain: a rotate starting epoch 3 carries epoch 2's key.
    let signer = Fixed::new(1);
    let mut rotate = LogBody::new(EntryType::Rotate);
    rotate.key_link = Some(KeyHistoryLink {
        epoch: 2,
        key: Zeroizing::new([0x12; 32]),
    });
    let draft = EntryDraft {
        space_id: SPACE,
        seq: 7,
        prev_hash: [0x77; 32],
        body_epoch: 3,
        new_epoch: true,
        ops: Vec::new(),
        body: rotate,
        wraps: Some(section.clone()),
    };
    let entry = draft
        .seal_with_nonce(
            &EpochKey::from_secret_bytes(&[0x13; 32]),
            &signer.log,
            FreshNonce::fixed_for_known_answer_tests([0x24; 24]),
        )
        .unwrap();
    let link_commitment = kdf::epoch_key_id(&EpochKey::from_secret_bytes(&[0x12; 32]), &space, 2).0;
    let wrong_commitment =
        kdf::epoch_key_id(&EpochKey::from_secret_bytes(&[0x99; 32]), &space, 2).0;
    for (name, link, valid) in [
        ("walk back from epoch 3 to epoch 2", link_commitment, true),
        (
            "a link that fails the linked epoch's commitment",
            wrong_commitment,
            false,
        ),
    ] {
        let mut case = json!({
            "name": name,
            "type": "key-history",
            "valid": valid,
            "inputs": {
                "entry_hex": hx(entry.encode()),
                "recipient_seed_hex": hx([0x43; 32]),
                "link_epoch_key_id_hex": hx(link),
            },
        });
        if valid {
            case["outputs"] = json!({
                "epoch_key_hex": hx([0x13; 32]),
                "link_epoch": 2,
                "link_key_hex": hx([0x12; 32]),
            });
        } else {
            case["error"] = json!("key-history");
        }
        cases.push(case);
    }

    write_or_check(
        "wraps.json",
        &json!({
            "spec": "encryption-wire-format",
            "file_format": 1,
            "name": "wraps",
            "description": "Epoch-key wraps (wire format section 5.3). wrap: the recipient's X-Wing public key and key id from its 32-byte seed, the commitment, the bello/wrap/v1 info, the bello/wrap-seed/v1 seed, and the derandomized HPKE base-mode enc and ciphertext. section: a wraps section sorted by recipient, and its hash. open: what the recipient finds, errors wrap-open (HPKE open fails) and wrap-commitment (the key fails epoch_key_id). check: whether a wrap equals its derivation, as every holder of the key checks, error wrap-mismatch. key-history: open the recipient's wrap in a new-epoch entry, decrypt its body and check the key history link against the linked epoch's epoch_key_id, error key-history.",
            "cases": cases,
        }),
    );
}
