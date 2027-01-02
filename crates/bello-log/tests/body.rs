// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Strict decoding of log bodies (wire format sections 5.6, 5.7 and 1.3).

mod common;

use bello_cbor::Value;
use bello_log::body::{Cut, EntryType, LogBody, Role};
use bello_log::wire::WireError;
use common::*;

fn reencode(f: impl FnOnce(&mut Vec<(u64, Value)>)) -> Result<LogBody, WireError> {
    let admin = Dev::author();
    let body = genesis_body(&admin, random());
    let Value::Map(mut fields) = body.to_value() else {
        unreachable!()
    };
    f(&mut fields);
    LogBody::decode(&bello_cbor::encode(&Value::Map(fields)).map_err(WireError::from)?)
}

#[test]
fn every_entry_body_round_trips() {
    let (admin, dev, panel, kit) = (Dev::author(), Dev::author(), Dev::device_only(), Kit::new());
    let (a, b) = (random(), random());
    let mut remove = LogBody::new(EntryType::Remove);
    let mut ids = vec![dev.id(), panel.id()];
    ids.sort();
    remove.removed = Some(ids.clone());
    remove.cuts = Some(cuts(&ids));
    remove.subject = Some(b);
    remove.restored = Some(vec![admin.id()]);
    remove.key_link = Some(bello_log::body::KeyHistoryLink {
        epoch: 3,
        key: bello_crypto::Zeroizing::new([7; 32]),
    });
    let mut execute_body = execute(
        bello_log::wire::ProposalRef {
            seq: 4,
            hash: [1; 32],
        },
        change_role(b, Role::Editor, &[dev.id()]),
    );
    execute_body.subject = Some(a);
    let mut with_end = add_author(b, Role::Editor, &dev);
    with_end.author.as_mut().unwrap().end_date = Some(1_900_000_000);
    for body in [
        genesis_body(&admin, a),
        with_end,
        add_device(a, &dev, bello_log::body::TranscriptKind::Pairing),
        add_device_only(&panel),
        remove,
        self_removal(&[dev.id()], Some(b)),
        settings_body(settings()),
        add_recovery(&kit),
        recovery_add_device(b, &dev),
        propose(LogBody::new(EntryType::DeleteSpace)),
        cancel(bello_log::wire::ProposalRef {
            seq: 9,
            hash: [2; 32],
        }),
        execute_body,
    ] {
        let bytes = body.encode().unwrap();
        assert_eq!(LogBody::decode(&bytes).unwrap(), body);
        assert_eq!(bello_cbor::encode(&body.to_value()).unwrap(), *bytes);
    }
}

#[test]
fn bodies_are_decoded_strictly() {
    // An unknown field.
    assert!(reencode(|f| f.push((17, Value::Uint(0)))).is_err());
    // An unknown entry type.
    assert!(reencode(|f| f[0].1 = Value::Uint(17)).is_err());
    assert!(reencode(|f| f[0].1 = Value::Uint(0)).is_err());
    // An action inside an action.
    let inner = propose(LogBody::new(EntryType::DeleteSpace)).to_value();
    let nested = propose(LogBody::new(EntryType::DeleteSpace));
    let Value::Map(mut outer) = nested.to_value() else {
        unreachable!()
    };
    if let Value::Map(action) = &mut outer[1].1 {
        action.push((15, inner));
    }
    assert!(LogBody::decode(&bello_cbor::encode(&Value::Map(outer)).unwrap()).is_err());
    // Unsorted or duplicated device lists and cuts.
    let mut b = LogBody::new(EntryType::SelfRemoval);
    b.removed = Some(vec![[2; 16], [1; 16]]);
    b.cuts = Some(vec![Cut {
        device: [1; 16],
        seq: 0,
    }]);
    assert!(b.encode().is_err());
    b.removed = Some(vec![[1; 16], [1; 16]]);
    assert!(b.encode().is_err());
    b.removed = Some(vec![[1; 16]]);
    b.cuts = Some(vec![
        Cut {
            device: [1; 16],
            seq: 0,
        },
        Cut {
            device: [1; 16],
            seq: 1,
        },
    ]);
    assert!(b.encode().is_err());
    // Empty lists.
    b.cuts = Some(Vec::new());
    assert!(b.encode().is_err());
    // A display name over 128 bytes.
    let admin = Dev::author();
    let mut g = genesis_body(&admin, random());
    g.author.as_mut().unwrap().name = "x".repeat(129);
    assert!(g.encode().is_err());
    g.author.as_mut().unwrap().name = "x".repeat(128);
    assert!(g.encode().is_ok());
    // An unknown role.
    assert!(
        reencode(|f| {
            if let Value::Map(author) = &mut f[1].1 {
                author[2].1 = Value::Uint(5);
            }
        })
        .is_err()
    );
}

#[test]
fn kem_keys_are_checked() {
    let with_kem = |key: Value| {
        reencode(|f| {
            if let Value::Map(author) = &mut f[1].1
                && let Value::Array(devices) = &mut author[4].1
                && let Value::Map(device) = &mut devices[0]
            {
                device[2].1 = key;
            }
        })
    };
    // An Ed25519 key where an X-Wing key belongs.
    assert!(
        with_kem(Value::Array(vec![
            Value::Uint(1),
            Value::Bytes(vec![0; 32])
        ]))
        .is_err()
    );
    // The wrong length.
    assert!(
        with_kem(Value::Array(vec![
            Value::Uint(2),
            Value::Bytes(vec![0; 1215])
        ]))
        .is_err()
    );
    // Coefficients at or above q fail the ML-KEM-768 modulus check.
    assert!(
        with_kem(Value::Array(vec![
            Value::Uint(2),
            Value::Bytes(vec![0xff; 1216])
        ]))
        .is_err()
    );
    // A reserved algorithm.
    assert!(
        with_kem(Value::Array(vec![
            Value::Uint(3),
            Value::Bytes(vec![0; 1216])
        ]))
        .is_err()
    );
    // A valid key is accepted.
    let ok = Dev::author();
    assert!(with_kem(bello_log::body::kem_key_value(&ok.kem)).is_ok());
}
