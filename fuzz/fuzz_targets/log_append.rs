// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Appending a hostile entry to a small verified log never panics, and a
//! refused entry never advances the log: it never chains past a forgery.
//! The log is seeded with a genesis entry and an added device; a valid
//! entry at seq 2 (a rotate by the admin) is in the seed corpus as
//! `seq2`, written by running this target once with `BELLO_FUZZ_SEED` set.

#![no_main]

use std::sync::OnceLock;

use bello_crypto::hpke::KemPrivateKey;
use bello_crypto::kdf::EpochKey;
use bello_crypto::sign::SigningKey;
use bello_envelope::memory::MemoryEpochKeys;
use bello_log::body::{
    AuthorRecord, DeviceRecord, EntryType, LogBody, PublishRules, Role, SpaceKind,
    SpaceSettings, Transcript, TranscriptKind,
};
use bello_log::entry::{EntryDraft, Wrap, encode_wraps};
use bello_log::wire::LogEntry;
use bello_log::{Arrival, MembershipLog};
use libfuzzer_sys::fuzz_target;

const SPACE: [u8; 16] = [0x33; 16];

fn keys() -> MemoryEpochKeys {
    let mut k = MemoryEpochKeys::new();
    for e in 0..4u64 {
        k.insert(e, EpochKey::from_secret_bytes(&[0x10 + e as u8; 32]));
    }
    k
}

fn device(n: u8) -> (SigningKey, DeviceRecord) {
    let log = SigningKey::from_secret_bytes(&[n + 0x80; 32]);
    let record = DeviceRecord {
        content: SigningKey::from_secret_bytes(&[n; 32]).verifying_key().to_bytes(),
        log: Some(log.verifying_key().to_bytes()),
        kem: KemPrivateKey::from_secret_bytes(&[n + 0x40; 32]).public_key().unwrap(),
        label: None,
    };
    (log, record)
}

fn append(log: &mut MembershipLog, signer: &(SigningKey, DeviceRecord), body: LogBody) -> LogEntry {
    let (signer, record) = signer;
    let id = record.device_id();
    let p = log.prepare(id, &body).unwrap();
    let wraps = p.wrap_recipients.map(|r| {
        encode_wraps(
            r.into_iter()
                .map(|recipient| Wrap {
                    recipient,
                    enc: vec![0; 1120],
                    ct: [0; 48],
                })
                .collect(),
        )
        .unwrap()
    });
    let draft = EntryDraft {
        space_id: SPACE,
        seq: p.seq,
        prev_hash: p.prev_hash,
        body_epoch: p.body_epoch,
        new_epoch: p.new_epoch,
        ops: p.ops,
        body,
        wraps,
    };
    let key = EpochKey::from_secret_bytes(&[0x10 + p.body_epoch as u8; 32]);
    let entry = draft.seal(&key, signer).unwrap();
    log.append(entry.clone(), Arrival::default(), &keys()).unwrap();
    entry
}

fn seeded() -> &'static MembershipLog {
    static LOG: OnceLock<MembershipLog> = OnceLock::new();
    LOG.get_or_init(|| {
        let mut log = MembershipLog::new(SPACE);
        let admin = device(1);
        let author = [0xa1; 16];
        let mut genesis = LogBody::new(EntryType::Genesis);
        genesis.author = Some(AuthorRecord {
            id: author,
            name: "Admin".into(),
            role: Role::Admin,
            can_publish: true,
            end_date: None,
            devices: vec![admin.1.clone()],
        });
        genesis.settings = Some(SpaceSettings {
            kind: SpaceKind::Communicator,
            directory: (1..=5).map(|c| (c, [c as u8; 16])).collect(),
            publish_rules: PublishRules {
                calendar_live_add: false,
            },
        });
        append(&mut log, &admin, genesis);
        let (_, second) = device(2);
        let mut add = LogBody::new(EntryType::AddDevice);
        add.subject = Some(author);
        add.device = Some(second);
        add.transcript = Some(Transcript {
            kind: TranscriptKind::Pairing,
            hash: [7; 32],
        });
        append(&mut log, &admin, add);
        if let Some(dir) = std::env::var_os("BELLO_FUZZ_SEED") {
            let mut copy = log.clone();
            let mut rotate = LogBody::new(EntryType::Rotate);
            rotate.key_link = Some(bello_log::body::KeyHistoryLink {
                epoch: 0,
                key: bello_crypto::Zeroizing::new([0x10; 32]),
            });
            let e = append(&mut copy, &admin, rotate);
            std::fs::write(std::path::Path::new(&dir).join("seq2"), e.encode()).unwrap();
        }
        log
    })
}

fuzz_target!(|data: &[u8]| {
    let mut log = seeded().clone();
    let before = log.len();
    let head = log.head();
    match log.append_bytes(data, Arrival::default(), &keys()) {
        Ok(_) => assert_eq!(log.len(), before + 1),
        Err(_) => {
            assert_eq!(log.len(), before);
            assert_eq!(log.head(), head);
        }
    }
});
