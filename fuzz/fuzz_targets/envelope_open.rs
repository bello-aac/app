// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Opening never panics, whatever the bytes, at a receiver whose log, member
//! and epoch key match the vectors in docs/design/vectors/envelope.json (so
//! seeding the corpus with those envelopes reaches every check).

#![no_main]

use bello_crypto::kdf::{self, EpochKey};
use bello_crypto::sign::SigningKey;
use bello_crypto::{EntryHash, EnvelopeKind, SpaceId, hash};
use bello_envelope::memory::{MemoryDeviceSeqs, MemoryEpochKeys, MemoryLog, MemoryMember};
use bello_envelope::{OpenContext, open};
use libfuzzer_sys::fuzz_target;

const SPACE: SpaceId = SpaceId([
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
]);
/// RFC 8032 section 7.1 TEST 1, the vectors' signer.
const SIGNING_SEED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

fn receiver() -> (MemoryLog, MemoryEpochKeys) {
    let signer = SigningKey::from_secret_bytes(&SIGNING_SEED);
    let epoch_key = EpochKey::from_secret_bytes(&[0x42; 32]);
    let mut log = MemoryLog::new();
    for seq in 0..=5u64 {
        let mut h = [0xe0; 32];
        h[24..].copy_from_slice(&seq.to_be_bytes());
        log.push_entry(EntryHash(h));
    }
    log.start_epoch(0, 0, Some(kdf::epoch_key_id(&epoch_key, &SPACE, 0)));
    log.set_member(
        hash::key_id_ed25519(&signer.verifying_key()),
        MemoryMember {
            key: signer.verifying_key(),
            added_at: 0,
            removed_at: None,
            cut: None,
            kinds: vec![
                EnvelopeKind::Change,
                EnvelopeKind::Snapshot,
                EnvelopeKind::Publish,
            ],
        },
    );
    let mut keys = MemoryEpochKeys::new();
    keys.insert(0, epoch_key);
    (log, keys)
}

fuzz_target!(|data: &[u8]| {
    let (log, keys) = receiver();
    let seqs = MemoryDeviceSeqs::new();
    let ctx = OpenContext {
        space_id: SPACE,
        log: &log,
        keys: &keys,
        seqs: &seqs,
    };
    if let Ok(opened) = open(data, &ctx) {
        assert_eq!(opened.envelope.to_bytes(), data);
    }
});
