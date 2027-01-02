// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Hostile envelopes can't make decoding or opening allocate far beyond
//! their size. A counting allocator measures the total allocated during each
//! call, an upper bound on its peak. One test function, so no other test
//! allocates at the same time.

use std::alloc::System;

use bello_crypto::kdf::{self, EpochKey};
use bello_crypto::sign::SigningKey;
use bello_crypto::{EnvelopeKind, SpaceId, hash};
use bello_envelope::memory::{MemoryDeviceSeqs, MemoryEpochKeys, MemoryLog, MemoryMember};
use bello_envelope::{Envelope, MAX_ENVELOPE_LEN, OpenContext, open};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

fn allocated_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let region = Region::new(GLOBAL);
    let out = f();
    (out, region.change().bytes_allocated)
}

/// A CBOR head for major type `major` with a 4-byte argument.
fn head(major: u8, n: usize) -> Vec<u8> {
    let mut b = vec![(major << 5) | 26];
    b.extend_from_slice(&(n as u32).to_be_bytes());
    b
}

/// A 4 MiB array of zeros.
fn zero_array() -> Vec<u8> {
    let mut b = head(4, MAX_ENVELOPE_LEN - 5);
    b.resize(MAX_ENVELOPE_LEN, 0);
    b
}

/// 16 nested arrays, each claiming the whole remaining length.
fn nested_claims() -> Vec<u8> {
    let mut b = Vec::with_capacity(MAX_ENVELOPE_LEN);
    for level in 0..16 {
        b.extend(head(4, MAX_ENVELOPE_LEN - 5 * (level + 1)));
    }
    b.resize(MAX_ENVELOPE_LEN, 0);
    b
}

/// An envelope whose `header_bytes` is `header`, padded to 4 MiB.
fn envelope_with_header(header: &[u8]) -> Vec<u8> {
    let mut b = vec![0x83];
    b.extend(head(2, header.len()));
    b.extend_from_slice(header);
    b.extend([0x40, 0x58, 0x40]);
    b.extend([0u8; 64]);
    b
}

/// A header map {1: 1, 2: [0, 0, ...]} of about 4 MiB.
fn header_with_big_array() -> Vec<u8> {
    let n = MAX_ENVELOPE_LEN - 100;
    let mut b = vec![0xa2, 0x01, 0x01, 0x02];
    b.extend(head(4, n));
    b.resize(b.len() + n, 0);
    b
}

#[test]
fn hostile_envelopes_stay_within_a_fixed_allocation() {
    let signer = SigningKey::from_secret_bytes(&[1; 32]);
    let epoch_key = EpochKey::from_secret_bytes(&[2; 32]);
    let space = SpaceId([3; 16]);
    let mut log = MemoryLog::new();
    log.push_entry(bello_crypto::EntryHash([0; 32]));
    log.start_epoch(0, 0, Some(kdf::epoch_key_id(&epoch_key, &space, 0)));
    log.set_member(
        hash::key_id_ed25519(&signer.verifying_key()),
        MemoryMember {
            key: signer.verifying_key(),
            added_at: 0,
            removed_at: None,
            cut: None,
            kinds: vec![EnvelopeKind::Change],
        },
    );
    let mut keys = MemoryEpochKeys::new();
    keys.insert(0, epoch_key);
    let seqs = MemoryDeviceSeqs::new();
    let ctx = OpenContext {
        space_id: space,
        log: &log,
        keys: &keys,
        seqs: &seqs,
    };

    let header_array = header_with_big_array();
    let inputs = [
        ("4 MiB zero array", zero_array()),
        ("nested claims", nested_claims()),
        (
            "header is a 4 MiB array",
            envelope_with_header(&zero_array()[..MAX_ENVELOPE_LEN - 100]),
        ),
        (
            "header holds nested claims",
            envelope_with_header(&nested_claims()[..MAX_ENVELOPE_LEN - 100]),
        ),
        (
            "header holds a 4 MiB array",
            envelope_with_header(&header_array),
        ),
    ];
    for (name, input) in &inputs {
        assert!(input.len() <= MAX_ENVELOPE_LEN + 100, "{name}");
        let (r, cost) = allocated_during(|| Envelope::decode(input));
        assert!(r.is_err(), "{name}");
        // Nothing beyond a small constant: no tree, and no copy of the input
        // is made before the structure is known to be an envelope.
        assert!(cost < 16 * 1024, "{name}: decode allocated {cost} bytes");
        let (r, cost) = allocated_during(|| open(input, &ctx).map(|_| ()));
        assert!(r.is_err(), "{name}");
        assert!(cost < 16 * 1024, "{name}: open allocated {cost} bytes");
    }

    // A valid envelope of nearly 4 MiB costs about one copy of its size to
    // decode, and opening adds the plaintext.
    let plaintext = vec![7u8; 3 * 1024 * 1024];
    let envelope = bello_envelope::seal(
        &bello_envelope::SealParams {
            kind: bello_envelope::Kind::Change,
            space_id: space,
            document_id: bello_crypto::DocumentId([4; 16]),
            epoch: 0,
            device_seq: 1,
            log_position: bello_envelope::LogPosition {
                seq: 0,
                entry_hash: bello_crypto::EntryHash([0; 32]),
            },
        },
        &EpochKey::from_secret_bytes(&[2; 32]),
        &signer,
        &plaintext,
    )
    .unwrap();
    let bytes = envelope.to_bytes();
    let (r, cost) = allocated_during(|| Envelope::decode(&bytes));
    assert!(r.is_ok());
    assert!(
        cost < bytes.len() + 16 * 1024,
        "decode allocated {cost} bytes"
    );
    let (r, cost) = allocated_during(|| open(&bytes, &ctx).map(|o| o.plaintext.len()));
    assert_eq!(r, Ok(plaintext.len()));
    assert!(cost < 3 * bytes.len(), "open allocated {cost} bytes");
}
