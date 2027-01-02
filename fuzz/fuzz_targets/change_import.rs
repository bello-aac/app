// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Loro import through the core's wrapper (data model chunk D4): a hostile
//! change envelope, whatever its bytes, never takes the working copy outside
//! the schema, and its status and the resulting document don't depend on
//! arrival order.
//!
//! The input's first byte chooses how the rest is used: as a whole change
//! payload from device 1 (odd), or as the Loro updates inside a valid
//! payload from device 1, session 0 (even), which reaches Loro's decoder
//! directly. The receiver already holds a small calendar written by two
//! devices.
//!
//! Run it as a release build (`cargo fuzz run -O`): Loro checks some
//! invariants with `debug_assert!`, which the workspace turns off for Loro
//! in every profile so acceptance doesn't depend on the build (data model,
//! "Loro details confirmed in chunks D2 and D4", item 11). libfuzzer's
//! panic hook aborts before unwinding, so a panic in Loro is reported as a
//! crash (a Loro bug, which the core survives in production by catching
//! it). With `BELLO_FUZZ_CATCH=1` the hook is replaced so the core's
//! catching is exercised instead.

#![no_main]

use std::sync::OnceLock;

use bello_crypto::{EnvelopeHash, Zeroizing};
use bello_model::change::ChangePayload;
use bello_model::crdt;
use bello_model::peer::{PeerId, derive_peer};
use bello_model::replica::{CheckMode, ReceivedChange, Replica};
use bello_model::{DeviceKeyId, DocumentId, DocumentType, SpaceId};
use libfuzzer_sys::fuzz_target;
use loro::{ExportMode, LoroDoc};

const SPACE: SpaceId = SpaceId([0x5a; 16]);
const DOC: DocumentId = DocumentId([0x0d; 16]);
const TYPE: DocumentType = DocumentType::Calendar;

fn peer(dev: u8) -> PeerId {
    PeerId::new(derive_peer(&SPACE, &DOC, &DeviceKeyId([dev; 16]), 0)).unwrap()
}

fn received(dev: u8, seq: u64, plaintext: Vec<u8>) -> ReceivedChange {
    let mut input = vec![dev];
    input.extend_from_slice(&seq.to_be_bytes());
    input.extend_from_slice(&plaintext);
    ReceivedChange {
        envelope_hash: EnvelopeHash(bello_crypto::hash::sha256(&input)),
        sender: DeviceKeyId([dev; 16]),
        device_seq: seq,
        plaintext: Zeroizing::new(plaintext),
    }
}

fn payload(updates: Vec<u8>) -> Vec<u8> {
    ChangePayload {
        doc_type: TYPE,
        sessions: vec![0],
        updates,
    }
    .encode()
    .unwrap()
}

/// Two devices' envelopes: device 1 writes events, device 2 builds on them.
fn base() -> &'static Vec<ReceivedChange> {
    static BASE: OnceLock<Vec<ReceivedChange>> = OnceLock::new();
    BASE.get_or_init(|| {
        let a = crdt::new_doc(peer(1));
        a.get_map("events").insert("a", 1).unwrap();
        a.commit();
        let first = a.export(ExportMode::all_updates()).unwrap();
        let b = crdt::new_doc(peer(2));
        b.import(&first).unwrap();
        b.get_map("events").insert("b", 2).unwrap();
        b.commit();
        let second = b
            .export(ExportMode::updates_in_range(vec![loro::IdSpan::new(
                peer(2).get(),
                0,
                1,
            )]))
            .unwrap();
        vec![received(1, 1, payload(first)), received(2, 1, payload(second))]
    })
}

fn replica(mode: CheckMode) -> Replica<LoroDoc> {
    Replica::new(SPACE, DOC, TYPE, crdt::new_doc(peer(9)), [peer(9)], mode)
}

fuzz_target!(
    init: {
        if std::env::var_os("BELLO_FUZZ_CATCH").is_some() {
            std::panic::set_hook(Box::new(|_| {}));
        }
    },
    |data: &[u8]| {
        let Some((mode, rest)) = data.split_first() else {
            return;
        };
        let plaintext = if mode % 2 == 1 {
            rest.to_vec()
        } else {
            payload(rest.to_vec())
        };
        let hostile = received(1, 2, plaintext);

        // Both check modes, in both arrival orders, agree.
        let mut results = Vec::new();
        for mode in [CheckMode::Direct, CheckMode::Scratch] {
            let mut first = replica(mode);
            first.add(base().clone());
            first.add([hostile.clone()]);
            crdt::check_roots(first.working(), TYPE)
                .expect("only schema roots reach the working copy");
            let mut second = replica(mode);
            second.add([hostile.clone()]);
            second.add(base().clone());
            for r in [first, second] {
                let statuses: Vec<_> = r.statuses().map(|(h, s)| (h, s.clone())).collect();
                results.push((statuses, r.working().oplog_vv(), r.working().get_deep_value()));
            }
        }
        for r in &results[1..] {
            assert_eq!(r.0, results[0].0);
            assert_eq!(r.1, results[0].1);
            assert_eq!(r.2, results[0].2);
        }
    }
);
