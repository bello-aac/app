// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The multi-device harness (encryption.md, testing and assurance): one
//! space, an in-memory server, and several member devices, each with its
//! own verified log, envelope set and epoch keys. The server is honest by
//! default (the shared rules, with the delay enforced, and the upload
//! checks of wire format 11.4); tests play the adversarial server by
//! choosing what each device is served.
//!
//! Epoch keys are handed out by the harness, not unwrapped (encryption
//! chunk 6): a device gets the key of every epoch started while it was a
//! member, and none after its removal.

#![allow(dead_code)]

use std::collections::BTreeMap;

use bello_crypto::kdf::EpochKey;
use bello_crypto::{DocumentId, EntryHash, SpaceId as CryptoSpaceId};
use bello_envelope::memory::MemoryEpochKeys;
use bello_envelope::{Envelope, Kind, LogPosition, SealParams, seal};
use bello_log::accept::{EnvelopeSet, Evaluation, evaluate};
use bello_log::wire::{DeviceId, Flag, LogEntry};
use bello_log::{Alert, Arrival, EntryStatus, MembershipLog, Rejection};

use crate::common::{Dev, World};

/// A member device.
pub struct Node {
    pub dev: Dev,
    pub log: MembershipLog,
    pub store: EnvelopeSet,
    pub next_seq: u64,
}

impl Node {
    pub fn id(&self) -> DeviceId {
        self.dev.id()
    }
}

/// The space.
pub struct Net {
    pub world: World,
    /// Envelopes the honest server accepted, in order.
    pub envelopes: Vec<Envelope>,
    /// The highest device seq the server accepted from each device.
    pub server_seqs: BTreeMap<DeviceId, u64>,
    pub nodes: BTreeMap<&'static str, Node>,
}

impl Net {
    /// A space created by `admin`, with a node for it.
    pub fn new(admin: Dev) -> Self {
        let world = World::create(&admin, crate::common::random());
        let mut net = Self {
            world,
            envelopes: Vec::new(),
            server_seqs: BTreeMap::new(),
            nodes: BTreeMap::new(),
        };
        net.join("admin", admin);
        net
    }

    /// Adds a node for `dev` (already added to the log, or the creator).
    pub fn join(&mut self, name: &'static str, dev: Dev) {
        let mut log = MembershipLog::new(self.world.space);
        log.set_own_device(dev.id());
        self.nodes.insert(
            name,
            Node {
                dev,
                log,
                store: EnvelopeSet::new(),
                next_seq: 1,
            },
        );
        self.sync(name);
    }

    pub fn node(&self, name: &str) -> &Node {
        &self.nodes[name]
    }

    pub fn node_mut(&mut self, name: &str) -> &mut Node {
        self.nodes.get_mut(name).unwrap()
    }

    /// The epoch keys `name` holds: those of every epoch started while it
    /// was a member (by the reference log).
    pub fn keys_of(&self, name: &str) -> MemoryEpochKeys {
        let id = self.node(name).id();
        let history = self.world.client.history();
        let removed_at = history
            .devices
            .get(&id)
            .and_then(|d| d.removed.map(|(s, _)| s));
        let starts: BTreeMap<u64, u64> = self
            .world
            .served
            .iter()
            .filter(|(e, _)| e.header.new_epoch)
            .map(|(e, _)| (e.header.body_epoch, e.header.seq))
            .collect();
        let mut keys = MemoryEpochKeys::new();
        for (epoch, bytes) in &self.world.keys {
            let started = starts.get(epoch).copied().unwrap_or(0);
            if removed_at.is_none_or(|r| started < r) {
                keys.insert(*epoch, EpochKey::from_secret_bytes(bytes));
            }
        }
        keys
    }

    /// Serves `name` the server's log from its head.
    pub fn sync(&mut self, name: &str) -> Vec<Result<EntryStatus, Rejection>> {
        let entries = self.world.served.clone();
        self.serve_entries(name, &entries)
    }

    /// Serves `name` these entries (an adversarial server picks them),
    /// from its head on.
    pub fn serve_entries(
        &mut self,
        name: &str,
        entries: &[(LogEntry, u64)],
    ) -> Vec<Result<EntryStatus, Rejection>> {
        let keys = self.keys_of(name);
        let node = self.node_mut(name);
        let from = node.log.len() as usize;
        entries
            .iter()
            .skip(from)
            .map(|(e, t)| {
                node.log.append(
                    e.clone(),
                    Arrival {
                        received_at: *t,
                        local_time: Some(*t),
                    },
                    &keys,
                )
            })
            .collect()
    }

    /// Builds and appends an entry through the honest server, then syncs
    /// every node.
    pub fn act(&mut self, signer: &str, body: bello_log::body::LogBody) -> EntryStatus {
        let e = self.world.build(&self.nodes[signer].dev, body);
        let status = self.world.submit(e).unwrap();
        let names: Vec<&'static str> = self.nodes.keys().copied().collect();
        for n in names {
            self.sync(n);
        }
        status
    }

    /// Seals an envelope as `name` at its verified head, under the epoch in
    /// effect there, with its next device seq.
    pub fn seal(&mut self, name: &str, doc: u8, kind: Kind, plaintext: &[u8]) -> Envelope {
        let keys = self.keys_of(name);
        let space = self.world.space;
        let node = self.node_mut(name);
        let (seq, hash) = node.log.head().unwrap();
        let (epoch, _) = node.log.history().epoch_at(seq).expect("a trusted epoch");
        let device_seq = node.next_seq;
        node.next_seq += 1;
        seal_as(
            &node.dev, &keys, space, seq, hash, epoch, device_seq, doc, kind, plaintext,
        )
    }

    /// The honest server's upload checks (wire format 11.4, type 5):
    /// sender on the list with a writer flag, current epoch, a higher device
    /// seq than any accepted, a log seq at most the head, and a valid
    /// signature.
    pub fn upload(&mut self, envelope: Envelope) -> Result<(), &'static str> {
        let h = *envelope.header();
        let state = self.world.server.as_ref().unwrap();
        let entry = state.device(&h.sender.0).ok_or("not on the list")?;
        if !matches!(entry.flag, Flag::Admin | Flag::Member) {
            return Err("not a writer");
        }
        if h.epoch != state.epoch {
            return Err("stale epoch");
        }
        if self
            .server_seqs
            .get(&h.sender.0)
            .is_some_and(|s| h.device_seq <= *s)
        {
            return Err("device seq");
        }
        if h.log_position.seq > state.head_seq {
            return Err("log seq ahead");
        }
        let payload = bello_crypto::sign::SignedPayload::Envelope {
            header_hash: bello_crypto::hash::sha256(envelope.header_bytes()),
            ciphertext_hash: bello_crypto::hash::sha256(envelope.ciphertext()),
        };
        let key = bello_crypto::sign::VerifyingKey::from_bytes(&entry.content_key).unwrap();
        key.verify(&payload, envelope.signature())
            .map_err(|_| "signature")?;
        self.server_seqs.insert(h.sender.0, h.device_seq);
        self.envelopes.push(envelope);
        Ok(())
    }

    /// Delivers every envelope the server holds to `name`.
    pub fn deliver_all(&mut self, name: &str) {
        let envs = self.envelopes.clone();
        for e in envs {
            self.node_mut(name).store.insert(e);
        }
    }

    /// Delivers one envelope to `name` (an adversarial server may deliver
    /// anything).
    pub fn deliver(&mut self, name: &str, envelope: Envelope) {
        self.node_mut(name).store.insert(envelope);
    }

    /// Evaluates `name`'s envelopes against its log, and raises the alerts.
    pub fn evaluate(&mut self, name: &str) -> Evaluation {
        let keys = self.keys_of(name);
        let node = self.node_mut(name);
        let ev = evaluate(&node.log, &keys, &node.store);
        ev.raise_alerts(&mut node.log);
        ev
    }

    pub fn alerts(&mut self, name: &str) -> Vec<Alert> {
        self.node_mut(name).log.take_alerts()
    }
}

/// Seals an envelope with explicit inputs.
#[allow(clippy::too_many_arguments)]
pub fn seal_as(
    dev: &Dev,
    keys: &MemoryEpochKeys,
    space: [u8; 16],
    log_seq: u64,
    log_hash: [u8; 32],
    epoch: u64,
    device_seq: u64,
    doc: u8,
    kind: Kind,
    plaintext: &[u8],
) -> Envelope {
    use bello_envelope::EpochKeys;
    let key = keys.epoch_key(epoch).expect("the epoch key");
    seal(
        &SealParams {
            kind,
            space_id: CryptoSpaceId(space),
            document_id: DocumentId([doc; 16]),
            epoch,
            device_seq,
            log_position: LogPosition {
                seq: log_seq,
                entry_hash: EntryHash(log_hash),
            },
        },
        &key,
        &dev.content,
        plaintext,
    )
    .unwrap()
}

/// An envelope whose header bytes were changed by a server that can't
/// re-sign it: the envelope as carried, with `f` applied to its header
/// map, and the original ciphertext and signature.
pub fn rewrite_header(
    envelope: &Envelope,
    f: impl FnOnce(&mut Vec<(u64, bello_cbor::Value)>),
) -> Envelope {
    let mut header = bello_cbor::decode(envelope.header_bytes()).unwrap();
    if let bello_cbor::Value::Map(fields) = &mut header {
        f(fields);
    }
    let header_bytes = bello_cbor::encode(&header).unwrap();
    let mut w = bello_cbor::Writer::new();
    w.array(3)
        .bytes(&header_bytes)
        .bytes(envelope.ciphertext())
        .bytes(&envelope.signature().to_bytes());
    Envelope::decode(&w.into_bytes()).unwrap()
}
