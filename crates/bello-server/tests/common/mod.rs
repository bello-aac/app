// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Test helpers: devices with keys, a client-side view of a log that
//! builds signed entries, and envelopes.

#![allow(dead_code)]

use bello_crypto::SpaceId as CryptoSpaceId;
use bello_crypto::sign::{SignedPayload, SigningKey};
use bello_server::cbor::{self, Value};
use bello_server::wire::{
    AccessOp, AddOp, DeviceId, Flag, Hash32, KeyId, LogEntry, LogHeader, SpaceId, ed25519_key_id,
    entry_hash, sha256, wraps_hash,
};

/// Random bytes.
pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

/// A device's per-space keys.
pub struct Dev {
    pub content: SigningKey,
    pub log: Option<SigningKey>,
    pub flag: Flag,
}

impl Dev {
    pub fn new(flag: Flag) -> Self {
        let log =
            matches!(flag, Flag::Admin | Flag::Member).then(|| SigningKey::generate().unwrap());
        Self {
            content: SigningKey::generate().unwrap(),
            log,
            flag,
        }
    }

    pub fn admin() -> Self {
        Self::new(Flag::Admin)
    }

    pub fn member() -> Self {
        Self::new(Flag::Member)
    }

    pub fn device() -> Self {
        Self::new(Flag::Device)
    }

    pub fn recovery() -> Self {
        Self::new(Flag::Recovery)
    }

    pub fn content_pub(&self) -> [u8; 32] {
        self.content.verifying_key().to_bytes()
    }

    pub fn log_pub(&self) -> Option<[u8; 32]> {
        self.log.as_ref().map(|k| k.verifying_key().to_bytes())
    }

    pub fn id(&self) -> DeviceId {
        ed25519_key_id(&self.content_pub())
    }

    /// The key id the device signs log headers with.
    pub fn signer_id(&self) -> KeyId {
        match &self.log {
            Some(k) => ed25519_key_id(&k.verifying_key().to_bytes()),
            None => self.id(),
        }
    }

    /// The key that signs its log entries.
    pub fn log_key(&self) -> &SigningKey {
        self.log.as_ref().unwrap_or(&self.content)
    }

    /// `add` for this device with its own flag.
    pub fn add(&self) -> AccessOp {
        AccessOp::Add(self.add_op())
    }

    pub fn add_op(&self) -> AddOp {
        AddOp {
            content: self.content_pub(),
            log: self.log_pub(),
            flag: self.flag,
        }
    }

    /// `add` with another flag (keys unchanged).
    pub fn add_as(&self, flag: Flag) -> AccessOp {
        AccessOp::Add(AddOp {
            flag,
            ..self.add_op()
        })
    }

    /// A `bello/conn/v1` signature.
    pub fn conn_sig(
        &self,
        origin: &str,
        space: &SpaceId,
        challenge: &[u8; 32],
        exporter: &[u8; 32],
    ) -> [u8; 64] {
        self.content
            .sign(&SignedPayload::Connection {
                origin_hash: sha256(origin.as_bytes()),
                space_id: CryptoSpaceId(*space),
                challenge: *challenge,
                tls_exporter: *exporter,
            })
            .to_bytes()
    }
}

/// An unsigned entry that tests may change before signing.
pub struct Draft {
    pub header: LogHeader,
    pub body: Vec<u8>,
    pub wraps: Option<Vec<u8>>,
}

/// Encoded wraps for `n` recipients.
pub fn wraps(n: usize) -> Vec<u8> {
    let mut ids: Vec<[u8; 16]> = (0..n).map(|_| random()).collect();
    ids.sort();
    cbor::encode(&Value::Array(
        ids.into_iter()
            .map(|id| {
                Value::Map(vec![
                    (1, Value::Bytes(id.to_vec())),
                    (2, Value::Bytes(vec![7; 1120])),
                    (3, Value::Bytes(vec![8; 48])),
                ])
            })
            .collect(),
    ))
}

impl Draft {
    pub fn new_epoch(mut self) -> Self {
        self.header.new_epoch = true;
        self.header.body_epoch += 1;
        self.header.epoch_key_id = random();
        self.wraps = Some(wraps(2));
        self
    }

    pub fn with_wraps(mut self) -> Self {
        self.wraps = Some(wraps(1));
        self
    }

    /// Sets the header hashes from the body and wraps, and signs with
    /// `key`.
    pub fn sign_with(mut self, key: &SigningKey) -> LogEntry {
        self.header.body_hash = sha256(&self.body);
        self.header.wraps_hash = self.wraps.as_deref().map(wraps_hash);
        let header_bytes = self.header.encode();
        let signature = key
            .sign(&SignedPayload::Log {
                header_hash: sha256(&header_bytes),
            })
            .to_bytes();
        LogEntry {
            header_bytes,
            header: self.header,
            signature,
            body: self.body,
            wraps_bytes: self.wraps,
        }
    }

    pub fn sign(self, dev: &Dev) -> LogEntry {
        self.sign_with(dev.log_key())
    }
}

/// A client's view of a space's log.
#[derive(Clone)]
pub struct Log {
    pub space: SpaceId,
    pub head_seq: u64,
    pub head_hash: Hash32,
    pub epoch: u64,
    pub epoch_key_id: Hash32,
    pub started: bool,
}

impl Default for Log {
    fn default() -> Self {
        Self::new()
    }
}

impl Log {
    pub fn new() -> Self {
        Self {
            space: random(),
            head_seq: 0,
            head_hash: [0; 32],
            epoch: 0,
            epoch_key_id: random(),
            started: false,
        }
    }

    /// The genesis entry for `admin`.
    pub fn genesis(&self, admin: &Dev) -> LogEntry {
        Draft {
            header: LogHeader {
                space_id: self.space,
                seq: 0,
                prev_hash: [0; 32],
                signer: admin.signer_id(),
                body_epoch: 0,
                epoch_key_id: self.epoch_key_id,
                new_epoch: true,
                body_nonce: random(),
                body_hash: [0; 32],
                wraps_hash: None,
                ops: vec![admin.add_as(Flag::Admin)],
            },
            body: random::<300>().to_vec(),
            wraps: Some(wraps(1)),
        }
        .sign(admin)
    }

    /// A draft of the next entry, signed by `signer`, with `ops`.
    pub fn draft(&self, signer: &Dev, ops: Vec<AccessOp>) -> Draft {
        Draft {
            header: LogHeader {
                space_id: self.space,
                seq: self.head_seq + 1,
                prev_hash: self.head_hash,
                signer: signer.signer_id(),
                body_epoch: self.epoch,
                epoch_key_id: self.epoch_key_id,
                new_epoch: false,
                body_nonce: random(),
                body_hash: [0; 32],
                wraps_hash: None,
                ops,
            },
            body: random::<200>().to_vec(),
            wraps: None,
        }
    }

    /// The next entry, signed, with no new epoch.
    pub fn entry(&self, signer: &Dev, ops: Vec<AccessOp>) -> LogEntry {
        self.draft(signer, ops).sign(signer)
    }

    /// Records that the server accepted `e`.
    pub fn accepted(&mut self, e: &LogEntry) {
        self.head_seq = e.header.seq;
        self.head_hash = entry_hash(&e.header_bytes);
        if e.header.new_epoch {
            self.epoch = e.header.body_epoch;
            self.epoch_key_id = e.header.epoch_key_id;
        }
        self.started = true;
    }
}

/// An encoded envelope as a CBOR value.
pub fn envelope(
    log: &Log,
    sender: &Dev,
    document: [u8; 16],
    device_seq: u64,
    kind: u64,
    ciphertext_len: usize,
) -> Value {
    let mut fields = vec![
        (1, Value::Uint(1)),
        (2, Value::Uint(kind)),
        (3, Value::Bytes(log.space.to_vec())),
        (4, Value::Bytes(document.to_vec())),
        (5, Value::Uint(log.epoch)),
        (6, Value::Bytes(log.epoch_key_id.to_vec())),
        (7, Value::Bytes(sender.id().to_vec())),
        (8, Value::Uint(device_seq)),
        (9, Value::Uint(log.head_seq)),
        (10, Value::Bytes(log.head_hash.to_vec())),
        (11, Value::Bytes(random::<24>().to_vec())),
    ];
    if kind == 3 {
        fields.push((12, Value::Uint(1)));
    }
    let header_bytes = cbor::encode(&Value::Map(fields));
    let ciphertext = vec![0x5a; ciphertext_len];
    let signature = sender
        .content
        .sign(&SignedPayload::Envelope {
            header_hash: sha256(&header_bytes),
            ciphertext_hash: sha256(&ciphertext),
        })
        .to_bytes();
    Value::Array(vec![
        Value::Bytes(header_bytes),
        Value::Bytes(ciphertext),
        Value::Bytes(signature.to_vec()),
    ])
}

/// A `LogEntry` as a CBOR value.
pub fn entry_value(e: &LogEntry) -> Value {
    cbor::decode(&e.encode()).unwrap()
}
