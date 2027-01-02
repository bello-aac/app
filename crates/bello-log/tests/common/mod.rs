// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Test helpers: devices with keys, bodies for every entry type, and a
//! space with an honest server (the shared rules with the 72-hour delay
//! enforced) and a reference client log that verifies every accepted entry.
//!
//! Entries carry real wraps, derived from the epoch key (wire format
//! section 5.3), so every client checks them. The reference client is
//! handed every epoch key directly; the harness's devices open their own
//! wraps (`harness`).

#![allow(dead_code)]

use std::collections::BTreeMap;

use bello_crypto::hpke::{KemPrivateKey, KemPublicKey, generate_key_pair};
use bello_crypto::kdf::EpochKey;
use bello_crypto::sign::SigningKey;
use bello_crypto::{SpaceId as CryptoSpaceId, Zeroizing};
use bello_envelope::memory::MemoryEpochKeys;
use bello_log::body::{
    AuthorId, AuthorRecord, Cut, DeviceRecord, EntryType, KeyHistoryLink, LogBody, PublishRules,
    RecoveryRecord, Role, SpaceKind, SpaceSettings, Transcript, TranscriptKind,
};
use bello_log::entry::{EntryDraft, Wrap, build_wraps, encode_wraps};
use bello_log::rules::{self, Delay, KeyLimits, PROPOSAL_DELAY, RuleError};
use bello_log::state::SpaceState;
use bello_log::wire::{DeviceId, Hash32, KeyId, LogEntry, ProposalRef, SpaceId, ed25519_key_id};
use bello_log::{Arrival, EntryStatus, Invalid, MembershipLog, Rejection};

/// Random bytes.
pub fn random<const N: usize>() -> [u8; N] {
    let k = EpochKey::generate().unwrap();
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = k.expose_secret()[i % 32] ^ (i / 32) as u8;
    }
    out
}

/// A device's per-space keys.
pub struct Dev {
    pub content: SigningKey,
    pub log: Option<SigningKey>,
    pub kem_private: KemPrivateKey,
    pub kem: KemPublicKey,
    pub label: Option<String>,
}

impl Dev {
    /// An author device.
    pub fn author() -> Self {
        let (kem_private, kem) = generate_key_pair().unwrap();
        Self {
            content: SigningKey::generate().unwrap(),
            log: Some(SigningKey::generate().unwrap()),
            kem_private,
            kem,
            label: None,
        }
    }

    /// A device-only member.
    pub fn device_only() -> Self {
        let (kem_private, kem) = generate_key_pair().unwrap();
        Self {
            content: SigningKey::generate().unwrap(),
            log: None,
            kem_private,
            kem,
            label: Some("Wall panel".into()),
        }
    }

    /// The KEM key id wraps to it name.
    pub fn kem_id(&self) -> KeyId {
        bello_crypto::hash::key_id_xwing(&self.kem).0
    }

    pub fn id(&self) -> DeviceId {
        ed25519_key_id(&self.content.verifying_key().to_bytes())
    }

    pub fn record(&self) -> DeviceRecord {
        DeviceRecord {
            content: self.content.verifying_key().to_bytes(),
            log: self.log.as_ref().map(|k| k.verifying_key().to_bytes()),
            kem: self.kem.clone(),
            label: self.label.clone(),
        }
    }

    /// The key that signs its log entries.
    pub fn signer(&self) -> &SigningKey {
        self.log.as_ref().unwrap_or(&self.content)
    }
}

/// The recovery key of a kit.
pub struct Kit {
    pub sign: SigningKey,
    pub kem_private: KemPrivateKey,
    pub kem: KemPublicKey,
}

impl Kit {
    pub fn new() -> Self {
        let (kem_private, kem) = generate_key_pair().unwrap();
        Self {
            sign: SigningKey::generate().unwrap(),
            kem_private,
            kem,
        }
    }

    pub fn id(&self) -> DeviceId {
        ed25519_key_id(&self.sign.verifying_key().to_bytes())
    }

    pub fn record(&self) -> RecoveryRecord {
        RecoveryRecord {
            sign: self.sign.verifying_key().to_bytes(),
            kem: self.kem.clone(),
        }
    }

    /// A device standing in for the recovery key when signing.
    pub fn as_dev(&self) -> Dev {
        Dev {
            content: SigningKey::from_secret_bytes(&self.sign.to_secret_bytes()),
            log: None,
            kem_private: KemPrivateKey::from_secret_bytes(&self.kem_private.to_secret_bytes()),
            kem: self.kem.clone(),
            label: None,
        }
    }
}

pub fn settings() -> SpaceSettings {
    SpaceSettings {
        kind: SpaceKind::Communicator,
        directory: (1..=5).map(|c| (c, random())).collect(),
        publish_rules: PublishRules {
            calendar_live_add: false,
        },
    }
}

pub fn author_record(id: AuthorId, role: Role, dev: &Dev) -> AuthorRecord {
    AuthorRecord {
        id,
        name: "An author".into(),
        role,
        can_publish: matches!(role, Role::Admin | Role::Editor),
        end_date: None,
        devices: vec![dev.record()],
    }
}

pub fn genesis_body(admin: &Dev, author: AuthorId) -> LogBody {
    let mut b = LogBody::new(EntryType::Genesis);
    b.author = Some(author_record(author, Role::Admin, admin));
    b.settings = Some(settings());
    b
}

pub fn add_author(id: AuthorId, role: Role, dev: &Dev) -> LogBody {
    let mut b = LogBody::new(EntryType::AddAuthor);
    b.author = Some(author_record(id, role, dev));
    b.transcript = Some(Transcript {
        kind: TranscriptKind::Invitation,
        hash: random(),
    });
    b
}

pub fn add_device(author: AuthorId, dev: &Dev, kind: TranscriptKind) -> LogBody {
    let mut b = LogBody::new(EntryType::AddDevice);
    b.subject = Some(author);
    b.device = Some(dev.record());
    b.transcript = Some(Transcript {
        kind,
        hash: random(),
    });
    b
}

pub fn add_device_only(dev: &Dev) -> LogBody {
    let mut b = LogBody::new(EntryType::AddDeviceOnly);
    b.device = Some(dev.record());
    b.transcript = Some(Transcript {
        kind: TranscriptKind::Pairing,
        hash: random(),
    });
    b
}

pub fn cuts(devices: &[DeviceId]) -> Vec<Cut> {
    let mut d = devices.to_vec();
    d.sort();
    d.into_iter().map(|device| Cut { device, seq: 0 }).collect()
}

fn sorted(devices: &[DeviceId]) -> Vec<DeviceId> {
    let mut d = devices.to_vec();
    d.sort();
    d
}

pub fn change_role(author: AuthorId, role: Role, devices: &[DeviceId]) -> LogBody {
    let mut b = LogBody::new(EntryType::ChangeRole);
    b.subject = Some(author);
    b.role = Some(role);
    b.can_publish = Some(matches!(role, Role::Admin | Role::Editor));
    b.cuts = Some(cuts(devices));
    b
}

pub fn self_removal(devices: &[DeviceId], author: Option<AuthorId>) -> LogBody {
    let mut b = LogBody::new(EntryType::SelfRemoval);
    b.removed = Some(sorted(devices));
    b.cuts = Some(cuts(devices));
    b.subject = author;
    b
}

pub fn settings_body(s: SpaceSettings) -> LogBody {
    let mut b = LogBody::new(EntryType::ChangeSettings);
    b.settings = Some(s);
    b
}

pub fn add_recovery(kit: &Kit) -> LogBody {
    let mut b = LogBody::new(EntryType::AddRecovery);
    b.recovery = Some(kit.record());
    b
}

pub fn recovery_add_device(author: AuthorId, dev: &Dev) -> LogBody {
    let mut b = LogBody::new(EntryType::RecoveryAddDevice);
    let mut record = author_record(author, Role::PendingAdmin, dev);
    record.can_publish = false;
    b.author = Some(record);
    b
}

pub fn propose(action: LogBody) -> LogBody {
    let mut b = LogBody::new(EntryType::Propose);
    b.action = Some(Box::new(action));
    b
}

pub fn cancel(r: ProposalRef) -> LogBody {
    let mut b = LogBody::new(EntryType::Cancel);
    b.proposal = Some(r);
    b
}

pub fn execute(r: ProposalRef, action: LogBody) -> LogBody {
    let mut b = LogBody::new(EntryType::Execute);
    b.proposal = Some(r);
    b.action = Some(Box::new(action));
    b
}

/// A space with an honest server and a reference client.
pub struct World {
    pub space: SpaceId,
    /// The honest server's state.
    pub server: Option<SpaceState>,
    /// Entries the server accepted, in order, with receive times.
    pub served: Vec<(LogEntry, u64)>,
    /// Server clock.
    pub now: u64,
    /// Every epoch key generated, by epoch number.
    pub keys: BTreeMap<u64, [u8; 32]>,
    /// The reference client.
    pub client: MembershipLog,
}

impl World {
    pub fn new() -> Self {
        let space = random();
        Self {
            space,
            server: None,
            served: Vec::new(),
            now: 1_800_000_000,
            keys: BTreeMap::new(),
            client: MembershipLog::new(space),
        }
    }

    /// A space created by `admin` for author `author`.
    pub fn create(admin: &Dev, author: AuthorId) -> Self {
        let mut w = Self::new();
        let e = w.build(admin, genesis_body(admin, author));
        w.submit(e).unwrap();
        w
    }

    /// Every key generated, for a device's key store.
    pub fn epoch_keys(&self) -> MemoryEpochKeys {
        let mut k = MemoryEpochKeys::new();
        for (e, bytes) in &self.keys {
            k.insert(*e, EpochKey::from_secret_bytes(bytes));
        }
        k
    }

    /// The last valid epoch's key history link.
    pub fn link(&self) -> KeyHistoryLink {
        let last = self.client.membership().last_valid_epoch.unwrap();
        KeyHistoryLink {
            epoch: last.epoch,
            key: Zeroizing::new(self.keys[&last.epoch]),
        }
    }

    /// The key for `epoch`, generating it if new.
    pub fn key(&mut self, epoch: u64) -> EpochKey {
        let bytes = *self
            .keys
            .entry(epoch)
            .or_insert_with(|| *EpochKey::generate().unwrap().expose_secret());
        EpochKey::from_secret_bytes(&bytes)
    }

    /// Builds the next entry honestly: the ops, epoch and wraps the
    /// reference client says `body` needs. A new-epoch body gets the key
    /// history link filled in if it has none.
    pub fn build(&mut self, signer: &Dev, mut body: LogBody) -> LogEntry {
        self.try_build(signer, &mut body).unwrap()
    }

    pub fn try_build(&mut self, signer: &Dev, body: &mut LogBody) -> Result<LogEntry, Invalid> {
        let signer_id = self.signer_device(signer);
        let mut p = self.client.prepare(signer_id, body);
        if let Err(Invalid::Fields) = p
            && body.key_link.is_none()
            && !self.client.is_empty()
        {
            body.key_link = Some(self.link());
            if let Some(a) = body.action.as_mut()
                && matches!(a.entry_type, EntryType::Remove | EntryType::ReplaceRecovery)
            {
                body.key_link = None;
                a.key_link = Some(self.link());
            }
            p = self.client.prepare(signer_id, body);
        }
        let p = p?;
        let key = self.key(p.body_epoch);
        let wraps = p.wrap_keys.as_ref().map(|keys| {
            let recipients: Vec<_> = keys.iter().map(|(id, k)| (*id, &**k)).collect();
            build_wraps(
                &self.space,
                p.seq,
                &p.prev_hash,
                p.body_epoch,
                &key,
                &recipients,
            )
            .unwrap()
        });
        let draft = EntryDraft {
            space_id: self.space,
            seq: p.seq,
            prev_hash: p.prev_hash,
            body_epoch: p.body_epoch,
            new_epoch: p.new_epoch,
            ops: p.ops,
            body: body.clone(),
            wraps,
        };
        Ok(draft.seal(&key, signer.signer()).unwrap())
    }

    /// An arbitrary draft at the head, for building dishonest entries.
    pub fn draft(&self, new_epoch: bool, body: LogBody) -> EntryDraft {
        let (seq, prev_hash) = self.client.head().map_or((0, [0; 32]), |(s, h)| (s + 1, h));
        let epoch = self.server.as_ref().map_or(0, |s| s.epoch);
        EntryDraft {
            space_id: self.space,
            seq,
            prev_hash,
            body_epoch: if new_epoch && seq > 0 {
                epoch + 1
            } else {
                epoch
            },
            new_epoch,
            ops: Vec::new(),
            body,
            wraps: None,
        }
    }

    /// The device id that signs as `dev` (its device id, or the recovery
    /// key's).
    pub fn signer_device(&self, dev: &Dev) -> DeviceId {
        dev.id()
    }

    /// The honest server's verdict on `e`, without applying it.
    pub fn server_check(&self, e: &LogEntry) -> Result<SpaceState, RuleError> {
        match &self.server {
            None => rules::check_genesis(&self.space, e, self.now),
            Some(s) => rules::check_append(
                s,
                &self.space,
                e,
                self.now,
                KeyLimits::default(),
                Delay::Enforced,
            ),
        }
    }

    /// Submits `e` to the honest server and, if accepted, to the reference
    /// client. Returns the client's verdict.
    pub fn submit(&mut self, e: LogEntry) -> Result<EntryStatus, RuleError> {
        let next = self.server_check(&e)?;
        self.server = Some(next);
        self.served.push((e.clone(), self.now));
        self.now += 60;
        let keys = self.epoch_keys();
        Ok(self
            .client
            .append(
                e,
                Arrival {
                    received_at: self.now - 60,
                    local_time: Some(self.now - 60),
                },
                &keys,
            )
            .expect("the reference client accepts every entry the honest server accepts"))
    }

    /// Builds and submits.
    pub fn act(&mut self, signer: &Dev, body: LogBody) -> EntryStatus {
        let e = self.build(signer, body);
        self.submit(e).unwrap()
    }

    /// The head as a proposal reference.
    pub fn head_ref(&self) -> ProposalRef {
        let (seq, hash) = self.client.head().unwrap();
        ProposalRef { seq, hash }
    }

    /// Replays the served log into a fresh client.
    pub fn fresh_client(&self) -> MembershipLog {
        let mut c = MembershipLog::new(self.space);
        let keys = self.epoch_keys();
        for (e, t) in &self.served {
            c.append(
                e.clone(),
                Arrival {
                    received_at: *t,
                    local_time: None,
                },
                &keys,
            )
            .unwrap();
        }
        c
    }

    /// Feeds `e` to the reference client only, as a hostile server would.
    pub fn serve_only(&mut self, e: LogEntry) -> Result<EntryStatus, Rejection> {
        let keys = self.epoch_keys();
        self.client.append(
            e,
            Arrival {
                received_at: self.now,
                local_time: Some(self.now),
            },
            &keys,
        )
    }

    pub fn wait_proposal_delay(&mut self) {
        self.now += PROPOSAL_DELAY;
    }
}

/// Wraps to `recipients` with placeholder contents.
pub fn placeholder_wraps(recipients: &[KeyId]) -> Vec<u8> {
    encode_wraps(
        recipients
            .iter()
            .map(|r| Wrap {
                recipient: *r,
                enc: vec![0; 1120],
                ct: [0; 48],
            })
            .collect(),
    )
    .unwrap()
}

/// The commitment of an epoch key.
pub fn commitment(space: &SpaceId, epoch: u64, key: &[u8; 32]) -> Hash32 {
    bello_crypto::kdf::epoch_key_id(
        &EpochKey::from_secret_bytes(key),
        &CryptoSpaceId(*space),
        epoch,
    )
    .0
}
