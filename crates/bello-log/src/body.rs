// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The encrypted log body and its records (wire format sections 5.6 and
//! 5.7), decoded strictly under section 1.3.
//!
//! Decoding checks the schema only: field types, fixed sizes, enum values,
//! key validity, text limits and sorted lists. Which fields an entry type
//! requires or forbids, and everything that depends on the log, is checked
//! by [`crate::validate`] at the entry's position. Both failures make the
//! entry invalid by a member; only the reason differs.

use std::collections::BTreeMap;

use bello_cbor::{Limits, MAX_DEPTH, Value};
use bello_crypto::hpke::KemPublicKey;

use crate::wire::{DeviceId, Hash32, KeyId, WireError, decode_signing_key, signing_key_value};

/// A 16-byte author id.
pub type AuthorId = [u8; 16];

/// The item budget for a decoded body. The largest valid body (an execute
/// carrying an action, with cuts for 64 devices) is far smaller.
pub const BODY_LIMITS: Limits = Limits {
    max_items: 16_384,
    max_depth: MAX_DEPTH,
};

/// Longest display name or device label, in bytes of UTF-8 (section 1.6).
pub const MAX_TEXT: usize = 128;
/// Most devices in one `AuthorRecord` (section 1.6).
pub const MAX_AUTHOR_DEVICES: usize = 64;
/// X-Wing typed key algorithm.
pub const ALG_XWING: u64 = 2;
/// X-Wing public key length.
pub const XWING_KEY_LEN: usize = 1216;
/// Highest document type code suite 1 defines in a space's directory.
pub const MAX_DOCUMENT_TYPE: u64 = 5;

/// An entry type (wire format section 5.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryType {
    /// 1.
    Genesis,
    /// 2.
    AddAuthor,
    /// 3.
    ChangeRole,
    /// 4.
    AddDevice,
    /// 5.
    AddDeviceOnly,
    /// 6.
    Remove,
    /// 7.
    SelfRemoval,
    /// 8.
    Rotate,
    /// 9.
    ChangeSettings,
    /// 10.
    AddRecovery,
    /// 11.
    ReplaceRecovery,
    /// 12.
    RecoveryAddDevice,
    /// 13.
    Propose,
    /// 14.
    Cancel,
    /// 15.
    Execute,
    /// 16.
    DeleteSpace,
}

impl EntryType {
    /// The wire value.
    pub fn code(self) -> u64 {
        match self {
            EntryType::Genesis => 1,
            EntryType::AddAuthor => 2,
            EntryType::ChangeRole => 3,
            EntryType::AddDevice => 4,
            EntryType::AddDeviceOnly => 5,
            EntryType::Remove => 6,
            EntryType::SelfRemoval => 7,
            EntryType::Rotate => 8,
            EntryType::ChangeSettings => 9,
            EntryType::AddRecovery => 10,
            EntryType::ReplaceRecovery => 11,
            EntryType::RecoveryAddDevice => 12,
            EntryType::Propose => 13,
            EntryType::Cancel => 14,
            EntryType::Execute => 15,
            EntryType::DeleteSpace => 16,
        }
    }

    /// Parses a wire value.
    pub fn from_code(code: u64) -> Result<Self, WireError> {
        Ok(match code {
            1 => EntryType::Genesis,
            2 => EntryType::AddAuthor,
            3 => EntryType::ChangeRole,
            4 => EntryType::AddDevice,
            5 => EntryType::AddDeviceOnly,
            6 => EntryType::Remove,
            7 => EntryType::SelfRemoval,
            8 => EntryType::Rotate,
            9 => EntryType::ChangeSettings,
            10 => EntryType::AddRecovery,
            11 => EntryType::ReplaceRecovery,
            12 => EntryType::RecoveryAddDevice,
            13 => EntryType::Propose,
            14 => EntryType::Cancel,
            15 => EntryType::Execute,
            16 => EntryType::DeleteSpace,
            _ => return Err(WireError::Malformed("unknown entry type")),
        })
    }
}

/// An author's role (wire format section 5.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// 1.
    Admin,
    /// 2: edits drafts; publishes only with the can-publish flag.
    Editor,
    /// 3: reads only.
    Viewer,
    /// 4: an author added by a kit recovery, until its activation.
    PendingAdmin,
}

impl Role {
    /// The wire value.
    pub fn code(self) -> u64 {
        match self {
            Role::Admin => 1,
            Role::Editor => 2,
            Role::Viewer => 3,
            Role::PendingAdmin => 4,
        }
    }

    /// Parses a wire value.
    pub fn from_code(code: u64) -> Result<Self, WireError> {
        Ok(match code {
            1 => Role::Admin,
            2 => Role::Editor,
            3 => Role::Viewer,
            4 => Role::PendingAdmin,
            _ => return Err(WireError::Malformed("unknown role")),
        })
    }

    /// Whether `can_publish` is allowed with this role: `true` for admins,
    /// `false` for viewers and pending admins, either for editors (section
    /// 5.7).
    pub fn allows_publish_flag(self, can_publish: bool) -> bool {
        match self {
            Role::Admin => can_publish,
            Role::Editor => true,
            Role::Viewer | Role::PendingAdmin => !can_publish,
        }
    }
}

/// A device's typed public keys (`DeviceRecord`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRecord {
    /// Field 1: content signing key (Ed25519). Its key id is the device id.
    pub content: [u8; 32],
    /// Field 2: log signing key (Ed25519), for author devices.
    pub log: Option<[u8; 32]>,
    /// Field 3: the X-Wing KEM public key, checked when decoded.
    pub kem: KemPublicKey,
    /// Field 4: label, required for device-only members.
    pub label: Option<String>,
}

impl DeviceRecord {
    /// The device id: the key id of the content signing key.
    pub fn device_id(&self) -> DeviceId {
        crate::wire::ed25519_key_id(&self.content)
    }

    /// The log signing key id.
    pub fn log_key_id(&self) -> Option<KeyId> {
        self.log.as_ref().map(crate::wire::ed25519_key_id)
    }

    /// The KEM key id, which wraps name as their recipient.
    pub fn kem_key_id(&self) -> KeyId {
        bello_crypto::hash::key_id_xwing(&self.kem).0
    }

    fn decode(v: Value) -> Result<Self, WireError> {
        let mut m = v.into_map()?;
        m.only(&[1, 2, 3, 4])?;
        let content = decode_signing_key(m.required(1)?)?;
        let log = m.optional(2).map(decode_signing_key).transpose()?;
        let kem = decode_kem_key(m.required(3)?)?;
        let label = m.optional(4).map(decode_text).transpose()?;
        m.finish()?;
        Ok(Self {
            content,
            log,
            kem,
            label,
        })
    }

    fn to_value(&self) -> Value {
        let mut f = vec![(1, signing_key_value(&self.content))];
        if let Some(log) = &self.log {
            f.push((2, signing_key_value(log)));
        }
        f.push((3, kem_key_value(&self.kem)));
        if let Some(label) = &self.label {
            f.push((4, Value::Text(label.clone())));
        }
        Value::Map(f)
    }
}

/// An author (`AuthorRecord`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorRecord {
    /// Field 1.
    pub id: AuthorId,
    /// Field 2: display name.
    pub name: String,
    /// Field 3.
    pub role: Role,
    /// Field 4.
    pub can_publish: bool,
    /// Field 5: end date, seconds since the Unix epoch.
    pub end_date: Option<u64>,
    /// Field 6: the author's devices; exactly one wherever an author record
    /// appears in suite 1 (checked by validation).
    pub devices: Vec<DeviceRecord>,
}

impl AuthorRecord {
    fn decode(v: Value) -> Result<Self, WireError> {
        let mut m = v.into_map()?;
        m.only(&[1, 2, 3, 4, 5, 6])?;
        let id = m.required(1)?.into_fixed()?;
        let name = decode_text(m.required(2)?)?;
        let role = Role::from_code(m.required(3)?.into_uint()?)?;
        let can_publish = m.required(4)?.into_bool()?;
        let end_date = m.optional(5).map(Value::into_uint).transpose()?;
        let devices = non_empty(m.required(6)?)?;
        if devices.len() > MAX_AUTHOR_DEVICES {
            return Err(WireError::Malformed("too many devices"));
        }
        let devices = devices
            .into_iter()
            .map(DeviceRecord::decode)
            .collect::<Result<_, _>>()?;
        m.finish()?;
        Ok(Self {
            id,
            name,
            role,
            can_publish,
            end_date,
            devices,
        })
    }

    fn to_value(&self) -> Value {
        let mut f = vec![
            (1, Value::Bytes(self.id.to_vec())),
            (2, Value::Text(self.name.clone())),
            (3, Value::Uint(self.role.code())),
            (4, Value::Bool(self.can_publish)),
        ];
        if let Some(end) = self.end_date {
            f.push((5, Value::Uint(end)));
        }
        f.push((
            6,
            Value::Array(self.devices.iter().map(DeviceRecord::to_value).collect()),
        ));
        Value::Map(f)
    }
}

/// The space's recovery keys (`RecoveryRecord`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryRecord {
    /// Field 1: Ed25519 recovery key, its content and log signing key.
    pub sign: [u8; 32],
    /// Field 2: X-Wing recovery key.
    pub kem: KemPublicKey,
}

impl RecoveryRecord {
    /// The recovery key's device id (and log signer id).
    pub fn device_id(&self) -> DeviceId {
        crate::wire::ed25519_key_id(&self.sign)
    }

    /// The recovery KEM key id.
    pub fn kem_key_id(&self) -> KeyId {
        bello_crypto::hash::key_id_xwing(&self.kem).0
    }

    fn decode(v: Value) -> Result<Self, WireError> {
        let mut m = v.into_map()?;
        m.only(&[1, 2])?;
        let sign = decode_signing_key(m.required(1)?)?;
        let kem = decode_kem_key(m.required(2)?)?;
        m.finish()?;
        Ok(Self { sign, kem })
    }

    fn to_value(&self) -> Value {
        Value::Map(vec![
            (1, signing_key_value(&self.sign)),
            (2, kem_key_value(&self.kem)),
        ])
    }
}

/// Which protocol run introduced a device (`Transcript`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TranscriptKind {
    /// 1.
    Pairing,
    /// 2.
    Invitation,
}

/// A protocol transcript hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transcript {
    /// Pairing or invitation.
    pub kind: TranscriptKind,
    /// The transcript hash (per space, for pairing).
    pub hash: Hash32,
}

/// A cut: the highest contiguous device seq the signing device had accepted
/// from a device, 0 if none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cut {
    /// The device.
    pub device: DeviceId,
    /// The cut.
    pub seq: u64,
}

/// The previous valid epoch's number and key (`KeyHistoryLink`).
#[derive(Clone, PartialEq, Eq)]
pub struct KeyHistoryLink {
    /// The epoch.
    pub epoch: u64,
    /// Its key.
    pub key: bello_crypto::Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for KeyHistoryLink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyHistoryLink")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// `PublishRules`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishRules {
    /// Field 1: calendar live add.
    pub calendar_live_add: bool,
}

/// A space's kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpaceKind {
    /// 1.
    Communicator,
    /// 2.
    Library,
}

/// `SpaceSettings` (defined by the data model design).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceSettings {
    /// Field 1.
    pub kind: SpaceKind,
    /// Field 2: document type code to document id.
    pub directory: BTreeMap<u64, [u8; 16]>,
    /// Field 3.
    pub publish_rules: PublishRules,
}

impl SpaceSettings {
    fn decode(v: Value) -> Result<Self, WireError> {
        let mut m = v.into_map()?;
        m.only(&[1, 2, 3])?;
        let kind = match m.required(1)?.into_uint()? {
            1 => SpaceKind::Communicator,
            2 => SpaceKind::Library,
            _ => return Err(WireError::Malformed("unknown space kind")),
        };
        let Value::Map(entries) = m.required(2)? else {
            return Err(bello_cbor::ShapeError::UnexpectedType.into());
        };
        if entries.is_empty() {
            return Err(WireError::Malformed("empty directory"));
        }
        let mut directory = BTreeMap::new();
        for (code, id) in entries {
            directory.insert(code, id.into_fixed()?);
        }
        let mut rules = m.required(3)?.into_map()?;
        rules.only(&[1])?;
        let calendar_live_add = rules.required(1)?.into_bool()?;
        rules.finish()?;
        m.finish()?;
        Ok(Self {
            kind,
            directory,
            publish_rules: PublishRules { calendar_live_add },
        })
    }

    fn to_value(&self) -> Value {
        Value::Map(vec![
            (
                1,
                Value::Uint(match self.kind {
                    SpaceKind::Communicator => 1,
                    SpaceKind::Library => 2,
                }),
            ),
            (
                2,
                Value::Map(
                    self.directory
                        .iter()
                        .map(|(k, v)| (*k, Value::Bytes(v.to_vec())))
                        .collect(),
                ),
            ),
            (
                3,
                Value::Map(vec![(1, Value::Bool(self.publish_rules.calendar_live_add))]),
            ),
        ])
    }
}

/// A decoded `LogBody`. Fields are named after their meaning; the number is
/// the wire field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogBody {
    /// 1.
    pub entry_type: EntryType,
    /// 2.
    pub author: Option<AuthorRecord>,
    /// 3: target or subject author.
    pub subject: Option<AuthorId>,
    /// 4.
    pub role: Option<Role>,
    /// 5.
    pub can_publish: Option<bool>,
    /// 6.
    pub end_date: Option<u64>,
    /// 7.
    pub device: Option<DeviceRecord>,
    /// 8.
    pub transcript: Option<Transcript>,
    /// 9: removed devices, sorted, unique.
    pub removed: Option<Vec<DeviceId>>,
    /// 10: sorted by device, unique.
    pub cuts: Option<Vec<Cut>>,
    /// 11.
    pub key_link: Option<KeyHistoryLink>,
    /// 12.
    pub settings: Option<SpaceSettings>,
    /// 13.
    pub recovery: Option<RecoveryRecord>,
    /// 14.
    pub proposal: Option<crate::wire::ProposalRef>,
    /// 15: the action of a propose or execute (one level only).
    pub action: Option<Box<LogBody>>,
    /// 16: devices restored to the server's list by a repair entry, sorted.
    pub restored: Option<Vec<DeviceId>>,
}

impl LogBody {
    /// A body of `entry_type` with every other field absent.
    pub fn new(entry_type: EntryType) -> Self {
        Self {
            entry_type,
            author: None,
            subject: None,
            role: None,
            can_publish: None,
            end_date: None,
            device: None,
            transcript: None,
            removed: None,
            cuts: None,
            key_link: None,
            settings: None,
            recovery: None,
            proposal: None,
            action: None,
            restored: None,
        }
    }

    /// The numbers of the fields present, field 1 included.
    pub fn present_fields(&self) -> Vec<u64> {
        let mut f = vec![1];
        let flags = [
            (2, self.author.is_some()),
            (3, self.subject.is_some()),
            (4, self.role.is_some()),
            (5, self.can_publish.is_some()),
            (6, self.end_date.is_some()),
            (7, self.device.is_some()),
            (8, self.transcript.is_some()),
            (9, self.removed.is_some()),
            (10, self.cuts.is_some()),
            (11, self.key_link.is_some()),
            (12, self.settings.is_some()),
            (13, self.recovery.is_some()),
            (14, self.proposal.is_some()),
            (15, self.action.is_some()),
            (16, self.restored.is_some()),
        ];
        f.extend(flags.iter().filter(|(_, p)| *p).map(|(k, _)| *k));
        f
    }

    /// Decodes a body plaintext (after unpadding), strictly. The decoded
    /// `Value` tree is dropped without zeroizing (see [`LogBody::encode`]);
    /// the key history link itself is kept in a zeroizing buffer.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        Self::from_value(bello_cbor::decode_with_limits(bytes, BODY_LIMITS)?, true)
    }

    fn from_value(v: Value, top: bool) -> Result<Self, WireError> {
        let mut m = v.into_map()?;
        m.only(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16])?;
        let entry_type = EntryType::from_code(m.required(1)?.into_uint()?)?;
        let author = m.optional(2).map(AuthorRecord::decode).transpose()?;
        let subject = m.optional(3).map(Value::into_fixed).transpose()?;
        let role = m
            .optional(4)
            .map(|v| Role::from_code(v.into_uint()?))
            .transpose()?;
        let can_publish = m.optional(5).map(Value::into_bool).transpose()?;
        let end_date = m.optional(6).map(Value::into_uint).transpose()?;
        let device = m.optional(7).map(DeviceRecord::decode).transpose()?;
        let transcript = m.optional(8).map(decode_transcript).transpose()?;
        let removed = m.optional(9).map(decode_device_list).transpose()?;
        let cuts = m.optional(10).map(decode_cuts).transpose()?;
        let key_link = m.optional(11).map(decode_key_link).transpose()?;
        let settings = m.optional(12).map(SpaceSettings::decode).transpose()?;
        let recovery = m.optional(13).map(RecoveryRecord::decode).transpose()?;
        let proposal = m
            .optional(14)
            .map(crate::wire::ProposalRef::from_value)
            .transpose()?;
        let action = match m.optional(15) {
            None => None,
            Some(_) if !top => return Err(WireError::Malformed("nested action")),
            Some(v) => Some(Box::new(Self::from_value(v, false)?)),
        };
        let restored = m.optional(16).map(decode_device_list).transpose()?;
        m.finish()?;
        Ok(Self {
            entry_type,
            author,
            subject,
            role,
            can_publish,
            end_date,
            device,
            transcript,
            removed,
            cuts,
            key_link,
            settings,
            recovery,
            proposal,
            action,
            restored,
        })
    }

    /// The wire encoding as a value.
    pub fn to_value(&self) -> Value {
        let mut f = vec![(1, Value::Uint(self.entry_type.code()))];
        if let Some(a) = &self.author {
            f.push((2, a.to_value()));
        }
        if let Some(s) = &self.subject {
            f.push((3, Value::Bytes(s.to_vec())));
        }
        if let Some(r) = self.role {
            f.push((4, Value::Uint(r.code())));
        }
        if let Some(p) = self.can_publish {
            f.push((5, Value::Bool(p)));
        }
        if let Some(e) = self.end_date {
            f.push((6, Value::Uint(e)));
        }
        if let Some(d) = &self.device {
            f.push((7, d.to_value()));
        }
        if let Some(t) = &self.transcript {
            f.push((
                8,
                Value::Array(vec![
                    Value::Uint(match t.kind {
                        TranscriptKind::Pairing => 1,
                        TranscriptKind::Invitation => 2,
                    }),
                    Value::Bytes(t.hash.to_vec()),
                ]),
            ));
        }
        if let Some(r) = &self.removed {
            f.push((9, device_list_value(r)));
        }
        if let Some(c) = &self.cuts {
            f.push((
                10,
                Value::Array(
                    c.iter()
                        .map(|c| {
                            Value::Array(vec![Value::Bytes(c.device.to_vec()), Value::Uint(c.seq)])
                        })
                        .collect(),
                ),
            ));
        }
        if let Some(k) = &self.key_link {
            f.push((
                11,
                Value::Array(vec![Value::Uint(k.epoch), Value::Bytes(k.key.to_vec())]),
            ));
        }
        if let Some(s) = &self.settings {
            f.push((12, s.to_value()));
        }
        if let Some(r) = &self.recovery {
            f.push((13, r.to_value()));
        }
        if let Some(p) = &self.proposal {
            f.push((14, p.to_value()));
        }
        if let Some(a) = &self.action {
            f.push((15, a.to_value()));
        }
        if let Some(r) = &self.restored {
            f.push((16, device_list_value(r)));
        }
        Value::Map(f)
    }

    /// The canonical encoding. Fails only if a list that must be sorted
    /// isn't, or a list that must be non-empty is empty, so a body this
    /// crate would refuse to decode is never encoded.
    ///
    /// A body can carry the previous epoch key (field 11), so the encoding
    /// is zeroized on drop. The intermediate `Value` trees built while
    /// encoding and decoding are not: they hold a copy of the key until
    /// freed, a limit of the shared CBOR crate's tree API.
    pub fn encode(&self) -> Result<bello_crypto::Zeroizing<Vec<u8>>, WireError> {
        let bytes = bello_crypto::Zeroizing::new(bello_cbor::encode(&self.to_value())?);
        Self::decode(&bytes)?;
        Ok(bytes)
    }
}

fn decode_text(v: Value) -> Result<String, WireError> {
    let t = v.into_text()?;
    if t.len() > MAX_TEXT {
        return Err(WireError::Malformed("text too long"));
    }
    Ok(t)
}

fn non_empty(v: Value) -> Result<Vec<Value>, WireError> {
    let items = v.into_array()?;
    if items.is_empty() {
        return Err(WireError::Malformed("empty list"));
    }
    Ok(items)
}

/// Decodes a `TypedKey` in a field that must hold an X-Wing key, with the
/// ML-KEM-768 encapsulation key check (wire format section 2.1).
pub fn decode_kem_key(v: Value) -> Result<KemPublicKey, WireError> {
    let mut items = v.into_array_n(2)?.into_iter();
    let alg = items.next().unwrap_or(Value::Null).into_uint()?;
    let key = items.next().unwrap_or(Value::Null).into_bytes()?;
    match alg {
        ALG_XWING => {
            if key.len() != XWING_KEY_LEN {
                return Err(WireError::Malformed("key length does not match alg"));
            }
            KemPublicKey::from_bytes(&key).map_err(|_| WireError::Malformed("invalid X-Wing key"))
        }
        1 => Err(WireError::Malformed("KEM key field requires alg 2")),
        _ => Err(WireError::Malformed("unknown key algorithm")),
    }
}

/// Encodes an X-Wing `TypedKey`.
pub fn kem_key_value(key: &KemPublicKey) -> Value {
    Value::Array(vec![
        Value::Uint(ALG_XWING),
        Value::Bytes(key.as_bytes().to_vec()),
    ])
}

fn decode_transcript(v: Value) -> Result<Transcript, WireError> {
    let mut items = v.into_array_n(2)?.into_iter();
    let kind = match items.next().unwrap_or(Value::Null).into_uint()? {
        1 => TranscriptKind::Pairing,
        2 => TranscriptKind::Invitation,
        _ => return Err(WireError::Malformed("unknown transcript kind")),
    };
    let hash = items.next().unwrap_or(Value::Null).into_fixed()?;
    Ok(Transcript { kind, hash })
}

fn decode_device_list(v: Value) -> Result<Vec<DeviceId>, WireError> {
    let ids: Vec<DeviceId> = non_empty(v)?
        .into_iter()
        .map(Value::into_fixed)
        .collect::<Result<_, _>>()?;
    if ids.windows(2).any(|w| w[0] >= w[1]) {
        return Err(WireError::Malformed("device ids unsorted or duplicated"));
    }
    Ok(ids)
}

fn device_list_value(ids: &[DeviceId]) -> Value {
    Value::Array(ids.iter().map(|d| Value::Bytes(d.to_vec())).collect())
}

fn decode_cuts(v: Value) -> Result<Vec<Cut>, WireError> {
    let cuts: Vec<Cut> = non_empty(v)?
        .into_iter()
        .map(|c| {
            let mut items = c.into_array_n(2)?.into_iter();
            let device = items.next().unwrap_or(Value::Null).into_fixed()?;
            let seq = items.next().unwrap_or(Value::Null).into_uint()?;
            Ok(Cut { device, seq })
        })
        .collect::<Result<_, WireError>>()?;
    if cuts.windows(2).any(|w| w[0].device >= w[1].device) {
        return Err(WireError::Malformed("cuts unsorted or duplicated"));
    }
    Ok(cuts)
}

fn decode_key_link(v: Value) -> Result<KeyHistoryLink, WireError> {
    let mut items = v.into_array_n(2)?.into_iter();
    let epoch = items.next().unwrap_or(Value::Null).into_uint()?;
    let key: [u8; 32] = items.next().unwrap_or(Value::Null).into_fixed()?;
    Ok(KeyHistoryLink {
        epoch,
        key: bello_crypto::Zeroizing::new(key),
    })
}
