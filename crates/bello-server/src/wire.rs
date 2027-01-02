// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The server-visible parts of the wire format: log entry headers, wraps,
//! access operations and envelope headers, with the hashes and ids the
//! server computes over them.
//!
//! Nothing here touches encrypted bodies or ciphertexts: the server carries
//! them as opaque bytes and checks only their SHA-256 against the signed
//! header.
//!
//! The envelope header and log header types overlap with what encryption
//! chunks 4 and 5 define for clients. They are kept here, minimal and
//! server-side only, until those chunks land; then they should move to one
//! shared crate.

use sha2::{Digest, Sha256};

use crate::cbor::{self, DecodeError, Value, Writer};

/// A 16-byte key id (wire format section 2.2).
pub type KeyId = [u8; 16];
/// A device id: the key id of a device's content signing key.
pub type DeviceId = KeyId;
/// A 32-byte hash.
pub type Hash32 = [u8; 32];
/// A 16-byte space id.
pub type SpaceId = [u8; 16];
/// A 16-byte document id.
pub type DocumentId = [u8; 16];

/// The only suite defined.
pub const SUITE: u64 = 1;
/// Maximum encoded `LogEntry` (section 1.6).
pub const MAX_LOG_ENTRY: usize = 262_144;
/// Maximum wraps in one entry.
pub const MAX_WRAPS: usize = 200;
/// Maximum access operations in one entry.
pub const MAX_OPS: usize = 64;
/// Maximum inner operations in one `propose`.
pub const MAX_INNER_OPS: usize = 16;
/// Maximum encoded `Envelope`.
pub const MAX_ENVELOPE: usize = 4_194_304;
/// Maximum publish counter.
pub const MAX_PUBLISH_COUNTER: u64 = 1 << 53;
/// HPKE `enc` length for X-Wing.
pub const WRAP_ENC_LEN: usize = 1120;
/// HPKE ciphertext of a 32-byte epoch key.
pub const WRAP_CT_LEN: usize = 48;
/// Ed25519 typed key algorithm.
pub const ALG_ED25519: u16 = 1;

/// Why a structure was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Breaks the CBOR profile or the structure's schema.
    Malformed(&'static str),
    /// A suite or version this server doesn't support.
    Unsupported,
    /// Larger than the structure's size limit.
    TooLarge,
}

impl From<DecodeError> for WireError {
    fn from(e: DecodeError) -> Self {
        WireError::Malformed(e.0)
    }
}

/// SHA-256.
pub fn sha256(data: &[u8]) -> Hash32 {
    Sha256::digest(data).into()
}

fn labelled(label: &str, parts: &[&[u8]]) -> Hash32 {
    let mut h = Sha256::new();
    h.update(label.as_bytes());
    h.update([0u8]);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// `key_id = H("bello/key-id/v1" || 0x00 || u16(alg) || key)[0..16]`.
pub fn key_id(alg: u16, key: &[u8]) -> KeyId {
    let h = labelled("bello/key-id/v1", &[&alg.to_be_bytes(), key]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&h[..16]);
    id
}

/// Key id of an Ed25519 public key.
pub fn ed25519_key_id(key: &[u8; 32]) -> KeyId {
    key_id(ALG_ED25519, key)
}

/// `entry_hash = H("bello/log-entry/v1" || 0x00 || header_bytes)`.
pub fn entry_hash(header_bytes: &[u8]) -> Hash32 {
    labelled("bello/log-entry/v1", &[header_bytes])
}

/// `wraps_hash = H("bello/wraps/v1" || 0x00 || wraps_bytes)`.
pub fn wraps_hash(wraps_bytes: &[u8]) -> Hash32 {
    labelled("bello/wraps/v1", &[wraps_bytes])
}

/// An access list flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Flag {
    /// 1: admin.
    Admin,
    /// 2: member.
    Member,
    /// 3: device-only member.
    Device,
    /// 4: recovery key.
    Recovery,
}

impl Flag {
    /// The flag's wire value.
    pub fn code(self) -> u64 {
        match self {
            Flag::Admin => 1,
            Flag::Member => 2,
            Flag::Device => 3,
            Flag::Recovery => 4,
        }
    }

    /// Parses a wire value.
    pub fn from_code(code: u64) -> Result<Self, WireError> {
        Ok(match code {
            1 => Flag::Admin,
            2 => Flag::Member,
            3 => Flag::Device,
            4 => Flag::Recovery,
            _ => return Err(WireError::Malformed("unknown flag")),
        })
    }
}

/// Decodes a `TypedKey` in a field that must hold an Ed25519 key. The key
/// must be the canonical encoding of a point in the prime-order subgroup
/// (wire format section 2.1): this is a decoding rule, so it also covers
/// `add` ops inside a `propose`, which are otherwise checked only when
/// executed.
pub fn decode_signing_key(v: Value) -> Result<[u8; 32], WireError> {
    let mut items = v.into_array_n(2)?.into_iter();
    let alg = items.next().unwrap_or(Value::Null).into_uint()?;
    let key = items.next().unwrap_or(Value::Null).into_bytes()?;
    match alg {
        1 => {
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| WireError::Malformed("key length does not match alg"))?;
            if bello_crypto::sign::VerifyingKey::from_bytes(&key).is_err() {
                return Err(WireError::Malformed("invalid Ed25519 key"));
            }
            Ok(key)
        }
        2 => Err(WireError::Malformed("signing key field requires alg 1")),
        _ => Err(WireError::Malformed("unknown key algorithm")),
    }
}

/// Encodes an Ed25519 `TypedKey`.
pub fn signing_key_value(key: &[u8; 32]) -> Value {
    Value::Array(vec![
        Value::Uint(u64::from(ALG_ED25519)),
        Value::Bytes(key.to_vec()),
    ])
}

/// `[seq, entry_hash]` of the entry holding a proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProposalRef {
    /// Log position of the proposing entry.
    pub seq: u64,
    /// Entry hash of the proposing entry.
    pub hash: Hash32,
}

impl ProposalRef {
    fn decode(v: Value) -> Result<Self, WireError> {
        let mut items = v.into_array_n(2)?.into_iter();
        let seq = next(&mut items)?.into_uint()?;
        let hash = next(&mut items)?.into_array_bytes()?;
        Ok(Self { seq, hash })
    }

    /// The wire encoding.
    pub fn to_value(&self) -> Value {
        Value::Array(vec![
            Value::Uint(self.seq),
            Value::Bytes(self.hash.to_vec()),
        ])
    }
}

/// `add`: a new key on the access list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddOp {
    /// Content signing key (Ed25519). Its key id is the device id.
    pub content: [u8; 32],
    /// Log signing key (Ed25519), for flags admin and member.
    pub log: Option<[u8; 32]>,
    /// The new key's flag.
    pub flag: Flag,
}

impl AddOp {
    /// The device id the new key will have.
    pub fn device_id(&self) -> DeviceId {
        ed25519_key_id(&self.content)
    }
}

/// An operation that may appear inside a `propose`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InnerOp {
    /// `[1, content, log, flag]`.
    Add(AddOp),
    /// `[2, device-id]`.
    Remove(DeviceId),
    /// `[3, device-id, flag]`, flags admin or member only.
    SetFlag(DeviceId, Flag),
    /// `[7]`, only inside a `propose`.
    DeleteSpace,
}

/// An access operation in a log header (wire format section 5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessOp {
    /// `add`.
    Add(AddOp),
    /// `remove`.
    Remove(DeviceId),
    /// `set-flag`.
    SetFlag(DeviceId, Flag),
    /// `propose`.
    Propose(Vec<InnerOp>),
    /// `cancel`.
    Cancel(ProposalRef),
    /// `execute`.
    Execute(ProposalRef),
}

fn next(items: &mut impl Iterator<Item = Value>) -> Result<Value, WireError> {
    items.next().ok_or(WireError::Malformed(
        "array with the wrong number of elements",
    ))
}

fn decode_add(mut items: std::vec::IntoIter<Value>) -> Result<AddOp, WireError> {
    let content = decode_signing_key(next(&mut items)?)?;
    let log = match next(&mut items)? {
        Value::Null => None,
        v => Some(decode_signing_key(v)?),
    };
    let flag = Flag::from_code(next(&mut items)?.into_uint()?)?;
    Ok(AddOp { content, log, flag })
}

fn decode_set_flag(mut items: std::vec::IntoIter<Value>) -> Result<(DeviceId, Flag), WireError> {
    let device = next(&mut items)?.into_array_bytes()?;
    let flag = Flag::from_code(next(&mut items)?.into_uint()?)?;
    if !matches!(flag, Flag::Admin | Flag::Member) {
        return Err(WireError::Malformed("set-flag allows flags 1 and 2 only"));
    }
    Ok((device, flag))
}

/// Splits an op array into its code and fields, checking the element count
/// for that code.
fn op_fields(v: Value) -> Result<(u64, std::vec::IntoIter<Value>), WireError> {
    let items = v.into_array()?;
    let code = items
        .first()
        .cloned()
        .ok_or(WireError::Malformed("empty access operation"))?
        .into_uint()?;
    let expected = match code {
        1 => 4,
        2 | 5 | 6 => 2,
        3 => 3,
        4 => 2,
        7 => 1,
        _ => return Err(WireError::Malformed("unknown access operation")),
    };
    if items.len() != expected {
        return Err(WireError::Malformed(
            "array with the wrong number of elements",
        ));
    }
    let mut it = items.into_iter();
    it.next();
    Ok((code, it))
}

fn decode_inner(v: Value) -> Result<InnerOp, WireError> {
    let (code, mut items) = op_fields(v)?;
    Ok(match code {
        1 => InnerOp::Add(decode_add(items)?),
        2 => InnerOp::Remove(next(&mut items)?.into_array_bytes()?),
        3 => {
            let (d, f) = decode_set_flag(items)?;
            InnerOp::SetFlag(d, f)
        }
        7 => InnerOp::DeleteSpace,
        _ => return Err(WireError::Malformed("operation not allowed inside propose")),
    })
}

impl AccessOp {
    fn decode(v: Value) -> Result<Self, WireError> {
        let (code, mut items) = op_fields(v)?;
        Ok(match code {
            1 => AccessOp::Add(decode_add(items)?),
            2 => AccessOp::Remove(next(&mut items)?.into_array_bytes()?),
            3 => {
                let (d, f) = decode_set_flag(items)?;
                AccessOp::SetFlag(d, f)
            }
            4 => {
                let inner = next(&mut items)?.into_array()?;
                if inner.is_empty() {
                    return Err(WireError::Malformed("empty list"));
                }
                if inner.len() > MAX_INNER_OPS {
                    return Err(WireError::Malformed("too many inner operations"));
                }
                AccessOp::Propose(
                    inner
                        .into_iter()
                        .map(decode_inner)
                        .collect::<Result<_, _>>()?,
                )
            }
            5 => AccessOp::Cancel(ProposalRef::decode(next(&mut items)?)?),
            6 => AccessOp::Execute(ProposalRef::decode(next(&mut items)?)?),
            _ => return Err(WireError::Malformed("delete-space only inside propose")),
        })
    }
}

fn add_value(a: &AddOp) -> Vec<Value> {
    vec![
        Value::Uint(1),
        signing_key_value(&a.content),
        a.log.as_ref().map_or(Value::Null, signing_key_value),
        Value::Uint(a.flag.code()),
    ]
}

impl InnerOp {
    /// The wire encoding.
    pub fn to_value(&self) -> Value {
        Value::Array(match self {
            InnerOp::Add(a) => add_value(a),
            InnerOp::Remove(d) => vec![Value::Uint(2), Value::Bytes(d.to_vec())],
            InnerOp::SetFlag(d, f) => vec![
                Value::Uint(3),
                Value::Bytes(d.to_vec()),
                Value::Uint(f.code()),
            ],
            InnerOp::DeleteSpace => vec![Value::Uint(7)],
        })
    }

    /// Decodes an inner operation.
    pub fn from_value(v: Value) -> Result<Self, WireError> {
        decode_inner(v)
    }
}

impl AccessOp {
    /// The wire encoding.
    pub fn to_value(&self) -> Value {
        Value::Array(match self {
            AccessOp::Add(a) => add_value(a),
            AccessOp::Remove(d) => vec![Value::Uint(2), Value::Bytes(d.to_vec())],
            AccessOp::SetFlag(d, f) => vec![
                Value::Uint(3),
                Value::Bytes(d.to_vec()),
                Value::Uint(f.code()),
            ],
            AccessOp::Propose(inner) => vec![
                Value::Uint(4),
                Value::Array(inner.iter().map(InnerOp::to_value).collect()),
            ],
            AccessOp::Cancel(r) => vec![Value::Uint(5), r.to_value()],
            AccessOp::Execute(r) => vec![Value::Uint(6), r.to_value()],
        })
    }
}

/// A decoded `LogHeader` (wire format section 5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogHeader {
    /// Field 2.
    pub space_id: SpaceId,
    /// Field 3.
    pub seq: u64,
    /// Field 4.
    pub prev_hash: Hash32,
    /// Field 5: log signing key id, or the recovery device id.
    pub signer: KeyId,
    /// Field 6.
    pub body_epoch: u64,
    /// Field 7.
    pub epoch_key_id: Hash32,
    /// Field 8.
    pub new_epoch: bool,
    /// Field 9.
    pub body_nonce: [u8; 24],
    /// Field 10: SHA-256 of the body ciphertext.
    pub body_hash: Hash32,
    /// Field 11.
    pub wraps_hash: Option<Hash32>,
    /// Field 12, empty when absent.
    pub ops: Vec<AccessOp>,
}

impl LogHeader {
    /// Decodes `header_bytes` strictly.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut m = cbor::decode(bytes)?.into_map()?;
        if m.required(1)?.into_uint()? != SUITE {
            return Err(WireError::Unsupported);
        }
        let space_id = m.required(2)?.into_array_bytes()?;
        let seq = m.required(3)?.into_uint()?;
        let prev_hash = m.required(4)?.into_array_bytes()?;
        let signer = m.required(5)?.into_array_bytes()?;
        let body_epoch = m.required(6)?.into_uint()?;
        let epoch_key_id = m.required(7)?.into_array_bytes()?;
        let new_epoch = m.required(8)?.into_bool()?;
        let body_nonce = m.required(9)?.into_array_bytes()?;
        let body_hash = m.required(10)?.into_array_bytes()?;
        let wraps_hash = m.optional(11).map(Value::into_array_bytes).transpose()?;
        let ops = match m.optional(12) {
            None => Vec::new(),
            Some(v) => {
                let items = v.into_array()?;
                if items.is_empty() {
                    return Err(WireError::Malformed("empty list"));
                }
                if items.len() > MAX_OPS {
                    return Err(WireError::Malformed("too many access operations"));
                }
                let ops: Vec<AccessOp> = items
                    .into_iter()
                    .map(AccessOp::decode)
                    .collect::<Result<_, _>>()?;
                if ops
                    .iter()
                    .filter(|o| matches!(o, AccessOp::Propose(_)))
                    .count()
                    > 1
                {
                    return Err(WireError::Malformed("more than one propose"));
                }
                ops
            }
        };
        m.finish()?;
        Ok(Self {
            space_id,
            seq,
            prev_hash,
            signer,
            body_epoch,
            epoch_key_id,
            new_epoch,
            body_nonce,
            body_hash,
            wraps_hash,
            ops,
        })
    }

    /// The canonical encoding, `header_bytes`.
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = vec![
            (1, Value::Uint(SUITE)),
            (2, Value::Bytes(self.space_id.to_vec())),
            (3, Value::Uint(self.seq)),
            (4, Value::Bytes(self.prev_hash.to_vec())),
            (5, Value::Bytes(self.signer.to_vec())),
            (6, Value::Uint(self.body_epoch)),
            (7, Value::Bytes(self.epoch_key_id.to_vec())),
            (8, Value::Bool(self.new_epoch)),
            (9, Value::Bytes(self.body_nonce.to_vec())),
            (10, Value::Bytes(self.body_hash.to_vec())),
        ];
        if let Some(w) = self.wraps_hash {
            fields.push((11, Value::Bytes(w.to_vec())));
        }
        if !self.ops.is_empty() {
            fields.push((
                12,
                Value::Array(self.ops.iter().map(AccessOp::to_value).collect()),
            ));
        }
        cbor::encode(&Value::Map(fields))
    }
}

/// A decoded `LogEntry` (wire format section 5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    /// The exact header bytes as received.
    pub header_bytes: Vec<u8>,
    /// The decoded header.
    pub header: LogHeader,
    /// `bello/log/v1` signature over `H(header_bytes)`.
    pub signature: [u8; 64],
    /// Body ciphertext, opaque to the server.
    pub body: Vec<u8>,
    /// `enc(Wraps)`, opaque apart from its shape and hash.
    pub wraps_bytes: Option<Vec<u8>>,
}

impl LogEntry {
    /// Decodes a `LogEntry` that arrived as a nested item, checking the
    /// 256 KiB limit on its encoding.
    pub fn from_value(v: Value) -> Result<Self, WireError> {
        // Accepted encodings are canonical, so this is the received length.
        if cbor::encoded_len(&v) > MAX_LOG_ENTRY {
            return Err(WireError::TooLarge);
        }
        let mut items = v.into_array_n(4)?.into_iter();
        let header_bytes = next(&mut items)?.into_bytes()?;
        let signature = next(&mut items)?.into_array_bytes()?;
        let body = next(&mut items)?.into_bytes()?;
        let wraps_bytes = match next(&mut items)? {
            Value::Null => None,
            v => Some(v.into_bytes()?),
        };
        let header = LogHeader::decode(&header_bytes)?;
        if header.wraps_hash.is_some() != wraps_bytes.is_some() {
            return Err(WireError::Malformed(
                "wraps present if and only if header field 11 is",
            ));
        }
        if let Some(w) = &wraps_bytes {
            check_wraps(w)?;
        }
        Ok(Self {
            header_bytes,
            header,
            signature,
            body,
            wraps_bytes,
        })
    }

    /// Decodes a `LogEntry` from its encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() > MAX_LOG_ENTRY {
            return Err(WireError::TooLarge);
        }
        Self::from_value(cbor::decode(bytes)?)
    }

    /// The entry hash.
    pub fn hash(&self) -> Hash32 {
        entry_hash(&self.header_bytes)
    }

    /// Writes the `LogEntry` array.
    pub fn write(&self, w: &mut Writer) {
        w.array(4)
            .bytes(&self.header_bytes)
            .bytes(&self.signature)
            .bytes(&self.body);
        match &self.wraps_bytes {
            Some(b) => w.bytes(b),
            None => w.null(),
        };
    }

    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }
}

/// Checks that `wraps_bytes` is a non-empty list of at most 200 well-formed
/// wraps, sorted by recipient key id with no duplicates (section 5.3).
pub fn check_wraps(wraps_bytes: &[u8]) -> Result<(), WireError> {
    let items = cbor::decode(wraps_bytes)?.into_array()?;
    if items.is_empty() {
        return Err(WireError::Malformed("empty list"));
    }
    if items.len() > MAX_WRAPS {
        return Err(WireError::Malformed("too many wraps"));
    }
    let mut prev: Option<KeyId> = None;
    for item in items {
        let mut m = item.into_map()?;
        let recipient: KeyId = m.required(1)?.into_array_bytes()?;
        let _enc: [u8; WRAP_ENC_LEN] = m.required(2)?.into_array_bytes()?;
        let _ct: [u8; WRAP_CT_LEN] = m.required(3)?.into_array_bytes()?;
        m.finish()?;
        if let Some(p) = prev
            && recipient <= p
        {
            return Err(WireError::Malformed("wraps unsorted or duplicated"));
        }
        prev = Some(recipient);
    }
    Ok(())
}

/// The server-visible fields of an `EnvelopeHeader` (section 6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeHeader {
    /// Field 2: 1 change, 2 snapshot, 3 publish.
    pub kind: u64,
    /// Field 3.
    pub space_id: SpaceId,
    /// Field 4.
    pub document_id: DocumentId,
    /// Field 5.
    pub epoch: u64,
    /// Field 6.
    pub epoch_key_id: Hash32,
    /// Field 7: sender device id.
    pub sender: DeviceId,
    /// Field 8: device seq, from 1.
    pub device_seq: u64,
    /// Field 9.
    pub log_seq: u64,
    /// Field 10.
    pub log_hash: Hash32,
    /// Field 11.
    pub nonce: [u8; 24],
    /// Field 12, present iff kind 3.
    pub publish_counter: Option<u64>,
}

impl EnvelopeHeader {
    /// Decodes `header_bytes` strictly.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut m = cbor::decode(bytes)?.into_map()?;
        if m.required(1)?.into_uint()? != SUITE {
            return Err(WireError::Unsupported);
        }
        let kind = m.required(2)?.into_uint()?;
        if !(1..=3).contains(&kind) {
            return Err(WireError::Malformed("unknown envelope kind"));
        }
        let space_id = m.required(3)?.into_array_bytes()?;
        let document_id = m.required(4)?.into_array_bytes()?;
        let epoch = m.required(5)?.into_uint()?;
        let epoch_key_id = m.required(6)?.into_array_bytes()?;
        let sender = m.required(7)?.into_array_bytes()?;
        let device_seq = m.required(8)?.into_uint()?;
        if device_seq == 0 {
            return Err(WireError::Malformed("device seq starts at 1"));
        }
        let log_seq = m.required(9)?.into_uint()?;
        let log_hash = m.required(10)?.into_array_bytes()?;
        let nonce = m.required(11)?.into_array_bytes()?;
        let publish_counter = m.optional(12).map(Value::into_uint).transpose()?;
        m.finish()?;
        match (kind, publish_counter) {
            (3, Some(c)) if (1..=MAX_PUBLISH_COUNTER).contains(&c) => {}
            (3, Some(_)) => return Err(WireError::Malformed("publish counter out of range")),
            (3, None) => return Err(WireError::Malformed("publish counter missing")),
            (_, Some(_)) => return Err(WireError::Malformed("publish counter on non-publish")),
            (_, None) => {}
        }
        Ok(Self {
            kind,
            space_id,
            document_id,
            epoch,
            epoch_key_id,
            sender,
            device_seq,
            log_seq,
            log_hash,
            nonce,
            publish_counter,
        })
    }
}

/// A decoded `Envelope`: the opaque ciphertext with its header and
/// signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// The canonical encoding of the whole envelope, as stored and fetched.
    pub bytes: Vec<u8>,
    /// The exact header bytes.
    pub header_bytes: Vec<u8>,
    /// The decoded header.
    pub header: EnvelopeHeader,
    /// SHA-256 of the ciphertext, for the signature check.
    pub ciphertext_hash: Hash32,
    /// `bello/envelope/v1` signature.
    pub signature: [u8; 64],
}

impl Envelope {
    /// Decodes an envelope that arrived as a nested item, checking the
    /// 4 MiB limit on its encoding.
    pub fn from_value(v: Value) -> Result<Self, WireError> {
        if cbor::encoded_len(&v) > MAX_ENVELOPE {
            return Err(WireError::TooLarge);
        }
        let bytes = cbor::encode(&v);
        let mut items = v.into_array_n(3)?.into_iter();
        let header_bytes = next(&mut items)?.into_bytes()?;
        let ciphertext = next(&mut items)?.into_bytes()?;
        let signature = next(&mut items)?.into_array_bytes()?;
        let header = EnvelopeHeader::decode(&header_bytes)?;
        Ok(Self {
            bytes,
            header_bytes,
            header,
            ciphertext_hash: sha256(&ciphertext),
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Worked example 16.2 of the wire format.
    #[test]
    fn key_id_matches_worked_example() {
        let key: [u8; 32] = h("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .try_into()
            .unwrap();
        assert_eq!(
            ed25519_key_id(&key).to_vec(),
            h("82905c226dba1e5a368688bbbee13f32")
        );
    }

    /// Worked example 16.4: the envelope header decodes and re-encodes to
    /// the same 164 bytes.
    #[test]
    fn envelope_header_matches_worked_example() {
        // Built exactly as the appendix lays it out.
        let mut bytes = h("ac01010203");
        bytes.extend(h("0350000102030405060708090a0b0c0d0e0f"));
        bytes.extend(h("0450d0000000000000000000000000000000"));
        bytes.extend(h("0500"));
        bytes.extend(h("065820"));
        bytes.extend([0u8; 32]);
        bytes.extend(h("075082905c226dba1e5a368688bbbee13f32"));
        bytes.extend(h("08010905"));
        bytes.extend(h("0a5820"));
        bytes.extend([0u8; 32]);
        bytes.extend(h("0b5818"));
        bytes.extend([0u8; 24]);
        bytes.extend(h("0c01"));
        assert_eq!(bytes.len(), 164);
        let header = EnvelopeHeader::decode(&bytes).unwrap();
        assert_eq!(header.kind, 3);
        assert_eq!(header.publish_counter, Some(1));
        assert_eq!(header.log_seq, 5);
        assert_eq!(
            header.sender.to_vec(),
            h("82905c226dba1e5a368688bbbee13f32")
        );
    }

    fn header() -> LogHeader {
        LogHeader {
            space_id: [1; 16],
            seq: 3,
            prev_hash: [2; 32],
            signer: [3; 16],
            body_epoch: 0,
            epoch_key_id: [4; 32],
            new_epoch: false,
            body_nonce: [5; 24],
            body_hash: [6; 32],
            wraps_hash: None,
            ops: vec![
                AccessOp::Remove([7; 16]),
                AccessOp::Propose(vec![InnerOp::DeleteSpace]),
            ],
        }
    }

    #[test]
    fn log_header_round_trips() {
        let h = header();
        assert_eq!(LogHeader::decode(&h.encode()).unwrap(), h);
    }

    #[test]
    fn log_header_refuses_bad_shapes() {
        let mut two_proposes = header();
        two_proposes
            .ops
            .push(AccessOp::Propose(vec![InnerOp::DeleteSpace]));
        assert_eq!(
            LogHeader::decode(&two_proposes.encode()),
            Err(WireError::Malformed("more than one propose"))
        );

        let mut too_many = header();
        too_many.ops = vec![AccessOp::Remove([9; 16]); MAX_OPS + 1];
        assert_eq!(
            LogHeader::decode(&too_many.encode()),
            Err(WireError::Malformed("too many access operations"))
        );

        // A top-level delete-space.
        let mut v = cbor::decode(&header().encode()).unwrap();
        if let Value::Map(ref mut fields) = v {
            fields.retain(|(k, _)| *k != 12);
            fields.push((12, Value::Array(vec![Value::Array(vec![Value::Uint(7)])])));
        }
        assert_eq!(
            LogHeader::decode(&cbor::encode(&v)),
            Err(WireError::Malformed("delete-space only inside propose"))
        );

        // Suite 2.
        let mut v = cbor::decode(&header().encode()).unwrap();
        if let Value::Map(ref mut fields) = v {
            fields[0].1 = Value::Uint(2);
        }
        assert_eq!(
            LogHeader::decode(&cbor::encode(&v)),
            Err(WireError::Unsupported)
        );

        // An unknown field.
        let mut v = cbor::decode(&header().encode()).unwrap();
        if let Value::Map(ref mut fields) = v {
            fields.push((13, Value::Uint(0)));
        }
        assert_eq!(
            LogHeader::decode(&cbor::encode(&v)),
            Err(WireError::Malformed("unknown map key"))
        );
    }

    /// A key that isn't a valid prime-order point is refused when the
    /// header is decoded, even inside a `propose`, where permissions and
    /// targets wait until execution.
    #[test]
    fn invalid_keys_are_refused_at_decode_even_inside_propose() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let valid = bello_crypto::sign::SigningKey::generate()
            .unwrap()
            .verifying_key()
            .to_bytes();
        let add = |content: [u8; 32]| AddOp {
            content,
            log: None,
            flag: Flag::Device,
        };
        let mut h = header();
        h.ops = vec![AccessOp::Propose(vec![InnerOp::Add(add(valid))])];
        assert!(LogHeader::decode(&h.encode()).is_ok());
        h.ops = vec![AccessOp::Propose(vec![InnerOp::Add(add(identity))])];
        assert_eq!(
            LogHeader::decode(&h.encode()),
            Err(WireError::Malformed("invalid Ed25519 key"))
        );
        h.ops = vec![AccessOp::Add(add(identity))];
        assert!(LogHeader::decode(&h.encode()).is_err());
        // A non-canonical encoding (y = p) of a valid-looking point.
        let mut non_canonical = [0xffu8; 32];
        non_canonical[0] = 0xed;
        non_canonical[31] = 0x7f;
        h.ops = vec![AccessOp::Propose(vec![InnerOp::Add(add(non_canonical))])];
        assert!(LogHeader::decode(&h.encode()).is_err());
    }

    #[test]
    fn set_flag_refuses_device_and_recovery() {
        let op = Value::Array(vec![
            Value::Uint(3),
            Value::Bytes(vec![0; 16]),
            Value::Uint(3),
        ]);
        assert!(AccessOp::decode(op).is_err());
    }

    #[test]
    fn signing_key_fields_require_alg_1() {
        let xwing = Value::Array(vec![Value::Uint(2), Value::Bytes(vec![0; 1216])]);
        assert!(decode_signing_key(xwing).is_err());
        let short = Value::Array(vec![Value::Uint(1), Value::Bytes(vec![0; 31])]);
        assert!(decode_signing_key(short).is_err());
        let reserved = Value::Array(vec![Value::Uint(3), Value::Bytes(vec![0; 32])]);
        assert!(decode_signing_key(reserved).is_err());
    }

    fn wrap(recipient: u8) -> Value {
        Value::Map(vec![
            (1, Value::Bytes(vec![recipient; 16])),
            (2, Value::Bytes(vec![0; WRAP_ENC_LEN])),
            (3, Value::Bytes(vec![0; WRAP_CT_LEN])),
        ])
    }

    #[test]
    fn wraps_must_be_sorted_unique_and_bounded() {
        let ok = cbor::encode(&Value::Array(vec![wrap(1), wrap(2)]));
        assert!(check_wraps(&ok).is_ok());
        let unsorted = cbor::encode(&Value::Array(vec![wrap(2), wrap(1)]));
        assert!(check_wraps(&unsorted).is_err());
        let duplicate = cbor::encode(&Value::Array(vec![wrap(1), wrap(1)]));
        assert!(check_wraps(&duplicate).is_err());
        let empty = cbor::encode(&Value::Array(vec![]));
        assert!(check_wraps(&empty).is_err());
        let too_many: Vec<Value> = (0..=MAX_WRAPS as u16)
            .map(|i| {
                let mut id = vec![0u8; 16];
                id[..2].copy_from_slice(&i.to_be_bytes());
                Value::Map(vec![
                    (1, Value::Bytes(id)),
                    (2, Value::Bytes(vec![0; WRAP_ENC_LEN])),
                    (3, Value::Bytes(vec![0; WRAP_CT_LEN])),
                ])
            })
            .collect();
        assert_eq!(
            check_wraps(&cbor::encode(&Value::Array(too_many))),
            Err(WireError::Malformed("too many wraps"))
        );
    }

    #[test]
    fn publish_counter_present_iff_publish() {
        let base = |kind: u64, counter: Option<u64>| {
            let mut f = vec![
                (1, Value::Uint(1)),
                (2, Value::Uint(kind)),
                (3, Value::Bytes(vec![0; 16])),
                (4, Value::Bytes(vec![0; 16])),
                (5, Value::Uint(0)),
                (6, Value::Bytes(vec![0; 32])),
                (7, Value::Bytes(vec![0; 16])),
                (8, Value::Uint(1)),
                (9, Value::Uint(0)),
                (10, Value::Bytes(vec![0; 32])),
                (11, Value::Bytes(vec![0; 24])),
            ];
            if let Some(c) = counter {
                f.push((12, Value::Uint(c)));
            }
            EnvelopeHeader::decode(&cbor::encode(&Value::Map(f)))
        };
        assert!(base(1, None).is_ok());
        assert!(base(3, Some(1)).is_ok());
        assert!(base(3, Some(MAX_PUBLISH_COUNTER)).is_ok());
        assert!(base(3, Some(MAX_PUBLISH_COUNTER + 1)).is_err());
        assert!(base(3, Some(0)).is_err());
        assert!(base(3, None).is_err());
        assert!(base(1, Some(1)).is_err());
        assert!(base(4, None).is_err());
    }
}
