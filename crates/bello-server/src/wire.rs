// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The server-visible parts of the wire format: log entry headers, wraps and
//! access operations, with the hashes and ids the server computes over them,
//! and envelope decoding.
//!
//! Nothing here touches encrypted bodies or ciphertexts: the server carries
//! them as opaque bytes and checks only their SHA-256 against the signed
//! header.
//!
//! The CBOR profile is `bello-cbor`'s, the hashes and key ids are
//! `bello-crypto::hash`'s, and envelopes are decoded by `bello-envelope`'s
//! keyless [`Envelope::decode`], so the server and clients run the same code
//! on all of it. The log types ([`LogHeader`], [`AccessOp`], [`LogEntry`],
//! [`check_wraps`]) depend only on those crates, so the membership log crate
//! (encryption chunk 5) can lift them as they are.

use bello_cbor::{Decoder, Error as CborError, Limits, MAX_DEPTH, ShapeError, Value, Writer};
use bello_crypto::hash;
pub use bello_crypto::hash::{sha256, wraps_hash};
use bello_envelope::{DecodeError as EnvelopeDecodeError, Envelope};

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
pub const MAX_ENVELOPE: usize = bello_envelope::MAX_ENVELOPE_LEN;
/// Maximum publish counter.
pub const MAX_PUBLISH_COUNTER: u64 = bello_envelope::MAX_PUBLISH_COUNTER;
/// HPKE `enc` length for X-Wing.
pub const WRAP_ENC_LEN: usize = 1120;
/// HPKE ciphertext of a 32-byte epoch key.
pub const WRAP_CT_LEN: usize = 48;
/// Ed25519 typed key algorithm.
pub const ALG_ED25519: u16 = 1;

/// The item budget for anything a client sends, decoded as a tree: a frame,
/// and the log header inside it. The largest legitimate one, a header with
/// 64 access ops, has under 1000 items.
pub const CLIENT_LIMITS: Limits = Limits {
    max_items: 4096,
    max_depth: MAX_DEPTH,
};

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

impl From<CborError> for WireError {
    fn from(e: CborError) -> Self {
        WireError::Malformed(e.code())
    }
}

impl From<ShapeError> for WireError {
    fn from(e: ShapeError) -> Self {
        WireError::Malformed(e.code())
    }
}

/// Envelope decode errors keep the statuses the server has always given
/// them: too large, unsupported suite, and malformed for everything else.
/// A function rather than a `From` impl, so [`WireError`] can move to a
/// shared crate without it.
fn envelope_error(e: EnvelopeDecodeError) -> WireError {
    match e {
        EnvelopeDecodeError::TooLarge => WireError::TooLarge,
        EnvelopeDecodeError::UnsupportedSuite(_) => WireError::Unsupported,
        e => WireError::Malformed(e.code()),
    }
}

impl core::fmt::Display for WireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            WireError::Malformed(reason) => write!(f, "malformed: {reason}"),
            WireError::Unsupported => f.write_str("unsupported suite or version"),
            WireError::TooLarge => f.write_str("too large"),
        }
    }
}

impl std::error::Error for WireError {}

/// Key id (`bello/key-id/v1`) of an Ed25519 public key. A device id is the
/// key id of the device's content signing key.
pub fn ed25519_key_id(key: &[u8; 32]) -> KeyId {
    hash::key_id_ed25519_bytes(key).0
}

/// Entry hash (`bello/log-entry/v1`) over `header_bytes` as carried.
pub fn entry_hash(header_bytes: &[u8]) -> Hash32 {
    hash::log_entry_hash(header_bytes).0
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

/// Writes an Ed25519 `TypedKey`, as [`signing_key_value`] encodes it.
pub fn write_signing_key(w: &mut Writer, key: &[u8; 32]) {
    w.array(2).uint(u64::from(ALG_ED25519)).bytes(key);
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
        let hash = next(&mut items)?.into_fixed()?;
        Ok(Self { seq, hash })
    }

    /// The wire encoding.
    pub fn to_value(&self) -> Value {
        Value::Array(vec![
            Value::Uint(self.seq),
            Value::Bytes(self.hash.to_vec()),
        ])
    }

    /// Writes the wire encoding.
    pub fn write(&self, w: &mut Writer) {
        w.array(2).uint(self.seq).bytes(&self.hash);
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
    let device = next(&mut items)?.into_fixed()?;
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
        2 => InnerOp::Remove(next(&mut items)?.into_fixed()?),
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
            2 => AccessOp::Remove(next(&mut items)?.into_fixed()?),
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
    /// Decodes `header_bytes` strictly, in the order of section 5.2, the
    /// same as for envelope headers (section 6.4): the suite, if the map's
    /// first key is 1 holding an unsigned integer, so a later suite is
    /// reported as unsupported whatever else the header contains; then the
    /// whole header under the CBOR profile within [`CLIENT_LIMITS`]; then
    /// unknown keys; then each field in key order.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut d = Decoder::new(bytes);
        if let Ok(1..) = d.map_len()
            && let (Ok(1), Ok(suite)) = (d.map_key(None), d.uint())
            && suite != SUITE
        {
            return Err(WireError::Unsupported);
        }
        let mut m = bello_cbor::decode_with_limits(bytes, CLIENT_LIMITS)?.into_map()?;
        m.only(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])?;
        if m.required(1)?.into_uint()? != SUITE {
            return Err(WireError::Unsupported);
        }
        let space_id = m.required(2)?.into_fixed()?;
        let seq = m.required(3)?.into_uint()?;
        let prev_hash = m.required(4)?.into_fixed()?;
        let signer = m.required(5)?.into_fixed()?;
        let body_epoch = m.required(6)?.into_uint()?;
        let epoch_key_id = m.required(7)?.into_fixed()?;
        let new_epoch = m.required(8)?.into_bool()?;
        let body_nonce = m.required(9)?.into_fixed()?;
        let body_hash = m.required(10)?.into_fixed()?;
        let wraps_hash = m.optional(11).map(Value::into_fixed).transpose()?;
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
        bello_cbor::encode(&Value::Map(fields)).expect("keys are ascending and nesting is shallow")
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
        if bello_cbor::encoded_len(&v) > MAX_LOG_ENTRY {
            return Err(WireError::TooLarge);
        }
        let mut items = v.into_array_n(4)?.into_iter();
        let header_bytes = next(&mut items)?.into_bytes()?;
        let signature = next(&mut items)?.into_fixed()?;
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
        Self::from_value(bello_cbor::decode_with_limits(bytes, CLIENT_LIMITS)?)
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
///
/// The shape is fixed, so it is read in place with the pull decoder: no
/// tree, and no copies of the 1120-byte encapsulations.
pub fn check_wraps(wraps_bytes: &[u8]) -> Result<(), WireError> {
    let mut d = Decoder::new(wraps_bytes);
    let count = d.array_len()?;
    if count == 0 {
        return Err(WireError::Malformed("empty list"));
    }
    if count > MAX_WRAPS {
        return Err(WireError::Malformed("too many wraps"));
    }
    let mut prev: Option<KeyId> = None;
    for _ in 0..count {
        // `{1: recipient key id, 2: enc, 3: ct}`, every field required.
        if d.map_len()? != 3 {
            return Err(WireError::Malformed("wrap fields"));
        }
        let mut recipient: KeyId = [0; 16];
        let mut last_key = None;
        for (key, len) in [(1, recipient.len()), (2, WRAP_ENC_LEN), (3, WRAP_CT_LEN)] {
            if d.map_key(last_key)? != key {
                return Err(WireError::Malformed("wrap fields"));
            }
            last_key = Some(key);
            let field = d.bytes()?;
            if field.len() != len {
                return Err(ShapeError::WrongLength.into());
            }
            if key == 1 {
                recipient.copy_from_slice(field);
            }
        }
        if let Some(p) = prev
            && recipient <= p
        {
            return Err(WireError::Malformed("wraps unsorted or duplicated"));
        }
        prev = Some(recipient);
    }
    d.finish()?;
    Ok(())
}

/// Decodes an `Envelope` (section 6.1) that arrived as a nested item, with
/// `bello-envelope`'s keyless decoder: the decoding half of the clients'
/// opening check 1, size limit and suite included. Accepted encodings are
/// canonical, so re-encoding the item gives exactly the bytes received. The
/// item is dropped once encoded, and the envelope keeps that encoding
/// without copying it again.
pub fn decode_envelope(v: Value) -> Result<Envelope, WireError> {
    // Checked before encoding, so an oversized item is never copied.
    if bello_cbor::encoded_len(&v) > MAX_ENVELOPE {
        return Err(WireError::TooLarge);
    }
    let bytes = bello_cbor::encode(&v)?;
    drop(v);
    Envelope::decode_vec(bytes).map_err(envelope_error)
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

    /// Worked example 16.4: the envelope header decodes (through
    /// `bello-envelope`, as the server decodes every envelope).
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
        let env = decode_envelope(envelope_value(bytes)).unwrap();
        let header = env.header();
        assert_eq!(header.kind.publish_counter(), Some(1));
        assert_eq!(header.log_position.seq, 5);
        assert_eq!(
            header.sender.0.to_vec(),
            h("82905c226dba1e5a368688bbbee13f32")
        );
    }

    /// `[header_bytes, ciphertext, signature]` with a dummy ciphertext and
    /// signature: decoding doesn't check the signature.
    fn envelope_value(header_bytes: Vec<u8>) -> Value {
        Value::Array(vec![
            Value::Bytes(header_bytes),
            Value::Bytes(vec![0; 17]),
            Value::Bytes(vec![0; 64]),
        ])
    }

    fn encode(v: &Value) -> Vec<u8> {
        bello_cbor::encode(v).unwrap()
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
        let mut v = bello_cbor::decode(&header().encode()).unwrap();
        if let Value::Map(ref mut fields) = v {
            fields.retain(|(k, _)| *k != 12);
            fields.push((12, Value::Array(vec![Value::Array(vec![Value::Uint(7)])])));
        }
        assert_eq!(
            LogHeader::decode(&bello_cbor::encode(&v).unwrap()),
            Err(WireError::Malformed("delete-space only inside propose"))
        );

        // Suite 2.
        let mut v = bello_cbor::decode(&header().encode()).unwrap();
        if let Value::Map(ref mut fields) = v {
            fields[0].1 = Value::Uint(2);
        }
        assert_eq!(
            LogHeader::decode(&bello_cbor::encode(&v).unwrap()),
            Err(WireError::Unsupported)
        );

        // The suite is read first: a later suite is unsupported even if the
        // rest of the header is broken or followed by other bytes.
        let mut suite2 = bello_cbor::decode(&header().encode()).unwrap();
        if let Value::Map(ref mut fields) = suite2 {
            fields[0].1 = Value::Uint(2);
        }
        let suite2 = bello_cbor::encode(&suite2).unwrap();
        let mut broken = suite2.clone();
        broken[4] = 0xff; // a break byte where field 2's value starts
        for bytes in [[&suite2[..], &[0x00]].concat(), broken] {
            assert_eq!(LogHeader::decode(&bytes), Err(WireError::Unsupported));
        }
        // The map head itself must fit the input, as for any map.
        assert_eq!(
            LogHeader::decode(&[0xa2, 0x01, 0x02]),
            Err(WireError::Malformed("truncated"))
        );
        // But only when key 1 comes first: a key 0 before suite 2 is an
        // unknown key, whatever the suite.
        let mut v = bello_cbor::decode(&suite2).unwrap();
        if let Value::Map(ref mut fields) = v {
            fields.insert(0, (0, Value::Uint(0)));
        }
        assert_eq!(
            LogHeader::decode(&bello_cbor::encode(&v).unwrap()),
            Err(WireError::Malformed("unknown-key"))
        );

        // An unknown field.
        let mut v = bello_cbor::decode(&header().encode()).unwrap();
        if let Value::Map(ref mut fields) = v {
            fields.push((13, Value::Uint(0)));
        }
        assert_eq!(
            LogHeader::decode(&bello_cbor::encode(&v).unwrap()),
            Err(WireError::Malformed("unknown-key"))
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
        let ok = encode(&Value::Array(vec![wrap(1), wrap(2)]));
        assert!(check_wraps(&ok).is_ok());
        let unsorted = encode(&Value::Array(vec![wrap(2), wrap(1)]));
        assert!(check_wraps(&unsorted).is_err());
        let duplicate = encode(&Value::Array(vec![wrap(1), wrap(1)]));
        assert!(check_wraps(&duplicate).is_err());
        let empty = encode(&Value::Array(vec![]));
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
            check_wraps(&encode(&Value::Array(too_many))),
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
            decode_envelope(envelope_value(encode(&Value::Map(f))))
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

    /// Envelope decode errors map to the statuses the server has always
    /// given them.
    #[test]
    fn envelope_decode_errors_keep_their_statuses() {
        let header = |suite: u64| {
            encode(&Value::Map(vec![
                (1, Value::Uint(suite)),
                (2, Value::Uint(1)),
                (3, Value::Bytes(vec![0; 16])),
                (4, Value::Bytes(vec![0; 16])),
                (5, Value::Uint(0)),
                (6, Value::Bytes(vec![0; 32])),
                (7, Value::Bytes(vec![0; 16])),
                (8, Value::Uint(1)),
                (9, Value::Uint(0)),
                (10, Value::Bytes(vec![0; 32])),
                (11, Value::Bytes(vec![0; 24])),
            ]))
        };
        assert!(decode_envelope(envelope_value(header(1))).is_ok());
        assert_eq!(
            decode_envelope(envelope_value(header(2))),
            Err(WireError::Unsupported)
        );
        // The suite is read first (section 6.4): a header starting with
        // suite 2 is unsupported even if the rest is broken or followed by
        // other bytes.
        let mut broken = header(2);
        broken[4] = 0xff; // a break byte as the kind
        for bytes in [[header(2), vec![0x00]].concat(), broken] {
            assert_eq!(
                decode_envelope(envelope_value(bytes)),
                Err(WireError::Unsupported)
            );
        }
        // A key 0 before suite 2 is malformed: the suite is only read first
        // when key 1 comes first.
        let mut key0 = vec![0xac, 0x00, 0x00];
        key0.extend_from_slice(&header(2)[1..]);
        assert!(matches!(
            decode_envelope(envelope_value(key0)),
            Err(WireError::Malformed(_))
        ));
        let big = Value::Array(vec![
            Value::Bytes(header(1)),
            Value::Bytes(vec![0; MAX_ENVELOPE]),
            Value::Bytes(vec![0; 64]),
        ]);
        assert_eq!(decode_envelope(big), Err(WireError::TooLarge));
        for bad in [
            Value::Uint(1),
            Value::Array(vec![Value::Bytes(header(1)), Value::Bytes(vec![])]),
            Value::Array(vec![
                Value::Bytes(header(1)),
                Value::Bytes(vec![]),
                Value::Bytes(vec![0; 63]),
            ]),
            envelope_value(vec![0xa0]),
            envelope_value(vec![0x18]),
        ] {
            assert!(
                matches!(decode_envelope(bad.clone()), Err(WireError::Malformed(_))),
                "{bad:?}"
            );
        }
    }
}
