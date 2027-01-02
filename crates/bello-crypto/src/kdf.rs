// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! HKDF-SHA256 (RFC 5869) with the design's label registry.
//!
//! There is one function per row of the registry in
//! `docs/design/encryption.md`, with typed inputs and a typed output, so
//! callers can't supply a label, swap a salt for an info field or get an
//! encoding wrong. For every derivation `info` is `label || 0x00 || fields`,
//! integers are big-endian and fixed width, and an empty salt means HKDF's
//! default (32 zero bytes).
//!
//! | Label | IKM | Salt | Info fields | Output |
//! | --- | --- | --- | --- | --- |
//! | `bello/content/v1` | epoch key | space id | document id, kind (u8), epoch (u64) | [`content_key`] |
//! | `bello/log-body/v1` | epoch key | space id | epoch (u64) | [`log_body_key`] |
//! | `bello/epoch-commit/v1` | epoch key | space id | epoch (u64) | [`epoch_key_id`] |
//! | `bello/wrap-seed/v1` | epoch key | space id | log seq (u64), prev hash, epoch (u64), recipient key id | the X-Wing encapsulation seed of an epoch-key wrap, used inside [`crate::hpke::wrap_epoch_key`] |
//! | `bello/pairing/pake/v1` | PAKE session key | empty | PAKE transcript hash | [`pairing_psk`] |
//! | `bello/invite/id/v1` | invitation secret | empty | none | [`invitation_mailbox_id`] |
//! | `bello/invite/a2t/v1` | invitation secret | empty | none | [`invitation_admin_to_invitee_key`] |
//! | `bello/invite/t2a/v1` | invitation secret | empty | none | [`invitation_invitee_to_admin_key`] |
//! | `bello/sas/v1` | invitation transcript hash | empty | none | [`safety_code`] |
//! | `bello/recovery/sign/v1` | recovery seed | space id | none | [`recovery_signing_key`] |
//! | `bello/recovery/kem/v1` | recovery seed | space id | none | [`recovery_kem_key`] |
//! | `bello/local/v1` | local storage key | empty | table id (u16), record id | [`local_record_key`] |
//! | `bello/local-index/v1` | local storage key | empty | table id (u16), role (u8), natural key | [`local_index`] |

use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::aead::AeadKey;
use crate::hpke::{HpkePsk, KemPrivateKey};
use crate::secret::secret_type;
use crate::sign::SigningKey;
use crate::{DocumentId, EnvelopeKind, Error, SpaceId};

/// The registry's labels. Private, so callers can't derive under a label
/// other than through the typed functions below.
#[derive(Clone, Copy, Debug)]
enum Label {
    Content,
    LogBody,
    EpochCommit,
    WrapSeed,
    PairingPake,
    InviteId,
    InviteAdminToInvitee,
    InviteInviteeToAdmin,
    SafetyCode,
    RecoverySign,
    RecoveryKem,
    Local,
    LocalIndex,
}

impl Label {
    fn as_str(self) -> &'static str {
        match self {
            Label::Content => "bello/content/v1",
            Label::LogBody => "bello/log-body/v1",
            Label::EpochCommit => "bello/epoch-commit/v1",
            Label::WrapSeed => "bello/wrap-seed/v1",
            Label::PairingPake => "bello/pairing/pake/v1",
            Label::InviteId => "bello/invite/id/v1",
            Label::InviteAdminToInvitee => "bello/invite/a2t/v1",
            Label::InviteInviteeToAdmin => "bello/invite/t2a/v1",
            Label::SafetyCode => "bello/sas/v1",
            Label::RecoverySign => "bello/recovery/sign/v1",
            Label::RecoveryKem => "bello/recovery/kem/v1",
            Label::Local => "bello/local/v1",
            Label::LocalIndex => "bello/local-index/v1",
        }
    }
}

/// Every registry label, so tests elsewhere in the crate can check that no
/// label is used for two purposes.
#[cfg(test)]
pub(crate) fn registry_labels() -> Vec<&'static str> {
    [
        Label::Content,
        Label::LogBody,
        Label::EpochCommit,
        Label::WrapSeed,
        Label::PairingPake,
        Label::InviteId,
        Label::InviteAdminToInvitee,
        Label::InviteInviteeToAdmin,
        Label::SafetyCode,
        Label::RecoverySign,
        Label::RecoveryKem,
        Label::Local,
        Label::LocalIndex,
    ]
    .into_iter()
    .map(Label::as_str)
    .collect()
}

/// HKDF-SHA256 with `info` given as parts that are concatenated.
fn hkdf_sha256(salt: Option<&[u8]>, ikm: &[u8], info: &[&[u8]], okm: &mut [u8]) {
    Hkdf::<Sha256>::new(salt, ikm)
        .expand_multi_info(info, okm)
        .expect("registry outputs are far below HKDF's 8160-byte limit");
}

/// Derives `N` bytes under `label` with `info = label || 0x00 || fields`.
fn derive<const N: usize>(
    label: Label,
    ikm: &[u8],
    salt: Option<&SpaceId>,
    fields: &[&[u8]],
) -> Zeroizing<[u8; N]> {
    let mut info: Vec<&[u8]> = Vec::with_capacity(2 + fields.len());
    info.push(label.as_str().as_bytes());
    info.push(&[0x00]);
    info.extend_from_slice(fields);
    let mut okm = Zeroizing::new([0u8; N]);
    hkdf_sha256(salt.map(|s| s.0.as_slice()), ikm, &info, okm.as_mut());
    okm
}

secret_type!(
    /// A random 256-bit epoch key. It is carried inside HPKE wraps and
    /// new-epoch log bodies, so it can be rebuilt from and exposed as bytes.
    EpochKey,
    storable
);

secret_type!(
    /// A random 32-byte invitation secret, shared in the invitation link's
    /// URL fragment.
    InvitationSecret,
    storable
);

secret_type!(
    /// A 256-bit recovery seed, printed on a recovery kit and never kept on a
    /// device.
    RecoverySeed,
    storable
);

secret_type!(
    /// A random 256-bit local storage key, wrapped with the device protection
    /// class.
    LocalStorageKey,
    storable
);

/// The session key a PAKE run produced. Its length depends on the PAKE, which
/// is chosen in a later chunk.
pub struct PakeSessionKey(Zeroizing<Vec<u8>>);

impl PakeSessionKey {
    /// Wraps the PAKE's output. At least 32 bytes are required.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < 32 {
            return Err(Error::InvalidInput);
        }
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }
}

impl core::fmt::Debug for PakeSessionKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PakeSessionKey(redacted)")
    }
}

/// An epoch key commitment (`epoch_key_id`), carried in signed log headers
/// and envelope headers. Compared in constant time.
#[derive(Clone, Copy, Debug, Eq)]
pub struct EpochKeyId(pub [u8; 32]);

impl PartialEq for EpochKeyId {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

/// A 16-byte invitation mailbox id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MailboxId(pub [u8; 16]);

/// A six-digit safety code, compared by people over a live channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SafetyCode(u32);

impl SafetyCode {
    /// The code as a number below 1,000,000.
    pub fn value(self) -> u32 {
        self.0
    }
}

impl core::fmt::Display for SafetyCode {
    /// Six digits, with leading zeros.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:06}", self.0)
    }
}

/// `bello/content/v1`: the XChaCha20-Poly1305 key for one document's
/// envelopes of one kind in one epoch.
pub fn content_key(
    epoch_key: &EpochKey,
    space_id: &SpaceId,
    document_id: &DocumentId,
    kind: EnvelopeKind,
    epoch: u64,
) -> AeadKey {
    AeadKey::from_derived(derive(
        Label::Content,
        epoch_key.expose_secret(),
        Some(space_id),
        &[&document_id.0, &[kind.as_u8()], &epoch.to_be_bytes()],
    ))
}

/// `bello/log-body/v1`: the XChaCha20-Poly1305 key for log entry bodies in
/// one epoch.
pub fn log_body_key(epoch_key: &EpochKey, space_id: &SpaceId, epoch: u64) -> AeadKey {
    AeadKey::from_derived(derive(
        Label::LogBody,
        epoch_key.expose_secret(),
        Some(space_id),
        &[&epoch.to_be_bytes()],
    ))
}

/// `bello/epoch-commit/v1`: the epoch key commitment, checked after every
/// unwrap.
pub fn epoch_key_id(epoch_key: &EpochKey, space_id: &SpaceId, epoch: u64) -> EpochKeyId {
    let okm: Zeroizing<[u8; 32]> = derive(
        Label::EpochCommit,
        epoch_key.expose_secret(),
        Some(space_id),
        &[&epoch.to_be_bytes()],
    );
    EpochKeyId(*okm)
}

/// `bello/wrap-seed/v1`: the 64-byte X-Wing encapsulation seed (draft -11
/// `eseed`) of the wrap of `epoch_key` to `recipient_key_id` in the entry at
/// `log_seq` with previous hash `prev_hash`. Deriving the seed from the epoch
/// key makes the wraps section a function of the key, the entry's position
/// and the recipients' public keys, so every device holding the key can
/// check every wrap (wire format section 5.3).
pub(crate) fn wrap_seed(
    epoch_key: &EpochKey,
    space_id: &SpaceId,
    log_seq: u64,
    prev_hash: &[u8; 32],
    epoch: u64,
    recipient_key_id: &[u8; 16],
) -> Zeroizing<[u8; 64]> {
    derive(
        Label::WrapSeed,
        epoch_key.expose_secret(),
        Some(space_id),
        &[
            &log_seq.to_be_bytes(),
            prev_hash,
            &epoch.to_be_bytes(),
            recipient_key_id,
        ],
    )
}

/// `bello/pairing/pake/v1`: the HPKE PSK for pairing by code.
pub fn pairing_psk(session_key: &PakeSessionKey, transcript_hash: &[u8; 32]) -> HpkePsk {
    HpkePsk::from_derived(derive(
        Label::PairingPake,
        &session_key.0,
        None,
        &[transcript_hash],
    ))
}

/// `bello/invite/id/v1`: the invitation mailbox id.
pub fn invitation_mailbox_id(secret: &InvitationSecret) -> MailboxId {
    let okm: Zeroizing<[u8; 16]> = derive(Label::InviteId, secret.expose_secret(), None, &[]);
    MailboxId(*okm)
}

/// `bello/invite/a2t/v1`: the AEAD key for messages from the admin to the
/// invitee.
pub fn invitation_admin_to_invitee_key(secret: &InvitationSecret) -> AeadKey {
    AeadKey::from_derived(derive(
        Label::InviteAdminToInvitee,
        secret.expose_secret(),
        None,
        &[],
    ))
}

/// `bello/invite/t2a/v1`: the AEAD key for messages from the invitee to the
/// admin.
pub fn invitation_invitee_to_admin_key(secret: &InvitationSecret) -> AeadKey {
    AeadKey::from_derived(derive(
        Label::InviteInviteeToAdmin,
        secret.expose_secret(),
        None,
        &[],
    ))
}

/// `bello/sas/v1`: the safety code, the 8-byte output read as a big-endian
/// u64, mod 10^6.
pub fn safety_code(transcript_hash: &[u8; 32]) -> SafetyCode {
    let okm: Zeroizing<[u8; 8]> = derive(Label::SafetyCode, transcript_hash, None, &[]);
    let code = u64::from_be_bytes(*okm) % 1_000_000;
    SafetyCode(u32::try_from(code).expect("below 10^6"))
}

/// `bello/recovery/sign/v1`: the Ed25519 signing key of a space's recovery
/// key.
pub fn recovery_signing_key(seed: &RecoverySeed, space_id: &SpaceId) -> SigningKey {
    let okm: Zeroizing<[u8; 32]> = derive(
        Label::RecoverySign,
        seed.expose_secret(),
        Some(space_id),
        &[],
    );
    SigningKey::from_seed(&okm)
}

/// `bello/recovery/kem/v1`: the X-Wing private key (a 32-byte draft -11
/// decapsulation key seed) of a space's recovery key.
pub fn recovery_kem_key(seed: &RecoverySeed, space_id: &SpaceId) -> KemPrivateKey {
    KemPrivateKey::from_derived(derive(
        Label::RecoveryKem,
        seed.expose_secret(),
        Some(space_id),
        &[],
    ))
}

/// `bello/local/v1`: a per-record key for local storage.
pub fn local_record_key(key: &LocalStorageKey, table_id: u16, record_id: &[u8; 16]) -> AeadKey {
    AeadKey::from_derived(derive(
        Label::Local,
        key.expose_secret(),
        None,
        &[&table_id.to_be_bytes(), record_id],
    ))
}

/// What a [`local_index`] names: one record, or a group of records that are
/// read together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IndexRole {
    /// The record id of one record.
    Record = 1,
    /// The group index shared by the records of one group (for example
    /// every envelope of one document).
    Group = 2,
}

/// `bello/local-index/v1`: a blind index for local storage, so the database
/// never holds a record's natural key (a log seq, a document id, an
/// envelope hash) in the clear.
///
/// `natural_key` must have a length fixed by `table_id` and `role`, as every
/// HKDF field in the registry does; the local store defines those lengths.
pub fn local_index(
    key: &LocalStorageKey,
    table_id: u16,
    role: IndexRole,
    natural_key: &[u8],
) -> [u8; 16] {
    *derive::<16>(
        Label::LocalIndex,
        key.expose_secret(),
        None,
        &[&table_id.to_be_bytes(), &[role as u8], natural_key],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{hex, hex_array, load};

    #[test]
    fn rfc5869_known_answer() {
        let file = load(include_str!("../tests/vectors/rfc5869-hkdf-sha256.json"));
        for v in file["vectors"].as_array().unwrap() {
            let salt = hex(&v["salt"]);
            let salt = if salt.is_empty() {
                None
            } else {
                Some(salt.as_slice())
            };
            let mut okm = vec![0u8; v["length"].as_u64().unwrap() as usize];
            hkdf_sha256(salt, &hex(&v["ikm"]), &[&hex(&v["info"])], &mut okm);
            assert_eq!(okm, hex(&v["okm"]), "{}", v["name"]);
        }
    }

    /// Every registry row, checked against an independent Python
    /// implementation written from the design's table.
    #[test]
    fn registry_matches_independent_implementation() {
        let file = load(include_str!("../tests/vectors/bello-labels.json"));
        let inputs = &file["inputs"];
        let epoch_key = EpochKey::from_secret_bytes(&hex_array(&inputs["epoch_key"]));
        let space_id = SpaceId(hex_array(&inputs["space_id"]));
        let document_id = DocumentId(hex_array(&inputs["document_id"]));
        let epoch = inputs["epoch"].as_u64().unwrap();
        assert_eq!(inputs["kind"].as_u64(), Some(3));
        let pake = PakeSessionKey::from_secret_bytes(&hex(&inputs["pake_session_key"])).unwrap();
        let pake_transcript: [u8; 32] = hex_array(&inputs["pake_transcript_hash"]);
        let invitation =
            InvitationSecret::from_secret_bytes(&hex_array(&inputs["invitation_secret"]));
        let sas_transcript: [u8; 32] = hex_array(&inputs["invitation_transcript_hash"]);
        let recovery = RecoverySeed::from_secret_bytes(&hex_array(&inputs["recovery_seed"]));
        let local = LocalStorageKey::from_secret_bytes(&hex_array(&inputs["local_storage_key"]));
        let table_id = u16::try_from(inputs["table_id"].as_u64().unwrap()).unwrap();
        let record_id: [u8; 16] = hex_array(&inputs["record_id"]);
        assert_eq!(inputs["index_role"].as_u64(), Some(IndexRole::Group as u64));
        // The wrap seed's fields are the wrap info's.
        let wrap = &file["hpke"]["wrap_info"];

        let derived: Vec<(&str, Vec<u8>)> = vec![
            (
                "bello/content/v1",
                content_key(
                    &epoch_key,
                    &space_id,
                    &document_id,
                    EnvelopeKind::Publish,
                    epoch,
                )
                .secret_bytes()
                .to_vec(),
            ),
            (
                "bello/log-body/v1",
                log_body_key(&epoch_key, &space_id, epoch)
                    .secret_bytes()
                    .to_vec(),
            ),
            (
                "bello/epoch-commit/v1",
                epoch_key_id(&epoch_key, &space_id, epoch).0.to_vec(),
            ),
            (
                "bello/wrap-seed/v1",
                wrap_seed(
                    &epoch_key,
                    &space_id,
                    wrap["log_seq"].as_u64().unwrap(),
                    &hex_array(&wrap["prev_hash"]),
                    epoch,
                    &hex_array(&wrap["recipient_key_id"]),
                )
                .to_vec(),
            ),
            (
                "bello/pairing/pake/v1",
                pairing_psk(&pake, &pake_transcript)
                    .expose_secret()
                    .to_vec(),
            ),
            (
                "bello/invite/id/v1",
                invitation_mailbox_id(&invitation).0.to_vec(),
            ),
            (
                "bello/invite/a2t/v1",
                invitation_admin_to_invitee_key(&invitation)
                    .secret_bytes()
                    .to_vec(),
            ),
            (
                "bello/invite/t2a/v1",
                invitation_invitee_to_admin_key(&invitation)
                    .secret_bytes()
                    .to_vec(),
            ),
            (
                "bello/sas/v1",
                derive::<8>(Label::SafetyCode, &sas_transcript, None, &[]).to_vec(),
            ),
            (
                "bello/recovery/sign/v1",
                recovery_signing_key(&recovery, &space_id)
                    .to_secret_bytes()
                    .to_vec(),
            ),
            (
                "bello/recovery/kem/v1",
                recovery_kem_key(&recovery, &space_id)
                    .to_secret_bytes()
                    .to_vec(),
            ),
            (
                "bello/local/v1",
                local_record_key(&local, table_id, &record_id)
                    .secret_bytes()
                    .to_vec(),
            ),
            (
                "bello/local-index/v1",
                local_index(&local, table_id, IndexRole::Group, &document_id.0).to_vec(),
            ),
        ];

        let expected = file["hkdf"].as_array().unwrap();
        assert_eq!(
            expected.len(),
            derived.len(),
            "every registry row is covered"
        );
        for ((label, okm), row) in derived.iter().zip(expected) {
            assert_eq!(row["label"].as_str(), Some(*label));
            assert_eq!(okm, &hex(&row["okm"]), "{label}");
        }

        let sas = &file["safety_code"];
        let code = safety_code(&sas_transcript);
        assert_eq!(u64::from(code.value()), sas["code"].as_u64().unwrap());
        assert_eq!(code.to_string(), sas["display"].as_str().unwrap());
    }

    #[test]
    fn every_label_is_distinct() {
        let mut seen = std::collections::HashSet::new();
        for label in registry_labels() {
            assert!(seen.insert(label), "{label} reused");
        }
    }

    #[test]
    fn safety_code_keeps_leading_zeros() {
        assert_eq!(SafetyCode(42).to_string(), "000042");
    }
}
