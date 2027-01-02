// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! SHA-256 with the wire format's hash labels (section 4.4).
//!
//! There is one function per row of the registry, with typed inputs, so
//! callers can't supply a label or get an input layout wrong. Every labelled
//! hash is `SHA-256(label || 0x00 || fields)`, integers are big-endian and
//! fixed width, and ids and hashes are fixed length, so no length prefixes
//! appear. Truncated outputs keep the leading bytes.
//!
//! | Label | Fields after `0x00` | Output |
//! | --- | --- | --- |
//! | `bello/key-id/v1` | u16(alg), key | [`key_id_ed25519`] (or [`key_id_ed25519_bytes`]), [`key_id_xwing`] (16 bytes) |
//! | `bello/log-entry/v1` | header_bytes | [`log_entry_hash`] |
//! | `bello/wraps/v1` | wraps_bytes | [`wraps_hash`] |
//! | `bello/sas-commit/v1` | nonce (32) | [`sas_commitment`] |
//! | `bello/invite/transcript/v1` | H(M1), H(M2), nonce (32) | [`invitation_transcript`] |
//! | `bello/pairing/transcript/v1` | rendezvous id, H(public key), enc (1120), H(P1 ciphertext) | [`pairing_transcript`] |
//! | `bello/pairing/space/v1` | pairing transcript hash, space id | [`pairing_space_transcript`] |
//! | `bello/pairing/code/v1` | mailbox id, u64(nameplate), H(slot 0), H(slot 1) | [`pake_transcript`] |
//! | `bello/kit/v1` | kit_bytes | [`kit_checksum`] (4 bytes) |
//! | `bello/envelope-hash/v1` | envelope_bytes | [`envelope_hash`] |
//! | `bello/kit-words/v1` | seed | [`kit_words_checksum`] (1 byte) |
//! | `bello/kit-space/v1` | space id, genesis hash prefix (16) | [`kit_space_checksum`] (2 bytes) |
//! | `bello/crdt-peer/v1` | space id, document id, device id, u64(session) | [`crdt_peer`] (first 8 bytes as a big-endian u64) |
//! | `bello/render/v1` | `enc([VoiceChoice, lang, speech text])` | [`render_key`] |
//! | `bello/link-id/v1` | link id, library id | [`link_local_id`] (16 bytes) |
//! | `bello/state/v1` | `enc(document deep value)` | [`state_hash`] |
//!
//! Some formulas in the wire format also use plain, unlabelled SHA-256: the
//! signature payloads `H(header_bytes)` and `H(ciphertext)`, the log body
//! hash in header field 10, media content addresses, and the inner hashes of
//! transcripts (discrepancy D1). Those use [`sha256`], and only those.

use sha2::{Digest, Sha256};

use crate::hpke::{Encapsulation, KemPublicKey};
use crate::kdf::RecoverySeed;
use crate::sign::VerifyingKey;
use crate::{DocumentId, EntryHash, EnvelopeHash, KeyId, SpaceId};

/// The wire format's hash labels. Private, so callers can't hash under a
/// label other than through the typed functions below.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HashLabel {
    KeyId,
    LogEntry,
    Wraps,
    SasCommit,
    InviteTranscript,
    PairingTranscript,
    PairingSpace,
    PairingCode,
    Kit,
    EnvelopeHash,
    KitWords,
    KitSpace,
    CrdtPeer,
    Render,
    LinkId,
    State,
    Verdicts,
}

impl HashLabel {
    #[cfg(test)]
    pub(crate) const ALL: [HashLabel; 17] = [
        HashLabel::KeyId,
        HashLabel::LogEntry,
        HashLabel::Wraps,
        HashLabel::SasCommit,
        HashLabel::InviteTranscript,
        HashLabel::PairingTranscript,
        HashLabel::PairingSpace,
        HashLabel::PairingCode,
        HashLabel::Kit,
        HashLabel::EnvelopeHash,
        HashLabel::KitWords,
        HashLabel::KitSpace,
        HashLabel::CrdtPeer,
        HashLabel::Render,
        HashLabel::LinkId,
        HashLabel::State,
        HashLabel::Verdicts,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            HashLabel::KeyId => "bello/key-id/v1",
            HashLabel::LogEntry => "bello/log-entry/v1",
            HashLabel::Wraps => "bello/wraps/v1",
            HashLabel::SasCommit => "bello/sas-commit/v1",
            HashLabel::InviteTranscript => "bello/invite/transcript/v1",
            HashLabel::PairingTranscript => "bello/pairing/transcript/v1",
            HashLabel::PairingSpace => "bello/pairing/space/v1",
            HashLabel::PairingCode => "bello/pairing/code/v1",
            HashLabel::Kit => "bello/kit/v1",
            HashLabel::EnvelopeHash => "bello/envelope-hash/v1",
            HashLabel::KitWords => "bello/kit-words/v1",
            HashLabel::KitSpace => "bello/kit-space/v1",
            HashLabel::CrdtPeer => "bello/crdt-peer/v1",
            HashLabel::Render => "bello/render/v1",
            HashLabel::LinkId => "bello/link-id/v1",
            HashLabel::State => "bello/state/v1",
            HashLabel::Verdicts => "bello/verdicts/v1",
        }
    }
}

/// `SHA-256(label || 0x00 || fields)`.
fn labelled(label: HashLabel, fields: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(label.as_str().as_bytes());
    h.update([0x00]);
    for field in fields {
        h.update(field);
    }
    h.finalize().into()
}

fn prefix<const N: usize>(hash: [u8; 32]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&hash[..N]);
    out
}

/// Plain SHA-256, for the formulas that specify an unlabelled hash (D1).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// The typed-key algorithm number of Ed25519 (wire format section 2.1).
const ALG_ED25519: u16 = 1;
/// The typed-key algorithm number of X-Wing (wire format section 2.1).
const ALG_XWING: u16 = 2;

/// `bello/key-id/v1` for an Ed25519 public key (alg 1). A device id is the
/// key id of the device's content signing key.
pub fn key_id_ed25519(key: &VerifyingKey) -> KeyId {
    key_id_ed25519_bytes(&key.to_bytes())
}

/// `bello/key-id/v1` for an Ed25519 public key held as its 32-byte encoding,
/// such as one read from a log header or stored by the sync server. The id
/// covers the encoding, so computing it doesn't need the key parsed; a key
/// that will verify anything must still go through
/// [`VerifyingKey::from_bytes`] first. Same result as [`key_id_ed25519`].
pub fn key_id_ed25519_bytes(key: &[u8; 32]) -> KeyId {
    KeyId(prefix(labelled(
        HashLabel::KeyId,
        &[&ALG_ED25519.to_be_bytes(), key],
    )))
}

/// `bello/key-id/v1` for an X-Wing public key (alg 2).
pub fn key_id_xwing(key: &KemPublicKey) -> KeyId {
    KeyId(prefix(labelled(
        HashLabel::KeyId,
        &[&ALG_XWING.to_be_bytes(), key.as_bytes()],
    )))
}

/// `bello/log-entry/v1`: the entry hash of a log entry, over its
/// `header_bytes` exactly as carried.
pub fn log_entry_hash(header_bytes: &[u8]) -> EntryHash {
    EntryHash(labelled(HashLabel::LogEntry, &[header_bytes]))
}

/// `bello/wraps/v1`: the wraps hash in log header field 11, over
/// `wraps_bytes` exactly as carried.
pub fn wraps_hash(wraps_bytes: &[u8]) -> [u8; 32] {
    labelled(HashLabel::Wraps, &[wraps_bytes])
}

/// `bello/sas-commit/v1`: the admin's commitment to its safety code nonce
/// (M1 field 5).
pub fn sas_commitment(nonce: &[u8; 32]) -> [u8; 32] {
    labelled(HashLabel::SasCommit, &[nonce])
}

/// `bello/invite/transcript/v1`: the invitation transcript hash, from
/// `H(enc(M1))`, `H(enc(M2))` and the revealed nonce.
pub fn invitation_transcript(m1_hash: &[u8; 32], m2_hash: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
    labelled(HashLabel::InviteTranscript, &[m1_hash, m2_hash, nonce])
}

/// `bello/pairing/transcript/v1`: the pairing transcript hash. The public
/// key and the first message's HPKE ciphertext are hashed here with plain
/// SHA-256, as the formula specifies.
pub fn pairing_transcript(
    rendezvous_id: &[u8; 16],
    public_key: &KemPublicKey,
    enc: &Encapsulation,
    first_message_ciphertext: &[u8],
) -> [u8; 32] {
    labelled(
        HashLabel::PairingTranscript,
        &[
            rendezvous_id,
            &sha256(public_key.as_bytes()),
            enc.as_bytes(),
            &sha256(first_message_ciphertext),
        ],
    )
}

/// `bello/pairing/space/v1`: the per-space hash of a pairing transcript,
/// stored in that space's log.
pub fn pairing_space_transcript(pairing_transcript: &[u8; 32], space_id: &SpaceId) -> [u8; 32] {
    labelled(HashLabel::PairingSpace, &[pairing_transcript, &space_id.0])
}

/// `bello/pairing/code/v1`: the PAKE transcript hash of a pairing by code
/// (wire format section 8.7). It covers the mailbox id, the nameplate
/// number and both PAKE slots as posted, so the ephemeral X-Wing key in
/// slot 0 too; the slot contents are hashed with plain SHA-256.
pub fn pake_transcript(
    mailbox_id: &[u8; 16],
    nameplate: u64,
    slot_0: &[u8],
    slot_1: &[u8],
) -> [u8; 32] {
    labelled(
        HashLabel::PairingCode,
        &[
            mailbox_id,
            &nameplate.to_be_bytes(),
            &sha256(slot_0),
            &sha256(slot_1),
        ],
    )
}

/// `bello/kit/v1`: the 4-byte checksum of a recovery kit's `kit_bytes`.
pub fn kit_checksum(kit_bytes: &[u8]) -> [u8; 4] {
    prefix(labelled(HashLabel::Kit, &[kit_bytes]))
}

/// `bello/envelope-hash/v1`: the envelope hash, over `enc(Envelope)`, for
/// publish ordering and duplicate detection.
pub fn envelope_hash(envelope_bytes: &[u8]) -> EnvelopeHash {
    EnvelopeHash(labelled(HashLabel::EnvelopeHash, &[envelope_bytes]))
}

/// `bello/kit-words/v1`: the checksum byte appended to a recovery seed before
/// it is printed as 24 words.
pub fn kit_words_checksum(seed: &RecoverySeed) -> u8 {
    labelled(HashLabel::KitWords, &[seed.expose_secret()])[0]
}

/// `bello/kit-space/v1`: the 2-byte checksum of a kit's printed space line.
pub fn kit_space_checksum(space_id: &SpaceId, genesis_hash_prefix: &[u8; 16]) -> [u8; 2] {
    prefix(labelled(
        HashLabel::KitSpace,
        &[&space_id.0, genesis_hash_prefix],
    ))
}

/// `bello/crdt-peer/v1`: the CRDT peer id a device writes a document under in
/// one session, the first 8 bytes read as a big-endian u64.
pub fn crdt_peer(
    space_id: &SpaceId,
    document_id: &DocumentId,
    device_id: &KeyId,
    session: u64,
) -> u64 {
    u64::from_be_bytes(prefix(labelled(
        HashLabel::CrdtPeer,
        &[
            &space_id.0,
            &document_id.0,
            &device_id.0,
            &session.to_be_bytes(),
        ],
    )))
}

/// `bello/render/v1`: the render key of rendered speech, over
/// `enc([VoiceChoice, lang, speech text])` (data model, voice document).
pub fn render_key(encoded_render_input: &[u8]) -> [u8; 32] {
    labelled(HashLabel::Render, &[encoded_render_input])
}

/// `bello/link-id/v1`: the local id of an item adopted from a library space.
pub fn link_local_id(link_id: &[u8; 16], library_id: &[u8; 16]) -> [u8; 16] {
    prefix(labelled(HashLabel::LinkId, &[link_id, library_id]))
}

/// `bello/state/v1`: the document state hash, over `enc(document deep
/// value)`.
pub fn state_hash(encoded_state: &[u8]) -> [u8; 32] {
    labelled(HashLabel::State, &[encoded_state])
}

/// `bello/verdicts/v1`: the verdict digest of a membership log at the head
/// `(head_seq, head_hash)`, over one verdict byte per entry from seq 0 (1
/// valid, 2 no-op by a non-member signer, 3 no-op invalid by a member). Two
/// devices compare it in full to confirm a join whose key history chain
/// passed over an epoch.
pub fn verdict_digest(
    space_id: &SpaceId,
    head_seq: u64,
    head_hash: &[u8; 32],
    verdicts: &[u8],
) -> [u8; 32] {
    labelled(
        HashLabel::Verdicts,
        &[&space_id.0, &head_seq.to_be_bytes(), head_hash, verdicts],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::SigningKey;
    use crate::test_vectors::{hex, hex_array, load};

    /// Every registry row, checked against the independent Python
    /// implementation in `tests/vectors/generate_bello_vectors.py`.
    #[test]
    fn registry_matches_independent_implementation() {
        let file = load(include_str!("../tests/vectors/bello-labels.json"));
        let h = &file["hash_labels"];
        let i = &h["inputs"];

        let ed_key = VerifyingKey::from_bytes(&hex_array(&i["ed25519_public_key"])).unwrap();
        let kem_key = KemPublicKey::from_bytes(&hex(&i["xwing_public_key"])).unwrap();
        let enc = Encapsulation::from_bytes(&hex(&i["encapsulation"])).unwrap();
        let bytes = hex(&i["bytes"]);
        let h1: [u8; 32] = hex_array(&i["hash_1"]);
        let h2: [u8; 32] = hex_array(&i["hash_2"]);
        let nonce: [u8; 32] = hex_array(&i["nonce"]);
        let id16: [u8; 16] = hex_array(&i["id_16"]);
        let space = SpaceId(hex_array(&i["space_id"]));
        let document = DocumentId(hex_array(&i["document_id"]));
        let seed = RecoverySeed::from_secret_bytes(&hex_array(&i["seed"]));
        let session = i["session"].as_u64().unwrap();

        let computed: Vec<(&str, Vec<u8>)> = vec![
            (
                "bello/key-id/v1 ed25519",
                key_id_ed25519(&ed_key).0.to_vec(),
            ),
            ("bello/key-id/v1 xwing", key_id_xwing(&kem_key).0.to_vec()),
            ("bello/log-entry/v1", log_entry_hash(&bytes).0.to_vec()),
            ("bello/wraps/v1", wraps_hash(&bytes).to_vec()),
            ("bello/sas-commit/v1", sas_commitment(&nonce).to_vec()),
            (
                "bello/invite/transcript/v1",
                invitation_transcript(&h1, &h2, &nonce).to_vec(),
            ),
            (
                "bello/pairing/transcript/v1",
                pairing_transcript(&id16, &kem_key, &enc, &bytes).to_vec(),
            ),
            (
                "bello/pairing/space/v1",
                pairing_space_transcript(&h1, &space).to_vec(),
            ),
            (
                "bello/pairing/code/v1",
                pake_transcript(&id16, session, &bytes, &h1).to_vec(),
            ),
            ("bello/kit/v1", kit_checksum(&bytes).to_vec()),
            ("bello/envelope-hash/v1", envelope_hash(&bytes).0.to_vec()),
            ("bello/kit-words/v1", vec![kit_words_checksum(&seed)]),
            (
                "bello/kit-space/v1",
                kit_space_checksum(&space, &id16).to_vec(),
            ),
            (
                "bello/crdt-peer/v1",
                crdt_peer(&space, &document, &KeyId(id16), session)
                    .to_be_bytes()
                    .to_vec(),
            ),
            ("bello/render/v1", render_key(&bytes).to_vec()),
            ("bello/link-id/v1", link_local_id(&id16, &space.0).to_vec()),
            ("bello/state/v1", state_hash(&bytes).to_vec()),
            (
                "bello/verdicts/v1",
                verdict_digest(&space, session, &h1, &[1, 3, 2, 1]).to_vec(),
            ),
        ];

        let expected = h["outputs"].as_array().unwrap();
        assert_eq!(expected.len(), computed.len(), "every row is covered");
        for ((name, got), row) in computed.iter().zip(expected) {
            assert_eq!(row["name"].as_str(), Some(*name));
            assert_eq!(got, &hex(&row["hash"]), "{name}");
        }
    }

    /// No label string is used for two purposes, across every registry in
    /// the wire format: signature contexts (4.1), HKDF labels (4.2), HPKE
    /// labels (4.3), hash labels (4.4), the invitation associated-data label
    /// (4.5) and the device-local labels (4.6).
    #[test]
    fn every_label_is_distinct_from_every_other_label() {
        use crate::sign::SignedPayload;

        let contexts = [
            SignedPayload::Envelope {
                header_hash: [0; 32],
                ciphertext_hash: [0; 32],
            },
            SignedPayload::Log {
                header_hash: [0; 32],
            },
            SignedPayload::Connection {
                origin_hash: [0; 32],
                space_id: SpaceId([0; 16]),
                challenge: [0; 32],
                tls_exporter: [0; 32],
            },
            SignedPayload::Pairing {
                transcript_hash: [0; 32],
                space_id: SpaceId([0; 16]),
            },
            SignedPayload::Invitation {
                m1_hash: [0; 32],
                device_record_hash: [0; 32],
            },
            SignedPayload::UpToDate { body_hash: [0; 32] },
        ]
        .map(|p| p.context().to_string());

        let mut all: Vec<String> = Vec::new();
        all.extend(contexts);
        all.extend(crate::kdf::registry_labels().into_iter().map(String::from));
        all.extend(crate::hpke::registry_labels());
        all.extend(HashLabel::ALL.map(|l| l.as_str().to_string()));
        // Defined outside this crate: section 4.5 and the device-local
        // labels of section 4.6 (bello-core).
        all.extend(
            [
                "bello/invite/msg/v1",
                "bello/pairing/cpace/v1",
                "bello/keyblob/v1",
                "bello/test-key-wrapper/v1",
            ]
            .map(String::from),
        );
        assert_eq!(all.len(), 6 + 12 + 5 + 17 + 4);

        let mut seen = std::collections::HashSet::new();
        for label in &all {
            assert!(seen.insert(label.as_str()), "{label} reused");
            assert!(label.starts_with("bello/"), "{label}");
            assert!(label.ends_with("/v1"), "{label}");
        }
    }

    #[test]
    fn key_ids_separate_algorithms() {
        // The same 32 bytes as an Ed25519 key and as the first bytes of an
        // X-Wing key hash differently because alg is an input; here just check
        // the alg prefix is applied.
        let key = SigningKey::from_secret_bytes(&[7; 32]).verifying_key();
        let mut manual = Sha256::new();
        manual.update(b"bello/key-id/v1\x00\x00\x01");
        manual.update(key.to_bytes());
        let manual: [u8; 32] = manual.finalize().into();
        assert_eq!(key_id_ed25519(&key).0, manual[..16]);
        assert_eq!(key_id_ed25519_bytes(&key.to_bytes()), key_id_ed25519(&key));
    }
}
