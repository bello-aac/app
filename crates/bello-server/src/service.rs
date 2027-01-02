// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The message layer of wire format section 11: frames, connection
//! authentication, space requests and mailbox requests.
//!
//! This layer is synchronous and independent of the transport. The
//! network layer ([`crate::net`]) hands it each binary WebSocket message
//! with the connection's TLS exporter value and challenge, and sends back
//! what it returns.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use bello_cbor::{MapReader, Value, Writer};
use bello_crypto::sign::{SignedPayload, VerifyingKey};
use subtle::ConstantTimeEq;

use crate::clock::Clock;
use crate::config::{Config, RateLimiter, ip_key};
use crate::rules::{self, verify_connection};
use crate::state::SpaceState;
use crate::status::{Detail, Refusal, Status};
use crate::store::{NewEnvelope, PurgePolicy, Store, StoreError, StoredEntry};
use crate::wire::{
    AccessOp, CLIENT_LIMITS, DeviceId, Flag, Hash32, LogEntry, SpaceId, decode_envelope,
    entry_hash, sha256, write_signing_key,
};

/// Protocol versions this server speaks.
pub const PROTOCOL_VERSIONS: &[u64] = &[1];
/// Maximum server protocol frame (section 1.6).
pub const MAX_FRAME: usize = 4_325_376;
/// Maximum media part.
pub const MAX_MEDIA_PART: usize = 1_048_576;
/// Maximum mailbox message.
pub const MAX_MAILBOX_MESSAGE: usize = 65_536;
/// Maximum push token.
pub const MAX_PUSH_TOKEN: usize = 512;
/// Highest mailbox slot.
pub const MAX_SLOT: u64 = 15;
/// Longest mailbox fetch wait, in milliseconds.
pub const MAX_WAIT_MS: u64 = 30_000;
/// Pairing mailbox lifetime cap.
pub const PAIRING_LIFETIME: u64 = 600;
/// Invitation mailbox lifetime cap.
pub const INVITATION_LIFETIME: u64 = 604_800;
/// Most log entries returned by one `FetchLog`.
pub const MAX_FETCH_ENTRIES: u64 = 1000;
/// Most envelopes returned by one `FetchEnvelopes`.
pub const MAX_FETCH_ENVELOPES: u64 = 1000;

/// Which WebSocket endpoint a connection came in on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// `/v1/space`: one authenticated connection per space.
    Space,
    /// `/v1/mailbox`: unauthenticated mailbox and nameplate requests.
    Mailbox,
}

/// An authenticated space connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    /// The space.
    pub space: SpaceId,
    /// The connecting device's id.
    pub device: DeviceId,
}

/// Per-connection state the service needs.
#[derive(Debug)]
pub struct Connection {
    /// Peer address, for rate limits.
    pub ip: IpAddr,
    /// The 32-byte challenge sent in `ServerHello`.
    pub challenge: [u8; 32],
    /// The RFC 9266 `tls-exporter` value of this TLS connection.
    pub exporter: [u8; 32],
    /// Set once `Auth` or `CreateSpace` succeeds.
    pub session: Option<Session>,
}

/// A change other connections to the space should hear about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceEvent {
    /// The space.
    pub space: SpaceId,
    /// Its log head seq.
    pub head_seq: u64,
    /// Its latest envelope cursor, 0 if none.
    pub cursor: u64,
    /// Devices the change removed from the access list. Their connections
    /// are closed rather than notified.
    pub removed: Arc<[DeviceId]>,
}

/// Something other connections should hear about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A space's log head or envelopes changed.
    Space(SpaceEvent),
    /// A mailbox slot was written or the mailbox closed: wake waiting
    /// fetches.
    Mailbox([u8; 16]),
}

/// What to do after a message.
#[derive(Debug)]
pub enum Reply {
    /// Send this frame.
    Send {
        /// The encoded `Response`.
        frame: Vec<u8>,
        /// Close the connection after sending.
        close: bool,
        /// Tell other connections.
        event: Option<Event>,
    },
    /// A `MailboxFetch` found the slot empty and asked to wait: call
    /// [`Service::mailbox_fetch_now`] when the slot may have been written
    /// or the wait ends.
    Wait {
        /// Request id to answer.
        req_id: u64,
        /// Mailbox id.
        mailbox: [u8; 16],
        /// Slot.
        slot: u64,
        /// How long to wait.
        wait_ms: u64,
    },
}

impl Reply {
    fn send(frame: Vec<u8>) -> Self {
        Reply::Send {
            frame,
            close: false,
            event: None,
        }
    }
}

/// Encodes `ServerHello` with a challenge.
pub fn server_hello(challenge: &[u8; 32]) -> Vec<u8> {
    let mut w = Writer::new();
    w.array(2)
        .uint(1)
        .map(2)
        .uint(1)
        .array(PROTOCOL_VERSIONS.len());
    for v in PROTOCOL_VERSIONS {
        w.uint(*v);
    }
    w.uint(2).bytes(challenge);
    w.into_bytes()
}

/// Encodes a `Notify` frame.
pub fn notify(event: &SpaceEvent) -> Vec<u8> {
    let mut w = Writer::new();
    w.array(2).uint(3);
    if event.cursor > 0 {
        w.map(2)
            .uint(1)
            .uint(event.head_seq)
            .uint(2)
            .uint(event.cursor);
    } else {
        w.map(1).uint(1).uint(event.head_seq);
    }
    w.into_bytes()
}

fn response(req_id: u64, status: Status, body: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.array(4)
        .uint(2)
        .uint(req_id)
        .uint(status.code())
        .raw(body);
    w.into_bytes()
}

/// The response frame for a refusal, with the detail code in field 1.
pub fn refusal_frame(req_id: u64, r: Refusal) -> Vec<u8> {
    let mut body = Writer::new();
    body.map(1).uint(1).uint(r.detail.code());
    response(req_id, r.status, &body.into_bytes())
}

/// The response to a message whose size exceeds the frame limit. Its
/// request id can't be read, so it is answered with request id 0.
pub fn too_large_frame() -> Vec<u8> {
    refusal_frame(0, Refusal::new(Status::TooLarge, Detail::TooLarge))
}

struct Request {
    req_id: u64,
    kind: u64,
    body: MapReader,
}

/// Parses `[req-id, type, body]`. On failure returns the request id if it
/// could be read (0 otherwise).
fn parse_frame(bytes: &[u8]) -> Result<Request, u64> {
    let v = bello_cbor::decode_with_limits(bytes, CLIENT_LIMITS).map_err(|_| 0u64)?;
    let Value::Array(items) = v else {
        return Err(0);
    };
    let mut it = items.into_iter();
    let req_id = match it.next() {
        Some(Value::Uint(id)) if id >= 1 => id,
        _ => return Err(0),
    };
    let kind = match it.next() {
        Some(Value::Uint(k)) => k,
        _ => return Err(req_id),
    };
    let body = match it.next() {
        Some(v @ Value::Map(_)) => v.into_map().map_err(|_| req_id)?,
        _ => return Err(req_id),
    };
    if it.next().is_some() {
        return Err(req_id);
    }
    Ok(Request { req_id, kind, body })
}

type Handled = Result<(Vec<u8>, Option<SpaceEvent>), Refusal>;

fn ok_body(f: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut w = Writer::new();
    f(&mut w);
    w.into_bytes()
}

const EMPTY_MAP: &[u8] = &[0xa0];

fn internal(_: StoreError) -> Refusal {
    Refusal::new(Status::ServerError, Detail::Internal)
}

fn u16_id(v: Value) -> Result<[u8; 16], Refusal> {
    Ok(v.into_fixed()?)
}

/// The sync server's request handling.
pub struct Service {
    store: Arc<dyn Store>,
    config: Config,
    clock: Arc<dyn Clock>,
    space_locks: Mutex<HashMap<SpaceId, Arc<Mutex<()>>>>,
    creations: RateLimiter<IpAddr>,
    mailbox_requests: RateLimiter<IpAddr>,
    envelope_uploads: RateLimiter<SpaceId>,
    appends: RateLimiter<SpaceId>,
    mailbox_owners: MailboxOwners,
}

impl Service {
    /// A service over `store`.
    pub fn new(store: Arc<dyn Store>, config: Config, clock: Arc<dyn Clock>) -> Self {
        Self {
            creations: RateLimiter::new(config.creations_per_ip_per_hour, 3600),
            mailbox_requests: RateLimiter::new(config.mailbox_requests_per_ip_per_minute, 60),
            envelope_uploads: RateLimiter::new(config.envelopes_per_space_per_minute, 60),
            appends: RateLimiter::new(config.appends_per_space_per_minute, 60),
            store,
            config,
            clock,
            space_locks: Mutex::new(HashMap::new()),
            mailbox_owners: MailboxOwners::default(),
        }
    }

    /// The configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Deletes expired mailboxes and nameplates, deleted spaces past their
    /// grace period and stale uploads. The network layer runs this
    /// periodically.
    pub fn purge(&self) -> Result<(), StoreError> {
        let now = self.clock.now();
        self.mailbox_owners.sweep(now);
        self.store.purge(PurgePolicy {
            now,
            deleted_before: now.saturating_sub(self.config.deletion_grace_seconds),
            stale_uploads_before: now.saturating_sub(self.config.stale_upload_seconds),
        })
    }

    /// Serialises writes to one space. Holding the lock while checking and
    /// storing makes the checks exact; the store's own compare-and-swap is a
    /// second line of defence.
    fn lock_space(&self, space: &SpaceId) -> Arc<Mutex<()>> {
        let mut locks = self
            .space_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if locks.len() > 10_000 {
            locks.retain(|_, l| Arc::strong_count(l) > 1);
        }
        locks.entry(*space).or_default().clone()
    }

    fn state(&self, space: &SpaceId) -> Result<SpaceState, Refusal> {
        self.store
            .space_state(space)
            .map_err(internal)?
            // Reported like a key that isn't on the list, so Auth is no
            // oracle for which space ids exist.
            .ok_or(Refusal::unauthorised(Detail::AuthFailed))
    }

    /// Handles one binary message on a space connection.
    pub fn handle_space(&self, conn: &mut Connection, bytes: &[u8]) -> Reply {
        let req = match parse_frame(bytes) {
            Ok(r) => r,
            Err(req_id) => {
                return Reply::Send {
                    frame: refusal_frame(req_id, Refusal::malformed(Detail::Malformed)),
                    close: req_id == 0 || conn.session.is_none(),
                    event: None,
                };
            }
        };
        let req_id = req.req_id;
        let authenticated = conn.session.is_some();
        let kind = req.kind;
        let result = self.space_request(conn, req);
        let (frame, close, event) = match result {
            Ok((body, event)) => (
                response(req_id, Status::Ok, &body),
                false,
                event.map(Event::Space),
            ),
            Err(r) => {
                let frame = match (r.detail, conn.session) {
                    (Detail::Conflict, Some(s)) => self.conflict_frame(req_id, &s.space),
                    (Detail::StaleEpoch, Some(s)) => self.stale_epoch_frame(req_id, &s.space),
                    _ => refusal_frame(req_id, r),
                };
                // Before authentication, any failure ends the connection:
                // each challenge allows one attempt. A device that left
                // the access list is disconnected too.
                let close = !authenticated || r.detail == Detail::NoLongerOnList;
                (frame, close, None)
            }
        };
        tracing::debug!(request = kind, closed = close, "space request");
        Reply::Send {
            frame,
            close,
            event,
        }
    }

    fn conflict_frame(&self, req_id: u64, space: &SpaceId) -> Vec<u8> {
        match self.store.space_state(space) {
            Ok(Some(s)) => {
                let body = ok_body(|w| {
                    w.map(2)
                        .uint(1)
                        .uint(s.head_seq)
                        .uint(2)
                        .bytes(&s.head_hash);
                });
                response(req_id, Status::Conflict, &body)
            }
            _ => refusal_frame(req_id, Refusal::new(Status::ServerError, Detail::Internal)),
        }
    }

    fn stale_epoch_frame(&self, req_id: u64, space: &SpaceId) -> Vec<u8> {
        match self.store.space_state(space) {
            Ok(Some(s)) => {
                let body = ok_body(|w| {
                    w.map(2).uint(1).uint(s.epoch).uint(2).uint(s.head_seq);
                });
                response(req_id, Status::StaleEpoch, &body)
            }
            _ => refusal_frame(req_id, Refusal::new(Status::ServerError, Detail::Internal)),
        }
    }

    fn space_request(&self, conn: &mut Connection, req: Request) -> Handled {
        let Some(session) = conn.session else {
            return match req.kind {
                1 => self.auth(conn, req.body),
                2 => self.create_space(conn, req.body),
                _ => Err(Refusal::unauthorised(Detail::NotAuthenticated)),
            };
        };
        let state = self.state(&session.space)?;
        let flag = state
            .device(&session.device)
            .map(|e| e.flag)
            .ok_or(Refusal::unauthorised(Detail::NoLongerOnList))?;
        let body = req.body;
        match req.kind {
            1 | 2 => Err(Refusal::malformed(Detail::AlreadyAuthenticated)),
            3 => self.append(&session, flag, body),
            4 => self.fetch_log(&session, body),
            5 => self.upload_envelope(&session, flag, body),
            6 => self.fetch_envelopes(&session, body),
            7 => self.list_documents(&session, body),
            8 => self.put_media(&session, flag, body),
            9 => self.get_media(&session, body),
            10 => {
                body.finish()?;
                self.get_access_list(&state)
            }
            11 => self.register_push(&session, body),
            20..=25 => Err(Refusal::malformed(Detail::WrongEndpoint)),
            _ => Err(Refusal::malformed(Detail::UnknownRequest)),
        }
    }

    fn auth(&self, conn: &mut Connection, mut body: MapReader) -> Handled {
        let version = body.required(1)?.into_uint()?;
        let space: SpaceId = u16_id(body.required(2)?)?;
        let device: DeviceId = u16_id(body.required(3)?)?;
        let sig: [u8; 64] = body.required(4)?.into_fixed()?;
        body.finish()?;
        if !PROTOCOL_VERSIONS.contains(&version) {
            return Err(Refusal::new(Status::Unsupported, Detail::Unsupported));
        }
        let state = self.state(&space)?;
        let entry = state
            .device(&device)
            .ok_or(Refusal::unauthorised(Detail::AuthFailed))?;
        if !verify_connection(
            &entry.content_key,
            &self.config.origin,
            &space,
            &conn.challenge,
            &conn.exporter,
            &sig,
        ) {
            return Err(Refusal::unauthorised(Detail::AuthFailed));
        }
        conn.session = Some(Session { space, device });
        Ok((auth_ok(&state), None))
    }

    fn create_space(&self, conn: &mut Connection, mut body: MapReader) -> Handled {
        let version = body.required(1)?.into_uint()?;
        let space: SpaceId = u16_id(body.required(2)?)?;
        let entry = LogEntry::from_value(body.required(3)?)?;
        let sig: [u8; 64] = body.required(4)?.into_fixed()?;
        let token = body.optional(5).map(Value::into_bytes).transpose()?;
        body.finish()?;
        if !PROTOCOL_VERSIONS.contains(&version) {
            return Err(Refusal::new(Status::Unsupported, Detail::Unsupported));
        }
        if !self.config.creation_tokens.is_empty() {
            let presented = token.unwrap_or_default();
            let valid = self
                .config
                .creation_tokens
                .iter()
                .fold(false, |acc, t| acc | bool::from(t.ct_eq(&presented)));
            if !valid {
                return Err(Refusal::unauthorised(Detail::TokenRequired));
            }
        }
        let now = self.clock.now();
        if !self.creations.allow(ip_key(conn.ip), now) {
            return Err(Refusal::new(Status::RateLimited, Detail::RateLimited));
        }
        let lock = self.lock_space(&space);
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.store.space_state(&space).map_err(internal)?.is_some() {
            return Err(Refusal::new(Status::Taken, Detail::SpaceExists));
        }
        let state = rules::check_genesis(
            &space,
            &entry,
            &sig,
            &self.config.origin,
            &conn.challenge,
            &conn.exporter,
            now,
        )?;
        let stored = stored_entry(&entry, now);
        match self.store.create_space(&space, &stored, &state) {
            Ok(()) => {}
            Err(StoreError::Exists) => {
                return Err(Refusal::new(Status::Taken, Detail::SpaceExists));
            }
            Err(e) => return Err(internal(e)),
        }
        conn.session = Some(Session {
            space,
            device: state.access[0].device_id,
        });
        Ok((auth_ok(&state), None))
    }

    fn append(&self, s: &Session, flag: Flag, mut body: MapReader) -> Handled {
        // Device-only keys connect and download only.
        if flag == Flag::Device {
            return Err(Refusal::unauthorised(Detail::OpNotAllowed));
        }
        let entry = LogEntry::from_value(body.required(1)?)?;
        body.finish()?;
        let now = self.clock.now();
        let lock = self.lock_space(&s.space);
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = self.state(&s.space)?;
        let next = rules::check_append(&state, &s.space, &entry, now, self.config.key_limits)?;
        let removed: Arc<[DeviceId]> = state
            .access
            .iter()
            .filter(|e| next.device(&e.device_id).is_none())
            .map(|e| e.device_id)
            .collect();
        let stored = stored_entry(&entry, now);
        // Over quota plus the log margin, accept only entries that keep the
        // space manageable without letting it grow without bound (wire
        // format 11.5, "Storage quota").
        let used = self.store.bytes_used(&s.space).map_err(internal)?;
        let limit = self
            .config
            .space_quota_bytes
            .saturating_add(self.config.log_margin_bytes);
        if used.saturating_add(stored.size()) > limit
            && !allowed_over_quota(&state, &entry, !removed.is_empty(), now)
        {
            return Err(Refusal::new(Status::QuotaExceeded, Detail::Quota));
        }
        if !self.appends.allow(s.space, now) {
            return Err(Refusal::new(Status::RateLimited, Detail::RateLimited));
        }
        match self.store.append_entry(&s.space, &stored, &next) {
            Ok(()) => {}
            Err(StoreError::Conflict) => {
                return Err(Refusal::new(Status::Conflict, Detail::Conflict));
            }
            Err(e) => return Err(internal(e)),
        }
        let cursor = self.store.latest_cursor(&s.space).map_err(internal)?;
        let body = ok_body(|w| {
            w.map(2)
                .uint(1)
                .uint(next.head_seq)
                .uint(2)
                .bytes(&next.head_hash);
        });
        Ok((
            body,
            Some(SpaceEvent {
                space: s.space,
                head_seq: next.head_seq,
                cursor,
                removed,
            }),
        ))
    }

    fn fetch_log(&self, s: &Session, mut body: MapReader) -> Handled {
        let from = body.required(1)?.into_uint()?;
        let limit = body
            .optional(2)
            .map(Value::into_uint)
            .transpose()?
            .unwrap_or(MAX_FETCH_ENTRIES)
            .min(MAX_FETCH_ENTRIES);
        let parts = body.required(3)?.into_uint()?;
        body.finish()?;
        if parts > 3 {
            return Err(Refusal::malformed(Detail::Malformed));
        }
        let (bodies, wraps) = (parts & 1 != 0, parts & 2 != 0);
        let state = self.state(&s.space)?;
        let tail = ok_body(|w| {
            w.uint(2)
                .uint(state.head_seq)
                .uint(3)
                .bytes(&state.head_hash);
        });
        // Response frame overhead: array and status heads, the body map
        // head, key 1 and the list head, plus the tail.
        let budget = MAX_FRAME - 32 - tail.len();
        let mut items = Writer::new();
        let mut count = 0u64;
        let mut next_seq = from;
        'outer: while count < limit && next_seq <= state.head_seq {
            let page = self
                .store
                .entries(&s.space, next_seq, 64)
                .map_err(internal)?;
            if page.is_empty() {
                break;
            }
            for e in page {
                if count >= limit || e.seq > state.head_seq {
                    break 'outer;
                }
                let mut one = Writer::new();
                one.array(5).bytes(&e.header_bytes).bytes(&e.signature);
                match (bodies, &e.body) {
                    (true, b) => one.bytes(b),
                    (false, _) => one.null(),
                };
                match (wraps, &e.wraps_bytes) {
                    (true, Some(b)) => one.bytes(b),
                    _ => one.null(),
                };
                one.uint(e.received_at);
                let one = one.into_bytes();
                if items.len() + one.len() > budget {
                    break 'outer;
                }
                items.raw(&one);
                count += 1;
                next_seq = e.seq + 1;
            }
        }
        let body = ok_body(|w| {
            w.map(3)
                .uint(1)
                .array(count as usize)
                .raw(&items.into_bytes())
                .raw(&tail);
        });
        Ok((body, None))
    }

    fn upload_envelope(&self, s: &Session, flag: Flag, mut body: MapReader) -> Handled {
        // Decoded by bello-envelope, as clients decode it (opening check 1);
        // the checks after it are the honest server's extra ones (wire
        // format 11.4, type 5).
        let env = decode_envelope(&body.required(1)?)?;
        body.finish()?;
        let h = env.header();
        if h.space_id.0 != s.space {
            return Err(Refusal::malformed(Detail::WrongSpace));
        }
        if h.sender.0 != s.device {
            return Err(Refusal::unauthorised(Detail::SenderMismatch));
        }
        if !matches!(flag, Flag::Admin | Flag::Member) {
            return Err(Refusal::unauthorised(Detail::NotAWriter));
        }
        let now = self.clock.now();
        let lock = self.lock_space(&s.space);
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = self.state(&s.space)?;
        if state.deleted_at.is_some() {
            return Err(Refusal::malformed(Detail::Deleted));
        }
        if h.epoch != state.epoch {
            return Err(Refusal::new(Status::StaleEpoch, Detail::StaleEpoch));
        }
        if h.epoch_key_id.0 != state.epoch_key_id {
            return Err(Refusal::malformed(Detail::EpochKeyId));
        }
        let max_seq = self
            .store
            .max_device_seq(&s.space, &s.device)
            .map_err(internal)?;
        if h.device_seq <= max_seq {
            return Err(Refusal::malformed(Detail::DeviceSeq));
        }
        let log_seq = h.log_position.seq;
        if log_seq > state.head_seq {
            return Err(Refusal::malformed(Detail::LogSeqAhead));
        }
        if log_seq < state.epoch_started_seq {
            return Err(Refusal::malformed(Detail::EpochBeforeLogPosition));
        }
        let named = self.store.entries(&s.space, log_seq, 1).map_err(internal)?;
        if named.first().map(|e| entry_hash(&e.header_bytes)) != Some(h.log_position.entry_hash.0) {
            return Err(Refusal::malformed(Detail::LogHash));
        }
        let sender_key = state
            .device(&s.device)
            .map(|e| e.content_key)
            .ok_or(Refusal::unauthorised(Detail::NoLongerOnList))?;
        let payload = SignedPayload::Envelope {
            header_hash: sha256(env.header_bytes()),
            ciphertext_hash: sha256(env.ciphertext()),
        };
        let sig_ok = VerifyingKey::from_bytes(&sender_key)
            .and_then(|k| k.verify(&payload, env.signature()))
            .is_ok();
        if !sig_ok {
            return Err(Refusal::malformed(Detail::BadEnvelopeSignature));
        }
        let used = self.store.bytes_used(&s.space).map_err(internal)?;
        if used.saturating_add(env.as_bytes().len() as u64) > self.config.space_quota_bytes {
            return Err(Refusal::new(Status::QuotaExceeded, Detail::Quota));
        }
        // Count documents only when this envelope would start a new one.
        if !self
            .store
            .has_document(&s.space, &h.document_id.0)
            .map_err(internal)?
            && self.store.document_count(&s.space).map_err(internal)? >= self.config.max_documents
        {
            return Err(Refusal::new(Status::QuotaExceeded, Detail::Quota));
        }
        if !self.envelope_uploads.allow(s.space, now) {
            return Err(Refusal::new(Status::RateLimited, Detail::RateLimited));
        }
        let cursor = self
            .store
            .put_envelope(
                &s.space,
                &NewEnvelope {
                    document_id: h.document_id.0,
                    sender: h.sender.0,
                    device_seq: h.device_seq,
                    received_at: now,
                    bytes: env.as_bytes(),
                },
            )
            .map_err(internal)?;
        let body = ok_body(|w| {
            w.map(1).uint(1).uint(cursor);
        });
        Ok((
            body,
            Some(SpaceEvent {
                space: s.space,
                head_seq: state.head_seq,
                cursor,
                removed: Arc::from([]),
            }),
        ))
    }

    fn fetch_envelopes(&self, s: &Session, mut body: MapReader) -> Handled {
        let doc: [u8; 16] = u16_id(body.required(1)?)?;
        let mut after = body.required(2)?.into_uint()?;
        let limit = body
            .optional(3)
            .map(Value::into_uint)
            .transpose()?
            .unwrap_or(MAX_FETCH_ENVELOPES)
            .min(MAX_FETCH_ENVELOPES);
        body.finish()?;
        let budget = MAX_FRAME - 32;
        let mut items = Writer::new();
        let mut count = 0u64;
        let mut more = false;
        'outer: loop {
            let page = self
                .store
                .envelopes(&s.space, &doc, after, 32)
                .map_err(internal)?;
            if page.is_empty() {
                break;
            }
            for e in page {
                if count >= limit {
                    more = true;
                    break 'outer;
                }
                let mut one = Writer::new();
                one.array(3)
                    .uint(e.cursor)
                    .uint(e.received_at)
                    .raw(&e.bytes);
                let one = one.into_bytes();
                if items.len() + one.len() > budget {
                    more = true;
                    break 'outer;
                }
                items.raw(&one);
                count += 1;
                after = e.cursor;
            }
        }
        let body = ok_body(|w| {
            w.map(2)
                .uint(1)
                .array(count as usize)
                .raw(&items.into_bytes())
                .uint(2)
                .bool(more);
        });
        Ok((body, None))
    }

    fn list_documents(&self, s: &Session, mut body: MapReader) -> Handled {
        let after = body.required(1)?.into_uint()?;
        body.finish()?;
        let (docs, latest) = self.store.documents(&s.space, after).map_err(internal)?;
        let body = ok_body(|w| {
            w.map(2).uint(1).array(docs.len());
            for (d, c) in &docs {
                w.array(2).bytes(d).uint(*c);
            }
            w.uint(2).uint(latest);
        });
        Ok((body, None))
    }

    fn put_media(&self, s: &Session, flag: Flag, mut body: MapReader) -> Handled {
        let address: Hash32 = body.required(1)?.into_fixed()?;
        let total = body.required(2)?.into_uint()?;
        let offset = body.required(3)?.into_uint()?;
        let part = body.required(4)?.into_bytes()?;
        body.finish()?;
        if !matches!(flag, Flag::Admin | Flag::Member) {
            return Err(Refusal::unauthorised(Detail::NotAWriter));
        }
        if part.len() > MAX_MEDIA_PART {
            return Err(Refusal::new(Status::TooLarge, Detail::TooLarge));
        }
        if total > self.config.max_media_bytes {
            return Err(Refusal::new(Status::TooLarge, Detail::MediaLength));
        }
        if part.is_empty() || offset.saturating_add(part.len() as u64) > total {
            return Err(Refusal::malformed(Detail::MediaLength));
        }
        let now = self.clock.now();
        let lock = self.lock_space(&s.space);
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = self.state(&s.space)?;
        if state.deleted_at.is_some() {
            return Err(Refusal::malformed(Detail::Deleted));
        }
        let status = self
            .store
            .media_status(&s.space, &address)
            .map_err(internal)?;
        let complete_body = |received: u64, complete: bool| {
            ok_body(|w| {
                w.map(2).uint(1).uint(received).uint(2).bool(complete);
            })
        };
        match status {
            Some(st) if st.complete => {
                // Already stored: nothing to upload again.
                if st.total != total {
                    return Err(Refusal::malformed(Detail::MediaLength));
                }
                return Ok((complete_body(total, true), None));
            }
            _ if offset == 0 => {
                let partial = status.map_or(0, |st| st.received);
                let used = self.store.bytes_used(&s.space).map_err(internal)?;
                if used.saturating_sub(partial).saturating_add(total)
                    > self.config.space_quota_bytes
                {
                    return Err(Refusal::new(Status::QuotaExceeded, Detail::Quota));
                }
                self.store
                    .media_start(&s.space, &address, total, now)
                    .map_err(internal)?;
            }
            Some(st) if st.total == total && st.received == offset => {}
            _ => return Err(Refusal::malformed(Detail::MediaOffset)),
        }
        self.store
            .media_append(&s.space, &address, &part, now)
            .map_err(internal)?;
        let received = offset + part.len() as u64;
        if received < total {
            return Ok((complete_body(received, false), None));
        }
        let hash = self
            .store
            .media_hash(&s.space, &address)
            .map_err(internal)?;
        if hash != address {
            self.store
                .media_discard(&s.space, &address)
                .map_err(internal)?;
            return Err(Refusal::malformed(Detail::MediaHash));
        }
        self.store
            .media_complete(&s.space, &address)
            .map_err(internal)?;
        Ok((complete_body(total, true), None))
    }

    fn get_media(&self, s: &Session, mut body: MapReader) -> Handled {
        let address: Hash32 = body.required(1)?.into_fixed()?;
        let offset = body.required(2)?.into_uint()?;
        let length = body.required(3)?.into_uint()?;
        body.finish()?;
        if length > MAX_MEDIA_PART as u64 {
            return Err(Refusal::new(Status::TooLarge, Detail::TooLarge));
        }
        let st = self
            .store
            .media_status(&s.space, &address)
            .map_err(internal)?
            .filter(|st| st.complete)
            .ok_or(Refusal::new(Status::NotFound, Detail::Malformed))?;
        if offset > st.total {
            return Err(Refusal::malformed(Detail::MediaOffset));
        }
        let bytes = self
            .store
            .media_read(&s.space, &address, offset, length)
            .map_err(internal)?;
        let body = ok_body(|w| {
            w.map(2).uint(1).bytes(&bytes).uint(2).uint(st.total);
        });
        Ok((body, None))
    }

    fn get_access_list(&self, state: &SpaceState) -> Handled {
        let body = ok_body(|w| {
            w.map(3).uint(1).array(state.access.len());
            for e in &state.access {
                let n = 5 + usize::from(e.log_key.is_some()) + usize::from(e.sponsor.is_some());
                w.map(n).uint(1).bytes(&e.device_id).uint(2);
                write_signing_key(w, &e.content_key);
                if let Some(l) = &e.log_key {
                    write_signing_key(w.uint(3), l);
                }
                w.uint(4).uint(e.flag.code());
                if let Some(sp) = &e.sponsor {
                    w.uint(5).bytes(sp);
                }
                w.uint(6).uint(e.added_seq).uint(7).uint(e.added_at);
            }
            w.uint(2).array(state.proposals.len());
            for p in &state.proposals {
                w.map(3).uint(1);
                p.reference.write(w);
                w.uint(2).uint(p.received_at).uint(3).uint(p.status.code());
            }
            w.uint(3).uint(state.head_seq);
        });
        Ok((body, None))
    }

    fn register_push(&self, s: &Session, mut body: MapReader) -> Handled {
        let platform = body.required(1)?.into_uint()?;
        let token = body.optional(2).map(Value::into_bytes).transpose()?;
        body.finish()?;
        if !(1..=3).contains(&platform) {
            return Err(Refusal::malformed(Detail::Malformed));
        }
        if let Some(t) = &token {
            if t.is_empty() {
                return Err(Refusal::malformed(Detail::Malformed));
            }
            if t.len() > MAX_PUSH_TOKEN {
                return Err(Refusal::new(Status::TooLarge, Detail::TooLarge));
            }
        }
        self.store
            .set_push_token(&s.space, &s.device, platform, token.as_deref())
            .map_err(internal)?;
        Ok((EMPTY_MAP.to_vec(), None))
    }

    /// Handles one binary message on a mailbox connection.
    pub fn handle_mailbox(&self, ip: IpAddr, bytes: &[u8]) -> Reply {
        let req = match parse_frame(bytes) {
            Ok(r) => r,
            Err(req_id) => {
                return Reply::Send {
                    frame: refusal_frame(req_id, Refusal::malformed(Detail::Malformed)),
                    close: req_id == 0,
                    event: None,
                };
            }
        };
        let req_id = req.req_id;
        if !self.mailbox_requests.allow(ip_key(ip), self.clock.now()) {
            return Reply::send(refusal_frame(
                req_id,
                Refusal::new(Status::RateLimited, Detail::RateLimited),
            ));
        }
        let kind = req.kind;
        let reply = match self.mailbox_request(ip_key(ip), req) {
            Ok(MailboxOutcome::Body(body)) => Reply::send(response(req_id, Status::Ok, &body)),
            Ok(MailboxOutcome::Changed(body, id)) => Reply::Send {
                frame: response(req_id, Status::Ok, &body),
                close: false,
                event: Some(Event::Mailbox(id)),
            },
            Ok(MailboxOutcome::Wait {
                mailbox,
                slot,
                wait_ms,
            }) => Reply::Wait {
                req_id,
                mailbox,
                slot,
                wait_ms,
            },
            Err(r) => Reply::send(refusal_frame(req_id, r)),
        };
        tracing::debug!(request = kind, "mailbox request");
        reply
    }

    fn mailbox_request(&self, ip: IpAddr, req: Request) -> Result<MailboxOutcome, Refusal> {
        let b = req.body;
        match req.kind {
            20 => self.mailbox_create(ip, b),
            21 => self.mailbox_post(b),
            22 => self.mailbox_fetch(b),
            23 => {
                b.finish()?;
                self.nameplate_allocate(ip)
            }
            24 => self.nameplate_claim(b),
            25 => self.mailbox_close(b),
            1..=11 => Err(Refusal::malformed(Detail::WrongEndpoint)),
            _ => Err(Refusal::malformed(Detail::UnknownRequest)),
        }
    }

    /// Checks a mailbox is open and unexpired.
    fn open_mailbox(&self, id: &[u8; 16]) -> Result<(), Refusal> {
        let info = self
            .store
            .mailbox(id)
            .map_err(internal)?
            .filter(|m| !m.closed)
            .ok_or(Refusal::new(Status::NotFound, Detail::NoSuchMailbox))?;
        if info.expires_at <= self.clock.now() {
            return Err(Refusal::new(Status::Expired, Detail::MailboxExpired));
        }
        Ok(())
    }

    /// Checks the global and per-IP mailbox caps before creating one.
    fn mailbox_room(&self, ip: IpAddr) -> Result<(), Refusal> {
        let full = Refusal::new(Status::QuotaExceeded, Detail::Quota);
        let (open, bytes) = self.store.mailbox_usage().map_err(internal)?;
        if open >= self.config.max_mailboxes || bytes >= self.config.max_mailbox_bytes {
            return Err(full);
        }
        if self
            .mailbox_owners
            .full(ip, self.clock.now(), self.config.max_mailboxes_per_ip)
        {
            return Err(full);
        }
        Ok(())
    }

    fn mailbox_create(&self, ip: IpAddr, mut b: MapReader) -> Result<MailboxOutcome, Refusal> {
        let id = u16_id(b.required(1)?)?;
        let purpose = b.required(2)?.into_uint()?;
        let lifetime = b.optional(3).map(Value::into_uint).transpose()?;
        b.finish()?;
        let max = match purpose {
            1 => PAIRING_LIFETIME,
            2 => INVITATION_LIFETIME,
            _ => return Err(Refusal::malformed(Detail::BadPurpose)),
        };
        let lifetime = lifetime.unwrap_or(max);
        if lifetime == 0 || lifetime > max {
            return Err(Refusal::malformed(Detail::BadLifetime));
        }
        self.mailbox_room(ip)?;
        let expires_at = self.clock.now() + lifetime;
        match self.store.mailbox_create(&id, purpose, expires_at) {
            Ok(()) => self.mailbox_owners.add(id, ip, expires_at),
            Err(StoreError::Exists) => {
                return Err(Refusal::new(Status::Taken, Detail::MailboxExists));
            }
            Err(e) => return Err(internal(e)),
        }
        Ok(MailboxOutcome::Body(ok_body(|w| {
            w.map(1).uint(1).uint(expires_at);
        })))
    }

    fn mailbox_post(&self, mut b: MapReader) -> Result<MailboxOutcome, Refusal> {
        let id = u16_id(b.required(1)?)?;
        let slot = b.required(2)?.into_uint()?;
        let msg = b.required(3)?.into_bytes()?;
        b.finish()?;
        if slot > MAX_SLOT {
            return Err(Refusal::malformed(Detail::BadSlot));
        }
        if msg.len() > MAX_MAILBOX_MESSAGE {
            return Err(Refusal::new(Status::TooLarge, Detail::TooLarge));
        }
        self.open_mailbox(&id)?;
        let (_, bytes) = self.store.mailbox_usage().map_err(internal)?;
        if bytes.saturating_add(msg.len() as u64) > self.config.max_mailbox_bytes {
            return Err(Refusal::new(Status::QuotaExceeded, Detail::Quota));
        }
        match self.store.mailbox_post(&id, slot, &msg) {
            Ok(()) => Ok(MailboxOutcome::Changed(EMPTY_MAP.to_vec(), id)),
            Err(StoreError::Exists) => Err(Refusal::new(Status::Taken, Detail::SlotTaken)),
            Err(e) => Err(internal(e)),
        }
    }

    fn mailbox_fetch(&self, mut b: MapReader) -> Result<MailboxOutcome, Refusal> {
        let id = u16_id(b.required(1)?)?;
        let slot = b.required(2)?.into_uint()?;
        let wait_ms = b
            .optional(3)
            .map(Value::into_uint)
            .transpose()?
            .unwrap_or(0);
        b.finish()?;
        if slot > MAX_SLOT {
            return Err(Refusal::malformed(Detail::BadSlot));
        }
        if wait_ms > MAX_WAIT_MS {
            return Err(Refusal::malformed(Detail::Malformed));
        }
        match self.fetch_slot(&id, slot)? {
            Some(body) => Ok(MailboxOutcome::Body(body)),
            None if wait_ms > 0 => Ok(MailboxOutcome::Wait {
                mailbox: id,
                slot,
                wait_ms,
            }),
            None => Err(Refusal::new(Status::NotFound, Detail::SlotEmpty)),
        }
    }

    fn fetch_slot(&self, id: &[u8; 16], slot: u64) -> Result<Option<Vec<u8>>, Refusal> {
        self.open_mailbox(id)?;
        let msg = self.store.mailbox_fetch(id, slot).map_err(internal)?;
        Ok(msg.map(|m| {
            ok_body(|w| {
                w.map(1).uint(1).bytes(&m);
            })
        }))
    }

    /// Answers a waiting `MailboxFetch`: the slot's contents, or status 3
    /// if it is still empty.
    pub fn mailbox_fetch_now(&self, req_id: u64, mailbox: &[u8; 16], slot: u64) -> Option<Vec<u8>> {
        match self.fetch_slot(mailbox, slot) {
            Ok(Some(body)) => Some(response(req_id, Status::Ok, &body)),
            Ok(None) => None,
            Err(r) => Some(refusal_frame(req_id, r)),
        }
    }

    /// The response for a wait that ended with the slot still empty.
    pub fn mailbox_wait_ended(req_id: u64) -> Vec<u8> {
        refusal_frame(req_id, Refusal::new(Status::NotFound, Detail::SlotEmpty))
    }

    fn nameplate_allocate(&self, ip: IpAddr) -> Result<MailboxOutcome, Refusal> {
        self.mailbox_room(ip)?;
        let now = self.clock.now();
        let in_use = self.store.nameplate_count().map_err(internal)?;
        // Numbers start at three digits and grow a digit whenever half of
        // the current range is in use.
        let mut digits = 3u32;
        while digits < 9 && in_use * 2 >= 9 * 10u64.pow(digits - 1) {
            digits += 1;
        }
        let low = 10u64.pow(digits - 1);
        let span = 9 * low;
        let mailbox: [u8; 16] = random()?;
        let expires_at = now + PAIRING_LIFETIME;
        self.store
            .mailbox_create(&mailbox, 1, expires_at)
            .map_err(internal)?;
        self.mailbox_owners.add(mailbox, ip, expires_at);
        for _ in 0..32 {
            let r = u64::from_be_bytes(random()?);
            let number = low + r % span;
            match self.store.nameplate_insert(number, &mailbox, expires_at) {
                Ok(()) => {
                    return Ok(MailboxOutcome::Body(ok_body(|w| {
                        w.map(3)
                            .uint(1)
                            .uint(number)
                            .uint(2)
                            .bytes(&mailbox)
                            .uint(3)
                            .uint(expires_at);
                    })));
                }
                Err(StoreError::Exists) => continue,
                Err(e) => return Err(internal(e)),
            }
        }
        Err(Refusal::new(
            Status::RateLimited,
            Detail::NameplatesExhausted,
        ))
    }

    fn nameplate_claim(&self, mut b: MapReader) -> Result<MailboxOutcome, Refusal> {
        let number = b.required(1)?.into_uint()?;
        b.finish()?;
        let (mailbox, expires_at) = self
            .store
            .nameplate_take(number)
            .map_err(internal)?
            .ok_or(Refusal::new(Status::NotFound, Detail::NoSuchNameplate))?;
        if expires_at <= self.clock.now() {
            return Err(Refusal::new(Status::NotFound, Detail::NoSuchNameplate));
        }
        Ok(MailboxOutcome::Body(ok_body(|w| {
            w.map(1).uint(1).bytes(&mailbox);
        })))
    }

    fn mailbox_close(&self, mut b: MapReader) -> Result<MailboxOutcome, Refusal> {
        let id = u16_id(b.required(1)?)?;
        b.finish()?;
        self.store
            .mailbox(&id)
            .map_err(internal)?
            .filter(|m| !m.closed)
            .ok_or(Refusal::new(Status::NotFound, Detail::NoSuchMailbox))?;
        self.store.mailbox_close(&id).map_err(internal)?;
        self.mailbox_owners.remove(&id);
        Ok(MailboxOutcome::Changed(EMPTY_MAP.to_vec(), id))
    }
}

enum MailboxOutcome {
    Body(Vec<u8>),
    /// A body, and the mailbox whose waiters to wake.
    Changed(Vec<u8>, [u8; 16]),
    Wait {
        mailbox: [u8; 16],
        slot: u64,
        wait_ms: u64,
    },
}

fn random<const N: usize>() -> Result<[u8; N], Refusal> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| Refusal::new(Status::ServerError, Detail::Internal))?;
    Ok(b)
}

fn auth_ok(state: &SpaceState) -> Vec<u8> {
    ok_body(|w| {
        w.map(3)
            .uint(1)
            .uint(state.head_seq)
            .uint(2)
            .bytes(&state.head_hash)
            .uint(3)
            .uint(state.epoch);
    })
}

fn stored_entry(entry: &LogEntry, now: u64) -> StoredEntry {
    StoredEntry {
        seq: entry.header.seq,
        header_bytes: entry.header_bytes.clone(),
        signature: entry.signature,
        body: entry.body.clone(),
        wraps_bytes: entry.wraps_bytes.clone(),
        received_at: now,
    }
}

/// Which address created each open mailbox, for the per-IP cap. Kept in
/// memory only, so no IP address is ever written to storage; after a
/// restart older mailboxes simply don't count.
#[derive(Default)]
struct MailboxOwners(Mutex<Owners>);

#[derive(Default)]
struct Owners {
    by_id: HashMap<[u8; 16], (IpAddr, u64)>,
    per_ip: HashMap<IpAddr, usize>,
}

impl MailboxOwners {
    fn lock(&self) -> std::sync::MutexGuard<'_, Owners> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn add(&self, id: [u8; 16], ip: IpAddr, expires_at: u64) {
        let mut o = self.lock();
        o.by_id.insert(id, (ip, expires_at));
        *o.per_ip.entry(ip).or_default() += 1;
    }

    fn remove(&self, id: &[u8; 16]) {
        let mut o = self.lock();
        if let Some((ip, _)) = o.by_id.remove(id) {
            Owners::release(&mut o.per_ip, ip);
        }
    }

    /// Whether `ip` has `cap` open mailboxes. Expired ones are forgotten
    /// first, but only when `ip` looks full, so the usual case is O(1).
    fn full(&self, ip: IpAddr, now: u64, cap: usize) -> bool {
        let mut o = self.lock();
        if o.per_ip.get(&ip).copied().unwrap_or(0) < cap {
            return false;
        }
        let expired: Vec<([u8; 16], IpAddr)> = o
            .by_id
            .iter()
            .filter(|(_, (owner, exp))| *owner == ip && *exp <= now)
            .map(|(id, (owner, _))| (*id, *owner))
            .collect();
        for (id, owner) in expired {
            o.by_id.remove(&id);
            Owners::release(&mut o.per_ip, owner);
        }
        o.per_ip.get(&ip).copied().unwrap_or(0) >= cap
    }

    /// Forgets every expired mailbox.
    fn sweep(&self, now: u64) {
        let mut o = self.lock();
        let expired: Vec<([u8; 16], IpAddr)> = o
            .by_id
            .iter()
            .filter(|(_, (_, exp))| *exp <= now)
            .map(|(id, (owner, _))| (*id, *owner))
            .collect();
        for (id, owner) in expired {
            o.by_id.remove(&id);
            Owners::release(&mut o.per_ip, owner);
        }
    }
}

impl Owners {
    fn release(per_ip: &mut HashMap<IpAddr, usize>, ip: IpAddr) {
        if let Some(n) = per_ip.get_mut(&ip) {
            *n -= 1;
            if *n == 0 {
                per_ip.remove(&ip);
            }
        }
    }
}

/// Whether a space past its quota plus the log margin may still take
/// `entry` (already accepted by the append checks against `state`).
///
/// Accepted: the recovery key's entry (its shape is fixed by the rules: one
/// `add` and its activation proposal), but only if no recovery proposal was
/// received in the last 72 hours; otherwise an entry with no top-level
/// `add` or `propose` that removes a key, is the new-epoch entry a
/// self-removal requires, or cancels or executes a proposal. Each kind is
/// bounded: removals consume a list that only a recovery entry can refill,
/// at most one key per 72 hours; cancels and executes consume at most the
/// 64 pending admin proposals, which can't be replenished while proposing
/// is refused. So the space stays manageable (a lost device can be removed,
/// a thief's proposal cancelled, a kit recovery started and activated) and
/// its growth past quota stays bounded.
fn allowed_over_quota(state: &SpaceState, entry: &LogEntry, removes_a_key: bool, now: u64) -> bool {
    let ops = &entry.header.ops;
    if state
        .log_signer(&entry.header.signer)
        .is_some_and(|e| e.flag == Flag::Recovery)
    {
        // Without this, a recovery entry, its device removing itself and
        // the rotate that follows could be repeated without bound.
        return !state.proposals.iter().any(|p| {
            p.proposer_flag == Flag::Recovery
                && now < p.received_at.saturating_add(rules::PROPOSAL_DELAY)
        });
    }
    if ops
        .iter()
        .any(|op| matches!(op, AccessOp::Add(_) | AccessOp::Propose(_)))
    {
        return false;
    }
    removes_a_key
        || state.self_removed.is_some()
        || ops
            .iter()
            .any(|op| matches!(op, AccessOp::Cancel(_) | AccessOp::Execute(_)))
}
