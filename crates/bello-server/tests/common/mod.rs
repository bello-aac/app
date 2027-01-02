// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Test helpers: devices with keys, a client-side view of a log that
//! builds signed entries, envelopes, and a test client that talks to an
//! in-process server over real TLS WebSocket connections.

#![allow(dead_code)]

use std::sync::Arc;

use bello_cbor::Value;
use bello_crypto::SpaceId as CryptoSpaceId;
use bello_crypto::sign::{SignedPayload, SigningKey};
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
    bello_cbor::encode(&Value::Array(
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
    .unwrap()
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
    let header_bytes = bello_cbor::encode(&Value::Map(fields)).unwrap();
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
    bello_cbor::decode(&e.encode()).unwrap()
}

pub mod net {
    //! The in-process server and test client.

    use super::*;
    use bello_server::clock::ManualClock;
    use bello_server::config::Config;
    use bello_server::net::{EXPORTER_LABEL, RunningServer, self_signed, spawn, tls_config};
    use bello_server::service::Service;
    use bello_server::store::{MemoryStore, Store};
    use futures_util::{SinkExt, StreamExt};
    use rustls::pki_types::{CertificateDer, ServerName};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    use tokio_rustls::client::TlsStream;
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::Message;

    /// Server start time for tests.
    pub const T0: u64 = 1_800_000_000;

    pub struct TestServer {
        pub running: Option<RunningServer>,
        pub port: u16,
        pub origin: String,
        pub cert: CertificateDer<'static>,
        pub clock: Arc<ManualClock>,
        pub store: Arc<dyn Store>,
    }

    impl TestServer {
        pub async fn start() -> Self {
            Self::start_with(|_| {}).await
        }

        pub async fn start_with(configure: impl FnOnce(&mut Config)) -> Self {
            Self::start_on(Arc::new(MemoryStore::new()), configure).await
        }

        pub async fn start_on(store: Arc<dyn Store>, configure: impl FnOnce(&mut Config)) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let origin = format!("https://localhost:{port}");
            let (cert, key) = self_signed(&["localhost"]).unwrap();
            let tls = tls_config(vec![cert.clone()], key).unwrap();
            let mut config = Config::new(origin.clone());
            configure(&mut config);
            let clock = Arc::new(ManualClock::new(T0));
            let service = Arc::new(Service::new(store.clone(), config, clock.clone()));
            let running = spawn(listener, tls, service).unwrap();
            Self {
                running: Some(running),
                port,
                origin,
                cert,
                clock,
                store,
            }
        }

        pub async fn space(&self) -> Client {
            Client::connect(self, "/v1/space").await
        }

        pub async fn mailbox(&self) -> Client {
            Client::connect(self, "/v1/mailbox").await
        }

        /// A connection with the space's admin already authenticated, after
        /// creating the space from `log`'s genesis.
        pub async fn create(&self, log: &mut Log, admin: &Dev) -> Client {
            let mut c = self.space().await;
            let genesis = log.genesis(admin);
            let (status, _) = c.create_space(self, log, admin, &genesis).await;
            assert_eq!(status, 0, "create space");
            log.accepted(&genesis);
            c
        }

        /// A new authenticated connection for `dev`.
        pub async fn authed(&self, log: &Log, dev: &Dev) -> Client {
            let mut c = self.space().await;
            let (status, body) = c.auth(self, log, dev).await;
            assert_eq!(status, 0, "auth: {body:?}");
            c
        }
    }

    pub struct Client {
        ws: WebSocketStream<TlsStream<TcpStream>>,
        pub exporter: [u8; 32],
        pub challenge: [u8; 32],
        next_id: u64,
        pub notifies: Vec<Value>,
    }

    pub async fn tls_stream(server: &TestServer) -> TlsStream<TcpStream> {
        try_tls_stream(server).await.expect("TLS connection")
    }

    /// A TLS connection, or the error if the server refused it.
    pub async fn try_tls_stream(server: &TestServer) -> std::io::Result<TlsStream<TcpStream>> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(server.cert.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tcp = TcpStream::connect(("127.0.0.1", server.port))
            .await
            .unwrap();
        TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
    }

    impl Client {
        pub async fn connect(server: &TestServer, path: &str) -> Self {
            let tls = tls_stream(server).await;
            let mut exporter = [0u8; 32];
            tls.get_ref()
                .1
                .export_keying_material(&mut exporter, EXPORTER_LABEL, Some(&[]))
                .unwrap();
            let url = format!("wss://localhost:{}{path}", server.port);
            let (ws, _) = tokio_tungstenite::client_async(url, tls).await.unwrap();
            let mut c = Self {
                ws,
                exporter,
                challenge: [0; 32],
                next_id: 1,
                notifies: Vec::new(),
            };
            let hello = c.recv().await.expect("server hello").into_array().unwrap();
            assert_eq!(hello[0], Value::Uint(1));
            let mut m = hello[1].clone().into_map().unwrap();
            assert_eq!(m.required(1).unwrap(), Value::Array(vec![Value::Uint(1)]));
            c.challenge = m.required(2).unwrap().into_fixed().unwrap();
            c
        }

        /// The next frame, or `None` when the server closed.
        pub async fn recv(&mut self) -> Option<Value> {
            loop {
                match self.ws.next().await? {
                    Ok(Message::Binary(b)) => return Some(bello_cbor::decode(&b).unwrap()),
                    Ok(Message::Close(_)) | Err(_) => return None,
                    Ok(_) => continue,
                }
            }
        }

        pub async fn send_text(&mut self, text: &str) {
            self.ws.send(Message::text(text)).await.unwrap();
        }

        /// Writes raw bytes to the TLS stream under the WebSocket layer.
        pub async fn write_raw_tls(&mut self, bytes: &[u8]) {
            use tokio::io::AsyncWriteExt;
            let tls = self.ws.get_mut();
            tls.write_all(bytes).await.unwrap();
            tls.flush().await.unwrap();
        }

        /// Sends a message, ignoring a reset by the server.
        pub async fn try_send_raw(&mut self, bytes: Vec<u8>) {
            let _ = self.ws.send(Message::binary(bytes)).await;
        }

        pub async fn send_raw(&mut self, bytes: Vec<u8>) {
            self.ws.send(Message::binary(bytes)).await.unwrap();
        }

        /// The next response, keeping notifications aside. Returns
        /// (req-id, status, body).
        pub async fn response(&mut self) -> Option<(u64, u64, Value)> {
            loop {
                let items = self.recv().await?.into_array().unwrap();
                match items[0] {
                    Value::Uint(2) => {
                        let mut it = items.into_iter().skip(1);
                        let id = it.next().unwrap().into_uint().unwrap();
                        let status = it.next().unwrap().into_uint().unwrap();
                        return Some((id, status, it.next().unwrap()));
                    }
                    Value::Uint(3) => self.notifies.push(items[1].clone()),
                    _ => panic!("unexpected frame"),
                }
            }
        }

        /// Sends a request and waits for its response: (status, body).
        pub async fn request(&mut self, kind: u64, body: Vec<(u64, Value)>) -> (u64, Value) {
            self.try_request(kind, body)
                .await
                .expect("connection closed")
        }

        /// Sends a request without waiting; returns its request id.
        pub async fn send_request(&mut self, kind: u64, body: Vec<(u64, Value)>) -> u64 {
            let id = self.next_id;
            self.next_id += 1;
            let frame = Value::Array(vec![Value::Uint(id), Value::Uint(kind), Value::Map(body)]);
            let _ = self
                .ws
                .send(Message::binary(bello_cbor::encode(&frame).unwrap()))
                .await;
            id
        }

        pub async fn try_request(
            &mut self,
            kind: u64,
            body: Vec<(u64, Value)>,
        ) -> Option<(u64, Value)> {
            let id = self.send_request(kind, body).await;
            let (rid, status, body) = self.response().await?;
            assert_eq!(rid, id);
            Some((status, body))
        }

        /// Whether the server has closed the connection.
        pub async fn is_closed(&mut self) -> bool {
            matches!(
                tokio::time::timeout(std::time::Duration::from_secs(2), self.recv()).await,
                Ok(None)
            )
        }

        pub async fn auth(&mut self, server: &TestServer, log: &Log, dev: &Dev) -> (u64, Value) {
            let sig = dev.conn_sig(&server.origin, &log.space, &self.challenge, &self.exporter);
            self.request(
                1,
                vec![
                    (1, Value::Uint(1)),
                    (2, Value::Bytes(log.space.to_vec())),
                    (3, Value::Bytes(dev.id().to_vec())),
                    (4, Value::Bytes(sig.to_vec())),
                ],
            )
            .await
        }

        pub async fn create_space(
            &mut self,
            server: &TestServer,
            log: &Log,
            admin: &Dev,
            genesis: &LogEntry,
        ) -> (u64, Value) {
            let sig = admin.conn_sig(&server.origin, &log.space, &self.challenge, &self.exporter);
            self.request(
                2,
                vec![
                    (1, Value::Uint(1)),
                    (2, Value::Bytes(log.space.to_vec())),
                    (3, entry_value(genesis)),
                    (4, Value::Bytes(sig.to_vec())),
                ],
            )
            .await
        }

        pub async fn append(&mut self, e: &LogEntry) -> (u64, Value) {
            self.request(3, vec![(1, entry_value(e))]).await
        }

        pub async fn upload(&mut self, env: Value) -> (u64, Value) {
            self.request(5, vec![(1, env)]).await
        }
    }

    /// Field `k` of a response body.
    pub fn field(body: &Value, k: u64) -> Value {
        body.clone().into_map().unwrap().required(k).unwrap()
    }

    /// The detail code of a refusal.
    pub fn detail(body: &Value) -> u64 {
        field(body, 1).into_uint().unwrap()
    }
}
