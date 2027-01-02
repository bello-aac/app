// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Transport binding (wire format section 11.1): WebSocket over TLS 1.3,
//! one CBOR item per binary message, on `/v1/space` and `/v1/mailbox`.
//!
//! TLS terminates here, in the same process that checks `Auth`, because
//! the connection signature covers the RFC 9266 `tls-exporter` value of
//! this exact TLS connection. A TLS-terminating proxy in front of the
//! server would change that value and break authentication, as intended.
//! Session resumption is turned off, so every connection runs a full
//! handshake and clients can't carry sessions between spaces.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{self, Bytes, Message, http};

use crate::config::ip_key;
use crate::service::{
    Connection, Endpoint, Event, MAX_FRAME, Reply, Service, notify, refusal_frame, server_hello,
    too_large_frame,
};
use crate::status::{Detail, Refusal};

/// RFC 9266 exporter label.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-Channel-Binding";
/// How long a client has to finish the TLS and WebSocket handshakes.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How often expired mailboxes and deleted spaces are purged.
const PURGE_INTERVAL: Duration = Duration::from_secs(60);

/// A TLS 1.3-only server configuration with session resumption turned
/// off, using the ring provider.
pub fn tls_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    // No resumption: every connection runs a full handshake, so nothing
    // from one space's connection (a session or ticket) can be carried into
    // another's, as wire format 11.1 requires of clients. It also keeps the
    // exporter value fresh for every connection.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    // No 0-RTT data: early data is replayable and precedes the exporter
    // the connection signature binds to. This is rustls's default, set
    // explicitly so a later default can't change it.
    config.max_early_data_size = 0;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// A self-signed certificate and key for `hosts`, for local development
/// and tests. Clients must be given the certificate to trust it.
pub fn self_signed(
    hosts: &[&str],
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), rcgen::Error> {
    let names: Vec<String> = hosts.iter().map(|h| (*h).to_owned()).collect();
    let certified = rcgen::generate_simple_self_signed(names)?;
    let key = PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());
    Ok((certified.cert.der().clone(), key))
}

struct Shared {
    service: Arc<Service>,
    acceptor: TlsAcceptor,
    events: broadcast::Sender<Event>,
    idle: Duration,
    auth_timeout: Duration,
    connections: Arc<ConnTracker>,
}

/// Counts open connections, in total and per IP address (IPv6 by /64).
struct ConnTracker {
    max_total: usize,
    max_per_ip: usize,
    open: Mutex<(usize, HashMap<IpAddr, usize>)>,
}

/// Held for the life of one connection; releases its slot when dropped.
struct ConnSlot {
    tracker: Arc<ConnTracker>,
    ip: IpAddr,
}

impl ConnTracker {
    fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnSlot> {
        let ip = ip_key(ip);
        let mut open = self
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let per_ip = open.1.get(&ip).copied().unwrap_or(0);
        if open.0 >= self.max_total || per_ip >= self.max_per_ip {
            return None;
        }
        open.0 += 1;
        open.1.insert(ip, per_ip + 1);
        Some(ConnSlot {
            tracker: self.clone(),
            ip,
        })
    }
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        let mut open = self
            .tracker
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        open.0 = open.0.saturating_sub(1);
        if let Some(n) = open.1.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                open.1.remove(&self.ip);
            }
        }
    }
}

/// A running server.
pub struct RunningServer {
    /// The address it listens on.
    pub local_addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl RunningServer {
    /// Stops accepting connections and waits for the accept loop to end.
    /// Open connections end when their peers disconnect or go idle.
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
    }
}

/// Starts serving on `listener`.
pub fn spawn(
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    service: Arc<Service>,
) -> std::io::Result<RunningServer> {
    let local_addr = listener.local_addr()?;
    let (shutdown, mut stop) = watch::channel(false);
    let (events, _) = broadcast::channel(1024);
    let config = service.config();
    let shared = Arc::new(Shared {
        idle: Duration::from_secs(config.idle_timeout_seconds.max(1)),
        auth_timeout: Duration::from_secs(config.auth_timeout_seconds.max(1)),
        connections: Arc::new(ConnTracker {
            max_total: config.max_connections,
            max_per_ip: config.max_connections_per_ip,
            open: Mutex::new((0, HashMap::new())),
        }),
        service,
        acceptor: TlsAcceptor::from(tls),
        events,
    });
    let task = tokio::spawn(async move {
        let mut purge = tokio::time::interval(PURGE_INTERVAL);
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                _ = purge.tick() => {
                    let service = shared.service.clone();
                    tokio::spawn(blocking(move || {
                        if let Err(e) = service.purge() {
                            tracing::warn!(error = %e, "purge failed");
                        }
                    }));
                }
                accepted = listener.accept() => match accepted {
                    Ok((tcp, peer)) => {
                        // Over a connection cap: drop the TCP connection
                        // before spending a TLS handshake on it.
                        let Some(slot) = shared.connections.acquire(peer.ip()) else {
                            tracing::debug!("connection refused: connection cap");
                            continue;
                        };
                        let shared = shared.clone();
                        tokio::spawn(async move {
                            if let Err(reason) = connection(shared, tcp, peer).await {
                                tracing::debug!(reason, "connection ended");
                            }
                            drop(slot);
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                },
            }
        }
    });
    Ok(RunningServer {
        local_addr,
        shutdown,
        task,
    })
}

/// Runs a closure on the blocking pool (storage calls are synchronous).
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(f).await.ok()
}

fn endpoint_for(path: &str) -> Option<Endpoint> {
    match path {
        "/v1/space" => Some(Endpoint::Space),
        "/v1/mailbox" => Some(Endpoint::Mailbox),
        _ => None,
    }
}

async fn connection(
    shared: Arc<Shared>,
    tcp: TcpStream,
    peer: SocketAddr,
) -> Result<(), &'static str> {
    let _ = tcp.set_nodelay(true);
    let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, shared.acceptor.accept(tcp))
        .await
        .map_err(|_| "TLS handshake timed out")?
        .map_err(|_| "TLS handshake failed")?;
    let mut exporter = [0u8; 32];
    tls.get_ref()
        .1
        .export_keying_material(&mut exporter, EXPORTER_LABEL, Some(&[]))
        .map_err(|_| "exporter unavailable")?;

    let mut endpoint = None;
    let callback = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        endpoint = endpoint_for(req.uri().path());
        if endpoint.is_some() {
            Ok(resp)
        } else {
            let mut not_found = http::Response::new(None);
            *not_found.status_mut() = http::StatusCode::NOT_FOUND;
            Err(not_found)
        }
    };
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME));
    let ws = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        tokio_tungstenite::accept_hdr_async_with_config(tls, callback, Some(ws_config)),
    )
    .await
    .map_err(|_| "WebSocket handshake timed out")?
    .map_err(|_| "WebSocket handshake failed")?;
    let endpoint = endpoint.ok_or("no endpoint")?;

    let mut challenge = [0u8; 32];
    getrandom::fill(&mut challenge).map_err(|_| "random number generator failed")?;
    let (mut sink, mut stream) = ws.split();
    sink.send(Message::binary(server_hello(&challenge)))
        .await
        .map_err(|_| "send failed")?;

    let mut conn = Connection {
        ip: peer.ip(),
        challenge,
        exporter,
        session: None,
    };
    let mut events = shared.events.subscribe();
    // A space connection that hasn't authenticated by this time is closed.
    let auth_deadline = tokio::time::Instant::now() + shared.auth_timeout;
    loop {
        let wait = if endpoint == Endpoint::Space && conn.session.is_none() {
            auth_deadline.saturating_duration_since(tokio::time::Instant::now())
        } else {
            shared.idle
        };
        tokio::select! {
            incoming = tokio::time::timeout(wait, stream.next()) => {
                let bytes = match incoming {
                    Err(_) => break,
                    Ok(None) | Ok(Some(Ok(Message::Close(_)))) => break,
                    Ok(Some(Ok(Message::Binary(b)))) => b,
                    Ok(Some(Ok(Message::Text(_)))) => {
                        let frame = refusal_frame(0, Refusal::malformed(Detail::Malformed));
                        let _ = sink.send(Message::binary(frame)).await;
                        break;
                    }
                    Ok(Some(Ok(_))) => continue,
                    Ok(Some(Err(tungstenite::Error::Capacity(_)))) => {
                        let _ = sink.send(Message::binary(too_large_frame())).await;
                        break;
                    }
                    Ok(Some(Err(_))) => break,
                };
                let (reply, back) = handle(&shared, endpoint, conn, peer.ip(), bytes).await
                    .ok_or("handler failed")?;
                conn = back;
                let frame_and_close = match reply {
                    Reply::Send { frame, close, event } => {
                        if let Some(e) = event {
                            let _ = shared.events.send(e);
                        }
                        (frame, close)
                    }
                    Reply::Wait { req_id, mailbox, slot, wait_ms } => {
                        // Subscribe first, then re-check, so a post between
                        // the first check and now isn't missed.
                        let mut posts = shared.events.subscribe();
                        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
                        let frame = loop {
                            let service = shared.service.clone();
                            let now = blocking(move || service.mailbox_fetch_now(req_id, &mailbox, slot))
                                .await
                                .ok_or("handler failed")?;
                            if let Some(frame) = now {
                                break frame;
                            }
                            if tokio::time::Instant::now() >= deadline {
                                break Service::mailbox_wait_ended(req_id);
                            }
                            loop {
                                match tokio::time::timeout_at(deadline, posts.recv()).await {
                                    Ok(Ok(Event::Mailbox(id))) if id != mailbox => continue,
                                    Ok(Ok(Event::Space(_))) => continue,
                                    _ => break,
                                }
                            }
                        };
                        (frame, false)
                    }
                };
                let (frame, close) = frame_and_close;
                sink.send(Message::binary(frame)).await.map_err(|_| "send failed")?;
                if close {
                    break;
                }
            }
            event = events.recv(), if conn.session.is_some() => {
                match event {
                    Ok(Event::Space(e)) if conn.session.is_some_and(|s| s.space == e.space) => {
                        // A device the change removed hears nothing more.
                        if conn.session.is_some_and(|s| e.removed.contains(&s.device)) {
                            break;
                        }
                        sink.send(Message::binary(notify(&e))).await.map_err(|_| "send failed")?;
                    }
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
    let _ = sink.close().await;
    Ok(())
}

async fn handle(
    shared: &Arc<Shared>,
    endpoint: Endpoint,
    mut conn: Connection,
    ip: IpAddr,
    bytes: Bytes,
) -> Option<(Reply, Connection)> {
    let service = shared.service.clone();
    blocking(move || {
        let reply = match endpoint {
            Endpoint::Space => service.handle_space(&mut conn, &bytes),
            Endpoint::Mailbox => service.handle_mailbox(ip, &bytes),
        };
        (reply, conn)
    })
    .await
}

/// Runs until `shutdown` resolves.
pub async fn serve_until(
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    service: Arc<Service>,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let server = spawn(listener, tls, service)?;
    tracing::info!(address = %server.local_addr, "listening");
    shutdown.await;
    server.shutdown().await;
    Ok(())
}
