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

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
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
use tokio_tungstenite::tungstenite::{self, Message, http};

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
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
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
    let shared = Arc::new(Shared {
        idle: Duration::from_secs(service.config().idle_timeout_seconds.max(1)),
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
                        let shared = shared.clone();
                        tokio::spawn(async move {
                            if let Err(reason) = connection(shared, tcp, peer).await {
                                tracing::debug!(reason, "connection ended");
                            }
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
        .export_keying_material(&mut exporter, EXPORTER_LABEL, None)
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
    loop {
        tokio::select! {
            incoming = tokio::time::timeout(shared.idle, stream.next()) => {
                let bytes = match incoming {
                    Err(_) => break,
                    Ok(None) | Ok(Some(Ok(Message::Close(_)))) => break,
                    Ok(Some(Ok(Message::Binary(b)))) => b.to_vec(),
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
    bytes: Vec<u8>,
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
