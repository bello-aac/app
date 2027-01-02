// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! End-to-end tests: an in-process server with a self-signed certificate,
//! and test clients over real TLS 1.3 WebSocket connections.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bello_cbor::Value;
use bello_server::rules::PROPOSAL_DELAY;
use bello_server::status::Detail;
use bello_server::store::SqliteStore;
use bello_server::wire::{AccessOp, Flag, InnerOp, ProposalRef, entry_hash, sha256};
use common::net::{Client, TestServer, detail, field};
use common::{Dev, Log, envelope, random};

const D1: [u8; 16] = [0xd1; 16];

fn code(d: Detail) -> u64 {
    d.code()
}

#[tokio::test]
async fn create_space_then_authenticate() {
    let server = TestServer::start().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let _c = server.create(&mut log, &admin).await;

    let mut c = server.space().await;
    let (status, body) = c.auth(&server, &log, &admin).await;
    assert_eq!(status, 0);
    assert_eq!(field(&body, 1), Value::Uint(0));
    assert_eq!(field(&body, 2), Value::Bytes(log.head_hash.to_vec()));
    assert_eq!(field(&body, 3), Value::Uint(0));

    // Authenticating twice on one connection is refused.
    let (status, body) = c.auth(&server, &log, &admin).await;
    assert_eq!(
        (status, detail(&body)),
        (5, code(Detail::AlreadyAuthenticated))
    );
}

#[tokio::test]
async fn channel_binding_refuses_another_exporter_value() {
    let server = TestServer::start().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let _c = server.create(&mut log, &admin).await;

    // A signature over a different exporter value.
    let mut c = server.space().await;
    let sig = admin.conn_sig(&server.origin, &log.space, &c.challenge, &random());
    let (status, body) = c
        .request(
            1,
            vec![
                (1, Value::Uint(1)),
                (2, Value::Bytes(log.space.to_vec())),
                (3, Value::Bytes(admin.id().to_vec())),
                (4, Value::Bytes(sig.to_vec())),
            ],
        )
        .await;
    assert_eq!((status, detail(&body)), (4, code(Detail::AuthFailed)));
    assert!(c.is_closed().await, "a failed Auth ends the connection");

    // A relay: a signature made for one TLS connection, presented on
    // another. Each connection has its own exporter value and challenge.
    let a = server.space().await;
    let mut b = server.space().await;
    assert_ne!(a.exporter, b.exporter);
    let relayed = admin.conn_sig(&server.origin, &log.space, &b.challenge, &a.exporter);
    let (status, _) = b
        .request(
            1,
            vec![
                (1, Value::Uint(1)),
                (2, Value::Bytes(log.space.to_vec())),
                (3, Value::Bytes(admin.id().to_vec())),
                (4, Value::Bytes(relayed.to_vec())),
            ],
        )
        .await;
    assert_eq!(status, 4);

    // A signature for another origin.
    let mut c = server.space().await;
    let sig = admin.conn_sig(
        "https://other.example.org",
        &log.space,
        &c.challenge,
        &c.exporter,
    );
    let (status, _) = c
        .request(
            1,
            vec![
                (1, Value::Uint(1)),
                (2, Value::Bytes(log.space.to_vec())),
                (3, Value::Bytes(admin.id().to_vec())),
                (4, Value::Bytes(sig.to_vec())),
            ],
        )
        .await;
    assert_eq!(status, 4);
}

#[tokio::test]
async fn unauthenticated_and_unknown_keys_are_refused() {
    let server = TestServer::start().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let _c = server.create(&mut log, &admin).await;

    let mut c = server.space().await;
    let (status, body) = c.request(10, vec![]).await;
    assert_eq!((status, detail(&body)), (4, code(Detail::NotAuthenticated)));
    assert!(c.is_closed().await);

    let mut c = server.space().await;
    let (status, body) = c.auth(&server, &log, &Dev::admin()).await;
    assert_eq!((status, detail(&body)), (4, code(Detail::AuthFailed)));

    let mut c = server.space().await;
    let (status, body) = c.auth(&server, &Log::new(), &admin).await;
    assert_eq!((status, detail(&body)), (4, code(Detail::AuthFailed)));

    // Unsupported protocol version.
    let mut c = server.space().await;
    let sig = admin.conn_sig(&server.origin, &log.space, &c.challenge, &c.exporter);
    let (status, _) = c
        .request(
            1,
            vec![
                (1, Value::Uint(2)),
                (2, Value::Bytes(log.space.to_vec())),
                (3, Value::Bytes(admin.id().to_vec())),
                (4, Value::Bytes(sig.to_vec())),
            ],
        )
        .await;
    assert_eq!(status, 8);
}

#[tokio::test]
async fn create_space_refusals() {
    let server = TestServer::start().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let _c = server.create(&mut log, &admin).await;

    // The same space id again.
    let mut c = server.space().await;
    let g = Log {
        space: log.space,
        ..Log::new()
    }
    .genesis(&admin);
    let (status, body) = c.create_space(&server, &log, &admin, &g).await;
    assert_eq!((status, detail(&body)), (9, code(Detail::SpaceExists)));

    // A genesis entry with two keys.
    let mut c = server.space().await;
    let other = Log::new();
    let mut d = other.draft(&admin, vec![admin.add_as(Flag::Admin), Dev::member().add()]);
    d.header.seq = 0;
    d.header.new_epoch = true;
    d.wraps = Some(common::wraps(1));
    let (status, body) = c
        .create_space(&server, &other, &admin, &d.sign(&admin))
        .await;
    assert_eq!((status, detail(&body)), (5, code(Detail::GenesisShape)));
}

#[tokio::test]
async fn creation_is_rate_limited_per_ip() {
    let server = TestServer::start_with(|c| c.creations_per_ip_per_hour = Some(2)).await;
    for _ in 0..2 {
        server.create(&mut Log::new(), &Dev::admin()).await;
    }
    let mut c = server.space().await;
    let log = Log::new();
    let admin = Dev::admin();
    let (status, body) = c
        .create_space(&server, &log, &admin, &log.genesis(&admin))
        .await;
    assert_eq!((status, detail(&body)), (7, code(Detail::RateLimited)));
    server.clock.advance(3600);
    server.create(&mut Log::new(), &Dev::admin()).await;
}

#[tokio::test]
async fn creation_token() {
    let server = TestServer::start_with(|c| c.creation_tokens = vec![b"let-me-in".to_vec()]).await;
    let mut c = server.space().await;
    let log = Log::new();
    let admin = Dev::admin();
    let (status, body) = c
        .create_space(&server, &log, &admin, &log.genesis(&admin))
        .await;
    assert_eq!((status, detail(&body)), (4, code(Detail::TokenRequired)));

    let mut c = server.space().await;
    let sig = admin.conn_sig(&server.origin, &log.space, &c.challenge, &c.exporter);
    let (status, _) = c
        .request(
            2,
            vec![
                (1, Value::Uint(1)),
                (2, Value::Bytes(log.space.to_vec())),
                (3, common::entry_value(&log.genesis(&admin))),
                (4, Value::Bytes(sig.to_vec())),
                (5, Value::Bytes(b"let-me-in".to_vec())),
            ],
        )
        .await;
    assert_eq!(status, 0);
}

/// Two devices append on the same head at the same time: exactly one wins,
/// the other gets the winner's head and succeeds after rebuilding.
#[tokio::test]
async fn compare_and_swap_race() {
    let server = TestServer::start().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    let members: Vec<Dev> = (0..4).map(|_| Dev::member()).collect();
    let add = log.entry(&admin, members.iter().map(Dev::add).collect());
    assert_eq!(a.append(&add).await.0, 0);
    log.accepted(&add);

    let mut clients = Vec::new();
    for m in &members {
        clients.push(server.authed(&log, m).await);
    }
    let entries: Vec<_> = members.iter().map(|m| log.entry(m, vec![])).collect();
    // Send all, then read all, so the requests race on the server.
    let mut ids = Vec::new();
    for (c, e) in clients.iter_mut().zip(&entries) {
        ids.push(c.send_request(3, vec![(1, common::entry_value(e))]).await);
    }
    let mut winners = Vec::new();
    let mut losers = Vec::new();
    for (i, c) in clients.iter_mut().enumerate() {
        let (_, status, body) = c.response().await.unwrap();
        match status {
            0 => winners.push(i),
            1 => losers.push((i, body)),
            s => panic!("unexpected status {s}"),
        }
    }
    assert_eq!(winners.len(), 1, "exactly one append wins");
    let w = winners[0];
    log.accepted(&entries[w]);
    for (i, body) in &losers {
        assert_eq!(field(body, 1), Value::Uint(log.head_seq));
        assert_eq!(field(body, 2), Value::Bytes(log.head_hash.to_vec()));
        let _ = i;
    }
    // A loser rebuilds on the new head.
    let (i, _) = &losers[0];
    let rebuilt = log.entry(&members[*i], vec![]);
    assert_eq!(clients[*i].append(&rebuilt).await.0, 0);
}

#[tokio::test]
async fn access_list_enforcement_over_the_wire() {
    let server = TestServer::start().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    let (m, d) = (Dev::member(), Dev::device());
    let e = log.entry(&admin, vec![m.add(), d.add()]);
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);

    let mut mc = server.authed(&log, &m).await;
    // A member can't add an admin.
    let e = log.entry(&m, vec![Dev::admin().add()]);
    let (status, body) = mc.append(&e).await;
    assert_eq!((status, detail(&body)), (4, code(Detail::OpNotAllowed)));

    // Device-only keys connect and download, but can't upload.
    let mut dc = server.authed(&log, &d).await;
    let (status, _) = dc
        .request(4, vec![(1, Value::Uint(0)), (3, Value::Uint(0))])
        .await;
    assert_eq!(status, 0);
    let (status, body) = dc.append(&log.entry(&admin, vec![])).await;
    assert_eq!((status, detail(&body)), (4, code(Detail::OpNotAllowed)));
    let (status, body) = dc.upload(envelope(&log, &d, D1, 1, 1, 10)).await;
    assert_eq!((status, detail(&body)), (4, code(Detail::NotAWriter)));

    // The access list as the server sees it.
    let (status, body) = a.request(10, vec![]).await;
    assert_eq!(status, 0);
    let list = field(&body, 1).into_array().unwrap();
    assert_eq!(list.len(), 3);
    let member = list[1].clone().into_map().unwrap();
    let mut member = member;
    assert_eq!(member.required(1).unwrap(), Value::Bytes(m.id().to_vec()));
    assert_eq!(member.required(4).unwrap(), Value::Uint(2));
    assert_eq!(
        member.required(5).unwrap(),
        Value::Bytes(admin.id().to_vec())
    );
    assert_eq!(field(&body, 3), Value::Uint(log.head_seq));

    // Removing the member disconnects it: at once when the server tells
    // its connection about the removal, or at its next request if that
    // request gets there first.
    let e = log
        .draft(&admin, vec![AccessOp::Remove(m.id())])
        .new_epoch()
        .sign(&admin);
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);
    if let Some((status, body)) = mc.try_request(10, vec![]).await {
        assert_eq!((status, detail(&body)), (4, code(Detail::NoLongerOnList)));
    }
    assert!(mc.is_closed().await);
}

#[tokio::test]
async fn delayed_actions_use_server_time() {
    let server = TestServer::start().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    let a2 = Dev::admin();
    let e = log.entry(&admin, vec![a2.add()]);
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);
    let e = log.entry(
        &admin,
        vec![AccessOp::Propose(vec![InnerOp::SetFlag(
            a2.id(),
            Flag::Member,
        )])],
    );
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);
    let r = ProposalRef {
        seq: log.head_seq,
        hash: log.head_hash,
    };
    let mut c2 = server.authed(&log, &a2).await;
    server.clock.advance(PROPOSAL_DELAY - 10);
    let exec = log.entry(&admin, vec![AccessOp::Execute(r)]);
    let (status, body) = a.append(&exec).await;
    assert_eq!((status, detail(&body)), (5, code(Detail::ProposalTooEarly)));
    server.clock.advance(10);
    assert_eq!(a.append(&exec).await.0, 0);
    log.accepted(&exec);
    let (_, body) = c2.request(10, vec![]).await;
    let states = field(&body, 2).into_array().unwrap();
    assert_eq!(field(&states[0], 3), Value::Uint(3));
}

#[tokio::test]
async fn envelopes_and_notifications() {
    let server = TestServer::start().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    let m = Dev::member();
    let e = log.entry(&admin, vec![m.add()]);
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);
    let mut mc = server.authed(&log, &m).await;

    let env = envelope(&log, &admin, D1, 1, 1, 100);
    let (status, body) = a.upload(env.clone()).await;
    assert_eq!(status, 0);
    assert_eq!(field(&body, 1), Value::Uint(1));

    // The member hears about it.
    let (status, _) = mc.request(7, vec![(1, Value::Uint(0))]).await;
    assert_eq!(status, 0);
    assert!(
        mc.notifies
            .iter()
            .any(|n| field(n, 2) == Value::Uint(1) && field(n, 1) == Value::Uint(log.head_seq))
    );

    // A replayed device seq.
    let (status, body) = a.upload(envelope(&log, &admin, D1, 1, 1, 100)).await;
    assert_eq!((status, detail(&body)), (5, code(Detail::DeviceSeq)));
    // Someone else's sender id.
    let (status, body) = a.upload(envelope(&log, &m, D1, 1, 1, 100)).await;
    assert_eq!((status, detail(&body)), (4, code(Detail::SenderMismatch)));
    // A log position beyond the head.
    let mut ahead = log.clone();
    ahead.head_seq += 1;
    let (status, body) = a.upload(envelope(&ahead, &admin, D1, 2, 1, 10)).await;
    assert_eq!((status, detail(&body)), (5, code(Detail::LogSeqAhead)));
    // A position whose hash isn't the log's.
    let mut forked = log.clone();
    forked.head_hash = random();
    let (status, body) = a.upload(envelope(&forked, &admin, D1, 2, 1, 10)).await;
    assert_eq!((status, detail(&body)), (5, code(Detail::LogHash)));
    // A bad signature.
    let mut bad = envelope(&log, &admin, D1, 2, 1, 10).into_array().unwrap();
    bad[1] = Value::Bytes(vec![0; 11]);
    let (status, body) = a.upload(Value::Array(bad)).await;
    assert_eq!(
        (status, detail(&body)),
        (5, code(Detail::BadEnvelopeSignature))
    );

    // A publish and a second document.
    assert_eq!(a.upload(envelope(&log, &admin, D1, 2, 3, 10)).await.0, 0);
    assert_eq!(
        mc.upload(envelope(&log, &m, [0xd2; 16], 1, 2, 10)).await.0,
        0
    );

    // Fetch in pages.
    let (status, body) = mc
        .request(
            6,
            vec![
                (1, Value::Bytes(D1.to_vec())),
                (2, Value::Uint(0)),
                (3, Value::Uint(1)),
            ],
        )
        .await;
    assert_eq!(status, 0);
    let items = field(&body, 1).into_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(field(&body, 2), Value::Bool(true));
    let first = items[0].clone().into_array().unwrap();
    assert_eq!(first[0], Value::Uint(1));
    assert_eq!(first[2], env, "the envelope comes back byte for byte");
    let (_, body) = mc
        .request(6, vec![(1, Value::Bytes(D1.to_vec())), (2, Value::Uint(1))])
        .await;
    assert_eq!(field(&body, 1).into_array().unwrap().len(), 1);
    assert_eq!(field(&body, 2), Value::Bool(false));

    let (_, body) = mc.request(7, vec![(1, Value::Uint(0))]).await;
    assert_eq!(
        field(&body, 1),
        Value::Array(vec![
            Value::Array(vec![Value::Bytes(D1.to_vec()), Value::Uint(2)]),
            Value::Array(vec![Value::Bytes(vec![0xd2; 16]), Value::Uint(3)]),
        ])
    );
    assert_eq!(field(&body, 2), Value::Uint(3));
}

#[tokio::test]
async fn stale_epoch_rejection() {
    let server = TestServer::start().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    let old = log.clone();
    let rotate = log.draft(&admin, vec![]).new_epoch().sign(&admin);
    assert_eq!(a.append(&rotate).await.0, 0);
    log.accepted(&rotate);
    let (status, body) = a.upload(envelope(&old, &admin, D1, 1, 1, 10)).await;
    assert_eq!(status, 2);
    assert_eq!(field(&body, 1), Value::Uint(1));
    assert_eq!(field(&body, 2), Value::Uint(1));
    // Re-sealed under the new epoch with the same device seq.
    assert_eq!(a.upload(envelope(&log, &admin, D1, 1, 1, 10)).await.0, 0);
}

#[tokio::test]
async fn recovery_key_may_not_upload_content() {
    let server = TestServer::start().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    let rec = Dev::recovery();
    let e = log.entry(&admin, vec![rec.add()]);
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);
    let mut rc = server.authed(&log, &rec).await;
    let (status, body) = rc.upload(envelope(&log, &rec, D1, 1, 1, 10)).await;
    assert_eq!((status, detail(&body)), (4, code(Detail::NotAWriter)));
    // But it can start a recovery.
    let pending = Dev::member();
    let e = log.entry(
        &rec,
        vec![
            pending.add(),
            AccessOp::Propose(vec![InnerOp::SetFlag(pending.id(), Flag::Admin)]),
        ],
    );
    assert_eq!(rc.append(&e).await.0, 0);
}

#[tokio::test]
async fn fetch_log_pages_and_parts() {
    let server = TestServer::start().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    for _ in 0..5 {
        let e = log.entry(&admin, vec![]);
        assert_eq!(a.append(&e).await.0, 0);
        log.accepted(&e);
    }
    let (status, body) = a
        .request(
            4,
            vec![
                (1, Value::Uint(0)),
                (2, Value::Uint(2)),
                (3, Value::Uint(0)),
            ],
        )
        .await;
    assert_eq!(status, 0);
    let entries = field(&body, 1).into_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(field(&body, 2), Value::Uint(5));
    let genesis = entries[0].clone().into_array().unwrap();
    assert_eq!(genesis[2], Value::Null, "no bodies unless asked");
    assert_eq!(genesis[3], Value::Null, "no wraps unless asked");
    assert_eq!(genesis[4], Value::Uint(common::net::T0));

    let (_, body) = a
        .request(4, vec![(1, Value::Uint(0)), (3, Value::Uint(3))])
        .await;
    let entries = field(&body, 1).into_array().unwrap();
    assert_eq!(entries.len(), 6);
    let genesis = entries[0].clone().into_array().unwrap();
    assert!(matches!(genesis[2], Value::Bytes(_)));
    assert!(matches!(genesis[3], Value::Bytes(_)));
    let last = entries[5].clone().into_array().unwrap();
    let header = last[0].clone().into_bytes().unwrap();
    assert_eq!(entry_hash(&header), log.head_hash);

    let (status, _) = a
        .request(4, vec![(1, Value::Uint(0)), (3, Value::Uint(4))])
        .await;
    assert_eq!(status, 5, "unknown parts bits");
}

#[tokio::test]
async fn media_upload_and_download() {
    let server = TestServer::start_with(|c| c.space_quota_bytes = 64 * 1024).await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    let blob: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
    let addr = sha256(&blob);
    let put = |offset: usize, part: &[u8], total: usize, addr: [u8; 32]| {
        vec![
            (1, Value::Bytes(addr.to_vec())),
            (2, Value::Uint(total as u64)),
            (3, Value::Uint(offset as u64)),
            (4, Value::Bytes(part.to_vec())),
        ]
    };
    let (status, body) = a.request(8, put(0, &blob[..1000], 3000, addr)).await;
    assert_eq!(status, 0);
    assert_eq!(field(&body, 2), Value::Bool(false));
    // Out of order.
    let (status, body) = a.request(8, put(2000, &blob[2000..], 3000, addr)).await;
    assert_eq!((status, detail(&body)), (5, code(Detail::MediaOffset)));
    let (_, body) = a.request(8, put(1000, &blob[1000..], 3000, addr)).await;
    assert_eq!(field(&body, 1), Value::Uint(3000));
    assert_eq!(field(&body, 2), Value::Bool(true));
    // Uploading again is a no-op.
    let (_, body) = a.request(8, put(0, &blob[..10], 3000, addr)).await;
    assert_eq!(field(&body, 2), Value::Bool(true));

    let get = |offset: u64, len: u64| {
        vec![
            (1, Value::Bytes(addr.to_vec())),
            (2, Value::Uint(offset)),
            (3, Value::Uint(len)),
        ]
    };
    let (status, body) = a.request(9, get(500, 1000)).await;
    assert_eq!(status, 0);
    assert_eq!(field(&body, 1), Value::Bytes(blob[500..1500].to_vec()));
    assert_eq!(field(&body, 2), Value::Uint(3000));
    let (status, _) = a.request(9, get(0, 2 << 20)).await;
    assert_eq!(status, 6);
    let (status, _) = a
        .request(
            9,
            vec![
                (1, Value::Bytes(vec![0; 32])),
                (2, Value::Uint(0)),
                (3, Value::Uint(1)),
            ],
        )
        .await;
    assert_eq!(status, 3);

    // The content address must match.
    let wrong = [0x11; 32];
    let (status, body) = a.request(8, put(0, &blob[..100], 100, wrong)).await;
    assert_eq!((status, detail(&body)), (5, code(Detail::MediaHash)));

    // Quota.
    let big = vec![0u8; 100 * 1024];
    let (status, body) = a
        .request(8, put(0, &big[..1000], big.len(), sha256(&big)))
        .await;
    assert_eq!((status, detail(&body)), (11, code(Detail::Quota)));
}

#[tokio::test]
async fn oversized_messages() {
    let server = TestServer::start().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;

    // An envelope over 4 MiB, in a frame under the frame limit.
    let (status, _) = a
        .upload(envelope(&log, &admin, D1, 1, 1, 4 * 1024 * 1024))
        .await;
    assert_eq!(status, 6);
    // A log entry over 256 KiB.
    let mut d = log.draft(&admin, vec![]);
    d.body = vec![0; 300 * 1024];
    let (status, _) = a.append(&d.sign(&admin)).await;
    assert_eq!(status, 6);
    // A media part over 1 MiB.
    let part = vec![0u8; (1 << 20) + 1];
    let (status, _) = a
        .request(
            8,
            vec![
                (1, Value::Bytes(sha256(&part).to_vec())),
                (2, Value::Uint(part.len() as u64)),
                (3, Value::Uint(0)),
                (4, Value::Bytes(part)),
            ],
        )
        .await;
    assert_eq!(status, 6);
    // The connection still works.
    assert_eq!(a.request(10, vec![]).await.0, 0);

    // A frame header announcing more than the frame limit: the server
    // refuses it from the header alone, answers with request id 0 and
    // status 6, and closes. Only the header is written, so the client
    // never has unsent data for the server's close to reset.
    let len = (bello_server::service::MAX_FRAME + 1) as u64;
    let mut header = vec![0x82, 0x80 | 127];
    header.extend(len.to_be_bytes());
    header.extend([0x11, 0x22, 0x33, 0x44]);
    a.write_raw_tls(&header).await;
    let (id, status, _) = a.response().await.unwrap();
    assert_eq!((id, status), (0, 6));
    assert!(a.is_closed().await);
}

#[tokio::test]
async fn malformed_messages() {
    let server = TestServer::start().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;

    // An unknown body field: refused, connection kept.
    let (status, body) = a.request(10, vec![(9, Value::Uint(0))]).await;
    assert_eq!((status, detail(&body)), (5, code(Detail::Malformed)));
    // An unknown request type.
    let (status, body) = a.request(99, vec![]).await;
    assert_eq!((status, detail(&body)), (5, code(Detail::UnknownRequest)));
    // A mailbox request on the space endpoint.
    let (status, body) = a.request(23, vec![]).await;
    assert_eq!((status, detail(&body)), (5, code(Detail::WrongEndpoint)));
    // A log entry with wraps but no header field 11.
    let mut e = log.entry(&admin, vec![]);
    e.wraps_bytes = Some(common::wraps(1));
    let (status, _) = a.append(&e).await;
    assert_eq!(status, 5);
    // A header with an unknown suite.
    let mut v = bello_cbor::decode(&log.entry(&admin, vec![]).header_bytes).unwrap();
    if let Value::Map(f) = &mut v {
        f[0].1 = Value::Uint(2);
    }
    let bytes = bello_cbor::encode(&v).unwrap();
    let entry = Value::Array(vec![
        Value::Bytes(bytes),
        Value::Bytes(vec![0; 64]),
        Value::Bytes(vec![]),
        Value::Null,
    ]);
    let (status, _) = a.request(3, vec![(1, entry)]).await;
    assert_eq!(status, 8);
    assert_eq!(a.request(10, vec![]).await.0, 0);

    // A non-canonical frame (a non-shortest request id): request id 0 and
    // the connection closes.
    a.send_raw(vec![0x83, 0x18, 0x01, 0x0a, 0xa0]).await;
    let (id, status, _) = a.response().await.unwrap();
    assert_eq!((id, status), (0, 5));
    assert!(a.is_closed().await);

    // A frame that isn't [req-id, type, body] on the mailbox endpoint.
    let mut m = server.mailbox().await;
    m.send_raw(bello_cbor::encode(&Value::Array(vec![])).unwrap())
        .await;
    let (id, status, _) = m.response().await.unwrap();
    assert_eq!((id, status), (0, 5));
    assert!(m.is_closed().await);

    // A text message closes the connection.
    let mut m = server.mailbox().await;
    m.send_text("hello").await;
    let (id, status, _) = m.response().await.unwrap();
    assert_eq!((id, status), (0, 5));
    assert!(m.is_closed().await);
}

#[tokio::test]
async fn unknown_paths_are_refused() {
    let server = TestServer::start().await;
    let tls = common::net::tls_stream(&server).await;
    let url = format!("wss://localhost:{}/v1/other", server.port);
    assert!(tokio_tungstenite::client_async(url, tls).await.is_err());
}

fn mbox_create(id: [u8; 16], purpose: u64, lifetime: Option<u64>) -> Vec<(u64, Value)> {
    let mut b = vec![(1, Value::Bytes(id.to_vec())), (2, Value::Uint(purpose))];
    if let Some(l) = lifetime {
        b.push((3, Value::Uint(l)));
    }
    b
}

fn mbox_post(id: [u8; 16], slot: u64, msg: &[u8]) -> Vec<(u64, Value)> {
    vec![
        (1, Value::Bytes(id.to_vec())),
        (2, Value::Uint(slot)),
        (3, Value::Bytes(msg.to_vec())),
    ]
}

fn mbox_fetch(id: [u8; 16], slot: u64, wait: Option<u64>) -> Vec<(u64, Value)> {
    let mut b = vec![(1, Value::Bytes(id.to_vec())), (2, Value::Uint(slot))];
    if let Some(w) = wait {
        b.push((3, Value::Uint(w)));
    }
    b
}

#[tokio::test]
async fn mailboxes_are_single_use() {
    let server = TestServer::start().await;
    let mut m = server.mailbox().await;
    let id = random();
    let (status, body) = m.request(20, mbox_create(id, 1, None)).await;
    assert_eq!(status, 0);
    assert_eq!(field(&body, 1), Value::Uint(common::net::T0 + 600));
    assert_eq!(m.request(20, mbox_create(id, 1, None)).await.0, 9);

    assert_eq!(m.request(21, mbox_post(id, 0, b"key")).await.0, 0);
    let (status, body) = m.request(21, mbox_post(id, 0, b"other")).await;
    assert_eq!((status, detail(&body)), (9, code(Detail::SlotTaken)));
    let (status, body) = m.request(22, mbox_fetch(id, 0, None)).await;
    assert_eq!(status, 0);
    assert_eq!(field(&body, 1), Value::Bytes(b"key".to_vec()));
    let (status, _) = m.request(22, mbox_fetch(id, 1, None)).await;
    assert_eq!(status, 3);
    assert_eq!(m.request(21, mbox_post(id, 16, b"x")).await.0, 5);

    // Closing deletes the slots, and the id can't be reused.
    assert_eq!(
        m.request(25, vec![(1, Value::Bytes(id.to_vec()))]).await.0,
        0
    );
    assert_eq!(m.request(22, mbox_fetch(id, 0, None)).await.0, 3);
    assert_eq!(m.request(21, mbox_post(id, 1, b"late")).await.0, 3);
    assert_eq!(m.request(20, mbox_create(id, 1, None)).await.0, 9);
}

#[tokio::test]
async fn mailbox_lifetimes_and_expiry() {
    let server = TestServer::start().await;
    let mut m = server.mailbox().await;
    assert_eq!(
        m.request(20, mbox_create(random(), 1, Some(601))).await.0,
        5
    );
    assert_eq!(
        m.request(20, mbox_create(random(), 2, Some(604_801)))
            .await
            .0,
        5
    );
    assert_eq!(m.request(20, mbox_create(random(), 3, None)).await.0, 5);
    assert_eq!(m.request(20, mbox_create(random(), 2, Some(0))).await.0, 5);
    let invite = random();
    assert_eq!(m.request(20, mbox_create(invite, 2, None)).await.0, 0);
    let pairing = random();
    assert_eq!(m.request(20, mbox_create(pairing, 1, Some(60))).await.0, 0);
    assert_eq!(m.request(21, mbox_post(pairing, 0, b"k")).await.0, 0);
    server.clock.advance(60);
    let (status, body) = m.request(22, mbox_fetch(pairing, 0, None)).await;
    assert_eq!((status, detail(&body)), (10, code(Detail::MailboxExpired)));
    assert_eq!(m.request(21, mbox_post(pairing, 1, b"k")).await.0, 10);
    // The invitation mailbox lasts seven days.
    assert_eq!(m.request(21, mbox_post(invite, 1, b"m1")).await.0, 0);
    server.clock.advance(604_800 - 60);
    assert_eq!(m.request(22, mbox_fetch(invite, 1, None)).await.0, 10);

    // Too large a message.
    let id = random();
    assert_eq!(m.request(20, mbox_create(id, 2, None)).await.0, 0);
    let (status, _) = m.request(21, mbox_post(id, 0, &vec![0; 65_537])).await;
    assert_eq!(status, 6);
    assert_eq!(m.request(21, mbox_post(id, 0, &vec![0; 65_536])).await.0, 0);
}

#[tokio::test]
async fn mailbox_fetch_waits_for_a_post() {
    let server = TestServer::start().await;
    let mut waiter = server.mailbox().await;
    let mut poster = server.mailbox().await;
    let id = random();
    assert_eq!(waiter.request(20, mbox_create(id, 1, None)).await.0, 0);

    let fetch = waiter.send_request(22, mbox_fetch(id, 1, Some(5000))).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(poster.request(21, mbox_post(id, 1, b"hello")).await.0, 0);
    let (rid, status, body) = waiter.response().await.unwrap();
    assert_eq!((rid, status), (fetch, 0));
    assert_eq!(field(&body, 1), Value::Bytes(b"hello".to_vec()));

    // A wait that ends with the slot still empty.
    let start = std::time::Instant::now();
    let (status, body) = waiter.request(22, mbox_fetch(id, 2, Some(200))).await;
    assert_eq!((status, detail(&body)), (3, code(Detail::SlotEmpty)));
    assert!(start.elapsed() >= Duration::from_millis(200));
    assert_eq!(
        waiter.request(22, mbox_fetch(id, 2, Some(30_001))).await.0,
        5
    );
}

#[tokio::test]
async fn nameplates() {
    let server = TestServer::start().await;
    let mut m = server.mailbox().await;
    let (status, body) = m.request(23, vec![]).await;
    assert_eq!(status, 0);
    let number = field(&body, 1).into_uint().unwrap();
    assert!((100..1000).contains(&number));
    let mailbox = field(&body, 2);
    let (status, body) = m.request(24, vec![(1, Value::Uint(number))]).await;
    assert_eq!(status, 0);
    assert_eq!(field(&body, 1), mailbox);
    // A single claim.
    assert_eq!(m.request(24, vec![(1, Value::Uint(number))]).await.0, 3);
    // The mailbox works.
    let id: [u8; 16] = mailbox.into_fixed().unwrap();
    assert_eq!(m.request(21, mbox_post(id, 0, b"offer")).await.0, 0);
}

#[tokio::test]
async fn mailbox_requests_are_rate_limited_per_ip() {
    let server = TestServer::start_with(|c| c.mailbox_requests_per_ip_per_minute = Some(3)).await;
    let mut m = server.mailbox().await;
    for _ in 0..3 {
        assert_eq!(m.request(20, mbox_create(random(), 1, None)).await.0, 0);
    }
    let (status, body) = m.request(20, mbox_create(random(), 1, None)).await;
    assert_eq!((status, detail(&body)), (7, code(Detail::RateLimited)));
    // Space requests go on the space endpoint.
    server.clock.advance(60);
    let (status, body) = m.request(10, vec![]).await;
    assert_eq!((status, detail(&body)), (5, code(Detail::WrongEndpoint)));
}

/// The SQLite store behind the real server.
#[tokio::test]
async fn sqlite_backed_server() {
    let store = Arc::new(SqliteStore::open_in_memory().unwrap());
    let server = TestServer::start_on(store, |_| {}).await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    let m = Dev::member();
    let e = log.entry(&admin, vec![m.add()]);
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);
    assert_eq!(a.upload(envelope(&log, &admin, D1, 1, 1, 50)).await.0, 0);
    let mut mc = server.authed(&log, &m).await;
    let (_, body) = mc
        .request(6, vec![(1, Value::Bytes(D1.to_vec())), (2, Value::Uint(0))])
        .await;
    assert_eq!(field(&body, 1).into_array().unwrap().len(), 1);
    let (_, body) = mc.request(10, vec![]).await;
    assert_eq!(field(&body, 1).into_array().unwrap().len(), 2);
    let (status, _) = mc
        .request(
            11,
            vec![
                (1, Value::Uint(2)),
                (2, Value::Bytes(b"push-token".to_vec())),
            ],
        )
        .await;
    assert_eq!(status, 0);
}

#[tokio::test]
async fn deleted_space_is_read_only() {
    let server = TestServer::start().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    let e = log.entry(&admin, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])]);
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);
    let r = ProposalRef {
        seq: log.head_seq,
        hash: log.head_hash,
    };
    server.clock.advance(PROPOSAL_DELAY);
    let e = log.entry(&admin, vec![AccessOp::Execute(r)]);
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);
    let (status, body) = a.append(&log.entry(&admin, vec![])).await;
    assert_eq!((status, detail(&body)), (5, code(Detail::Deleted)));
    let (status, body) = a.upload(envelope(&log, &admin, D1, 1, 1, 10)).await;
    assert_eq!((status, detail(&body)), (5, code(Detail::Deleted)));
    // Still readable.
    let (status, _) = a
        .request(4, vec![(1, Value::Uint(0)), (3, Value::Uint(3))])
        .await;
    assert_eq!(status, 0);
}

#[tokio::test]
async fn unauthenticated_space_connections_time_out() {
    let server = TestServer::start_with(|c| c.auth_timeout_seconds = 1).await;
    let mut c = server.space().await;
    let start = std::time::Instant::now();
    assert!(c.is_closed().await);
    assert!(start.elapsed() >= Duration::from_millis(900));
    // Mailbox connections don't authenticate and aren't affected.
    let mut m = server.mailbox().await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(m.request(20, mbox_create(random(), 1, None)).await.0, 0);
}

#[tokio::test]
async fn connection_caps() {
    let server = TestServer::start_with(|c| c.max_connections_per_ip = 2).await;
    let a = server.mailbox().await;
    let _b = server.mailbox().await;
    // The third connection from this address is dropped before TLS.
    let refused =
        tokio::time::timeout(Duration::from_secs(5), common::net::try_tls_stream(&server))
            .await
            .unwrap();
    assert!(refused.is_err());
    // Closing one frees its slot.
    drop(a);
    let mut ok = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        if common::net::try_tls_stream(&server).await.is_ok() {
            ok = true;
            break;
        }
    }
    assert!(ok);

    let server = TestServer::start_with(|c| c.max_connections = 1).await;
    let _a = server.mailbox().await;
    assert!(common::net::try_tls_stream(&server).await.is_err());
}

/// A server with a 4 KiB quota and 4 KiB log margin.
async fn small_quota_server() -> TestServer {
    TestServer::start_with(|c| {
        c.space_quota_bytes = 4 * 1024;
        c.log_margin_bytes = 4 * 1024;
    })
    .await
}

/// Appends large empty entries until the server refuses one for quota.
async fn fill_past_quota(c: &mut Client, log: &mut Log, admin: &Dev) {
    for _ in 0..20 {
        let mut d = log.draft(admin, vec![]);
        d.body = vec![0; 2000];
        let e = d.sign(admin);
        let (status, body) = c.append(&e).await;
        if status == 0 {
            log.accepted(&e);
        } else {
            assert_eq!((status, detail(&body)), (11, code(Detail::Quota)));
            return;
        }
    }
    panic!("never reached the quota");
}

/// Past quota plus the log margin, removals are accepted but can't carry
/// adds, so the log can't be churned to grow without bound.
#[tokio::test]
async fn over_quota_removals_but_no_churn() {
    let server = small_quota_server().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    let (m1, m2, m3) = (Dev::member(), Dev::member(), Dev::member());
    let e = log.entry(&admin, vec![m1.add(), m2.add(), m3.add()]);
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);
    fill_past_quota(&mut a, &mut log, &admin).await;

    // Churn: a removal that also adds a key is refused.
    let e = log
        .draft(&admin, vec![AccessOp::Remove(m1.id()), Dev::member().add()])
        .new_epoch()
        .sign(&admin);
    assert_eq!(a.append(&e).await.0, 11);
    // A plain removal is accepted.
    let e = log
        .draft(&admin, vec![AccessOp::Remove(m1.id())])
        .new_epoch()
        .sign(&admin);
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);
    // A self-removal, then the new epoch it requires; that entry can't add.
    let mut mc = server.authed(&log, &m2).await;
    let e = log.entry(&m2, vec![AccessOp::Remove(m2.id())]);
    assert_eq!(mc.append(&e).await.0, 0);
    log.accepted(&e);
    let adding = log
        .draft(&admin, vec![Dev::member().add()])
        .new_epoch()
        .sign(&admin);
    assert_eq!(a.append(&adding).await.0, 11);
    let rotate = log.draft(&admin, vec![]).new_epoch().sign(&admin);
    assert_eq!(a.append(&rotate).await.0, 0);
    log.accepted(&rotate);
    // Anything else is refused, including a proposal.
    assert_eq!(a.append(&log.entry(&admin, vec![])).await.0, 11);
    let e = log.entry(&admin, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])]);
    assert_eq!(a.append(&e).await.0, 11);
}

/// A kit recovery can still be started and activated past quota.
#[tokio::test]
async fn over_quota_recovery_still_works() {
    let server = small_quota_server().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    let rec = Dev::recovery();
    let e = log.entry(&admin, vec![rec.add()]);
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);
    fill_past_quota(&mut a, &mut log, &admin).await;

    let mut rc = server.authed(&log, &rec).await;
    let pending = Dev::member();
    let e = log.entry(
        &rec,
        vec![
            pending.add(),
            AccessOp::Propose(vec![InnerOp::SetFlag(pending.id(), Flag::Admin)]),
        ],
    );
    assert_eq!(rc.append(&e).await.0, 0);
    log.accepted(&e);
    let r = ProposalRef {
        seq: log.head_seq,
        hash: log.head_hash,
    };
    server.clock.advance(PROPOSAL_DELAY);
    let mut pc = server.authed(&log, &pending).await;
    let e = log.entry(&pending, vec![AccessOp::Execute(r)]);
    assert_eq!(pc.append(&e).await.0, 0);
}

/// Past quota, a kit recovery whose device removes itself can't be
/// repeated to refill the list: a second recovery entry is refused until
/// 72 hours after the first.
#[tokio::test]
async fn over_quota_recovery_cycles_are_limited() {
    let server = small_quota_server().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    let rec = Dev::recovery();
    let e = log.entry(&admin, vec![rec.add()]);
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);
    fill_past_quota(&mut a, &mut log, &admin).await;
    let mut rc = server.authed(&log, &rec).await;
    let recovery = |log: &Log, d: &Dev| {
        log.entry(
            &rec,
            vec![
                d.add(),
                AccessOp::Propose(vec![InnerOp::SetFlag(d.id(), Flag::Admin)]),
            ],
        )
    };

    // One cycle: recovery entry, the device removes itself (lapsing the
    // proposal), and the rotate check 8 requires.
    let d1 = Dev::member();
    let e = recovery(&log, &d1);
    assert_eq!(rc.append(&e).await.0, 0);
    log.accepted(&e);
    let mut dc = server.authed(&log, &d1).await;
    let e = log.entry(&d1, vec![AccessOp::Remove(d1.id())]);
    assert_eq!(dc.append(&e).await.0, 0);
    log.accepted(&e);
    let rotate = log.draft(&admin, vec![]).new_epoch().sign(&admin);
    assert_eq!(a.append(&rotate).await.0, 0);
    log.accepted(&rotate);

    // A second recovery entry is refused until 72 hours have passed.
    let d2 = Dev::member();
    let (status, body) = rc.append(&recovery(&log, &d2)).await;
    assert_eq!((status, detail(&body)), (11, code(Detail::Quota)));
    server.clock.advance(PROPOSAL_DELAY - 1);
    assert_eq!(rc.append(&recovery(&log, &d2)).await.0, 11);
    server.clock.advance(1);
    let e = recovery(&log, &d2);
    assert_eq!(rc.append(&e).await.0, 0);
}

/// Past quota, an admin can still cancel another admin's proposal.
#[tokio::test]
async fn over_quota_cancel_still_works() {
    let server = small_quota_server().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    let thief = Dev::admin();
    let e = log.entry(&admin, vec![thief.add()]);
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);
    let mut tc = server.authed(&log, &thief).await;
    let e = log.entry(&thief, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])]);
    assert_eq!(tc.append(&e).await.0, 0);
    log.accepted(&e);
    let r = ProposalRef {
        seq: log.head_seq,
        hash: log.head_hash,
    };
    fill_past_quota(&mut a, &mut log, &admin).await;
    let e = log.entry(&admin, vec![AccessOp::Cancel(r)]);
    assert_eq!(a.append(&e).await.0, 0);
}

#[tokio::test]
async fn mailbox_caps() {
    let server = TestServer::start_with(|c| {
        c.max_mailboxes_per_ip = 2;
        c.max_mailbox_bytes = 100;
    })
    .await;
    let mut m = server.mailbox().await;
    let (x, y) = (random(), random());
    assert_eq!(m.request(20, mbox_create(x, 1, None)).await.0, 0);
    assert_eq!(m.request(20, mbox_create(y, 1, None)).await.0, 0);
    let (status, body) = m.request(20, mbox_create(random(), 1, None)).await;
    assert_eq!((status, detail(&body)), (11, code(Detail::Quota)));
    assert_eq!(m.request(23, vec![]).await.0, 11, "nameplates count too");
    // Closing one frees a place.
    assert_eq!(
        m.request(25, vec![(1, Value::Bytes(x.to_vec()))]).await.0,
        0
    );
    assert_eq!(m.request(20, mbox_create(random(), 1, None)).await.0, 0);
    // Expired mailboxes stop counting.
    server.clock.advance(600);
    assert_eq!(m.request(20, mbox_create(random(), 2, None)).await.0, 0);
    // The global byte cap.
    let z = random();
    assert_eq!(m.request(20, mbox_create(z, 2, None)).await.0, 0);
    assert_eq!(m.request(21, mbox_post(z, 0, &[0; 80])).await.0, 0);
    let (status, _) = m.request(21, mbox_post(z, 1, &[0; 30])).await;
    assert_eq!(status, 11);
}

#[tokio::test]
async fn document_cap() {
    let server = TestServer::start_with(|c| c.max_documents = 2).await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    assert_eq!(
        a.upload(envelope(&log, &admin, [1; 16], 1, 1, 10)).await.0,
        0
    );
    assert_eq!(
        a.upload(envelope(&log, &admin, [2; 16], 2, 1, 10)).await.0,
        0
    );
    let (status, body) = a.upload(envelope(&log, &admin, [3; 16], 3, 1, 10)).await;
    assert_eq!((status, detail(&body)), (11, code(Detail::Quota)));
    assert_eq!(
        a.upload(envelope(&log, &admin, [1; 16], 3, 1, 10)).await.0,
        0
    );
}

/// A device removed from the list is disconnected, and hears no Notify
/// about the entry that removed it.
#[tokio::test]
async fn removed_devices_are_disconnected_without_notify() {
    let server = TestServer::start().await;
    let admin = Dev::admin();
    let mut log = Log::new();
    let mut a = server.create(&mut log, &admin).await;
    let (m, keep) = (Dev::member(), Dev::member());
    let e = log.entry(&admin, vec![m.add(), keep.add()]);
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);
    let mut mc = server.authed(&log, &m).await;
    let mut kc = server.authed(&log, &keep).await;
    let e = log
        .draft(&admin, vec![AccessOp::Remove(m.id())])
        .new_epoch()
        .sign(&admin);
    assert_eq!(a.append(&e).await.0, 0);
    log.accepted(&e);
    // The removed device's next frame is the close, not a Notify.
    assert!(mc.is_closed().await);
    // A remaining device is notified.
    let notify = kc.recv().await.unwrap().into_array().unwrap();
    assert_eq!(notify[0], Value::Uint(3));
    assert_eq!(field(&notify[1], 1), Value::Uint(log.head_seq));
}
