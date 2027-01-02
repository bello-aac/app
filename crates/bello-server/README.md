# bello-server

The Bello AAC sync server core: chunk 7 of [the encryption design](../../docs/design/encryption.md), speaking the server protocol in section 11 of [the wire format](../../docs/design/encryption-wire-format.md). It is a relay and store for ciphertext. It orders each space's membership log, enforces the access list rules it can check from signed plaintext headers, and never has a key that opens user content.

Nothing here is deployed anywhere. This crate is for local development and tests until the rest of the sync stack exists.

## Running it locally

```sh
# A throwaway self-signed certificate for localhost (printed at startup),
# origin https://localhost:8443, data in ./bello-server.sqlite.
cargo run -p bello-server -- --self-signed localhost

# With a real certificate.
cargo run -p bello-server --release -- \
  --listen 0.0.0.0:443 --origin https://sync.example.org \
  --cert fullchain.pem --key privkey.pem --db /var/lib/bello/server.sqlite

# Require an operator-issued token to create spaces. Tokens can also come
# from a file (--creation-token-file, one per line) or BELLO_CREATION_TOKENS
# (comma-separated), which keeps them out of the process list.
BELLO_CREATION_TOKENS=some-long-random-string cargo run -p bello-server -- --self-signed localhost
```

Endpoints are `wss://<host>[:port]/v1/space` and `wss://<host>[:port]/v1/mailbox`. TLS 1.3 must terminate in this process: connection signatures cover the RFC 9266 `tls-exporter` value of the TLS connection, so a TLS-terminating proxy in front of it breaks authentication by design. A TCP (layer 4) proxy is fine. The `--origin` value must be exactly the origin clients use, because connection signatures cover it too.

Limits are in `config::Config`, and the binary uses the defaults: creation rate per IP, mailbox request rate per IP, envelope and append rates per space, the per-space storage quota (1 GiB by default) with its log margin (16 MiB by default; past the quota plus margin, only entries that remove a key, cancel or execute a proposal, start a kit recovery or follow a self-removal are accepted, and none of them may add keys or propose), media size, documents per space, the key cap, open connections in total and per IP, a 20-second deadline for a space connection to authenticate, an idle timeout, and mailbox caps (open mailboxes in total and per creating IP, bytes in total). Clients can't see the quota (wire format section 11.5); the apps are planned to warn authors when a space reaches 80% of the server's quota, which needs the server to report usage and quota ([encryption design, remaining open question 5](../../docs/design/encryption.md#remaining-open-questions)). Per-IP limits group IPv6 addresses by /64. The default of 64 connections per IP address can be too low for a school or clinic with many tablets behind one NAT address (each device holds one connection per space); operators serving such sites may need to raise `max_connections_per_ip`.

Each connection handles its requests in order, so a `MailboxFetch` that waits (up to 30 seconds) holds up that connection's later requests; a client waiting on two slots uses two connections.

## What it stores

| Stored | Form |
| --- | --- |
| Membership log entries | Signed plaintext header, encrypted body and wraps as received, and the server's receive time |
| Per-space state | Log head, current epoch number and its commitment, the access list (device ids, public signing keys, flags, sponsors, when added) and delayed-action proposals (every pending one, at most 64 from admin keys, the 64 most recent resolved ones, and the latest recovery proposal) |
| Envelopes | The whole encoded envelope as received, with its document id, sender device id, device seq, space-wide cursor and receive time |
| Media | Ciphertext blobs by content address (SHA-256 of the ciphertext), per space |
| Mailboxes | Opaque messages in numbered slots, deleted when the mailbox is closed or expires (10 minutes for pairing, at most 7 days for invitations); nameplate numbers for pairing by code |
| Push tokens | One per device per space, as registered. Nothing sends pushes yet |

Storage sits behind the `Store` trait, with `MemoryStore` for tests and `SqliteStore` (bundled SQLite, WAL mode with `synchronous=FULL`, so an acknowledged append survives power loss) for real use. `SqliteStore` is one connection behind one mutex: every call is serialised, and the calls that take longest (hashing a large media blob when its upload completes, and the periodic purge) hold it for their whole run. That is fine for version 1; a connection pool is the upgrade path.

## What it can and can't see

It sees what the design lists under [what the server sees](../../docs/design/encryption.md#what-the-server-sees):

- random space and document ids, each space's storage used and number of documents;
- device public keys and their flags, which key sponsored which, and when membership changes (but not who or why);
- envelope kinds, epochs, device sequence numbers, log positions, publish counters, padded sizes and times;
- media content addresses (hashes of the ciphertext), padded sizes and which device uploaded each;
- whether a space has a recovery key, and when the recovery key connects;
- that a pairing or invitation happened: mailbox ids, when, message sizes, the IP address that used them, and, after a mailbox is closed, a tombstone of its id until it would have expired;
- push tokens as registered, which, with IP addresses and timing, let it link the spaces used on one device;
- the IP address and timing of every connection.

It can't see names, roles other than the admin flag, boards, calendars, recordings, photos, settings, invitation contents or pairing messages: every one of those is encrypted under keys only member devices hold. The server checks signatures and SHA-256 hashes over ciphertext, never decrypts anything, and logs only request types and outcomes, never ids, keys or message contents.

## What it enforces

- **Connection authentication** (wire format 11.3): a fresh 32-byte challenge per connection; the client signs the server origin, space id, challenge and TLS exporter value with a key on the space's access list. One attempt per connection.
- **Log compare-and-swap and the access list rules** (11.5 and 5.4.1): sequence and previous hash, the signer's log key and `verify_strict`, body and wraps hashes, epoch numbering and commitment, every access operation against the signer's flag, delayed actions with the 72-hour delay on the server clock, lapsed proposals, the last-admin rule, the self-removal rule and the key caps. These are exactly the checks clients use to tell a forgery from an entry an honest server would accept, so each is covered by a test in `tests/rules.rs`.
- **Envelopes**: the sender matches the connection and may write, the epoch and its commitment are current (stale epochs get status 2), the device seq only grows, the named log position exists on this log, the signature verifies, and sizes and quotas hold.
- **Media**: parts in order, the content address checked on completion, quota.
- **Mailboxes**: slots written once, lifetimes per purpose, closed ids not reusable until they expire, per-IP rate limits.
- **Space creation**: genesis rules, per-IP rate limit, optional creation tokens.

## Layout

| Module | Role |
| --- | --- |
| `wire` | Server-visible structures: `bello-log`'s log entries, headers, access operations, wraps, key ids and hashes, re-exported, plus envelope decoding |
| `rules` | Genesis and append checks: `bello-log`'s pure rule functions, plus the `CreateSpace` connection signature and the mapping of each refusal to a status and detail code |
| `state` | What the server tracks per space (`bello-log`'s types) |
| `store` | The storage trait and its two implementations |
| `service` | The message layer: frames, authentication, requests (synchronous, transport-independent) |
| `net` | TLS 1.3 and WebSocket transport (tokio, rustls with ring, tokio-tungstenite), channel binding, notifications |

The server decodes and hashes with the same crates clients use, because clients judge the server by what an honest server would refuse: `bello-cbor` for the CBOR profile (frames and log headers as trees within an item budget of 4096, wraps with the pull decoder), `bello-crypto::hash` for key ids, entry hashes, wraps hashes and plain SHA-256, and `bello-envelope`'s keyless `Envelope::decode` for uploaded envelopes, after which the server runs its own extra checks (wire format 11.4, type 5). The membership log's types (`LogHeader`, `AccessOp`, `LogEntry`, the wraps shape check), the per-space state and the append rules themselves are `bello-log`'s, the crate clients use to verify the log, so a client's forgery test runs the server's own code. The rules take a `Delay` argument: the server enforces the 72-hour delay on its own clock, and clients, who can't check it, leave it out. The server must append only through its own `rules::check_append`, which passes `Delay::Enforced`; never call `bello_log::rules::check_append` with `Delay::Unchecked` here.

## Tests

`cargo test -p bello-server` runs unit tests for the structures and both stores, a test per server rule (`tests/rules.rs`), and end-to-end tests (`tests/server.rs`) that start the server in-process with a self-signed certificate and talk to it over real TLS WebSocket connections: channel binding, compare-and-swap races, access list enforcement, envelopes, media, mailboxes and their expiry, creation limits, and oversized and malformed messages.
