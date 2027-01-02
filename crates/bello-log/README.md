# bello-log

The membership log for Bello AAC: encryption chunk 5 of [the encryption design](../../docs/design/encryption.md), with bytes as in section 5 of [the wire format](../../docs/design/encryption-wire-format.md). Each space's log is an append-only, hash-chained list of signed entries, ordered by the sync server, and is the source of truth for who is in the space, what they can do and which epochs exist.

## Shared with the sync server

Clients tell a forged entry from an invalid one by asking what an honest server would have refused. So the server and clients run the same code on everything the server checks: `bello-server` depends on this crate and re-exports these modules.

| Module | What it holds |
| --- | --- |
| `wire` | `LogEntry`, `LogHeader` (decoded suite first, then the whole header within 4096 items, then unknown keys, then each field), `AccessOp`, `InnerOp`, `AddOp`, `Flag`, `ProposalRef`, the wraps shape check, signing key fields, `CLIENT_LIMITS`, the size constants, `WireError`, key ids and entry hashes |
| `state` | `SpaceState`: the log head, the current epoch and its commitment, the access list and the proposals. The server stores it; clients rebuild it from every header in the chain as their server view |
| `rules` | `check_genesis` (wire format 11.3, without the `CreateSpace` connection signature, which stays in the server) and `check_append` (11.5 checks 1 to 8 with the access list rules of 5.4.1), pure functions from state to state, reporting a `RuleError`. `Delay::Enforced` is the server, which checks the 72-hour delay on its own clock; `Delay::Unchecked` is a client's forgery test, which leaves it out |

`RuleError::kind` groups refusals the way the server reports them (conflict, unauthorised, malformed); the server maps each variant to its status and detail code.

## The client's verified log

| Module | What it holds |
| --- | --- |
| `body` | `LogBody` and its records (`AuthorRecord`, `DeviceRecord`, `RecoveryRecord`, `SpaceSettings`, cuts, transcripts, the key history link), decoded strictly: field types and sizes, enum values, Ed25519 and X-Wing key checks, 128-byte text, sorted and non-empty lists, one level of action |
| `entry` | `EntryDraft::seal`: pads and encrypts the body under the body epoch's log body key with the section 4.5 associated data, commits to it and the wraps, and signs. `open_body`, `encode_wraps`, `wrap_recipients` |
| `membership` | `Membership`, the valid log at the head (authors, devices, settings, the recovery key, pending proposals, the last valid epoch, whether a trusted epoch is in effect), and `History`, which answers for any position: roles with their cuts, when each device was a member and its removal cut, settings, and the epoch in effect |
| `validate` | The permission matrix and invariants for one entry at its own position, entry type by entry type (wire format 5.8): who may sign it, which fields it carries, the access operations its body implies (which the header must equal exactly), the epoch flag, the wraps recipients, the key history link and the last-admin rule. Reasons are `Invalid` variants with stable codes |
| `log` | `MembershipLog`: each served entry goes through the forgery test (the server's own `rules` against the server view, without the 72-hour delay), then the valid log's membership (a non-member signer is a no-op), then the body (invalid by a member is a no-op that triggers repair). It raises `Alert`s (forgery, rollback, fork, non-member signer, invalid by a member, invalid genesis, early execute, anchor mismatch, later suite, and notices of removals, proposals, cancels, executes and kit use), checks trust anchors (the genesis hash, the anchored head once reached, and a served head below it is a rollback; `anchored_head_reached` tells the app when it may act), decides from plaintext recipient ids that an epoch without a wrap for this device is invalid once told its own id (`set_own_device`), compares access lists with the valid log, plans automatic repairs, and `prepare`s an entry's ops, epoch and wraps recipients so devices build exactly what validation expects |

What this crate leaves to encryption chunk 6: generating epoch keys, the contents of wraps (entries carry real recipients; tests use placeholder contents) and unwrapping them, and walking the key history chain. Epoch keys come in through `bello-envelope`'s `EpochKeys` trait, each checked against the header's commitment before use; a device that lacks one stops verifying at that entry (`Rejection::NeedKey`) until it has it.

The details the specification left open, and how this crate reads them, are listed in the wire format's section 15 ("Client validation details fixed in chunk 5").

## Tests

- Unit tests in `src/wire.rs`: header round trips, refused shapes (two proposes, too many ops, a top-level `delete-space`, later suites read first, unknown keys), invalid Ed25519 keys refused at decode even inside a `propose`, signing key fields, and the wraps shape.
- The rules are covered through the server, one test per rule, in [`bello-server/tests/rules.rs`](../bello-server/tests/rules.rs), including that `Delay::Unchecked` accepts an execute the server refuses as too early.
- `tests/log.rs`: every entry type through an honest server (the shared rules with the delay enforced) and a reference client: who may sign what, delayed actions and their cancels, kit recovery, cancellation and activation, kit replacement during a recovery, space deletion, settings validity, bodies that don't decrypt or decode, forged entries (bad signature, body hash), non-member signers, automatic repair (removing stray keys and restoring keys a no-op removed), rollbacks, forks, anchors and missing keys.
- `tests/properties.rs`: random sequences of honest and dishonest entries (every entry type, proposals, kit recoveries, garbage bodies). Every entry the honest server accepts is valid or a no-op; a no-op never changes membership; while the server's list matches the valid log, every entry the valid log accepts passes the server's rules; the invariants hold at every position; and fresh devices replaying the log, at once or stalling on missing keys, reach the same membership, history and server view.
- `tests/body.rs`: every body round trips; strict decoding refusals; X-Wing key checks.
- `tests/vectors.rs`: writes [`docs/design/vectors/log-entry.json`](../../docs/design/vectors/log-entry.json) with `BELLO_WRITE_VECTORS=1`, and otherwise checks it byte for byte; `docs/design/vectors/check_vectors.py` recomputes every output and error independently. Reproducible vectors need fixed nonces, so the tests enable `bello-crypto`'s `known-answer-tests` feature through a dev-dependency only.
- The `log_entry_decode`, `log_body_decode` and `log_append` fuzz targets in [`fuzz/`](../../fuzz).
