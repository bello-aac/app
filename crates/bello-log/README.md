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

## Tests

- Unit tests in `src/wire.rs`: header round trips, refused shapes (two proposes, too many ops, a top-level `delete-space`, later suites read first, unknown keys), invalid Ed25519 keys refused at decode even inside a `propose`, signing key fields, and the wraps shape.
- The rules are covered through the server, one test per rule, in [`bello-server/tests/rules.rs`](../bello-server/tests/rules.rs), including that `Delay::Unchecked` accepts an execute the server refuses as too early.
- The `log_entry_decode` fuzz target in [`fuzz/`](../../fuzz).
