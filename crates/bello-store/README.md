# bello-store

Encrypted local storage for one space on a device: encryption chunk 11 of [the encryption design](../../docs/design/encryption.md#local-storage), with bytes as in section 4.6 of [the wire format](../../docs/design/encryption-wire-format.md).

Each space's store is a directory with a bundled SQLite database (`store.db`) and the single-writer lock (`write.lock`). Every record is sealed on its own with XChaCha20-Poly1305 under a key derived from the store's local storage key (`bello/local/v1`), padded with Padmé, and filed under blind indexes (`bello/local-index/v1`) instead of its natural keys. The local storage key is wrapped by the platform through `bello-core`'s `KeyWrapper`, device class. Encryption.md records why this was chosen over SQLCipher.

| Module | What it holds |
| --- | --- |
| `store` | `LocalStore`: `create` and `open` (the lock, SQLite in WAL mode with `synchronous = FULL`, `secure_delete` and in-memory temporary storage, the wrapped key), `rekey`, and the generic record operations, one transaction per call |
| `crypt` | The local storage key record (`bello/local-key/v1`) and sealing and opening records (`bello/local-record/v1` associated data) |
| `tables` | The twelve tables and their typed API: wrapped space keys, log entries, the join confirmation record, envelopes and their statuses, learned faults, own commits, the outbox with `record_seal` (sealed version vector, plaintext, spans and device seq in one transaction) and `reseal`, orphans, and session records (`begin_session`, `end_session`) |
| `codec` | The strict framing of record plaintexts, in zeroizing buffers |

## Tests

- `tests/store.rs`: every table round-trips across a reopen; `create` and `open` refuse the wrong state and a second writer; sessions advance after an unclean shutdown; `record_seal` refuses gaps in device seqs and a shrinking sealed vector and then writes nothing; another device's wrapping key, the wrong space, a swapped key blob, a locked device and an invalidated wrapping key; every way of altering a row (ciphertext, nonce, swapped contents, truncation, another group or table) is detected; markers planted in every table, and the natural keys, are absent from every file in the directory, with the WAL unchecked and after deletes, close and rekey; record sizes are padded; rekey keeps every record and changes every row id.
- `tests/restart.rs`: a device restarts from its store and reaches the same document: own unsealed and sealed changes come back, the outbox keeps the sealed envelope, and a hostile envelope isn't imported again.
- Unit tests: crash atomicity with a child process that aborts at points inside and after a transaction (`abort` runs no destructors, as in a real crash; it doesn't simulate power loss), the local storage key never appearing on disk, and fault encodings.
