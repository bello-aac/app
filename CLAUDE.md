# Bello AAC app: agent guide

Public repo for Bello AAC, a free, open-source AAC app. Shared Rust core with UniFFI bindings, SwiftUI apps for Apple devices, Kotlin Compose apps for Android, Chromebooks, wall panels, Windows and Linux, and a Rust sync server.

## Rules that don't change

- Buttons never move, reorder or hide on their own, wherever they came from. Adaptive content goes in fixed zones.
- Speaking must work offline, with no account and no server.
- People write boards and calendars. AI only drafts, and its output is marked until a person selects it.
- Changes reach a communicator's devices only when an author publishes them. Keep version history and undo.
- User content is end-to-end encrypted. The sync server must never be able to read it.
- Never use anyone's words, boards or calendar to train models.

## Working in this repo

- Design before code: core features start as a design doc in `docs/design/`, reviewed before implementation.
- Test-first. Run `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` before committing.
- Anything exposed through `crates/bello-ffi` must also be covered by the Swift and Kotlin smoke tests (`scripts/test-swift-bindings.sh`, `scripts/test-kotlin-bindings.sh`).
- No `unsafe` code in the core.
- Every commit is signed off (`git commit -s`).
- Every source file starts with the MPL-2.0 header.

## Licensing

- Our code is MPL-2.0. Don't copy or link GPL or AGPL code into it.
- Don't ship or imitate PCS symbols. Don't bundle proprietary vocabulary layouts. Check the licence of every symbol set, voice and dependency.

## Privacy (this repo is public)

- Never commit real names, photos, boards, calendars, vocabulary files (such as `.ce` or real `.obz` exports), keys or secrets. Use invented examples in tests and docs.
- Never commit material from the private planning repo without a privacy check.

## How work flows

The project runs like a software factory. No confirmation is needed for any step here:

1. Settle the intent, then write a spec or design doc (`docs/design/`).
2. Break the spec into reasonable chunks, each small enough for one pull request.
3. Implement chunks on branches, in parallel with sub-agents where chunks are independent.
4. Sign off every commit (`git commit -s`) and open a pull request.
5. Delegate the review to a separate Opus sub-agent at high effort (never the agent that wrote the change). Fix its findings, or reply with reasoning where you disagree, and send them back to the same reviewer to re-review, round after round, until it approves. This applies to design docs as well as code. If the reviewer hasn't approved after its third review, or a finding needs a product decision, stop and raise it with the project lead.
6. When the reviewer approves and CI is green, squash-merge to `main` and delete the branch.
