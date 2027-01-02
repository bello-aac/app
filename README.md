# Bello AAC

Bello AAC is a free, open-source AAC (augmentative and alternative communication) app for people who communicate with symbols and speech output, and for the family members, teachers and therapists who support them.

> **Status: early development.** There is nothing to install yet. Bello is not ready for anyone to rely on for communication.

## What it aims to do

- **Easy authoring.** Add and organize vocabulary quickly, from a phone, tablet or computer.
- **Every device in step.** A communicator's boards, voice and calendar are the same on every device they use. Changes are published on purpose and reach every device within seconds.
- **A connected calendar.** Schedules, change alerts and the words for the current activity work together.
- **Stable by design.** Buttons never move on their own, so motor memory is never broken.
- **Works offline.** Speaking never needs a network, an account or a server.
- **Private.** Content is end-to-end encrypted. The people who run the sync service cannot read it.
- **Native on every platform.** iPhone, iPad, Mac, Android, Chromebook, Windows, Linux and wall-mounted displays.

## How it's built

| Part | Technology |
| --- | --- |
| Shared core | Rust, with UniFFI bindings |
| Apple apps | SwiftUI |
| Android, Chromebook and wall panel apps | Kotlin with Jetpack Compose |
| Windows and Linux apps | Kotlin with Compose Multiplatform Desktop |
| Sync server | Rust |

Apps use each platform's native style wherever possible, on communicator and authoring screens alike. They use a consistent Bello design only where native styling would noticeably change a core interaction: the board grid and button positions, how a tap speaks, and the message bar.

The core comes first: the data model, publishing, sync and end-to-end encryption, built test-first. Designs for these are written in [docs/design](docs/design/) before the code.

## Building

```sh
cargo test --workspace
./scripts/test-swift-bindings.sh    # needs Swift and a C toolchain (Xcode on macOS, or the swift Docker image plus gcc)
./scripts/test-kotlin-bindings.sh   # needs JDK 17 or later
```

The binding tests call the Rust core from Swift and Kotlin through [UniFFI](https://mozilla.github.io/uniffi-rs/), the same path the apps will use.

## Contributing

Contributions are welcome. Every commit needs a `Signed-off-by` line (`git commit -s`) under the [Developer Certificate of Origin](https://developercertificate.org/). See the [contributing guide](https://github.com/bello-aac/.github/blob/main/CONTRIBUTING.md).

To report a security issue, don't open a public issue. See the [security policy](https://github.com/bello-aac/.github/blob/main/SECURITY.md).

## License

[Mozilla Public License 2.0](LICENSE).
