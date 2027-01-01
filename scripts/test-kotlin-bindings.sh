#!/usr/bin/env bash
# Builds the core, generates Kotlin bindings and runs the Kotlin smoke test.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build -p bello-ffi
case "$(uname -s)" in
  Darwin) lib=target/debug/libbello_ffi.dylib ;;
  *) lib=target/debug/libbello_ffi.so ;;
esac
out=target/bindings/kotlin
rm -rf "$out" && mkdir -p "$out"
cargo run -q -p uniffi-bindgen -- generate --library "$lib" --language kotlin --no-format --out-dir "$out"

(cd bindings/kotlin && ./gradlew --no-daemon --quiet test)
echo "Kotlin binding smoke test passed"
