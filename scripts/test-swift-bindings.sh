#!/usr/bin/env bash
# Builds the core, generates Swift bindings and runs the Swift smoke test.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build -p bello-ffi
out=target/bindings/swift
rm -rf "$out" && mkdir -p "$out"
cargo run -q -p uniffi-bindgen -- generate --library target/debug/libbello_ffi.a \
  --language swift --out-dir "$out"

swiftc -module-name BelloSwiftSmoke \
  -I "$out" -Xcc -fmodule-map-file="$out/bello_ffiFFI.modulemap" \
  "$out/bello_ffi.swift" bindings/swift/main.swift \
  target/debug/libbello_ffi.a \
  -o target/swift-smoke
./target/swift-smoke
