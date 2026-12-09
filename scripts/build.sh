#!/usr/bin/env bash
# Build vidaa-su for the TV: static armv7 musl, no cross toolchain needed.
#
# rustc ships the musl libc and rust-lld as self-contained components, so
# rustup + cargo are the only tools needed - no C cross compiler, no zig.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
TARGET=armv7-unknown-linux-musleabihf
cd "$HERE"

rustup target add "$TARGET" >/dev/null

# rust-lld comes with the toolchain and links the musl libc that rustup
# installed with the target.
export RUSTFLAGS="${RUSTFLAGS:-} -C linker=rust-lld -C link-self-contained=yes"

cargo build --release --target "$TARGET"

OUT="target/$TARGET/release/vidaa-su"
file "$OUT"
ls -l "$OUT"
sha256sum "$OUT"
