#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$here"
command -v cargo >/dev/null 2>&1 || { echo "BLOCKED: existing Rust/Cargo toolchain required" >&2; exit 2; }
command -v rustc >/dev/null 2>&1 || { echo "BLOCKED: rustc required" >&2; exit 2; }
rustc --version
cargo --version
cargo test --workspace --locked --offline
cargo build --workspace --locked --offline
echo "Contract build/test only; not SSDB, Auth, ANP or deployment qualification."
