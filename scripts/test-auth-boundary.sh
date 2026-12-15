#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
case "$#:${1:-}" in 0:|1:--units-only) ;; *) echo "usage: $0 [--units-only]" >&2; exit 2;; esac
target=${CARGO_TARGET_DIR:-"$root/target/auth-test"}
export CARGO_TARGET_DIR="$target"
manifest="$root/crates/horizon-auth/Cargo.toml"
cargo test --manifest-path "$manifest" --locked --offline
cargo clippy --manifest-path "$manifest" --all-targets --locked --offline -- -D warnings
cargo fmt --manifest-path "$manifest" -- --check
if [ "${1:-}" = --units-only ]; then exit 0; fi
cargo build --manifest-path "$manifest" --locked --offline --example lab_probe
python3 "$root/scripts/fixtures/auth_tls_contract.py" "$target/debug/examples/lab_probe"
