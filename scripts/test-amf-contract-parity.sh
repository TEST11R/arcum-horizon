#!/bin/sh
# Offline parser compatibility check against an exact immutable AMF source tree.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
amf=$(realpath "${AMF_SOURCE:?set AMF_SOURCE to the AMF git repository}")
case "$amf$root" in *\"*|*\\*) echo "unsupported source path" >&2; exit 2;; esac
pin=a71d5aa57d01c752aba6074050e9cb1c13415643
[ "$(git -C "$amf" rev-parse "$pin^{commit}")" = "$pin" ]
work=$(mktemp -d /tmp/hz-amf-parity.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
umask 077
mkdir -p "$work/amf" "$work/test/src"
git -C "$amf" archive "$pin" > "$work/amf.tar"
tar -xf "$work/amf.tar" -C "$work/amf"
cp "$root/scripts/fixtures/amf_contract_parity.rs" "$work/test/src/lib.rs"
cat > "$work/test/Cargo.toml" <<MANIFEST
[package]
name = "hz-amf-contract-parity"
version = "0.0.0"
edition = "2021"
publish = false
[workspace]
[dependencies]
horizon-core = { path = "$root/crates/horizon-core" }
amf-contracts = { path = "$work/amf/crates/amf-contracts" }
MANIFEST
cargo generate-lockfile --manifest-path "$work/test/Cargo.toml" --offline
cargo test --manifest-path "$work/test/Cargo.toml" --locked --offline
cargo clippy --manifest-path "$work/test/Cargo.toml" --locked --offline --all-targets -- -D warnings
