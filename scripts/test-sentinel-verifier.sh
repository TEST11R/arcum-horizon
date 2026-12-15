#!/bin/sh
# Verify Horizon against the real, pinned Sentinel evidence crates.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
source=$(realpath "${SENTINEL_SOURCE:?set SENTINEL_SOURCE to the pinned Sentinel checkout}")
case "$root$source" in *\"*|*\\*) echo "unsupported path" >&2; exit 2;; esac
check() {
    [ "$(git hash-object "$source/$1")" = "$2" ] ||
        { echo "pinned Sentinel source mismatch: $1" >&2; exit 2; }
}
check Cargo.toml 9453812f7847bf328c67d471a11df40c0b332373
check crates/sentinel-core/Cargo.toml 796653bd99e5caf40fcc991bdee485606ec2e9d5
check crates/sentinel-core/src/lib.rs 3798b6bce85862b835e474d9df30ef7657269a36
check crates/sentinel-verify/Cargo.toml 5ad147267c628e67e7d7c47329c540236bf56993
check crates/sentinel-verify/src/lib.rs ca00d917d9f15a4bc62ead58d055500b3e62b5f3
dir=$(mktemp -d /tmp/hz-sentinel.XXXXXXXX)
trap 'rm -rf -- "$dir"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$dir/src" "$dir/vendor/crates"
# Only the two exact upstream leaf packages participate in this compatibility lane.
cp -R "$source/crates/sentinel-core" "$source/crates/sentinel-verify" "$dir/vendor/crates/"
{
    printf '[workspace]\nresolver = "2"\nmembers = ["crates/sentinel-core", "crates/sentinel-verify"]\n'
    sed -n '/^\[workspace\.package\]$/,$p' "$source/Cargo.toml"
} > "$dir/vendor/Cargo.toml"
cp "$root/crates/horizon-sentinel/src/lib.rs" "$dir/src/lib.rs"
cat > "$dir/Cargo.toml" <<MANIFEST
[package]
name = "horizon-sentinel"
version = "0.1.0"
edition = "2021"
publish = false
[dependencies]
horizon-core = { path = "$root/crates/horizon-core" }
sentinel-core = { path = "vendor/crates/sentinel-core" }
sentinel-verify = { path = "vendor/crates/sentinel-verify" }
MANIFEST
cargo generate-lockfile --manifest-path "$dir/Cargo.toml" --offline
cargo test --manifest-path "$dir/Cargo.toml" --locked --offline
cargo clippy --manifest-path "$dir/Cargo.toml" --locked --offline --all-targets -- -D warnings
cargo fmt --manifest-path "$dir/Cargo.toml" -- --check
echo "HZ-SENTINEL-VERIFIER-TEST-PASS (not service, persistence or routing qualification)"
