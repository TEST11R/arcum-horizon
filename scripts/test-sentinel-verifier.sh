#!/bin/sh
# Verify Horizon against the real, pinned Sentinel evidence crates.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
source=$(realpath "${SENTINEL_SOURCE:?set SENTINEL_SOURCE to the pinned Sentinel checkout}")
case "$root$source" in *\"*|*\\*) echo "unsupported path" >&2; exit 2;; esac
dir=$(mktemp -d /tmp/hz-sentinel.XXXXXXXX)
trap 'rm -rf -- "$dir"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
umask 077
mkdir -p "$dir/src" "$dir/examples"
cp "$root/crates/horizon-sentinel/examples/collector_probe.rs" "$dir/examples/"
sh "$root/scripts/fixtures/stage-sentinel.sh" "$source" "$dir/vendor"
# Preserve only the authenticated upstream workspace package metadata in the
# reduced workspace; no other upstream crates or configuration are loaded.
{
    printf '[workspace]\nresolver = "2"\nmembers = ["crates/sentinel-core", "crates/sentinel-verify", "crates/sentinel-collect"]\n'
    sed -n '/^\[workspace\.package\]$/,$p' "$dir/vendor/Cargo.toml"
} > "$dir/vendor/fixture.toml"
mv -- "$dir/vendor/fixture.toml" "$dir/vendor/Cargo.toml"
cp "$root/crates/horizon-sentinel/src/"*.rs "$dir/src/"
cat > "$dir/Cargo.toml" <<MANIFEST
[package]
name = "horizon-sentinel"
version = "0.1.0"
edition = "2021"
publish = false
[features]
native-ledger = []
managed-collector = []
[dependencies]
getrandom = "=0.3.4"
sentinel-collect = { path = "vendor/crates/sentinel-collect" }
horizon-core = { path = "$root/crates/horizon-core" }
sentinel-core = { path = "vendor/crates/sentinel-core" }
sentinel-verify = { path = "vendor/crates/sentinel-verify" }
MANIFEST
features=
if [ -n "${SSDB_SOURCE:-}" ]; then
    ssdb=$(realpath "$SSDB_SOURCE")
    case "$ssdb" in *\"*|*\\*) echo "unsupported path" >&2; exit 2;; esac
    sh "$root/scripts/fixtures/stage-libssdb.sh" "$ssdb" "$dir/verified"
    mkdir -p "$dir/store/src"
    cp "$root/crates/horizon-store/src/"*.rs "$dir/store/src/"
    cp -R "$root/crates/horizon-store/src/nonce" "$dir/store/src/"
    cp -R "$root/crates/horizon-store/src/worker_approval" "$dir/store/src/"
    cat > "$dir/store/Cargo.toml" <<STORE
[workspace]
[package]
name = "horizon-store"
version = "0.1.0"
edition = "2021"
[dependencies]
horizon-core = { path = "$root/crates/horizon-core" }
libssdb = { path = "$dir/verified/libssdb", default-features = false, features = ["client"] }
sha2 = { version = "=0.11.3", default-features = false }
STORE
    printf '\n%s\n' 'horizon-store = { path = "store", optional = true }' >> "$dir/Cargo.toml"
    sed -i 's/^native-ledger = .*/native-ledger = ["dep:horizon-store"]/' "$dir/Cargo.toml"
    features=--features=native-ledger
fi
if [ "${HZ_MANAGED_COLLECTOR:-0}" = 1 ]; then
    [ -n "${SSDB_SOURCE:-}" ] && [ "$(uname -s)" = Linux ] || {
        echo "managed collector requires pinned SSDB_SOURCE and Linux" >&2
        exit 2
    }
    mkdir -p "$dir/central/src"
    cp "$root/crates/horizon-central/src/"*.rs "$dir/central/src/"
    python3 - "$root" "$dir" <<'PY'
import pathlib
import sys
root, work = map(pathlib.Path, sys.argv[1:])
manifest = (root / "crates/horizon-central/Cargo.toml").read_text()
paths = {
    "../horizon-auth": root / "crates/horizon-auth",
    "../horizon-core": root / "crates/horizon-core",
    "../horizon-store": work / "store",
}
for old, new in paths.items():
    entry = f'path = "{old}"'
    if manifest.count(entry) != 1:
        raise SystemExit(f"missing or ambiguous dependency: {old}")
    manifest = manifest.replace(entry, f'path = "{new}"')
(work / "central/Cargo.toml").write_text(manifest)
PY
    sed -i 's/^managed-collector = .*/managed-collector = ["native-ledger", "dep:horizon-central"]/' "$dir/Cargo.toml"
    printf '\n%s\n' 'horizon-central = { path = "central", optional = true }' >> "$dir/Cargo.toml"
    features=--features=managed-collector
    cp "$root/crates/horizon-sentinel/examples/qualify_collector.rs" "$dir/examples/"
    cat >> "$dir/Cargo.toml" <<'EXAMPLE'

[[example]]
name = "qualify_collector"
required-features = ["managed-collector"]
test = true
EXAMPLE
fi
if [ "$(uname -s)" = Linux ]; then
    # Test the bounded companion with the same pinned dependencies as its
    # checked-in manifest. No service, listener or owner key is needed.
    sed -i '/^\[features\]/a collector-companion = ["dep:ed25519-dalek", "dep:rustix", "dep:zeroize"]' "$dir/Cargo.toml"
    sed -n '/^ed25519-dalek = /p; /^rustix = /p; /^zeroize = /p' "$root/crates/horizon-sentinel/Cargo.toml" > "$dir/companion-deps"
    test "$(wc -l < "$dir/companion-deps")" -eq 3
    sed -i '/^\[dependencies\]/r '"$dir/companion-deps" "$dir/Cargo.toml"
    mkdir -p "$dir/src/bin"
    cp "$root/crates/horizon-sentinel/src/bin/horizon-sentinel-collector.rs" "$dir/src/bin/"
    cp "$root/crates/horizon-sentinel/examples/companion_probe.rs" "$dir/examples/"
    cat >> "$dir/Cargo.toml" <<'COMPANION'

[[bin]]
name = "horizon-sentinel-collector"
required-features = ["collector-companion"]

[[example]]
name = "companion_probe"
required-features = ["collector-companion"]
COMPANION
    features="${features:+$features,}collector-companion"
    case "$features" in --features=*) ;; *) features="--features=$features";; esac
fi
cargo generate-lockfile --manifest-path "$dir/Cargo.toml" --offline
cargo test --manifest-path "$dir/Cargo.toml" --locked --offline ${features:+"$features"}
cargo clippy --manifest-path "$dir/Cargo.toml" --locked --offline ${features:+"$features"} --all-targets -- -D warnings
cargo fmt --manifest-path "$dir/Cargo.toml" -- --check
if [ "$(uname -s)" = Linux ]; then
    export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$dir/target"}
    cargo build --manifest-path "$dir/Cargo.toml" --example collector_probe --locked --offline
    timeout 10s "$CARGO_TARGET_DIR/debug/examples/collector_probe"
    # Both are components under test, not started Sentinel or SSDB services.
    cargo build --manifest-path "$dir/Cargo.toml" --locked --offline "$features" --bin horizon-sentinel-collector --example companion_probe
    companion="$CARGO_TARGET_DIR/debug/horizon-sentinel-collector"
    companion_sha=$(sha256sum < "$companion" | cut -d ' ' -f1)
    timeout 10s "$CARGO_TARGET_DIR/debug/examples/companion_probe" "$companion" "$companion_sha"

fi
echo "HZ-SENTINEL-VERIFIER-TEST-PASS (not service, persistence or routing qualification)"
