#!/bin/sh
# Verify combined Rust clients at their pinned revisions, without an engine listener.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
ssdb=$(realpath "${SSDB_SOURCE:?set SSDB_SOURCE to the pinned SSDB workspace}")
case "$ssdb$root" in *\"*|*\\*) echo "unsupported source path" >&2; exit 2;; esac
verify() {
    test "$(git hash-object "$ssdb/libssdb/$1")" = "$2"
}
verify Cargo.toml 2c7afa06fe79a1bb285d574ea6012c811a7f98b1
verify src/lib.rs e51c91e51943a4c4b55b913d4e8338c4f979256c
verify src/client.rs 0bc4c74cf9db7f0724abfe7793da0a7eed7aa52e
verify compat/catalog.json c1effbafdd5bf8b7d605bf72a77c0b3e6dc950bc
engine=
auth_package=
standalone_sentinel=
if [ -n "${SSDB_BIN:-}" ]; then
    engine=$(realpath "$SSDB_BIN")
fi
if [ -n "${AUTH_PACKAGE_BIN:-}" ]; then
    auth_package=$(realpath "$AUTH_PACKAGE_BIN")
    [ -f "$auth_package" ] && [ -x "$auth_package" ] &&
        [ -f "$engine" ] && [ -x "$engine" ] ||
        { echo "signed-package fixture requires SSDB_BIN and AUTH_PACKAGE_BIN" >&2; exit 2; }
    test "$(sha256sum < "$auth_package" | cut -d ' ' -f1)" = "${AUTH_PACKAGE_SHA256:?supply the verified Auth digest}"
    test "$(sha256sum < "$engine" | cut -d ' ' -f1)" = "${SSDB_PACKAGE_SHA256:?supply the verified SSDB digest}"
fi
if [ -n "${SENTINEL_PACKAGE_BIN:-}" ]; then
    standalone_sentinel=$(realpath "$SENTINEL_PACKAGE_BIN")
    [ -f "$standalone_sentinel" ] && [ -x "$standalone_sentinel" ]
    test "$(sha256sum < "$standalone_sentinel" | cut -d ' ' -f1)" = "${SENTINEL_PACKAGE_SHA256:?supply the verified Sentinel digest}"
fi
work=$(mktemp -d /tmp/hz-central.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
umask 077
mkdir -p "$work/src" "$work/store/src" "$work/examples"
cp "$root/crates/horizon-central/src/"*.rs "$work/src/"
cp -R "$root/crates/horizon-central/src/bin" "$work/src/"
cp "$root/crates/horizon-store/src/"*.rs "$work/store/src/"
cp -R "$root/crates/horizon-store/src/nonce" "$work/store/src/"
cp "$root/crates/horizon-auth/examples/lab_probe.rs" "$work/examples/"
python3 - "$root" "$ssdb" "$work" <<'PY'
import pathlib, sys
root, ssdb, work = map(pathlib.Path, sys.argv[1:])
pin = 'c79369139058319d808599322df94fa7bd1aa439'
def exact(value, old, new):
    if value.count(old) != 1:
        raise SystemExit(f"missing or ambiguous pin: {old}")
    return value.replace(old, new)
def dep(p):
    return f'path = "{p}"'
central = (root/'crates/horizon-central/Cargo.toml').read_text()
central = exact(central, "[workspace]", '[workspace]\nexclude = ["store"]')
store = (root/'crates/horizon-store/Cargo.toml').read_text()
for crate in ('auth','core','store'):
    old = f'path = "../horizon-{crate}"'
    local = work/'store' if crate == 'store' else root/f'crates/horizon-{crate}'
    central = exact(central, old, dep(local))
store = exact(store, 'path = "../horizon-core"', dep(root/'crates/horizon-core'))
store = exact(store, f'git = "https://github.com/TEST11R/ssdb-grid", rev = "{pin}"', dep(ssdb/'libssdb'))
lock = (root/'crates/horizon-central/Cargo.lock').read_text()
prefix = '[[package]]\nname = "libssdb"\nversion = "0.1.0"\n'
lock = exact(lock, prefix + f'source = "git+https://github.com/TEST11R/ssdb-grid?rev={pin}#{pin}"\n', prefix)
(work/'Cargo.toml').write_text(central)
(work/'store/Cargo.toml').write_text(store)
(work/'Cargo.lock').write_text(lock)
PY
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$work/target"}
cargo test --manifest-path "$work/Cargo.toml" --locked --offline
if [ -n "$standalone_sentinel" ]; then
    HZ_STANDALONE_SENTINEL_FIXTURE="$standalone_sentinel" \
        cargo test --manifest-path "$work/Cargo.toml" --locked --offline -- --ignored standalone_sentinel_is_not_a_collector_companion
fi
if [ -n "$engine" ]; then
    mkdir "$work/auth-state"
    "$engine" init "$work/db"
    HZ_AUTH_FIXTURE_CONNECTION=$("$engine" enroll "$work/db" auth private)
    HZ_AUTH_FIXTURE_PUBLIC=$("$engine" enroll "$work/db" public public)
    HZ_AUTH_FIXTURE_SIBLING=$("$engine" enroll "$work/db" sibling private)
    HZ_AUTH_FIXTURE_STATE="$work/auth-state"
    export HZ_AUTH_FIXTURE_CONNECTION HZ_AUTH_FIXTURE_PUBLIC HZ_AUTH_FIXTURE_SIBLING HZ_AUTH_FIXTURE_STATE
    cargo test --manifest-path "$work/Cargo.toml" --locked --offline -- --ignored native_descriptor_auth_launch_environment
    if [ -n "$auth_package" ]; then
        HZ_SIGNATURE_FIXTURE_AUTH_BIN="$auth_package"
        HZ_SIGNATURE_FIXTURE_SSDB_BIN="$engine"
        export HZ_SIGNATURE_FIXTURE_AUTH_BIN HZ_SIGNATURE_FIXTURE_SSDB_BIN
        cargo test --manifest-path "$work/Cargo.toml" --locked --offline -- --ignored native_descriptor_signed_package_pair
    fi
fi
cargo build --manifest-path "$work/Cargo.toml" --bin horizon-package-check --locked --offline
set +e
"$CARGO_TARGET_DIR/debug/horizon-package-check" 0 bad manifest signature ssdb auth >"$work/check.out" 2>"$work/check.err"
status=$?
set -e
[ "$status" -eq 2 ] && [ ! -s "$work/check.out" ] && grep -q "^usage:" "$work/check.err" || exit 1
set +e
"$CARGO_TARGET_DIR/debug/horizon-package-check" 1 abababababababababababababababababababababababababababababababab missing signature ssdb auth >"$work/check.out" 2>"$work/check.err"
status=$?
set -e
[ "$status" -eq 1 ] && [ ! -s "$work/check.out" ] && grep -q "^PACKAGE_REFUSED " "$work/check.err" || exit 1
echo "PACKAGE-PREFLIGHT-CLI-REFUSALS-PASS"
cargo clippy --manifest-path "$work/Cargo.toml" --all-targets --locked --offline -- -D warnings
cargo build --manifest-path "$work/Cargo.toml" --example lab_probe --locked --offline
python3 "$root/scripts/fixtures/auth_tls_contract.py" "$CARGO_TARGET_DIR/debug/examples/lab_probe"
echo "HZ-CENTRAL-READ-PASS (isolated clients and TLS contract fixture; no live data path)"
