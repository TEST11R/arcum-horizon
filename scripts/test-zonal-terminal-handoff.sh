#!/bin/sh
# Disposable fixture only. The operator supplies a separately verified pilot digest.
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: sh scripts/test-zonal-terminal-handoff.sh /absolute/arcum-v2-pilot VERIFIED_SHA256" >&2
    exit 2
fi
case "$1" in /*) ;; *) exit 2;; esac
case "$2" in ''|*[!0-9a-f]*) exit 2;; esac
[ "${#2}" -eq 64 ] || exit 2
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 2' HUP INT TERM
cp -- "$1" "$work/arcum-v2-pilot"
digest=$(sha256sum "$work/arcum-v2-pilot")
if [ "${digest%% *}" != "$2" ]; then
    echo "Terminal pilot digest mismatch; no child started" >&2
    exit 1
fi
chmod 700 "$work/arcum-v2-pilot"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$work/target"}
cargo build --manifest-path "$root/Cargo.toml" -p horizon-core --example zonal_terminal_fixture --locked --offline
cargo clippy --manifest-path "$root/Cargo.toml" -p horizon-core --example zonal_terminal_fixture --locked --offline -- -D warnings
timeout 15 "$CARGO_TARGET_DIR/debug/examples/zonal_terminal_fixture" "$work/arcum-v2-pilot"
