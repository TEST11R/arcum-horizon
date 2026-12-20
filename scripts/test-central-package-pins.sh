#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
engine=${SSDB_BIN:?set SSDB_BIN to the pinned executable}
engine_pin=${SSDB_PACKAGE_SHA256:?set SSDB_PACKAGE_SHA256 to the verified engine digest}
auth=${AUTH_PACKAGE_BIN:?set AUTH_PACKAGE_BIN to the pinned executable}
auth_pin=${AUTH_PACKAGE_SHA256:?set AUTH_PACKAGE_SHA256 to the verified Auth digest}
sentinel=${SENTINEL_PACKAGE_BIN:?set SENTINEL_PACKAGE_BIN to the pinned executable}
tmp=$(mktemp -d /tmp/hz-central-package-inputs.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
unset SSDB_BIN SSDB_PACKAGE_SHA256 AUTH_PACKAGE_BIN AUTH_PACKAGE_SHA256 SENTINEL_PACKAGE_BIN SENTINEL_PACKAGE_SHA256

reject() {
    reason=$1
    shift
    if env "$@" sh "$root/scripts/test-central-read.sh" --package-preflight-only >"$tmp/result.out" 2>"$tmp/result.err"; then
        exit 1
    else
        [ "$?" -eq 2 ] || exit 1
    fi
    [ ! -s "$tmp/result.out" ]
    grep -qx "$reason" "$tmp/result.err"
}
bad=0000000000000000000000000000000000000000000000000000000000000000
reject 'SSDB requires an exact SHA-256 pin' "SSDB_BIN=$engine"
reject 'SSDB requires an exact SHA-256 pin' "SSDB_BIN=$engine" 'SSDB_PACKAGE_SHA256=bad'
reject 'SSDB SHA-256 mismatch; no fixture started' "SSDB_BIN=$engine" "SSDB_PACKAGE_SHA256=$bad"
reject 'Auth package proof requires a pinned SSDB executable' "AUTH_PACKAGE_BIN=$auth"
reject 'Auth requires an exact SHA-256 pin' "SSDB_BIN=$engine" "SSDB_PACKAGE_SHA256=$engine_pin" "AUTH_PACKAGE_BIN=$auth"
reject 'Sentinel SHA-256 mismatch; no fixture started' "SENTINEL_PACKAGE_BIN=$sentinel" "SENTINEL_PACKAGE_SHA256=$bad"
reject 'package preflight requires both pinned SSDB and Auth executables'
reject 'Auth SHA-256 mismatch; no fixture started' "SSDB_BIN=$engine" "SSDB_PACKAGE_SHA256=$engine_pin" "AUTH_PACKAGE_BIN=$auth" "AUTH_PACKAGE_SHA256=$bad"
reject 'SSDB SHA-256 mismatch; no fixture started' "SSDB_BIN=$auth" "SSDB_PACKAGE_SHA256=$engine_pin" "AUTH_PACKAGE_BIN=$engine" "AUTH_PACKAGE_SHA256=$auth_pin"
SSDB_BIN="$engine" SSDB_PACKAGE_SHA256="$engine_pin" AUTH_PACKAGE_BIN="$auth" AUTH_PACKAGE_SHA256="$auth_pin" \
    sh "$root/scripts/test-central-read.sh" --package-preflight-only >"$tmp/result.out" 2>"$tmp/result.err"
[ ! -s "$tmp/result.err" ]
grep -qx 'PRIVATE PACKAGE COPIES MATCH SHA-256 PINS; SIGNATURE AND SERVICE NOT CHECKED' "$tmp/result.out"
echo 'CENTRAL-FIXTURE-PACKAGE-PINS-PASS (1 positive, 9 refusals)'
