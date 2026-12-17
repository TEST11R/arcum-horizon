#!/bin/sh
# Pinned standalone Sentinel diagnostic proof; never starts a native listener.
set -eu
[ "$#" -eq 0 ] || { echo "usage: test-sentinel-cli-offline.sh" >&2; exit 2; }
umask 077
work=$(mktemp -d /tmp/hz-sentinel-cli.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

stage_verified() {
    source_path=$(realpath "$1")
    [ -f "$source_path" ] && [ -x "$source_path" ]
    # Hash the exact private copy that will be executed, never a path that
    # is reopened after separately validating an upstream inode.
    cp -- "$source_path" "$2"
    chmod 700 "$2"
    test "$(sha256sum <"$2" | cut -d ' ' -f 1)" = "$3"
}
sentinel="$work/sentinel"
stage_verified "$SENTINEL_BIN" "$sentinel" "$SENTINEL_SHA256"
ssdb="$work/ssdb"
stage_verified "$SSDB_BIN" "$ssdb" "$SSDB_SHA256"

version=$("$sentinel" version)
test "$version" = 'arcum-sentinel 0.1.0
ssdb-grid c79369139058319d808599322df94fa7bd1aa439'
printf '%s\n' 'sentinel-version-and-engine-pin-verified'
plan=$("$sentinel" plan)
test "$plan" = 'placement HYBRID
edge_ram_budget 33554432
offer_bytes 20'
printf '%s\n' 'sentinel-native-offer-and-bounded-edge-budget-verified'
sample=$("$sentinel" sample)
printf '%s\n' "$sample" | awk '
    NF == 4 && $1 == "mem_total_kib" && $3 == "mem_available_kib" &&
    $2 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ && $2 > 0 && $4 <= $2 { valid = 1 }
    END { if (NR != 1 || !valid) exit 1 }
'
printf '%s\n' 'sentinel-real-local-kernel-sample-verified'
unavailable=$("$sentinel" posture "$work/absent.connection")
printf '%s\n' "$unavailable" | grep -Fxq 'host Up'
printf '%s\n' "$unavailable" | grep -Fxq 'store Down'
printf '%s\n' 'sentinel-store-unavailable-does-not-zero-local-host-signal'
deployment="$work/db"
"$ssdb" init "$deployment"
descriptor=$("$ssdb" enroll "$deployment" sentinel private)
test "$descriptor" = "$deployment/apps/sentinel/connection"
test -z "$(find "$deployment" -type s -print -quit)"
# The upstream CLI labels successful Session construction as store Up.
# No service has started, so this result is deliberately not readiness.
descriptor_only=$("$sentinel" posture "$descriptor")
printf '%s\n' "$descriptor_only" | grep -Fxq 'host Up'
printf '%s\n' "$descriptor_only" | grep -Fxq 'store Up'
test -z "$(find "$deployment" -type s -print -quit)"
printf '%s\n' 'sentinel-legacy-store-up-is-descriptor-only-with-no-socket'
printf '%s\n' 'HZ-SENTINEL-OFFLINE-CLI-PASS (no native store readiness)'
