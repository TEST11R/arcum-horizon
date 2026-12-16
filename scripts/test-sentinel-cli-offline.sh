#!/bin/sh
# Pinned standalone Sentinel diagnostic proof; never starts a native listener.
set -eu
[ "$#" -eq 0 ] || { echo "usage: test-sentinel-cli-offline.sh" >&2; exit 2; }
sentinel=$(realpath "${SENTINEL_BIN:?set SENTINEL_BIN to the verified executable}")
[ -f "$sentinel" ] && [ -x "$sentinel" ]
test "$(sha256sum <"$sentinel" | cut -d ' ' -f1)" = "${SENTINEL_SHA256:?supply the verified Sentinel binary digest}"

version=$("$sentinel" version)
test "$version" = 'arcum-sentinel 0.1.0
ssdb-grid c79369139058319d808599322df94fa7bd1aa439'
printf '%s\n' 'sentinel-version-and-engine-pin-verified'
plan=$("$sentinel" plan)
test "$plan" = 'placement HYBRID
edge_ram_budget 33554432
offer_bytes 20'
printf '%s\n' 'sentinel-native-offer-and-bounded-edge-budget-verified'
