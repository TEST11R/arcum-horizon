#!/bin/sh
# Offline regression: only pinned inputs reach the fixture build.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
source=$(realpath "${SSDB_SOURCE:?set SSDB_SOURCE to the pinned SSDB workspace}")
temp=$(mktemp -d /tmp/hz-libssdb-inputs.XXXXXXXX)
trap 'rm -rf -- "$temp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
umask 077
stage() { sh "$root/scripts/fixtures/stage-libssdb.sh" "$@"; }
reject() {
    if stage "$@" >"$temp/status.out" 2>"$temp/status.err"; then
        echo "unexpected acceptance of modified snapshot" >&2
        exit 1
    else
        [ "$?" -eq 2 ] || exit 1
    fi
    [ ! -s "$temp/status.out" ]
}
stage "$source" "$temp/source" with-lock
# An invalid, auto-discovered Cargo target must never get into the copy.
printf '%s\n' 'this is not a Rust build script' > "$temp/source/libssdb/build.rs"
mkdir "$temp/source/.cargo"
stage "$temp/source" "$temp/isolated" with-lock
[ ! -e "$temp/isolated/libssdb/build.rs" ] && [ ! -e "$temp/isolated/.cargo" ]
cmp "$temp/source/libssdb/src/client.rs" "$temp/isolated/libssdb/src/client.rs"

printf '\n' >> "$temp/source/Cargo.lock"
reject "$temp/source" "$temp/bad-lock" with-lock
grep -q '^pinned SSDB input mismatch: Cargo.lock$' "$temp/status.err"
stage "$temp/source" "$temp/client-only"
[ ! -e "$temp/client-only/Cargo.lock" ]

printf '\n' >> "$temp/source/libssdb/src/client.rs"
reject "$temp/source" "$temp/bad-client"
grep -q '^pinned SSDB input mismatch: libssdb/src/client.rs$' "$temp/status.err"
rm -- "$temp/source/libssdb/src/client.rs"
ln -s "$temp/isolated/libssdb/src/client.rs" "$temp/source/libssdb/src/client.rs"
reject "$temp/source" "$temp/symlink"
grep -q '^missing or nonregular pinned SSDB input: libssdb/src/client.rs$' "$temp/status.err"
echo "PINNED-LIBSSDB-SNAPSHOT-PASS"
