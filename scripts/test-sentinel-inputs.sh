#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
source=$(realpath "${SENTINEL_SOURCE:?set SENTINEL_SOURCE to the pinned Sentinel checkout}")
temp=$(mktemp -d /tmp/hz-sentinel-inputs.XXXXXXXX)
trap 'rm -rf -- "$temp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
umask 077
stage() { sh "$root/scripts/fixtures/stage-sentinel.sh" "$@"; }
reject() {
    if stage "$@" >"$temp/result.out" 2>"$temp/result.err"; then
        exit 1
    else
        [ "$?" -eq 2 ] || exit 1
    fi
}
stage "$source" "$temp/source"
printf '%s\n' 'not a Rust build script' > "$temp/source/crates/sentinel-collect/build.rs"
mkdir "$temp/source/.cargo"
stage "$temp/source" "$temp/verified"
[ ! -e "$temp/verified/crates/sentinel-collect/build.rs" ]
[ ! -e "$temp/verified/.cargo" ]
cmp "$temp/source/crates/sentinel-collect/src/lib.rs" "$temp/verified/crates/sentinel-collect/src/lib.rs"

printf '\n' >> "$temp/source/Cargo.toml"
reject "$temp/source" "$temp/changed-workspace"
grep -q '^pinned Sentinel input mismatch: Cargo.toml$' "$temp/result.err"
cp "$temp/verified/Cargo.toml" "$temp/source/Cargo.toml"
printf '\n' >> "$temp/source/crates/sentinel-verify/src/lib.rs"
reject "$temp/source" "$temp/changed-verifier"
grep -q '^pinned Sentinel input mismatch: crates/sentinel-verify/src/lib.rs$' "$temp/result.err"
rm -- "$temp/source/crates/sentinel-verify/src/lib.rs"
ln -s "$temp/verified/crates/sentinel-verify/src/lib.rs" "$temp/source/crates/sentinel-verify/src/lib.rs"
reject "$temp/source" "$temp/linked-verifier"
grep -q '^missing or nonregular pinned Sentinel input: crates/sentinel-verify/src/lib.rs$' "$temp/result.err"
echo 'PINNED-SENTINEL-SNAPSHOT-PASS'
