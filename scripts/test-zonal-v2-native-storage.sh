#!/bin/sh
# Offline GRID fixture; no listener and no source or storage from a running service.
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: sh scripts/test-zonal-v2-native-storage.sh /absolute/pinned-grid-source" >&2
    exit 2
fi
case "$1" in /*) ;; *) exit 2;; esac
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 2' HUP INT TERM
while read -r hash file; do
    mkdir -p "$work/$(dirname -- "$file")"
    cp -- "$1/$file" "$work/$file"
    if [ "$(git hash-object "$work/$file")" != "$hash" ]; then
        echo "SSDB pinned source mismatch: $file" >&2
        exit 1
    fi
done < "$root/checkpoints/evidence/HZ-238/ssdb-source-blobs.txt"
module="$work/crates/ssdb-reception/src"
cp "$root/scripts/fixtures/zonal_v2_storage.rs" "$module/zonal_v2_storage.rs"
printf '\n#[cfg(test)] mod zonal_v2_storage { include!("zonal_v2_storage.rs"); }\n' >> "$module/deploy.rs"
cargo test --manifest-path "$work/Cargo.toml" -p ssdb-reception --lib --locked --offline \
    deploy::zonal_v2_storage::zonal_v2_retirement_survives_reopen_and_reserves_all_identities -- --exact
