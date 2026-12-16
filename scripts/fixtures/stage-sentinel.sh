#!/bin/sh
# Isolate the exact upstream crates used by the local Sentinel proof lane.
set -eu
[ "$#" -eq 2 ] || exit 2
source_root=$1
snapshot=$2
umask 077
mkdir "$snapshot"
for crate in sentinel-core sentinel-collect sentinel-verify; do
    mkdir -p "$snapshot/crates/$crate/src"
done

copy_pinned() {
    if [ ! -f "$source_root/$1" ] || [ -L "$source_root/$1" ]; then
        echo "missing or nonregular pinned Sentinel input: $1" >&2
        exit 2
    fi
    cp -- "$source_root/$1" "$snapshot/$1"
    [ "$(sha256sum < "$snapshot/$1" | cut -d ' ' -f1)" = "$2" ] || {
        echo "pinned Sentinel input mismatch: $1" >&2
        exit 2
    }
}

# SHA-256 of the authenticated 06ade2e upstream files, including workspace data.
copy_pinned Cargo.toml 7a9ddc1db3336feafd2666ebfd3daec4c8df31dc80bd08a50a974e8620838042
copy_pinned crates/sentinel-core/Cargo.toml c328ede3e8f8a2463b0c3b272b76bfa9051f9af2ef6e27693180908512f09ebf
copy_pinned crates/sentinel-core/src/lib.rs a45923b0b0ba0a80b45e7531be4ce5e563a6f0301a45fd8be25786440423f3b6
copy_pinned crates/sentinel-collect/Cargo.toml 6f31363c1bbb4a0699924d9c82b216423e94e5db8949389de91d7b4715b7898b
copy_pinned crates/sentinel-collect/src/lib.rs faf6c7812066379b667693c52a36900e9a59abcf97ff7e82e9fceb54c2bf234b
copy_pinned crates/sentinel-verify/Cargo.toml 1e54828b5e04b298968ac9e3407098e0457c6cb1f64a7e75d81fe734148ad6da
copy_pinned crates/sentinel-verify/src/lib.rs 0146d655e7204254254526fc327d9ff6609a5b83ebd3bc7fd7daf407be1f3342
