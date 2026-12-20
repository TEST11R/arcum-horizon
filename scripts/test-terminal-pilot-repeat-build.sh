#!/bin/sh
# Two clean offline builds on one builder. Never sign or promote the result.
set -eu
mode=raw
if [ "${1:-}" = --normalize ]; then
    mode=normalized
    shift
fi
if [ "$#" -ne 2 ]; then
    echo 'usage: sh scripts/test-terminal-pilot-repeat-build.sh [--normalize] /absolute/terminal-v2-pilot /absolute/pinned-v2-source' >&2
    exit 2
fi
case "$1" in /*) ;; *) exit 2;; esac
case "$2" in /*) ;; *) exit 2;; esac
[ -d "$1" ] && [ -d "$2" ] || exit 2
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 2' HUP INT TERM
mkdir -p "$work/source/src"
# Terminal d4d2c2ca93a76844556933754747a5c7ebc6282d.
# Check the private copy before executing a line of the upstream runner.
while read -r hash path; do
    cp -- "$1/$path" "$work/source/$path"
    if [ "$(git hash-object "$work/source/$path")" != "$hash" ]; then
        printf 'Terminal pilot input mismatch: %s; no build started\n' "$path" >&2
        exit 1
    fi
done <<'PINS'
70fae63d9edec34dfd6c806bc31fa2ade2a0de3f Cargo.toml
114d95583df6a2f43b1ad42035a9fc508a8d8a36 src/main.rs
393e40d760fa7b393003cf7805671a38bb0287d4 check.sh
41f34b97cb583725bffccb1b9f3c99ba0f71b822 v2-source-blobs.txt
PINS

# Re-stage the locked recipe in a known root for the path-remap control.
# No modification of upstream bytes in either mode.
normalize() {
    source="$work/$1/build-src"
    v="$source/vendor/mini-horizon-v2"
    mkdir -p "$source/src"
    cp "$work/source/Cargo.toml" "$source/Cargo.toml"
    cp "$work/source/src/main.rs" "$source/src/main.rs"
    while read -r hash file; do
        file=${file#components/mini-horizon/}
        mkdir -p "$v/$(dirname -- "$file")"
        cp -- "$v2/$file" "$v/$file"
        if [ "$(git hash-object "$v/$file")" != "$hash" ]; then
            printf 'V2 pinned source mismatch: %s; no build started\n' "$file" >&2
            exit 1
        fi
    done < "$work/source/v2-source-blobs.txt"
    python3 - "$source" <<'PYLOCK'
from pathlib import Path
import sys

root = Path(sys.argv[1])
head, first = (root / "vendor/mini-horizon-v2/Cargo.lock").read_text().split("[[package]]", 1)
pilot = """[[package]]
name = "arcum-v2-pilot"
version = "0.1.0"
dependencies = [
 "mini-horizon-v2",
 "rustix",
]

"""
(root / "Cargo.lock").write_text(head + pilot + "[[package]]" + first)
PYLOCK
    clean_cargo "RUSTFLAGS=--remap-path-prefix=$source=/horizon-pilot-src" \
        cargo +1.85.0 build --manifest-path "$source/Cargo.toml" --locked --offline --release
}

clean_cargo() {
    env -i HOME="$HOME" PATH="$PATH" \
        CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
        CARGO_BUILD_JOBS=2 LC_ALL=C TMPDIR="$work/$lane/tmp" CARGO_TARGET_DIR="$work/$lane/target" "$@"
}

v2=$2
if [ "$mode" = normalized ]; then
    case "$work" in *[[:space:]]*) echo 'unsupported build path whitespace' >&2; exit 2;; esac
fi
for lane in a b; do
    mkdir -p "$work/$lane/tmp"
    if [ "$mode" = normalized ]; then
        normalize "$lane"
        "$work/$lane/target/release/arcum-v2-pilot" fixture-shared > "$work/$lane/shared"
        grep -Fx 'sandbox-v2-shared terminal=13 second=23 retired_terminal=denied second_after=33' "$work/$lane/shared"
    else
        clean_cargo sh "$work/source/check.sh" "$v2"
    fi
    digest=$(sha256sum < "$work/$lane/target/release/arcum-v2-pilot")
    printf 'mode=%s lane=%s sha256=%s\n' "$mode" "$lane" "${digest%% *}"
done
if ! cmp -s "$work/a/target/release/arcum-v2-pilot" "$work/b/target/release/arcum-v2-pilot"; then
    echo 'same-builder repeat differed; no release identity inferred' >&2
    exit 3
fi
printf 'HZ-TERMINAL-PILOT-SAME-BUILDER-PASS mode=%s (unsigned fixture only)\n' "$mode"
