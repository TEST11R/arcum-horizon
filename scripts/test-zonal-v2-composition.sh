#!/bin/sh
# Offline fixture. The caller supplies pinned V2 source, not a service endpoint.
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: sh scripts/test-zonal-v2-composition.sh /absolute/mini-horizon-source" >&2
    exit 2
fi
case "$1" in /*) ;; *) exit 2;; esac
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 2' HUP INT TERM
mkdir "$work/v2" "$work/tests"
while read -r hash blob; do
    file=${blob#components/mini-horizon/}
    mkdir -p "$work/v2/$(dirname -- "$file")"
    cp -- "$1/$file" "$work/v2/$file"
    if [ "$(git hash-object "$work/v2/$file")" != "$hash" ]; then
        echo "V2 pinned source mismatch: $file" >&2
        exit 1
    fi
done < "$root/checkpoints/evidence/HZ-239/v2-source-blobs.txt"
cp "$root/scripts/fixtures/zonal_v2.rs" "$work/tests/zonal_v2.rs"
python3 - "$root" "$work" <<'PY'
import json
from pathlib import Path
import sys
root, work = map(Path, sys.argv[1:])
(work / 'Cargo.toml').write_text('''
[package]
name = "horizon-zonal-v2-fixture"
version = "0.1.0"
edition = "2024"

[dependencies]
horizon-core = { path = ''' + json.dumps(str(root / 'crates' / 'horizon-core')) + ''' }
mini-horizon-v2 = { path = "v2" }
''', encoding='utf-8')
lock = (work / 'v2' / 'Cargo.lock').read_text(encoding='utf-8')
additional = '''[[package]]
name = "horizon-core"
version = "0.1.0"

[[package]]
name = "horizon-zonal-v2-fixture"
version = "0.1.0"
dependencies = [
 "horizon-core",
 "mini-horizon-v2",
]

'''
before, rest = lock.split('[[package]]\nname = "libc"', 1)
(work / 'Cargo.lock').write_text(before + additional + '[[package]]\nname = "libc"' + rest, encoding='utf-8')
PY
cargo test --manifest-path "$work/Cargo.toml" --offline --locked --test zonal_v2
cargo clippy --manifest-path "$work/Cargo.toml" --offline --locked --tests -- -D warnings
