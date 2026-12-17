#!/bin/sh
# Pinned upstream laboratory guard only; no listener or live authorization.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
case "$root" in *\"*|*\\*) echo "unsupported source path" >&2; exit 2;; esac
mini=$(realpath "${MINI_SOURCE:?set MINI_SOURCE to the Mini git repository}")
amf=$(realpath "${AMF_SOURCE:?set AMF_SOURCE to the AMF git repository}")
mini_pin=2366bee760597e47dd683b11d387522b5d18d7a5
amf_pin=a71d5aa57d01c752aba6074050e9cb1c13415643
[ "$(git -C "$mini" rev-parse "$mini_pin^{commit}")" = "$mini_pin" ]
[ "$(git -C "$amf" rev-parse "$amf_pin^{commit}")" = "$amf_pin" ]
work=$(mktemp -d /tmp/hz-mini-amf.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
umask 077
mkdir -p "$work/mini" "$work/amf" "$work/test/src"
git -C "$mini" archive "$mini_pin" > "$work/mini.tar"
git -C "$amf" archive "$amf_pin" > "$work/amf.tar"
tar -xf "$work/mini.tar" -C "$work/mini"
tar -xf "$work/amf.tar" -C "$work/amf"
# Resolve the same pinned AMF tree locally; do not alter either source checkout.
python3 - "$work/mini/Cargo.toml" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
for name in ('contracts', 'guard', 'storage', 'core'):
    old = f'amf-{name} = {{ git = "https://github.com/TEST11R/arcum-amf", rev = "a71d5aa57d01c752aba6074050e9cb1c13415643" }}'
    new = f'amf-{name} = {{ path = "../amf/crates/amf-{name}" }}'
    if text.count(old) != 1:
        raise SystemExit('unexpected pinned Mini dependency declaration')
    text = text.replace(old, new)
path.write_text(text)
PY
cp "$root/scripts/fixtures/mini_amf_guard.rs" "$work/test/src/lib.rs"
cp "$root/scripts/fixtures/mini_amf_guard.lock" "$work/test/Cargo.lock"
cat > "$work/test/Cargo.toml" <<MANIFEST
[package]
name = "hz-mini-amf-guard"
version = "0.0.0"
edition = "2021"
publish = false
[workspace]
[dependencies]
mh-amf = { path = "../mini/crates/mh-amf" }
horizon-core = { path = "$root/crates/horizon-core" }
horizon-store = { path = "$root/crates/horizon-store" }
MANIFEST
# The fixture lock retains upstream's yanked but pinned serde version.
cargo test --manifest-path "$work/test/Cargo.toml" --locked --offline
cargo clippy --manifest-path "$work/test/Cargo.toml" --locked --offline --all-targets -- -D warnings
