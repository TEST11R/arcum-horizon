#!/bin/sh
# Sandbox only. Supply the digest from a separately verified pinned V2 build.
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: sh scripts/test-zonal-v2-preflight.sh /absolute/mini-horizon-host VERIFIED_SHA256" >&2
    exit 2
fi
case "$1" in /*) ;; *) exit 2;; esac
case "$2" in ''|*[!0-9a-f]*) exit 2;; esac
[ "${#2}" -eq 64 ] || exit 2
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 2' HUP INT TERM
cp -- "$1" "$work/mini-horizon-host"
artifact=$(sha256sum "$work/mini-horizon-host")
if [ "${artifact%% *}" != "$2" ]; then
    echo "V2 executable digest mismatch" >&2
    exit 1
fi
chmod 700 "$work/mini-horizon-host"
printf 'mini-horizon-host/1\ncpu_slots=1\nmemory_bytes=1048576\nstorage_bytes=1048576\n' > "$work/config"
pin=$(sha256sum "$work/config")
pin=${pin%% *}
"$work/mini-horizon-host" check-native-pinned "$pin" < "$work/config" > "$work/out"
printf '%s\n' 'configuration-valid mode=native cpu_slots=1 memory_bytes=1048576 storage_bytes=1048576 service_started=false' > "$work/want"
cmp "$work/want" "$work/out"

refuse() {
    rc=0
    "$work/mini-horizon-host" check-native-pinned "$1" < "$2" > "$work/deny.out" 2> "$work/deny.err" || rc=$?
    [ "$rc" -eq 1 ] && [ ! -s "$work/deny.out" ] && grep -Fx "$3" "$work/deny.err" >/dev/null
}

printf 'mini-horizon-host/1\ncpu_slots=1\nmemory_bytes=2097152\nstorage_bytes=1048576\n' > "$work/changed"
refuse "$pin" "$work/changed" "configuration digest mismatch"
printf 'mini-horizon-host/1\ncpu_slots=1\nmemory_bytes=1048576\nstorage_bytes=1048576\nworker=remote\n' > "$work/wrong-scope"
wrong=$(sha256sum "$work/wrong-scope")
refuse "${wrong%% *}" "$work/wrong-scope" "invalid host configuration"
echo "V2 native preflight passed; changed bytes and remote-worker field refused; no service started"
