#!/bin/sh
# Internal fixture helper: source root, fresh private destination, optional lock.
# Do not build in the source root or inherit its Cargo auto-discovered targets.
set -eu
[ "$#" -ge 2 ] && [ "$#" -le 3 ] || exit 2
source_root=$1
snapshot=$2
case "${3:-client}" in client|with-lock) ;; *) exit 2;; esac
umask 077
mkdir "$snapshot"
mkdir -p "$snapshot/libssdb/src" "$snapshot/libssdb/compat"

copy_pinned() {
    if [ ! -f "$source_root/$1" ] || [ -L "$source_root/$1" ]; then
        echo "missing or nonregular pinned SSDB input: $1" >&2
        exit 2
    fi
    cp -- "$source_root/$1" "$snapshot/$1"
    [ "$(sha256sum < "$snapshot/$1" | cut -d ' ' -f1)" = "$2" ] || {
        echo "pinned SSDB input mismatch: $1" >&2
        exit 2
    }
}

# SHA-256 of the exact authenticated c793691 source blobs.
copy_pinned libssdb/Cargo.toml 7f23a63fb850bdf14ef22a870f35236c268ff0d31cdef339f4b71e1eede65181
copy_pinned libssdb/src/lib.rs d156266a58bed2a9a23a0409b3d7cf30574fa7aae07dad51ce2d53884dc6e5a7
copy_pinned libssdb/src/client.rs 176f9df61e92f34aefc50615213d175048059598a45f47be523e649d65037019
copy_pinned libssdb/compat/catalog.json b523aa4e28e26142c117a2cb36d9f71e4fd11481db5eb4945320da81c684f316
if [ "${3:-client}" = with-lock ]; then
    copy_pinned Cargo.lock 66f778c4087d7a02160c42e772337761fad429796e22170e1e85a74348703e2b
fi
