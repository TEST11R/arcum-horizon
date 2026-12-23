#!/bin/sh
# Disposable native SSDB proof only. Never use a production connection or data directory.
set -eu
mode=${1:-full}
case "$mode" in full|--compile-only|--schema-only|--offline-recovery|--offline-format-boundary|--nonce-ids-only|--zonal-v2-only) ;; *) echo "usage: $0 [--compile-only|--schema-only|--offline-recovery|--offline-format-boundary|--nonce-ids-only|--zonal-v2-only]" >&2; exit 2;; esac
[ "$#" -le 1 ] || exit 2
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
if [ "$mode" != --offline-format-boundary ]; then
    SSDB_SOURCE=$(realpath "${SSDB_SOURCE:?set SSDB_SOURCE to the pinned SSDB workspace}")
    case "$SSDB_SOURCE$root" in *\"*|*\\*) echo "unsupported source path" >&2; exit 2;; esac
fi
if [ "$mode" != --compile-only ]; then
    SSDB_BIN=$(realpath "${SSDB_BIN:?set SSDB_BIN to a separately built canonical engine}")
    test -f "$SSDB_BIN" && test -x "$SSDB_BIN" || {
        echo "SSDB_BIN must be an executable file" >&2
        exit 2
    }
    expected=${SSDB_PACKAGE_SHA256:?supply the verified SSDB CLI digest}
    case "$expected" in
        *[!0-9a-f]*) echo "invalid SSDB CLI digest" >&2; exit 2;;
    esac
    [ "${#expected}" -eq 64 ] || { echo "invalid SSDB CLI digest length" >&2; exit 2; }
fi
dir=$(mktemp -d /tmp/hz-catalogue.XXXXXXXX)
db="$dir/db"
pid=
backfill_pid=
cleanup() {
    if [ -n "$backfill_pid" ]; then
        kill "$backfill_pid" 2>/dev/null || true
        wait "$backfill_pid" 2>/dev/null || true
    fi
    if [ -n "$pid" ]; then
        "$SSDB_BIN" stop "$db" >/dev/null 2>&1 || kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    rm -rf -- "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
umask 077
if [ "$mode" != --compile-only ]; then
    # Execute only the exact digest-verified private copy, not a source
    # pathname which might be atomically replaced after verification.
    cp -- "$SSDB_BIN" "$dir/ssdb-cli"
    chmod 700 "$dir/ssdb-cli"
    SSDB_BIN="$dir/ssdb-cli"
    test "$(sha256sum < "$SSDB_BIN" | cut -d ' ' -f1)" = "$expected" || {
        echo "SSDB CLI staging digest mismatch; no fixture started" >&2
        exit 2
    }
fi
# The Rust migration preview can read the old SQLite format, but it is
# never an SSDB recovery artifact. Exercise the exact engine CLI without
# a listener, keys leaving the engine, or a dependency on the Rust test harness.
if [ "$mode" = --offline-format-boundary ]; then
    "$SSDB_BIN" init "$db" >/dev/null
    "$SSDB_BIN" enroll "$db" format-source private >/dev/null
    "$SSDB_BIN" table "$db" format-source create horizon-services "!text" integer integer bytes integer boolean >/dev/null
    python3 - "$dir/legacy.sqlite" <<'PY_SQLITE'
import sqlite3
import sys
with sqlite3.connect(sys.argv[1]) as db:
    db.execute("CREATE TABLE workers(id TEXT PRIMARY KEY, rank TEXT, transport TEXT, status TEXT, token_hash TEXT)")
    db.execute("INSERT INTO workers(id, rank, transport, status) VALUES ('fixture', 'local', 'native', 'ready')")
PY_SQLITE
    legacy_before=$(sha256sum < "$dir/legacy.sqlite")
    "$SSDB_BIN" backup "$db" format-source "$dir/catalogue.native" >/dev/null
    archive_before=$(sha256sum < "$dir/catalogue.native")
    if "$SSDB_BIN" restore "$db" format-source "$dir/legacy.sqlite" legacycopy >"$dir/format.out" 2>"$dir/format.err"; then
        echo "legacy SQLite unexpectedly accepted as a native SSDB archive" >&2
        exit 1
    fi
    test ! -s "$dir/format.out"
    grep -Fq 'backup manifest or ciphertext failed verification' "$dir/format.err"
    test ! -e "$db/restores/legacycopy/flat"
    if "$SSDB_BIN" reconnect "$db" legacycopy legacycopy >"$dir/reconnect.out" 2>"$dir/reconnect.err"; then
        echo "rejected legacy archive unexpectedly reconnectable" >&2
        exit 1
    fi
    test ! -e "$db/apps/legacycopy"
    test "$(sha256sum < "$dir/legacy.sqlite")" = "$legacy_before"
    "$SSDB_BIN" restore "$db" format-source "$dir/catalogue.native" nativecopy >/dev/null
    descriptor=$("$SSDB_BIN" reconnect "$db" nativecopy nativecopy)
    test -f "$descriptor"
    test "$(sha256sum < "$dir/catalogue.native")" = "$archive_before"
    test -z "$(find "$db" -type s -print -quit)"
    echo "HZ-CATALOGUE-OFFLINE-FORMAT-PASS (legacy SQLite refused; native empty-catalogue restore; no serving)"
    exit 0
fi
sh "$root/scripts/fixtures/stage-libssdb.sh" "$SSDB_SOURCE" "$dir/verified" with-lock
mkdir "$dir/src"
cp -R "$root/crates/horizon-store/src/nonce" "$dir/src/"
cp -R "$root/crates/horizon-store/src/worker_approval" "$dir/src/"
cp "$root/scripts/fixtures/ssdb_catalogue.rs" "$dir/src/main.rs"
cp "$root/crates/horizon-store/src/lib.rs" "$dir/src/lib.rs"
cp "$root/crates/horizon-store/src/evidence.rs" "$root/crates/horizon-store/src/intent.rs" "$root/crates/horizon-store/src/nonce.rs" \
   "$root/crates/horizon-store/src/worker_approval.rs" "$root/crates/horizon-store/src/zone.rs" "$root/crates/horizon-store/src/publication.rs" \
   "$root/crates/horizon-store/src/membership.rs" "$root/crates/horizon-store/src/migration_audit.rs" \
   "$root/crates/horizon-store/src/migration_evidence.rs" "$root/crates/horizon-store/src/gateway_registry.rs" "$dir/src/"
cat > "$dir/Cargo.toml" <<MANIFEST
[package]
name = "hz-catalogue-proof"
version = "0.0.0"
edition = "2021"
publish = false
[lib]
name = "horizon_store"
[dependencies]
horizon-core = { path = "$root/crates/horizon-core" }
libssdb = { path = "$dir/verified/libssdb", default-features = false, features = ["client"] }
sha2 = { version = "=0.11.3", default-features = false }
MANIFEST
cp "$dir/verified/Cargo.lock" "$dir/Cargo.lock"
target=${CARGO_TARGET_DIR:-"$dir/target"}
export CARGO_TARGET_DIR="$target"
cargo build --manifest-path "$dir/Cargo.toml" --offline
cargo build --manifest-path "$dir/Cargo.toml" --locked --offline
cargo clippy --manifest-path "$dir/Cargo.toml" --all-targets --locked --offline -- -D warnings
cargo test --manifest-path "$dir/Cargo.toml" --locked --offline
if [ "$mode" = --compile-only ]; then
    echo "HZ-NATIVE-CLIENT-COMPILE-ONLY-PASS (no engine, schema, reads or writes tested)"
    exit 0
fi
probe="$target/debug/hz-catalogue-proof"
"$SSDB_BIN" init "$db"
if [ "$mode" = --nonce-ids-only ]; then
    nonce_owner=$("$SSDB_BIN" enroll "$db" noncea private)
    preflight=$("$SSDB_BIN" enroll "$db" preflight private)
    "$SSDB_BIN" table "$db" noncea create horizon-nonces "!text" bytes
    "$SSDB_BIN" table "$db" preflight create horizon-preflight "!text" integer bytes boolean bytes
    test ! -e "$db/apps/noncea/nsoe.sock" && test ! -L "$db/apps/noncea/nsoe.sock" || exit 1
    test ! -e "$db/apps/preflight/nsoe.sock" && test ! -L "$db/apps/preflight/nsoe.sock" || exit 1
    "$probe" nonce-id-boundary "$nonce_owner"
    "$probe" preflight-id-boundary "$preflight"
    test ! -e "$db/apps/noncea/nsoe.sock" && test ! -L "$db/apps/noncea/nsoe.sock" || exit 1
    test ! -e "$db/apps/preflight/nsoe.sock" && test ! -L "$db/apps/preflight/nsoe.sock" || exit 1
    zones=$("$SSDB_BIN" enroll "$db" zones private)
    intent_owner=$("$SSDB_BIN" enroll "$db" intenta private)
    "$SSDB_BIN" table "$db" zones create horizon-zones "!text" "!text" "!text" integer boolean
    "$SSDB_BIN" table "$db" intenta create horizon-intents "!text" text text text integer text bytes integer integer integer bytes integer integer boolean
    evidence=$("$SSDB_BIN" enroll "$db" evidence private)
    "$SSDB_BIN" table "$db" evidence create horizon-evidence "!text" text bytes bytes integer integer integer boolean bytes
    for app in zones intenta evidence; do
        test ! -e "$db/apps/$app/nsoe.sock" && test ! -L "$db/apps/$app/nsoe.sock" || exit 1
    done
    "$probe" zone-id-boundary "$zones"
    "$probe" intent-id-boundary "$intent_owner"
    "$probe" evidence-id-boundary "$evidence"
    for app in zones intenta evidence; do
        test ! -e "$db/apps/$app/nsoe.sock" && test ! -L "$db/apps/$app/nsoe.sock" || exit 1
    done
    echo "HZ-NATIVE-NONCE-ID-PASS (native enrollment descriptors; no engine or data operation)"
    exit 0
fi
if [ "$mode" = --zonal-v2-only ]; then
    zones=$("$SSDB_BIN" enroll "$db" zones private wake_maximum=80)
    "$SSDB_BIN" table "$db" zones create horizon-zones "!text" "!text" "!text" integer boolean
    start_zone_store() {
        "$SSDB_BIN" serve "$db" > "$dir/engine.log" 2>&1 &
        pid=$!
        i=0
        until [ -S "$db/apps/zones/nsoe.sock" ]; do
            if ! kill -0 "$pid" 2>/dev/null || [ "$i" -ge 100 ]; then
                cat "$dir/engine.log" >&2
                return 1
            fi
            i=$((i+1))
            sleep 0.1
        done
    }
    stop_zone_store() {
        "$SSDB_BIN" stop "$db"
        wait "$pid"
        pid=
        test ! -S "$db/apps/zones/nsoe.sock"
    }
    start_zone_store
    "$probe" zone-register "$zones"
    "$probe" zone-v2-before-restart "$zones"
    stop_zone_store
    start_zone_store
    "$probe" zone-v2-after-restart "$zones"
    "$probe" zone-retire "$zones"
    "$probe" zone-v2-after-retirement "$zones"
    stop_zone_store
    echo "HZ-ZONAL-V2-SSDB-PASS (disposable local service; installed-host source is a fixture)"
    exit 0
fi
owner=$("$SSDB_BIN" enroll "$db" tenanta private wake_maximum=20)
publisher=$("$SSDB_BIN" enroll "$db" publisher private wake_maximum=40)
fenced=$("$SSDB_BIN" enroll "$db" fenced private wake_maximum=40)
mixed=$("$SSDB_BIN" enroll "$db" mixed private wake_maximum=40)
other=$("$SSDB_BIN" enroll "$db" tenantb private wake_maximum=20)
gateway_bad_index=$("$SSDB_BIN" enroll "$db" gatewaybadindex private wake_maximum=20)
"$SSDB_BIN" table "$db" gatewaybadindex create horizon-gateway text text integer integer integer boolean bytes
gateway_registry=$("$SSDB_BIN" enroll "$db" gatewayregistry private wake_maximum=40)
"$SSDB_BIN" table "$db" gatewayregistry create horizon-gateway "!text" text integer integer integer boolean bytes
audit_catalogue=$("$SSDB_BIN" enroll "$db" auditcatalogue private wake_maximum=40)
"$SSDB_BIN" table "$db" auditcatalogue create horizon-services "!text" integer integer bytes integer boolean
backfill_catalogue=$("$SSDB_BIN" enroll "$db" backfillcatalogue private wake_maximum=40)
"$SSDB_BIN" table "$db" backfillcatalogue create horizon-services "!text" integer integer bytes integer boolean
members=$("$SSDB_BIN" enroll "$db" members private wake_maximum=40)
"$SSDB_BIN" table "$db" members create horizon-members "!text" integer integer bytes integer boolean text
preflight=$("$SSDB_BIN" enroll "$db" preflight private wake_maximum=40)
"$SSDB_BIN" table "$db" preflight create horizon-preflight "!text" integer bytes boolean bytes
evidence=$("$SSDB_BIN" enroll "$db" evidence private wake_maximum=40)
"$SSDB_BIN" table "$db" evidence create horizon-evidence "!text" text bytes bytes integer integer integer boolean bytes
intent_owner=$("$SSDB_BIN" enroll "$db" intenta private wake_maximum=20)
intent_other=$("$SSDB_BIN" enroll "$db" intentb private wake_maximum=20)
for caller in intenta intentb; do
    "$SSDB_BIN" table "$db" "$caller" create horizon-intents "!text" text text text integer text bytes integer integer integer bytes integer integer boolean
done
zones=$("$SSDB_BIN" enroll "$db" zones private wake_maximum=80)
"$SSDB_BIN" table "$db" zones create horizon-zones "!text" "!text" "!text" integer boolean
nonce_owner=$("$SSDB_BIN" enroll "$db" noncea private wake_maximum=20)
nonce_other=$("$SSDB_BIN" enroll "$db" nonceb private wake_maximum=20)
for caller in noncea nonceb; do
    "$SSDB_BIN" table "$db" "$caller" create horizon-services "!text" integer integer bytes integer boolean
    "$SSDB_BIN" table "$db" "$caller" create horizon-nonces "!text" bytes
done
for caller in tenanta tenantb publisher fenced mixed; do
    "$SSDB_BIN" table "$db" "$caller" create horizon-services "!text" integer integer bytes integer boolean
done
if "$SSDB_BIN" table "$db" tenanta create horizon_catalogue text > "$dir/duplicate.log" 2>&1; then
    echo "invalid native table label accepted" >&2
    exit 1
fi
if "$SSDB_BIN" table "$db" tenanta create horizon-services text > "$dir/duplicate.log" 2>&1; then
    echo "duplicate native table accepted" >&2
    exit 1
fi
grep -Eqi 'already|duplicate|exists' "$dir/duplicate.log" || {
    cat "$dir/duplicate.log" >&2
    exit 1
}
"$probe" check-enrollment "$owner"
"$probe" check-enrollment "$other"
"$probe" membership-enrollment "$members"
"$probe" membership-legacy-denied "$owner"
"$probe" nonce-enrollment "$nonce_owner"
"$probe" nonce-enrollment "$nonce_other"
"$probe" zone-enrollment "$zones"
"$probe" intent-enrollment "$intent_owner"
"$probe" intent-enrollment "$intent_other"
"$probe" evidence-enrollment "$evidence"
"$probe" preflight-enrollment "$preflight"
echo "catalogue-two-private-racks-tables-and-duplicate-denial"
if [ "$mode" = --schema-only ] || [ "$mode" = --offline-recovery ]; then
    approvals=$("$SSDB_BIN" enroll "$db" approvals private)
    "$SSDB_BIN" table "$db" approvals create horizon-worker-approvals "!text" integer bytes boolean
    "$probe" approval-boundary "$approvals"
    "$probe" approval-wrong-table "$zones"
    source_shape=$("$probe" schema-legacy-shape "$backfill_catalogue")
    "$SSDB_BIN" backup "$db" backfillcatalogue "$dir/legacy.backup"
    "$SSDB_BIN" restore "$db" backfillcatalogue "$dir/legacy.backup" legacycopy >/dev/null
    legacy_copy=$("$SSDB_BIN" reconnect "$db" legacycopy legacycopy)
    test "$("$probe" schema-legacy-shape "$legacy_copy")" = "$source_shape"
    source_descriptor=$(sha256sum < "$backfill_catalogue")
    untouched_shape=$("$probe" schema-legacy-shape "$audit_catalogue")
    if "$SSDB_BIN" migrate "$db" backfillcatalogue horizon-services text >"$dir/nonnullable.log" 2>&1; then
        echo "non-nullable migration unexpectedly accepted" >&2
        exit 1
    fi
    grep -Fq 'can add only nullable columns' "$dir/nonnullable.log"
    test "$(sha256sum < "$backfill_catalogue")" = "$source_descriptor"
    test "$("$probe" schema-legacy-shape "$backfill_catalogue")" = "$source_shape"
    "$SSDB_BIN" migrate "$db" backfillcatalogue horizon-services "?text"
    migrated_shape=$("$probe" schema-migrated-shape "$backfill_catalogue")
    # The CLI republishes all descriptors. Compare the unrelated table's
    # identity and schema facts instead of volatile descriptor bytes.
    test "$("$probe" schema-legacy-shape "$audit_catalogue")" = "$untouched_shape"
    echo "catalogue-offline-non-nullable-denial-and-unrelated-schema-unchanged"
    # The native CLI republished the same table identity with a newer schema.
    # Nothing here reads a catalogue row or activates the migrated layout.
    printf '%s\n%s\n' "$source_shape" "$migrated_shape" | awk '
        NR == 1 && NF == 2 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ { id = $1; rev = $2 }
        NR == 2 && NF == 2 && $1 == id && $2 ~ /^[0-9]+$/ && $2 > rev { migrated = 1 }
        END { if (NR != 2 || !migrated) exit 1 }
    '
    echo "catalogue-offline-nullable-migration-keeps-table-identity-and-denies-cutover"
    # The same shape checks also accept an alternate nullable column type.
    # This is an offline descriptor boundary, not a way to certify schema.
    alt=$("$SSDB_BIN" enroll "$db" offlinealt private)
    "$SSDB_BIN" table "$db" offlinealt create horizon-services "!text" integer integer bytes integer boolean >/dev/null
    alt_before=$("$probe" schema-legacy-shape "$alt")
    "$SSDB_BIN" migrate "$db" offlinealt horizon-services "?integer" >/dev/null
    alt_after=$("$probe" schema-migrated-shape "$alt")
    printf '%s\n%s\n' "$alt_before" "$alt_after" | awk '
        NR == 1 && NF == 2 { id = $1; rev = $2 }
        NR == 2 && NF == 2 && $1 == id && $2 > rev { migrated = 1 }
        END { if (NR != 2 || !migrated) exit 1 }
    '
    echo "catalogue-offline-text-and-integer-migrations-both-pass-descriptor-shape"
    ambiguous=$("$SSDB_BIN" enroll "$db" offlinemixed private)
    "$SSDB_BIN" table "$db" offlinemixed create horizon-services "!text" integer integer bytes integer boolean >/dev/null
    "$SSDB_BIN" table "$db" offlinemixed create horizon-members "!text" integer integer bytes integer boolean text >/dev/null
    "$probe" schema-ambiguous-denied "$ambiguous"
    "$SSDB_BIN" backup "$db" backfillcatalogue "$dir/migrated.backup"
    # The CLI checks the source scope and current generation. A prior
    # generation is not an in-place rollback mechanism. Failed restores
    # may leave a directory, so also prove they cannot be reconnected.
    deny_restore() {
        if "$SSDB_BIN" restore "$db" "$1" "$2" "$3" >"$dir/deny.log" 2>&1; then
            echo "unexpected restore: $3" >&2
            exit 1
        fi
        grep -Fq 'backup manifest or ciphertext failed verification' "$dir/deny.log"
        if "$SSDB_BIN" reconnect "$db" "$3" "$3" >"$dir/reconnect.log" 2>&1; then
            echo "unexpected reconnect: $3" >&2
            exit 1
        fi
        test ! -e "$db/apps/$3"
        test "$("$probe" schema-migrated-shape "$backfill_catalogue")" = "$migrated_shape"
    }
    deny_restore backfillcatalogue "$dir/legacy.backup" stalecopy
    deny_restore auditcatalogue "$dir/migrated.backup" foreigncopy
    # Replace the authenticated recovery point with zeroes, preserving file length.
    cp "$dir/migrated.backup" "$dir/damaged.backup"
    dd if=/dev/zero of="$dir/damaged.backup" bs=56 count=1 conv=notrunc 2>/dev/null
    deny_restore backfillcatalogue "$dir/damaged.backup" damagedcopy
    echo "catalogue-offline-stale-foreign-damaged-recovery-denied"
    "$SSDB_BIN" restore "$db" backfillcatalogue "$dir/migrated.backup" offlinecopy >/dev/null
    restored=$("$SSDB_BIN" reconnect "$db" offlinecopy offlinecopy)
    test "$("$probe" schema-migrated-shape "$restored")" = "$migrated_shape"
    test -z "$(find "$db" -type s -print -quit)"
    echo "catalogue-offline-restored-descriptor-shape-and-still-not-active"
    if [ "$mode" = --offline-recovery ] || [ "${HZ_EXACT_SCHEMA:-0}" = 1 ]; then
        # Run an engine-side unit test in a private archive. Never link
        # storage crates into the Horizon client or edit the upstream checkout.
        # A same-width wrong-type zone table demonstrates why count alone
        # cannot certify this independent placement schema.
        "$SSDB_BIN" enroll "$db" zonesbad private >/dev/null
        "$SSDB_BIN" table "$db" zonesbad create horizon-zones "!text" "!text" "!text" bytes boolean
        pin=c79369139058319d808599322df94fa7bd1aa439
        mkdir "$dir/grid"
        git --no-replace-objects -C "$SSDB_SOURCE" archive "$pin" > "$dir/grid.tar"
        tar -xf "$dir/grid.tar" -C "$dir/grid"
        src="$dir/grid/crates/ssdb-reception/src"
        cp "$root/scripts/fixtures/catalogue_schema.rs" "$src/catalogue_schema.rs"
        printf '\n#[cfg(test)] mod catalogue_schema { include!("catalogue_schema.rs"); }\n' >> "$src/deploy.rs"
        run_grid_test() {
            HZ_FIXTURE_DB="$db" cargo test --manifest-path "$dir/grid/Cargo.toml" \
                --locked --offline -p ssdb-reception --lib \
                "deploy::catalogue_schema::$1" -- --exact > "$dir/schema.log" || {
                cat "$dir/schema.log" >&2
                exit 1
            }
            grep -F 'test result: ok. 1 passed' "$dir/schema.log"
        }
        run_grid_test horizon_catalogue_physical_schema
        echo "catalogue-offline-exact-legacy-candidate-and-recovered-columns"
    fi
    if [ "$mode" = --offline-recovery ]; then
        run_grid_test horizon_catalogue_interrupted_backfill
        run_grid_test horizon_catalogue_process_exit
        run_grid_test horizon_worker_approval_recovery
        echo "HZ-CATALOGUE-OFFLINE-RECOVERY-PASS (engine test rows only, no serving)"
        exit 0
    fi
    echo "HZ-CATALOGUE-SCHEMA-ONLY-PASS (no serving or application-row operations)"
    exit 0
fi
start() {
    "$SSDB_BIN" serve "$db" > "$dir/engine.log" 2>&1 &
    pid=$!
    i=0
    until [ -S "$db/apps/tenanta/nsoe.sock" ] && [ -S "$db/apps/tenantb/nsoe.sock" ] &&
          [ -S "$db/apps/noncea/nsoe.sock" ] && [ -S "$db/apps/nonceb/nsoe.sock" ] &&
          [ -S "$db/apps/zones/nsoe.sock" ] && [ -S "$db/apps/intenta/nsoe.sock" ] &&
          [ -S "$db/apps/intentb/nsoe.sock" ] && [ -S "$db/apps/evidence/nsoe.sock" ] &&
          [ -S "$db/apps/preflight/nsoe.sock" ] && [ -S "$db/apps/publisher/nsoe.sock" ] &&
          [ -S "$db/apps/fenced/nsoe.sock" ] && [ -S "$db/apps/mixed/nsoe.sock" ] &&
          [ -S "$db/apps/members/nsoe.sock" ] && [ -S "$db/apps/auditcatalogue/nsoe.sock" ] &&
          [ -S "$db/apps/backfillcatalogue/nsoe.sock" ] && [ -S "$db/apps/gatewayregistry/nsoe.sock" ] &&
          [ -S "$db/apps/gatewaybadindex/nsoe.sock" ]; do
        if ! kill -0 "$pid" 2>/dev/null || [ "$i" -ge 100 ]; then
            cat "$dir/engine.log" >&2
            return 1
        fi
        i=$((i+1))
        sleep 0.1
    done
}
stop() {
    "$SSDB_BIN" stop "$db"
    wait "$pid"
    pid=
}
start
"$probe" create-update "$owner"
"$probe" publication-atomic "$publisher"
"$probe" publication-batch "$publisher"
"$probe" publication-fenced "$fenced"
"$probe" withdrawal-fenced "$fenced"
"$probe" mixed-fenced "$mixed"
"$probe" membership-write "$members"
"$probe" audit-start "$audit_catalogue"
"$probe" gateway-write "$gateway_registry"
"$probe" gateway-bad-index "$gateway_bad_index"
"$probe" audit-start "$backfill_catalogue"
"$probe" withdrawal-atomic "$publisher"
"$probe" nonce-insert "$nonce_owner"
"$probe" zone-register "$zones"
"$probe" intent-insert "$intent_owner"
"$probe" evidence-insert "$evidence"
"$probe" preflight-record "$preflight"
"$probe" cross-rack "$other"
stop
start
"$probe" restart-read-withdraw "$owner"
"$probe" publication-reopen "$publisher"
"$probe" publication-fenced-reopen "$fenced"
"$probe" withdrawal-fenced-reopen "$fenced"
"$probe" mixed-fenced-reopen "$mixed"
"$probe" membership-reopen "$members"
"$probe" audit-reopen "$audit_catalogue"
"$probe" gateway-revoke "$gateway_registry"
"$probe" withdrawal-reopen "$publisher"
"$probe" nonce-restart "$nonce_owner"
"$probe" zone-retire "$zones"
"$probe" intent-restart "$intent_owner"
"$probe" intent-other-rack "$intent_other"
"$probe" evidence-restart "$evidence"
"$probe" preflight-restart "$preflight"
"$probe" nonce-other-rack "$nonce_other"
"$probe" cross-rack "$other"
# Keep the verified source snapshot in one process across the disposable
# engine restarts. No snapshot contents are exported through this pipe.
mkfifo "$dir/backfill-commands"
exec 5<>"$dir/backfill-commands"
"$probe" backfill-handshake "$backfill_catalogue" <&5 > "$dir/backfill.log" 2>&1 &
backfill_pid=$!
await_backfill() {
    i=0
    until grep -qx "$1" "$dir/backfill.log"; do
        if ! kill -0 "$backfill_pid" 2>/dev/null || [ "$i" -ge 240 ]; then
            cat "$dir/backfill.log" >&2
            return 1
        fi
        i=$((i + 1))
        sleep 0.05
    done
}
await_backfill backfill-source-observed
stop
"$SSDB_BIN" migrate "$db" backfillcatalogue horizon-services "?text"
start
printf '%s\n' migrated >&5
await_backfill backfill-native-commit-observed
stop
start
"$probe" gateway-reopen-revoked "$gateway_registry"
printf '%s\n' reopened >&5
await_backfill backfill-reopened-exact-membership-disabled
wait "$backfill_pid"
backfill_pid=
exec 5>&-
stop
echo "HZ-CATALOGUE-NATIVE-SLICE-PASS (not registry or deployment qualification)"
