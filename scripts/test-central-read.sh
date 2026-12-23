#!/bin/sh
# Verify combined Rust clients at their pinned revisions, without an engine listener.
set -eu
package_only=no
build_only=no
case "$#:${1-}" in
    0:) offline=no; release=no ;;
    1:--offline-only) offline=yes; release=no ;;
    1:--offline-release-only) offline=yes; release=yes ;;
    1:--build-release-only) offline=yes; release=yes; build_only=yes ;;
    1:--package-preflight-only) offline=yes; release=no; package_only=yes ;;
    *) echo "usage: $0 [--offline-only|--offline-release-only|--build-release-only|--package-preflight-only]" >&2; exit 2 ;;
esac
if [ "$build_only" = yes ]; then
    case "${CARGO_TARGET_DIR:-}" in
        /*) ;;
        *) echo "build-only requires an absolute CARGO_TARGET_DIR" >&2; exit 2 ;;
    esac
    if [ -n "${SSDB_BIN:-}${AUTH_PACKAGE_BIN:-}${SENTINEL_PACKAGE_BIN:-}" ]; then
        echo "build-only accepts pinned sources, not service binaries" >&2; exit 2
    fi
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
engine=
auth_package=
standalone_sentinel=
work=$(mktemp -d /tmp/hz-central.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
umask 077

# Check the private copy actually used by the fixture or child process.
stage_package() {
    role=$1
    source_path=$2
    digest=$3
    target_path=$4
    case "$digest" in
        *[!0-9a-f]*) echo "$role requires an exact SHA-256 pin" >&2; exit 2 ;;
    esac
    [ "${#digest}" -eq 64 ] || { echo "$role requires an exact SHA-256 pin" >&2; exit 2; }
    source_path=$(realpath -- "$source_path") ||
        { echo "$role executable path is unavailable" >&2; exit 2; }
    [ -f "$source_path" ] && [ -x "$source_path" ] ||
        { echo "$role input is not a regular executable" >&2; exit 2; }
    cp -- "$source_path" "$target_path"
    [ "$(sha256sum < "$target_path" | cut -d ' ' -f1)" = "$digest" ] ||
        { echo "$role SHA-256 mismatch; no fixture started" >&2; exit 2; }
    chmod 700 "$target_path"
}

require_package_pair() {
    if { [ -n "$2" ] && [ -z "$3" ]; } || { [ -z "$2" ] && [ -n "$3" ]; }; then
        echo "$1 executable and SHA-256 pin must be provided together; no fixture started" >&2
        exit 2
    fi
}
require_package_pair SSDB "${SSDB_BIN:-}" "${SSDB_PACKAGE_SHA256:-}"
require_package_pair Auth "${AUTH_PACKAGE_BIN:-}" "${AUTH_PACKAGE_SHA256:-}"
require_package_pair Sentinel "${SENTINEL_PACKAGE_BIN:-}" "${SENTINEL_PACKAGE_SHA256:-}"
if [ -n "${SSDB_BIN:-}" ]; then
    engine="$work/ssdb-package"
    stage_package SSDB "$SSDB_BIN" "${SSDB_PACKAGE_SHA256:-}" "$engine"
fi
if [ -n "${AUTH_PACKAGE_BIN:-}" ]; then
    [ -n "$engine" ] || { echo "Auth package proof requires a pinned SSDB executable" >&2; exit 2; }
    auth_package="$work/auth-package"
    stage_package Auth "$AUTH_PACKAGE_BIN" "${AUTH_PACKAGE_SHA256:-}" "$auth_package"
fi
if [ -n "${SENTINEL_PACKAGE_BIN:-}" ]; then
    standalone_sentinel="$work/sentinel-package"
    stage_package Sentinel "$SENTINEL_PACKAGE_BIN" "${SENTINEL_PACKAGE_SHA256:-}" "$standalone_sentinel"
fi
check_distinct_role_copies() {
    left=$1 right=$2 roles=$3
    [ -n "$left" ] && [ -n "$right" ] || return 0
    status=0
    cmp -s -- "$left" "$right" || status=$?
    case "$status" in
        0) echo "$roles must be distinct package bytes; no fixture started" >&2; exit 2 ;;
        1) return 0 ;;
        *) echo "Could not compare $roles package copies; no fixture started" >&2; exit 2 ;;
    esac
}
check_distinct_role_copies "$engine" "$auth_package" 'SSDB and Auth'
check_distinct_role_copies "$engine" "$standalone_sentinel" 'SSDB and Sentinel'
check_distinct_role_copies "$auth_package" "$standalone_sentinel" 'Auth and Sentinel'
if [ "$package_only" = yes ]; then
    [ -n "$engine" ] && [ -n "$auth_package" ] ||
        { echo "package preflight requires both pinned SSDB and Auth executables" >&2; exit 2; }
    echo 'PRIVATE PACKAGE COPIES MATCH SHA-256 PINS; SIGNATURE AND SERVICE NOT CHECKED'
    exit 0
fi
if [ "$build_only" = no ]; then
    python3 "$root/scripts/fixtures/package-preflight-roles.py" "$root/scripts/test-central-read.sh"
fi
ssdb=$(realpath "${SSDB_SOURCE:?set SSDB_SOURCE to the pinned SSDB workspace}")
case "$ssdb$root" in *\"*|*\\*) echo "unsupported source path" >&2; exit 2;; esac
sh "$root/scripts/fixtures/stage-libssdb.sh" "$ssdb" "$work/verified"
mkdir -p "$work/src" "$work/store/src" "$work/examples"
cp "$root/crates/horizon-central/src/"*.rs "$work/src/"
cp -R "$root/crates/horizon-central/src/bin" "$work/src/"
mkdir -p "$work/tests"
cp "$root/crates/horizon-central/tests/sandbox_selector_cli.rs" "$work/tests/"
cp "$root/crates/horizon-store/src/"*.rs "$work/store/src/"
cp -R "$root/crates/horizon-store/src/bin" "$work/store/src/"
cp -R "$root/crates/horizon-store/src/nonce" "$work/store/src/"
cp -R "$root/crates/horizon-store/src/worker_approval" "$work/store/src/"
cp "$root/crates/horizon-auth/examples/lab_probe.rs" "$work/examples/"
python3 - "$root" "$work/verified" "$work" <<'PY'
import pathlib, sys
root, ssdb, work = map(pathlib.Path, sys.argv[1:])
pin = 'c79369139058319d808599322df94fa7bd1aa439'
def exact(value, old, new):
    if value.count(old) != 1:
        raise SystemExit(f"missing or ambiguous pin: {old}")
    return value.replace(old, new)
def dep(p):
    return f'path = "{p}"'
central = (root/'crates/horizon-central/Cargo.toml').read_text()
central = exact(central, "[workspace]", '[workspace]\nexclude = ["store"]')
store = (root/'crates/horizon-store/Cargo.toml').read_text()
for crate in ('auth','core','store'):
    old = f'path = "../horizon-{crate}"'
    local = work/'store' if crate == 'store' else root/f'crates/horizon-{crate}'
    if crate == 'store':
        # The migration rehearsal dev dependency uses the same private store.
        if central.count(old) != 2:
            raise SystemExit("missing or ambiguous horizon-store dependency")
        central = central.replace(old, dep(local))
    else:
        central = exact(central, old, dep(local))
store = exact(store, 'path = "../horizon-core"', dep(root/'crates/horizon-core'))
store = exact(store, 'path = "../../third_party/ssdb-grid-c793691"', dep(ssdb/'libssdb'))
lock = (root/'crates/horizon-central/Cargo.lock').read_text()
prefix = '[[package]]\nname = "libssdb"\nversion = "0.1.0"\n'
if lock.count(prefix) != 1 or 'source = "git+https://github.com/TEST11R/ssdb-grid?' in lock:
    raise SystemExit("unexpected native libssdb lock identity")
(work/'Cargo.toml').write_text(central)
(work/'store/Cargo.toml').write_text(store)
(work/'Cargo.lock').write_text(lock)
PY
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$work/target"}
release_tools() {
    # Always request the rustc host triple: the ambient Cargo target config must
    # not silently choose a nested output while we hash stale host binaries.
    native_target=$(rustc -vV | sed -n 's/^host: //p')
    case "$(uname -m):$native_target" in
        x86_64:x86_64-unknown-linux-gnu|x86_64:x86_64-unknown-linux-musl|aarch64:aarch64-unknown-linux-gnu|aarch64:aarch64-unknown-linux-musl) ;;
        *) echo "unsupported native target: $native_target" >&2; exit 2 ;;
    esac
    if [ -n "${CARGO_BUILD_TARGET:-}" ] && [ "$CARGO_BUILD_TARGET" != "$native_target" ]; then
        echo "release build refuses non-native CARGO_BUILD_TARGET" >&2; exit 2
    fi
    remap_flags=$(printf '%s\037%s' "--remap-path-prefix=$work=/horizon/verified" "--remap-path-prefix=$root=/horizon/source")
    args=
    for tool do
        args="$args --bin $tool"
    done
    # All tool names are fixed by this script. Cargo's JSON messages identify
    # the built executable; receipt validation is atomic across all tools.
    # shellcheck disable=SC2086
    CARGO_ENCODED_RUSTFLAGS="$remap_flags" cargo build --manifest-path "$work/Cargo.toml" --target "$native_target" --locked --offline --release --message-format=json-render-diagnostics $args >"$work/release-artifacts.json"
    release_dir="$CARGO_TARGET_DIR/$native_target/release"
    python3 "$root/scripts/fixtures/release-artifacts.py" "$work/release-artifacts.json" "$release_dir" "$native_target" "$work" "$root" "$@"
}
if [ "$build_only" = yes ]; then
    release_tools horizon-package-check horizon-catalogue horizon-commission \
        horizon-release-sandbox horizon-intent-prepare horizon-intent-reconcile horizon-signing-payload
    echo "HZ-CENTRAL-RELEASE-BUILT (unsigned local tools; qualification not run)"
    exit 0
fi
cargo test --manifest-path "$work/Cargo.toml" --locked --offline
cargo build --manifest-path "$work/Cargo.toml" --bin horizon-package-check --bin horizon-catalogue --bin horizon-commission --bin horizon-release-sandbox --bin horizon-intent-prepare --bin horizon-intent-reconcile --locked --offline
# Start a fresh official CLI only after the test-only writer process exits.
HZ_SANDBOX_RELEASE_INSPECTOR="$CARGO_TARGET_DIR/debug/horizon-release-sandbox" \
    cargo test --manifest-path "$work/Cargo.toml" --locked --offline --lib -- \
    --ignored --exact release_transition::tests::fresh_cli_distinguishes_selector_fault_visibility
HZ_PREPARATION_CHECK_BIN="$CARGO_TARGET_DIR/debug/horizon-package-check" \
    cargo test --manifest-path "$work/Cargo.toml" --locked --offline --lib -- \
    --exact release_staging::tests::stages_matching_signed_bytes_without_activation_and_refuses_wrong_pin
HZ_VERIFY_BACKUP_REPORT=1 cargo test --manifest-path "$work/Cargo.toml" --locked --offline --lib -- \
    --exact deployment::tests::held_catalogue_detects_reenrollment_with_identical_schema_offline

# Exercise the real executable. Invalid credentials must fail before any connection.
status=0
printf 'placeholder\nidentical\nidentical\n' |
    "$CARGO_TARGET_DIR/debug/horizon-catalogue" https://auth.invalid/ https://central.invalid/ \
    trust "$work/no-ca" 4444444444444444444444444444444444444444444444444444444444444444 "$work/no-enrollment" classic tenant principal zone app deploy \
    service mcp inspect 1 64 >"$work/catalogue.out" 2>"$work/catalogue.err" || status=$?
test "$status" -eq 2
test ! -s "$work/catalogue.out"
grep -Fxq 'Invalid credential framing.' "$work/catalogue.err"
# A malformed command must not wait on an open, idle credential pipe.
python3 - "$CARGO_TARGET_DIR/debug/horizon-catalogue" "$work" <<'PY_BAD_CA_PIN'
import subprocess, sys
binary, work = sys.argv[1:]
args = [binary, "https://auth.invalid/", "https://central.invalid/", "trust",
        work + "/no-ca", "invalid-ca-digest", work + "/no-enrollment",
        "classic", "tenant", "principal", "zone", "app", "deploy", "service",
        "mcp", "inspect", "1", "64"]
with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                      stderr=subprocess.PIPE, text=True) as child:
    try:
        code = child.wait(timeout=3)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()
        raise
    assert code == 2
    assert child.stdout.read() == ""
    assert child.stderr.read().startswith("usage: horizon-catalogue ")
PY_BAD_CA_PIN
echo "HZ-CATALOGUE-BAD-CA-PIN-REFUSED-BEFORE-STDIN"
status=0
"$CARGO_TARGET_DIR/debug/horizon-commission" missing missing missing missing \
    </dev/null >"$work/commission.out" 2>"$work/commission.err" || status=$?
test "$status" -eq 2
test ! -s "$work/commission.out"
grep -Fxq 'COMMISSIONING_REQUIRES_LOCAL_TERMINAL' "$work/commission.err"
status=0
"$CARGO_TARGET_DIR/debug/horizon-release-sandbox" initialize "$work" invalid 1 invalid \
    >"$work/release.out" 2>"$work/release.err" || status=$?
test "$status" -eq 2
test ! -s "$work/release.out"
test ! -e "$work/sandbox-selection.record"
if [ -n "$standalone_sentinel" ]; then
    HZ_STANDALONE_SENTINEL_FIXTURE="$standalone_sentinel" \
        cargo test --manifest-path "$work/Cargo.toml" --locked --offline -- --ignored standalone_sentinel_is_not_a_collector_companion
fi
if [ -n "$engine" ]; then
    mkdir "$work/auth-state"
    "$engine" init "$work/db"
    HZ_AUTH_FIXTURE_CONNECTION=$("$engine" enroll "$work/db" auth private)
    HZ_AUTH_FIXTURE_PUBLIC=$("$engine" enroll "$work/db" public public)
    HZ_AUTH_FIXTURE_SIBLING=$("$engine" enroll "$work/db" sibling private)
    # Give each private fixture the same exact catalogue schema. The
    # managed canary must still refuse Auth's separate enrollment.
    for app in auth sibling; do
        "$engine" table "$work/db" "$app" create horizon-services "!text" integer integer bytes integer boolean
    done
    # Actual pinned native offline archive and fresh-app restore. This
    # fixture never serves the engine or reads a row through a socket.
    HZ_BACKUP_FIXTURE="$work/catalogue.native"
    "$engine" backup "$work/db" sibling "$HZ_BACKUP_FIXTURE"
    chmod 600 "$HZ_BACKUP_FIXTURE"
    HZ_BACKUP_SHA=$(sha256sum "$HZ_BACKUP_FIXTURE" | cut -d' ' -f1)
    HZ_BACKUP_BYTES=$(wc -c <"$HZ_BACKUP_FIXTURE" | tr -d ' ')
    "$engine" restore "$work/db" sibling "$HZ_BACKUP_FIXTURE" recoverycopy >/dev/null
    HZ_BACKUP_RESTORED=$("$engine" reconnect "$work/db" recoverycopy recoverycopy)
    export HZ_BACKUP_FIXTURE HZ_BACKUP_SHA HZ_BACKUP_BYTES HZ_BACKUP_RESTORED
    HZ_AUTH_FIXTURE_STATE="$work/auth-state"
    export HZ_AUTH_FIXTURE_CONNECTION HZ_AUTH_FIXTURE_PUBLIC HZ_AUTH_FIXTURE_SIBLING HZ_AUTH_FIXTURE_STATE
    cargo test --manifest-path "$work/Cargo.toml" --locked --offline -- --ignored native_descriptor_auth_launch_environment
    check="$CARGO_TARGET_DIR/debug/horizon-package-check"
    "$check" --native-scope-only "$work/db" "$work/auth-state" "$HZ_AUTH_FIXTURE_CONNECTION" "$HZ_AUTH_FIXTURE_SIBLING" "tenant" classic >"$work/scope.out"
    grep -q '^NATIVE_SCOPE_SHAPE_ONLY;' "$work/scope.out"
    set +e
    "$check" --native-scope-only "$work/db" "$work/auth-state" "$HZ_AUTH_FIXTURE_CONNECTION" "$HZ_AUTH_FIXTURE_CONNECTION" "tenant" classic >"$work/scope-denied.out" 2>"$work/scope-denied.err"
    denied=$?
    set -e
    [ "$denied" -eq 1 ] && [ ! -s "$work/scope-denied.out" ] || exit 1
    set +e
    "$check" --native-scope-only "$work/db" "$work/auth-state" "$HZ_AUTH_FIXTURE_CONNECTION" "$HZ_AUTH_FIXTURE_SIBLING" "tenant" membership >"$work/scope-layout.out" 2>"$work/scope-layout.err"
    denied=$?
    set -e
    [ "$denied" -eq 1 ] && [ ! -s "$work/scope-layout.out" ] || exit 1
    echo "OFFLINE-NATIVE-SCOPE-CLI-PASS"
    if [ -n "$auth_package" ]; then
        HZ_SIGNATURE_FIXTURE_AUTH_BIN="$auth_package"
        HZ_SIGNATURE_FIXTURE_SSDB_BIN="$engine"
        HZ_STAGING_CHECK_BIN="$CARGO_TARGET_DIR/debug/horizon-package-check"
        export HZ_SIGNATURE_FIXTURE_AUTH_BIN HZ_SIGNATURE_FIXTURE_SSDB_BIN HZ_STAGING_CHECK_BIN
        cargo test --manifest-path "$work/Cargo.toml" --locked --offline -- --ignored native_descriptor_signed_package_pair
    fi
fi
set +e
"$CARGO_TARGET_DIR/debug/horizon-package-check" 0 bad manifest signature ssdb auth >"$work/check.out" 2>"$work/check.err"
status=$?
set -e
[ "$status" -eq 2 ] && [ ! -s "$work/check.out" ] && grep -q "^usage:" "$work/check.err" || exit 1
set +e
"$CARGO_TARGET_DIR/debug/horizon-package-check" 1 abababababababababababababababababababababababababababababababab missing signature ssdb auth >"$work/check.out" 2>"$work/check.err"
status=$?
set -e
[ "$status" -eq 1 ] && [ ! -s "$work/check.out" ] && grep -q "^PACKAGE_REFUSED " "$work/check.err" || exit 1
echo "PACKAGE-PREFLIGHT-CLI-REFUSALS-PASS"
# The plan file must be root controlled; a temporary operator file is
# refused before any path inside it can be used for provisioning.
printf '%s\n' HZOPLAN1 >"$work/unsafe.plan"
set +e
"$CARGO_TARGET_DIR/debug/horizon-package-check" --operator-plan-check "$work/unsafe.plan" >"$work/check.out" 2>"$work/check.err"
status=$?
set -e
[ "$status" -eq 1 ] && [ ! -s "$work/check.out" ] && grep -q "^OPERATOR_PLAN_REFUSED$" "$work/check.err" || exit 1
echo "OPERATOR-PLAN-PATH-REFUSAL-PASS"
set +e
"$CARGO_TARGET_DIR/debug/horizon-package-check" --commissioning-config-check "$work/unsafe.plan" >"$work/check.out" 2>"$work/check.err"
status=$?
set -e
[ "$status" -eq 2 ] && [ ! -s "$work/check.out" ] && grep -q "^usage:" "$work/check.err" || exit 1
set +e
"$CARGO_TARGET_DIR/debug/horizon-package-check" --commissioning-config-check "$work/unsafe.plan" "$work/unsafe.auth" "$work/unsafe.expect" >"$work/check.out" 2>"$work/check.err"
status=$?
set -e
[ "$status" -eq 1 ] && [ ! -s "$work/check.out" ] && grep -q "^COMMISSIONING_CONFIG_REFUSED$" "$work/check.err" || exit 1
echo "COMMISSIONING-CONFIG-REFUSALS-PASS"
status=0
"$CARGO_TARGET_DIR/debug/horizon-package-check" --application-submission-check "$work/unsafe.plan" >"$work/check.out" 2>"$work/check.err" || status=$?
[ "$status" -eq 2 ] && [ ! -s "$work/check.out" ] && grep -q "^usage:" "$work/check.err" || exit 1
status=0
"$CARGO_TARGET_DIR/debug/horizon-package-check" --application-submission-check "$work/unsafe.plan" "$work/unsafe.auth" "$work/unsafe.submission" >"$work/check.out" 2>"$work/check.err" || status=$?
[ "$status" -eq 1 ] && [ ! -s "$work/check.out" ] && grep -qx "APP_SUBMISSION_CONFIG_REFUSED" "$work/check.err" || exit 1
echo "HZ-APP-SUBMISSION-PROFILE-CLI-PASS"
status=0
"$CARGO_TARGET_DIR/debug/horizon-intent-reconcile" >"$work/intent-read.out" 2>"$work/intent-read.err" || status=$?
[ "$status" -eq 2 ] && [ ! -s "$work/intent-read.out" ] && grep -q "^usage:" "$work/intent-read.err" || exit 1
printf 'retained payload
' >"$work/private-payload"
status=0
printf 'private-token
proof-one
proof-two
' |
    "$CARGO_TARGET_DIR/debug/horizon-intent-reconcile" "$work/unsafe.plan" "$work/unsafe.auth" "$work/unsafe.submission" "$work/unsafe.approval" "$work/private-payload" tenant zone-one shop primary orders zone-two 'GET /orders' passenger worker 01010101010101010101010101010101 0202020202020202020202020202020202020202020202020202020202020202 1 2 3 100 >"$work/intent-read.out" 2>"$work/intent-read.err" || status=$?
[ "$status" -eq 4 ] && [ ! -s "$work/intent-read.out" ] && grep -qx "HISTORICAL_INTENT_REFUSED" "$work/intent-read.err" || exit 1
echo "HZ-HISTORICAL-INTENT-CLI-REFUSAL-PASS"
mkdir -m 700 "$work/locator-inventory"
python3 - "$work/locator-inventory" <<'PY_LOCATORS'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
def locator(n):
    return root / ("intent-" + bytes([n] * 16).hex())
locator(16).write_bytes(b'HZIRCV01' + b'\x44' * 32 + b''.join(bytes([i] * 16) for i in range(1, 12)))
locator(17).write_bytes(b'HZIRCV01')
locator(18).symlink_to(locator(16))
PY_LOCATORS
first=10101010101010101010101010101010
second=11111111111111111111111111111111
third=12121212121212121212121212121212
digest=4444444444444444444444444444444444444444444444444444444444444444
"$CARGO_TARGET_DIR/debug/horizon-intent-reconcile" --local-inventory "$work/locator-inventory" - 1 >"$work/locator.out"
printf 'LOCAL_RECOVERY_ONLY\tNONCE\tDIGEST\nLOCAL_LOCATOR\t%s\t%s\nNEXT_AFTER\t%s\n' "$first" "$digest" "$first" >"$work/locator.expect"
cmp "$work/locator.out" "$work/locator.expect"
"$CARGO_TARGET_DIR/debug/horizon-intent-reconcile" --local-inventory "$work/locator-inventory" "$first" 2 >"$work/locator.out"
printf 'LOCAL_RECOVERY_ONLY\tNONCE\tDIGEST\nUNREADABLE_LOCATOR\t%s\t-\nUNREADABLE_LOCATOR\t%s\t-\n' "$second" "$third" >"$work/locator.expect"
cmp "$work/locator.out" "$work/locator.expect"
reconcile="$CARGO_TARGET_DIR/debug/horizon-intent-reconcile"
"$reconcile" --local-locator "$work/locator-inventory" "$first" >"$work/locator.out"
printf 'LOCAL_LOCATOR\t%s\t%s\n' "$first" "$digest" >"$work/locator.expect"
cmp "$work/locator.out" "$work/locator.expect"
locator_refusal() {
    nonce=$1
    expected_status=$2
    message=$3
    shift 3
    status=0
    "$reconcile" --local-locator "$work/locator-inventory" "$nonce" "$@" >"$work/locator.out" 2>"$work/locator.err" || status=$?
    [ "$status" -eq "$expected_status" ] && [ ! -s "$work/locator.out" ] && grep -qx "$message" "$work/locator.err"
}
locator_refusal 0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f 3 LOCAL_LOCATOR_NOT_FOUND
locator_refusal "$second" 4 LOCAL_LOCATOR_UNREADABLE
locator_refusal "$third" 4 LOCAL_LOCATOR_UNREADABLE
locator_usage='usage: horizon-intent-reconcile --local-locator PRIVATE_RECOVERY_DIRECTORY NONCE_HEX \[--expect-digest DIGEST_HEX\]'
locator_refusal 00000000000000000000000000000000 2 "$locator_usage"
"$reconcile" --local-locator "$work/locator-inventory" "$first" --expect-digest "$digest" >"$work/locator.out"
cmp "$work/locator.out" "$work/locator.expect"
locator_refusal "$first" 5 LOCAL_LOCATOR_DIGEST_MISMATCH --expect-digest 5555555555555555555555555555555555555555555555555555555555555555
locator_refusal "$first" 2 "$locator_usage" --expect-digest bad
locator_refusal "$first" 2 "$locator_usage" --expect-digest "$digest" extra
locator_refusal 0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f 3 LOCAL_LOCATOR_NOT_FOUND --expect-digest "$digest"
locator_refusal "$second" 4 LOCAL_LOCATOR_UNREADABLE --expect-digest "$digest"
echo "HZ-LOCAL-RECOVERY-EXPECTED-DIGEST-CLI-PASS"
echo "HZ-LOCAL-RECOVERY-EXACT-LOCATOR-CLI-PASS"
chmod 755 "$work/locator-inventory"
status=0
"$CARGO_TARGET_DIR/debug/horizon-intent-reconcile" --local-inventory "$work/locator-inventory" >"$work/locator.out" 2>"$work/locator.err" || status=$?
[ "$status" -eq 4 ] && [ ! -s "$work/locator.out" ] && grep -qx 'LOCAL_RECOVERY_INVENTORY_REFUSED' "$work/locator.err" || exit 1
echo "HZ-LOCAL-RECOVERY-INVENTORY-CLI-PASS"



set +e
"$CARGO_TARGET_DIR/debug/horizon-package-check" --catalogue-backup-check "$work/unsafe.plan" >"$work/check.out" 2>"$work/check.err"
status=$?
set -e
[ "$status" -eq 2 ] && [ ! -s "$work/check.out" ] && grep -q "^usage:" "$work/check.err" || exit 1
set +e
"$CARGO_TARGET_DIR/debug/horizon-package-check" --catalogue-backup-check "$work/unsafe.plan" "$work/unsafe.backup" >"$work/check.out" 2>"$work/check.err"
status=$?
set -e
[ "$status" -eq 1 ] && [ ! -s "$work/check.out" ] && grep -q "^CATALOGUE_BACKUP_REFUSED$" "$work/check.err" || exit 1
echo "CATALOGUE-BACKUP-CLI-REFUSALS-PASS"



cargo build --manifest-path "$work/Cargo.toml" --bin horizon-signing-payload --locked --offline
python3 - "$CARGO_TARGET_DIR/debug/horizon-signing-payload" <<'CHECK_PAYLOAD'
import struct
import subprocess
import sys

tool = sys.argv[1]
ssdb, auth = "12" * 32, "34" * 32
run = lambda *args: subprocess.run([tool, *args], capture_output=True, timeout=5)
ok = run("258", ssdb, auth)
assert ok.returncode == 0 and not ok.stderr
assert ok.stdout == b"AHZREL01" + struct.pack(">Q", 258) + bytes.fromhex(ssdb + auth)
for args in [
    ("0", ssdb, auth), ("0258", ssdb, auth), ("+258", ssdb, auth),
    ("18446744073709551616", ssdb, auth), ("258", ssdb, ssdb),
    ("258", "00" * 32, auth), ("258", "AB" * 32, auth),
    ("258", ssdb[:-1], auth), ("258", ssdb, auth, "extra"),
]:
    refused = run(*args)
    assert refused.returncode == 2 and not refused.stdout
print("UNSIGNED-SIGNING-PAYLOAD-WIRE-AND-REFUSALS-PASS")
CHECK_PAYLOAD

python3 - "$CARGO_TARGET_DIR/debug/horizon-intent-prepare" <<'CHECK_INTENT'
import hashlib
import subprocess
import sys

args = ["tenant", "zone-one", "shop", "primary", "orders", "zone-two", "GET /orders",
        "passenger", "worker", "01" * 16, "02" * 32, "1", "2", "3", "100", "4", "05" * 32]
def run(command, body, argv=args):
    return subprocess.run([sys.argv[1], command, *argv], input=body, capture_output=True, timeout=5)
body = b"payload\0with exact bytes"
wire = run("signing-bytes", body)
assert wire.returncode == 0 and not wire.stderr
assert len(wire.stdout) == 80
assert wire.stdout[:48] == b"HZINTSIG" + (4).to_bytes(8, "big") + bytes.fromhex("05" * 32)
resource = run("auth-resource", body)
assert resource.returncode == 0 and not resource.stderr
digest = hashlib.sha256(b"HZIAUTH1" + wire.stdout).hexdigest()
assert resource.stdout == f"mcp.horizon.application.intent.record/{digest}\n".encode()
identity = run("intent-digest", body)
assert identity.returncode == 0 and bytes.fromhex(identity.stdout.decode().strip()) == wire.stdout[48:]
for changed in [body + b"\n", b"", bytes(65536)]:
    candidate = run("signing-bytes", changed)
    assert candidate.returncode == 0 and candidate.stdout != wire.stdout
assert run("auth-resource", body + b"\n").stdout != resource.stdout
for data, argv in [(bytes(65537), args), (body, args[:10] + ["00" * 32] + args[11:]),
                   (body, args[:-1] + ["00" * 32]), (body, args + ["extra"])]:
    refused = run("signing-bytes", data, argv)
    assert refused.returncode == 2 and not refused.stdout
print("HZ-APP-INTENT-PREPARE-CLI-PASS")
CHECK_INTENT

if [ -n "$auth_package" ]; then
    unsigned="$CARGO_TARGET_DIR/debug/horizon-signing-payload"
    "$unsigned" 41 "$SSDB_PACKAGE_SHA256" "$AUTH_PACKAGE_SHA256" >"$work/expected"
    "$unsigned" --check-staging 41 "$SSDB_PACKAGE_SHA256" "$AUTH_PACKAGE_SHA256" "$engine" "$auth_package" >"$work/checked"
    cmp "$work/expected" "$work/checked"
    set +e
    "$unsigned" --check-staging 41 "$SSDB_PACKAGE_SHA256" "$AUTH_PACKAGE_SHA256" "$auth_package" "$engine" >"$work/denied" 2>"$work/denied.err"
    code=$?
    set -e
    [ "$code" -eq 1 ] && [ ! -s "$work/denied" ] || exit 1
    echo "PINNED-STAGING-ROLE-DIGESTS-PASS"
fi
cargo clippy --manifest-path "$work/Cargo.toml" --all-targets --locked --offline -- -D warnings
cargo build --manifest-path "$work/Cargo.toml" --example lab_probe --locked --offline
if [ "$release" = yes ]; then
    release_tools horizon-package-check horizon-catalogue horizon-commission \
        horizon-release-sandbox horizon-intent-prepare horizon-intent-reconcile
    # Exercise fresh-process recovery through the actual optimized inspector,
    # not just the debug CLI. The writer remains a test-only process.
    HZ_SANDBOX_RELEASE_INSPECTOR="$release_dir/horizon-release-sandbox" \
        cargo test --manifest-path "$work/Cargo.toml" --locked --offline --lib -- \
        --ignored --exact release_transition::tests::fresh_cli_distinguishes_selector_fault_visibility
    HZ_PREPARATION_CHECK_BIN="$release_dir/horizon-package-check" \
        cargo test --manifest-path "$work/Cargo.toml" --locked --offline --lib -- \
        --exact release_staging::tests::stages_matching_signed_bytes_without_activation_and_refuses_wrong_pin
    echo "HZ-CENTRAL-OFFLINE-RELEASE-PASS (unsigned local diagnostics; no service)"
fi
if [ "$offline" = yes ]; then
    echo "HZ-CENTRAL-OFFLINE-PASS (no TLS listener or live data path)"
    exit 0
fi
python3 "$root/scripts/fixtures/auth_tls_contract.py" "$CARGO_TARGET_DIR/debug/examples/lab_probe"
echo "HZ-CENTRAL-READ-PASS (isolated clients and TLS contract fixture; no live data path)"
