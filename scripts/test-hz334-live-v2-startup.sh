#!/bin/sh
# HZ-334 live local lab verification:
#   - Live native SSDB daemon (ssdb serve on private Unix socket)
#   - Live loopback HTTPS Auth lab listener (pinned TLS CA)
#   - Live horizon-catalogue CLI + classic/membership Central catalogue reads/writes
#   - Live installed Mini Horizon V2 preflight + SSDB zone placement readback
#   - Fail-closed negative checks (Auth fallback, revoked, wrong audience/scope,
#     wrong CA pin, V2 host mismatch, expired V2 observation, retired zone, SSDB stopped)
#
# AI work, NOT RELEASE, not independently reviewed by a human specialist.
# Grants no release authority; independent owner release signing remains separate.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
ssdb_source=$(realpath -- "${SSDB_SOURCE:?set SSDB_SOURCE to pinned ssdb-grid workspace}")
ssdb_bin=$(realpath -- "${SSDB_BIN:?set SSDB_BIN to pinned ssdb executable}")
ssdb_sha=${SSDB_PACKAGE_SHA256:?set SSDB_PACKAGE_SHA256}
mh_bin=$(realpath -- "${MINI_HORIZON_HOST_BIN:?set MINI_HORIZON_HOST_BIN to pinned mini-horizon-host}")
mh_sha=${MINI_HORIZON_HOST_SHA256:?set MINI_HORIZON_HOST_SHA256}

[ "$(sha256sum < "$ssdb_bin" | cut -d ' ' -f1)" = "$ssdb_sha" ] || {
    echo "SSDB_BIN SHA-256 mismatch" >&2; exit 2
}
[ "$(sha256sum < "$mh_bin" | cut -d ' ' -f1)" = "$mh_sha" ] || {
    echo "MINI_HORIZON_HOST_BIN SHA-256 mismatch" >&2; exit 2
}

umask 077
work=$(mktemp -d /tmp/hz334-live.XXXXXXXX)
ssdb_pid=
auth_pid=
ssdb_dir="$work/ssdb-deploy"
ca_dir=

cleanup() {
    if [ -n "$auth_pid" ]; then
        kill "$auth_pid" 2>/dev/null || true
        wait "$auth_pid" 2>/dev/null || true
    fi
    if [ -n "$ssdb_pid" ]; then
        "$ssdb_bin" stop "$ssdb_dir" 2>/dev/null || true
        kill "$ssdb_pid" 2>/dev/null || true
        wait "$ssdb_pid" 2>/dev/null || true
    fi
    [ -n "$ca_dir" ] && rm -rf -- "$ca_dir"
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# 1. Stage and build horizon-central binaries against pinned libssdb (unless PREBUILT_BIN_DIR is set)
if [ -n "${PREBUILT_BIN_DIR:-}" ]; then
    cat_bin=$(realpath -- "$PREBUILT_BIN_DIR/horizon-catalogue")
    v2_bin=$(realpath -- "$PREBUILT_BIN_DIR/horizon-live-v2-check")
else
sh "$root/scripts/fixtures/stage-libssdb.sh" "$ssdb_source" "$work/verified"
mkdir -p "$work/src" "$work/store/src" "$work/examples" "$work/tests"
cp "$root/crates/horizon-central/src/"*.rs "$work/src/"
cp -R "$root/crates/horizon-central/src/bin" "$work/src/"
cp "$root/crates/horizon-central/tests/sandbox_selector_cli.rs" "$work/tests/"
cp "$root/crates/horizon-store/src/"*.rs "$work/store/src/"
cp -R "$root/crates/horizon-store/src/nonce" "$work/store/src/"
cp -R "$root/crates/horizon-store/src/worker_approval" "$work/store/src/"
cp "$root/crates/horizon-auth/examples/lab_probe.rs" "$work/examples/"
python3 - "$root" "$work/verified" "$work" <<'PY'
import pathlib, sys
root, ssdb, work = map(pathlib.Path, sys.argv[1:])
pin = "c79369139058319d808599322df94fa7bd1aa439"
def exact(value, old, new):
    assert value.count(old) == 1, f"missing or ambiguous pin: {old}"
    return value.replace(old, new)
def dep(p): return f'path = "{p}"'
central = (root/"crates/horizon-central/Cargo.toml").read_text()
central = exact(central, "[workspace]", "[workspace]\nexclude = [\"store\"]")
store = (root/"crates/horizon-store/Cargo.toml").read_text()
for crate in ("auth", "core", "store"):
    old = f'path = "../horizon-{crate}"'
    local = work/"store" if crate == "store" else root/f"crates/horizon-{crate}"
    central = exact(central, old, dep(local))
store = exact(store, 'path = "../horizon-core"', dep(root/"crates/horizon-core"))
store = exact(store, f'git = "https://github.com/TEST11R/ssdb-grid", rev = "{pin}"', dep(ssdb/"libssdb"))
lock = (root/"crates/horizon-central/Cargo.lock").read_text()
prefix = '[[package]]\nname = "libssdb"\nversion = "0.1.0"\n'
lock = exact(lock, prefix + f'source = "git+https://github.com/TEST11R/ssdb-grid?rev={pin}#{pin}"\n', prefix)
(work/"Cargo.toml").write_text(central)
(work/"store/Cargo.toml").write_text(store)
(work/"Cargo.lock").write_text(lock)
PY

export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$work/target"}
cargo build --manifest-path "$work/Cargo.toml" --locked --offline \
    --bin horizon-catalogue --bin horizon-live-v2-check --bin horizon-signing-payload

cat_bin="$CARGO_TARGET_DIR/debug/horizon-catalogue"
v2_bin="$CARGO_TARGET_DIR/debug/horizon-live-v2-check"
fi

# 2. Provision real SSDB deployment and start live ssdb serve daemon
"$ssdb_bin" init "$ssdb_dir"
conn_classic=$("$ssdb_bin" enroll "$ssdb_dir" central-classic private wake_maximum=40)
conn_member=$("$ssdb_bin" enroll "$ssdb_dir" central-member private wake_maximum=40)
conn_zones=$("$ssdb_bin" enroll "$ssdb_dir" central-zones private wake_maximum=40)

"$ssdb_bin" table "$ssdb_dir" central-classic create horizon-services '!text' integer integer bytes integer boolean >/dev/null
"$ssdb_bin" table "$ssdb_dir" central-member create horizon-members '!text' integer integer bytes integer boolean text >/dev/null
"$ssdb_bin" table "$ssdb_dir" central-zones create horizon-zones '!text' '!text' '!text' integer boolean >/dev/null

"$ssdb_bin" serve "$ssdb_dir" >"$work/ssdb.log" 2>&1 &
ssdb_pid=$!

sock_classic=$(awk -F= '$1=="socket"{print $2}' "$conn_classic")
sock_member=$(awk -F= '$1=="socket"{print $2}' "$conn_member")
sock_zones=$(awk -F= '$1=="socket"{print $2}' "$conn_zones")
i=0
while [ ! -S "$sock_classic" ] || [ ! -S "$sock_member" ] || [ ! -S "$sock_zones" ]; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "SSDB sockets did not appear" >&2; cat "$work/ssdb.log" >&2; exit 1; }
    sleep 0.1
done
echo "HZ334-STEP1: live ssdb serve ready (3 per-app nsoe.sock sockets, pid=$ssdb_pid)"

# 3. Start live loopback HTTPS Auth lab listener
mkdir -p "$work/tls"
auth_mode="$work/auth.mode"
auth_ready="$work/auth.ready"
audience="https://central.example.test/catalogue"
python3 "$root/scripts/fixtures/live_auth_lab.py" "$work/tls" "$auth_mode" "$auth_ready" "$audience" >"$work/auth.log" 2>&1 &
auth_pid=$!

i=0
while [ ! -s "$auth_ready" ]; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "Auth HTTPS listener did not become ready" >&2; cat "$work/auth.log" >&2; exit 1; }
    sleep 0.1
done
auth_origin=$(sed -n '1p' "$auth_ready")
raw_ca_pem=$(sed -n '2p' "$auth_ready")
ca_sha=$(sha256sum < "$raw_ca_pem" | cut -d ' ' -f1)
if [ "$(id -u)" -eq 0 ]; then
    ca_dir=$(mktemp -d /run/hz334-ca.XXXXXXXX)
    chmod 755 "$ca_dir"
    cp -- "$raw_ca_pem" "$ca_dir/ca.pem"
    chmod 644 "$ca_dir/ca.pem"
    ca_pem="$ca_dir/ca.pem"
else
    ca_pem="$raw_ca_pem"
fi
echo "HZ334-STEP2: live HTTPS Auth listener ready at $auth_origin (pid=$auth_pid)"

run_cat() {
    layout=$1 conn=$2 rev=$3 ca_pin=$4
    printf 'at_hz334_live\nproof-introspect-1\nproof-authorize-1\n' |
        "$cat_bin" "$auth_origin" "$audience" arcum.local "$ca_pem" "$ca_pin" "$conn" \
        "$layout" owner terminal-v4 eu-1 shop primary orders mcp inspect "$rev" 128
}

# 4. Live Central Catalogue: seed, read, revise, withdraw (classic) + membership
"$v2_bin" seed-catalogue classic "$conn_classic" owner eu-1 shop primary orders mcp inspect 1024 1
out=$(run_cat classic "$conn_classic" 1 "$ca_sha")
[ "$out" = "LISTED revision=1" ] || { echo "unexpected rev1 output: $out" >&2; exit 1; }

"$v2_bin" revise-catalogue classic "$conn_classic" owner eu-1 shop primary orders mcp inspect 2048
out=$(run_cat classic "$conn_classic" 2 "$ca_sha")
[ "$out" = "LISTED revision=2" ] || { echo "unexpected rev2 output: $out" >&2; exit 1; }

rc=0; run_cat classic "$conn_classic" 1 "$ca_sha" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 1 ] || { echo "expected rc=1 for stale rev1, got $rc" >&2; exit 1; }

"$v2_bin" seed-catalogue membership "$conn_member" owner eu-1 shop primary orders mcp inspect 1024 1
out=$(run_cat membership "$conn_member" 1 "$ca_sha")
[ "$out" = "LISTED revision=1" ] || { echo "unexpected membership output: $out" >&2; exit 1; }
echo "HZ334-STEP3: live SSDB + HTTPS Auth catalogue classic (rev1->rev2) & membership reads PASSED"

# 5. Live Auth fail-closed negative checks
printf 'fallback\n' > "$auth_mode"
rc=0; run_cat classic "$conn_classic" 2 "$ca_sha" >"$work/neg.out" 2>"$work/neg.err" || rc=$?
[ "$rc" -eq 4 ] || { echo "expected rc=4 for auth mode=fallback, got $rc ($(cat "$work/neg.err"))" >&2; exit 1; }
grep -Fxq 'CATALOGUE_UNAVAILABLE' "$work/neg.err"

for mode in revoked wrong-audience wrong-scope; do
    printf '%s\n' "$mode" > "$auth_mode"
    rc=0; run_cat classic "$conn_classic" 2 "$ca_sha" >"$work/neg.out" 2>"$work/neg.err" || rc=$?
    [ "$rc" -eq 3 ] || { echo "expected rc=3 for auth mode=$mode, got $rc ($(cat "$work/neg.err"))" >&2; exit 1; }
    grep -Fxq 'CATALOGUE_DENIED' "$work/neg.err"
done
printf 'normal\n' > "$auth_mode"

if [ "$ca_pem" != "$raw_ca_pem" ]; then
    rc=0
    printf 'at_hz334_live\nproof-introspect-1\nproof-authorize-1\n' |
        "$cat_bin" "$auth_origin" "$audience" arcum.local "$raw_ca_pem" "$ca_sha" "$conn_classic" \
        classic owner terminal-v4 eu-1 shop primary orders mcp inspect 2 128 >"$work/neg.out" 2>"$work/neg.err" || rc=$?
    [ "$rc" -eq 4 ] || { echo "expected rc=4 for uncontrolled /tmp CA path, got $rc" >&2; exit 1; }
fi

bad_ca="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
rc=0; run_cat classic "$conn_classic" 2 "$bad_ca" >"$work/neg.out" 2>"$work/neg.err" || rc=$?
[ "$rc" -eq 4 ] || { echo "expected rc=4 for bad CA pin, got $rc" >&2; exit 1; }

"$v2_bin" withdraw-catalogue classic "$conn_classic" owner eu-1 shop primary orders
rc=0; run_cat classic "$conn_classic" 2 "$ca_sha" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 1 ] || { echo "expected rc=1 after withdraw, got $rc" >&2; exit 1; }
echo "HZ334-STEP4: live Auth fail-closed (fallback/revoked/audience/scope/bad-CA) & withdraw PASSED"

# 6. Live installed Mini Horizon V2 readback (positive + negative boundaries)
printf 'mini-horizon-host/1\ncpu_slots=1\nmemory_bytes=1048576\nstorage_bytes=1048576\n' > "$work/v2.cfg"
v2_cfg_pin=$(sha256sum < "$work/v2.cfg" | cut -d ' ' -f1)

"$v2_bin" seed-zone "$conn_zones" owner eu-1 zero-eu-1 mini-eu-1 1

v2_out=$("$v2_bin" verify-v2 "$auth_origin" "$audience" arcum.local "$ca_pem" "$ca_sha" \
    "$conn_zones" owner eu-1 zero-eu-1 mini-eu-1 1 host-eu-1-v2 1 host-eu-1-v2 30000 \
    "$mh_bin" "$v2_cfg_pin" < "$work/v2.cfg")
echo "$v2_out" | grep -q '^LIVE_V2_READBACK_OK ' || { echo "unexpected v2_out: $v2_out" >&2; exit 1; }

rc=0
"$v2_bin" verify-v2 "$auth_origin" "$audience" arcum.local "$ca_pem" "$ca_sha" \
    "$conn_zones" owner eu-1 zero-eu-1 mini-eu-1 1 host-eu-1-v2 1 host-wrong 30000 \
    "$mh_bin" "$v2_cfg_pin" < "$work/v2.cfg" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 3 ] || { echo "expected rc=3 for V2 host mismatch, got $rc" >&2; exit 1; }

rc=0
"$v2_bin" verify-v2 "$auth_origin" "$audience" arcum.local "$ca_pem" "$ca_sha" \
    "$conn_zones" owner eu-1 zero-eu-1 mini-eu-1 1 host-eu-1-v2 1 host-eu-1-v2 0 \
    "$mh_bin" "$v2_cfg_pin" < "$work/v2.cfg" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 3 ] || { echo "expected rc=3 for expired V2 observation, got $rc" >&2; exit 1; }

printf 'mini-horizon-host/1\ncpu_slots=1\nmemory_bytes=2097152\nstorage_bytes=1048576\n' > "$work/v2-bad.cfg"
rc=0
"$v2_bin" verify-v2 "$auth_origin" "$audience" arcum.local "$ca_pem" "$ca_sha" \
    "$conn_zones" owner eu-1 zero-eu-1 mini-eu-1 1 host-eu-1-v2 1 host-eu-1-v2 30000 \
    "$mh_bin" "$v2_cfg_pin" < "$work/v2-bad.cfg" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 3 ] || { echo "expected rc=3 for tampered V2 config, got $rc" >&2; exit 1; }

printf 'fallback\n' > "$auth_mode"
rc=0
"$v2_bin" verify-v2 "$auth_origin" "$audience" arcum.local "$ca_pem" "$ca_sha" \
    "$conn_zones" owner eu-1 zero-eu-1 mini-eu-1 1 host-eu-1-v2 1 host-eu-1-v2 30000 \
    "$mh_bin" "$v2_cfg_pin" < "$work/v2.cfg" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 3 ] || { echo "expected rc=3 for Auth fallback during V2 readback, got $rc" >&2; exit 1; }
printf 'normal\n' > "$auth_mode"

"$v2_bin" retire-zone "$conn_zones" owner eu-1
rc=0
"$v2_bin" verify-v2 "$auth_origin" "$audience" arcum.local "$ca_pem" "$ca_sha" \
    "$conn_zones" owner eu-1 zero-eu-1 mini-eu-1 1 host-eu-1-v2 1 host-eu-1-v2 30000 \
    "$mh_bin" "$v2_cfg_pin" < "$work/v2.cfg" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 3 ] || { echo "expected rc=3 after zone retirement, got $rc" >&2; exit 1; }
echo "HZ334-STEP5: live installed Mini Horizon V2 readback (positive + 5 negative boundaries) PASSED"

# 7. Clean SSDB stop and unavailability check
"$ssdb_bin" stop "$ssdb_dir"
wait "$ssdb_pid" || true
ssdb_pid=
rc=0; run_cat membership "$conn_member" 1 "$ca_sha" >"$work/neg.out" 2>"$work/neg.err" || rc=$?
[ "$rc" -eq 4 ] || { echo "expected rc=4 after ssdb stop, got $rc" >&2; exit 1; }
grep -Fxq 'CATALOGUE_UNAVAILABLE' "$work/neg.err"
echo "HZ334-STEP6: live ssdb stop + CATALOGUE_UNAVAILABLE fail-closed PASSED"

echo "HZ334-LIVE-V2-STARTUP-PASS (AI lab verification; NOT RELEASE; independent owner signing separate)"
