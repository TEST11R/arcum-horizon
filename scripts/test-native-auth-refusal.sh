#!/bin/sh
# Negative startup proof for a separately built, pinned Arcum Auth binary.
# This script creates only disposable state and never supplies a working store.
set -eu
[ "$#" -eq 0 ] || { echo "usage: test-native-auth-refusal.sh" >&2; exit 2; }
auth=$(realpath "${AUTH_BIN:?set AUTH_BIN to the verified Arcum Auth executable}")
[ -f "$auth" ] && [ -x "$auth" ]
test "$(sha256sum < "$auth" | cut -d ' ' -f1)" = "${AUTH_SHA256:?supply the independently verified Auth binary digest}"
umask 077
work=$(mktemp -d /tmp/hz-auth-refusal.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

refuse() {
    label=$1
    connection=$2
    diagnosis=$3
    state="$work/$label"
    mkdir -p "$state"
    status=0
    env -i ARCUM_BIND=127.0.0.1:0 ARCUM_DATA="$state" \
        ARCUM_TRUST_DOMAIN=arcum.local ARCUM_ISSUER=https://arcum.local \
        ARCUM_WORKLOAD_SOCKET="$state/workload.sock" ARCUM_SSDB_CONNECTION="$connection" \
        timeout -k 1s 5s "$auth" >"$work/$label.stdout" 2>"$work/$label.stderr" || status=$?
    if [ "$status" -ne 1 ] || ! grep -Fxq "$diagnosis" "$work/$label.stderr"; then
        printf 'Auth %s did not report the expected refusal (exit %s)\n' "$label" "$status" >&2
        return 1
    fi
    # Auth may create its disposable signing state before it opens the rack;
    # it must not fall back to the air-gap rack or open its workload socket.
    test ! -e "$state/rack.json"
    test ! -e "$state/workload.sock"
    printf 'auth-native-refusal-%s\n' "$label"
}

unusable='arcum-auth: unavailable: the SSDB connection file is not usable'
refuse absent "$work/absent.connection" "$unusable"
cat >"$work/partial.connection" <<'DESCRIPTOR'
SSDBCONN1
profile=private
DESCRIPTOR
refuse partial-descriptor "$work/partial.connection" "$unusable"
ssdb=$(realpath "${SSDB_BIN:?set SSDB_BIN to the verified SSDB-GRID executable}")
[ -f "$ssdb" ] && [ -x "$ssdb" ]
test "$(sha256sum < "$ssdb" | cut -d ' ' -f1)" = "${SSDB_SHA256:?supply the independently verified SSDB binary digest}"
deployment="$work/ssdb"
"$ssdb" init "$deployment"
vault=$("$ssdb" enroll "$deployment" sealed vault)
test "$vault" = "$deployment/apps/sealed/connection"
refuse vault-profile "$vault"     'arcum-auth: refused: a VAULT profile is not an ordinary auth rack; credentials stay sealed'
private=$("$ssdb" enroll "$deployment" primary private)
test "$private" = "$deployment/apps/primary/connection"
# Simulate custody loss only for this disposable enrollment. No valid
# private signing path is ever supplied to the Auth process by this test.
mv -- "$deployment/apps/primary/seed" "$work/withheld-seed"
refuse signing-seed-missing "$private" "$unusable"
test -s "$work/signing-seed-missing/keyring.json"
ring_before=$(sha256sum < "$work/signing-seed-missing/keyring.json")
refuse signing-seed-missing "$private" "$unusable"
test "$(sha256sum < "$work/signing-seed-missing/keyring.json")" = "$ring_before"
test -z "$(find "$work" -type s -print -quit)"
echo "auth-native-refusal-restart-keeps-keyring-with-no-rack-or-socket"
echo "HZ-AUTH-NATIVE-REFUSAL-PASS (negative startup only; no Auth listener)"
