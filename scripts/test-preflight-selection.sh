#!/bin/sh
# Exercise the existing read-only preflight against disposable real Git checkouts.
set -eu
umask 077
base=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 2' HUP INT TERM
mkdir -p "$work/tool/scripts" "$work/tool/pipeline" "$work/repos/runtime" "$work/repos/storage"
cp "$base/scripts/preflight.sh" "$work/tool/scripts/preflight.sh"
commit() {
    git -C "$1" -c user.name=Fixture -c user.email=fixture@example.test \
        -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm "$2"
}
for repo in runtime storage; do
    git -C "$work/repos/$repo" init -q
    printf '%s\n' fixture > "$work/repos/$repo/source.txt"
    git -C "$work/repos/$repo" add source.txt
    commit "$work/repos/$repo" baseline
done
runtime=$(git -C "$work/repos/runtime" rev-parse HEAD)
storage=$(git -C "$work/repos/storage" rev-parse HEAD)
{
    printf 'repository\tbranch\trevision\trole\n'
    printf 'runtime\tmain\t%s\tfixture\n' "$runtime"
    printf 'storage\tmain\t%s\tfixture\n' "$storage"
    printf 'not-present\tmain\t%s\tfixture\n' "$storage"
} > "$work/tool/pipeline/upstreams.tsv"

expect() {
    expected=$1
    needle=$2
    shift 2
    status=0
    sh "$work/tool/scripts/preflight.sh" "$work/repos" "$@" > "$work/out" 2>&1 || status=$?
    if [ "$status" -ne "$expected" ] || ! grep -F -- "$needle" "$work/out" >/dev/null; then
        cat "$work/out"
        return 1
    fi
}
expect 0 'PREFLIGHT SELECTED SOURCE MATCH ONLY (2 sources checked); NOT FULL PREFLIGHT' --only storage runtime
if grep -F 'not-present' "$work/out" >/dev/null; then exit 1; fi
expect 1 'PREFLIGHT BLOCKED (3 sources checked)'
grep -Fx 'MISSING not-present' "$work/out"
cp "$work/tool/pipeline/upstreams.tsv" "$work/full-manifest"
grep -v '^not-present' "$work/full-manifest" > "$work/tool/pipeline/upstreams.tsv"
expect 0 'PREFLIGHT SOURCE MATCH ONLY (2 sources checked); NOT BUILD OR QUALIFICATION'
cp "$work/full-manifest" "$work/tool/pipeline/upstreams.tsv"
expect 1 'MISSING not-present' --only not-present
expect 2 'unknown or ambiguous selected repository: run' --only run
expect 2 'duplicate selected repository: runtime' --only runtime runtime
expect 2 'select at least one repository' --only
expect 2 'invalid selected repository' --only '../runtime'
printf '%s\n' dirty >> "$work/repos/runtime/source.txt"
expect 1 'DIRTY runtime' --only runtime
expect 0 'SOURCE_MATCH storage' --only storage
git -C "$work/repos/runtime" add source.txt
commit "$work/repos/runtime" variation
expect 1 'PIN_MISMATCH runtime' --only runtime
printf 'HZ-PREFLIGHT-SELECTION-PASS (11 cases; source identity only)\n'
