#!/bin/sh
# Read-only preflight; no downloads, builds, network or deployment.
set -eu
if [ "$#" -lt 1 ]; then
    echo "usage: sh scripts/preflight.sh /absolute/checkouts [--only REPOSITORY ...]" >&2
    exit 2
fi
case "$1" in /*) ;; *) echo "absolute checkout root required" >&2; exit 2;; esac
root=$(cd "$1" && pwd -P)
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
manifest="$here/pipeline/upstreams.tsv"
shift
selected=' '
if [ "$#" -ne 0 ]; then
    [ "$1" = --only ] || { echo "expected --only" >&2; exit 2; }
    shift
    [ "$#" -gt 0 ] || { echo "select at least one repository" >&2; exit 2; }
    for wanted do
        case "$wanted" in ''|*[!a-z0-9-]*) echo "invalid selected repository" >&2; exit 2;; esac
        case "$selected" in *" $wanted "*) echo "duplicate selected repository: $wanted" >&2; exit 2;; esac
        if ! awk -F '\t' -v wanted="$wanted" 'NR > 1 && $1 == wanted { n++ } END { exit n != 1 }' "$manifest"; then
            echo "unknown or ambiguous selected repository: $wanted" >&2
            exit 2
        fi
        selected="$selected$wanted "
    done
fi
tab=$(printf '\t')
failed=0
count=0
while IFS="$tab" read -r name branch revision role; do
    [ "$name" = repository ] && continue
    case "$name" in ''|*[!a-z0-9-]*) echo "invalid repository name" >&2; exit 2;; esac
    case "$revision" in ''|*[!0-9a-f]*) echo "invalid revision for $name" >&2; exit 2;; esac
    [ "$(printf %s "$revision" | wc -c | tr -d ' ')" -eq 40 ] || exit 2
    if [ "$selected" != ' ' ]; then
        case "$selected" in *" $name "*) ;; *) continue;; esac
    fi
    count=$((count+1))
    dir="$root/$name"
    if [ ! -d "$dir" ] || [ -L "$dir" ]; then echo "MISSING $name"; failed=1; continue; fi
    top=$(git -C "$dir" rev-parse --show-toplevel 2>/dev/null) || { echo "NOT_GIT $name"; failed=1; continue; }
    if [ "$top" != "$dir" ]; then echo "WRONG_ROOT $name"; failed=1; continue; fi
    head=$(git -C "$dir" rev-parse HEAD 2>/dev/null) || { echo "NO_HEAD $name"; failed=1; continue; }
    if [ "$head" != "$revision" ]; then echo "PIN_MISMATCH $name expected=$revision actual=$head"; failed=1; continue; fi
    state=$(git -C "$dir" status --porcelain --untracked-files=normal) || { echo "STATUS_FAILED $name"; failed=1; continue; }
    if [ -n "$state" ]; then echo "DIRTY $name"; failed=1; continue; fi
    echo "SOURCE_MATCH $name $revision"
done < "$manifest"
[ "$count" -gt 0 ] || exit 2
if [ "$failed" -ne 0 ]; then echo "PREFLIGHT BLOCKED ($count sources checked)"; exit 1; fi
if [ "$selected" != ' ' ]; then
    echo "PREFLIGHT SELECTED SOURCE MATCH ONLY ($count sources checked); NOT FULL PREFLIGHT, BUILD OR QUALIFICATION"
    exit 0
fi
echo "PREFLIGHT SOURCE MATCH ONLY ($count sources checked); NOT BUILD OR QUALIFICATION"
