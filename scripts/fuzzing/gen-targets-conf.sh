#!/bin/bash
# gen-targets-conf.sh — builds the flat fuzz target list from the per-target
# source files in scripts/fuzzing/targets.d/, on demand.
#
# targets.d/*.conf is the only committed fuzz target list. The flat
# targets.conf is NOT committed: it was a generated copy for the external rig,
# and every PR that added a target rewrote it, so two such PRs whose targets
# sort next to each other conflicted on it and dropped out of the merge queue.
# The rig tools read targets.d/ directly (crbx-fz --conf scripts/fuzzing/targets.d);
# anyone who still wants the flat file generates it here, and the result is
# gitignored.
#
# Usage:
#   scripts/fuzzing/gen-targets-conf.sh          # write scripts/fuzzing/targets.conf (gitignored)
#   scripts/fuzzing/gen-targets-conf.sh --stdout # print the flat list instead
#   scripts/fuzzing/gen-targets-conf.sh --check  # exit 1 if targets.conf is committed again
set -euo pipefail
# Byte-order glob expansion: the output must be identical on macOS and the
# Linux CI runner regardless of either machine's locale collation.
export LC_ALL=C

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TARGETS_D="$REPO_ROOT/scripts/fuzzing/targets.d"
OUT="$REPO_ROOT/scripts/fuzzing/targets.conf"
HEADER="$REPO_ROOT/scripts/fuzzing/targets.d/HEADER.txt"
confs=("$TARGETS_D"/*.conf)

if [ "${1:-}" = "--check" ]; then
    # The guard that keeps the conflict hotspot from coming back: a tracked
    # targets.conf (in the index or in HEAD) fails, whatever its content.
    if git -C "$REPO_ROOT" ls-files --error-unmatch scripts/fuzzing/targets.conf >/dev/null 2>&1; then
        echo "FAIL: scripts/fuzzing/targets.conf is tracked by git — it is generated and must not be committed (every target PR rewrote it and conflicted). Fix: git rm --cached scripts/fuzzing/targets.conf; targets.d/ is the source of truth." >&2
        exit 1
    fi
    echo "ok: scripts/fuzzing/targets.conf is not committed; targets.d/ (${#confs[@]} target file(s)) is the fuzz target list"
    exit 0
fi

build() {
    cat "$HEADER"
    echo
    local first=1 f
    for f in "${confs[@]}"; do
        if [ "$first" -eq 0 ]; then
            echo
        fi
        first=0
        cat "$f"
    done
}

case "${1:-}" in
    --stdout) build ;;
    "")
        tmp=$(mktemp)
        trap 'rm -f "$tmp"' EXIT
        build > "$tmp"
        cp "$tmp" "$OUT"
        echo "wrote $OUT from ${#confs[@]} target file(s) (gitignored, not committed)"
        ;;
    *) echo "usage: $0 [--check | --stdout]" >&2; exit 2 ;;
esac
