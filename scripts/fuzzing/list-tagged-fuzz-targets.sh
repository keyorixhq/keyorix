#!/bin/bash
# list-tagged-fuzz-targets.sh — `go test -list '^Fuzz'` output for the
# packages of the build-tag-gated targets declared in scripts/fuzzing/targets.d.
#
# A targets.d file whose Fuzz function exists only under a build tag carries a
# `# fuzz-tags: <tag>[,<tag>]` comment line (see targets.d/HEADER.txt). A plain
# `go test -list` cannot see such a function, so the fuzz-targets CI job's
# "declared vs real" comparison would report the entry as stale. This script
# lists, for every distinct (tag set, package) pair declared that way, the
# package compiled with `-tags <tag set>`; the CI job feeds the output to the
# same parser as its untagged passes and de-duplicates with `sort -u`.
#
# Only the declaring packages are listed, not ./... under the tag: the
# untagged comparison is unchanged, and an undeclared tag-gated function
# elsewhere stays the business of scripts/fuzzing/targetgap (its test fails on
# a Fuzz function that is neither listed nor allow-listed).
#
# A package directory that does not exist is skipped (logged on stderr), so its
# entry stays absent from the real list and the CI job reports it as stale. A
# package that does not compile under its tags fails this script (and the job).
# A package inside the operator/cli/migrate/fuzzkit module is listed from that
# module's root with GOWORK=off, like the job's untagged passes.
#
# Stdout carries only `go test -list` output (the CI parser reads it); progress
# and skips go to stderr.
#
# Usage: scripts/fuzzing/list-tagged-fuzz-targets.sh [targets.d dir]
set -euo pipefail
export LC_ALL=C

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TARGETS_D="${1:-$REPO_ROOT/scripts/fuzzing/targets.d}"

# "<tags>\t<pkg dir>" per declared tagged entry, normalised like
# targetgap.ReadList (all whitespace removed from the tag list).
pairs=$(
    for f in "$TARGETS_D"/*.conf; do
        awk '
            /^[[:space:]]*# fuzz-tags:/ {
                t = $0; sub(/^[[:space:]]*# fuzz-tags:/, "", t); gsub(/[[:space:]]/, "", t)
                tags = t; next
            }
            /^[[:space:]]*(#|$)/ { next }
            { split($0, p, "|"); gsub(/[[:space:]]/, "", p[1]); dirs[++n] = p[1] }
            END { if (tags != "") for (i = 1; i <= n; i++) print tags "\t" dirs[i] }
        ' "$f"
    done | sort -u
)

if [ -z "$pairs" ]; then
    echo "list-tagged-fuzz-targets: no '# fuzz-tags:' entries in $TARGETS_D, nothing to list" >&2
    exit 0
fi

while IFS=$'\t' read -r tags dir; do
    if [ ! -d "$REPO_ROOT/$dir" ]; then
        echo "list-tagged-fuzz-targets: skip $dir (-tags $tags): directory does not exist, its entry will be reported as stale" >&2
        continue
    fi
    # Nearest enclosing go.mod decides the module (root, or a submodule that is
    # not in go.work).
    mod="$dir"
    while [ "$mod" != "." ] && [ ! -f "$REPO_ROOT/$mod/go.mod" ]; do
        mod=$(dirname "$mod")
    done
    echo "list-tagged-fuzz-targets: go test -tags $tags -list '^Fuzz' ./$dir (module ${mod})" >&2
    if [ "$mod" = "." ]; then
        (cd "$REPO_ROOT" && go test -tags "$tags" -list '^Fuzz' "./$dir")
    elif [ "$mod" = "$dir" ]; then
        (cd "$REPO_ROOT/$mod" && GOWORK=off go test -tags "$tags" -list '^Fuzz' .)
    else
        (cd "$REPO_ROOT/$mod" && GOWORK=off go test -tags "$tags" -list '^Fuzz' "./${dir#"$mod"/}")
    fi
done <<< "$pairs"
echo "list-tagged-fuzz-targets: done" >&2
