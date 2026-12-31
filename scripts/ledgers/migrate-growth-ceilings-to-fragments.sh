#!/bin/bash
# migrate-growth-ceilings-to-fragments.sh — moves every package row of
# scripts/ci/growth-ceilings.tsv into one-row fragments under
# scripts/ci/growth-ceilings.d/ (LEDGER-HOT-FILES-1).
#
# Why: growth-ceilings.tsv was touched by 7 of 184 PRs merged 2026-12-22..12-31,
# the second most edited hand-written shared file. The reader
# (scripts/ci/growth_measure.py load_ceilings, via check-growth-guards.sh) reads
# the flat file PLUS growth-ceilings.d/*.tsv, so a package row can live in either.
#
# What it does:
#   - the header, comment and blank lines and the *default row stay in the flat
#     file (the *default row is not a package and the reader requires it there);
#   - every other row moves, byte for byte, to growth-ceilings.d/<fragment_name(package)>.tsv;
#   - fragment_name: '/' -> '__', '(' ')' '*' dropped, a bare '.' -> '_root'
#     (the rule of scripts/ledgers/migrate-to-fragments.sh).
#
# Safety:
#   - Refuses (exit 1, NOTHING written) on a duplicate package in the flat file,
#     two packages mapping to one fragment name, or an existing fragment with
#     DIFFERENT content than the row it would receive.
#   - Idempotent: an existing fragment with IDENTICAL content is accepted (the
#     flat row is just dropped); a second run finds no rows and does nothing.
#   - Deterministic: output depends only on the input file.
#   - Run it when no open PR edits growth-ceilings.tsv (check
#     `kgh pr list --state open --json number,files`): it rewrites that file.
#
# Usage:
#   scripts/ledgers/migrate-growth-ceilings-to-fragments.sh            # migrate in place
#   scripts/ledgers/migrate-growth-ceilings-to-fragments.sh --dry-run  # print the plan, write nothing
#   LEDGER_ROOT=/some/checkout scripts/ledgers/migrate-growth-ceilings-to-fragments.sh
# Afterwards: scripts/ci/check-growth-guards.sh must print "growth-guards OK" with the
# same row count as before, and `check-growth-guards.sh --ratchet origin/main` must pass.
set -euo pipefail
export LC_ALL=C

ROOT="${LEDGER_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
DRY=false
[ "${1:-}" = "--dry-run" ] && DRY=true

rel=scripts/ci/growth-ceilings.tsv
ledger="$ROOT/$rel"
dir="$ROOT/scripts/ci/growth-ceilings.d"

fragment_name() {
    local k="$1"
    if [ "$k" = "." ]; then echo "_root"; return; fi
    k="${k//\//__}"; k="${k//(/}"; k="${k//)/}"; k="${k//\*/}"
    echo "$k"
}

[ -f "$ledger" ] || { echo "FAIL: $rel not found under $ROOT" >&2; exit 1; }

# data rows = not comment, not blank, not the column header, not the *default row
rows=$(mktemp); trap 'rm -f "$rows"' EXIT
grep -vE '^[[:space:]]*(#|$)|^package'$'\t''|^\*default'$'\t' "$ledger" > "$rows" || true

fail=0
keys=$(cut -f1 "$rows")
dups=$(sort <<<"$keys" | uniq -d | grep . || true)
if [ -n "$dups" ]; then
    echo "FAIL: $rel has duplicate package(s) — resolve by hand first:" >&2; sed 's/^/  /' <<<"$dups" >&2; fail=1
fi
names=$(while IFS= read -r k; do if [ -n "$k" ]; then fragment_name "$k"; fi; done <<<"$keys")
ndups=$(sort <<<"$names" | uniq -d | grep . || true)
if [ -n "$ndups" ]; then
    echo "FAIL: $rel: distinct packages collide on fragment name(s):" >&2; sed 's/^/  /' <<<"$ndups" >&2; fail=1
fi
while IFS= read -r line; do
    [ -z "$line" ] && continue
    key="${line%%$'\t'*}"
    frag="$dir/$(fragment_name "$key").tsv"
    if [ -e "$frag" ] && [ "$(cat "$frag")" != "$line" ]; then
        echo "FAIL: $frag already exists with different content than the row of '$key'" >&2; fail=1
    fi
done < "$rows"
[ "$fail" -eq 0 ] || { echo "nothing written" >&2; exit 1; }

n=$(wc -l < "$rows" | tr -d ' ')
if [ "$n" -eq 0 ]; then
    echo "ok: nothing to migrate ($rel holds no package rows)"
    exit 0
fi
if $DRY; then
    echo "dry run — would move $n row(s) from $rel into scripts/ci/growth-ceilings.d/"
    exit 0
fi

echo "migrating $n row(s): $rel -> scripts/ci/growth-ceilings.d/" >&2
mkdir -p "$dir"
while IFS= read -r line; do
    key="${line%%$'\t'*}"
    printf '%s\n' "$line" > "$dir/$(fragment_name "$key").tsv"
done < "$rows"
tmp=$(mktemp)
grep -E '^[[:space:]]*(#|$)|^package'$'\t''|^\*default'$'\t' "$ledger" > "$tmp" || true
cat "$tmp" > "$ledger"; rm -f "$tmp"
echo "migrated $n row(s): $rel -> scripts/ci/growth-ceilings.d/ (header and *default row stay)"
