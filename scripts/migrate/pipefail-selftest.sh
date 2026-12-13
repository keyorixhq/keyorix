#!/usr/bin/env bash
# scripts/migrate/pipefail-selftest.sh -- self-test of the SIGPIPE rule in the scripts/migrate/*.sh drills
# (PILOT-HYGIENE-TAILS-2; the same rule scripts/drills/selftest.sh enforces for the drills).
#
# No server, no binaries. `<cmd> | grep -q ...` under `set -o pipefail` exits 141 when the output is
# larger than the pipe buffer: grep -q quits at the first match, the left side dies of SIGPIPE and the
# pipeline reports a failure although the pattern was found. The check script then says a healthy
# migration is broken (and, the other way round, a failing left side is hidden behind a match).
#   1. A 600 KB output (far above the 64 KiB pipe buffer) whose match is on the first line: the
#      here-string form the script uses must find it, with and without `cut` in front.
#   2. Guard: no `<anything> | grep -q` (also `grep -E -q`, `grep --quiet`) in any scripts/migrate/*.sh
#      except this file (whose comments name the pattern). Red on a script that still has one, green
#      on the here-string form.
#
# Usage: scripts/migrate/pipefail-selftest.sh [script.sh ...]   (no argument = every scripts/migrate/*.sh;
# exit 0 = all cases green; run by `go test ./internal/statemap` through TestMigrateScripts_NoPipeIntoGrepQ)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ $# -gt 0 ]; then
    TARGETS=("$@")
    LABEL="$*"
else
    TARGETS=()
    for f in "$HERE"/*.sh; do
        [ "$f" = "$HERE/pipefail-selftest.sh" ] || TARGETS+=("$f")
    done
    LABEL="scripts/migrate/*.sh (${#TARGETS[@]} files)"
fi
FAILS=0
check() { # <name> <exit-status-of-the-case> (0 = pass)
    if [ "$2" -eq 0 ]; then echo "PASS: $1"; else echo "FAIL: $1"; FAILS=$((FAILS + 1)); fi
}

# --- 1. large output, match on the first line -------------------------------------------------
big="$(printf 'admin.restore_completed\tx\n'; head -c 600000 /dev/zero | tr '\0' 'x'; echo)"
rc=0
grep -q 'admin.restore_completed' <<<"$big" || rc=1
events="$(cut -f1 <<<"$big")"
grep -qx 'admin.restore_completed' <<<"$events" || rc=1
check "here-string grep -q finds a first-line match in a ${#big}-byte output" "$rc"

# --- 2. no `cmd | grep -q` in the migrate scripts ----------------------------------------------
rc=0
hits="$(grep -nHE '\|[[:space:]]*grep([[:space:]]+-[a-zA-Z]+)*[[:space:]]+(-[a-zA-Z]*q|--quiet)' "${TARGETS[@]}" || true)"
if [ -n "$hits" ]; then
    echo "$hits"
    echo "use: out=\"\$(cmd)\" then grep -q ... <<<\"\$out\" (here-string) instead of cmd | grep -q ..."
    rc=1
fi
check "no 'cmd | grep -q' in $LABEL" "$rc"

if [ "$FAILS" -ne 0 ]; then
    echo "pipefail-selftest: $FAILS case(s) failed" >&2
    exit 1
fi
echo "pipefail-selftest: all cases green"
