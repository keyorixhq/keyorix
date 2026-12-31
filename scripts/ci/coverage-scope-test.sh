#!/usr/bin/env bash
# scripts/ci/coverage-scope-test.sh -- calibration for coverage-scope.sh (COV-SCOPE-1),
# both directions: a block lands in the right half of the split, a package no shipped
# binary links never reaches the shipped half (so tooling cannot lower the floor), a
# shipped package is never dropped into the other half (so a real regression cannot hide
# there), and a broken shipped list exits 2 instead of passing the floor for the wrong
# reason. The last cases read the real tree through go list.
#
# Usage: scripts/ci/coverage-scope-test.sh   (from anywhere)
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
script="$here/coverage-scope.sh"
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pass=0
fail=0

ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; }
expect() { # expect NAME CONDITION-EXIT-CODE
  if [ "$2" -eq 0 ]; then ok "$1"; else bad "$1"; fi
}

M=github.com/keyorixhq/keyorix
cat > "$work/profile.out" <<EOF
mode: atomic
$M/server/handler.go:10.2,12.3 2 1
$M/server/handler.go:14.2,15.3 1 0
$M/internal/core/storage/errors.go:5.1,6.2 1 1
$M/internal/fuzzutil/zapscenario/scenario.go:3.1,9.2 6 0
$M/scripts/ci/tool.go:1.1,2.2 1 1
$M/main.go:1.1,2.2 1 1
$M/serverx/other.go:1.1,2.2 1 1
EOF
printf '%s\n' server internal/core/storage . > "$work/shipped.txt"

"$script" split "$work/profile.out" "$work/shipped.txt" "$work/s.out" "$work/o.out"

expect "shipped half keeps the mode line" "$(head -1 "$work/s.out" | grep -qx 'mode: atomic'; echo $?)"
expect "other half keeps the mode line" "$(head -1 "$work/o.out" | grep -qx 'mode: atomic'; echo $?)"
expect "both blocks of a shipped package go to shipped" "$([ "$(grep -c '/server/handler.go' "$work/s.out")" -eq 2 ]; echo $?)"
expect "a shipped package with no coverage still counts (its 0-count block is shipped)" "$(grep -q 'handler.go:14.2,15.3 1 0' "$work/s.out"; echo $?)"
expect "internal/core/storage is shipped" "$(grep -q 'core/storage/errors.go' "$work/s.out"; echo $?)"
expect "the root package is matched by '.'" "$(grep -q '/main.go' "$work/s.out"; echo $?)"
expect "fuzz tooling never reaches the shipped half" "$(! grep -q 'fuzzutil' "$work/s.out"; echo $?)"
expect "scripts never reach the shipped half" "$(! grep -q 'scripts/ci' "$work/s.out"; echo $?)"
expect "a package whose name merely starts with a shipped one is not shipped" "$(! grep -q 'serverx' "$work/s.out"; echo $?)"
expect "tooling lands in the other half" "$(grep -q 'fuzzutil/zapscenario' "$work/o.out" && grep -q 'scripts/ci/tool.go' "$work/o.out" && grep -q 'serverx' "$work/o.out"; echo $?)"
expect "no block is in both halves, none is lost" "$([ "$(( $(wc -l < "$work/s.out") + $(wc -l < "$work/o.out") ))" -eq $(( $(wc -l < "$work/profile.out") + 1 )) ]; echo $?)"

: > "$work/empty.txt"
rc=0; "$script" split "$work/profile.out" "$work/empty.txt" "$work/s2.out" "$work/o2.out" 2> /dev/null || rc=$?
expect "an empty shipped list exits 2 (never everything-is-other)" "$([ "$rc" -eq 2 ]; echo $?)"
rc=0; "$script" bogus 2> /dev/null || rc=$?
expect "an unknown command exits 2" "$([ "$rc" -eq 2 ]; echo $?)"

# The real tree.
if command -v go > /dev/null 2>&1 && [ -f "$root/go.mod" ]; then
  list=$(cd "$root" && "$script" shipped-packages)
  # Here-strings, not `printf | grep -q`: grep -q exits at its first match, the
  # printf of a long list then dies of SIGPIPE and pipefail reports 141.
  expect "real tree: server is shipped" "$(grep -qx 'server' <<< "$list"; echo $?)"
  expect "real tree: internal/core/storage is shipped" "$(grep -qx 'internal/core/storage' <<< "$list"; echo $?)"
  expect "real tree: a test fake is not shipped" "$(! grep -qx 'internal/dynamic/dynamictest' <<< "$list"; echo $?)"
  expect "real tree: the CI scripts are not shipped" "$(! grep -q '^scripts/' <<< "$list"; echo $?)"
  expect "real tree: fuzz tooling is not shipped" "$(! grep -q '^internal/fuzzutil' <<< "$list"; echo $?)"
else
  echo "skip real-tree cases: go or go.mod not available"
fi

echo "coverage-scope-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
