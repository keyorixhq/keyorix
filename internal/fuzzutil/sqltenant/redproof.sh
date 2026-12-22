#!/bin/zsh
# Red proof for the SQL tenant oracle: the same probe test runs on the tree (must pass)
# and with a scratch copy of internal/storage/store/local_memberships.go whose
# ListProjectMemberships has lost its project_id predicate (must fail). The scratch copy
# is swapped in with the build overlay; no file in the repo is edited.
#
#   internal/fuzzutil/sqltenant/redproof.sh      # exit 0 only if green is green and red is red
set -eu

[ -r "$HOME/proj/prompts/bin/lib-log.sh" ] && . "$HOME/proj/prompts/bin/lib-log.sh"
(( $+functions[klog_act] )) || klog_act() { :; }

root=$(git rev-parse --show-toplevel)
out=${TMPDIR:-/tmp}/sqltenant-redproof
mkdir -p "$out"
here=$root/internal/fuzzutil/sqltenant
green=$($here/overlay.sh "$out")

src=$root/internal/storage/store/local_memberships.go
mut=$out/local_memberships.mutated.go
awk '!d && /Where\("project_id = \?", projectID\)\./ {d=1; next} {print}' "$src" > "$mut"
if [ "$(diff "$src" "$mut" | grep -c '^<')" != 1 ]; then
  echo "redproof.sh: expected to remove exactly one line from $src; update the mutation" >&2
  exit 1
fi
jq --arg s "$src" --arg d "$mut" '.Replace += {($s): $d}' "$green" > "$out/overlay-red.json"

probe='TestSQLTenantOracle_ProjectMembershipListIsTenantScoped'
run() { # overlay file
  GOFLAGS= KEYORIX_SQLTENANT_ORACLE=report go test -count=1 -overlay="$1" -run "^$probe\$" -v "$root/internal/storage/"
}

echo "== green: the tree as it is"
run "$green" || { echo "redproof.sh: the probe fails on the tree" >&2; exit 1; }
echo "== red: ListProjectMemberships without its project_id predicate"
if run "$out/overlay-red.json"; then
  echo "redproof.sh: the oracle did NOT fire on the mutated copy" >&2
  exit 1
fi
klog_act "sqltenant red proof: green passed, red failed as required" "$out" || true
echo "RED PROOF OK: green on the tree, red on the mutated copy"
