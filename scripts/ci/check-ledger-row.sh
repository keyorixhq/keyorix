#!/usr/bin/env bash
# Checks that a fix PR carries the ledger row reviews keep sending back
# (LEDGER-ROW-LINT-1; 6 of 74 recent CHANGES reviews: #4635 #4613 #4661 #4779 #5024 #5041).
# CLAUDE.md "Closing a security fix": a fix adds docs/security-closures.d/<claim_id>.tsv.
#
#   PR_TITLE=... scripts/ci/check-ledger-row.sh [BASE [HEAD]]   # default origin/main HEAD
#   scripts/ci/check-ledger-row.sh --self-test
#
# "Fix PR" is decided by check-bug-origin-block.sh --is-fix (same title test, one definition),
# minus fix PRs that cannot close a security claim: scope ci, build, deps, docs, main,
# ci-flakes, or a "[fix-main]" title.
#
# Checks on a fix PR (diff of HEAD against the merge base with BASE):
#   1. a closure row: the PR adds or edits a docs/security-closures.d/*.tsv, OR a test the PR
#      adds (a new `func Test...`/`func Fuzz...` line in a _test.go file) is already named in
#      column 3 (proving test) of a row at HEAD. Otherwise the message names the missing row.
#   2. an invariant fragment: the PR appends a `- **INV-...**` bullet to a package INVARIANTS.md
#      instead of a <pkg>/INVARIANTS.d/ fragment (CLAUDE.md, "New invariants go in ...d/").
# The third item, the Bug origin block, stays in check-bug-origin-block.sh.
#
# Env: PR_TITLE (required). KEYORIX_LEDGER_ROW_ENFORCE=1 makes a finding exit 1; unset it is
# warn-only (prints ::warning::, exits 0). Flip with one line in the CI step.
#
# Does NOT check: that the row's test exists or passes (check-closures.sh does), that the row
# is true, that a title-less fix (a "test(...)" PR that fixes something, e.g. #4661) is a fix,
# or whether an edited INVARIANTS.md line changes an invariant (only an appended new bullet).
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bug_origin="$here/check-bug-origin-block.sh"
CLOSURES_DIR="docs/security-closures.d"
SKIP_SCOPE_RE='^fix\((ci|build|deps|docs|main|ci-flakes)\):'

is_closure_candidate() { # title -> 0 when the title is a fix PR that could close a security claim
  local t="$1"
  PR_TITLE="$t" "$bug_origin" --is-fix || return 1
  [[ "$t" =~ $SKIP_SCOPE_RE ]] && return 1
  [[ "$t" == *"[fix-main]"* ]] && return 1
  return 0
}

added_tests() { # base head -> names of Test/Fuzz funcs added in _test.go files
  git diff -U0 --no-renames "$1...$2" -- '*_test.go' |
    sed -n -E 's/^\+func ((Test|Fuzz)[A-Za-z0-9_]*)\(.*/\1/p'
}

row_tests_at() { # head -> every proving test (column 3) in the fragments at HEAD
  git grep -h -e '' "$1" -- "$CLOSURES_DIR/*.tsv" 2>/dev/null | awk -F'\t' '!/^#/ && NF >= 3 { n = split($3, a, ","); for (i = 1; i <= n; i++) print a[i] }'
}

scan() { # base head title
  local base="$1" head="$2" title="$3" rows msgs=() t found=""
  if ! git rev-parse --verify -q "$base^{commit}" >/dev/null || ! git rev-parse --verify -q "$head^{commit}" >/dev/null; then
    echo "check-ledger-row: SKIPPED, cannot resolve $base or $head (git fetch origin main); no check was done" >&2
    return 0
  fi
  if ! git merge-base "$base" "$head" >/dev/null 2>&1; then
    echo "check-ledger-row: SKIPPED, $base and $head share no history (use fetch-depth 0); no check was done" >&2
    return 0
  fi
  if ! is_closure_candidate "$title"; then
    echo "check-ledger-row: not a security fix PR (title: \"$title\"), nothing to check"
    return 0
  fi
  rows="$(git diff --name-only --no-renames --diff-filter=AM "$base...$head" -- "$CLOSURES_DIR/*.tsv")"
  if [ -z "$rows" ]; then
    local tests
    tests="$(added_tests "$base" "$head")"
    if [ -n "$tests" ]; then
      local known
      known="$(row_tests_at "$head")"
      for t in $tests; do
        if grep -qxF "$t" <<<"$known"; then found="$t"; break; fi
      done
    fi
    if [ -n "$found" ]; then
      echo "check-ledger-row: OK, no new row but the added test $found is already named by a $CLOSURES_DIR row"
    else
      msgs+=("fix PR adds no $CLOSURES_DIR/<claim_id>.tsv row and no test it adds is named by an existing row (added tests: $(tr '\n' ' ' <<<"$tests" | sed 's/ *$//;s/^$/none/'))")
    fi
  else
    echo "check-ledger-row: OK, closure row: $(tr '\n' ' ' <<<"$rows")"
  fi
  local appended
  appended="$(git diff -U0 --no-renames "$base...$head" -- '*/INVARIANTS.md' ':!docs/INVARIANTS.md' | grep -cE '^\+- \*\*INV-' || true)"
  if [ "${appended:-0}" -gt 0 ]; then
    msgs+=("fix PR appends $appended invariant bullet(s) to a package INVARIANTS.md; new invariants go in <pkg>/INVARIANTS.d/INV-<PKG>-<slug>.md")
  fi
  [ "${#msgs[@]}" -gt 0 ] || return 0
  local m rc=0
  for m in "${msgs[@]}"; do
    if [ "${KEYORIX_LEDGER_ROW_ENFORCE:-0}" = 1 ]; then
      echo "::error::check-ledger-row: $m (CLAUDE.md, Closing a security fix)"
      rc=1
    else
      echo "::warning::check-ledger-row (warn-only; KEYORIX_LEDGER_ROW_ENFORCE=1 makes it fail): $m (CLAUDE.md, Closing a security fix)"
    fi
  done
  return "$rc"
}

self_test() {
  local d fail=0 out rc self
  self="$here/$(basename "${BASH_SOURCE[0]}")"
  d="$(mktemp -d)" || { echo "self-test: mktemp failed" >&2; exit 1; }
  (
    set -e
    cd "$d"
    git init -q -b main .
    g() { git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }
    mkdir -p docs/security-closures.d pkg
    printf 'old-claim\t./pkg\tTestOldClaim\tdefault-ci\tabc\t-\tn\n' >docs/security-closures.d/old-claim.tsv
    printf 'package pkg\nfunc TestOldClaim(t *testing.T) {}\n' >pkg/old_test.go
    echo base >README.md
    g add -A && g commit -q -m base
    g checkout -q -b norow main
    printf 'package pkg\nfunc TestNewFix(t *testing.T) {}\n' >pkg/new_test.go
    g add -A && g commit -q -m norow
    g checkout -q -b withrow main
    printf 'package pkg\nfunc TestNewFix(t *testing.T) {}\n' >pkg/new_test.go
    printf 'new-claim\t./pkg\tTestNewFix\tdefault-ci\tabc\t-\tn\n' >docs/security-closures.d/new-claim.tsv
    g add -A && g commit -q -m withrow
    g checkout -q -b named main
    printf 'package pkg\nfunc TestOldClaim(t *testing.T) {}\n' >pkg/other_test.go
    g add -A && g commit -q -m named
    g checkout -q -b invbullet main
    mkdir -p pkg && printf '# inv\n- **INV-PKG-01** x\n' >pkg/INVARIANTS.md
    printf 'new-claim\t./pkg\tTestNewFix\tdefault-ci\tabc\t-\tn\n' >docs/security-closures.d/new-claim.tsv
    g add -A && g commit -q -m invbullet
  ) >/dev/null 2>&1 || { echo "self-test: fixture setup failed" >&2; rm -rf "$d"; exit 1; }
  run() { # branch title [env...]
    local br="$1" t="$2"
    shift 2
    out="$(cd "$d" && git checkout -q "$br" && env "$@" PR_TITLE="$t" "$self" main HEAD 2>&1)"
    rc=$?
  }
  run norow "fix(core): x"
  { [ "$rc" = 0 ] && grep -q '^::warning::.*no docs/security-closures.d/<claim_id>.tsv row.*TestNewFix' <<<"$out"; } || { echo "SELF-TEST FAIL: fix PR without a row must warn naming the row and the test (rc=$rc): $out" >&2; fail=1; }
  run norow "fix(core): x" KEYORIX_LEDGER_ROW_ENFORCE=1
  { [ "$rc" = 1 ] && grep -q '^::error::' <<<"$out"; } || { echo "SELF-TEST FAIL: enforced missing row must exit 1 (rc=$rc): $out" >&2; fail=1; }
  run withrow "fix(security): x" KEYORIX_LEDGER_ROW_ENFORCE=1
  { [ "$rc" = 0 ] && grep -q '^check-ledger-row: OK, closure row' <<<"$out"; } || { echo "SELF-TEST FAIL: a PR with a row must pass (rc=$rc): $out" >&2; fail=1; }
  run named "fix: x" KEYORIX_LEDGER_ROW_ENFORCE=1
  { [ "$rc" = 0 ] && grep -q 'already named' <<<"$out"; } || { echo "SELF-TEST FAIL: an added test named by an existing row must pass (rc=$rc): $out" >&2; fail=1; }
  run norow "feat(core): x" KEYORIX_LEDGER_ROW_ENFORCE=1
  { [ "$rc" = 0 ] && grep -q 'nothing to check' <<<"$out"; } || { echo "SELF-TEST FAIL: a non-fix PR needs no row (rc=$rc): $out" >&2; fail=1; }
  run norow "fix(ci): [fix-main] x" KEYORIX_LEDGER_ROW_ENFORCE=1
  { [ "$rc" = 0 ] && grep -q 'nothing to check' <<<"$out"; } || { echo "SELF-TEST FAIL: fix(ci) needs no row (rc=$rc): $out" >&2; fail=1; }
  run invbullet "fix(core): x"
  { [ "$rc" = 0 ] && grep -q '^::warning::.*appends 1 invariant bullet' <<<"$out"; } || { echo "SELF-TEST FAIL: appended INV bullet must warn (rc=$rc): $out" >&2; fail=1; }
  out="$(cd "$d" && PR_TITLE='fix: x' "$self" nosuchref HEAD 2>&1)"
  grep -q SKIPPED <<<"$out" || { echo "SELF-TEST FAIL: unresolvable base must say SKIPPED: $out" >&2; fail=1; }
  rm -rf "$d"
  [ "$fail" = 0 ] && echo "check-ledger-row self-test OK: a fix PR without a row warns (exit 1 enforced) naming the row; a row, or an added test named by an existing row, passes; non-fix and fix(ci) PRs are skipped; an appended INVARIANTS.md bullet warns"
  exit "$fail"
}

case "${1:-}" in
  --self-test) self_test ;;
  -h | --help) sed -n '2,26p' "$0"; exit 0 ;;
  *)
    : "${PR_TITLE:?PR_TITLE must be set}"
    scan "${1:-origin/main}" "${2:-HEAD}" "$PR_TITLE"
    exit $?
    ;;
esac
