#!/usr/bin/env bash
# scripts/ci/run-enforce-guards.sh CHANGED_LIST -- the report-only guards a pull
# request touched, run in enforce mode on the PR's own tree (GUARD-ENFORCE-CI-1).
#
# Why: a guard listed in docs/guard-rollout.d is report-only on pull_request runs
# (KEYORIX_GUARD_ROLLOUT=report-only, docs/guard-rollout-contract.md rule 2), so a
# PR that adds or widens such a guard can be red under enforce on its OWN head and
# still show green. Measured on 45 merged PRs (reports/PLANT-1/enforce-run.tsv):
# enforce went red on the 2 PRs whose guard a reviewer had already flagged, and on
# none of the clean ones. The nightly and main push run enforce anyway; this moves
# the same verdict to the PR that causes it.
#
# Enforce only changes the outcome of a guard that has a row; an unlisted guard is
# already blocking in repo-guards. So the plan is small and exact:
#   a package is TOUCHED when CHANGED_LIST holds an existing guard-like *_test.go
#   file in it (name has "guard", or it uses guardrules.Rollout or scans source:
#   the run-guards.sh definition), or a *_test.go file that defines no
#   Test/Fuzz/Benchmark/Example (guard support: a helper or a register...() entry
#   file; a widened guard often changes one of these, not the Test func itself),
#   or a DELETED *_test.go file whose directory still exists (a dropped exemption
#   entry or helper can turn the guard red), or a docs/guard-rollout.d/<Test>.tsv
#   row (its package is the row's column 2);
#   the plan is every row whose package is touched, one go test per module.
# Not selected, on purpose: a PR that only changes production code a listed guard
# scans (the contract keeps that report-only on a PR, so a new guard cannot stop
# an unrelated PR), a plain test file that defines tests, and a deleted row (the
# guard is blocking everywhere).
#
# Each planned test must actually run: a renamed or deleted test is "no tests to
# run" for go test, which exits 0, so the log is checked for a --- PASS/FAIL/SKIP
# line per test.
#
# Rollout of this check itself (ENFORCE_PR_GUARDS_MODE):
#   report (default)  print WOULD FAIL for each red guard, exit 0
#   block             exit 1 on a red or missing guard
# Run from the repository root. cli/ is its own module: its guards run with
# GOWORK=off from cli/, as in run-guards.sh.
#
# Usage: scripts/ci/run-enforce-guards.sh [--plan] CHANGED_LIST   (one path per line)
#        scripts/ci/run-enforce-guards.sh --self-test
#   --plan  print the plan (module, package, tests) and exit, no go test
# Exit: 0 green, report mode, or nothing planned; 1 block mode and a guard is red;
#       2 usage or setup error.
set -euo pipefail

GUARD_LIKE='guardrules\.Rollout\(|"go/(parser|ast|packages)"|WalkDir\(|filepath\.Walk\('

say() { echo "run-enforce-guards: $*"; }

# Rows at HEAD, one "test<TAB>package" per line. A malformed fragment is skipped
# loudly; TestGuardRollout_RowsNameAReportingGuard is what fails the PR for it.
rollout_rows() {
  local f row
  for f in docs/guard-rollout.d/*.tsv; do
    [ -f "$f" ] || continue
    row=$(grep -vE '^[[:space:]]*(#|$)' "$f" || true)
    if [ "$(printf '%s\n' "$row" | awk -F'\t' 'NF==4 && $1 != "" && $2 != "" {n++} END {print n+0}')" -ne 1 ]; then
      say "skip $f: not exactly one 4-column row" >&2
      continue
    fi
    printf '%s\n' "$row" | awk -F'\t' '{print $1 "\t" $2}'
  done
}

# touched_dirs LIST: the package directories the change touches (see header).
touched_dirs() {
  local p t pkg
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    case "$p" in
    docs/guard-rollout.d/README.md) ;;
    docs/guard-rollout.d/*.tsv)
      if [ ! -f "$p" ]; then
        say "skip $p: row deleted, the guard is blocking everywhere" >&2
        continue
      fi
      t=$(basename "$p" .tsv)
      pkg=$(awk -F'\t' -v t="$t" '$1 == t {print $2}' <(rollout_rows))
      if [ -n "$pkg" ]; then echo "$pkg"; fi
      ;;
    *_test.go)
      # A deleted file may be an exemption entry or a helper a guard reads, so
      # the package's guards run while the package still exists.
      if [ ! -f "$p" ]; then
        if [ -d "$(dirname "$p")" ]; then
          say "deleted $p: its package's guards run (an exemption or helper may be gone)" >&2
          dirname "$p"
        fi
        continue
      fi
      # guard-like: named guard, reports through guardrules.Rollout, or scans
      # source (run-guards.sh's definition); or guard support: a file that
      # defines no Test/Fuzz/Benchmark/Example (a helper or a register...()
      # entry file). A fuzz or behaviour test file in the same package defines
      # one, so it does not pull the guard's package into the run.
      case "$(basename "$p")" in
      *guard*) dirname "$p" ;;
      *) if grep -qE "$GUARD_LIKE" "$p" || ! grep -qE '^func (Test|Fuzz|Benchmark|Example)' "$p"; then dirname "$p"; fi ;;
      esac
      ;;
    esac
  done <"$1" | sort -u
}

# module_of DIR: the directory of the go.mod that owns DIR.
module_of() {
  local m=$1
  while [ "$m" != "." ] && [ ! -f "$m/go.mod" ]; do m=$(dirname "$m"); done
  echo "$m"
}

# plan LIST: "module<TAB>package<TAB>test-regex" per module+package.
plan() {
  local dirs rows
  dirs=$(mktemp "${TMPDIR:-/tmp}/reg-dirs.XXXXXX")
  rows=$(mktemp "${TMPDIR:-/tmp}/reg-rows.XXXXXX")
  touched_dirs "$1" >"$dirs"
  rollout_rows >"$rows"
  awk -F'\t' 'NR == FNR {d[$1] = 1; next} ($2 in d) {print $2 "\t" $1}' "$dirs" "$rows" | sort -u |
    awk -F'\t' '{t[$1] = t[$1] (t[$1] == "" ? "" : "|") $2} END {for (p in t) print p "\t" t[p]}' | sort |
    while IFS=$'\t' read -r pkg names; do
      if [ ! -d "$pkg" ]; then
        say "skip $pkg: a row names a directory that does not exist" >&2
        continue
      fi
      m=$(module_of "$pkg")
      rel=$pkg
      [ "$m" != "." ] && rel=${pkg#"$m"/}
      printf '%s\t./%s\t^(%s)$\n' "$m" "$rel" "$names"
    done
  rm -f "$dirs" "$rows"
}

# run_plan PLAN_FILE: go test each line in enforce; print the failing lines.
run_plan() {
  local mod pkg rx gw log names t miss red=0 goflags=${GOFLAGS:-}
  log=$(mktemp "${TMPDIR:-/tmp}/reg-log.XXXXXX")
  while IFS=$'\t' read -r mod pkg rx; do
    gw=${GOWORK:-}
    [ "$mod" != "." ] && gw=off
    say "[$mod] KEYORIX_GUARD_ROLLOUT=enforce go test -run '$rx' $pkg"
    rc=0
    (cd "$mod" && GOWORK=$gw KEYORIX_GUARD_ROLLOUT=enforce GOFLAGS="${goflags//-trimpath/}" go test -count=1 -v -timeout 1200s -run "$rx" "$pkg") >"$log" 2>&1 || rc=$?
    names=${rx#^(}
    names=${names%)\$}
    miss=""
    for t in ${names//|/ }; do
      grep -qE -- "^[[:space:]]*--- (PASS|FAIL|SKIP): $t " "$log" || miss="$miss $t"
    done
    if [ "$rc" -ne 0 ] || [ -n "$miss" ]; then
      red=1
      grep -E -- '^[[:space:]]*--- (FAIL|SKIP)|_test\.go:[0-9]+|^FAIL|panic:' "$log" | grep -v 'guard rollout:' | head -n 20 || true
      [ -n "$miss" ] && say "did not run in $pkg (renamed or deleted?):$miss"
      say "RED in enforce: $pkg (go test exit $rc)"
    else
      grep -E -- '^[[:space:]]*--- SKIP' "$log" | head -n 5 | sed 's/^/run-enforce-guards: skip: /' || true
      say "green in enforce: $pkg"
    fi
  done <"$1"
  rm -f "$log"
  return "$red"
}

self_test() {
  local d fails=0 got
  d=$(mktemp -d "${TMPDIR:-/tmp}/reg-selftest.XXXXXX")
  trap 'rm -rf "$d"' RETURN
  mkdir -p "$d/docs/guard-rollout.d" "$d/a" "$d/b" "$d/cli/cmd"
  printf 'module x\n' >"$d/go.mod"
  printf 'module x/cli\n' >"$d/cli/go.mod"
  printf 'TestOne\ta\t#1\treason\n' >"$d/docs/guard-rollout.d/TestOne.tsv"
  printf 'TestTwo\tb\t#2\treason\n' >"$d/docs/guard-rollout.d/TestTwo.tsv"
  printf 'TestCli\tcli/cmd\t#3\treason\n' >"$d/docs/guard-rollout.d/TestCli.tsv"
  printf 'TestBad\tb\n' >"$d/docs/guard-rollout.d/TestBad.tsv"
  printf '# readme\n' >"$d/docs/guard-rollout.d/README.md"
  printf 'import "go/ast"\n' >"$d/a/helper_test.go" && printf 'package a\nfunc TestPlain(t *testing.T) {}\n' >"$d/a/plain_test.go" && : >"$d/a/prod.go" && : >"$d/cli/cmd/x_guard_test.go"
  printf 'package a\nfunc init() { register("x") }\n' >"$d/a/entry_test.go"
  check() { # check <name> <want-regex> <changed paths...>
    local name=$1 want=$2
    shift 2
    printf '%s\n' "$@" >"$d/list.txt"
    got=$(cd "$d" && "$BASH" "$SELF" --plan list.txt 2>/dev/null | tr '\t\n' ' /')
    if grep -Eq -- "$want" <<<"$got"; then echo "ok   $name"; else echo "FAIL $name: got [$got]"; fails=$((fails + 1)); fi
  }
  check "helper test file in a listed package selects its row" '^\. ./a \^\(TestOne\)\$/$' a/helper_test.go
  check "plain (non-guard) test file in a listed package selects nothing" '^$' a/plain_test.go
  check "registry entry file selects its row" '^\. ./a \^\(TestOne\)\$/$' a/entry_test.go
  check "deleted test file in a listed package selects its row" '^\. ./a \^\(TestOne\)\$/$' a/gone_test.go
  check "deleted test file in a missing directory selects nothing" '^$' nodir/gone_test.go
  check "production file alone selects nothing" '^$' a/prod.go
  check "row file selects its package" '^\. ./b \^\(TestTwo\)\$/$' docs/guard-rollout.d/TestTwo.tsv
  check "deleted row selects nothing" '^$' docs/guard-rollout.d/TestGone.tsv
  check "cli test file runs in the cli module" '^cli ./cmd \^\(TestCli\)\$/$' cli/cmd/x_guard_test.go
  check "README and malformed row select nothing" '^$' docs/guard-rollout.d/README.md docs/guard-rollout.d/TestBad.tsv
  check "two packages, two lines" '^\. ./a .*/\. ./b .*/$' a/helper_test.go docs/guard-rollout.d/TestTwo.tsv
  # mode: block fails and report passes on a missing test; fake go reports nothing.
  mkdir -p "$d/gobin"
  printf '#!/bin/sh\nexit 0\n' >"$d/gobin/go"
  chmod +x "$d/gobin/go"
  printf 'a/helper_test.go\n' >"$d/list.txt"
  rc=0
  (cd "$d" && PATH="$d/gobin:$PATH" ENFORCE_PR_GUARDS_MODE=block "$BASH" "$SELF" list.txt >"$d/out.txt" 2>&1) || rc=$?
  if [ "$rc" -eq 1 ] && grep -q 'did not run in ./a' "$d/out.txt"; then echo "ok   block mode: a test that did not run is red"; else echo "FAIL block mode rc=$rc: $(tail -n 3 "$d/out.txt")"; fails=$((fails + 1)); fi
  rc=0
  (cd "$d" && PATH="$d/gobin:$PATH" "$BASH" "$SELF" list.txt >"$d/out.txt" 2>&1) || rc=$?
  if [ "$rc" -eq 0 ] && grep -q 'WOULD FAIL' "$d/out.txt"; then echo "ok   report mode: WOULD FAIL printed, exit 0"; else echo "FAIL report mode rc=$rc: $(tail -n 3 "$d/out.txt")"; fails=$((fails + 1)); fi
  [ "$fails" -eq 0 ]
}

SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
plan_only=0
case "${1:-}" in
--self-test)
  self_test
  exit $?
  ;;
--plan)
  plan_only=1
  shift
  ;;
esac
list=${1:?usage: run-enforce-guards.sh [--plan] <file with one changed path per line> | --self-test}
[ -r "$list" ] || { say "cannot read $list" >&2; exit 2; }
mode=${ENFORCE_PR_GUARDS_MODE:-report}
case "$mode" in report | block) ;; *) say "ENFORCE_PR_GUARDS_MODE must be report or block, got '$mode'" >&2; exit 2 ;; esac

pf=$(mktemp "${TMPDIR:-/tmp}/reg-plan.XXXXXX")
trap 'rm -f "$pf"' EXIT
plan "$list" >"$pf"
if [ "$plan_only" -eq 1 ]; then
  cat "$pf"
  exit 0
fi
if [ ! -s "$pf" ]; then
  say "no report-only guard touched by $(grep -c . "$list" || true) changed path(s); nothing to run"
  exit 0
fi
say "mode=$mode; plan (module, package, tests):"
cat "$pf"
if run_plan "$pf"; then
  say "every touched report-only guard is green in enforce"
  exit 0
fi
if [ "$mode" = block ]; then
  say "FAILED -- a guard this change touched is red in enforce mode (it is blocking on main); fix the finding, or the guard if it is wrong" >&2
  exit 1
fi
say "WOULD FAIL in block mode: a guard this change touched is red in enforce mode (report-only rollout of this check; exit 0)"
exit 0
