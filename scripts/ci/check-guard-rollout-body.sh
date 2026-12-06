#!/usr/bin/env bash
# Checks the rule in CLAUDE.md "Writing or widening a repo-wide guard" and
# docs/guard-rollout-contract.md rule 2: a PR that adds or widens a repo-wide
# guard pastes the output of scripts/guard-meets-open-prs.sh into its body.
#
#   PR_BODY=... scripts/ci/check-guard-rollout-body.sh [BASE [HEAD]]   # default origin/main HEAD
#   scripts/ci/check-guard-rollout-body.sh --self-test
#
# Triggers (any one, found in the diff of HEAD against the merge base with BASE):
#   - a line added under docs/guard-rollout.d/*.tsv (a new or edited rollout row)
#   - an added line that calls `guardrules.Rollout(` in a .go file
#   - a new file named *guard*_test.go
# Satisfied when PR_BODY has a line that contains `guard-meets-open-prs` (the
# command line or its fenced output). Reads PR_BODY from the environment, like
# check-bug-origin-block.sh, and only ever as data (bash pattern matching, never eval).
#
# WARN-ONLY: prints a ::warning and exits 0. GUARD_ROLLOUT_BODY_ENFORCE=1 makes it
# exit 1 (the flip is one line in the CI step).
#
# Does NOT check that the pasted output is real, recent, or covers at least 5 open
# PRs (the mention of the script is the whole test), and does not trigger on a guard
# that is widened without touching a rollout row or a Rollout( call, or a guard
# whose file name has no "guard" in it.
set -uo pipefail

: "${PR_BODY:=}"

triggers() { # base head -> prints one reason per line
  local base="$1" head="$2" out
  # Capture first, grep after: `git diff | grep -q` under pipefail can fail on SIGPIPE.
  out="$(git diff -U0 --no-renames "$base...$head" -- 'docs/guard-rollout.d/*.tsv')"
  if grep -qE '^\+[^+]' <<<"$out"; then
    echo "adds or edits a docs/guard-rollout.d/*.tsv row"
  fi
  out="$(git diff -U0 --no-renames "$base...$head" -- '*.go')"
  if grep -qE '^\+[^+].*guardrules\.Rollout\(' <<<"$out"; then
    echo "adds a guardrules.Rollout( call"
  fi
  out="$(git diff --name-only --no-renames --diff-filter=A "$base...$head")"
  if grep -qE '(^|/)[^/]*guard[^/]*_test\.go$' <<<"$out"; then
    echo "adds a new *guard*_test.go"
  fi
}

body_mentions_script() { # reads PR_BODY
  local line
  while IFS= read -r line; do
    [[ "$line" == *guard-meets-open-prs* ]] && return 0
  done <<<"$PR_BODY"
  return 1
}

check() { # base head
  local base="$1" head="$2" why
  if ! git rev-parse --verify -q "$base^{commit}" >/dev/null || ! git rev-parse --verify -q "$head^{commit}" >/dev/null; then
    echo "check-guard-rollout-body: SKIPPED, cannot resolve $base or $head (git fetch origin main); no check was done" >&2
    return 0
  fi
  if ! git merge-base "$base" "$head" >/dev/null 2>&1; then
    echo "check-guard-rollout-body: SKIPPED, $base and $head share no history (use fetch-depth 0); no check was done" >&2
    return 0
  fi
  why="$(triggers "$base" "$head")"
  if [ -z "$why" ]; then
    echo "check-guard-rollout-body: no guard added or widened, nothing to check"
    return 0
  fi
  if body_mentions_script; then
    echo "OK: this PR adds or widens a guard ($(tr '\n' ';' <<<"$why")) and its body names guard-meets-open-prs."
    return 0
  fi
  local msg
  msg="this PR adds or widens a repo-wide guard ($(tr '\n' ';' <<<"$why")) but its body has no scripts/guard-meets-open-prs.sh output. Run it (docs/guard-rollout-contract.md rule 2) and paste the table into the PR body, naming every PR it would fail."
  if [ "${GUARD_ROLLOUT_BODY_ENFORCE:-0}" = 1 ]; then
    echo "::error::check-guard-rollout-body: $msg"
    return 1
  fi
  echo "::warning::check-guard-rollout-body (warn-only; GUARD_ROLLOUT_BODY_ENFORCE=1 makes it fail): $msg"
  return 0
}

self_test() {
  local d fail=0 out rc here fixtures
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  fixtures="$here/testdata/guard-rollout-body"
  d="$(mktemp -d)" || { echo "self-test: mktemp failed" >&2; exit 1; }
  (
    set -e
    cd "$d"
    git init -q -b main .
    g() { git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }
    mkdir -p docs/guard-rollout.d pkg
    echo base >README.md
    g add -A && g commit -q -m base
    g checkout -q -b row main
    printf 'TestX\tpkg\t#1\treason\n' >docs/guard-rollout.d/TestX.tsv
    g add -A && g commit -q -m row
    # set -e is ignored inside a subshell used with ||, so every step is chained with &&
    g checkout -q -b call main &&
      mkdir -p pkg &&
      printf 'package pkg\nfunc f() { g := guardrules.Rollout(t); _ = g }\n' >pkg/a.go &&
      g add -A && g commit -q -m call &&
      g checkout -q -b newfile main &&
      mkdir -p pkg &&
      printf 'package pkg\n' >pkg/thing_guard_test.go &&
      g add -A && g commit -q -m newfile || exit 1
    g checkout -q -b plain main
    echo more >>README.md
    g commit -qam plain
  ) >/dev/null 2>&1 || { echo "self-test: fixture setup failed" >&2; rm -rf "$d"; exit 1; }
  local self
  self="$here/$(basename "${BASH_SOURCE[0]}")"
  run() { # branch bodyfile [env...]
    local br="$1" bf="$2"
    shift 2
    out="$(cd "$d" && git checkout -q "$br" && env "$@" PR_BODY="$(cat "$bf")" "$self" main HEAD 2>&1)"
    rc=$?
  }
  local br gf
  # red: the real body of #5194 (added a rollout row, no guard-meets-open-prs output), every trigger kind
  for br in row call newfile; do
    run "$br" "$fixtures/red-5194.md"
    { [ "$rc" = 0 ] && grep -q '^::warning::' <<<"$out"; } || { echo "SELF-TEST FAIL: $br with the real body of #5194 should warn (rc=$rc): $out" >&2; fail=1; }
    run "$br" "$fixtures/red-5194.md" GUARD_ROLLOUT_BODY_ENFORCE=1
    { [ "$rc" = 1 ] && grep -q '^::error::' <<<"$out"; } || { echo "SELF-TEST FAIL: $br enforced should exit 1 (rc=$rc): $out" >&2; fail=1; }
  done
  # green: real bodies of #4784 and #4778, both merged PRs that added a rollout row
  for gf in green-4784.md green-4778.md; do
    run row "$fixtures/$gf" GUARD_ROLLOUT_BODY_ENFORCE=1
    { [ "$rc" = 0 ] && grep -q '^OK:' <<<"$out"; } || { echo "SELF-TEST FAIL: $gf should pass (rc=$rc): $out" >&2; fail=1; }
  done
  # no trigger: any body passes
  run plain "$fixtures/red-5194.md" GUARD_ROLLOUT_BODY_ENFORCE=1
  { [ "$rc" = 0 ] && grep -q 'nothing to check' <<<"$out"; } || { echo "SELF-TEST FAIL: plain change should have nothing to check (rc=$rc): $out" >&2; fail=1; }
  # a skip is loud
  out="$(cd "$d" && PR_BODY='' "$self" nosuchref HEAD 2>&1)"
  grep -q SKIPPED <<<"$out" || { echo "SELF-TEST FAIL: unresolvable base must say SKIPPED: $out" >&2; fail=1; }
  rm -rf "$d"
  [ "$fail" = 0 ] && echo "check-guard-rollout-body self-test OK: row, Rollout( call and new guard test warn (exit 1 enforced) with the real body of #5194; the real bodies of #4784 and #4778 pass; a plain change has nothing to check"
  exit "$fail"
}

case "${1:-}" in
  --self-test) self_test ;;
  -h | --help) sed -n '2,23p' "$0"; exit 0 ;;
  *) check "${1:-origin/main}" "${2:-HEAD}"; exit $? ;;
esac
