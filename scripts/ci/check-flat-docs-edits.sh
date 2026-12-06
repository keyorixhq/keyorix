#!/usr/bin/env bash
# Guard for the flat-docs rule in CLAUDE.md "Git / PR conventions": a feature or
# fix PR never edits CHANGELOG.md, docs/CONFIGURATION.md or docs/UPGRADING.md.
# New config keys go in docs/configuration.d/, upgrade notes in docs/upgrading.d/,
# release notes in changelog.d/. Only a fold/consolidate PR edits the two docs
# (scripts/docs/fold-fragments.sh) and only a release PR edits CHANGELOG.md
# (RELEASING.md, docs/releases/RELEASE-CHECKLIST.md: branch release/vX.Y.Z).
#
#   scripts/ci/check-flat-docs-edits.sh [BASE [HEAD]]   # default origin/main HEAD
#   scripts/ci/check-flat-docs-edits.sh --self-test
#   scripts/ci/check-flat-docs-edits.sh --replay FILE   # FILE: lines "<pr>\t<branch>\t<file>"
#
# Env:
#   BRANCH             branch name of the change (default: current branch; in CI set
#                      it from github.head_ref, a detached HEAD has no name)
#   FLAT_DOCS_ENFORCE  1 = fail closed (exit 1). Default: report-only, prints a
#                      ::warning and exits 0. Flip with one line in the CI step.
#
# The diff is HEAD against the MERGE BASE with BASE (three dots), so merging main
# into the branch does not count main's edits as the branch's own.
#
# Allowed branch shapes. The first two are the names CLAUDE.md gives; the rest are
# the session branches (<tag>/<slug>) that fold and release PRs really use, taken
# from merged PRs: release-docs-dec-3/docs-fold (#5106),
# rel-v097-1/docs-fold-v0.97.0-release (#4698), demo-tag-prep-1/release-v0.97.0 (#4222).
#   docs/fold-*  docs/consolidate-*  release/*  */docs-fold*  */docs-consolidate*  */release-*
#
# Does NOT check: that an allowed branch only edits what a fold edits (a fold PR
# may touch any file), a squash of two PRs, or edits made through a rename (the
# diff uses --no-renames, so a moved file counts as edited under its new name).
set -uo pipefail

FLAT_FILES=(CHANGELOG.md docs/CONFIGURATION.md docs/UPGRADING.md)

branch_allowed() { # branch -> 0 when a fold/consolidate/release branch
  case "$1" in
    docs/fold-* | docs/consolidate-* | release/* | */docs-fold* | */docs-consolidate* | */release-*) return 0 ;;
  esac
  return 1
}

report() { # branch file...  (the touched flat files); returns 1 on a violation
  local branch="$1"
  shift
  [ "$#" -gt 0 ] || { echo "check-flat-docs-edits: no flat doc edited, nothing to check"; return 0; }
  if branch_allowed "$branch"; then
    echo "check-flat-docs-edits: OK, branch '$branch' is a fold/consolidate/release branch; it may edit: $*"
    return 0
  fi
  local msg="branch '$branch' edits $* but is not a docs/fold-*, docs/consolidate-* or release/* branch. A feature or fix PR adds a fragment instead: changelog.d/<PR>-<slug>.md, docs/configuration.d/<key>.md or docs/upgrading.d/<slug>.md (CLAUDE.md, Git / PR conventions)."
  if [ "${FLAT_DOCS_ENFORCE:-0}" = 1 ]; then
    echo "::error::check-flat-docs-edits: $msg"
    return 1
  fi
  echo "::warning::check-flat-docs-edits (report-only; FLAT_DOCS_ENFORCE=1 makes it fail): $msg"
  return 0
}

scan() { # base head
  local base="$1" head="$2" branch="${BRANCH:-}" touched
  if [ -z "$branch" ]; then
    branch="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)"
  fi
  if [ -z "$branch" ] || [ "$branch" = HEAD ]; then
    echo "check-flat-docs-edits: SKIPPED, no branch name (detached HEAD); set BRANCH. No check was done." >&2
    return 0
  fi
  if ! git rev-parse --verify -q "$base^{commit}" >/dev/null || ! git rev-parse --verify -q "$head^{commit}" >/dev/null; then
    echo "check-flat-docs-edits: SKIPPED, cannot resolve $base or $head (git fetch origin main); no check was done" >&2
    return 0
  fi
  if ! git merge-base "$base" "$head" >/dev/null 2>&1; then
    echo "check-flat-docs-edits: SKIPPED, $base and $head share no history (shallow clone? use fetch-depth 0); no check was done" >&2
    return 0
  fi
  echo "check-flat-docs-edits: $base...$head on branch '$branch' ($([ "${FLAT_DOCS_ENFORCE:-0}" = 1 ] && echo enforcing || echo report-only))"
  # shellcheck disable=SC2207
  touched=($(git diff --name-only --no-renames "$base...$head" -- "${FLAT_FILES[@]}"))
  report "$branch" "${touched[@]}"
}

replay() { # file: "<pr>\t<branch>\t<file>" per touched file
  local f="$1" pr br file total=0 legit=0 bad=0
  declare -A files=() brs=()
  [ -r "$f" ] || { echo "replay: cannot read $f" >&2; return 1; }
  while IFS=$'\t' read -r pr br file; do
    [ -n "$pr" ] || continue
    files[$pr]+="${files[$pr]:+ }$file"
    brs[$pr]="$br"
  done <"$f"
  for pr in $(printf '%s\n' "${!files[@]}" | sort -n); do
    total=$((total + 1))
    if branch_allowed "${brs[$pr]}"; then
      legit=$((legit + 1))
      echo "PR #$pr ${brs[$pr]}: allowed (${files[$pr]})"
    else
      bad=$((bad + 1))
      echo "PR #$pr ${brs[$pr]}: WOULD FAIL (${files[$pr]})"
    fi
  done
  echo "replay: $total PR(s) touched a flat doc, $legit on a fold/consolidate/release branch, $bad would fail"
}

self_test() {
  local d fail=0 out rc
  d="$(mktemp -d)" || { echo "self-test: mktemp failed" >&2; exit 1; }
  (
    set -e
    cd "$d"
    git init -q -b main .
    g() { git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }
    mkdir -p docs
    echo a >CHANGELOG.md
    echo a >docs/CONFIGURATION.md
    echo a >docs/UPGRADING.md
    echo a >other.md
    g add -A && g commit -q -m base
    # branch "feat": edits UPGRADING.md (red) and, later, merges main that edits CONFIGURATION.md
    g checkout -q -b feat/x
    echo b >>docs/UPGRADING.md
    g commit -qam "feat edits upgrading"
    # branch "clean": only a fragment (green), then merges a main that edited a flat doc
    g checkout -q -b clean/x main
    echo b >other.md
    g commit -qam "clean change"
    g checkout -q main
    echo c >>docs/CONFIGURATION.md
    g commit -qam "main edits configuration"
    g checkout -q clean/x
    g merge -q --no-edit main
    # branch "fold": allowed to edit
    g checkout -q -b docs/fold-20261206 main
    echo d >>docs/UPGRADING.md
    g commit -qam "fold"
    g checkout -q feat/x
  ) >/dev/null 2>&1 || { echo "self-test: fixture setup failed" >&2; rm -rf "$d"; exit 1; }
  run() { # branch checkout, env...; prints output, sets rc
    out="$(cd "$d" && git checkout -q "$1" && shift && env "$@" "$BASH_SOURCE_SELF" main HEAD 2>&1)"
    rc=$?
  }
  BASH_SOURCE_SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
  # red, report-only: warns, exit 0
  run feat/x BRANCH=feat/x
  { [ "$rc" = 0 ] && grep -q '^::warning::' <<<"$out"; } || { echo "SELF-TEST FAIL: red report-only should warn and exit 0 (rc=$rc): $out" >&2; fail=1; }
  # red, enforce: exit 1
  run feat/x BRANCH=feat/x FLAT_DOCS_ENFORCE=1
  { [ "$rc" = 1 ] && grep -q '^::error::' <<<"$out"; } || { echo "SELF-TEST FAIL: red enforced should exit 1 (rc=$rc): $out" >&2; fail=1; }
  # green: fold branch edits a flat doc
  run docs/fold-20261206 BRANCH=docs/fold-20261206 FLAT_DOCS_ENFORCE=1
  { [ "$rc" = 0 ] && grep -q 'OK, branch' <<<"$out"; } || { echo "SELF-TEST FAIL: fold branch must pass (rc=$rc): $out" >&2; fail=1; }
  # green: merging main (which edited a flat doc) into a clean branch must not trip
  run clean/x BRANCH=clean/x FLAT_DOCS_ENFORCE=1
  { [ "$rc" = 0 ] && grep -q 'nothing to check' <<<"$out"; } || { echo "SELF-TEST FAIL: merged-main branch must pass (rc=$rc): $out" >&2; fail=1; }
  # skip is loud: unresolvable base
  out="$(cd "$d" && BRANCH=feat/x "$BASH_SOURCE_SELF" nosuchref HEAD 2>&1)"
  grep -q 'SKIPPED' <<<"$out" || { echo "SELF-TEST FAIL: unresolvable base must say SKIPPED: $out" >&2; fail=1; }
  rm -rf "$d"
  [ "$fail" = 0 ] && echo "check-flat-docs-edits self-test OK: red warns (exit 0) or fails with FLAT_DOCS_ENFORCE=1; fold branch and a branch that merged main pass; an unresolvable base is reported as SKIPPED"
  exit "$fail"
}

case "${1:-}" in
  --self-test) self_test ;;
  --replay) replay "${2:?replay FILE}"; exit $? ;;
  -h | --help) sed -n '2,30p' "$0"; exit 0 ;;
  *) scan "${1:-origin/main}" "${2:-HEAD}"; exit $? ;;
esac
