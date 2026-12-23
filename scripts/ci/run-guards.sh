#!/usr/bin/env bash
# scripts/ci/run-guards.sh -- every repo-wide guard test, whatever a merge group
# touches (CI-SELECT-1).
#
# The merge queue runs only the test-suite legs whose packages the group can
# affect (scripts/ci/select-affected.py). A guard that scans the whole tree can
# be broken by a change to a package it does not import, so selection must never
# decide whether a guard runs. ci.yml's repo-guards job runs this script on every
# selected merge-queue run (a full run gets the same tests through test-suite)
# and on every pull_request against refs/pull/N/merge, so a guard failure is
# found on the PR before it can cost a queue round (MQ-ROUNDS-1).
#
# What runs (the same two sets as the coordinator's preflight, widened from its
# fixed package list to the whole root module):
#   1. Named guards: Test*Guard / *Sweep / *Completeness / TestEvery* /
#      TestNoRaw* / TestPendingSeedsPromotedAfterFix, in every root-module
#      package and the packages in scripts/ci/global-guards.txt.
#   2. Static (source-scanning) guards: every Test func in a _test.go file that
#      imports go/parser, go/ast or go/packages, or walks the tree
#      (WalkDir( / filepath.Walk( ), in every root-module package plus the
#      global list (cli/cmd is a separate module: run with GOWORK=off).
# Without -race, without a Postgres DSN (pg-gated guards skip, as in preflight).
#
# Split across legs (CI-REPOGUARDS-SPLIT-1): ci.yml runs the repo-guards job as
# a matrix of legs, each with --shard I/N. The enumeration below is the same on
# every leg; scripts/ci/guard-shards.py assigns each guard package (with its
# module's -run regex) to exactly one shard, balanced by
# scripts/ci/guard-weights.tsv. --plan FILE records the full assignment and,
# from the package list actually passed to go test, what this leg ran; the
# repo-guards aggregate job feeds every leg's plan to `guard-shards.py check`,
# which fails unless every guard package ran exactly once. Without --shard the
# script runs everything, as before (preflight, local runs).
#
# Usage: scripts/ci/run-guards.sh [--shard I/N] [--plan FILE] [--plan-only]
#        (from the repository root; --plan-only writes the plan, runs nothing)
set -euo pipefail

shard=1
shards=1
plan_file=""
plan_only=false
while [ $# -gt 0 ]; do
  case "$1" in
    --shard)
      [[ "${2:-}" =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]] || { echo "run-guards: --shard wants I/N, got '${2:-}'" >&2; exit 2; }
      shard=${BASH_REMATCH[1]}; shards=${BASH_REMATCH[2]}
      [ "$shard" -le "$shards" ] || { echo "run-guards: shard $shard is outside 1..$shards" >&2; exit 2; }
      shift 2 ;;
    --plan) plan_file=${2:?--plan wants a file}; shift 2 ;;
    --plan-only) plan_only=true; shift ;;
    *) echo "run-guards: unknown argument '$1'" >&2; exit 2 ;;
  esac
done

NAME_RX='^Test[A-Za-z0-9_]*(Guard|Sweep|Completeness)|^TestEvery|^TestNoRaw|^TestPendingSeedsPromotedAfterFix'
NAME_GREP='func Test[A-Za-z0-9_]*(Guard|Sweep|Completeness|Every|NoRaw)'
STATIC_GREP='"go/(parser|ast|packages)"|WalkDir\(|filepath\.Walk\('

root=$(pwd)
global_list="scripts/ci/global-guards.txt"

# static_names DIR: the Test funcs of DIR's source-scanning test files.
static_names() {
  local d=$1 f
  for f in "$d"/*_test.go; do
    [ -f "$f" ] || continue
    grep -qE "$STATIC_GREP" "$f" || continue
    # A scanning file with only helpers/benchmarks has no Test funcs: not an error.
    { grep -oE '^func (Test[A-Za-z0-9_]+)\(t \*testing\.T\)' "$f" || true; } | sed -E 's/^func (Test[A-Za-z0-9_]+).*/\1/'
  done
}

# module_of DIR: the directory of the go.mod that owns DIR.
module_of() {
  local m=$1
  while [ "$m" != "." ] && [ ! -f "$m/go.mod" ]; do m=$(dirname "$m"); done
  echo "$m"
}

echo "run-guards: listing root-module packages"
mapfile -t root_dirs < <(go list -f '{{.Dir}}' ./... | sed "s#^$root/##; s#^$root\$#.#")
mapfile -t extra_dirs < <(grep -vE '^[[:space:]]*(#|$)' "$global_list" | sed 's#^\./##')

declare -A pkgs_by_module=()
declare -A names_by_module=()
for d in "${root_dirs[@]}" "${extra_dirs[@]}"; do
  [ -d "$d" ] || { echo "run-guards: $d (from $global_list) does not exist" >&2; exit 1; }
  m=$(module_of "$d")
  picked=false
  if grep -lqE "$NAME_GREP" "$d"/*_test.go 2>/dev/null; then
    picked=true
  fi
  names=$(static_names "$d" | sort -u | paste -sd '|' -)
  if [ -n "$names" ]; then
    picked=true
    names_by_module[$m]="${names_by_module[$m]:+${names_by_module[$m]}|}$names"
  fi
  if [ "$picked" = true ]; then
    rel=${d#"$m"}; rel=".${rel:-}"; [ "$m" = "." ] && rel="./$d"
    case " ${pkgs_by_module[$m]:-} " in *" $rel "*) ;; *) pkgs_by_module[$m]="${pkgs_by_module[$m]:-} $rel" ;; esac
  fi
done

mapfile -t modules < <(printf '%s\n' "${!pkgs_by_module[@]}" | sort)
declare -A rx_by_module=()
units=""
for m in "${modules[@]}"; do
  rx="$NAME_RX"
  if [ -n "${names_by_module[$m]:-}" ]; then
    rx="$rx|^(${names_by_module[$m]})\$"
  fi
  rx_by_module[$m]=$rx
  for p in ${pkgs_by_module[$m]}; do units+="$m"$'\t'"$p"$'\n'; done
done

# The assignment of every guard package to a shard. With one shard every
# package lands on shard 1, so an unsharded run takes the same path.
echo "run-guards: assigning guard packages to shard $shard of $shards"
assignment=$(printf '%s' "$units" | python3 "$root/scripts/ci/guard-shards.py" assign --shards "$shards" --weights "$root/scripts/ci/guard-weights.tsv")
if [ -n "$plan_file" ]; then
  {
    printf 'shard\t%s\t%s\n' "$shard" "$shards"
    for m in "${modules[@]}"; do printf 'rx\t%s\t%s\n' "$m" "${rx_by_module[$m]}"; done
    while IFS=$'\t' read -r um up us _; do printf 'unit\t%s\t%s\t%s\n' "$um" "$up" "$us"; done <<<"$assignment"
  } > "$plan_file"
  echo "run-guards: plan written to $plan_file"
fi
if [ "$plan_only" = true ]; then
  echo "run-guards: --plan-only, no test run"
  exit 0
fi

label=repo-guards
[ "$shards" -gt 1 ] && label="repo-guards-$shard"
status=0
for m in "${modules[@]}"; do
  pkgs=()
  while IFS=$'\t' read -r um up us _; do
    [ "$um" = "$m" ] && [ "$us" = "$shard" ] && pkgs+=("$up")
  done <<<"$assignment"
  if [ "${#pkgs[@]}" -eq 0 ]; then
    echo "run-guards: module $m: no guard package on shard $shard of $shards, skipped"
    continue
  fi
  rx=${rx_by_module[$m]}
  nstatic=$(printf '%s' "${names_by_module[$m]:-}" | tr '|' '\n' | grep -c . || true)
  echo "run-guards: module $m: ${#pkgs[@]} package(s) on shard $shard of $shards, named guards + $nstatic static guard test(s)"
  if [ -n "$plan_file" ]; then
    for p in "${pkgs[@]}"; do printf 'ran\t%s\t%s\t%s\n' "$m" "$p" "$rx" >> "$plan_file"; done
  fi
  gw=${GOWORK:-}
  [ "$m" != "." ] && gw=off
  # rerun-known-flakes.py is a pass-through unless KNOWN_FLAKE_RERUN=1 (ci.yml
  # sets it on merge_group only): then a failed test on scripts/ci/known-flakes.txt
  # is rerun once and the rerun is logged as FLAKE-RERUN (MQ-LEVERS-2 P2).
  if ! (cd "$m" && GOWORK=$gw python3 "$root/scripts/ci/rerun-known-flakes.py" --label "$label" -- go test -count=1 -timeout 1200s -run "$rx" "${pkgs[@]}"); then
    status=1
  fi
done
if [ "$status" -ne 0 ]; then
  echo "run-guards: FAILED -- a repo-wide guard is red; see the --- FAIL lines above" >&2
else
  echo "run-guards: every repo-wide guard passed"
fi
exit "$status"
