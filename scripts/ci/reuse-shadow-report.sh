#!/usr/bin/env bash
# scripts/ci/reuse-shadow-report.sh -- evidence table for the CI-REUSE-SHADOW-1
# rule (scripts/ci/reuse-shadow.py): would a merge_group run have been right to
# reuse the PR head's preflight and lint results?
#
# Reads one JSON record per merge_group run (the reuse-shadow-<run_id> artifact
# of ci.yml's reuse-shadow job) and prints, for the rule and its strict
# variant:
#   runs          records read
#   conclusive    full_result is success or failure (not cancelled/skipped/proven)
#   would_reuse   the rule would have reused the PR result
#   DANGEROUS     would_reuse AND the full jobs in that run were red (must be 0)
#   saving        would_reuse AND the full jobs were green
#
# Usage:
#   reuse-shadow-report.sh --dir DIR          offline: every *.json under DIR
#   reuse-shadow-report.sh [-n N] [--repo R]  online: the last N merge_group runs
#                                             of ci.yml (default 50), artifacts
#                                             downloaded with gh (GH=kgh to
#                                             override the binary)
# Exit: 0 dangerous cell 0 for the rule; 1 dangerous > 0; 2 usage/API error or
# no record at all.
set -euo pipefail

GH=${GH:-gh}
repo=keyorixhq/keyorix
n=50
dir=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) dir=${2:?--dir needs a directory}; shift 2 ;;
    -n) n=${2:?-n needs a number}; shift 2 ;;
    --repo) repo=${2:?--repo needs owner/name}; shift 2 ;;
    -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
    *) echo "reuse-shadow-report: unknown argument $1 (see --help)" >&2; exit 2 ;;
  esac
done
case "$n" in ''|*[!0-9]*) echo "reuse-shadow-report: -n must be a number" >&2; exit 2 ;; esac

if [ -z "$dir" ]; then
  dir=$(mktemp -d "${TMPDIR:-/tmp}/reuse-shadow.XXXXXX")
  echo "Listing the last $n merge_group runs of ci.yml in $repo..." >&2
  if ! runs=$("$GH" api "repos/$repo/actions/workflows/ci.yml/runs?event=merge_group&per_page=$n" --jq '.workflow_runs[].id'); then
    echo "reuse-shadow-report: listing runs failed; check gh auth and --repo" >&2
    exit 2
  fi
  got=0 missing=0
  for run in $runs; do
    if "$GH" run download "$run" -R "$repo" -n "reuse-shadow-$run" -D "$dir/$run" >/dev/null 2>&1; then
      got=$((got + 1))
    else
      missing=$((missing + 1))
      echo "  run $run: no reuse-shadow-$run artifact (older than the shadow job, expired, or the job did not run); skipped" >&2
    fi
  done
  echo "Downloaded $got records into $dir ($missing runs without one)." >&2
fi

if [ ! -d "$dir" ]; then
  echo "reuse-shadow-report: $dir is not a directory" >&2
  exit 2
fi
files=()
while IFS= read -r f; do files+=("$f"); done < <(find "$dir" -type f -name '*.json' | sort)
if [ "${#files[@]}" -eq 0 ]; then
  echo "reuse-shadow-report: no *.json record under $dir" >&2
  exit 2
fi

# One record per run: a re-run attempt overwrites the artifact, and the same
# run read twice (two copies under DIR) counts once, the last file wins. A
# record without run_id (collect crashed before reading the env) counts alone.
table=$(jq -s -r '
  (map(select(.run_id == null)) + (map(select(.run_id != null)) | group_by(.run_id | tostring) | map(last))) as $r
  | def cell(k): ($r | map(select(.[k])) ) as $w
      | [k, ($r|length),
         ($r | map(select(.full_result == "success" or .full_result == "failure")) | length),
         ($w|length),
         ($w | map(select(.full_result == "failure")) | length),
         ($w | map(select(.full_result == "success")) | length)];
  ["rule", "runs", "conclusive", "would_reuse", "DANGEROUS", "saving"],
  cell("would_reuse"), cell("would_reuse_strict")
  | @tsv' "${files[@]}")
printf '%s\n' "$table" | column -t -s "$(printf '\t')"

echo
echo "Dangerous runs (would_reuse and the full jobs red):"
jq -r 'select(.would_reuse and .full_result == "failure")
  | "  run \(.run_id) PR #\(.pr) head \(.head) strict=\(.would_reuse_strict) results=\(.results|tostring)"' "${files[@]}" || true

dangerous=$(printf '%s\n' "$table" | awk -F'\t' '$1 == "would_reuse" {print $5}')
if [ "${dangerous:-0}" -gt 0 ]; then
  echo "RESULT: $dangerous dangerous run(s) for the rule: it is NOT safe to enforce."
  exit 1
fi
echo "RESULT: dangerous cell 0 for the rule over the records read."
